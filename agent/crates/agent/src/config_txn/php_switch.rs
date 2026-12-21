use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    time::Duration,
};

use super::{
    Command, ConfigError, ConfigTxn, FsRoot, Journal, JournalCommand, JournalService, Owner,
    RecoveryReport, record_service_error, recovery_validators, run_before_deadline,
    unix_listener::{ListenerInventory, listener_inventory},
    wait_for_service, with_rollback,
};
use crate::{command::CommandRunner, operations::systemd_job_pending};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::{Instant, timeout_at},
};

// Store the socket directory on persistent storage so PHP-FPM can start on
// boot even before the agent. Only the root master needs pathname access.
pub(crate) const PROBE_DIR: &str = "/var/lib/lpanel-agent/php-probes";

pub(crate) async fn verify_dedicated_php(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    unit: &str,
    user: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let timeout = Duration::from_secs(5);
    let deadline = deadline.min(Instant::now() + timeout);
    let service = JournalService {
        program: b"/usr/bin/systemctl".to_vec(),
        unit: unit.to_owned(),
        was_active: None,
        timeout,
    };
    let pid = service
        .php_master(runner, deadline)
        .await?
        .ok_or_else(|| ConfigError::ServiceInactive(unit.to_owned()))?;
    let name = super::php_socket_name(user);
    verify_worker_ping(
        &Path::new("/run/php").join(&name),
        &fs.system_path("/run/php").join(name),
        pid,
        deadline,
    )
    .await?;
    if service.php_master(runner, deadline).await? != Some(pid) {
        return Err(ConfigError::PhpReloadUnconfirmed(unit.to_owned()));
    }
    Ok(())
}

async fn verify_worker_ping(
    socket: &Path,
    target: &Path,
    pid: i32,
    deadline: Instant,
) -> Result<(), ConfigError> {
    loop {
        let ready = timeout_at(deadline, async {
            let mut stream = UnixStream::connect(target).await?;
            if stream.peer_cred()?.pid() != Some(pid) {
                return Ok(false);
            }
            fastcgi_probe(&mut stream, PHP_PROBE_REQUEST, is_ping_response).await
        })
        .await;
        if matches!(ready, Ok(Ok(true))) {
            return Ok(());
        }
        if !wait_for_service(deadline).await {
            return Err(ConfigError::PhpSocketState {
                path: socket.to_owned(),
                expected: "serving FastCGI pings from the expected PHP-FPM master",
            });
        }
    }
}

pub(super) fn php_service_version(unit: &str) -> Option<&str> {
    let unit = unit.strip_suffix(".service").unwrap_or(unit);
    let version = unit.strip_prefix("php")?.strip_suffix("-fpm")?;
    lpanel_proto::validate::php_version_name(version).ok()?;
    Some(version)
}

pub(super) fn probe_config_path(version: &str) -> PathBuf {
    Path::new("/etc/php")
        .join(version)
        .join("fpm/pool.d/lpanel-probe.conf")
}

fn probe_contents(version: &str, graceful: bool) -> String {
    // This file is included by the master configuration. A global setting
    // must precede the pool section, and survives deletion of customer pools.
    let global = if graceful {
        "[global]\nprocess_control_timeout = 5s\n"
    } else {
        ""
    };
    format!(
        "; managed-by: lpanel\n{global}[lpanel-probe]\nuser = nobody\ngroup = nogroup\n\
         listen = {PROBE_DIR}/{version}.sock\nlisten.owner = root\nlisten.group = root\nlisten.mode = 0600\n\
         pm = static\npm.max_children = 1\nping.path = /lpanel-ping\nping.response = lpanel-ready\n"
    )
}

pub(crate) fn managed_php_probe(fs: &FsRoot, version: &str) -> io::Result<bool> {
    let mut contents = Vec::new();
    fs.open_trusted_file(&probe_config_path(version), 0o022)?
        .take(4096)
        .read_to_end(&mut contents)?;
    Ok([false, true]
        .into_iter()
        .any(|graceful| contents == probe_contents(version, graceful).as_bytes()))
}

fn probe_owner() -> Owner {
    Owner {
        uid: nix::unistd::geteuid().as_raw(),
        gid: nix::unistd::getegid().as_raw(),
    }
}

fn has_probe_config(fs: &FsRoot, path: &Path) -> io::Result<bool> {
    fs.private_directory(Path::new(PROBE_DIR))?;
    if fs.path_exists(path)? {
        fs.open_trusted_file(path, 0o022)?;
        return Ok(true);
    }
    Ok(false)
}

impl ConfigTxn {
    pub(crate) fn stage_php_probe(&mut self, version: &str) -> io::Result<Option<PathBuf>> {
        let path = probe_config_path(version);
        if has_probe_config(&self.fs, &path)? {
            let mut existing = Vec::new();
            self.fs
                .open_trusted_file(&path, 0o022)?
                .take(4096)
                .read_to_end(&mut existing)?;
            if existing != probe_contents(version, false).as_bytes() {
                return Ok(None);
            }
        }
        self.stage(&path, probe_contents(version, true), 0o644, probe_owner())?;
        Ok(Some(path))
    }
}
pub(super) async fn require_php_boot_enablement(
    runner: &dyn CommandRunner,
    unit: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let command = Command::new("/usr/bin/systemctl", timeout).args(["is-enabled", unit]);
    match run_before_deadline(runner, &command, "check boot enablement", deadline).await {
        Ok(output) if output.stdout == b"enabled\n" => Ok(()),
        Ok(_) | Err(ConfigError::CommandExit { .. }) => {
            Err(ConfigError::PhpDestinationDisabled(unit.to_owned()))
        }
        Err(error) => Err(error),
    }
}

/// A successful USR2 exec means the old master has reaped its children.
pub(crate) async fn drain_php(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let service = JournalService {
        program: b"/usr/bin/systemctl".to_vec(),
        unit: unit.to_owned(),
        was_active: Some(true),
        timeout: Duration::from_secs(10),
    };
    let pid = service
        .php_master(runner, deadline)
        .await?
        .ok_or_else(|| ConfigError::ServiceInactive(service.unit.clone()))?;
    service.reload_php(fs, runner, pid, deadline).await
}

impl JournalService {
    pub(super) async fn apply_php_switch(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        user: &str,
        destination: bool,
        require_active: bool,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        let pid = self.php_master(runner, deadline).await?;
        if require_active && pid.is_none() {
            return Err(ConfigError::ServiceInactive(self.unit.clone()));
        }
        if destination {
            let pid = self.load_php(fs, runner, pid, deadline).await?;
            return self
                .verify_php_pool_ready(fs, runner, user, pid, deadline)
                .await;
        }
        if let Some(pid) = pid {
            self.reload_php(fs, runner, pid, deadline).await?;
        } else if self.was_active == Some(true) {
            return Err(ConfigError::ServiceInactive(self.unit.clone()));
        }
        verify_php_listener(fs, user, Listener::AvailableTo(None), deadline).await?;
        if let Some(pid) = pid {
            self.verify_php_probe(fs, pid, deadline).await?;
            if self.php_master(runner, deadline).await? != Some(pid) {
                return Err(ConfigError::PhpReloadUnconfirmed(self.unit.clone()));
            }
        }
        Ok(())
    }

    pub(super) async fn apply_site_php_reload(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        (pool, user): (&Path, &str),
        require_active: bool,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        if let Some(pid) = self.php_master(runner, deadline).await? {
            self.reload_php(fs, runner, pid, deadline).await?;
            self.verify_site_php_pool(fs, runner, pool, user, pid, deadline)
                .await
        } else if require_active || self.was_active == Some(true) {
            Err(ConfigError::ServiceInactive(self.unit.clone()))
        } else {
            verify_php_listener(fs, user, Listener::AvailableTo(None), deadline).await
        }
    }

    async fn verify_site_php_pool(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        pool: &Path,
        user: &str,
        pid: i32,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        let present = fs.path_exists(pool).map_err(|source| ConfigError::File {
            action: "check PHP-FPM pool",
            path: pool.to_owned(),
            source,
        })?;
        if present {
            self.verify_php_pool_ready(fs, runner, user, pid, deadline)
                .await
        } else {
            verify_php_listener(fs, user, Listener::AvailableTo(None), deadline).await?;
            self.verify_php_service_ready(fs, runner, pid, deadline)
                .await
        }
    }

    async fn verify_php_pool_ready(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        user: &str,
        pid: i32,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        verify_php_listener(fs, user, Listener::ServingFrom(pid), deadline).await?;
        self.verify_php_service_ready(fs, runner, pid, deadline)
            .await
    }

    async fn verify_php_service_ready(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        pid: i32,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        self.verify_php_probe(fs, pid, deadline).await?;
        if self.php_master(runner, deadline).await? != Some(pid) {
            return Err(ConfigError::PhpReloadUnconfirmed(self.unit.clone()));
        }
        Ok(())
    }

    async fn verify_php_probe(
        &self,
        fs: &FsRoot,
        pid: i32,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        let version = php_service_version(&self.unit)
            .ok_or(ConfigError::MissingCommand("PHP-FPM probe version"))?;
        let socket = Path::new(PROBE_DIR).join(format!("{version}.sock"));
        let target = fs.system_path(PROBE_DIR).join(format!("{version}.sock"));
        verify_worker_ping(&socket, &target, pid, deadline).await
    }

    pub(super) async fn php_master(
        &self,
        runner: &dyn CommandRunner,
        deadline: Instant,
    ) -> Result<Option<i32>, ConfigError> {
        let mut command = self.command("show");
        command.args.truncate(1);
        command = command.args([
            "--all",
            "--property=Job",
            "--property=ActiveState",
            "--property=MainPID",
            "--property=Type",
            "--property=NotifyAccess",
            "--",
            &self.unit,
        ]);
        let output =
            run_before_deadline(runner, &command, "check PHP-FPM master", deadline).await?;
        let unsettled = || ConfigError::ServiceUnsettled(self.unit.clone());
        let properties = std::str::from_utf8(&output.stdout).map_err(|_| unsettled())?;
        let property = |name: &str| {
            properties
                .lines()
                .filter_map(|line| line.split_once('='))
                .find_map(|(key, value)| (key == name).then_some(value))
        };
        let job = property("Job").ok_or_else(unsettled)?;
        let active_state = property("ActiveState").ok_or_else(unsettled)?;
        if systemd_job_pending(job, active_state) {
            return Err(ConfigError::ServiceJobPending(self.unit.clone()));
        }
        let pid = property("MainPID").and_then(|pid| pid.parse::<i32>().ok());
        match (active_state, pid) {
            ("inactive" | "failed", Some(0)) => Ok(None),
            ("active", Some(pid))
                if pid > 1
                    && property("Type") == Some("notify")
                    && property("NotifyAccess") == Some("main") =>
            {
                Ok(Some(pid))
            }
            _ => Err(unsettled()),
        }
    }

    async fn reload_php(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        pid: i32,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        // PHP-FPM handles USR2 by execing the new master in place. An open
        // procfs maps descriptor is tied to the old address space and reaches
        // EOF once that address space is gone. The ExecReload signal alone
        // can succeed before FPM has even read the replacement configuration.
        let path = fs.system_path("/proc").join(pid.to_string()).join("maps");
        let read_error = |source| ConfigError::File {
            action: "check PHP-FPM master address space",
            path: path.clone(),
            source,
        };
        let maps = File::open(&path).map_err(read_error)?;
        let mut byte = [0];
        if maps.read_at(&mut byte, 0).map_err(read_error)? == 0 {
            return Err(ConfigError::PhpReloadUnconfirmed(self.unit.clone()));
        }
        run_before_deadline(runner, &self.command("reload"), "service apply", deadline).await?;
        loop {
            if maps.read_at(&mut byte, 0).map_err(read_error)? == 0 {
                return match self.php_master(runner, deadline).await? {
                    Some(current) if current == pid => Ok(()),
                    _ => Err(ConfigError::PhpReloadUnconfirmed(self.unit.clone())),
                };
            }
            if !wait_for_service(deadline).await {
                return Err(ConfigError::PhpReloadUnconfirmed(self.unit.clone()));
            }
        }
    }

    async fn load_php(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        pid: Option<i32>,
        deadline: Instant,
    ) -> Result<i32, ConfigError> {
        if let Some(pid) = pid {
            self.reload_php(fs, runner, pid, deadline).await?;
            Ok(pid)
        } else {
            run_before_deadline(runner, &self.command("start"), "service apply", deadline).await?;
            self.php_master(runner, deadline)
                .await?
                .ok_or_else(|| ConfigError::ServiceInactive(self.unit.clone()))
        }
    }

    pub(super) async fn restore_site_php_reload(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        (journal_path, journal): (&Path, &Journal),
        (pool, user): (&Path, &str),
    ) -> Result<(), ConfigError> {
        let master = self
            .settle_for_restore(|deadline| self.php_master(runner, deadline))
            .await?;
        let deadline = Instant::now() + self.timeout;
        // Reload cannot start a unit. If a service starts independently
        // during recovery, reload its restored configuration and leave it up.
        if master.is_none() && self.was_active != Some(true) {
            return verify_php_listener(fs, user, Listener::AvailableTo(None), deadline).await;
        }
        let version = php_service_version(&self.unit)
            .ok_or(ConfigError::MissingCommand("PHP-FPM probe version"))?;
        let validator = recovery_validators(journal)
            .into_iter()
            .find(|command| command.program == format!("/usr/sbin/php-fpm{version}").as_str())
            .ok_or(ConfigError::MissingCommand("restored PHP-FPM config test"))?;
        self.with_restored_probe(fs, journal_path, async {
            run_before_deadline(runner, &validator, "restored config test", deadline).await?;
            let verify =
                |pid, deadline| self.verify_site_php_pool(fs, runner, pool, user, pid, deadline);
            let restored = async {
                let pid = self.load_php(fs, runner, master, deadline).await?;
                verify(pid, deadline).await
            }
            .await;
            if let Err(error) = restored {
                if master.is_some()
                    && self.was_active == Some(true)
                    && self
                        .settle_for_restore(|deadline| self.php_master(runner, deadline))
                        .await?
                        .is_none()
                {
                    let deadline = Instant::now() + self.timeout;
                    let pid = self.load_php(fs, runner, None, deadline).await?;
                    return verify(pid, deadline).await;
                }
                return Err(error);
            }
            Ok(())
        })
        .await
    }

    async fn restore_php_pool(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        (journal_path, validator): (&Path, &JournalCommand),
        user: &str,
        destination: bool,
    ) -> Result<(), ConfigError> {
        let pid = self
            .settle_for_restore(|deadline| self.php_master(runner, deadline))
            .await?;
        let deadline = Instant::now() + self.timeout;
        if destination && self.was_active == Some(false) {
            // An originally inactive unit can have no other pools after
            // restoration. Stopping it does not require a valid startup config.
            if let Some(pid) = pid {
                run_before_deadline(runner, &self.command("stop"), "rollback stop", deadline)
                    .await?;
                if self.php_master(runner, deadline).await?.is_some() {
                    return Err(ConfigError::ServiceUnsettled(self.unit.clone()));
                }
                verify_php_listener(fs, user, Listener::ReleasedBy(pid), deadline).await?;
            }
            return Ok(());
        }
        if pid.is_none() && self.was_active == Some(false) {
            return Ok(());
        }
        if !destination {
            verify_php_listener(fs, user, Listener::AvailableTo(pid), deadline).await?;
        }
        self.with_restored_probe(fs, journal_path, async {
            run_before_deadline(
                runner,
                &validator.command(),
                "restored config test",
                deadline,
            )
            .await?;
            let pid = self.load_php(fs, runner, pid, deadline).await?;
            if destination {
                verify_php_listener(fs, user, Listener::ReleasedBy(pid), deadline).await?;
                self.verify_php_probe(fs, pid, deadline).await
            } else {
                self.verify_php_pool_ready(fs, runner, user, pid, deadline)
                    .await
            }
        })
        .await
    }

    async fn with_restored_probe(
        &self,
        fs: &FsRoot,
        journal_path: &Path,
        recover: impl Future<Output = Result<(), ConfigError>>,
    ) -> Result<(), ConfigError> {
        // Older journals may predate the probe.
        let version = php_service_version(&self.unit)
            .ok_or(ConfigError::MissingCommand("PHP-FPM probe version"))?;
        let path = probe_config_path(version);
        let file_error = |action, source| ConfigError::File {
            action,
            path: path.clone(),
            source,
        };
        if has_probe_config(fs, &path)
            .map_err(|source| file_error("check PHP-FPM recovery probe", source))?
        {
            return recover.await;
        }
        let mut journal = Journal::load(fs, journal_path)?;
        let backup = if let Some(backup) = journal
            .recovery_php_probes
            .iter()
            .find(|backup| backup.path() == path)
        {
            backup.clone()
        } else {
            let backup = fs
                .plan_backup(&path)
                .map_err(|source| file_error("plan PHP-FPM recovery probe", source))?;
            journal.recovery_php_probes.push(backup.clone());
            journal.store(fs, journal_path)?;
            backup
        };
        fs.copy_backup(&backup)
            .map_err(|source| file_error("back up PHP-FPM recovery probe", source))?;
        let result = async {
            fs.write_backed_up(
                &backup,
                probe_contents(version, true).as_bytes(),
                0o644,
                probe_owner(),
            )
            .map_err(|source| file_error("write PHP-FPM recovery probe", source))?;
            recover.await
        }
        .await;
        result.map_err(|error| {
            let rollback = fs
                .restore_backup(&backup)
                .map_err(|source| file_error("restore PHP-FPM recovery probe", source));
            with_rollback(error, rollback.err().into_iter().collect())
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum Listener {
    ServingFrom(i32),
    ReleasedBy(i32),
    AvailableTo(Option<i32>),
}

pub(super) async fn verify_php_listener(
    fs: &FsRoot,
    user: &str,
    expected: Listener,
    deadline: Instant,
) -> Result<(), ConfigError> {
    verify_php_listeners(fs, std::iter::once((user, expected)), deadline).await
}

pub(super) async fn verify_php_listeners<'a>(
    fs: &FsRoot,
    listeners: impl Iterator<Item = (&'a str, Listener)> + Clone,
    deadline: Instant,
) -> Result<(), ConfigError> {
    verify_php_listeners_with(fs, listeners, deadline, listener_inventory, |pid| {
        master_listener_inodes(fs, pid)
    })
    .await
}

async fn verify_php_listeners_with<'a>(
    fs: &FsRoot,
    listeners: impl Iterator<Item = (&'a str, Listener)> + Clone,
    deadline: Instant,
    inventory: impl AsyncFn() -> io::Result<ListenerInventory>,
    master_inodes: impl Fn(i32) -> io::Result<HashSet<u32>>,
) -> Result<(), ConfigError> {
    let Some(first) = listeners.clone().next() else {
        return Ok(());
    };
    let directory = fs.system_path("/run/php");
    loop {
        let mut pending = first;
        match timeout_at(deadline, inventory()).await {
            Ok(Ok(inventory)) => {
                let mut masters = HashMap::<i32, HashSet<u32>>::new();
                let mut ready = true;
                for (user, expected) in listeners.clone() {
                    let inspect_error = |source| listener_inspection_error(user, source);
                    let listener = inventory
                        .inode(&directory.join(format!("lp-{user}.sock")))
                        .map_err(inspect_error)?;
                    let master = match expected {
                        Listener::ServingFrom(pid) | Listener::ReleasedBy(pid) => Some(pid),
                        Listener::AvailableTo(pid) => pid,
                    };
                    let owned = if let Some((pid, inode)) = master.zip(listener) {
                        let descriptors = match masters.entry(pid) {
                            Entry::Occupied(entry) => entry.into_mut(),
                            Entry::Vacant(entry) => {
                                entry.insert(master_inodes(pid).map_err(inspect_error)?)
                            }
                        };
                        descriptors.contains(&inode)
                    } else {
                        false
                    };
                    let matches = match expected {
                        Listener::ServingFrom(_) => owned,
                        Listener::ReleasedBy(_) => !owned,
                        Listener::AvailableTo(_) => listener.is_none() || owned,
                    };
                    if !matches || Instant::now() >= deadline {
                        pending = (user, expected);
                        ready = false;
                        break;
                    }
                }
                if ready {
                    return Ok(());
                }
            }
            Ok(Err(error)) if error.kind() != io::ErrorKind::Interrupted => {
                return Err(listener_inspection_error(first.0, error));
            }
            _ => (),
        }
        if !wait_for_service(deadline).await {
            return Err(ConfigError::PhpSocketState {
                path: pool_socket_path(pending.0),
                expected: match pending.1 {
                    Listener::ServingFrom(_) => "listening under the expected PHP-FPM master",
                    Listener::ReleasedBy(_) => "released by the PHP-FPM master",
                    Listener::AvailableTo(_) => "available to the source PHP-FPM master",
                },
            });
        }
    }
}

fn pool_socket_path(user: &str) -> PathBuf {
    Path::new("/run/php").join(format!("lp-{user}.sock"))
}

fn listener_inspection_error(user: &str, source: io::Error) -> ConfigError {
    ConfigError::File {
        action: "inspect PHP-FPM listeners",
        path: pool_socket_path(user),
        source,
    }
}

fn master_listener_inodes(fs: &FsRoot, pid: i32) -> io::Result<HashSet<u32>> {
    let descriptors = fs.system_path("/proc").join(pid.to_string()).join("fd");
    let mut sockets = HashSet::new();
    let entries = match fs::read_dir(descriptors) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(sockets),
        Err(error) => return Err(error),
    };
    for entry in entries {
        match fs::read_link(entry?.path()) {
            Ok(target) => {
                if let Some(inode) = target
                    .to_str()
                    .and_then(|target| target.strip_prefix("socket:[")?.strip_suffix(']'))
                    .and_then(|inode| inode.parse().ok())
                {
                    sockets.insert(inode);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    Ok(sockets)
}

// FPM only populates the ping URI when SCRIPT_FILENAME is present. Use a
// fixed non-script path so no PHP code runs even if ping is misconfigured.
pub(crate) const PHP_PROBE_REQUEST: &[u8] =
    b"\x01\x01\x00\x01\x00\x08\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\
    \x01\x04\x00\x01\x00\x46\x00\x00\x0e\x03REQUEST_METHODGET\x0b\x0cSCRIPT_NAME/lpanel-ping\x0f\x09SCRIPT_FILENAME/dev/null\
    \x01\x04\x00\x01\x00\x00\x00\x00\x01\x05\x00\x01\x00\x00\x00\x00";

pub(crate) async fn fastcgi_probe(
    stream: &mut UnixStream,
    request: &[u8],
    verify: impl FnOnce(&[u8]) -> bool,
) -> io::Result<bool> {
    stream.write_all(request).await?;
    let mut stdout = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut remaining = buffer.len();
    loop {
        let mut header = [0; 8];
        stream.read_exact(&mut header).await?;
        let [1, kind, 0, 1, length_hi, length_lo, padding, 0] = header else {
            return Ok(false);
        };
        let length = usize::from(u16::from_be_bytes([length_hi, length_lo]));
        let cost = header.len() + length + usize::from(padding);
        if cost > remaining {
            return Ok(false);
        }
        remaining -= cost;
        stream
            .read_exact(&mut buffer[..cost - header.len()])
            .await?;
        let content = &buffer[..length];
        match kind {
            // FCGI_END_REQUEST with appStatus=0 and FCGI_REQUEST_COMPLETE.
            3 => return Ok(content == [0; 8] && verify(&stdout)),
            6 => stdout.extend_from_slice(content),
            7 => (), // FCGI_STDERR
            _ => return Ok(false),
        }
    }
}

fn is_ping_response(stdout: &[u8]) -> bool {
    let Ok(stdout) = std::str::from_utf8(stdout) else {
        return false;
    };
    stdout
        .split_once("\r\n\r\n")
        .is_some_and(|(headers, body)| {
            let mut statuses = headers.lines().filter_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("Status").then_some(value)
            });
            body == "lpanel-ready"
                && statuses
                    .next()
                    .is_none_or(|status| status.split_ascii_whitespace().next() == Some("200"))
                && statuses.next().is_none()
        })
}

pub(super) async fn restore_php_switch(
    fs: &FsRoot,
    journal_path: &Path,
    runner: &dyn CommandRunner,
    journal: &Journal,
    failures: &[ConfigError],
    attempted: Option<&[JournalCommand]>,
    report: &mut RecoveryReport,
) -> Vec<ConfigError> {
    let services = journal.services.as_deref().unwrap_or_default();
    let validators = journal.validators.as_deref().unwrap_or_default();
    let mut errors = Vec::new();
    for (index, service) in services.iter().enumerate().rev() {
        let command = &journal.reloads[index];
        let affected = match attempted {
            Some(commands) => commands
                .iter()
                .any(|command| command.affects_service(service)),
            None => command
                .php_pools(service)
                .any(|(pool, _)| journal.may_have_written(pool)),
        };
        if !affected {
            continue;
        }
        if !journal.can_reload(command, failures) {
            continue;
        }
        let Some((_, user)) = command.php_pools(service).next() else {
            errors.push(ConfigError::MissingCommand("PHP-FPM switch pool"));
            continue;
        };
        let validator_index = services.len() - 1 - index;
        if let Err(error) = service
            .restore_php_pool(
                fs,
                runner,
                (journal_path, &validators[validator_index]),
                user,
                validator_index == 0,
            )
            .await
        {
            record_service_error(report, &service.unit, error.to_string());
            errors.push(error);
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        fs,
        os::unix::{net::UnixListener, process::ExitStatusExt},
        process::Output,
        time::Duration,
    };

    use super::*;
    use crate::command::{Command, test_support::HostedRunner};

    #[test]
    fn ping_health_requires_an_http_success_and_the_expected_body() {
        assert!(is_ping_response(
            b"Content-Type: text/plain\r\n\r\nlpanel-ready"
        ));
        assert!(is_ping_response(b"status: 200 OK\r\n\r\nlpanel-ready"));
        assert!(!is_ping_response(
            b"Status: 503 Unavailable\r\n\r\nlpanel-ready"
        ));
        assert!(!is_ping_response(
            b"Status: 200 OK\r\nStatus: 500 Error\r\n\r\nlpanel-ready"
        ));
        assert!(!is_ping_response(b"Status: 200 OK\r\n\r\nwrong body"));
    }

    #[tokio::test]
    async fn verifies_many_pools_with_one_inventory_and_descriptor_scan_per_pass() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let directory = root.path().join("run/php");
        fs::create_dir_all(&directory).unwrap();
        let users = (0..96)
            .map(|index| format!("tenant{index}"))
            .collect::<Vec<_>>();
        let sockets = users
            .iter()
            .map(String::as_str)
            .chain(std::iter::once("removed"))
            .map(|user| UnixListener::bind(directory.join(format!("lp-{user}.sock"))).unwrap())
            .collect::<Vec<_>>();
        let inodes = sockets[..users.len()]
            .iter()
            .map(|socket| nix::sys::stat::fstat(socket).unwrap().st_ino as u32)
            .collect::<Vec<_>>();
        let inventories = Cell::new(0);
        let scans = Cell::new(0);
        let master = 123;
        verify_php_listeners_with(
            &fs,
            users
                .iter()
                .map(|user| (user.as_str(), Listener::ServingFrom(master)))
                .chain(std::iter::once(("removed", Listener::ReleasedBy(master)))),
            Instant::now() + Duration::from_secs(3),
            async || {
                inventories.set(inventories.get() + 1);
                listener_inventory().await
            },
            |pid| {
                assert_eq!(pid, master);
                assert_eq!(scans.get() + 1, inventories.get());
                scans.set(scans.get() + 1);
                // Simulate the last pool becoming ready after the first pass.
                let count = if scans.get() == 1 {
                    inodes.len() - 1
                } else {
                    inodes.len()
                };
                Ok(inodes[..count].iter().copied().collect())
            },
        )
        .await
        .unwrap();
        assert_eq!(inventories.get(), 2);
        assert_eq!(scans.get(), 2);
    }

    #[tokio::test]
    async fn source_restore_requires_a_working_worker_even_after_systemd_start_succeeds() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let pool = root.path().join("etc/php/8.3/fpm/pool.d/lp-alice.conf");
        fs::create_dir_all(pool.parent().unwrap()).unwrap();
        fs::write(pool, []).unwrap();
        fs.private_directory(Path::new(PROBE_DIR)).unwrap();
        fs::write(
            root.path().join("etc/php/8.3/fpm/pool.d/lpanel-probe.conf"),
            probe_contents("8.3", true),
        )
        .unwrap();
        let timeout = Duration::from_millis(250);
        let service = JournalService {
            program: b"/usr/bin/systemctl".to_vec(),
            unit: "php8.3-fpm.service".into(),
            was_active: Some(true),
            timeout,
        };
        let validator = JournalCommand::from_command(
            &Command::new("/usr/sbin/php-fpm8.3", timeout).args(["-t"]),
        );
        let output = |stdout: &[u8]| Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: stdout.to_vec(),
            stderr: vec![],
        };
        let active = format!(
            "Job=\nActiveState=active\nMainPID={}\nType=notify\nNotifyAccess=main\n",
            std::process::id()
        );
        let runner = HostedRunner::new(
            root.path(),
            [
                output(b"Job=\nActiveState=inactive\nMainPID=0\n"),
                output(b""), // restored config test
                output(b""), // systemctl start
                output(active.as_bytes()),
            ],
        );
        runner.services.leave_next_php_probe_unresponsive("8.3");

        let error = service
            .restore_php_pool(
                &fs,
                &runner,
                (Path::new("unused"), &validator),
                "alice",
                false,
            )
            .await
            .unwrap_err();

        assert!(matches!(error, ConfigError::PhpSocketState { path, .. }
            if path == Path::new(PROBE_DIR).join("8.3.sock")));
        assert_eq!(runner.services.php_version().as_deref(), Some("8.3"));
    }
}
