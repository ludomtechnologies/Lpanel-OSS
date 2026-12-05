use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::{BUSYBOX, FsRoot, tool::fetch_tool, verification};
use crate::{
    account::config_error,
    command::{Command, CommandRunner, RealRunner},
    config_txn::{ConfigGuard, ServiceRecoveryError, check_deadline},
    fs_root::Backup,
    operations::{Operations, timed_out},
    site::agent_owner,
};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(180);
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const SOCKET: &str = "lpanel-ssh.socket";
pub(super) const SSHD: &str = "/usr/sbin/sshd";
pub(super) const CONFIG: &str = "/var/lib/lpanel-agent/ssh/sshd_config";
pub(super) const HOST_KEY: &str = "/etc/ssh/ssh_host_ed25519_key";
pub(super) const STATE: &str = "/var/lib/lpanel-agent/ssh";
pub(super) const BINARY: &str = "/var/lib/lpanel-agent/ssh/lpanel-agent";
const PAM: &str = "/var/lib/lpanel-agent/ssh/pam.conf";
const CANDIDATE: &str = "/var/lib/lpanel-agent/ssh/sshd_config.candidate";
const JOURNAL: &str = "/var/lib/lpanel-agent/ssh/component.json";
const APPLYING: &str = "/var/lib/lpanel-agent/ssh/component.applying";
const BOOT_CHANGE: &str = "/var/lib/lpanel-agent/ssh/component.boot-change";
const DECISION: &str = "/var/lib/lpanel-agent/ssh/component.decision";
const PENDING: &[u8] = b"pending\n";
const SETTLED: &[u8] = b"settled\n";
const HEALTH: &str = "/var/lib/lpanel-agent/ssh/health";
const CURRENT: &str = "/opt/lpanel/current";
const PUBLIC_UNIT_DIR: &str = "/etc/systemd/system";
const UNIT_ASSETS: [&str; 6] = [
    SOCKET,
    "lpanel-ssh@.service",
    "lpanel-ssh.slice",
    verification::SOCKET,
    "lpanel-ssh-verify@.service",
    "lpanel-sshverify.slice",
];

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Enablement {
    #[default]
    Disabled,
    Enabled,
    Runtime,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Listener {
    active: bool,
    boot: Enablement,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    listener: Option<Listener>,
    wanted: Listener,
    files: Vec<Backup>,
}

#[derive(Clone, Copy)]
enum Apply {
    Enable,
    Release,
}

pub(crate) async fn status(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    validate::ssh_component_params(params)?;
    let available = host_ssh_available(&ops.fs);
    let pending = recovery_pending(&ops.fs).map_err(fs_error)?;
    let enabled = available
        && !pending
        && exists(&ops.fs, CONFIG, 0o077).map_err(fs_error)?
        && exists(&ops.fs, BUSYBOX, 0o022).map_err(fs_error)?
        && listener(&ops.fs, ops.runner.as_ref(), deadline)
            .await?
            .is_some_and(|state| state.active && state.boot == Enablement::Enabled);
    Ok(json!({"available": available, "enabled": enabled, "recovery_pending": pending}))
}

pub(crate) async fn enable(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    validate::ssh_component_params(params)?;
    let ops = ops.clone();
    // Keep the writer and its rollback alive when the RPC loses its caller.
    tokio::spawn(async move {
        let runner = ops.runner.as_ref();
        let _guard = ConfigGuard::acquire(&ops.fs, runner, deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        let _component = lock(&ops.fs).map_err(fs_error)?;
        let result = async {
            recover_locked(&ops.fs, runner).await?;
            check_requirements(&ops.fs)?;
            let tool = if exists(&ops.fs, BUSYBOX, 0o022).map_err(fs_error)? {
                None
            } else {
                Some(fetch_tool(&ops, deadline).await?)
            };
            transact(&ops.fs, runner, Apply::Enable, tool.as_deref(), deadline).await
        }
        .await;
        report(&ops.fs, result)?;
        Ok(json!({"enabled": true}))
    })
    .await
    .map_err(|error| fs_error(io::Error::other(error)))?
}

/// The release activator holds the panel configuration lock. Recovery only
/// needs the SSH lock, so the running agent can start during panel activation.
pub(super) async fn release(fs: &FsRoot) -> Result<(), ResponseError> {
    if !fs.path_exists(Path::new(STATE)).map_err(fs_error)?
        && !fs.path_exists(&unit_path(SOCKET)).map_err(fs_error)?
    {
        return Ok(()); // No component installed on this host.
    }
    let _component = lock(fs).map_err(fs_error)?;
    let result = async {
        recover_locked(fs, &RealRunner).await?;
        if !exists(fs, CONFIG, 0o077).map_err(fs_error)?
            && !fs.path_exists(&unit_path(SOCKET)).map_err(fs_error)?
        {
            return Ok(()); // An interrupted first enable may have rolled back.
        }
        transact(
            fs,
            &RealRunner,
            Apply::Release,
            None,
            Instant::now() + TIMEOUT,
        )
        .await
    }
    .await;
    report(fs, result)
}

pub(super) async fn recover(fs: &FsRoot) -> Result<(), ResponseError> {
    if !exists(fs, JOURNAL, 0o077).map_err(fs_error)? {
        return Ok(());
    }
    let _component = match lock(fs) {
        Ok(lock) => lock,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
        Err(error) => return Err(fs_error(error)),
    };
    recover_locked(fs, &RealRunner).await
}

fn lock(fs: &FsRoot) -> io::Result<Flock<File>> {
    let dir = fs.durable_private_directory(Path::new(STATE))?;
    Flock::lock(dir, FlockArg::LockExclusiveNonblock).map_err(|(_, error)| error.into())
}

fn report(fs: &FsRoot, result: Result<(), ResponseError>) -> Result<(), ResponseError> {
    match &result {
        Ok(()) if fs.path_exists(Path::new(STATE)).map_err(fs_error)? => {
            fs.remove_file(Path::new(HEALTH)).map_err(fs_error)?;
        }
        Ok(()) => (),
        Err(error) => {
            fs.durable_private_directory(Path::new(STATE))
                .map_err(fs_error)?;
            write(fs, HEALTH, error.message.as_bytes(), 0o600)?;
        }
    }
    result
}

pub(crate) fn health(fs: &FsRoot) -> Option<ServiceRecoveryError> {
    let message = match recovery_pending(fs) {
        Ok(true) | Err(_) => "Jailed SSH component recovery is pending.".to_owned(),
        Ok(false) => match read(fs, Path::new(HEALTH), 0o077) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !exists(fs, JOURNAL, 0o077).unwrap_or(true) {
                    return None;
                }
                "Jailed SSH journal cleanup is pending.".to_owned()
            }
            Err(_) => "Could not read the jailed SSH component health.".to_owned(),
        },
    };
    Some(ServiceRecoveryError {
        service: SOCKET.to_owned(),
        message,
    })
}

pub(super) fn recovery_pending(fs: &FsRoot) -> io::Result<bool> {
    Ok(exists(fs, JOURNAL, 0o077)? && !committed(fs)?)
}

fn committed(fs: &FsRoot) -> io::Result<bool> {
    match read(fs, Path::new(DECISION), 0o077) {
        Ok(value) if value == SETTLED => Ok(true),
        Ok(value) if value == PENDING => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other("invalid jailed SSH component decision")),
    }
}

async fn transact(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    apply: Apply,
    tool: Option<&[u8]>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    check_requirements(fs)?;
    let prior = listener(fs, runner, deadline).await?;
    if prior.is_some() && !exists(fs, CONFIG, 0o077).map_err(fs_error)? {
        return Err(command_error(
            "Find a previously managed jailed SSH configuration",
        ));
    }
    if tool.is_none() && !exists(fs, BUSYBOX, 0o022).map_err(fs_error)? {
        return Err(command_error("Find the jailed SSH BusyBox tool"));
    }
    let wanted = match apply {
        Apply::Enable => Listener {
            active: true,
            boot: Enablement::Enabled,
        },
        Apply::Release => {
            prior.ok_or_else(|| command_error("Read the installed jailed SSH listener"))?
        }
    };
    check_deadline(deadline).map_err(config_error)?;
    // Orphan phase markers can only remain after the old journal was unlinked
    // durably. Retire them before publishing a new journal.
    for path in [APPLYING, BOOT_CHANGE] {
        fs.remove_file(Path::new(path)).map_err(fs_error)?;
    }
    write(fs, DECISION, PENDING, 0o600)?;
    let snapshot = Snapshot {
        listener: prior,
        wanted,
        files: paths()
            .iter()
            .map(|path| fs.plan_backup(path))
            .collect::<io::Result<_>>()
            .map_err(fs_error)?,
    };
    write(
        fs,
        JOURNAL,
        &serde_json::to_vec(&snapshot)
            .map_err(io::Error::other)
            .map_err(fs_error)?,
        0o600,
    )?;

    let result = async {
        for backup in &snapshot.files {
            check_deadline(deadline).map_err(config_error)?;
            fs.copy_backup(backup).map_err(fs_error)?;
        }
        let candidate = Candidate::render(fs).map_err(fs_error)?;
        check_deadline(deadline).map_err(config_error)?;
        write(fs, CANDIDATE, &candidate.config, 0o600)?;
        validate_config(runner, CANDIDATE, deadline).await?;

        // No live state can change before every backup and this phase marker
        // are durable. Recovery replays all restores once the marker exists.
        check_deadline(deadline).map_err(config_error)?;
        write(fs, APPLYING, b"", 0o600)?;
        if prior.is_some_and(|state| state.active) {
            stop_unit(runner, SOCKET, deadline).await?;
        }
        if let Some(tool) = tool {
            check_deadline(deadline).map_err(config_error)?;
            write(fs, BUSYBOX, tool, 0o755)?;
        }
        candidate.publish(fs, deadline)?;
        systemctl(runner, &["daemon-reload"], deadline).await?;
        if wanted.active {
            systemctl(runner, &["start", SOCKET], deadline).await?;
        }
        verification::login(fs, runner, deadline).await?;
        let old_boot = prior.unwrap_or_default().boot;
        if old_boot != wanted.boot {
            write(fs, BOOT_CHANGE, b"", 0o600)?;
            change_enablement(runner, "disable", old_boot, deadline).await?;
            change_enablement(runner, "enable", wanted.boot, deadline).await?;
            sync_enablement(fs)?;
        }
        if listener(fs, runner, deadline).await? != Some(wanted) {
            return Err(command_error(
                "Verify the candidate jailed SSH listener state",
            ));
        }
        Ok(())
    }
    .await;
    let error = match result {
        Ok(()) => match mark_settled(fs) {
            Ok(()) => return cleanup(fs, &snapshot),
            Err(error) => {
                // A failed commit rename may have been visible before its
                // directory sync failed. Withdraw it durably before replay.
                if committed(fs).map_err(fs_error)? {
                    write(fs, DECISION, PENDING, 0o600)?;
                }
                sync_state(fs)?;
                error
            }
        },
        Err(error) => error,
    };
    if let Err(rollback) = restore(fs, runner, &snapshot).await {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            format!(
                "{} Jailed SSH recovery also failed. {}",
                error.message, rollback.message
            ),
        ));
    }
    Err(error)
}

fn paths() -> Vec<PathBuf> {
    [BINARY, CONFIG, PAM, BUSYBOX]
        .into_iter()
        .map(PathBuf::from)
        .chain(UNIT_ASSETS.into_iter().map(unit_path))
        .collect()
}

fn unit_path(name: &str) -> PathBuf {
    Path::new(PUBLIC_UNIT_DIR).join(name)
}

struct Candidate {
    binary: File,
    config: Vec<u8>,
    pam: Vec<u8>,
    units: Vec<Vec<u8>>,
}

impl Candidate {
    fn render(fs: &FsRoot) -> io::Result<Self> {
        let release = fs
            .read_trusted_symlink(Path::new(CURRENT))?
            .ok_or_else(|| io::Error::other("current release is missing"))?;
        let asset = |name: &str| read(fs, &release.join(name), 0o022);
        let unit = |name: &str| asset(&format!("packaging/systemd/panel/{name}"));
        let service = unit(UNIT_ASSETS[1])?;
        let private_service = String::from_utf8(service.clone())
            .map_err(io::Error::other)?
            .replace(
                "PartOf=lpanel-ssh.socket\n",
                "PartOf=lpanel-ssh-verify.socket\n",
            )
            .replace("Slice=lpanel-ssh.slice\n", "Slice=lpanel-sshverify.slice\n")
            .replace(
                "[Service]\n",
                &format!("[Service]\n{}", verification::ACCOUNT_BINDS),
            )
            .into_bytes();
        let slice = unit(UNIT_ASSETS[2])?;
        Ok(Self {
            binary: fs.open_trusted_file(&release.join("bin/lpanel-agent"), 0o022)?,
            config: asset("packaging/ssh/sshd_config")?,
            pam: asset("packaging/ssh/pam.conf")?,
            units: vec![
                unit(SOCKET)?,
                service,
                slice.clone(),
                unit(verification::SOCKET)?,
                private_service,
                slice,
            ],
        })
    }

    fn publish(mut self, fs: &FsRoot, deadline: Instant) -> Result<(), ResponseError> {
        check_deadline(deadline).map_err(config_error)?;
        fs.copy_atomic(Path::new(BINARY), &mut self.binary, 0o755, agent_owner())
            .map_err(fs_error)?;
        check_deadline(deadline).map_err(config_error)?;
        write(fs, CONFIG, &self.config, 0o600)?;
        check_deadline(deadline).map_err(config_error)?;
        write(fs, PAM, &self.pam, 0o644)?;
        for (name, contents) in UNIT_ASSETS.into_iter().zip(self.units) {
            check_deadline(deadline).map_err(config_error)?;
            fs.write_atomic(unit_path(name), &contents, 0o644, agent_owner())
                .map_err(fs_error)?;
        }
        Ok(())
    }
}

async fn recover_locked(fs: &FsRoot, runner: &dyn CommandRunner) -> Result<(), ResponseError> {
    let journal = match fs.open_trusted_file(Path::new(JOURNAL), 0o077) {
        Ok(journal) => journal,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(fs_error(error)),
    };
    let snapshot: Snapshot = serde_json::from_reader(journal.take(32 * 1024))
        .map_err(io::Error::other)
        .map_err(fs_error)?;
    if !snapshot
        .files
        .iter()
        .map(Backup::path)
        .eq(paths().iter().map(PathBuf::as_path))
    {
        return Err(command_error("Validate the jailed SSH recovery journal"));
    }
    if committed(fs).map_err(fs_error)? {
        sync_state(fs)?;
        return cleanup(fs, &snapshot);
    }
    if let Err(error) = write(
        fs,
        HEALTH,
        b"An interrupted jailed SSH transaction was rolled back.",
        0o600,
    ) {
        tracing::warn!(error = %error.message, "could not record interrupted jailed SSH transaction");
    }
    restore(fs, runner, &snapshot).await
}

async fn restore(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    snapshot: &Snapshot,
) -> Result<(), ResponseError> {
    let deadline = Instant::now() + Duration::from_secs(75);
    let applying = exists(fs, APPLYING, 0o077).map_err(fs_error)?;
    if applying {
        verification::stop(fs, runner, deadline).await?;
        stop_unit(runner, SOCKET, deadline).await?;
        let boot_changed = exists(fs, BOOT_CHANGE, 0o077).map_err(fs_error)?;
        if boot_changed && fs.path_exists(&unit_path(SOCKET)).map_err(fs_error)? {
            change_enablement(runner, "disable", snapshot.wanted.boot, deadline).await?;
        }
        for backup in &snapshot.files {
            fs.restore_backup(backup).map_err(fs_error)?;
        }
        systemctl(runner, &["daemon-reload"], deadline).await?;
        if boot_changed {
            change_enablement(
                runner,
                "enable",
                snapshot.listener.unwrap_or_default().boot,
                deadline,
            )
            .await?;
            sync_enablement(fs)?;
        }
    }
    if let Some(prior) = snapshot.listener {
        validate_config(runner, CONFIG, deadline).await?;
        if applying && prior.active {
            systemctl(runner, &["start", SOCKET], deadline).await?;
        }
        verification::login(fs, runner, deadline).await?;
        if listener(fs, runner, deadline).await? != Some(prior) {
            return Err(command_error(
                "Verify the restored jailed SSH listener state",
            ));
        }
    } else if listener(fs, runner, deadline).await?.is_some() {
        return Err(command_error("Remove the uncommitted jailed SSH listener"));
    }
    settle(fs, snapshot)
}

fn settle(fs: &FsRoot, snapshot: &Snapshot) -> Result<(), ResponseError> {
    mark_settled(fs)?;
    cleanup(fs, snapshot)
}

fn mark_settled(fs: &FsRoot) -> Result<(), ResponseError> {
    if exists(fs, DECISION, 0o077).map_err(fs_error)? {
        fs.replace_atomic_with_rollback(Path::new(DECISION), SETTLED, 0o600, agent_owner())
            .map_err(fs_error)
    } else {
        write(fs, DECISION, SETTLED, 0o600)
    }
}

fn sync_state(fs: &FsRoot) -> Result<(), ResponseError> {
    fs.private_directory(Path::new(STATE))
        .and_then(|dir| dir.sync_all())
        .map_err(fs_error)
}

fn cleanup(fs: &FsRoot, snapshot: &Snapshot) -> Result<(), ResponseError> {
    for backup in &snapshot.files {
        fs.discard_backup(backup).map_err(fs_error)?;
    }
    for path in [CANDIDATE, JOURNAL, APPLYING, BOOT_CHANGE, DECISION] {
        // remove_file syncs the parent even when the name is already absent.
        fs.remove_file(Path::new(path)).map_err(fs_error)?;
    }
    Ok(())
}

async fn validate_config(
    runner: &dyn CommandRunner,
    path: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    run(
        runner,
        Command::new("/usr/bin/systemd-run", Duration::from_secs(20)).args([
            "--quiet",
            "--wait",
            "--collect",
            "--property=Type=exec",
            "--property=RuntimeMaxSec=15s",
            "--property=TemporaryFileSystem=/run/sshd:mode=0755",
            "--",
            SSHD,
            "-t",
            "-f",
            path,
        ]),
        deadline,
        "Validate jailed SSH configuration",
    )
    .await?;
    Ok(())
}

async fn listener(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<Option<Listener>, ResponseError> {
    if !fs.path_exists(&unit_path(SOCKET)).map_err(fs_error)? {
        return Ok(None);
    }
    let output = systemctl(
        runner,
        &["show", "--property=ActiveState,UnitFileState", SOCKET],
        deadline,
    )
    .await?;
    let text = std::str::from_utf8(&output)
        .map_err(io::Error::other)
        .map_err(fs_error)?;
    let property = |prefix| text.lines().find_map(|line| line.strip_prefix(prefix));
    let active = match property("ActiveState=") {
        Some("active") => true,
        Some("inactive" | "failed") => false,
        _ => return Err(command_error("Read jailed SSH listener activity")),
    };
    let boot = match property("UnitFileState=") {
        Some("enabled") => Enablement::Enabled,
        Some("enabled-runtime") => Enablement::Runtime,
        Some("disabled") => Enablement::Disabled,
        _ => return Err(command_error("Read jailed SSH listener enablement")),
    };
    Ok(Some(Listener { active, boot }))
}

async fn change_enablement(
    runner: &dyn CommandRunner,
    action: &str,
    scope: Enablement,
    deadline: Instant,
) -> Result<(), ResponseError> {
    match scope {
        Enablement::Disabled => return Ok(()),
        Enablement::Enabled => systemctl(runner, &[action, SOCKET], deadline).await?,
        Enablement::Runtime => systemctl(runner, &[action, "--runtime", SOCKET], deadline).await?,
    };
    Ok(())
}

fn sync_enablement(fs: &FsRoot) -> Result<(), ResponseError> {
    for path in [
        "/etc/systemd/system/sockets.target.wants",
        "/etc/systemd/system",
        "/run/systemd/system/sockets.target.wants",
        "/run/systemd/system",
    ] {
        match fs.trusted_directory(Path::new(path)) {
            Ok(dir) => dir.sync_all().map_err(fs_error)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
    }
    Ok(())
}

/// Recovery must work even when systemd cannot load the candidate definition.
/// Check for a live instance if systemd rejects a stop for an absent unit.
pub(super) async fn stop_unit(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    match systemctl(runner, &["stop", unit], deadline).await {
        Ok(_) => Ok(()),
        Err(error) => {
            let running = systemctl(
                runner,
                &[
                    "list-units",
                    "--all",
                    "--plain",
                    "--full",
                    "--no-legend",
                    "--no-pager",
                    "--state=active,activating,deactivating,reloading",
                    "--",
                    unit,
                ],
                deadline,
            )
            .await?;
            if running.is_empty() {
                Ok(())
            } else {
                Err(error)
            }
        }
    }
}

fn check_requirements(fs: &FsRoot) -> Result<(), ResponseError> {
    if host_ssh_available(fs) {
        Ok(())
    } else {
        Err(ResponseError::new(
            ErrorCode::Conflict,
            "The panel host needs its distribution OpenSSH server, client tools and Ed25519 host key.",
        ))
    }
}

fn host_ssh_available(fs: &FsRoot) -> bool {
    [SSHD, "/usr/bin/ssh", "/usr/bin/ssh-keygen"]
        .into_iter()
        .all(|path| {
            fs.open_trusted_file(Path::new(path), 0o022)
                .and_then(|file| file.metadata())
                .is_ok_and(|meta| meta.mode() & 0o111 != 0)
        })
        && exists(fs, HOST_KEY, 0o077).unwrap_or(false)
}

pub(super) fn exists(fs: &FsRoot, path: &str, forbidden: u32) -> io::Result<bool> {
    match fs.open_trusted_file(Path::new(path), forbidden) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn read(fs: &FsRoot, path: &Path, forbidden: u32) -> io::Result<Vec<u8>> {
    const LIMIT: u64 = 64 * 1024;
    let mut value = Vec::new();
    fs.open_trusted_file(path, forbidden)?
        .take(LIMIT + 1)
        .read_to_end(&mut value)?;
    if value.len() as u64 > LIMIT {
        return Err(io::Error::other("jailed SSH asset is too large"));
    }
    Ok(value)
}

pub(super) fn write(fs: &FsRoot, path: &str, value: &[u8], mode: u32) -> Result<(), ResponseError> {
    fs.write_atomic(path, value, mode, agent_owner())
        .map_err(fs_error)
}

pub(super) async fn systemctl(
    runner: &dyn CommandRunner,
    args: &[&str],
    deadline: Instant,
) -> Result<Vec<u8>, ResponseError> {
    run(
        runner,
        Command::new(SYSTEMCTL, Duration::from_secs(12)).args(args.iter().copied()),
        deadline,
        "Manage the jailed SSH listener",
    )
    .await
}

pub(super) async fn run(
    runner: &dyn CommandRunner,
    mut command: Command,
    deadline: Instant,
    action: &str,
) -> Result<Vec<u8>, ResponseError> {
    command.timeout = command
        .timeout
        .min(deadline.saturating_duration_since(Instant::now()));
    if command.timeout.is_zero() {
        return Err(timed_out());
    }
    match runner.run(&command.wait_for_exit_on_failure()).await {
        Ok(output) if output.status.success() => Ok(output.stdout),
        _ => Err(command_error(action)),
    }
}

pub(super) fn command_error(action: &str) -> ResponseError {
    ResponseError::new(ErrorCode::CommandFailed, format!("{action} failed."))
}

pub(super) fn fs_error(error: io::Error) -> ResponseError {
    tracing::warn!(%error, "jailed SSH filesystem operation failed");
    ResponseError::new(
        ErrorCode::Internal,
        "The jailed SSH component could not update its files.",
    )
}

#[cfg(test)]
mod tests;
