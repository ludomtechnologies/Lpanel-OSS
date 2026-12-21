use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ResponseError, validate};
use tokio::time::{Instant, timeout_at};

use super::{Launch, account_dir};
use crate::{
    appinstall::{
        env_arg, fs_error, invalid_recipe,
        laravel::{Php, SCHEDULE_ARGV},
        state,
    },
    command::{Command, CommandRunner},
    config_txn::stop_transient_unit,
    database::{new_operation_lock, valid_operation_lock},
    fs_root::{FsRoot, SiteDocroot},
    operations::{
        Operations, ServiceState, command_error, command_failed, timed_out, transient_service_state,
    },
    site,
};

const REAP_TIMEOUT: Duration = Duration::from_secs(2);
const START_TIMEOUT: Duration = Duration::from_secs(5);
const STARTED: &[u8] = b"started";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Schedule,
    Queue,
}

impl Kind {
    fn directory(self) -> &'static str {
        match self {
            Self::Schedule => "/var/lib/lpanel-agent/app-cron/schedule",
            Self::Queue => "/var/lib/lpanel-agent/app-cron/queue",
        }
    }
}

struct Guard {
    user: String,
    key: String,
    record: PathBuf,
    unit: String,
}

impl Guard {
    fn new(kind: Kind, user: &str, key: &str, id: &str) -> Self {
        let directory = Path::new(kind.directory()).join(user);
        let prefix = match kind {
            Kind::Schedule => "lpanel-laravel-schedule",
            Kind::Queue => "lpanel-laravel-queue",
        };
        Self {
            user: user.to_owned(),
            key: key.to_owned(),
            record: directory.join(format!("{key}-{id}.pending")),
            unit: format!("{prefix}-{id}.service"),
        }
    }

    fn gate(&self) -> PathBuf {
        self.record.with_extension("allow")
    }

    fn write(&self, fs: &FsRoot, path: &Path, contents: &[u8]) -> Result<(), ResponseError> {
        fs.write_atomic(path, contents, 0o600, site::agent_owner())
            .map_err(fs_error)
    }

    async fn cancel(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        // PID 1 might receive the start request after the client was killed.
        // Revoke its one-use condition before probing or cancelling the job.
        remove(fs, &self.gate())?;
        self.write(fs, &self.record, b"")?;
        stop_transient_unit(runner, &self.unit, deadline)
            .await
            .map_err(crate::account::config_error)?;
        remove(fs, &self.record)
    }

    async fn reap(&self, ops: &Operations, deadline: Instant) -> Result<bool, ResponseError> {
        let fs = &ops.fs;
        // A launcher or lifecycle operation may be updating this guard.
        let _account = match fs.lock_app_schedule(&account_dir(&self.user)) {
            Ok(lock) => lock,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(fs_error(error)),
        };
        let file = match fs.open_trusted_file(&self.record, 0o077) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(fs_error(error)),
        };
        let mut contents = Vec::new();
        file.take(STARTED.len() as u64 + 1)
            .read_to_end(&mut contents)
            .map_err(fs_error)?;
        let runner = ops.runner.as_ref();
        if contents != STARTED {
            self.cancel(fs, runner, deadline).await?;
            return Ok(true);
        }
        match timeout_at(deadline, transient_service_state(runner, &self.unit)).await {
            Ok(Some(ServiceState::Inactive)) => (),
            Ok(Some(ServiceState::Failed)) => {
                tracing::warn!(unit = %self.unit, "Laravel job failed")
            }
            _ => return Ok(false),
        }
        remove(fs, &self.record)?;
        Ok(true)
    }
}

fn remove(fs: &FsRoot, path: &Path) -> Result<(), ResponseError> {
    match fs.remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(fs_error(error)),
    }
}

fn names(fs: &FsRoot, path: &Path) -> Result<Vec<std::ffi::OsString>, ResponseError> {
    match fs.protected_names(path) {
        Ok(names) => Ok(names),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(fs_error(error)),
    }
}

fn account_guards(fs: &FsRoot, kind: Kind, user: &str) -> Result<Vec<Guard>, ResponseError> {
    let mut guards = Vec::new();
    for name in names(fs, &Path::new(kind.directory()).join(user))? {
        let path = Path::new(&name);
        if path.extension().is_none_or(|ext| ext != "pending") {
            continue;
        }
        let (key, id) = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|stem| stem.split_once('-'))
            .filter(|(key, id)| {
                key.len() == 64
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && valid_operation_lock(id)
            })
            .ok_or_else(|| fs_error(io::Error::other("invalid Laravel launch guard")))?;
        guards.push(Guard::new(kind, user, key, id));
    }
    Ok(guards)
}

// The caller holds the account's exclusive lifecycle lock.
pub(super) async fn cancel_account(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    user: &str,
    domain: Option<&str>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    for kind in [Kind::Schedule, Kind::Queue] {
        cancel_guards(fs, runner, kind, user, domain, deadline).await?;
    }
    Ok(())
}

pub(in crate::appinstall) async fn cancel_legacy_queue(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    user: &str,
    domain: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    cancel_guards(fs, runner, Kind::Queue, user, Some(domain), deadline).await
}

async fn cancel_guards(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    kind: Kind,
    user: &str,
    domain: Option<&str>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let site = domain.map(|domain| state::site_key(user, domain));
    for guard in account_guards(fs, kind, user)? {
        if site.as_ref().is_none_or(|key| *key == guard.key) {
            guard.cancel(fs, runner, deadline).await?;
        }
    }
    Ok(())
}

// Each due site checks its own previous instance. Outstanding instances
// neither consume another site's launch slot nor need a global recovery pass.
pub(super) async fn ready(
    ops: &Operations,
    user: &str,
    domain: &str,
    launch_by: Instant,
) -> Result<bool, ResponseError> {
    let key = state::site_key(user, domain);
    let deadline = launch_by.min(Instant::now() + REAP_TIMEOUT);
    for guard in account_guards(&ops.fs, Kind::Schedule, user)? {
        if guard.key == key && !guard.reap(ops, deadline).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

// The caller holds the site launch lock. A completed guard can remain until
// the next scheduler pass, so inspect its unit without trying to reap it.
pub(in crate::appinstall) async fn idle_for_update(
    ops: &Operations,
    user: &str,
    domain: &str,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    let key = state::site_key(user, domain);
    for kind in [Kind::Schedule, Kind::Queue] {
        for guard in account_guards(&ops.fs, kind, user)? {
            if guard.key == key {
                match ops.fs.open_trusted_file(&guard.gate(), 0o077) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    Err(error) => return Err(fs_error(error)),
                    Ok(_) => return Ok(false),
                }
                if !matches!(
                    timeout_at(
                        deadline,
                        transient_service_state(ops.runner.as_ref(), &guard.unit)
                    )
                    .await,
                    Ok(Some(ServiceState::Inactive | ServiceState::Failed))
                ) {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

pub(super) struct Job<'a> {
    pub site: &'a SiteDocroot,
    pub workdir: &'a Path,
    pub php: &'a Php,
    pub limits: validate::AppQueueLimits,
}

impl Job<'_> {
    // The account and configuration locks remain held until start settles or
    // the launch gate has been revoked.
    pub(super) async fn run(
        &self,
        ops: &Operations,
        launch_by: Instant,
    ) -> Result<Launch, ResponseError> {
        if self.site.owner.uid < 1000 || self.site.owner.gid < 1000 {
            return Err(invalid_recipe());
        }
        let fs = &ops.fs;
        let kind = Kind::Schedule;
        let directory = Path::new(kind.directory()).join(&self.site.user);
        fs.durable_private_directory(&directory).map_err(fs_error)?;
        let key = state::site_key(&self.site.user, &self.site.domain);
        let guard = Guard::new(kind, &self.site.user, &key, &new_operation_lock()?);
        guard.write(fs, &guard.record, b"")?;
        let runner = ops.runner.as_ref();
        let gate = guard.gate();
        let admitted = async {
            guard.write(fs, &gate, b"")?;
            self.start(fs, runner, &guard, launch_by).await?;
            remove(fs, &gate)?;
            guard.write(fs, &guard.record, STARTED)
        }
        .await;
        if let Err(error) = admitted {
            tracing::warn!(unit = %guard.unit, error = %error.message, "Laravel job failed to start");
            let deadline = launch_by.min(Instant::now() + REAP_TIMEOUT);
            if let Err(error) = guard.cancel(fs, runner, deadline).await {
                tracing::warn!(unit = %guard.unit, error = %error.message, "cannot verify Laravel job shutdown");
            }
            // The job may have run before the launcher lost its reply.
            // Checkpoint this attempt and keep any guard whose stop is uncertain.
        }
        Ok(Launch::Attempted)
    }

    async fn start(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        guard: &Guard,
        launch_by: Instant,
    ) -> Result<(), ResponseError> {
        let owner = self.site.owner;
        let timeout = launch_by
            .saturating_duration_since(Instant::now())
            .min(START_TIMEOUT);
        if timeout.is_zero() {
            return Err(timed_out());
        }
        let gate = std::fs::canonicalize(
            fs.system_path(Kind::Schedule.directory())
                .join(&self.site.user)
                .join(guard.gate().file_name().ok_or_else(invalid_recipe)?),
        )
        .map_err(fs_error)?;
        let home = self.site.app_home(fs).map_err(fs_error)?;
        let validate::AppQueueLimits {
            memory_mb,
            cpu_percent,
            tasks_max,
        } = self.limits;
        let program = "/usr/bin/systemd-run";
        let command = Command::new(program, timeout).clear_environment().args([
            "--quiet".into(),
            "--collect".into(),
            "--no-ask-password".into(),
            format!("--unit={}", guard.unit).into(),
            format!("--uid={}", owner.uid).into(),
            format!("--gid={}", owner.gid).into(),
            format!("--slice={}", crate::account_slice::name(&self.site.user)).into(),
            env_arg("--working-directory=", self.workdir),
            env_arg("--property=ConditionPathExists=", &gate),
            env_arg("--setenv=HOME=", &home),
            env_arg("--setenv=TMPDIR=", &home),
            "--setenv=PATH=/usr/bin:/bin:/opt/lpanel/tools/bin".into(),
            self.php.systemd_env(),
            "--property=Type=exec".into(),
            "--property=ExitType=cgroup".into(),
            "--property=KillMode=control-group".into(),
            "--property=NoNewPrivileges=yes".into(),
            format!("--property=MemoryMax={memory_mb}M").into(),
            format!("--property=CPUQuota={cpu_percent}%").into(),
            "--property=IOAccounting=yes".into(),
            format!("--property=TasksMax={tasks_max}").into(),
            "--property=LimitFSIZE=256M".into(),
            "--property=RuntimeMaxSec=65s".into(),
            "--property=TimeoutStartSec=5s".into(),
            "--property=TimeoutStopSec=5s".into(),
        ]);
        let command = command
            .args(["--"])
            .args(self.php.command())
            .args(&SCHEDULE_ARGV[1..]);
        let output = timeout_at(launch_by, runner.run(&command))
            .await
            .map_err(|_| timed_out())?
            .map_err(|error| command_error(program, error))?;
        if !output.status.success() {
            return Err(command_failed("Laravel job start", &output));
        }
        Ok(())
    }
}
