use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, timeout_at};

use super::{ConfigError, ConfigTxn, run_before_deadline};
use crate::{
    command::{Command, CommandRunner},
    fs_root::FsRoot,
    operations::{ServiceState, transient_service_state},
    site::agent_owner,
};

const SYSTEMCTL: &str = "/usr/bin/systemctl";
pub(crate) const STOP_SECONDS: u64 = 65;
pub(crate) const LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(105);
const STOP_TIMEOUT: Duration = Duration::from_secs(STOP_SECONDS + 5);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Worker {
    unit: String,
    start: bool,
    was_running: bool,
}

pub(crate) fn unit_path(unit: &str) -> PathBuf {
    PathBuf::from("/etc/systemd/system").join(unit)
}

fn valid_unit(unit: &str) -> bool {
    unit.strip_prefix("lpanel-queue-")
        .and_then(|name| name.strip_suffix(".service"))
        .is_some_and(|key| key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl ConfigTxn {
    pub(crate) fn stage_queue_worker(
        &mut self,
        unit: String,
        contents: Option<String>,
    ) -> io::Result<()> {
        if !valid_unit(&unit) {
            return Err(io::Error::other("invalid Laravel queue unit"));
        }
        let path = unit_path(&unit);
        let start = contents.is_some();
        if let Some(contents) = contents {
            self.stage(path, contents, 0o644, agent_owner())?;
        } else {
            self.stage_removal(path)?;
        }
        self.queue_workers.push(Worker {
            unit,
            start,
            was_running: false,
        });
        Ok(())
    }
}

pub(super) fn valid_workers(workers: &[Worker], backups: &[crate::fs_root::Backup]) -> bool {
    let mut seen = std::collections::HashSet::new();
    workers.iter().all(|worker| {
        valid_unit(&worker.unit)
            && seen.insert(&worker.unit)
            && backups
                .iter()
                .any(|backup| backup.path() == unit_path(&worker.unit))
    })
}

pub(super) fn is_worker_backup(workers: &[Worker], path: &Path) -> bool {
    workers.iter().any(|worker| path == unit_path(&worker.unit))
}

pub(crate) async fn state(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<ServiceState, ConfigError> {
    timeout_at(deadline, transient_service_state(runner, unit))
        .await
        .map_err(|_| ConfigError::TimedOut)?
        .ok_or_else(|| ConfigError::ServiceUnsettled(unit.to_owned()))
}

pub(super) async fn snapshot(
    runner: &dyn CommandRunner,
    workers: &mut [Worker],
    deadline: Instant,
) -> Result<(), ConfigError> {
    for worker in workers {
        worker.was_running = matches!(
            state(runner, &worker.unit, deadline).await?,
            ServiceState::Active | ServiceState::Settling
        );
    }
    Ok(())
}

pub(super) async fn drain(
    lock: &Arc<Flock<File>>,
    runner: &dyn CommandRunner,
    workers: &[Worker],
    deadline: Instant,
) -> Result<(), ConfigError> {
    // No live file has changed. Permit scheduler reads during the drain.
    // Writers in this process still hold CONFIG_LOCK, and activation refuses
    // the durable journal even if it races the flock conversion.
    lock.relock(FlockArg::LockShared).map_err(lock_error)?;
    let stopped = stop(runner, workers, deadline).await;
    let lock = lock.clone();
    tokio::task::spawn_blocking(move || lock.relock(FlockArg::LockExclusive))
        .await?
        .map_err(lock_error)?;
    stopped
}

fn lock_error(error: nix::errno::Errno) -> ConfigError {
    super::journal_error(Path::new(super::JOURNAL_DIR), error.into())
}

pub(super) async fn restore_before_write(
    runner: &dyn CommandRunner,
    workers: &[Worker],
    deadline: Instant,
) -> Result<(), ConfigError> {
    for worker in workers {
        match state(runner, &worker.unit, deadline).await? {
            ServiceState::Settling => {
                return Err(ConfigError::ServiceUnsettled(worker.unit.clone()));
            }
            ServiceState::Active if !worker.was_running => {
                return Err(ConfigError::ServiceUnsettled(worker.unit.clone()));
            }
            ServiceState::Inactive | ServiceState::Failed if worker.was_running => {
                ensure_started(runner, &worker.unit, deadline).await?;
            }
            _ => (),
        }
    }
    Ok(())
}

pub(super) async fn stop(
    runner: &dyn CommandRunner,
    workers: &[Worker],
    deadline: Instant,
) -> Result<(), ConfigError> {
    let units: Vec<_> = workers.iter().map(|worker| worker.unit.as_str()).collect();
    stop_units(runner, &units, deadline).await
}

pub(crate) async fn stop_units(
    runner: &dyn CommandRunner,
    units: &[&str],
    deadline: Instant,
) -> Result<(), ConfigError> {
    if units.is_empty() {
        return Ok(());
    }
    // Submit all stop jobs together so each site gets a full drain window.
    let command = Command::new(SYSTEMCTL, STOP_TIMEOUT)
        .args(["stop", "--"])
        .args(units.iter().copied());
    // A missing unit or a worker that was already stopped can return an
    // error. The absence of a pending job and an inactive cgroup decide.
    let _ = run_before_deadline(runner, &command, "stop Laravel queue workers", deadline).await;
    for &unit in units {
        if !matches!(
            state(runner, unit, deadline).await?,
            ServiceState::Inactive | ServiceState::Failed
        ) {
            return Err(ConfigError::ServiceUnsettled(unit.to_owned()));
        }
    }
    Ok(())
}

pub(super) async fn validate(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    workers: &[Worker],
    restored: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let mut paths = Vec::new();
    for worker in workers {
        let path = unit_path(&worker.unit);
        if restored {
            match fs.open_trusted_file(&path, 0o022) {
                Ok(_) => paths.push(path),
                Err(error) if error.kind() == io::ErrorKind::NotFound && !worker.was_running => (),
                Err(source) => {
                    return Err(ConfigError::File {
                        action: "read restored Laravel queue unit",
                        path,
                        source,
                    });
                }
            }
        } else if worker.start {
            paths.push(path);
        }
    }
    if !paths.is_empty() {
        let command = Command::new("/usr/bin/systemd-analyze", COMMAND_TIMEOUT)
            .args(["verify", "--"])
            .args(paths);
        run_before_deadline(runner, &command, "validate Laravel queue units", deadline).await?;
    }
    Ok(())
}

pub(super) async fn apply(
    runner: &dyn CommandRunner,
    workers: &[Worker],
    restored: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    if workers.is_empty() {
        return Ok(());
    }
    let reload = Command::new(SYSTEMCTL, COMMAND_TIMEOUT).args(["daemon-reload"]);
    run_before_deadline(runner, &reload, "reload Laravel queue units", deadline).await?;
    for worker in workers {
        if if restored {
            worker.was_running
        } else {
            worker.start
        } {
            ensure_started(runner, &worker.unit, deadline).await?;
        } else if !matches!(
            state(runner, &worker.unit, deadline).await?,
            ServiceState::Inactive | ServiceState::Failed
        ) {
            return Err(ConfigError::ServiceUnsettled(worker.unit.clone()));
        }
    }
    Ok(())
}

pub(crate) async fn ensure_started(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    if state(runner, unit, deadline).await? != ServiceState::Active {
        let start = Command::new(SYSTEMCTL, COMMAND_TIMEOUT).args(["start", "--", unit]);
        run_before_deadline(runner, &start, "start Laravel queue worker", deadline).await?;
        if state(runner, unit, deadline).await? != ServiceState::Active {
            return Err(ConfigError::ServiceInactive(unit.to_owned()));
        }
    }
    Ok(())
}
