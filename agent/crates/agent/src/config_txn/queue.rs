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

use super::{ConfigError, ConfigTxn, RecoveryReport, record_service_error, run_before_deadline};
use crate::{
    command::{Command, CommandRunner},
    fs_root::FsRoot,
    hosted_runtime,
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
    pub(super) unit: String,
    start: bool,
    was_running: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    transient_stop: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    implicit_slice: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

pub(crate) fn unit_path(unit: &str) -> PathBuf {
    let directory = Path::new("/etc/systemd/system");
    if crate::site::account_php::unit_identity(unit).is_some() {
        directory.join(format!("{unit}.d/50-lpanel.conf"))
    } else {
        directory.join(unit)
    }
}

fn valid_queue_unit(unit: &str) -> bool {
    unit.strip_prefix("lpanel-queue-")
        .and_then(|name| name.strip_suffix(".service"))
        .is_some_and(|key| key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn valid_unit(unit: &str) -> bool {
    valid_queue_unit(unit)
        || crate::hosted_runtime::valid_unit(unit)
        || crate::account_slice::user(unit).is_some()
        || crate::site::account_php::unit_identity(unit).is_some()
}

impl ConfigTxn {
    pub(crate) fn stage_queue_worker(
        &mut self,
        unit: String,
        contents: Option<String>,
    ) -> io::Result<()> {
        if !valid_queue_unit(&unit) {
            return Err(io::Error::other("invalid Laravel queue unit"));
        }
        self.stage_managed_unit(unit, contents)
    }

    pub(crate) fn stage_managed_unit(
        &mut self,
        unit: String,
        contents: Option<String>,
    ) -> io::Result<()> {
        if !valid_unit(&unit) {
            return Err(io::Error::other("invalid managed unit"));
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
            transient_stop: false,
            implicit_slice: false,
        });
        Ok(())
    }
    pub(crate) fn stage_implicit_slice(&mut self, unit: String) -> io::Result<()> {
        if crate::account_slice::user(&unit).is_none() {
            return Err(io::Error::other("invalid account slice"));
        }
        self.stage_removal(unit_path(&unit))?;
        self.queue_workers.push(Worker {
            unit,
            start: false,
            was_running: false,
            transient_stop: false,
            implicit_slice: true,
        });
        Ok(())
    }

    pub(crate) fn stage_hosted_build_stop(&mut self, unit: String) -> io::Result<()> {
        if !hosted_runtime::valid_build_unit(&unit) {
            return Err(io::Error::other("invalid hosted build unit"));
        }
        self.queue_workers.push(Worker {
            unit,
            start: false,
            was_running: false,
            transient_stop: true,
            implicit_slice: false,
        });
        Ok(())
    }
}

pub(super) fn valid_workers(workers: &[Worker], backups: &[crate::fs_root::Backup]) -> bool {
    let mut seen = std::collections::HashSet::new();
    workers.iter().all(|worker| {
        (!worker.implicit_slice
            || (!worker.start
                && !worker.transient_stop
                && crate::account_slice::user(&worker.unit).is_some()))
            && seen.insert(&worker.unit)
            && if worker.transient_stop {
                hosted_runtime::valid_build_unit(&worker.unit)
                    && !worker.start
                    && !worker.was_running
            } else {
                valid_unit(&worker.unit)
                    && backups
                        .iter()
                        .any(|backup| backup.path() == unit_path(&worker.unit))
            }
    })
}

pub(super) fn is_worker_backup(workers: &[Worker], path: &Path) -> bool {
    workers
        .iter()
        .any(|worker| !worker.transient_stop && path == unit_path(&worker.unit))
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
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    workers: &mut [Worker],
    deadline: Instant,
) -> Result<(), ConfigError> {
    for worker in workers {
        if worker.transient_stop {
            continue;
        }
        if let Some((_, version)) = crate::site::account_php::unit_identity(&worker.unit)
            && crate::site::account_php::intentionally_stopped(fs, version)?
        {
            // An admin stop can still be settling. Recovery must preserve
            // the requested stop even if systemd has a running process now.
            continue;
        }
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
    // The local configuration mutex still excludes writers. If activation
    // races the flock conversion, it sees the durable journal and refuses.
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

pub(super) async fn restore(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    workers: &[Worker],
    before_write: bool,
    deadline: Instant,
    report: &mut RecoveryReport,
) -> Result<(), ConfigError> {
    if !before_write {
        validate(fs, runner, workers, true, deadline).await?;
        reload(runner, deadline).await?;
    }
    // Confirm shared state and required stops before attempting tenant startups.
    for worker in workers {
        if worker.was_running {
            if !hosted_runtime::valid_unit(&worker.unit) {
                if before_write {
                    match state(runner, &worker.unit, deadline).await? {
                        ServiceState::Settling => {
                            return Err(ConfigError::ServiceUnsettled(worker.unit.clone()));
                        }
                        ServiceState::Active => continue,
                        _ => (),
                    }
                }
                start_worker(fs, runner, &worker.unit, deadline).await?;
            }
        } else {
            ensure_stopped(runner, &worker.unit, deadline).await?;
        }
    }
    for worker in workers
        .iter()
        .filter(|worker| worker.was_running && hosted_runtime::valid_unit(&worker.unit))
    {
        if let Err(error) = start_worker(fs, runner, &worker.unit, deadline).await {
            if let Err(stop_error) =
                stop_hosted_worker(runner, workers, &worker.unit, deadline).await
            {
                record_service_error(
                    report,
                    &worker.unit,
                    format!("{error}; could not stop restored unit: {stop_error}"),
                );
                return Err(stop_error);
            }
            record_service_error(report, &worker.unit, error.to_string());
        }
    }
    Ok(())
}

pub(super) async fn stop(
    runner: &dyn CommandRunner,
    workers: &[Worker],
    deadline: Instant,
) -> Result<(), ConfigError> {
    let units: Vec<_> = workers
        .iter()
        .filter(|worker| {
            !(worker.implicit_slice
                || worker.start && crate::account_slice::user(&worker.unit).is_some())
        })
        .map(|worker| worker.unit.as_str())
        .collect();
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
    let _ = run_before_deadline(runner, &command, "stop managed units", deadline).await;
    for &unit in units {
        ensure_stopped(runner, unit, deadline).await?;
    }
    Ok(())
}

async fn ensure_stopped(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    if matches!(
        state(runner, unit, deadline).await?,
        ServiceState::Inactive | ServiceState::Failed
    ) {
        Ok(())
    } else {
        Err(ConfigError::ServiceUnsettled(unit.to_owned()))
    }
}

fn verify_path(unit: &str, path: PathBuf) -> PathBuf {
    if crate::site::account_php::unit_identity(unit).is_some() {
        PathBuf::from(unit)
    } else {
        path
    }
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
        if worker.transient_stop {
            continue;
        }
        let path = unit_path(&worker.unit);
        if restored {
            match fs.open_trusted_file(&path, 0o022) {
                Ok(_) => paths.push(verify_path(&worker.unit, path)),
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound
                        && (!worker.was_running
                            || crate::account_slice::user(&worker.unit).is_some()) => {}
                Err(source) => {
                    return Err(ConfigError::File {
                        action: "read restored managed unit",
                        path,
                        source,
                    });
                }
            }
        } else if worker.start {
            paths.push(verify_path(&worker.unit, path));
        }
    }
    if !paths.is_empty() {
        let command = Command::new("/usr/bin/systemd-analyze", COMMAND_TIMEOUT)
            .args(["verify", "--"])
            .args(paths);
        run_before_deadline(runner, &command, "validate managed units", deadline).await?;
    }
    for worker in workers {
        if let Some((user, _)) = crate::site::account_php::unit_identity(&worker.unit)
            && if restored {
                worker.was_running
            } else {
                worker.start
            }
        {
            crate::site::account_php::validate_config(fs, runner, user, deadline).await?;
        }
    }
    Ok(())
}

pub(super) async fn apply(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    workers: &[Worker],
    deadline: Instant,
) -> Result<(), ConfigError> {
    if workers.is_empty() {
        return Ok(());
    }
    reload(runner, deadline).await?;
    for worker in workers {
        if worker.implicit_slice {
            if let Some(user) = crate::account_slice::user(&worker.unit) {
                crate::account_slice::apply_live(fs, runner, user, deadline).await?;
            }
        } else if worker.start {
            if let Some((_, version)) = crate::site::account_php::unit_identity(&worker.unit)
                && crate::site::account_php::intentionally_stopped(fs, version)?
            {
                continue;
            }
            start_worker(fs, runner, &worker.unit, deadline).await?;
        } else {
            ensure_stopped(runner, &worker.unit, deadline).await?;
            if let Some(user) = crate::account_slice::user(&worker.unit) {
                crate::account_slice::verify_removed(fs, user)?;
            }
        }
    }
    Ok(())
}

async fn reload(runner: &dyn CommandRunner, deadline: Instant) -> Result<(), ConfigError> {
    let reload = Command::new(SYSTEMCTL, COMMAND_TIMEOUT).args(["daemon-reload"]);
    run_before_deadline(runner, &reload, "reload managed units", deadline).await?;
    Ok(())
}

async fn start_worker(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    ensure_started(runner, unit, deadline).await?;
    if let Some(user) = crate::account_slice::user(unit) {
        crate::account_slice::apply_live(fs, runner, user, deadline).await?;
    }
    if let Some((user, _)) = crate::site::account_php::unit_identity(unit) {
        super::php_switch::verify_dedicated_php(fs, runner, unit, user, deadline).await?;
    }
    if let Some(id) = hosted_runtime::service_id(unit) {
        if !hosted_runtime::wait_for_http(fs, id, deadline).await {
            return Err(ConfigError::HostedAppNotReady(unit.to_owned()));
        }
        if state(runner, unit, deadline).await? != ServiceState::Active {
            return Err(ConfigError::HostedAppNotReady(unit.to_owned()));
        }
    }
    Ok(())
}

async fn stop_hosted_worker(
    runner: &dyn CommandRunner,
    workers: &[Worker],
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    if let Some(id) = hosted_runtime::service_id(unit) {
        let socket = format!("lpanel-hosted-{id}.socket");
        let network = format!("lpanel-hosted-{id}-network.service");
        let slice = format!("lpanel-hosted-{id}.slice");
        let mut units = vec![socket.as_str(), unit];
        units.extend(workers.iter().filter_map(|worker| {
            (worker.unit == network
                || worker.unit == slice
                || (worker.unit.starts_with("lpanel-acct-")
                    && worker.unit.ends_with(&format!("-{id}.slice"))))
            .then_some(worker.unit.as_str())
        }));
        stop_units(runner, &units, deadline).await
    } else {
        stop_units(runner, &[unit], deadline).await
    }
}

pub(crate) async fn ensure_started(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    if state(runner, unit, deadline).await? != ServiceState::Active {
        let start = Command::new(SYSTEMCTL, COMMAND_TIMEOUT).args(["start", "--", unit]);
        run_before_deadline(runner, &start, "start managed unit", deadline).await?;
        if state(runner, unit, deadline).await? != ServiceState::Active {
            return Err(ConfigError::ServiceInactive(unit.to_owned()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::process::ExitStatusExt,
        process::{ExitStatus, Output},
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
    };

    use super::*;
    use crate::{command::test_support::FakeRunner, site::account_php};

    #[tokio::test]
    async fn rollback_pings_the_restored_pool_with_a_wordpress_prepend_directive() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let unit = account_php::unit("alice", "8.4");
        let unit_path = unit_path(&unit);
        for dir in ["/etc/php/8.4/fpm", "/run/php"] {
            fs::create_dir_all(root.path().join(dir.trim_start_matches('/'))).unwrap();
        }
        fs::create_dir_all(
            root.path()
                .join(unit_path.parent().unwrap().strip_prefix("/").unwrap()),
        )
        .unwrap();
        fs.write_atomic(unit_path, b"# managed-by: lpanel\n", 0o644, agent_owner())
            .unwrap();
        let pool = crate::templates::render_php_pool("alice", "8.4").unwrap();
        let pool = format!(
            "{}php_admin_value[auto_prepend_file] = /var/lib/lpanel-agent/wordpress.php\n",
            account_php::config(&pool.contents).unwrap()
        );
        fs.write_atomic(
            account_php::pool_path("alice", "8.4"),
            pool.as_bytes(),
            0o644,
            agent_owner(),
        )
        .unwrap();
        let listener = UnixListener::bind(root.path().join("run/php/lp-alice.sock")).unwrap();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut received = vec![0; super::super::PHP_PROBE_REQUEST.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, super::super::PHP_PROBE_REQUEST);
            let body = b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nlpanel-ready";
            socket
                .write_all(&[1, 6, 0, 1, 0, body.len().try_into().unwrap(), 0, 0])
                .await
                .unwrap();
            socket.write_all(body).await.unwrap();
            socket
                .write_all(&[1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let active = format!(
            "Job=\nActiveState=active\nLoadState=loaded\nMainPID={}\nType=notify\nNotifyAccess=main\n",
            std::process::id()
        );
        let runner = FakeRunner::new(["", "", "", &active, &active, &active].map(|stdout| {
            Ok(Output {
                status: ExitStatus::from_raw(0),
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
            })
        }));
        let worker = Worker {
            unit,
            start: true,
            was_running: true,
            transient_stop: false,
            implicit_slice: false,
        };
        restore(
            &fs,
            &runner,
            &[worker],
            false,
            Instant::now() + Duration::from_secs(3),
            &mut RecoveryReport::default(),
        )
        .await
        .unwrap();
        peer.await.unwrap();
    }
}
