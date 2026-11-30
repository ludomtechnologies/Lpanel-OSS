use std::{collections::HashSet, fs, io, path::Path, sync::Arc};

use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{
    CommandRunner, ConfigError, FsRoot, Journal, JournalCommand, JournalService, RebuildRecovery,
    check_deadline, journal_error, persist, php_service_version,
    php_switch::{Listener, verify_php_listeners},
    run_before_deadline, validate_restored_service,
};

pub(crate) const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Progress {
    boot_id: String,
    units: Vec<UnitProgress>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum UnitProgress {
    Untouched,
    StopAttempted,
    StartAttempted,
    NeedsStart,
    Restored,
}

impl Progress {
    pub(super) fn new(fs: &FsRoot, units: usize) -> Result<Self, ConfigError> {
        Ok(Self {
            boot_id: boot_id(fs)?,
            units: vec![UnitProgress::Untouched; units],
        })
    }

    pub(super) fn is_valid(&self, units: usize) -> bool {
        self.units.len() == units && valid_boot_id(&self.boot_id)
    }
}

fn valid_boot_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn boot_id(fs: &FsRoot) -> Result<String, ConfigError> {
    let path = Path::new(BOOT_ID_PATH);
    let id = fs::read_to_string(fs.system_path(BOOT_ID_PATH))
        .map_err(|source| journal_error(path, source))?;
    let id = id.trim();
    if !valid_boot_id(id) {
        return Err(journal_error(
            path,
            io::Error::other("invalid kernel boot ID"),
        ));
    }
    Ok(id.to_owned())
}

pub(super) fn service_count(journal: &Journal) -> usize {
    journal
        .services
        .iter()
        .flatten()
        .take_while(|service| php_service_version(&service.unit).is_some())
        .count()
}

fn service(journal: &Journal, index: usize) -> &JournalService {
    &journal.services.as_deref().unwrap_or_default()[index]
}

pub(super) fn state(journal: &Journal, index: usize) -> UnitProgress {
    journal
        .rebuild_progress
        .as_ref()
        .map_or(UnitProgress::Untouched, |progress| progress.units[index])
}

async fn record(
    fs: &FsRoot,
    path: &Path,
    mut journal: Journal,
    index: usize,
    state: UnitProgress,
) -> Result<Journal, ConfigError> {
    set_state(path, &mut journal, index, state)?;
    persist(fs, path, journal).await
}

pub(super) fn set_state(
    path: &Path,
    journal: &mut Journal,
    index: usize,
    state: UnitProgress,
) -> Result<(), ConfigError> {
    let progress = journal
        .rebuild_progress
        .as_mut()
        .ok_or_else(|| journal_error(path, io::Error::other("missing rebuild service progress")))?;
    progress.units[index] = state;
    Ok(())
}

pub(super) fn prepare_recovery(
    fs: &FsRoot,
    journal: &mut Journal,
    attempted: Option<&[JournalCommand]>,
) -> Result<(), ConfigError> {
    if journal.reloads.is_empty() {
        return Ok(());
    }
    let boot = boot_id(fs)?;
    let legacy = journal.rebuild_progress.is_none();
    let boot_changed = journal
        .rebuild_progress
        .as_ref()
        .is_none_or(|progress| progress.boot_id != boot);
    if !boot_changed {
        return Ok(());
    }
    let mut progress = journal.rebuild_progress.take().unwrap_or_else(|| Progress {
        boot_id: String::new(),
        units: vec![UnitProgress::Untouched; journal.reloads.len()],
    });
    progress.boot_id = boot;
    let written: HashSet<_> = journal
        .written_backups()
        .iter()
        .map(|backup| backup.path())
        .collect();
    for (index, command) in journal.reloads.iter().enumerate() {
        if progress.units[index] != UnitProgress::Restored
            && match attempted {
                Some(commands) if legacy => commands
                    .iter()
                    .any(|command| command.affects_service(service(journal, index))),
                _ => command
                    .paths
                    .iter()
                    .flatten()
                    .any(|path| written.contains(path.as_path())),
            }
        {
            // A unit may have loaded candidate files during boot without an
            // apply command. Legacy journals cannot distinguish the boots.
            progress.units[index] = UnitProgress::StartAttempted;
        }
    }
    journal.rebuild_progress = Some(progress);
    Ok(())
}

pub(super) async fn check_uninstalled_version(
    runner: &dyn CommandRunner,
    version: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let service = JournalService {
        program: b"/usr/bin/systemctl".to_vec(),
        unit: format!("php{version}-fpm.service"),
        was_active: None,
        timeout: crate::site::php_command("show", version).timeout,
    };
    // Account sockets are shared across PHP versions. Check whether this
    // specific unit has a master or a pending job before removing its files.
    if service.php_master(runner, deadline).await?.is_some() {
        return Err(ConfigError::PhpUninstalledRunning(version.to_owned()));
    }
    Ok(())
}

pub(super) async fn apply(
    fs: &FsRoot,
    path: &Path,
    runner: &dyn CommandRunner,
    mut journal: Journal,
    deadline: Instant,
) -> Result<Journal, ConfigError> {
    // Every PHP version uses /run/php/lp-<user>.sock. Stop the old masters
    // before starting any replacements.
    let count = service_count(&journal);
    for index in 0..count {
        if service(&journal, index)
            .php_master(runner, deadline)
            .await?
            .is_some()
        {
            check_deadline(deadline)?;
            journal = record(fs, path, journal, index, UnitProgress::StopAttempted).await?;
            stop(runner, service(&journal, index), deadline).await?;
        }
    }
    for index in 0..count {
        let unit = service(&journal, index);
        let (live, removed) = pools(fs, unit, &journal.reloads[index])?;
        if unit.was_active == Some(true) || !live.is_empty() {
            check_deadline(deadline)?;
            journal = record(fs, path, journal, index, UnitProgress::StartAttempted).await?;
            let service = service(&journal, index);
            start(fs, runner, service, live, removed, deadline).await?;
        }
    }
    Ok(journal)
}

pub(super) async fn restore(
    runner: &dyn CommandRunner,
    journal: &mut Arc<Journal>,
    failures: &[ConfigError],
    recovery: &mut RebuildRecovery<'_>,
) {
    let fs = recovery.fs;
    let count = service_count(journal);
    let errors_before_stops = recovery.errors.len();
    for index in 0..count {
        let progress = state(journal, index);
        if !matches!(
            progress,
            UnitProgress::StopAttempted | UnitProgress::StartAttempted
        ) {
            continue;
        }
        let service = service(journal, index);
        let result = async {
            let active = service
                .settle_for_restore(|deadline| service.php_master(runner, deadline))
                .await?
                .is_some();
            let was_active = service.was_active == Some(true);
            if active && was_active && progress == UnitProgress::StopAttempted {
                // Apply never tried to start the candidate. Keep the original
                // master if it survived the stop.
                return Ok(UnitProgress::Restored);
            }
            if active {
                stop(runner, service, Instant::now() + service.timeout).await?;
            }
            Ok::<_, ConfigError>(if was_active {
                UnitProgress::NeedsStart
            } else {
                UnitProgress::Restored
            })
        }
        .await;
        match result {
            Ok(UnitProgress::Restored)
                if !journal.can_reload(&journal.reloads[index], failures) =>
            {
                // Boot can still load candidate files until disk rollback succeeds.
            }
            Ok(progress) => recovery.checkpoint(journal, index, progress).await,
            Err(error) => recovery.failed(&service.unit, error),
        }
    }
    let check_socket_availability = recovery.errors.len() != errors_before_stops;
    for index in 0..count {
        let service = service(journal, index);
        let command = &journal.reloads[index];
        if state(journal, index) != UnitProgress::NeedsStart
            || !journal.can_reload(command, failures)
        {
            continue;
        }
        let result = async {
            validate_restored_service(fs, runner, journal, service).await?;
            let (live, removed) = pools(fs, service, command)?;
            let master = service
                .settle_for_restore(|deadline| service.php_master(runner, deadline))
                .await?;
            let deadline = Instant::now() + service.timeout;
            if let Some(pid) = master {
                // A prior rollback may have started the restored master just
                // before it was interrupted. Verify the serving pools in place.
                return verify_pools(fs, pid, live, removed, deadline).await;
            }
            if check_socket_availability {
                verify_php_listeners(
                    fs,
                    live.iter()
                        .map(|user| (user.as_str(), Listener::AvailableTo(None))),
                    deadline,
                )
                .await?;
            }
            start(fs, runner, service, live, removed, deadline).await
        }
        .await;
        match result {
            Ok(()) => {
                recovery
                    .checkpoint(journal, index, UnitProgress::Restored)
                    .await
            }
            Err(error) => recovery.failed(&service.unit, error),
        }
    }
}

fn pools(
    fs: &FsRoot,
    service: &JournalService,
    command: &JournalCommand,
) -> Result<(Vec<String>, Vec<String>), ConfigError> {
    let mut live = Vec::new();
    let mut removed = Vec::new();
    for (path, user) in command.php_pools(service) {
        match fs.path_exists(path) {
            Ok(true) => live.push(user.to_owned()),
            Ok(false) => removed.push(user.to_owned()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => removed.push(user.to_owned()),
            Err(source) => {
                return Err(ConfigError::File {
                    action: "check rebuilt PHP-FPM pool",
                    path: path.to_owned(),
                    source,
                });
            }
        }
    }
    Ok((live, removed))
}

async fn stop(
    runner: &dyn CommandRunner,
    service: &JournalService,
    deadline: Instant,
) -> Result<(), ConfigError> {
    run_before_deadline(runner, &service.command("stop"), "service apply", deadline).await?;
    if service.php_master(runner, deadline).await?.is_some() {
        return Err(ConfigError::ServiceUnsettled(service.unit.clone()));
    }
    Ok(())
}

async fn start(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    service: &JournalService,
    live: Vec<String>,
    removed: Vec<String>,
    deadline: Instant,
) -> Result<(), ConfigError> {
    run_before_deadline(runner, &service.command("start"), "service apply", deadline).await?;
    let pid = service
        .php_master(runner, deadline)
        .await?
        .ok_or_else(|| ConfigError::ServiceInactive(service.unit.clone()))?;
    verify_pools(fs, pid, live, removed, deadline).await
}

async fn verify_pools(
    fs: &FsRoot,
    pid: i32,
    live: Vec<String>,
    removed: Vec<String>,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let listeners = live
        .iter()
        .map(|user| (user.as_str(), Listener::ServingFrom(pid)))
        .chain(
            removed
                .iter()
                .map(|user| (user.as_str(), Listener::ReleasedBy(pid))),
        );
    verify_php_listeners(fs, listeners, deadline).await
}
