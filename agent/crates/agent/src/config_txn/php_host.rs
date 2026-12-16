use std::future::Future;

use lpanel_proto::{ErrorCode, ResponseError};

use super::*;
use crate::{
    account::config_error,
    php_versions::{DEFAULT_PATH, PREFERENCES_PATH, PhpHost, Snapshot},
    site::agent_owner,
    templates::pool_directory,
};

const RECOVERY_SERVICE: &str = "PHP host transaction";
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(90);

pub(crate) struct Transaction<'a> {
    fs: &'a FsRoot,
    journal: Arc<Journal>,
    deadline: Instant,
}

impl Transaction<'_> {
    pub(crate) fn snapshot(&self) -> Option<&Snapshot> {
        self.journal.php_host.as_deref()
    }

    pub(crate) fn write_default(&self, version: &str) -> Result<(), ResponseError> {
        check_deadline(self.deadline).map_err(config_error)?;
        let backup = self.backup(Path::new(DEFAULT_PATH))?;
        self.fs
            .write_backed_up(
                backup,
                format!("{version}\n").as_bytes(),
                0o600,
                agent_owner(),
            )
            .map_err(|source| {
                config_error(file_error(backup.path(), "write PHP default", source))
            })?;
        if crate::php_versions::configured_default(self.fs)?.as_deref() != Some(version) {
            return Err(ResponseError::new(
                ErrorCode::CommandFailed,
                "Verify the saved PHP default failed.",
            ));
        }
        Ok(())
    }

    pub(crate) fn write_preferences(&self, contents: &str) -> Result<(), ResponseError> {
        check_deadline(self.deadline).map_err(config_error)?;
        let path = Path::new(PREFERENCES_PATH);
        let backup = self.backup(path)?;
        self.fs
            .write_backed_up(backup, contents.as_bytes(), 0o644, agent_owner())
            .map_err(|error| {
                config_error(file_error(
                    path,
                    "write approved PHP repository pins",
                    error,
                ))
            })?;
        let saved = crate::php_versions::read_file(self.fs, PREFERENCES_PATH, 32768)?;
        if saved.as_deref() != Some(contents.as_bytes()) {
            return Err(ResponseError::new(
                ErrorCode::CommandFailed,
                "Verify the approved PHP repository pins failed.",
            ));
        }
        Ok(())
    }

    pub(crate) async fn apply_stop_policy(
        &self,
        runner: &dyn CommandRunner,
        version: &str,
    ) -> Result<(), ResponseError> {
        let backup = self.backup(&super::php_unit::stop_policy_path(version))?;
        super::php_unit::apply_journaled_stop_policy(
            self.fs,
            runner,
            backup,
            version,
            self.deadline,
        )
        .await
        .map_err(config_error)
    }

    fn backup(&self, path: &Path) -> Result<&Backup, ResponseError> {
        self.journal
            .backups
            .iter()
            .find(|backup| backup.path() == path)
            .ok_or_else(|| {
                config_error(file_error(
                    path,
                    "locate PHP backup",
                    io::Error::other("missing snapshot"),
                ))
            })
    }
}

pub(crate) async fn apply<'a, F, Fut>(
    _guard: &ConfigGuard,
    host: &PhpHost<'a>,
    health: &RecoveryHealth,
    snapshot: Snapshot,
    deadline: Instant,
    mutate: F,
) -> Result<(), ResponseError>
where
    F: FnOnce(Transaction<'a>) -> Fut,
    Fut: Future<Output = Result<(), ResponseError>>,
{
    let fs = host.fs.clone();
    let (path, journal) = spawn_blocking(move || begin(&fs, snapshot, deadline))
        .await
        .map_err(|error| config_error(error.into()))?
        .map_err(config_error)?;
    let journal = Arc::new(journal);
    let result = mutate(Transaction {
        fs: host.fs,
        journal: journal.clone(),
        deadline,
    })
    .await;
    let cause = match result {
        Ok(()) => match commit(host.fs, &path, &journal, deadline) {
            Ok(()) => return Ok(()),
            Err(error) => config_error(error),
        },
        Err(error) => error,
    };

    let library_changes = journal
        .php_host
        .as_ref()
        .is_some_and(|snapshot| snapshot.changes_library_pins());
    let mut delay = Duration::from_millis(100);
    for attempt in 0..3 {
        let mut report = RecoveryReport::default();
        match recover(host.fs, host.runner, &path, &journal, &mut report).await {
            Ok(()) => {
                return Err(if library_changes {
                    ResponseError::new(
                        ErrorCode::CommandFailed,
                        format!(
                            "{} The PHP installation and pin changes were rolled back. Any system libraries already upgraded or installed were kept. LUDOM PANEL did not restart nginx.",
                            cause.message
                        ),
                    )
                } else if matches!(cause.code, ErrorCode::Internal) {
                    ResponseError::new(
                        ErrorCode::CommandFailed,
                        format!(
                            "PHP change failed (previous state restored). {}",
                            cause.message
                        ),
                    )
                } else {
                    cause
                });
            }
            Err(error) if attempt == 2 => {
                health.record(report).await;
                health.0.retry.notify_one();
                let failure = config_error(error);
                return Err(if library_changes {
                    ResponseError::new(
                        ErrorCode::CommandFailed,
                        format!(
                            "{} PHP rollback is pending. Applied system library changes may remain. {}",
                            cause.message, failure.message
                        ),
                    )
                } else {
                    failure
                });
            }
            Err(_) => {
                sleep(delay).await;
                delay *= 2;
            }
        }
    }
    unreachable!()
}

fn begin(
    fs: &FsRoot,
    snapshot: Snapshot,
    deadline: Instant,
) -> Result<(PathBuf, Journal), ConfigError> {
    let paths = config_paths(fs, &snapshot)?;
    let files = paths
        .into_iter()
        .map(|path| StagedFile {
            path,
            content: None,
        })
        .collect::<Vec<_>>();
    let mut journal = plan_journal(
        fs,
        &files,
        &[],
        &[],
        JournalEffects {
            login_expiry: None,
            account_deletion: None,
            phpmyadmin: None,
            rebuild: false,
            queue_workers: Vec::new(),
            php_host: Some(snapshot),
        },
        deadline,
    )?;
    let directory = Path::new(JOURNAL_DIR);
    let path = fs
        .create_journal(&journal.encode(fs, directory)?, false)
        .map_err(|source| journal_error(directory, source))?;

    for backup in &journal.backups {
        check_deadline(deadline)?;
        fs.copy_php_host_backup(backup)
            .map_err(|source| file_error(backup.path(), "back up PHP configuration", source))?;
    }
    check_deadline(deadline)?;
    journal.backups_ready = true;
    journal.phase = Phase::RollingBack;
    journal.store(fs, &path)?;
    Ok((path, journal))
}

fn commit(
    fs: &FsRoot,
    path: &Path,
    journal: &Journal,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let guard = path.with_extension(COMMIT_GUARD_EXTENSION);
    let result = commit_guarded(
        deadline,
        || journal.store(fs, &guard),
        || {
            remove_journal(fs, path)?;
            remove_journal(fs, &guard)
        },
    );
    if let Err(error) = result {
        // Unlink can succeed before directory sync fails. Re-arm the primary
        // record while any surviving commit guard still contains the snapshot.
        if let Err(rearm) = journal.store(fs, path) {
            tracing::error!(%rearm, "could not re-arm PHP recovery journal");
        }
        return Err(error);
    }
    if let Err(error) = journal.discard_snapshots(fs) {
        tracing::warn!(%error, "could not discard committed PHP snapshots");
    }
    Ok(())
}

pub(super) async fn recover(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    path: &Path,
    journal: &Journal,
    report: &mut RecoveryReport,
) -> Result<(), ConfigError> {
    let host = PhpHost {
        fs,
        runner,
        package_unit: journal
            .php_host
            .as_ref()
            .and_then(|snapshot| snapshot.package_unit()),
        apt_options: &[],
    };
    let result = recover_snapshot(&host, path, journal).await;
    if let Err(error) = result {
        record_service_error(report, RECOVERY_SERVICE, error);
        return Err(ConfigError::ServiceRecoveryPending(path.to_owned()));
    }
    Ok(())
}

async fn recover_snapshot(
    host: &PhpHost<'_>,
    path: &Path,
    journal: &Journal,
) -> Result<(), String> {
    let fs = host.fs;
    let recovery_error = |error: ConfigError| error.to_string();
    if journal.phase == Phase::Staged {
        journal.discard_snapshots(fs).map_err(recovery_error)?;
        return remove_rollback_journal(fs, path).map_err(recovery_error);
    }
    // Recreate the primary record before restoring from an orphan commit guard.
    let active = path.with_extension("json");
    journal.store(fs, &active).map_err(recovery_error)?;
    let snapshot = journal
        .php_host
        .as_ref()
        .ok_or("missing PHP host snapshot")?;
    let deadline = Instant::now() + RECOVERY_TIMEOUT;
    let packages = snapshot.restore_packages(host, deadline).await;
    // A package or systemd failure need not delay restoring the local files.
    restore_files(fs, journal, snapshot).map_err(recovery_error)?;
    packages.map_err(|error| error.message)?;
    if snapshot.touches_fpm {
        super::php_unit::reload(host.runner, deadline)
            .await
            .map_err(recovery_error)?;
    }
    snapshot
        .restore_unit(host, deadline)
        .await
        .map_err(|error| error.message)?;
    snapshot
        .verify(host, deadline)
        .await
        .map_err(|error| error.message)?;
    verify_files(fs, journal, snapshot).map_err(recovery_error)?;
    if let Err(error) = remove_rollback_journal(fs, &active) {
        if let Err(rearm) = journal.store(fs, &active) {
            tracing::error!(%rearm, "could not retain PHP recovery journal");
        }
        return Err(recovery_error(error));
    }
    if let Err(error) = journal.discard_snapshots(fs) {
        tracing::warn!(%error, "could not discard restored PHP snapshots");
    }
    Ok(())
}

fn restore_files(fs: &FsRoot, journal: &Journal, snapshot: &Snapshot) -> Result<(), ConfigError> {
    for backup in &journal.backups {
        fs.restore_php_host_backup(backup)
            .map_err(|source| file_error(backup.path(), "restore PHP configuration", source))?;
    }
    if snapshot.touches_fpm {
        for path in pool_paths(fs, snapshot.version())? {
            if !journal.backups.iter().any(|backup| backup.path() == path) {
                fs.remove_file(&path)
                    .map_err(|source| file_error(&path, "remove new PHP pool", source))?;
            }
        }
    }
    Ok(())
}

fn verify_files(fs: &FsRoot, journal: &Journal, snapshot: &Snapshot) -> Result<(), ConfigError> {
    for backup in &journal.backups {
        fs.verify_php_host_backup(backup).map_err(|source| {
            file_error(backup.path(), "verify restored PHP configuration", source)
        })?;
    }
    if snapshot.touches_fpm
        && let Some(path) = pool_paths(fs, snapshot.version())?
            .into_iter()
            .find(|path| !journal.backups.iter().any(|backup| backup.path() == path))
    {
        return Err(file_error(
            &path,
            "verify restored PHP pools",
            io::Error::other("unexpected pool after rollback"),
        ));
    }
    Ok(())
}

fn fixed_paths(snapshot: &Snapshot) -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::from(DEFAULT_PATH)];
    if snapshot.changes_library_pins() {
        paths.push(PathBuf::from(PREFERENCES_PATH));
    }
    if snapshot.touches_fpm {
        let fpm = pool_directory(snapshot.version());
        paths.extend([
            super::php_unit::stop_policy_path(snapshot.version()),
            fpm.with_file_name("php-fpm.conf"),
            fpm.with_file_name("php.ini"),
            fpm.join("www.conf"),
        ]);
    }
    paths
}

fn is_pool_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("conf" | "off")
    )
}

fn pool_paths(fs: &FsRoot, version: &str) -> Result<Vec<PathBuf>, ConfigError> {
    let pool = pool_directory(version);
    match fs.protected_names(&pool) {
        Ok(names) => Ok(names
            .into_iter()
            .map(|name| pool.join(name))
            .filter(|path| is_pool_file(path))
            .collect()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(file_error(&pool, "list PHP pools", source)),
    }
}

fn config_paths(fs: &FsRoot, snapshot: &Snapshot) -> Result<Vec<PathBuf>, ConfigError> {
    let mut paths = fixed_paths(snapshot);
    if snapshot.touches_fpm {
        paths.extend(
            pool_paths(fs, snapshot.version())?
                .into_iter()
                .filter(|path| path.file_name().is_some_and(|name| name != "www.conf")),
        );
    }
    Ok(paths)
}

pub(super) fn validate_journal(
    journal: &Journal,
    fs: &FsRoot,
    snapshot: &Snapshot,
) -> io::Result<()> {
    snapshot.validate()?;
    let fixed = fixed_paths(snapshot);
    if journal.version != JOURNAL_VERSION
        || !matches!(journal.phase, Phase::Staged | Phase::RollingBack)
        || journal.backups_ready == (journal.phase == Phase::Staged)
        || journal.backups.len() < fixed.len()
        || !journal.reloads.is_empty()
        || journal.reloads_started != Some(0)
        || journal
            .validators
            .as_ref()
            .is_none_or(|commands| !commands.is_empty())
        || journal
            .services
            .as_ref()
            .is_none_or(|services| !services.is_empty())
    {
        return Err(io::Error::other(
            "invalid PHP host journal phase or configuration",
        ));
    }
    let mut seen = HashSet::new();
    for (index, backup) in journal.backups.iter().enumerate() {
        let path = backup.path();
        fs.validate_backup(backup)?;
        if backup.symlink().is_some()
            || !seen.insert(path)
            || match fixed.get(index) {
                Some(expected) => path != expected,
                None => {
                    !snapshot.touches_fpm
                        || path.parent() != Some(pool_directory(snapshot.version()).as_path())
                        || !is_pool_file(path)
                }
            }
        {
            return Err(io::Error::other("invalid PHP host backup path"));
        }
    }
    Ok(())
}

fn file_error(path: &Path, action: &'static str, source: io::Error) -> ConfigError {
    ConfigError::File {
        action,
        path: path.to_owned(),
        source,
    }
}
