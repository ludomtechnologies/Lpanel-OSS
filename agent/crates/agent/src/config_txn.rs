use std::{
    ffi::OsString,
    io,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    process::Output,
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{
    sync::Mutex,
    task::{JoinError, spawn_blocking},
    time::{Instant, timeout_at},
};

use crate::{
    command::{Command, CommandRunner},
    fs_root::{
        Backup, COMMIT_GUARD_EXTENSION, FsRoot, JOURNAL_DIR, MAX_JOURNAL_BYTES, Owner,
        RESTART_GUARD_EXTENSION, file_path,
    },
};

const JOURNAL_VERSION: u32 = 3;

/// File recovery succeeded; these service errors require operator attention but
/// must not keep the privileged socket unavailable.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RecoveryReport {
    pub service_errors: Vec<ServiceRecoveryError>,
}

#[derive(Clone, Default)]
pub struct RecoveryHealth(Arc<Mutex<RecoveryReport>>);

impl RecoveryHealth {
    pub fn new(report: RecoveryReport) -> Self {
        Self(Arc::new(Mutex::new(report)))
    }

    pub(crate) async fn report(&self) -> RecoveryReport {
        self.0.lock().await.clone()
    }

    async fn record(&self, report: RecoveryReport) {
        let mut current = self.0.lock().await;
        for error in report.service_errors {
            current
                .service_errors
                .retain(|old| old.service != error.service);
            current.service_errors.push(error);
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ServiceRecoveryError {
    pub service: String,
    pub message: String,
}

// The agent can receive several requests concurrently. Keep each snapshot,
// config test, reload and rollback isolated from other config transactions.
pub(crate) static CONFIG_LOCK: Mutex<()> = Mutex::const_new(());

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("panel activation holds the configuration lock")]
    ActivationInProgress,
    #[error(
        "service restart outcome is uncertain at {0:?}; confirm the unit has finished restarting before clearing the guard"
    )]
    RestartPending(PathBuf),
    #[error("config transaction requires a {0} command")]
    MissingCommand(&'static str),
    #[error("request timed out")]
    TimedOut,
    #[error("{action} {path:?}: {source}")]
    File {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("{phase} command {program:?}: {source}")]
    Command {
        phase: &'static str,
        program: OsString,
        source: io::Error,
    },
    #[error("{phase} command {program:?} failed with {}", .output.status)]
    CommandExit {
        phase: &'static str,
        program: OsString,
        output: Output,
    },
    #[error("config transaction worker failed: {0}")]
    Worker(#[from] JoinError),
    #[error("transaction journal {path:?}: {source}")]
    Journal { path: PathBuf, source: io::Error },
    #[error("{cause}; rollback failed ({} errors)", .failures.len())]
    Rollback {
        #[source]
        cause: Box<ConfigError>,
        failures: Vec<ConfigError>,
    },
}

struct StagedFile {
    path: PathBuf,
    bytes: Vec<u8>,
    mode: u32,
    owner: Owner,
}

impl StagedFile {
    fn write(&self, fs: &FsRoot, backup: &Backup) -> io::Result<()> {
        fs.write_backed_up(backup, &self.bytes, self.mode, self.owner)
    }
}

#[derive(Clone)]
struct Reload {
    command: Command,
    paths: Option<Vec<PathBuf>>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Staged,
    Applied,
    Committed,
    RollingBack,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalCommand {
    program: Vec<u8>,
    args: Vec<Vec<u8>>,
    timeout: Duration,
    paths: Option<Vec<PathBuf>>,
}

impl JournalCommand {
    fn from_command(command: &Command) -> Self {
        Self::from_reload(&Reload {
            command: command.clone(),
            paths: None,
        })
    }

    fn from_reload(reload: &Reload) -> Self {
        Self {
            program: reload.command.program.as_bytes().to_vec(),
            args: reload
                .command
                .args
                .iter()
                .map(|arg| arg.as_bytes().to_vec())
                .collect(),
            timeout: reload.command.timeout,
            paths: reload.paths.clone(),
        }
    }

    fn command(&self) -> Command {
        Command::new(OsString::from_vec(self.program.clone()), self.timeout)
            .args(self.args.iter().cloned().map(OsString::from_vec))
    }

    fn systemctl_args(&self) -> Option<&[Vec<u8>]> {
        let program = std::ffi::OsStr::from_bytes(&self.program);
        (Path::new(program).file_name() == Some(std::ffi::OsStr::new("systemctl")))
            .then_some(&self.args)
    }

    fn can_reload(&self, failures: &[ConfigError]) -> bool {
        failures.iter().all(|failure| match (&self.paths, failure) {
            (Some(paths), ConfigError::File { path, .. }) => !paths.contains(path),
            _ => false,
        })
    }

    fn may_start(&self, service: &JournalService) -> bool {
        self.program == service.program
            && self
                .systemctl_args()
                .and_then(|args| args.split_first())
                .is_some_and(|(op, units)| {
                    op != b"reload" && units.iter().any(|unit| unit == service.unit.as_bytes())
                })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalService {
    program: Vec<u8>,
    unit: String,
    was_active: Option<bool>,
    timeout: Duration,
}

impl JournalService {
    fn command(&self, operation: &str) -> Command {
        Command::new(OsString::from_vec(self.program.clone()), self.timeout)
            .args([operation, self.unit.as_str()])
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    phase: Phase,
    // Live writes cannot begin until every snapshot is fsynced and this flag
    // has itself been durably stored. A crash during backup needs no restore.
    backups_ready: bool,
    backups: Vec<Backup>,
    reloads: Vec<JournalCommand>,
    // Persist the prefix that may have started before invoking each reload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reloads_started: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    validators: Option<Vec<JournalCommand>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    services: Option<Vec<JournalService>>,
}

impl Journal {
    fn encode(&self, fs: &FsRoot, path: &Path) -> Result<Vec<u8>, ConfigError> {
        let result = (|| {
            self.validate(fs)?;
            let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
            if bytes.len() > MAX_JOURNAL_BYTES {
                return Err(io::Error::other("transaction journal exceeds size limit"));
            }
            Ok(bytes)
        })();
        result.map_err(|source| journal_error(path, source))
    }

    fn store(&self, fs: &FsRoot, path: &Path) -> Result<(), ConfigError> {
        fs.store_journal(path, &self.encode(fs, path)?)
            .map_err(|source| journal_error(path, source))
    }

    fn load(fs: &FsRoot, path: &Path) -> Result<Self, ConfigError> {
        let result = (|| {
            if path.parent() != Some(Path::new(JOURNAL_DIR)) || file_path(path)? != path {
                return Err(io::Error::other("invalid journal location"));
            }
            let journal: Self =
                serde_json::from_slice(&fs.read_journal(path)?).map_err(io::Error::other)?;
            journal.validate(fs)?;
            Ok(journal)
        })();
        result.map_err(|source| journal_error(path, source))
    }

    fn started(&self) -> usize {
        // Version 1 recorded no reload progress after writing the files.
        self.reloads_started.unwrap_or(match self.phase {
            Phase::Staged => 0,
            _ => self.reloads.len(),
        })
    }

    fn validate(&self, fs: &FsRoot) -> io::Result<()> {
        let valid_version = match self.version {
            1 => {
                self.reloads_started.is_none()
                    && self.phase != Phase::RollingBack
                    && self.validators.is_none()
                    && self.services.is_none()
            }
            2 => {
                self.reloads_started.is_some()
                    && self.validators.is_none()
                    && self.services.is_none()
            }
            JOURNAL_VERSION => {
                self.reloads_started.is_some()
                    && self.validators.is_some()
                    && self.services.is_some()
            }
            _ => false,
        };
        let started = self.started();
        if !valid_version
            || (self.phase != Phase::Staged && !self.backups_ready)
            || (self.phase == Phase::Staged && started != 0)
            || (matches!(self.phase, Phase::Committed | Phase::RollingBack)
                && started != self.reloads.len())
            || self.reloads.is_empty()
            || started > self.reloads.len()
        {
            return Err(io::Error::other("invalid journal version or phase"));
        }
        let mut paths = std::collections::HashSet::new();
        for backup in &self.backups {
            let target = backup.path();
            if target.starts_with(JOURNAL_DIR)
                || target.starts_with("/var/lib/lpanel/backups")
                || !paths.insert(target)
            {
                return Err(io::Error::other("invalid or repeated journal target"));
            }
            fs.validate_backup(backup)?;
        }
        for reload in &self.reloads {
            if reload.program.is_empty()
                || reload.program.contains(&0)
                || reload.args.iter().any(|arg| arg.contains(&0))
                || reload.timeout.is_zero()
                || reload.paths.as_ref().is_some_and(|deps| {
                    deps.is_empty() || deps.iter().any(|path| !paths.contains(path.as_path()))
                })
            {
                return Err(io::Error::other("invalid journal reload command"));
            }
        }
        for validator in self.validators.iter().flatten() {
            if validator.program.is_empty()
                || validator.program.contains(&0)
                || validator.args.iter().any(|arg| arg.contains(&0))
                || validator.timeout.is_zero()
                || validator.paths.is_some()
            {
                return Err(io::Error::other("invalid journal validator"));
            }
        }
        let expected = services_for(&self.reloads)?;
        if let Some(services) = &self.services {
            if services.len() != expected.len()
                || services.iter().zip(&expected).any(|(actual, expected)| {
                    actual.program != expected.program
                        || actual.unit != expected.unit
                        || actual.timeout != expected.timeout
                        || actual.was_active.is_none()
                })
            {
                return Err(io::Error::other("invalid journal service state"));
            }
            if self.backups_ready && self.validators.as_ref().is_none_or(Vec::is_empty) {
                return Err(io::Error::other("missing journal validators"));
            }
        }
        Ok(())
    }
}

pub struct ConfigTxn {
    fs: FsRoot,
    files: Vec<StagedFile>,
    tests: Vec<Command>,
    reloads: Vec<Reload>,
}

impl ConfigTxn {
    pub fn new(fs: FsRoot) -> Self {
        Self {
            fs,
            files: Vec::new(),
            tests: Vec::new(),
            reloads: Vec::new(),
        }
    }

    pub fn stage(
        &mut self,
        path: impl AsRef<Path>,
        bytes: impl Into<Vec<u8>>,
        mode: u32,
        owner: Owner,
    ) -> io::Result<()> {
        let path = file_path(path.as_ref())?;
        if self.files.iter().any(|file| file.path == path) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "file is already staged",
            ));
        }
        self.files.push(StagedFile {
            path,
            bytes: bytes.into(),
            mode,
            owner,
        });
        Ok(())
    }

    pub fn test(&mut self, command: Command) {
        self.tests.push(command);
    }

    /// Register a reload that depends on the entire staged configuration.
    pub fn reload(&mut self, command: Command) {
        self.reloads.push(Reload {
            command,
            paths: None,
        });
    }

    /// Register a reload with every staged file the service uses, including shared files.
    /// Stage those files before registering the reload. Use `reload` for unknown dependencies.
    pub fn reload_for(
        &mut self,
        command: Command,
        paths: impl IntoIterator<Item = impl AsRef<Path>>,
    ) -> io::Result<()> {
        let paths = paths
            .into_iter()
            .map(|path| file_path(path.as_ref()))
            .collect::<io::Result<Vec<_>>>()?;
        if paths.is_empty()
            || !paths
                .iter()
                .all(|path| self.files.iter().any(|f| f.path == *path))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reload dependencies must identify staged files",
            ));
        }
        self.reloads.push(Reload {
            command,
            paths: Some(paths),
        });
        Ok(())
    }

    /// Apply within the request deadline, allowing rollback to finish after it.
    pub async fn apply(
        self,
        runner: Arc<dyn CommandRunner>,
        deadline: Instant,
        health: RecoveryHealth,
    ) -> Result<(), ConfigError> {
        if self.tests.is_empty() {
            return Err(ConfigError::MissingCommand("config test"));
        }
        if self.reloads.is_empty() {
            return Err(ConfigError::MissingCommand("reload"));
        }

        // Expired or cancelled waiters must never acquire the lock and write later.
        let lock = timeout_at(deadline, CONFIG_LOCK.lock())
            .await
            .map_err(|_| ConfigError::TimedOut)?;
        check_deadline(deadline)?;
        // Once writes can start, keep the lock through rollback even if the
        // caller disconnects. The worker enforces the deadline itself.
        tokio::spawn(async move {
            let _lock = lock;
            self.apply_inner(runner.as_ref(), deadline, &health, remove_journal)
                .await
        })
        .await?
    }

    async fn apply_inner(
        self,
        runner: &dyn CommandRunner,
        deadline: Instant,
        health: &RecoveryHealth,
        finish_commit: impl FnOnce(&FsRoot, &Path) -> Result<(), ConfigError> + Send + 'static,
    ) -> Result<(), ConfigError> {
        let Self {
            fs,
            files,
            tests,
            reloads,
        } = self;
        // A previous failed rollback must be repaired before a later transaction
        // is allowed to modify anything in this process.
        let mut report = RecoveryReport::default();
        let _activation_lock = lock_configuration(&fs).await?;
        let recovered = recover_inner(&fs, runner, &mut report).await;
        if let Err(error) = &recovered {
            report.service_errors.push(ServiceRecoveryError {
                service: "lpanel-agent".to_owned(),
                message: error.to_string(),
            });
        }
        health.record(report).await;
        recovered?;
        check_deadline(deadline)?;
        let prepare_fs = fs.clone();
        let prepare_reloads = reloads.clone();
        let prepare_tests = tests.clone();
        let (mut journal, files) = spawn_blocking(move || {
            plan_journal(
                &prepare_fs,
                &files,
                &prepare_reloads,
                &prepare_tests,
                deadline,
            )
            .map(|journal| (journal, files))
        })
        .await??;
        for service in journal.services.iter_mut().flatten() {
            service.was_active =
                Some(service_is_active(runner, service, deadline, "stage service state").await?);
        }
        check_deadline(deadline)?;
        // Publish only a complete staging snapshot, before copying or writing
        // any live files. Probe failures leave no ambiguous journal behind.
        let publish_fs = fs.clone();
        let (path, journal) = spawn_blocking(move || {
            let bytes = journal.encode(&publish_fs, Path::new(JOURNAL_DIR))?;
            let path = publish_fs
                .create_journal(&bytes)
                .map_err(|source| journal_error(Path::new(JOURNAL_DIR), source))?;
            Ok::<_, ConfigError>((path, journal))
        })
        .await??;
        let install_fs = fs.clone();
        let install_path = path.clone();
        let result = async {
            let mut journal = spawn_blocking(move || {
                install(
                    &install_fs,
                    &install_path,
                    journal,
                    files,
                    deadline,
                    FsRoot::copy_backup,
                    StagedFile::write,
                )
            })
            .await??;
            for command in &tests {
                run_before_deadline(runner, command, "config test", deadline).await?;
            }
            for (index, reload) in reloads.iter().enumerate() {
                check_deadline(deadline)?;
                journal.reloads_started = Some(index + 1);
                // Wait for the journal write even when the deadline expires.
                // Rollback must observe the final on-disk state of every write.
                journal = persist(&fs, &path, journal).await?;
                run_before_deadline(runner, &reload.command, "reload", deadline).await?;
            }
            check_deadline(deadline)?;
            Ok::<_, ConfigError>(journal)
        }
        .await;
        let journal = match result {
            Ok(journal) => journal,
            Err(cause) => {
                return Err(with_rollback(
                    cause,
                    rollback(&fs, &path, runner, health).await,
                ));
            }
        };

        // Keep a durable copy until the active journal's unlink is confirmed.
        // If unlink succeeded but its sync failed, the guard prevents startup
        // from ignoring the transaction even if we cannot rearm or restore it.
        let commit_fs = fs.clone();
        let commit_path = path.clone();
        let guard_path = path.with_extension(COMMIT_GUARD_EXTENSION);
        let commit_guard_path = guard_path.clone();
        let result = spawn_blocking(move || {
            let result = journal
                .store(&commit_fs, &commit_guard_path)
                .and_then(|()| finish_commit(&commit_fs, &commit_path));
            (journal, result)
        })
        .await;
        let (journal, cause) = match result {
            Ok((_, Ok(()))) => {
                if let Err(error) = cleanup_recovered_journal(&fs, &guard_path).await {
                    let mut report = RecoveryReport::default();
                    record_service_error(&mut report, "lpanel-agent", error.to_string());
                    health.record(report).await;
                }
                return Ok(());
            }
            Ok((journal, Err(error))) => (journal, error),
            Err(error) => {
                return Err(with_rollback(
                    error.into(),
                    rollback(&fs, &path, runner, health).await,
                ));
            }
        };
        // Unlink may have succeeded before the directory sync failed. Put the
        // rollback record back before restoring, and use the in-memory copy
        // to restore even if the journal directory has become unwritable.
        let journal_fs = fs.clone();
        let journal_path = path.clone();
        let (journal, rearm) = spawn_blocking(move || {
            let result = journal.store(&journal_fs, &journal_path);
            (journal, result)
        })
        .await?;
        let mut failures = rollback_loaded(&fs, &path, runner, journal, health).await;
        if let Err(error) = rearm {
            failures.push(error);
        }
        Err(with_rollback(cause, failures))
    }
}

fn check_deadline(deadline: Instant) -> Result<(), ConfigError> {
    if Instant::now() >= deadline {
        return Err(ConfigError::TimedOut);
    }
    Ok(())
}

fn plan_journal(
    fs: &FsRoot,
    files: &[StagedFile],
    reloads: &[Reload],
    validators: &[Command],
    deadline: Instant,
) -> Result<Journal, ConfigError> {
    let mut backups = Vec::new();
    for file in files {
        check_deadline(deadline)?;
        if file.path.starts_with(JOURNAL_DIR) || file.path.starts_with("/var/lib/lpanel/backups") {
            return Err(journal_error(
                &file.path,
                io::Error::other("cannot stage agent recovery data"),
            ));
        }
        backups.push(
            fs.plan_backup(&file.path)
                .map_err(|source| ConfigError::File {
                    action: "plan backup",
                    path: file.path.clone(),
                    source,
                })?,
        );
    }
    check_deadline(deadline)?;
    let directory = Path::new(JOURNAL_DIR);
    let commands: Vec<_> = reloads.iter().map(JournalCommand::from_reload).collect();
    let mut services =
        services_for(&commands).map_err(|source| journal_error(directory, source))?;
    for service in &mut services {
        service.was_active = Some(false);
    }
    let mut journal = Journal {
        version: JOURNAL_VERSION,
        phase: Phase::RollingBack,
        backups_ready: true,
        backups,
        reloads: commands,
        reloads_started: Some(reloads.len()),
        validators: Some(
            validators
                .iter()
                .map(JournalCommand::from_command)
                .collect(),
        ),
        services: Some(services),
    };
    // Check the largest possible updated record as well as the initial record.
    journal.encode(fs, directory)?;
    journal.phase = Phase::Staged;
    journal.backups_ready = false;
    journal.reloads_started = Some(0);
    for service in journal.services.iter_mut().flatten() {
        service.was_active = None;
    }
    Ok(journal)
}

fn install(
    fs: &FsRoot,
    path: &Path,
    mut journal: Journal,
    files: Vec<StagedFile>,
    deadline: Instant,
    backup: impl Fn(&FsRoot, &Backup) -> io::Result<()>,
    write: impl Fn(&StagedFile, &FsRoot, &Backup) -> io::Result<()>,
) -> Result<Journal, ConfigError> {
    for entry in &journal.backups {
        check_deadline(deadline)?;
        backup(fs, entry).map_err(|source| ConfigError::File {
            action: "back up",
            path: entry.path().to_owned(),
            source,
        })?;
    }
    journal.backups_ready = true;
    journal.store(fs, path)?;
    for (file, backup) in files.into_iter().zip(&journal.backups) {
        check_deadline(deadline)?;
        write(&file, fs, backup).map_err(|source| ConfigError::File {
            action: "write",
            path: file.path,
            source,
        })?;
    }
    journal.phase = Phase::Applied;
    journal.store(fs, path)?;
    check_deadline(deadline)?;
    Ok(journal)
}

async fn persist(fs: &FsRoot, path: &Path, journal: Journal) -> Result<Journal, ConfigError> {
    let fs = fs.clone();
    let path = path.to_owned();
    spawn_blocking(move || {
        journal.store(&fs, &path)?;
        Ok(journal)
    })
    .await?
}

fn restore(fs: &FsRoot, journal: &Journal) -> Vec<ConfigError> {
    if !journal.backups_ready {
        return Vec::new();
    }
    journal
        .backups
        .iter()
        .rev()
        .filter_map(|backup| {
            fs.restore_backup(backup)
                .err()
                .map(|source| ConfigError::File {
                    action: "restore",
                    path: backup.path().to_owned(),
                    source,
                })
        })
        .collect()
}

async fn validate_restored_config(
    path: &Path,
    runner: &dyn CommandRunner,
    journal: &Journal,
) -> Vec<ConfigError> {
    let validators = recovery_validators(journal);
    if validators.is_empty() {
        return vec![journal_error(
            path,
            io::Error::other("restored configuration has no known validator"),
        )];
    }
    let mut failures = Vec::new();
    for command in &validators {
        if let Err(error) = run(runner, command, "restored config test").await {
            failures.push(error);
        }
    }
    failures
}

async fn rollback(
    fs: &FsRoot,
    path: &Path,
    runner: &dyn CommandRunner,
    health: &RecoveryHealth,
) -> Vec<ConfigError> {
    let journal = match load_journal(fs, path).await {
        Ok(journal) => journal,
        Err(error) => return vec![error],
    };
    rollback_loaded(fs, path, runner, journal, health).await
}

async fn rollback_loaded(
    fs: &FsRoot,
    path: &Path,
    runner: &dyn CommandRunner,
    journal: Journal,
    health: &RecoveryHealth,
) -> Vec<ConfigError> {
    let restore_fs = fs.clone();
    let restore_path = path.to_owned();
    let (journal, mut failures) = match spawn_blocking(move || {
        if journal.phase == Phase::RollingBack {
            // A prior process may have stopped just after renaming this record.
            restore_fs
                .sync_journals()
                .map_err(|source| journal_error(&restore_path, source))?;
        }
        let failures = restore(&restore_fs, &journal);
        Ok((journal, failures))
    })
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => return vec![error],
        Err(error) => return vec![error.into()],
    };
    let started = &journal.reloads[..journal.started()];
    // Even a reload with fully restored dependencies requires successful validation.
    if journal.backups_ready
        && (failures.is_empty() || started.iter().any(|command| command.can_reload(&failures)))
    {
        failures.extend(validate_restored_config(path, runner, &journal).await);
    }
    let mut reload_failures = Vec::new();
    for command in started
        .iter()
        .filter(|command| command.can_reload(&failures))
    {
        let mut reload = command.command();
        let is_systemctl = command.systemctl_args().is_some();
        if let Some(services) = journal.services.as_ref().filter(|_| is_systemctl) {
            let inactive = services.iter().filter(|service| {
                service.was_active == Some(false) && service.program == command.program
            });
            for service in inactive {
                reload.args.retain(|arg| arg != service.unit.as_str());
            }
            if !reload.args[1..].iter().any(|arg| arg != "--") {
                continue;
            }
            reload.args[0] = "reload-or-restart".into();
        }
        if let Err(error) = run(runner, &reload, "rollback reload").await {
            let mut report = RecoveryReport::default();
            if is_systemctl {
                for unit in reload.args[1..].iter().filter(|arg| *arg != "--") {
                    record_service_error(&mut report, &unit.to_string_lossy(), error.to_string());
                }
            } else {
                record_service_error(
                    &mut report,
                    &reload.program.to_string_lossy(),
                    error.to_string(),
                );
            }
            health.record(report).await;
            reload_failures.push(error);
        }
    }
    failures.extend(reload_failures);
    failures.extend(stop_started_services(runner, &journal).await);
    if failures.is_empty() {
        let fs = fs.clone();
        let path = path.to_owned();
        match spawn_blocking(move || remove_rollback_journal(&fs, &path)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => failures.push(error),
            Err(error) => failures.push(error.into()),
        }
    }
    failures
}

async fn load_journal(fs: &FsRoot, path: &Path) -> Result<Journal, ConfigError> {
    let fs = fs.clone();
    let path = path.to_owned();
    spawn_blocking(move || Journal::load(&fs, &path)).await?
}

fn journal_error(path: &Path, source: io::Error) -> ConfigError {
    ConfigError::Journal {
        path: path.to_owned(),
        source,
    }
}

fn remove_journal(fs: &FsRoot, path: &Path) -> Result<(), ConfigError> {
    fs.remove_file(path)
        .map_err(|source| journal_error(path, source))
}

fn remove_rollback_journal(fs: &FsRoot, path: &Path) -> Result<(), ConfigError> {
    remove_journal(fs, &path.with_extension(COMMIT_GUARD_EXTENSION))?;
    remove_journal(fs, path)
}

/// Recover before binding the socket. Failures that leave rollback incomplete
/// retain the journal. Restart errors for previously active units are reported.
pub async fn recover(
    fs: FsRoot,
    runner: Arc<dyn CommandRunner>,
) -> Result<RecoveryReport, ConfigError> {
    let _lock = CONFIG_LOCK.lock().await;
    let mut report = RecoveryReport::default();
    let result = match lock_configuration(&fs).await {
        Ok(_activation_lock) => recover_inner(&fs, runner.as_ref(), &mut report).await,
        Err(error) => Err(error),
    };
    match result {
        Ok(()) | Err(ConfigError::ActivationInProgress) => (),
        Err(error @ ConfigError::RestartPending(_)) => {
            record_service_error(&mut report, "lpanel-agent", error.to_string());
        }
        Err(error) => return Err(error),
    }
    Ok(report)
}

async fn lock_configuration(fs: &FsRoot) -> Result<nix::fcntl::Flock<std::fs::File>, ConfigError> {
    let fs = fs.clone();
    spawn_blocking(move || fs.lock_configuration())
        .await?
        .map_err(|source| match source.kind() {
            io::ErrorKind::WouldBlock => ConfigError::ActivationInProgress,
            _ => journal_error(Path::new(JOURNAL_DIR), source),
        })
}

async fn recover_inner(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    report: &mut RecoveryReport,
) -> Result<(), ConfigError> {
    let listing_fs = fs.clone();
    let paths = spawn_blocking(move || {
        // An earlier unlink may have succeeded before its directory sync
        // failed. Make that unlink durable before permitting new writes.
        listing_fs.sync_journals()?;
        listing_fs.journals()
    })
    .await?
    .map_err(|source| journal_error(Path::new(JOURNAL_DIR), source))?;
    if let Some(guard) = paths.iter().find(|path| {
        path.extension()
            .is_some_and(|ext| ext == RESTART_GUARD_EXTENSION)
    }) {
        return Err(ConfigError::RestartPending(guard.clone()));
    }
    let (guards, paths): (Vec<_>, Vec<_>) = paths.into_iter().partition(|path| {
        path.extension()
            .is_some_and(|ext| ext == COMMIT_GUARD_EXTENSION)
    });
    for guard in &guards {
        if paths.binary_search(&guard.with_extension("json")).is_err() {
            return Err(journal_error(
                guard,
                io::Error::other(
                    "commit outcome is uncertain; inspect the retained journal and configuration before clearing the guard",
                ),
            ));
        }
    }
    for path in &paths {
        let journal = load_journal(fs, path).await?;
        if journal.phase == Phase::Committed {
            if let Err(error) = cleanup_recovered_journal(fs, path).await {
                record_service_error(report, "lpanel-agent", error.to_string());
            }
            continue;
        }
        tracing::warn!(journal = %path.display(), phase = ?journal.phase, "rolling back interrupted configuration transaction before serving operations");
        let restore_fs = fs.clone();
        let restore_path = path.clone();
        let (journal, failures) = spawn_blocking(move || {
            if journal.phase == Phase::RollingBack {
                restore_fs
                    .sync_journals()
                    .map_err(|source| journal_error(&restore_path, source))?;
            }
            let failures = restore(&restore_fs, &journal);
            Ok::<_, ConfigError>((journal, failures))
        })
        .await??;
        let mut failures = failures;
        if failures.is_empty() && journal.backups_ready {
            failures.extend(validate_restored_config(path, runner, &journal).await);
        }
        if failures.is_empty() && journal.backups_ready {
            reconcile_services(runner, &journal, report).await;
        }
        if !failures.is_empty() {
            for failure in &failures {
                tracing::error!(%failure, journal = %path.display(), "configuration recovery failed; refusing operations; repair the targets, backups, restored configuration or affected services; retain this journal and its snapshots");
            }
            return Err(with_rollback(
                journal_error(
                    path,
                    io::Error::other("configuration recovery failed; operator repair required"),
                ),
                failures,
            ));
        }
        // Until cleanup is durable this record can still undo newer writes.
        let cleanup_fs = fs.clone();
        let cleanup_path = path.clone();
        spawn_blocking(move || remove_rollback_journal(&cleanup_fs, &cleanup_path)).await??;
        tracing::info!(journal = %path.display(), "interrupted transaction rollback completed");
    }
    Ok(())
}

async fn cleanup_recovered_journal(fs: &FsRoot, path: &Path) -> Result<(), ConfigError> {
    let cleanup_fs = fs.clone();
    let cleanup_path = path.to_owned();
    spawn_blocking(move || remove_journal(&cleanup_fs, &cleanup_path)).await?
}

fn services_for(reloads: &[JournalCommand]) -> io::Result<Vec<JournalService>> {
    let mut services = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for reload in reloads {
        let Some(args) = reload.systemctl_args() else {
            continue;
        };
        let Some((operation, units)) = args.split_first() else {
            return Err(io::Error::other("missing systemctl operation"));
        };
        if !matches!(
            operation.as_slice(),
            b"reload" | b"restart" | b"reload-or-restart" | b"try-reload-or-restart"
        ) || args.len() < 2
        {
            return Err(io::Error::other("unsupported systemctl reload command"));
        }
        for unit in units {
            if unit == b"--" {
                continue;
            }
            let unit = std::str::from_utf8(unit).map_err(io::Error::other)?;
            if unit.is_empty()
                || unit.starts_with('-')
                || !unit
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.@:-".contains(&byte))
            {
                return Err(io::Error::other("invalid service unit in journal"));
            }
            if seen.insert((reload.program.clone(), unit.to_owned())) {
                services.push(JournalService {
                    program: reload.program.clone(),
                    unit: unit.to_owned(),
                    was_active: None,
                    timeout: reload.timeout,
                });
            }
        }
    }
    Ok(services)
}

async fn stop_started_services(runner: &dyn CommandRunner, journal: &Journal) -> Vec<ConfigError> {
    let mut failures = Vec::new();
    for service in journal.services.iter().flatten() {
        if service.was_active == Some(false)
            && journal.reloads[..journal.started()]
                .iter()
                .any(|reload| reload.may_start(service))
            && let Err(error) = run(runner, &service.command("stop"), "rollback stop").await
        {
            failures.push(error);
        }
    }
    failures
}

async fn service_is_active(
    runner: &dyn CommandRunner,
    service: &JournalService,
    deadline: Instant,
    phase: &'static str,
) -> Result<bool, ConfigError> {
    let command = Command::new(OsString::from_vec(service.program.clone()), service.timeout)
        .args(["is-active", "--quiet", service.unit.as_str()]);
    check_deadline(deadline)?;
    let output = timeout_at(deadline, runner.run(&command))
        .await
        .map_err(|_| ConfigError::TimedOut)?
        .map_err(|source| ConfigError::Command {
            phase,
            program: command.program.clone(),
            source,
        })?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(3) => Ok(false),
        _ => Err(ConfigError::CommandExit {
            phase,
            program: command.program,
            output,
        }),
    }
}

fn recovery_validators(journal: &Journal) -> Vec<Command> {
    if let Some(validators) = &journal.validators {
        return validators.iter().map(JournalCommand::command).collect();
    }
    // Version 1/2 journals predate saved validators. Infer only known validators;
    // never reconstruct a shell command or trust caller-supplied configuration.
    let mut tests = Vec::new();
    for service in services_for(&journal.reloads).unwrap_or_default() {
        let unit = service
            .unit
            .strip_suffix(".service")
            .unwrap_or(&service.unit);
        let program = if unit == "nginx" {
            Some("nginx".to_owned())
        } else {
            unit.strip_prefix("php")
                .and_then(|unit| unit.strip_suffix("-fpm"))
                .filter(|version| {
                    version
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte == b'.')
                })
                .map(|version| format!("php-fpm{version}"))
        };
        if let Some(program) = program {
            let test = Command::new(program, service.timeout).args(["-t"]);
            if !tests.contains(&test) {
                tests.push(test);
            }
        }
    }
    tests
}

async fn reconcile_services(
    runner: &dyn CommandRunner,
    journal: &Journal,
    report: &mut RecoveryReport,
) {
    let legacy;
    let services = if let Some(services) = &journal.services {
        services
    } else {
        legacy = services_for(&journal.reloads).unwrap_or_default();
        &legacy
    };
    for service in services {
        let active = match service_is_active(
            runner,
            service,
            Instant::now() + service.timeout,
            "service recovery state",
        )
        .await
        {
            Ok(active) => active,
            Err(error) => {
                record_service_error(report, &service.unit, error.to_string());
                continue;
            }
        };
        if active {
            // Boot may have loaded interrupted files even if this service was
            // stopped at staging time. Replace that running configuration now.
            if let Err(reload_error) = run(
                runner,
                &service.command("reload"),
                "service recovery reload",
            )
            .await
            {
                tracing::warn!(service = %service.unit, %reload_error, "service recovery reload failed; trying restart with restored configuration");
                if let Err(restart_error) = run(
                    runner,
                    &service.command("restart"),
                    "service recovery restart",
                )
                .await
                {
                    record_service_error(
                        report,
                        &service.unit,
                        format!("reload failed: {reload_error}; restart failed: {restart_error}"),
                    );
                }
            }
            continue;
        }
        let should_start = match service.was_active {
            Some(active) => active,
            None => {
                let command =
                    Command::new(OsString::from_vec(service.program.clone()), service.timeout)
                        .args(["is-enabled", "--quiet", service.unit.as_str()]);
                match runner.run(&command).await {
                    Ok(output) => output.status.success(),
                    Err(error) => {
                        record_service_error(
                            report,
                            &service.unit,
                            format!("cannot determine whether service is enabled: {error}"),
                        );
                        continue;
                    }
                }
            }
        };
        if !should_start {
            tracing::info!(service = %service.unit, "leaving service stopped: it was inactive when the transaction was staged");
            continue;
        }
        if let Err(error) = run(
            runner,
            &service.command("reload-or-restart"),
            "service recovery",
        )
        .await
        {
            record_service_error(report, &service.unit, error.to_string());
        }
    }
    // Retain support for internal non-systemctl reload callbacks.
    for reload in &journal.reloads {
        if reload.systemctl_args().is_none()
            && let Err(error) = run(runner, &reload.command(), "service recovery").await
        {
            let program = std::ffi::OsStr::from_bytes(&reload.program);
            record_service_error(report, &program.to_string_lossy(), error.to_string());
        }
    }
}

fn record_service_error(report: &mut RecoveryReport, service: &str, message: String) {
    tracing::error!(service, %message, "configuration recovery needs operator attention");
    report.service_errors.push(ServiceRecoveryError {
        service: service.to_owned(),
        message,
    });
}

fn with_rollback(cause: ConfigError, failures: Vec<ConfigError>) -> ConfigError {
    if failures.is_empty() {
        cause
    } else {
        ConfigError::Rollback {
            cause: Box::new(cause),
            failures,
        }
    }
}

async fn run_before_deadline(
    runner: &dyn CommandRunner,
    command: &Command,
    phase: &'static str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    check_deadline(deadline)?;
    timeout_at(deadline, run(runner, command, phase))
        .await
        .unwrap_or(Err(ConfigError::TimedOut))
}

async fn run(
    runner: &dyn CommandRunner,
    command: &Command,
    phase: &'static str,
) -> Result<(), ConfigError> {
    let output = runner
        .run(command)
        .await
        .map_err(|source| ConfigError::Command {
            phase,
            program: command.program.clone(),
            source,
        })?;
    if output.status.success() {
        Ok(())
    } else {
        Err(ConfigError::CommandExit {
            phase,
            program: command.program.clone(),
            output,
        })
    }
}

#[cfg(test)]
mod tests;
