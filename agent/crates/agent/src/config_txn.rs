use std::{
    collections::{BTreeSet, HashMap, HashSet},
    ffi::OsString,
    future::Future,
    io::{self, Read, Write},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::PermissionsExt,
    },
    path::{Path, PathBuf},
    pin::Pin,
    process::Output,
    sync::{
        Arc, Mutex as SyncMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use data_encoding::HEXLOWER;
use nix::unistd::{getegid, geteuid};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{Mutex, Notify, OwnedMutexGuard},
    task::{JoinError, spawn_blocking},
    time::{Instant, sleep, sleep_until, timeout_at},
};

use crate::{
    account::{self, AccountDeletion, ExpiryWrite, LoginExpiry},
    appinstall,
    command::{Command, CommandRunner, MAX_CAPTURE_BYTES},
    fs_root::{
        Backup, COMMIT_GUARD_EXTENSION, CONFIG_BACKUPS, FsRoot, JOURNAL_DIR, LEGACY_BACKUP_PARENT,
        MAX_JOURNAL_BYTES, MAX_REBUILD_JOURNAL_BYTES, Owner, PHP_PACKAGE_GUARD_EXTENSION,
        REBUILD_SNAPSHOT_PREFIX, RESTART_GUARD_EXTENSION, SiteDocroot, SitePublication,
        appinstall::{AppPublication, StagedApp},
        file_path,
    },
    operations::{ServiceState, settled_service_state, transient_service_state},
    phpmyadmin::{Activation as PhpMyAdminActivation, PMA_USER, pool_config_path as pma_pool_path},
    templates::{MANAGED_MARKER, SITES_DIR, pool_path},
    tools,
};

mod app_tree;
mod mail;
pub(crate) mod outbound_relay;
pub(crate) use app_tree::AppTree;
pub(crate) mod php_host;
pub use mail::recover_mail_on_start;
pub(crate) use mail::verify_admission_socket;
mod smtp_policy;
pub use smtp_policy::recover_smtp_policy_on_start;
mod php_switch;
pub(crate) use php_switch::{drain_php, managed_php_probe};
pub(crate) mod nginx_workers;
mod php_unit;
pub(crate) mod queue;
mod rebuild_php;
mod unix_listener;

use php_unit::ensure_php_stop_policy;
pub(crate) use php_unit::{PHP_SERVICE_TIMEOUT, verify_php_stop_policy};

#[cfg(test)]
pub(crate) use php_switch::PHP_PROBE_REQUEST;
#[cfg(test)]
pub(crate) use php_switch::PROBE_DIR as PHP_PROBE_DIR;
pub(crate) use php_switch::fastcgi_probe;
use php_switch::{
    php_service_version, probe_config_path, require_php_boot_enablement, restore_php_switch,
};
#[cfg(test)]
pub(crate) use rebuild_php::BOOT_ID_PATH;

const JOURNAL_VERSION: u32 = 3;
const LEGACY_LOGIN_EXPIRY_JOURNAL_VERSION: u32 = 4;
const ACCOUNT_DELETION_JOURNAL_VERSION: u32 = 6;
const LOGIN_EXPIRY_JOURNAL_VERSION: u32 = 7;
const SITE_DOCROOT_JOURNAL_VERSION: u32 = 8;
const TOOL_LINK_JOURNAL_VERSION: u32 = 9;
const APP_JOURNAL_VERSION: u32 = 10;
const LOCKED_DELETION_JOURNAL_VERSION: u32 = 11;
const RESTORED_CONFIG_TEST: &str = "restored config test";
pub(crate) const NGINX_PROBE_CONFIG: &str = "/etc/nginx/lpanel/nginx-probe.conf";
pub(crate) const NGINX_PROBE_SOCKET: &str = "/run/lpanel-nginx/probe.sock";
const LEGACY_NGINX_PROBE_SOCKET: &str = "/run/lpanel/nginx-probe.sock";
const ACCOUNT_PRIVILEGES_NOTICE: &str = "account rollback privileges";
const SUSPENSION_RECOVERY: &str = "suspension conversion";

/// Recovery failures and deliberate omissions that need operator attention.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RecoveryReport {
    pub service_errors: Vec<ServiceRecoveryError>,
}

#[derive(Clone, Default)]
pub struct RecoveryHealth(Arc<RecoveryState>);

#[derive(Default)]
struct RecoveryState {
    report: Mutex<RecoveryReport>,
    retry: Notify,
    startup_suspensions_pending: AtomicBool,
}

impl RecoveryHealth {
    pub fn new(report: RecoveryReport) -> Self {
        Self(Arc::new(RecoveryState {
            report: Mutex::new(report),
            ..RecoveryState::default()
        }))
    }

    pub(crate) async fn report(&self) -> RecoveryReport {
        self.0.report.lock().await.clone()
    }

    pub async fn is_degraded(&self) -> bool {
        !self.0.report.lock().await.service_errors.is_empty()
    }

    async fn record(&self, report: RecoveryReport) {
        let mut current = self.0.report.lock().await;
        for error in report.service_errors {
            current
                .service_errors
                .retain(|old| old.service != error.service);
            current.service_errors.push(error);
        }
    }

    async fn record_replay(&self, mut report: RecoveryReport) {
        let mut current = self.0.report.lock().await;
        for error in &current.service_errors {
            if (error.service == ACCOUNT_PRIVILEGES_NOTICE
                || error.service.starts_with(SUSPENSION_RECOVERY)
                || error.service.starts_with("site tools")
                || crate::hosted_runtime::valid_unit(&error.service))
                && !report
                    .service_errors
                    .iter()
                    .any(|new| new.service == error.service)
            {
                report.service_errors.push(error.clone());
            }
        }
        *current = report;
    }

    pub(crate) async fn record_issue(&self, service: &str, message: String) {
        let mut report = RecoveryReport::default();
        record_service_error(&mut report, service, message);
        self.record(report).await;
    }

    pub(crate) async fn request_retry(&self, service: &str, message: &str) {
        self.record_issue(service, message.to_owned()).await;
        self.0.retry.notify_one();
    }

    async fn clear_hosted_worker_errors(&self, workers: &[queue::Worker]) {
        if !workers.is_empty() {
            self.0.report.lock().await.service_errors.retain(|error| {
                !crate::hosted_runtime::valid_unit(&error.service)
                    || !workers.iter().any(|worker| worker.unit == error.service)
            });
        }
    }

    pub(crate) async fn clear_suspension_error(&self, user: &str) {
        self.clear_issue(&format!("{SUSPENSION_RECOVERY}: {user}"))
            .await;
    }

    pub(crate) async fn clear_issue(&self, service: &str) {
        self.0
            .report
            .lock()
            .await
            .service_errors
            .retain(|error| error.service != service);
    }

    pub async fn recover_at_startup(fs: &FsRoot, runner: &dyn CommandRunner) -> Self {
        let health = Self::default();
        health
            .0
            .startup_suspensions_pending
            .store(true, Ordering::Relaxed);
        let _lock = fs.lock_local_configuration().await;
        loop {
            match prepare_configuration(fs, runner, &health).await {
                Ok(_) => break,
                Err(ConfigError::ActivationInProgress) => {
                    // An author render can ask for a socket probe while it holds
                    // the config lock. Leave recovery and mutations behind that
                    // lock, and retry startup recovery once the render releases it.
                    if fs.author_agent_start_requested().is_ok_and(|held| held) {
                        health.0.retry.notify_one();
                        break;
                    }
                    sleep(Duration::from_millis(100)).await;
                }
                Err(error) => {
                    health.record_issue("lpanel-agent", error.to_string()).await;
                    break;
                }
            }
        }
        health
    }

    pub(crate) async fn finish_startup_recovery(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
    ) -> Result<(), ConfigError> {
        // The caller holds the configuration mutex. Finish any outstanding
        // startup work before inspecting the configuration for job submission.
        if self.0.startup_suspensions_pending.load(Ordering::Relaxed) {
            prepare_configuration(fs, runner, self).await?;
        }
        Ok(())
    }

    pub(crate) async fn retry_services(&self, fs: &FsRoot, runner: &dyn CommandRunner) {
        loop {
            self.0.retry.notified().await;
            let mut delay = Duration::from_secs(1);
            loop {
                {
                    let _lock = fs.lock_local_configuration().await;
                    let result = if self.0.startup_suspensions_pending.load(Ordering::Relaxed) {
                        prepare_configuration(fs, runner, self).await.map(drop)
                    } else {
                        let (report, result) = replay_configuration(fs, runner).await;
                        if !matches!(result, Err(ConfigError::ActivationInProgress)) {
                            self.record_replay(report).await;
                        }
                        result
                    };
                    if !matches!(
                        result,
                        Err(ConfigError::ActivationInProgress
                            | ConfigError::ServiceRecoveryPending(_))
                    ) {
                        break;
                    }
                }
                sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ServiceRecoveryError {
    pub service: String,
    pub message: String,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("remote MySQL transaction: {0}")]
    RemoteMysql(String),

    #[error("panel activation holds the configuration lock")]
    ActivationInProgress,
    #[error(
        "service operation outcome is uncertain at {0:?}; verify the unit state and configuration before clearing the guard"
    )]
    RestartPending(PathBuf),
    #[error(
        "PHP package change is uncertain at {0:?}; verify the package database and PHP-FPM service before clearing the guard"
    )]
    PhpPackageChangePending(PathBuf),
    #[error("config transaction requires a {0} command")]
    MissingCommand(&'static str),
    #[error("service {0} has no confirmed restart completion")]
    ServiceUnsettled(String),
    #[error("service {0} has no confirmed restart completion")]
    ServiceJobPending(String),
    #[error("service {0} is inactive during recovery")]
    ServiceInactive(String),
    #[error("nginx.service is inactive; start nginx before changing its configuration")]
    NginxInactive,
    #[error("hosted app {0} did not confirm HTTP readiness")]
    HostedAppNotReady(String),
    #[error("WordPress copy verification failed: {0}")]
    WordPressCopyVerification(String),
    #[error("site copy verification failed: {0}")]
    SiteCopyVerification(String),
    #[error("PHP-FPM destination {0} must be persistently enabled at boot")]
    PhpDestinationDisabled(String),
    #[error("PHP-FPM unit {0} does not have the managed stop policy")]
    PhpStopPolicy(String),
    #[error("PHP-FPM master for {0} did not confirm re-execution")]
    PhpReloadUnconfirmed(String),
    #[error("nginx did not serve the expected generation before the deadline")]
    NginxGenerationUnconfirmed,
    #[error("Postfix did not return the expected live routing tables")]
    PostfixRoutesUnconfirmed,
    #[error("SMTP policy could not be confirmed: {0}")]
    MailSpamUnconfirmed(&'static str),
    #[error("Dovecot did not return the expected live mailbox records")]
    DovecotUsersUnconfirmed,
    #[error("Dovecot still accepts login lookups for a mailbox being revoked")]
    DovecotCredentialsUnconfirmed,
    #[error("mail transaction startup guard is missing from {0}")]
    MailStartupGuardMissing(String),
    #[error("SMTP submission port {0} is already owned by another process")]
    SubmissionPortOccupied(String),
    #[error("Dovecot session revocation failed: {0}")]
    MailRevocation(Box<ConfigError>),
    #[error("PHP {0} is uninstalled but still running")]
    PhpUninstalledRunning(String),
    #[error("PHP-FPM socket {path:?} did not become {expected} before the apply deadline")]
    PhpSocketState {
        path: PathBuf,
        expected: &'static str,
    },
    #[error("service recovery is pending for transaction journal {0:?}")]
    ServiceRecoveryPending(PathBuf),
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
    #[error("nginx configuration test failed ({0})")]
    NginxValidation(&'static str),
    #[error("The webmail HTTPS origin did not complete a verified loopback request.")]
    WebmailHttpsUnavailable,
    #[error("Roundcube did not serve its sign-in page with the webmail script policy.")]
    WebmailSignInUnavailable,
    #[error("The local IMAPS service did not complete verified TLS and answer CAPABILITY.")]
    WebmailImapUnavailable,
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
    content: Option<StagedContent>,
}

struct StagedContent {
    source: StagedSource,
    mode: u32,
    owner: Owner,
}

type ConfigRenderer = Box<dyn Fn(&FsRoot) -> io::Result<Vec<u8>> + Send + Sync>;

enum StagedSource {
    Bytes(Vec<u8>),
    Render(ConfigRenderer),
    Symlink(PathBuf),
}

impl StagedContent {
    fn bytes<'a>(&'a self, fs: &FsRoot) -> io::Result<std::borrow::Cow<'a, [u8]>> {
        match &self.source {
            StagedSource::Bytes(bytes) => Ok(std::borrow::Cow::Borrowed(bytes)),
            StagedSource::Render(render) => render(fs).map(std::borrow::Cow::Owned),
            StagedSource::Symlink(_) => Err(io::Error::other("expected regular file content")),
        }
    }

    fn saved_bytes<'a>(
        &'a self,
        fs: &FsRoot,
        path: &Path,
    ) -> Result<std::borrow::Cow<'a, [u8]>, ConfigError> {
        self.bytes(fs).map_err(|source| ConfigError::File {
            action: "render saved configuration",
            path: path.to_owned(),
            source,
        })
    }
}

impl StagedFile {
    fn render(&mut self, fs: &FsRoot) -> io::Result<()> {
        if let Some(content) = &mut self.content
            && let StagedSource::Render(render) = &content.source
        {
            content.source = StagedSource::Bytes(render(fs)?);
        }
        Ok(())
    }

    fn write(&self, fs: &FsRoot, backup: &Backup) -> io::Result<()> {
        match &self.content {
            Some(StagedContent {
                source: StagedSource::Symlink(target),
                ..
            }) => fs.write_backed_up_symlink(backup, target),
            Some(content) => {
                let bytes = content.bytes(fs)?;
                fs.write_backed_up(backup, &bytes, content.mode, content.owner)?;
                if appinstall::is_install_manifest(&self.path) {
                    appinstall::verify_install_manifest(fs, &self.path, &bytes)?;
                }
                Ok(())
            }
            None => fs.remove_backed_up(backup),
        }
    }

    fn is_symlink(&self) -> bool {
        matches!(
            &self.content,
            Some(StagedContent {
                source: StagedSource::Symlink(_),
                ..
            })
        )
    }
}

#[derive(Clone)]
struct Reload {
    command: Command,
    paths: Option<Vec<PathBuf>>,
    php_pool: Option<PathBuf>,
}

impl Reload {
    fn targets_nginx(&self) -> bool {
        Path::new(&self.command.program)
            .file_name()
            .is_some_and(|name| name == "systemctl")
            && self
                .command
                .args
                .iter()
                .skip(1)
                .any(|arg| arg == "nginx" || arg == "nginx.service")
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Staged,
    Applied,
    Committed,
    RollingBack,
    RolledBack,
    DeletingAccount,
    // Older site journals recorded this before the docroot rename.
    PublishingSite,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalCommand {
    program: Vec<u8>,
    args: Vec<Vec<u8>>,
    timeout: Duration,
    paths: Option<Vec<PathBuf>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    php_pool: Option<PathBuf>,
}

impl JournalCommand {
    fn from_command(command: &Command) -> Self {
        Self::from_reload(&Reload {
            command: command.clone(),
            paths: None,
            php_pool: None,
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
            php_pool: reload.php_pool.clone(),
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

    fn affects_service(&self, service: &JournalService) -> bool {
        self.program == service.program
            && self
                .systemctl_args()
                .is_some_and(|args| args[1..].iter().any(|unit| unit == service.unit.as_bytes()))
    }

    fn is_restart(&self) -> bool {
        self.systemctl_args()
            .and_then(|args| args.first())
            .is_some_and(|op| matches!(op.as_slice(), b"restart" | b"try-restart"))
    }

    fn is_reload(&self) -> bool {
        self.systemctl_args()
            .and_then(|args| args.first())
            .is_some_and(|op| op == b"reload")
    }

    fn starts_php_pool(&self) -> bool {
        self.php_pool.is_some()
            && self
                .systemctl_args()
                .and_then(|args| args.first())
                .is_some_and(|op| op == b"start")
    }

    fn starts_waf_timer(&self) -> bool {
        self.program == b"/usr/bin/systemctl"
            && self.args.len() == 3
            && self.args[0] == b"start"
            && self.args[1] == b"--"
            && self.args[2] == crate::modsecurity::AUDIT_TIMER.as_bytes()
            && matches!(self.paths.as_deref(), Some([path]) if path == Path::new(crate::modsecurity::ENABLED))
    }

    fn php_pools<'a>(
        &'a self,
        service: &JournalService,
    ) -> impl Iterator<Item = (&'a Path, &'a str)> {
        self.php_pool
            .iter()
            .chain(self.paths.iter().flatten())
            .filter_map(|path| Some((path.as_path(), php_pool_user(path, &service.unit)?)))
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

// The durable reload prefix is intentionally conservative for crash recovery.
// Live rollback can identify the commands actually sent past apply preflight.
struct ApplyRunner<'a> {
    runner: &'a dyn CommandRunner,
    reload: &'a Reload,
    attempted: &'a SyncMutex<Vec<JournalCommand>>,
}

impl CommandRunner for ApplyRunner<'_> {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            if command.program == self.reload.command.program
                && (command.args.first() == self.reload.command.args.first()
                    || command
                        .args
                        .first()
                        .is_some_and(|arg| arg == "start" || arg == "restart"))
            {
                let mut attempted = self
                    .attempted
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                attempted.push(JournalCommand::from_reload(&Reload {
                    command: if crate::dns::reload_domain(&self.reload.command).is_some() {
                        self.reload.command.clone()
                    } else {
                        command.clone()
                    },
                    paths: self.reload.paths.clone(),
                    php_pool: self.reload.php_pool.clone(),
                }));
            }
            self.runner.run(command).await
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
    fn is_nginx(&self) -> bool {
        matches!(self.unit.as_str(), "nginx" | "nginx.service")
    }

    fn command(&self, operation: &str) -> Command {
        Command::new(OsString::from_vec(self.program.clone()), self.timeout)
            .args([operation, self.unit.as_str()])
    }

    // Wait for any apply that systemd kept running after the caller timed out.
    // Give the subsequent verified reapply its own service timeout.
    async fn settle_for_restore<T, F: Future<Output = Result<T, ConfigError>>>(
        &self,
        mut state: impl FnMut(Instant) -> F,
    ) -> Result<T, ConfigError> {
        let deadline = Instant::now() + self.timeout;
        loop {
            match state(deadline).await {
                Err(ConfigError::ServiceJobPending(_)) if wait_for_service(deadline).await => (),
                result => return result,
            }
        }
    }

    async fn settled_restart_state(
        &self,
        runner: &dyn CommandRunner,
    ) -> Result<ServiceState, ConfigError> {
        self.settle_for_restore(|deadline| restart_state(runner, &self.unit, deadline))
            .await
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    recovery_php_probes: Vec<Backup>,
    // The prefix that may have been written. Older journals only record
    // whether all backups were available before writing began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    writes_started: Option<usize>,
    reloads: Vec<JournalCommand>,
    // Persist the prefix that may have started before invoking each reload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reloads_started: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    validators: Option<Vec<JournalCommand>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    services: Option<Vec<JournalService>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    login_expiry: Option<LoginExpiry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expiry_write: Option<ExpiryWrite>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_deletion: Option<AccountDeletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    site_docroot: Option<SiteDocroot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    site_publication: Option<SitePublication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_publication: Option<AppPublication>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    app_publication_started: bool,
    // Preserve the journal field name used by older WordPress copies.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    wordpress_cutover: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phpmyadmin: Option<PhpMyAdminActivation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    php_host: Option<Box<crate::php_versions::Snapshot>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    php_pool_switch: bool,
    #[serde(
        default,
        rename = "nginx_reload_only",
        skip_serializing_if = "std::ops::Not::not"
    )]
    nginx_alias_update: bool,
    #[serde(
        default,
        alias = "nginx_graceful_only",
        skip_serializing_if = "std::ops::Not::not"
    )]
    site_tools_update: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    rebuild: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rebuild_progress: Option<rebuild_php::Progress>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    queue_workers: Vec<queue::Worker>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    page_cache_quotas: Vec<crate::site::page_cache::QuotaChange>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    page_cache_quotas_started: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    queue_workers_touched: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    mail_services_touched: bool,
}

impl Journal {
    fn tls_key_snapshots(&self) -> impl Iterator<Item = &Backup> {
        self.backups
            .iter()
            .filter(|backup| backup.has_tls_key_snapshot())
    }

    fn discard_snapshots(&self, fs: &FsRoot) -> Result<(), ConfigError> {
        for backup in &self.backups {
            fs.discard_backup(backup)
                .map_err(|source| ConfigError::File {
                    action: "discard config snapshot",
                    path: backup.path().to_owned(),
                    source,
                })?;
        }
        Ok(())
    }

    fn is_tool_publication(&self) -> bool {
        self.version == TOOL_LINK_JOURNAL_VERSION
    }

    fn is_offline_config_write(&self) -> bool {
        self.version == JOURNAL_VERSION
            && self.reloads.is_empty()
            && (self.rebuild
                || (self.backups.is_empty() && !self.page_cache_quotas.is_empty())
                || match self.backups.as_slice() {
                    [file] => {
                        is_disabled_vhost(file.path())
                            || appinstall::is_install_manifest(file.path())
                            || file.path() == Path::new(crate::php_versions::DEFAULT_PATH)
                            || crate::cron::is_schedule_state(file.path())
                            || crate::ftp::is_registry(file.path())
                            || crate::dns::replica::is_fence(file.path())
                    }
                    [destination, source] => {
                        is_disabled_php_switch(destination.path(), source.path())
                            || is_php_pool_disable(destination.path(), source.path())
                            || is_php_repository_configuration(destination.path(), source.path())
                    }
                    _ => false,
                }
                || quota_offline_paths(self.backups.iter().map(Backup::path))
                || webmail_offline_paths(self.backups.iter().map(Backup::path)))
    }

    fn has_nginx_probe(&self) -> bool {
        self.backups
            .iter()
            .any(|backup| backup.path() == Path::new(NGINX_PROBE_CONFIG))
    }

    fn written_backups(&self) -> &[Backup] {
        &self.backups[..self.writes_started.unwrap_or(self.backups.len())]
    }

    fn may_have_written(&self, path: &Path) -> bool {
        self.written_backups()
            .iter()
            .any(|backup| backup.path() == path)
    }

    fn is_site_transaction(&self) -> bool {
        // The backed-up nginx dependency also identifies older site journals
        // that reused a docroot and have no publication record.
        self.site_docroot.is_some()
            || (self.login_expiry.is_none()
                && self.account_deletion.is_none()
                && self.reloads.iter().any(|command| {
                    command
                        .systemctl_args()
                        .is_some_and(|args| args.iter().any(|arg| arg == b"nginx.service"))
                        && command.paths.iter().flatten().any(|path| {
                            path.parent() == Some(Path::new(SITES_DIR))
                                || path == Path::new(crate::webmail::VHOST)
                        })
                }))
    }

    fn requires_confirmed_restart(
        &self,
        command: &JournalCommand,
        service: &JournalService,
    ) -> bool {
        command.affects_service(service)
            && (self.is_site_transaction()
                || service.is_nginx()
                    && (self.has_nginx_probe() || self.account_deletion.is_some())
                || service.unit == crate::database::remote::UNIT
                    && command.is_restart()
                    && command.paths.as_ref().is_some_and(|paths| {
                        paths
                            .iter()
                            .any(|path| path == Path::new(crate::database::remote::CONFIG))
                    })
                || service.unit == "nginx.service"
                    && (command.is_restart() || self.login_expiry.is_some()))
    }

    fn uses_verified_apply(&self, command: &JournalCommand, service: &JournalService) -> bool {
        self.requires_confirmed_restart(command, service)
            || command.affects_service(service)
                && (self.rebuild && php_service_version(&service.unit).is_some()
                    || (self.account_deletion.is_some() || command.php_pool.is_some())
                        && command.php_pools(service).next().is_some())
    }

    fn site_php_reload_pool<'a>(
        &self,
        command: &'a JournalCommand,
        service: &JournalService,
    ) -> Option<(&'a Path, &'a str)> {
        if command.is_reload() && command.php_pool.is_some() {
            command
                .php_pools(service)
                .find(|(_, user)| self.is_site_transaction() || *user == crate::webmail::USER)
        } else {
            None
        }
    }

    fn site_copy_cutover(&self) -> bool {
        self.wordpress_cutover
            && self.app_publication.as_ref().is_some_and(|app| {
                let receipt =
                    crate::appinstall::site_copy::receipt_path(&app.site.user, &app.site.domain);
                self.backups.iter().any(|backup| backup.path() == receipt)
            })
    }

    fn can_reload(&self, command: &JournalCommand, failures: &[ConfigError]) -> bool {
        if self.phpmyadmin.is_some() {
            return failures.is_empty();
        }
        let home = self
            .account_deletion
            .as_ref()
            .map(AccountDeletion::home_path);
        failures
            .iter()
            .all(|failure| match (&command.paths, failure) {
                (_, ConfigError::File { path, .. })
                    if path == Path::new(crate::site::page_cache::QUOTA_ROOT) =>
                {
                    !self
                        .services
                        .iter()
                        .flatten()
                        .any(|service| service.is_nginx() && command.affects_service(service))
                }
                (Some(paths), ConfigError::File { path, .. }) => {
                    !AccountDeletion::is_database(path)
                        && home.as_ref() != Some(path)
                        && !paths.contains(path)
                        && !self.recovery_php_probes.iter().any(|probe| {
                            probe.path() == path
                                && self.services.iter().flatten().any(|service| {
                                    command.affects_service(service)
                                        && php_service_version(&service.unit).is_some_and(
                                            |version| probe_config_path(version) == *path,
                                        )
                                })
                        })
                }
                _ => false,
            })
    }

    fn encode(&self, fs: &FsRoot, path: &Path) -> Result<Vec<u8>, ConfigError> {
        let result = (|| {
            self.validate(fs)?;
            let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
            let limit = if self.rebuild {
                MAX_REBUILD_JOURNAL_BYTES
            } else {
                MAX_JOURNAL_BYTES
            };
            if bytes.len() > limit {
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
            let bytes = fs.read_journal(path)?;
            let journal: Self = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            if !journal.rebuild && bytes.len() > MAX_JOURNAL_BYTES {
                return Err(io::Error::other("transaction journal exceeds size limit"));
            }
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
        if let Some(snapshot) = &self.php_host {
            return php_host::validate_journal(self, fs, snapshot);
        }
        let valid_version = match self.version {
            5 => {
                return Err(io::Error::other(
                    "legacy account deletion journal requires operator recovery",
                ));
            }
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
            JOURNAL_VERSION
            | LEGACY_LOGIN_EXPIRY_JOURNAL_VERSION
            | LOGIN_EXPIRY_JOURNAL_VERSION
            | ACCOUNT_DELETION_JOURNAL_VERSION
            | SITE_DOCROOT_JOURNAL_VERSION
            | TOOL_LINK_JOURNAL_VERSION
            | APP_JOURNAL_VERSION
            | LOCKED_DELETION_JOURNAL_VERSION => {
                self.reloads_started.is_some()
                    && self.validators.is_some()
                    && self.services.is_some()
            }
            _ => false,
        };
        let has_expiry = self.login_expiry.is_some();
        let has_deletion = self.account_deletion.is_some();
        let has_site = self.site_docroot.is_some();
        let started = self.started();
        if self.mail_services_touched {
            return Err(io::Error::other(
                "finish preview mail recovery with the previous agent",
            ));
        }
        if !valid_version
            || self.rebuild
                && (self.version != JOURNAL_VERSION
                    || self.php_pool_switch
                    || self.nginx_alias_update
                    || self.site_tools_update)
            || has_expiry
                != matches!(
                    self.version,
                    LEGACY_LOGIN_EXPIRY_JOURNAL_VERSION
                        | LOGIN_EXPIRY_JOURNAL_VERSION
                        | LOCKED_DELETION_JOURNAL_VERSION
                )
            || self.expiry_write.is_some()
                != matches!(
                    self.version,
                    LOGIN_EXPIRY_JOURNAL_VERSION | LOCKED_DELETION_JOURNAL_VERSION
                )
            || (self.phase == Phase::Staged
                && self
                    .expiry_write
                    .is_some_and(|progress| progress != ExpiryWrite::Pending))
            || has_deletion
                != matches!(
                    self.version,
                    ACCOUNT_DELETION_JOURNAL_VERSION | LOCKED_DELETION_JOURNAL_VERSION
                )
            || has_site != (self.version == SITE_DOCROOT_JOURNAL_VERSION)
            || self.app_publication.is_some() != (self.version == APP_JOURNAL_VERSION)
            || (self.app_publication_started
                && (!self.backups_ready || self.app_publication.is_none()))
            || (self.phase == Phase::DeletingAccount && !has_deletion)
            || (self.phase == Phase::PublishingSite && !has_site)
            || (self.site_publication.is_some() && self.phase != Phase::PublishingSite)
            || (!matches!(self.phase, Phase::Staged | Phase::RolledBack) && !self.backups_ready)
            || (self.phase == Phase::RolledBack && !self.backups.iter().any(Backup::has_snapshot))
            || (self.phase == Phase::Staged && started != 0)
            || (matches!(
                self.phase,
                Phase::Committed
                    | Phase::RollingBack
                    | Phase::DeletingAccount
                    | Phase::PublishingSite
            ) && started != self.reloads.len())
            || (self.reloads.is_empty()
                && !has_expiry
                && !has_deletion
                && self.phpmyadmin.is_none()
                && self.queue_workers.is_empty()
                && !self.is_tool_publication()
                && !self.is_offline_config_write())
            || started > self.reloads.len()
            || self.writes_started.is_some_and(|n| n > self.backups.len())
        {
            return Err(io::Error::other("invalid journal version or phase"));
        }
        if self.has_nginx_probe()
            && self
                .backups
                .first()
                .is_none_or(|backup| backup.path() != Path::new(NGINX_PROBE_CONFIG))
        {
            return Err(io::Error::other(
                "nginx probe must be the first transaction file",
            ));
        }
        if let Some(expiry) = &self.login_expiry {
            expiry.validate()?;
        }
        if self.page_cache_quotas_started
            && (!self.backups_ready || self.page_cache_quotas.is_empty())
        {
            return Err(io::Error::other("invalid page cache quota progress"));
        }
        let mut projects = HashSet::new();
        for change in &self.page_cache_quotas {
            if !projects.insert(change.validate()?) {
                return Err(io::Error::other("repeated page cache quota project"));
            }
        }
        if let Some(site) = &self.site_docroot {
            site.validate()?;
        }
        if let Some(deletion) = &self.account_deletion {
            deletion.validate()?;
            if let Some(expiry) = &self.login_expiry {
                deletion.validate_expiry(expiry)?;
            }
            if deletion.has_snapshot() && matches!(self.phase, Phase::Staged | Phase::Applied)
                || !deletion.has_snapshot() && self.phase == Phase::Committed
            {
                return Err(io::Error::other(
                    "invalid account rollback records for journal phase",
                ));
            }
        }
        let mut paths = std::collections::HashSet::new();
        for backup in &self.backups {
            let target = backup.path();
            if target.starts_with(JOURNAL_DIR)
                || target.starts_with(CONFIG_BACKUPS)
                || target.starts_with(LEGACY_BACKUP_PARENT)
                || (has_deletion && AccountDeletion::is_database(target))
                || !paths.insert(target)
            {
                return Err(io::Error::other("invalid or repeated journal target"));
            }
            fs.validate_backup(backup)?;
            if target == Path::new(crate::modsecurity::ENABLED) && !self.is_tool_publication() {
                match backup.symlink() {
                    Some(crate::fs_root::SymlinkBackup::Missing) => {}
                    // Enablement can only create a previously absent link.
                    _ => return Err(io::Error::other("invalid WAF include link backup")),
                }
            } else if backup.symlink().is_some() != self.is_tool_publication()
                || self.is_tool_publication() && !tools::valid_backup(backup)
            {
                return Err(io::Error::other("invalid tool link backup"));
            }
        }
        if self.is_tool_publication()
            && (!self.reloads.is_empty()
                || self.phpmyadmin.is_some()
                || self
                    .validators
                    .as_ref()
                    .is_none_or(|tests| tests.len() != 2)
                || !tools::current_paths()
                    .iter()
                    .all(|path| paths.contains(path.as_path())))
        {
            return Err(io::Error::other("invalid tool publication journal"));
        }
        let mut probe_paths = HashSet::new();
        for backup in &self.recovery_php_probes {
            fs.validate_backup(backup)?;
            if !self.backups_ready
                || backup.has_snapshot()
                || backup.symlink().is_some()
                || !probe_paths.insert(backup.path())
                || !self.services.iter().flatten().any(|service| {
                    php_service_version(&service.unit)
                        .is_some_and(|version| backup.path() == probe_config_path(version))
                        && self.reloads.iter().any(|reload| {
                            self.site_php_reload_pool(reload, service).is_some()
                                || self.php_pool_switch && reload.affects_service(service)
                        })
                })
            {
                return Err(io::Error::other("invalid recovery PHP-FPM probe"));
            }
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
                || validator.php_pool.is_some()
            {
                return Err(io::Error::other("invalid journal validator"));
            }
        }
        if self.queue_workers_touched && self.queue_workers.is_empty()
            || !queue::valid_workers(&self.queue_workers, &self.backups)
        {
            return Err(io::Error::other("invalid Laravel queue transaction"));
        }
        let expected = services_for(&self.reloads)?;
        if let Some(app) = &self.app_publication {
            app.validate()?;
            if !paths.contains(app.vhost_path().as_path())
                || !self.has_nginx_probe()
                || !matches!((&self.reloads[..], &expected[..]), ([command], [service])
                    if (command.is_reload() || self.wordpress_cutover && command.is_restart()) && service.is_nginx()
                        && command.paths.as_ref().is_some_and(|paths| paths.contains(&app.vhost_path())))
            {
                return Err(io::Error::other("invalid quick app transaction"));
            }
        }
        if let Some(activation) = &self.phpmyadmin {
            activation.validate()?;
            let valid_pool = match (
                self.backups.as_slice(),
                self.reloads.as_slice(),
                expected.as_slice(),
            ) {
                ([], [], []) => true,
                ([previous @ .., backup], [command], [service]) => {
                    command.php_pool.as_deref() == Some(backup.path())
                        && php_pool_user(backup.path(), &service.unit) == Some(PMA_USER)
                        && match previous {
                            [] => true,
                            [previous] => previous
                                .path()
                                .ancestors()
                                .nth(3)
                                .and_then(Path::file_name)
                                .and_then(|name| name.to_str())
                                .is_some_and(|version| {
                                    lpanel_proto::validate::php_version_name(version).is_ok()
                                        && previous.path() == pma_pool_path(version)
                                }),
                            _ => false,
                        }
                }
                _ => false,
            };
            if !valid_pool
                || self.version != JOURNAL_VERSION
                || self.rebuild
                || self.php_pool_switch
                || self.nginx_alias_update
                || self.site_tools_update
            {
                return Err(io::Error::other("invalid phpMyAdmin transaction"));
            }
        }
        if self.rebuild && !valid_rebuild_commands(&self.reloads, &expected) {
            return Err(io::Error::other("invalid rebuild service order"));
        }
        if let Some(progress) = &self.rebuild_progress
            && (!self.rebuild || !progress.is_valid(self.reloads.len()))
        {
            return Err(io::Error::other("invalid rebuild service progress"));
        }
        if self.php_pool_switch {
            // The optional probe pools precede the destination write and
            // deferred source removal.
            let valid_switch = match (
                self.backups.as_slice(),
                self.reloads.as_slice(),
                expected.as_slice(),
            ) {
                ([probes @ .., destination, source], [add], [new]) => {
                    add.is_reload()
                        && add.affects_service(new)
                        && add.php_pool.as_deref() == Some(destination.path())
                        && is_php_pool_switch(destination.path(), source.path(), "conf")
                        && php_pool_user(destination.path(), &new.unit).is_some()
                        && probes.iter().all(|probe| {
                            php_service_version(&new.unit)
                                .is_some_and(|version| probe.path() == probe_config_path(version))
                                && add.paths.as_ref().is_some_and(|paths| {
                                    paths.iter().any(|path| path == probe.path())
                                })
                                || queue::is_worker_backup(&self.queue_workers, probe.path())
                        })
                }
                ([probes @ .., destination, source], [remove, add], [old, new]) => {
                    (remove.is_reload() && add.is_reload()
                        || remove.is_restart() && add.is_restart())
                        && remove.affects_service(old)
                        && add.affects_service(new)
                        && remove.php_pool.as_deref() == Some(source.path())
                        && add.php_pool.as_deref() == Some(destination.path())
                        && probes.iter().all(|probe| {
                            [(remove, old), (add, new)]
                                .into_iter()
                                .any(|(command, service)| {
                                    php_service_version(&service.unit).is_some_and(|version| {
                                        probe.path() == probe_config_path(version)
                                    }) && command.paths.as_ref().is_some_and(|paths| {
                                        paths.iter().any(|path| path == probe.path())
                                    })
                                })
                                || queue::is_worker_backup(&self.queue_workers, probe.path())
                        })
                        && php_pool_user(source.path(), &old.unit).is_some_and(|user| {
                            php_pool_user(destination.path(), &new.unit) == Some(user)
                        })
                }
                _ => false,
            };
            if !valid_switch
                || self
                    .validators
                    .as_ref()
                    .is_none_or(|tests| tests.len() != expected.len())
                || self.backups_ready && self.writes_started.is_none()
            {
                return Err(io::Error::other("invalid PHP-FPM pool switch"));
            }
        }
        if (self.nginx_alias_update || self.site_tools_update || self.wordpress_cutover)
            && (!self.has_nginx_probe()
                || !matches!((&self.reloads[..], &expected[..]), ([command], [service])
                    if (command.is_reload() || self.wordpress_cutover
                        && !self.nginx_alias_update && !self.site_tools_update
                        && command.is_restart()) && service.is_nginx()))
        {
            return Err(io::Error::other("invalid nginx alias transaction"));
        }
        if self.wordpress_cutover && self.app_publication.is_none() {
            return Err(io::Error::other("missing WordPress cutover publication"));
        }
        for reload in &self.reloads {
            if let Some(pool) = &reload.php_pool
                && !expected.iter().any(|service| {
                    reload.affects_service(service) && php_pool_user(pool, &service.unit).is_some()
                })
            {
                return Err(io::Error::other("invalid journal PHP-FPM pool"));
            }
        }
        if let Some(services) = &self.services {
            let awaiting_site_validation = started == 0 && self.is_site_transaction();
            if services.len() != expected.len()
                || services.iter().zip(&expected).any(|(actual, expected)| {
                    actual.program != expected.program
                        || actual.unit != expected.unit
                        || actual.timeout != expected.timeout
                        || actual.was_active.is_none() && !awaiting_site_validation
                })
            {
                return Err(io::Error::other("invalid journal service state"));
            }
            if self.backups_ready
                && !self.reloads.is_empty()
                && self.validators.as_ref().is_none_or(Vec::is_empty)
            {
                return Err(io::Error::other("missing journal validators"));
            }
        }
        Ok(())
    }
}

type AppVerification = Pin<Box<dyn Future<Output = Result<(), ConfigError>> + Send>>;

struct AppCutover {
    verify_gate: AppVerification,
    verify_site: AppVerification,
}

pub struct ConfigTxn {
    fs: FsRoot,
    files: Vec<StagedFile>,
    staged_paths: std::collections::HashSet<PathBuf>,
    saved_vhosts_with_live_dependencies: BTreeSet<PathBuf>,
    tests: Vec<Command>,
    reloads: Vec<Reload>,
    login_expiry: Option<LoginExpiry>,
    account_deletion: Option<AccountDeletion>,
    site_docroot: Option<SiteDocroot>,
    staged_app: Option<StagedApp>,
    wordpress_cutover: Option<AppCutover>,
    remote_mysql_revocation: Option<AppVerification>,
    phpmyadmin: Option<PhpMyAdminActivation>,
    ftp_publication: Option<PathBuf>,
    webmail_readiness: Option<String>,
    require_active_services: bool,
    require_active_nginx: bool,
    existing_php_pool: Option<String>,
    uninstalled_php_pools: Vec<(String, String)>,
    uninstalled_php_versions: BTreeSet<String>,
    php_destinations: BTreeSet<String>,
    php_pool_switch: bool,
    nginx_alias_update: bool,
    site_tools_update: bool,
    rebuild: bool,
    queue_workers: Vec<queue::Worker>,
    offline_php_retirement: bool,
    page_cache_quotas: Vec<crate::site::page_cache::QuotaChange>,
}

pub(crate) struct ConfigGuard {
    activation_lock: Arc<nix::fcntl::Flock<std::fs::File>>,
    _lock: OwnedMutexGuard<()>,
}

impl ConfigGuard {
    /// Inspect settled configuration without replaying unrelated service operations.
    pub(crate) async fn acquire_settled(
        fs: &FsRoot,
        deadline: Instant,
    ) -> Result<Self, ConfigError> {
        timeout_at(deadline, async {
            let lock = fs.lock_local_configuration().await;
            let activation_lock = Arc::new(lock_configuration(fs).await?);
            let journals = fs
                .journals()
                .map_err(|source| journal_error(Path::new(JOURNAL_DIR), source))?;
            if let Some(path) = journals.into_iter().next() {
                return Err(ConfigError::ServiceRecoveryPending(path));
            }
            check_deadline(deadline)?;
            Ok(Self {
                _lock: lock,
                activation_lock,
            })
        })
        .await
        .map_err(|_| ConfigError::TimedOut)?
    }

    /// Recover Dovecot credentials even if the independent listener or SMTP
    /// policy journal is waiting for Postfix to become available.
    pub(crate) async fn acquire_mail_credentials(
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        deadline: Instant,
    ) -> Result<Self, ConfigError> {
        timeout_at(deadline, async {
            let lock = fs.lock_local_configuration().await;
            let activation_lock = Arc::new(lock_configuration(fs).await?);
            if !mail::allows_credential_recovery(fs)? {
                return Err(ConfigError::ServiceRecoveryPending(mail::JOURNAL.into()));
            }
            let path = Path::new(mail::CREDENTIAL_JOURNAL);
            if fs
                .path_exists(path)
                .map_err(|source| journal_error(path, source))?
            {
                Box::pin(mail::recover_locked(fs, runner, path)).await?;
            }
            Ok(Self {
                activation_lock,
                _lock: lock,
            })
        })
        .await
        .map_err(|_| ConfigError::TimedOut)?
    }

    pub(crate) fn is_smtp_recovery(error: &ConfigError) -> bool {
        matches!(error, ConfigError::ServiceRecoveryPending(path)
            if path == Path::new(crate::mail::SMTP_POLICY_JOURNAL) || path == Path::new(mail::JOURNAL))
    }

    pub(crate) async fn acquire(
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        deadline: Instant,
        health: &RecoveryHealth,
    ) -> Result<Self, ConfigError> {
        let lock = timeout_at(deadline, fs.lock_local_configuration())
            .await
            .map_err(|_| ConfigError::TimedOut)?;
        check_deadline(deadline)?;
        let activation_lock = prepare_configuration(fs, runner, health).await?;
        check_deadline(deadline)?;
        Ok(Self {
            activation_lock,
            _lock: lock,
        })
    }
}

impl ConfigTxn {
    pub fn new(fs: FsRoot) -> Self {
        Self {
            fs,
            files: Vec::new(),
            staged_paths: Default::default(),
            saved_vhosts_with_live_dependencies: BTreeSet::new(),
            tests: Vec::new(),
            reloads: Vec::new(),
            login_expiry: None,
            account_deletion: None,
            site_docroot: None,
            staged_app: None,
            wordpress_cutover: None,
            remote_mysql_revocation: None,
            phpmyadmin: None,
            ftp_publication: None,
            webmail_readiness: None,
            require_active_services: false,
            require_active_nginx: false,
            existing_php_pool: None,
            uninstalled_php_pools: Vec::new(),
            uninstalled_php_versions: BTreeSet::new(),
            php_destinations: BTreeSet::new(),
            php_pool_switch: false,
            nginx_alias_update: false,
            site_tools_update: false,
            rebuild: false,
            queue_workers: Vec::new(),
            offline_php_retirement: false,
            page_cache_quotas: Vec::new(),
        }
    }

    pub(crate) fn for_rebuild(fs: FsRoot) -> Self {
        let mut txn = Self::new(fs);
        txn.rebuild = true;
        txn
    }

    pub(crate) fn require_php_destination(&mut self, version: &str) {
        self.php_destinations.insert(version.to_owned());
    }

    pub(crate) fn require_ftp_publication(&mut self, root: PathBuf) {
        self.ftp_publication = Some(root);
    }

    pub(crate) fn require_webmail_readiness(&mut self, host: String) {
        self.webmail_readiness = Some(host);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.files.is_empty() && self.queue_workers.is_empty() && self.page_cache_quotas.is_empty()
    }

    pub(crate) fn stage_page_cache_quota(&mut self, change: crate::site::page_cache::QuotaChange) {
        self.page_cache_quotas.push(change);
    }

    pub(crate) fn append_quota_files(&mut self, other: Self) -> io::Result<()> {
        // Each account is prepared on its own so a discovery error cannot leave
        // half of that account's files in the shared transaction.
        if !self.staged_paths.is_disjoint(&other.staged_paths) {
            return Err(io::Error::other("overlapping account quota files"));
        }
        self.staged_paths.extend(other.staged_paths);
        self.files.extend(other.files);
        self.saved_vhosts_with_live_dependencies
            .extend(other.saved_vhosts_with_live_dependencies);
        Ok(())
    }

    pub fn stage(
        &mut self,
        path: impl AsRef<Path>,
        bytes: impl Into<Vec<u8>>,
        mode: u32,
        owner: Owner,
    ) -> io::Result<()> {
        self.stage_file(
            path.as_ref(),
            Some(StagedContent {
                source: StagedSource::Bytes(bytes.into()),
                mode,
                owner,
            }),
        )
    }

    pub(crate) fn stage_rendered(
        &mut self,
        path: &Path,
        render: impl Fn(&FsRoot) -> io::Result<Vec<u8>> + Send + Sync + 'static,
        mode: u32,
        owner: Owner,
    ) -> io::Result<()> {
        self.stage_file(
            path,
            Some(StagedContent {
                source: StagedSource::Render(Box::new(render)),
                mode,
                owner,
            }),
        )
    }

    pub fn stage_removal(&mut self, path: impl AsRef<Path>) -> io::Result<()> {
        self.stage_file(path.as_ref(), None)
    }

    pub(crate) fn stage_tool_link(&mut self, path: &Path, target: PathBuf) -> io::Result<()> {
        if !tools::valid_link_target(path, Some(&target)) {
            return Err(io::Error::other("invalid tool symlink"));
        }
        self.stage_file(
            path,
            Some(StagedContent {
                source: StagedSource::Symlink(target),
                mode: 0,
                owner: Owner { uid: 0, gid: 0 },
            }),
        )
    }

    pub(crate) fn stage_waf_include_link(&mut self) -> io::Result<()> {
        self.stage_file(
            Path::new(crate::modsecurity::ENABLED),
            Some(StagedContent {
                source: StagedSource::Symlink(PathBuf::from(crate::modsecurity::audit::AUDIT_DIR)),
                mode: 0,
                owner: Owner { uid: 0, gid: 0 },
            }),
        )
    }

    /// Validate a saved vhost after publishing the staged files it references.
    pub(crate) fn stage_saved_vhost_with_live_dependencies(
        &mut self,
        path: &Path,
        bytes: impl Into<Vec<u8>>,
        mode: u32,
        owner: Owner,
    ) -> io::Result<()> {
        let path = file_path(path)?;
        if !is_disabled_vhost(&path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a saved vhost",
            ));
        }
        self.stage(&path, bytes, mode, owner)?;
        self.saved_vhosts_with_live_dependencies.insert(path);
        Ok(())
    }

    fn stage_file(&mut self, path: &Path, content: Option<StagedContent>) -> io::Result<()> {
        let path = file_path(path)?;
        if !self.staged_paths.insert(path.clone()) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "file is already staged",
            ));
        }
        self.files.push(StagedFile { path, content });
        Ok(())
    }

    pub fn test(&mut self, command: Command) {
        self.tests.push(command);
    }

    /// Run the destination validator before removing the source pool file.
    pub(crate) fn test_php_switch(&mut self, destination_test: Command) {
        self.tests.insert(0, destination_test);
        self.php_pool_switch = true;
    }

    pub(crate) fn nginx_alias_update(&mut self) {
        self.nginx_alias_update = true;
    }

    pub(crate) fn site_tools_update(&mut self) {
        self.site_tools_update = true;
    }

    pub(crate) fn set_login_expiry(&mut self, expiry: LoginExpiry) {
        self.login_expiry = Some(expiry);
    }

    pub(crate) fn set_account_deletion(&mut self, deletion: AccountDeletion) {
        self.account_deletion = Some(deletion);
    }

    pub(crate) fn set_site_docroot(&mut self, site: SiteDocroot) {
        self.site_docroot = Some(site);
    }

    fn stage_nginx_probe(&mut self) -> Result<String, ConfigError> {
        let (previous, socket) = read_nginx_probe(&self.fs)?;
        let path = Path::new(NGINX_PROBE_CONFIG);
        let mut random = [0; 16];
        let generation = (|| {
            if socket != NGINX_PROBE_SOCKET {
                return Err(io::Error::other("nginx generation probe needs migration"));
            }
            SystemRandom::new()
                .fill(&mut random)
                .map_err(|_| io::Error::other("random generation unavailable"))?;
            let generation = HEXLOWER.encode(&random);
            if generation == previous {
                return Err(io::Error::other("nginx generation matched the previous ID"));
            }
            self.stage(
                path,
                nginx_probe_config(&generation),
                0o644,
                Owner {
                    uid: geteuid().as_raw(),
                    gid: getegid().as_raw(),
                },
            )?;
            self.files.rotate_right(1);
            for reload in &mut self.reloads {
                if reload.targets_nginx()
                    && let Some(paths) = &mut reload.paths
                {
                    paths.push(path.to_owned());
                }
            }
            Ok::<_, io::Error>(generation)
        })();
        generation.map_err(|source| ConfigError::File {
            action: "stage nginx generation",
            path: path.to_owned(),
            source,
        })
    }

    /// Require an active unit after applying config, including units inactive at staging.
    pub(crate) fn require_active_services(&mut self) {
        self.require_active_services = true;
    }

    pub(crate) fn require_active_nginx(&mut self) {
        self.require_active_nginx = true;
    }

    pub(crate) fn set_phpmyadmin_activation(&mut self, activation: PhpMyAdminActivation) {
        self.phpmyadmin = Some(activation);
    }

    /// Register a reload that depends on the entire staged configuration.
    pub fn reload(&mut self, command: Command) {
        self.reloads.push(Reload {
            command,
            paths: None,
            php_pool: None,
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
        if paths.is_empty() || !paths.iter().all(|path| self.staged_paths.contains(path)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reload dependencies must identify staged files",
            ));
        }
        self.reloads.push(Reload {
            command,
            paths: Some(paths),
            php_pool: None,
        });
        Ok(())
    }

    pub(crate) fn apply_php_pool<'a>(
        &mut self,
        command: Command,
        pool: &'a Path,
        dependencies: impl IntoIterator<Item = &'a Path>,
    ) -> io::Result<()> {
        self.reload_for(command, std::iter::once(pool).chain(dependencies))?;
        if let Some(reload) = self.reloads.last_mut() {
            reload.php_pool = Some(pool.to_owned());
        }
        Ok(())
    }

    pub(crate) fn restart_php_pool(&mut self, command: Command, pool: &Path) -> io::Result<()> {
        self.apply_php_pool(command, pool, None)
    }

    pub(crate) fn allow_offline_php_retirement(&mut self) {
        self.offline_php_retirement = true;
    }

    pub(crate) fn check_existing_php_pool(&mut self, user: &str) {
        self.existing_php_pool = Some(user.to_owned());
    }

    pub(crate) fn check_uninstalled_php_pool(&mut self, user: &str, version: String) {
        self.uninstalled_php_pools.push((user.to_owned(), version));
    }

    pub(crate) fn check_uninstalled_php_version(&mut self, version: &str) {
        self.uninstalled_php_versions.insert(version.to_owned());
    }

    #[cfg(test)]
    pub(crate) fn set_service_timeout(&mut self, timeout: Duration) {
        for reload in &mut self.reloads {
            reload.command.timeout = timeout;
        }
    }

    /// Apply within the request deadline, allowing rollback to finish after it.
    pub async fn apply(
        self,
        runner: Arc<dyn CommandRunner>,
        deadline: Instant,
        health: RecoveryHealth,
    ) -> Result<(), ConfigError> {
        self.check_commands()?;

        // Expired or cancelled waiters must never acquire the lock and write later.
        let lock = timeout_at(deadline, self.fs.lock_local_configuration())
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

    fn check_commands(&self) -> Result<(), ConfigError> {
        if self.offline_php_retirement
            && self.reloads.is_empty()
            && !self.queue_workers.is_empty()
            && !self.tests.is_empty()
        {
            return Ok(());
        }
        if self.tests.is_empty()
            && self.reloads.is_empty()
            && (self.rebuild
                || (self.files.is_empty()
                    && self.queue_workers.is_empty()
                    && !self.page_cache_quotas.is_empty()))
        {
            return Ok(());
        }
        if self.disabled_vhost().is_some()
            || self.disabled_php_switch().is_some()
            || (self.tests.is_empty()
                && self.reloads.is_empty()
                && quota_offline_paths(self.files.iter().map(|file| file.path.as_path()))
                && self.files.iter().all(|file| {
                    crate::account_quota::is_bandwidth_marker(&file.path)
                        || (file.content.is_some()
                            && (crate::account_quota::is_policy_path(&file.path)
                                || self
                                    .saved_vhosts_with_live_dependencies
                                    .contains(&file.path)))
                }))
            || (self.tests.is_empty()
                && self.reloads.is_empty()
                && webmail_offline_paths(self.files.iter().map(|file| file.path.as_path()))
                && self.files.iter().all(|file| {
                    crate::webmail::is_config_file(&file.path)
                        || self
                            .saved_vhosts_with_live_dependencies
                            .contains(&file.path)
                }))
            || (self.tests.is_empty()
                && self.reloads.is_empty()
                && matches!(self.files.as_slice(), [file]
                    if file.content.is_some()
                        && (appinstall::is_install_manifest(&file.path)
                            || crate::cron::is_schedule_state(&file.path)
                            || crate::ftp::is_registry(&file.path)
                            || crate::dns::replica::is_fence(&file.path)
                            || file.path == Path::new(crate::php_versions::DEFAULT_PATH))))
            || (self.tests.is_empty()
                && self.reloads.is_empty()
                && !self.uninstalled_php_pools.is_empty()
                && matches!(self.files.as_slice(), [saved, live]
                    if saved.content.is_some() && live.content.is_none()
                        && is_php_pool_disable(&saved.path, &live.path)))
        {
            return Ok(());
        }
        if !self.tests.is_empty()
            && self.reloads.is_empty()
            && matches!(self.files.as_slice(), [preferences, source]
                if preferences.content.is_some() && source.content.is_some()
                    && is_php_repository_configuration(&preferences.path, &source.path))
        {
            return Ok(());
        }
        if self.php_pool_switch
            && !matches!(self.files.as_slice(), [probes @ .., new, old]
                if probes.iter().all(|file| file.content.is_some())
                    && new.content.is_some() && old.content.is_none())
        {
            return Err(ConfigError::MissingCommand("PHP-FPM pool switch staging"));
        }
        if (self.login_expiry.is_some() || self.account_deletion.is_some())
            && self.tests.is_empty()
            && self.reloads.is_empty()
        {
            return Ok(());
        }
        if !self.queue_workers.is_empty() && self.tests.is_empty() && self.reloads.is_empty() {
            return Ok(());
        }
        if self.tests.is_empty() {
            return Err(ConfigError::MissingCommand("config test"));
        }
        if self.reloads.is_empty()
            && self.phpmyadmin.is_none()
            && !self.files.iter().any(StagedFile::is_symlink)
        {
            return Err(ConfigError::MissingCommand("reload"));
        }
        Ok(())
    }

    fn disabled_vhost(&self) -> Option<(&Path, &StagedContent)> {
        match self.files.as_slice() {
            [file]
                if !self.rebuild
                    && self.tests.is_empty()
                    && self.reloads.is_empty()
                    && is_disabled_vhost(&file.path) =>
            {
                Some((&file.path, file.content.as_ref()?))
            }
            _ => None,
        }
    }

    fn disabled_php_switch(&self) -> Option<(&str, &Path, &StagedContent)> {
        let [destination, source] = self.files.as_slice() else {
            return None;
        };
        if !self.rebuild
            && self.tests.is_empty()
            && self.reloads.is_empty()
            && source.content.is_none()
            && is_disabled_php_switch(&destination.path, &source.path)
        {
            let (version, _) = disabled_php_pool(&destination.path)?;
            return Some((version, &destination.path, destination.content.as_ref()?));
        }
        None
    }

    // The caller holds both locks from discovery through commit and runs in a
    // worker that stays alive if the RPC waiter is cancelled.
    pub(crate) async fn apply_locked(
        self,
        guard: &ConfigGuard,
        runner: &dyn CommandRunner,
        deadline: Instant,
        health: &RecoveryHealth,
    ) -> Result<(), ConfigError> {
        self.check_commands()?;
        // Keep the combined apply and rollback state off the caller's stack.
        Box::pin(self.apply_prepared(
            &guard.activation_lock,
            runner,
            deadline,
            health,
            remove_journal,
        ))
        .await
    }

    pub(crate) fn revoke_remote_mysql(
        &mut self,
        revoke: impl Future<Output = Result<(), ConfigError>> + Send + 'static,
    ) {
        self.remote_mysql_revocation = Some(Box::pin(revoke));
    }

    pub(crate) fn stage_app(&mut self, app: StagedApp) {
        self.staged_app = Some(app);
    }

    pub(crate) fn gate_app_publication(
        &mut self,
        verify_gate: impl Future<Output = Result<(), ConfigError>> + Send + 'static,
        verify_site: impl Future<Output = Result<(), ConfigError>> + Send + 'static,
    ) {
        self.wordpress_cutover = Some(AppCutover {
            verify_gate: Box::pin(verify_gate),
            verify_site: Box::pin(verify_site),
        });
    }

    async fn apply_inner(
        self,
        runner: &dyn CommandRunner,
        deadline: Instant,
        health: &RecoveryHealth,
        finish_commit: impl FnOnce(&FsRoot, &Path) -> Result<(), ConfigError> + Send + 'static,
    ) -> Result<(), ConfigError> {
        let activation_lock = prepare_configuration(&self.fs, runner, health).await?;
        Box::pin(self.apply_prepared(&activation_lock, runner, deadline, health, finish_commit))
            .await
    }

    async fn apply_prepared(
        mut self,
        activation_lock: &Arc<nix::fcntl::Flock<std::fs::File>>,
        runner: &dyn CommandRunner,
        deadline: Instant,
        health: &RecoveryHealth,
        finish_commit: impl FnOnce(&FsRoot, &Path) -> Result<(), ConfigError> + Send + 'static,
    ) -> Result<(), ConfigError> {
        if self.rebuild {
            for file in &self.files {
                check_deadline(deadline)?;
                if let Some(content) = &file.content {
                    let bytes = || content.saved_bytes(&self.fs, &file.path);
                    if is_disabled_vhost(&file.path) {
                        check_disabled_vhost(&self.fs, runner, &bytes()?, deadline).await?;
                    } else if let Some((version, _)) = disabled_php_pool(&file.path) {
                        check_disabled_php_pool(&self.fs, runner, version, &bytes()?, deadline)
                            .await?;
                    }
                }
            }
        }
        if let Some((version, path, pool)) = self.disabled_php_switch() {
            require_php_boot_enablement(
                runner,
                &format!("php{version}-fpm.service"),
                Duration::from_secs(10),
                deadline,
            )
            .await?;
            check_disabled_php_pool(
                &self.fs,
                runner,
                version,
                &pool.saved_bytes(&self.fs, path)?,
                deadline,
            )
            .await?;
        }
        if let Some((path, vhost)) = self.disabled_vhost().or_else(|| {
            self.nginx_alias_update
                .then(|| {
                    self.files
                        .iter()
                        .find(|file| is_disabled_vhost(&file.path))
                        .and_then(|file| Some((file.path.as_path(), file.content.as_ref()?)))
                })
                .flatten()
        }) {
            check_disabled_vhost(
                &self.fs,
                runner,
                &vhost.saved_bytes(&self.fs, path)?,
                deadline,
            )
            .await?;
        }
        // Request-time markers must remain unchanged while validators and the
        // nginx generation probe can still reject the candidate configuration.
        self.files
            .sort_by_key(|file| crate::account_quota::is_bandwidth_marker(&file.path));
        let nginx_generation = if self.disabled_vhost().is_some() {
            None
        } else if self.require_active_nginx
            || self.files.iter().any(|file| {
                file.path.starts_with("/etc/nginx")
                    && !(self.rebuild && is_disabled_vhost(&file.path))
                    && !crate::account_quota::is_bandwidth_marker(&file.path)
                    && !self
                        .saved_vhosts_with_live_dependencies
                        .contains(&file.path)
            })
        {
            if !self
                .tests
                .iter()
                .any(|command| command.program == "/usr/sbin/nginx" && command.args == ["-t"])
            {
                return Err(ConfigError::MissingCommand("nginx config test"));
            }
            if !self.reloads.iter().any(Reload::targets_nginx) {
                return Err(ConfigError::MissingCommand("nginx reload"));
            }
            Some(self.stage_nginx_probe()?)
        } else {
            None
        };
        let Self {
            fs,
            files,
            staged_paths: _,
            saved_vhosts_with_live_dependencies,
            tests,
            reloads,
            login_expiry,
            account_deletion,
            site_docroot,
            staged_app,
            wordpress_cutover,
            remote_mysql_revocation,
            phpmyadmin,
            ftp_publication,
            webmail_readiness,
            require_active_services,
            require_active_nginx,
            existing_php_pool,
            uninstalled_php_pools,
            uninstalled_php_versions,
            php_destinations,
            php_pool_switch,
            nginx_alias_update,
            site_tools_update,
            rebuild,
            mut queue_workers,
            offline_php_retirement: _,
            page_cache_quotas,
        } = self;
        for (user, version) in uninstalled_php_pools {
            match php_socket_listening(&fs, &user, deadline).await? {
                Some(false) => (),
                Some(true) => return Err(ConfigError::PhpUninstalledRunning(version)),
                None => return Err(ConfigError::TimedOut),
            }
        }
        for version in uninstalled_php_versions {
            rebuild_php::check_uninstalled_version(runner, &version, deadline).await?;
        }
        check_deadline(deadline)?;
        let prepare_fs = fs.clone();
        let prepare_reloads = reloads.clone();
        let prepare_tests = tests.clone();
        let staged_app = staged_app.map(Arc::new);
        let app_record = staged_app.as_ref().map(|app| app.record.clone());
        let gated_app = wordpress_cutover.is_some();
        queue::snapshot(&fs, runner, &mut queue_workers, deadline).await?;
        let (mut journal, files) = spawn_blocking(move || {
            let mut journal = plan_journal(
                &prepare_fs,
                &files,
                &prepare_reloads,
                &prepare_tests,
                JournalEffects {
                    login_expiry,
                    account_deletion,
                    phpmyadmin,
                    rebuild,
                    queue_workers,
                    page_cache_quotas,
                    php_host: None,
                },
                deadline,
            )?;
            journal.php_pool_switch = php_pool_switch;
            journal.nginx_alias_update = nginx_alias_update;
            journal.site_tools_update = site_tools_update;
            if site_docroot.is_some() {
                journal.version = SITE_DOCROOT_JOURNAL_VERSION;
                journal.site_docroot = site_docroot;
            }
            if app_record.is_some() {
                journal.version = APP_JOURNAL_VERSION;
                journal.app_publication = app_record;
            }
            journal.wordpress_cutover = gated_app;
            Ok::<_, ConfigError>((journal, files))
        })
        .await??;
        for service in journal.services.iter().flatten() {
            ensure_php_stop_policy(&fs, runner, &service.unit, deadline).await?;
        }
        let site_transaction = journal.is_site_transaction();
        let baseline = if site_transaction {
            prepare_nginx_probe_directory(&fs)?;
            let command =
                Command::new("/usr/sbin/nginx", Duration::from_secs(10)).args(["-t", "-q"]);
            let output =
                match run_before_deadline(runner, &command, "existing config test", deadline).await
                {
                    Ok(output) | Err(ConfigError::CommandExit { output, .. }) => output,
                    Err(error) => return Err(error),
                };
            nginx_conflicts(&output)?
        } else {
            HashMap::new()
        };
        if !site_transaction || rebuild {
            snapshot_services(&mut journal, runner, deadline).await?;
        }
        if rebuild || !php_destinations.is_empty() {
            let staged_writes: HashSet<_> = files
                .iter()
                .filter(|file| file.content.is_some())
                .map(|file| file.path.as_path())
                .collect();
            for (command, service) in journal
                .reloads
                .iter()
                .zip(journal.services.iter().flatten())
            {
                if let Some(version) = php_service_version(&service.unit)
                    && (php_destinations.contains(version)
                        || rebuild
                            && service.was_active == Some(false)
                            && command
                                .php_pools(service)
                                .any(|(path, _)| staged_writes.contains(path)))
                {
                    require_php_boot_enablement(runner, &service.unit, service.timeout, deadline)
                        .await?;
                }
            }
        }
        if php_pool_switch {
            let services = journal.services.as_deref().unwrap_or_default();
            let Some(destination) = services.last() else {
                return Err(ConfigError::MissingCommand("PHP-FPM switch services"));
            };
            if require_active_services
                && let Some(service) = services
                    .iter()
                    .find(|service| service.was_active != Some(true))
            {
                return Err(ConfigError::ServiceInactive(service.unit.clone()));
            }
            require_php_boot_enablement(runner, &destination.unit, destination.timeout, deadline)
                .await?;
        }
        check_deadline(deadline)?;
        // Publish the staging record before copying or writing any live files.
        // Site service states are recorded after validation, before applying.
        let publish_fs = fs.clone();
        let (path, journal) = spawn_blocking(move || {
            let bytes = journal.encode(&publish_fs, Path::new(JOURNAL_DIR))?;
            let path = publish_fs
                .create_journal(&bytes, journal.rebuild)
                .map_err(|source| journal_error(Path::new(JOURNAL_DIR), source))?;
            Ok::<_, ConfigError>((path, journal))
        })
        .await??;
        let install_fs = fs.clone();
        let install_path = path.clone();
        let attempted = SyncMutex::new(Vec::new());
        let result = async {
            let journal = if journal.queue_workers.is_empty() {
                journal
            } else {
                let mut journal = journal;
                journal.queue_workers_touched = true;
                let journal = persist(&fs, &path, journal).await?;
                queue::drain(activation_lock, runner, &journal.queue_workers, deadline).await?;
                journal
            };
            let mut files = files;
            let marker_index = files
                .partition_point(|file| !crate::account_quota::is_bandwidth_marker(&file.path));
            let markers = files.split_off(marker_index);
            let deferred_removal = if php_pool_switch { files.pop() } else { None };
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
            if !journal.page_cache_quotas.is_empty() {
                let quota_fs = fs.clone();
                let quota_path = path.clone();
                journal = spawn_blocking(move || {
                    check_deadline(deadline)?;
                    journal.page_cache_quotas_started = true;
                    journal.store(&quota_fs, &quota_path)?;
                    for change in &journal.page_cache_quotas {
                        check_deadline(deadline)?;
                        change.write(&quota_fs, false).map_err(|source| {
                            page_cache_quota_error("apply page cache quota", source)
                        })?;
                    }
                    Ok::<_, ConfigError>(journal)
                })
                .await??;
            }
            for saved in saved_vhosts_with_live_dependencies {
                check_deadline(deadline)?;
                let mut contents = Vec::new();
                fs.open_trusted_file(&saved, 0o022)
                    .and_then(|mut file| file.read_to_end(&mut contents))
                    .map_err(|source| ConfigError::File {
                        action: "read staged saved vhost for validation",
                        path: saved,
                        source,
                    })?;
                check_disabled_vhost(&fs, runner, &contents, deadline).await?;
            }
            if let Some(expiry) = journal.login_expiry.clone() {
                let expiry_fs = fs.clone();
                let expiry_path = path.clone();
                journal = spawn_blocking(move || {
                    expiry.apply(&expiry_fs, deadline, |progress| {
                        journal.expiry_write = Some(progress);
                        journal.store(&expiry_fs, &expiry_path)
                    })?;
                    Ok::<_, ConfigError>(journal)
                })
                .await??;
            }
            let mut validators = tests.iter();
            if let Some(removal) = deferred_removal {
                let validator = validators.next().ok_or(ConfigError::MissingCommand(
                    "destination PHP-FPM config test",
                ))?;
                run_before_deadline(runner, validator, "config test", deadline).await?;
                let fs = fs.clone();
                let path = path.clone();
                journal = spawn_blocking(move || {
                    let index = journal.backups.len() - 1;
                    record_write(&fs, &path, &mut journal, index + 1, deadline)?;
                    removal
                        .write(&fs, &journal.backups[index])
                        .map_err(|source| ConfigError::File {
                            action: "remove old PHP-FPM pool",
                            path: removal.path,
                            source,
                        })?;
                    Ok::<_, ConfigError>(journal)
                })
                .await??;
            }
            let replica_reload = reloads.iter().any(|reload| {
                crate::dns::reload_domain(&reload.command).is_some_and(|(_, mode)| {
                    matches!(
                        mode,
                        crate::dns::ReloadMode::Replica | crate::dns::ReloadMode::ReplicaOffline
                    )
                })
            });
            for command in validators {
                if replica_reload && crate::dns::is_validator(command) {
                    // PowerDNS validates RRSIGs only after seeing PRESIGNED.
                    // The replica reload sets metadata and validates inside the
                    // journaled apply, before rediscovering the zone registry.
                    continue;
                }
                if nginx_generation.is_some() && command.program == "/usr/sbin/nginx" {
                    prepare_nginx_probe_directory(&fs)?;
                }
                let output = run_before_deadline(runner, command, "config test", deadline).await?;
                if site_transaction
                    && command.program == "/usr/sbin/nginx"
                    && nginx_conflicts(&output)?.iter().any(|(warning, count)| {
                        *count > baseline.get(warning).copied().unwrap_or(0)
                    })
                {
                    return Err(ConfigError::NginxValidation("conflicting server name"));
                }
            }
            if let Some(revoke) = remote_mysql_revocation {
                revoke.await?;
            }
            if journal
                .phpmyadmin
                .as_ref()
                .is_some_and(PhpMyAdminActivation::needs_mount)
            {
                check_deadline(deadline)?;
                if let Some(activation) = &mut journal.phpmyadmin {
                    activation.record_storage_start();
                }
                journal = persist(&fs, &path, journal).await?;
            }
            if let Some(activation) = journal.phpmyadmin.clone() {
                activation.prepare_storage(&fs, runner, deadline).await?;
                let fs = fs.clone();
                spawn_blocking(move || {
                    check_deadline(deadline)?;
                    activation.publish_release(&fs)?;
                    check_deadline(deadline)?;
                    activation.grant_traverse(&fs)
                })
                .await??;
            }
            if let Some(user) = &existing_php_pool {
                verify_php_socket(&fs, user, true, deadline).await?;
            }
            if site_transaction && !rebuild {
                snapshot_services(&mut journal, runner, deadline).await?;
            }
            if !gated_app && let Some(app) = &staged_app {
                journal = publish_staged_app(&fs, &path, journal, app, deadline).await?;
            }
            queue::validate(&fs, runner, &journal.queue_workers, false, deadline).await?;
            let mut first_reload = 0;
            if rebuild {
                first_reload = rebuild_php::service_count(&journal);
                journal = rebuild_php::apply(&fs, &path, runner, journal, deadline).await?;
            }
            for (index, reload) in reloads.iter().enumerate().skip(first_reload) {
                check_deadline(deadline)?;
                journal.reloads_started = Some(index + 1);
                // Wait for the journal write even when the deadline expires.
                // Rollback must observe the final on-disk state of every write.
                journal = persist(&fs, &path, journal).await?;
                let apply_runner = ApplyRunner {
                    runner,
                    reload,
                    attempted: &attempted,
                };
                let command = &journal.reloads[index];
                let mut services = journal
                    .services
                    .iter()
                    .flatten()
                    .filter(|service| command.affects_service(service));
                let mut remaining = reload.command.clone();
                for service in services
                    .clone()
                    .filter(|service| journal.uses_verified_apply(command, service))
                {
                    let mut apply = reload.command.clone();
                    apply.args.truncate(1);
                    apply
                        .args
                        .extend(["--".into(), OsString::from(&service.unit)]);
                    remaining.args.retain(|arg| arg != service.unit.as_str());
                    if php_pool_switch {
                        let (_, user) = command
                            .php_pools(service)
                            .next()
                            .ok_or(ConfigError::MissingCommand("PHP-FPM switch pool"))?;
                        service
                            .apply_php_switch(
                                &fs,
                                &apply_runner,
                                user,
                                index + 1 == reloads.len(),
                                require_active_services,
                                deadline,
                            )
                            .await?;
                        continue;
                    }
                    if let Some(pool) = journal.site_php_reload_pool(command, service) {
                        service
                            .apply_site_php_reload(
                                &fs,
                                &apply_runner,
                                pool,
                                require_active_services,
                                deadline,
                            )
                            .await?;
                        continue;
                    }
                    if service.is_nginx()
                        && let Some(generation) = &nginx_generation
                    {
                        service
                            .apply_nginx(
                                &fs,
                                &apply_runner,
                                generation,
                                command.is_restart(),
                                require_active_services || require_active_nginx,
                                deadline,
                            )
                            .await?;
                        continue;
                    }
                    service
                        .apply_verified(
                            &fs,
                            &apply_runner,
                            command.php_pools(service).collect(),
                            VerifiedApply::Commit {
                                command: &apply,
                                require_active: require_active_services
                                    || service.was_active == Some(true),
                                start_pool: command.starts_php_pool(),
                            },
                            deadline,
                        )
                        .await?;
                }
                if command.systemctl_args().is_none()
                    || remaining.args[1..].iter().any(|arg| arg != "--")
                {
                    if let Some((domain, mode)) = crate::dns::reload_domain(&remaining) {
                        let dns_runner: &dyn CommandRunner = if matches!(
                            mode,
                            crate::dns::ReloadMode::Replica
                                | crate::dns::ReloadMode::ReplicaOffline
                        ) {
                            // Replica metadata can change before the first
                            // control command, so a failed validator needs replay.
                            attempted
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(command.clone());
                            runner
                        } else {
                            &apply_runner
                        };
                        crate::dns::reload(&fs, dns_runner, &domain, mode, deadline).await?;
                    } else if crate::ftp::is_apply(&remaining) {
                        check_deadline(deadline)?;
                        run(&apply_runner, &remaining, "apply FTPS").await?;
                    } else {
                        run_before_deadline(&apply_runner, &remaining, "reload", deadline).await?;
                    }
                }
                if command.starts_waf_timer() {
                    let timer = services
                        .next()
                        .ok_or(ConfigError::MissingCommand("WAF retention timer"))?;
                    if !service_is_active(runner, timer, deadline, "WAF retention timer").await? {
                        return Err(ConfigError::ServiceInactive(timer.unit.clone()));
                    }
                }
                if command.is_restart() && journal.account_deletion.is_some() {
                    for service in
                        services.filter(|service| !journal.uses_verified_apply(command, service))
                    {
                        verify_restart(runner, service, false, deadline).await?;
                    }
                }
            }
            if let Some(host) = &webmail_readiness {
                crate::webmail::verify_readiness(runner, host, deadline).await?;
            }
            if let Some(root) = &ftp_publication {
                // Recovery reapplies the restored registry without checking
                // for the forward transaction's credential.
                timeout_at(deadline, crate::ftp::verify_publication(&fs, runner, root))
                    .await
                    .map_err(|_| ConfigError::TimedOut)?
                    .map_err(|source| ConfigError::File {
                        action: "verify FTPS login publication",
                        path: root.clone(),
                        source,
                    })?;
            }
            if let Some(cutover) = wordpress_cutover {
                let app = staged_app
                    .as_ref()
                    .ok_or(ConfigError::MissingCommand("gated app publication"))?;
                cutover.verify_gate.await?;
                journal = publish_staged_app(&fs, &path, journal, app, deadline).await?;
                cutover.verify_site.await?;
            }
            queue::apply(&fs, runner, &journal.queue_workers, deadline).await?;
            if let Some(app) = &staged_app {
                let app = app.clone();
                let fs = fs.clone();
                spawn_blocking(move || {
                    check_deadline(deadline)?;
                    app.quarantine()
                        .and_then(|()| app.check(&fs))
                        .map_err(|error| app_file_error(&app.record, error))
                })
                .await??;
            }
            if let Some(activation) = journal.phpmyadmin.clone() {
                check_deadline(deadline)?;
                activation.verify(&fs, deadline).await?;
                let fs = fs.clone();
                spawn_blocking(move || {
                    check_deadline(deadline)?;
                    activation.publish(&fs)
                })
                .await??;
            }
            if journal.account_deletion.is_none()
                && let Some(uid) = journal
                    .login_expiry
                    .as_ref()
                    .and_then(LoginExpiry::suspended_uid)
            {
                account::drain_workers(runner, uid, deadline).await?;
            }
            check_deadline(deadline)?;
            if !markers.is_empty() {
                let fs = fs.clone();
                let path = path.clone();
                journal = spawn_blocking(move || {
                    for (index, marker) in (marker_index..).zip(markers) {
                        record_write(&fs, &path, &mut journal, index + 1, deadline)?;
                        marker
                            .write(&fs, &journal.backups[index])
                            .map_err(|source| ConfigError::File {
                                action: "publish bandwidth marker",
                                path: marker.path,
                                source,
                            })?;
                    }
                    Ok::<_, ConfigError>(journal)
                })
                .await??;
            }
            if journal.account_deletion.is_some() {
                journal.phase = Phase::DeletingAccount;
                journal = persist(&fs, &path, journal).await?;
            }
            Ok::<_, ConfigError>(journal)
        }
        .await;
        let attempted = attempted
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut journal = match result {
            Ok(journal) => journal,
            Err(cause) => {
                return Err(with_rollback(
                    cause,
                    rollback(&fs, &path, runner, health, &attempted, staged_app.clone()).await,
                ));
            }
        };

        if let Some(site) = journal.site_docroot.clone() {
            // The journal remains replayable through publication and its directory
            // syncs. The guarded journal removal below is the commit point.
            let stage_fs = fs.clone();
            let stage_path = path.clone();
            let stage_site = site.clone();
            let staged = spawn_blocking(move || stage_site.publication(&stage_fs, &stage_path))
                .await
                .map_err(ConfigError::from)
                .and_then(|result| {
                    result.map_err(|source| {
                        site_file_error(&site, "inspect staged site docroot", source)
                    })
                });
            let publication = match staged {
                Ok(publication) => publication,
                Err(cause) => {
                    return Err(with_rollback(
                        cause,
                        rollback_loaded(
                            &fs,
                            &path,
                            runner,
                            journal,
                            health,
                            &attempted,
                            staged_app.clone(),
                        )
                        .await,
                    ));
                }
            };
            journal.phase = Phase::PublishingSite;
            journal.site_publication = Some(publication);
            journal = match persist(&fs, &path, journal).await {
                Ok(journal) => journal,
                Err(cause) => {
                    return Err(with_rollback(
                        cause,
                        rollback(&fs, &path, runner, health, &attempted, staged_app.clone()).await,
                    ));
                }
            };
            let publish_fs = fs.clone();
            let publish_path = path.clone();
            let published = async {
                spawn_blocking(move || {
                    check_deadline(deadline)?;
                    site.publish(&publish_fs, &publish_path)
                        .map_err(|source| site_file_error(&site, "publish site docroot", source))
                })
                .await??;
                check_deadline(deadline)
            }
            .await;
            if let Err(cause) = published {
                return Err(with_rollback(
                    cause,
                    rollback_loaded(
                        &fs,
                        &path,
                        runner,
                        journal,
                        health,
                        &attempted,
                        staged_app.clone(),
                    )
                    .await,
                ));
            }
        }

        if let Some(deletion) = &journal.account_deletion {
            if let Err(cause) = deletion.prepare(&fs, runner, deadline).await {
                return Err(with_rollback(
                    cause,
                    rollback_loaded(
                        &fs,
                        &path,
                        runner,
                        journal,
                        health,
                        &attempted,
                        staged_app.clone(),
                    )
                    .await,
                ));
            }
            let snapshot_fs = fs.clone();
            let snapshot_path = path.clone();
            let deleted = spawn_blocking(move || {
                let mut journal = journal;
                let deletion = journal.account_deletion.as_mut().ok_or_else(|| {
                    journal_error(&snapshot_path, io::Error::other("missing account deletion"))
                })?;
                let locks = deletion.capture(&snapshot_fs, deadline)?;
                if let Some(expiry) = &journal.login_expiry {
                    deletion.keep_original_expiry(expiry)?;
                }
                check_deadline(deadline)?;
                journal.store(&snapshot_fs, &snapshot_path)?;
                let result = journal
                    .account_deletion
                    .as_ref()
                    .ok_or_else(|| {
                        journal_error(&snapshot_path, io::Error::other("missing account deletion"))
                    })?
                    .apply(&snapshot_fs, &locks, deadline);
                Ok::<_, ConfigError>((journal, result))
            })
            .await?;
            let (journal, result) = match deleted {
                Ok(deleted) => deleted,
                Err(cause) => {
                    return Err(with_rollback(
                        cause,
                        rollback(&fs, &path, runner, health, &attempted, staged_app.clone()).await,
                    ));
                }
            };
            let completion =
                account_deletion_complete(&fs, &path, &journal, runner, deadline).await;
            if matches!(completion, Ok(true)) {
                health
                    .clear_hosted_worker_errors(&journal.queue_workers)
                    .await;
                if let Err(error) = record_commit(&fs, &path, journal, finish_commit).await {
                    let mut report = RecoveryReport::default();
                    record_service_error(&mut report, "lpanel-agent", error.to_string());
                    health.record(report).await;
                    return Err(error);
                }
                if let Err(error) = result {
                    tracing::warn!(%error, "account deletion committed after verifying local account records");
                }
                return Ok(());
            }
            let cause = result.err().unwrap_or_else(|| {
                completion.err().unwrap_or_else(|| {
                    journal_error(
                        &path,
                        io::Error::other("local account records remain after deletion"),
                    )
                })
            });
            return Err(with_rollback(
                cause,
                rollback_loaded(
                    &fs,
                    &path,
                    runner,
                    journal,
                    health,
                    &attempted,
                    staged_app.clone(),
                )
                .await,
            ));
        }

        // Record the commit before deleting rollback keys, and keep the
        // committed journal available to retry cleanup after an interruption.
        if journal.tls_key_snapshots().next().is_some() {
            if let Err(cause) = check_deadline(deadline) {
                return Err(with_rollback(
                    cause,
                    rollback_loaded(
                        &fs,
                        &path,
                        runner,
                        journal,
                        health,
                        &attempted,
                        staged_app.clone(),
                    )
                    .await,
                ));
            }
            let result = record_commit(&fs, &path, journal, finish_commit).await;
            if let Err(error) = &result {
                let mut report = RecoveryReport::default();
                record_service_error(&mut report, "lpanel-agent", error.to_string());
                health.record(report).await;
            }
            return result;
        }

        // Keep a durable copy until the active journal's unlink is confirmed.
        // If unlink succeeded but its sync failed, the guard prevents startup
        // from ignoring the transaction even if we cannot rearm or restore it.
        let commit_fs = fs.clone();
        let commit_path = path.clone();
        let guard_path = path.with_extension(COMMIT_GUARD_EXTENSION);
        let commit_guard_path = guard_path.clone();
        let result = spawn_blocking(move || {
            let result = commit_guarded(
                deadline,
                || journal.store(&commit_fs, &commit_guard_path),
                || finish_commit(&commit_fs, &commit_path),
            );
            (journal, result)
        })
        .await;
        let (journal, cause) = match result {
            Ok((journal, Ok(()))) => {
                health
                    .clear_hosted_worker_errors(&journal.queue_workers)
                    .await;
                if let Err(error) = record_commit(&fs, &guard_path, journal, remove_journal).await {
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
                    rollback(&fs, &path, runner, health, &attempted, staged_app.clone()).await,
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
        let mut failures = rollback_loaded(
            &fs,
            &path,
            runner,
            journal,
            health,
            &attempted,
            staged_app.clone(),
        )
        .await;
        if let Err(error) = rearm {
            failures.push(error);
        }
        Err(with_rollback(cause, failures))
    }
}

async fn publish_staged_app(
    fs: &FsRoot,
    path: &Path,
    mut journal: Journal,
    app: &Arc<StagedApp>,
    deadline: Instant,
) -> Result<Journal, ConfigError> {
    check_deadline(deadline)?;
    journal.app_publication_started = true;
    let journal = persist(fs, path, journal).await?;
    let app = app.clone();
    let fs = fs.clone();
    spawn_blocking(move || {
        check_deadline(deadline)?;
        app.publish(&fs)
            .map_err(|error| app_file_error(&app.record, error))
    })
    .await??;
    Ok(journal)
}

fn is_php_repository_configuration(preferences: &Path, source: &Path) -> bool {
    preferences == Path::new(crate::php_versions::PREFERENCES_PATH)
        && source == Path::new(crate::php_versions::SOURCE_PATH)
}

fn commit_guarded(
    deadline: Instant,
    store_guard: impl FnOnce() -> Result<(), ConfigError>,
    finish_commit: impl FnOnce() -> Result<(), ConfigError>,
) -> Result<(), ConfigError> {
    store_guard()?;
    check_deadline(deadline)?;
    finish_commit()
}

pub(crate) fn check_deadline(deadline: Instant) -> Result<(), ConfigError> {
    if Instant::now() >= deadline {
        return Err(ConfigError::TimedOut);
    }
    Ok(())
}

#[derive(Default)]
struct JournalEffects {
    login_expiry: Option<LoginExpiry>,
    account_deletion: Option<AccountDeletion>,
    phpmyadmin: Option<PhpMyAdminActivation>,
    rebuild: bool,
    queue_workers: Vec<queue::Worker>,
    page_cache_quotas: Vec<crate::site::page_cache::QuotaChange>,
    php_host: Option<crate::php_versions::Snapshot>,
}

fn plan_journal(
    fs: &FsRoot,
    files: &[StagedFile],
    reloads: &[Reload],
    validators: &[Command],
    effects: JournalEffects,
    deadline: Instant,
) -> Result<Journal, ConfigError> {
    let JournalEffects {
        login_expiry,
        account_deletion,
        phpmyadmin,
        rebuild,
        queue_workers,
        page_cache_quotas,
        php_host,
    } = effects;
    let directory = Path::new(JOURNAL_DIR);
    let snapshot_group = if rebuild {
        let mut id = [0; 16];
        SystemRandom::new().fill(&mut id).map_err(|_| {
            journal_error(directory, io::Error::other("random generation unavailable"))
        })?;
        Some(format!("{REBUILD_SNAPSHOT_PREFIX}{}", HEXLOWER.encode(&id)))
    } else {
        None
    };
    let mut backups = Vec::with_capacity(files.len());
    for (index, file) in files.iter().enumerate() {
        check_deadline(deadline)?;
        if file.path.starts_with(JOURNAL_DIR)
            || file.path.starts_with(CONFIG_BACKUPS)
            || file.path.starts_with(LEGACY_BACKUP_PARENT)
        {
            return Err(journal_error(
                &file.path,
                io::Error::other("cannot stage agent recovery data"),
            ));
        }
        backups.push(
            match (&snapshot_group, file.is_symlink()) {
                (None, false) if php_host.is_some() => fs.plan_php_host_backup(&file.path),
                (Some(group), false) => fs.plan_rebuild_backup(&file.path, group, index),
                (None, true) => fs.plan_symlink_backup(&file.path),
                (None, false) => fs.plan_backup(&file.path),
                (Some(_), true) => Err(io::Error::other("cannot rebuild tool links")),
            }
            .map_err(|source| ConfigError::File {
                action: "plan backup",
                path: file.path.clone(),
                source,
            })?,
        );
    }
    check_deadline(deadline)?;
    let commands: Vec<_> = reloads.iter().map(JournalCommand::from_reload).collect();
    let mut services =
        services_for(&commands).map_err(|source| journal_error(directory, source))?;
    for service in &mut services {
        service.was_active = Some(false);
    }
    let rebuild_progress = if rebuild && !services.is_empty() {
        Some(rebuild_php::Progress::new(fs, services.len())?)
    } else {
        None
    };
    let mut journal = Journal {
        version: if account_deletion.is_some() {
            if login_expiry.is_some() {
                LOCKED_DELETION_JOURNAL_VERSION
            } else {
                ACCOUNT_DELETION_JOURNAL_VERSION
            }
        } else if login_expiry.is_some() {
            LOGIN_EXPIRY_JOURNAL_VERSION
        } else if backups.iter().any(|backup| {
            backup.symlink().is_some() && backup.path() != Path::new(crate::modsecurity::ENABLED)
        }) {
            TOOL_LINK_JOURNAL_VERSION
        } else {
            JOURNAL_VERSION
        },
        phase: Phase::RollingBack,
        backups_ready: true,
        backups,
        recovery_php_probes: Vec::new(),
        writes_started: None,
        reloads: commands,
        reloads_started: Some(reloads.len()),
        validators: Some(
            validators
                .iter()
                .map(JournalCommand::from_command)
                .collect(),
        ),
        services: Some(services),
        expiry_write: login_expiry.as_ref().map(|_| ExpiryWrite::Pending),
        login_expiry,
        account_deletion,
        site_docroot: None,
        site_publication: None,
        app_publication: None,
        app_publication_started: false,
        wordpress_cutover: false,
        phpmyadmin,
        php_host: php_host.map(Box::new),
        php_pool_switch: false,
        nginx_alias_update: false,
        site_tools_update: false,
        rebuild,
        rebuild_progress,
        queue_workers,
        page_cache_quotas,
        page_cache_quotas_started: false,
        queue_workers_touched: false,
        mail_services_touched: false,
    };
    // Check the full command and backup record before copying snapshots or
    // writing live files. Operation-specific records are checked on publish.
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
    if journal.rebuild {
        check_deadline(deadline)?;
        fs.create_rebuild_snapshots(&journal.backups)
            .map_err(|source| journal_error(path, source))?;
    }
    for entry in &journal.backups {
        check_deadline(deadline)?;
        backup(fs, entry).map_err(|source| ConfigError::File {
            action: "back up",
            path: entry.path().to_owned(),
            source,
        })?;
    }
    journal.backups_ready = true;
    if journal.rebuild
        || journal.has_nginx_probe()
        || journal.is_tool_publication()
        || !journal.queue_workers.is_empty()
        || journal
            .reloads
            .iter()
            .any(|reload| reload.php_pool.is_some())
    {
        journal.writes_started = Some(0);
    }
    journal.store(fs, path)?;
    if let Some(site) = &journal.site_docroot {
        check_deadline(deadline)?;
        site.stage(fs, path)
            .map_err(|source| site_file_error(site, "stage site docroot", source))?;
    }
    let mut probe = None;
    for (index, mut file) in files.into_iter().enumerate() {
        check_deadline(deadline)?;
        file.render(fs).map_err(|source| ConfigError::File {
            action: "render rebuilt configuration",
            path: file.path.clone(),
            source,
        })?;
        record_write(fs, path, &mut journal, index + 1, deadline)?;
        let backup = &journal.backups[index];
        let result = if file.path == Path::new(NGINX_PROBE_CONFIG) {
            // While files are being changed, nginx must not be able to load a
            // partial configuration that advertises either endpoint generation.
            probe = Some(file);
            fs.remove_backed_up(backup)
        } else {
            write(&file, fs, backup)
        };
        result.map_err(|source| ConfigError::File {
            action: "write",
            path: backup.path().to_owned(),
            source,
        })?;
    }
    if let Some(file) = probe {
        check_deadline(deadline)?;
        write(&file, fs, &journal.backups[0]).map_err(|source| ConfigError::File {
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

fn record_write(
    fs: &FsRoot,
    path: &Path,
    journal: &mut Journal,
    count: usize,
    deadline: Instant,
) -> Result<(), ConfigError> {
    check_deadline(deadline)?;
    if journal
        .writes_started
        .is_some_and(|started| !journal.rebuild || started == 0)
    {
        // Rebuild journals can be hundreds of MiB. Record the whole bulk write
        // before its first mutation, then restore all entries if interrupted.
        journal.writes_started = Some(if journal.rebuild {
            journal.backups.len()
        } else {
            count
        });
        journal.store(fs, path)?;
        check_deadline(deadline)?;
    }
    Ok(())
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

fn page_cache_quota_error(action: &'static str, source: io::Error) -> ConfigError {
    ConfigError::File {
        action,
        path: crate::site::page_cache::QUOTA_ROOT.into(),
        source,
    }
}

fn restore(
    fs: &FsRoot,
    path: &Path,
    journal: &mut Journal,
    live_app: Option<&StagedApp>,
) -> Result<Vec<ConfigError>, ConfigError> {
    if !journal.backups_ready {
        return Ok(journal
            .account_deletion
            .as_ref()
            .and_then(|deletion| deletion.restore_home(fs).err())
            .into_iter()
            .collect());
    }
    let mut failures = Vec::new();
    if journal.page_cache_quotas_started {
        for change in journal.page_cache_quotas.iter().rev() {
            if let Err(source) = change.write(fs, true) {
                failures.push(page_cache_quota_error("restore page cache quota", source));
            }
        }
    }
    if let Some(activation) = &journal.phpmyadmin {
        failures.extend(activation.restore(fs));
    }
    for backup in &journal.recovery_php_probes {
        if let Err(source) = fs.restore_backup(backup) {
            failures.push(ConfigError::File {
                action: "restore PHP-FPM recovery probe",
                path: backup.path().to_owned(),
                source,
            });
        }
    }
    if journal.app_publication_started
        && let Some(app) = journal.app_publication.clone()
    {
        let rollback = app.rollback(fs, live_app, |files| {
            if let Some(app) = &mut journal.app_publication {
                app.files = files.clone();
            }
            journal.store(fs, path).map_err(io::Error::other)
        });
        if let Err(error) = rollback {
            failures.push(app_file_error(&app, error));
            if journal.site_copy_cutover() {
                // Keep the maintenance vhost on disk until recovery restores
                // the live tree, including if nginx starts again on reboot.
                return Ok(failures);
            }
        }
    }
    if let Some(site) = &journal.site_docroot {
        if let Some(publication) = journal.site_publication
            && let Err(source) = site.unpublish(fs, path, publication)
        {
            failures.push(site_file_error(site, "unpublish site docroot", source));
        }
        if let Err(source) = SiteDocroot::discard(fs, path) {
            failures.push(site_file_error(site, "discard staged site docroot", source));
        }
    }
    if let Some(deletion) = &journal.account_deletion {
        if journal.phase == Phase::DeletingAccount {
            // Once rollback begins, replay must keep restoring even if the
            // login is still absent and every deletion check would pass.
            journal.phase = Phase::RollingBack;
            journal.store(fs, path)?;
        } else if journal.phase == Phase::RollingBack {
            fs.sync_journals()
                .map_err(|source| journal_error(path, source))?;
        }
        if journal.phase == Phase::RollingBack {
            failures.extend(deletion.restore(fs));
        } else if let Err(error) = deletion.restore_home(fs) {
            // Even a crash before local account removal must not reactivate services with a
            // Ready account's home missing from both locations.
            failures.push(error);
        }
    }
    if journal.has_nginx_probe() {
        let probe = &journal.backups[0];
        // Remove the candidate generation before restoring any files. Restore
        // the previous generation last, after its configuration is in place.
        if journal.may_have_written(probe.path())
            && let Err(source) = fs.remove_backed_up(probe)
        {
            let error = ConfigError::File {
                action: "invalidate nginx generation",
                path: probe.path().to_owned(),
                source,
            };
            if !journal.rebuild && !journal.site_tools_update {
                return Err(error);
            }
            failures.push(error);
        }
    }
    for backup in journal.written_backups().iter().rev() {
        if journal.php_pool_switch
            && journal.started() > 0
            && backup
                .path()
                .file_name()
                .is_some_and(|name| name == "lpanel-probe.conf")
        {
            // A probe pool is service infrastructure. Keep it available for
            // both the restored configuration and future switches.
            continue;
        }
        if backup.path() == Path::new(NGINX_PROBE_CONFIG)
            && failures.iter().any(|error| {
                matches!(error,
                    ConfigError::File { path, .. } if path.starts_with("/etc/nginx")
                        || path == Path::new(crate::site::page_cache::QUOTA_ROOT)
                )
            })
        {
            continue;
        }
        if let Err(source) = fs.restore_backup(backup) {
            failures.push(ConfigError::File {
                action: "restore",
                path: backup.path().to_owned(),
                source,
            });
        }
    }
    if journal.phase != Phase::Staged
        && let Some(expiry) = &journal.login_expiry
        && let Err(error) = expiry.restore(fs, journal.expiry_write)
    {
        failures.push(error);
    }
    Ok(failures)
}

async fn restore_phpmyadmin_storage(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    journal: &Journal,
) -> Vec<ConfigError> {
    if journal.backups_ready
        && let Some(activation) = &journal.phpmyadmin
        && let Err(error) = activation.restore_storage(fs, runner).await
    {
        return vec![error];
    }
    Vec::new()
}

async fn validate_restored_config(
    fs: &FsRoot,
    path: &Path,
    runner: &dyn CommandRunner,
    journal: &Journal,
) -> Vec<ConfigError> {
    if journal.is_tool_publication() {
        // Symlink restoration verifies the saved target, including absent links.
        return Vec::new();
    }
    if journal.rebuild || journal.php_pool_switch || journal.is_offline_config_write() {
        // A rebuild or PHP switch validates each restored service independently.
        // An offline vhost is outside the live nginx configuration.
        return Vec::new();
    }
    if journal.phpmyadmin.is_some() && journal.written_backups().is_empty() {
        return Vec::new();
    }
    if journal.reloads.iter().any(JournalCommand::starts_php_pool) {
        // Unsuspend recovery validates each service before reapplying it.
        return Vec::new();
    }
    let validators = recovery_validators(journal);
    if validators.is_empty()
        && journal.login_expiry.is_none()
        && journal.account_deletion.is_none()
        && journal.queue_workers.is_empty()
    {
        return vec![journal_error(
            path,
            io::Error::other("restored configuration has no known validator"),
        )];
    }
    let mut failures = Vec::new();
    for command in &validators {
        if journal.services.iter().flatten().any(|service| {
            php_service_version(&service.unit).is_some_and(|version| {
                command.program == format!("/usr/sbin/php-fpm{version}").as_str()
            }) && journal
                .reloads
                .iter()
                .any(|reload| journal.site_php_reload_pool(reload, service).is_some())
        }) {
            // A PHP service that may have applied the candidate validates
            // after its probe has been prepared. If no reload was possible,
            // its restored files are still checked as part of rollback.
            if journal.started() > 0 {
                continue;
            }
        }
        if let Err(error) = validate_restored_command(fs, runner, journal, command).await {
            failures.push(error);
        }
    }
    failures
}

async fn validate_restored_command(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    journal: &Journal,
    command: &Command,
) -> Result<(), ConfigError> {
    if journal.has_nginx_probe() && command.program == "/usr/sbin/nginx" {
        prepare_nginx_probe_directory(fs)?;
    }
    if (command.program == "/usr/sbin/nginx"
        || command
            .program
            .as_encoded_bytes()
            .starts_with(b"/usr/sbin/php-fpm"))
        && fs
            .system_path("/etc/systemd/system/lpanel-site-log-storage.service")
            .is_file()
        && journal.written_backups().iter().any(|backup| {
            backup.path().parent() == Some(Path::new(SITES_DIR))
                || backup.path().starts_with("/etc/php")
        })
    {
        // A boot can provision only the candidate sites and pools. Recovery
        // must provision the restored configuration before validating it.
        let storage = crate::site::error_logs::storage_command();
        run(runner, &storage, RESTORED_CONFIG_TEST).await?;
    }
    if crate::modsecurity::is_audit_preflight(command) {
        // Restored nginx validation prepares mounts from the restored vhosts.
        return Ok(());
    }
    if crate::dns::is_validator(command) {
        // PowerDNS runs with automatic zone checks disabled. Before reload,
        // restoring the files is sufficient. After reload, replay checks the
        // restored registry and probes the previous live SOA. A legacy zone
        // set can predate the whole-set validation rule.
        return Ok(());
    }
    if Path::new(&command.program)
        .file_name()
        .is_some_and(|program| program == "nginx")
        && crate::modsecurity::enabled(fs).map_err(|error| {
            journal_error(
                Path::new(crate::modsecurity::ENABLED),
                io::Error::other(error.message),
            )
        })?
    {
        // A reboot may have mounted storage only for the candidate vhosts.
        let storage = crate::modsecurity::audit_storage_command();
        if let Err(error) = run(runner, &storage, RESTORED_CONFIG_TEST).await {
            tracing::warn!(%error, "could not restore optional WAF audit storage");
        }
    }
    run(runner, command, RESTORED_CONFIG_TEST).await
}

async fn validate_restored_service(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    journal: &Journal,
    service: &JournalService,
) -> Result<(), ConfigError> {
    let program = if service.is_nginx() {
        "/usr/sbin/nginx".to_owned()
    } else {
        let version = php_service_version(&service.unit)
            .ok_or(ConfigError::MissingCommand("PHP-FPM version"))?;
        format!("/usr/sbin/php-fpm{version}")
    };
    let command = recovery_validators(journal)
        .into_iter()
        .find(|command| command.program == program.as_str())
        .ok_or(ConfigError::MissingCommand("restored service validation"))?;
    validate_restored_command(fs, runner, journal, &command).await
}

async fn rollback(
    fs: &FsRoot,
    path: &Path,
    runner: &dyn CommandRunner,
    health: &RecoveryHealth,
    attempted: &[JournalCommand],
    live_app: Option<Arc<StagedApp>>,
) -> Vec<ConfigError> {
    let journal = match load_journal(fs, path).await {
        Ok(journal) => journal,
        Err(error) => return vec![error],
    };
    rollback_loaded(fs, path, runner, journal, health, attempted, live_app).await
}

async fn account_deletion_complete(
    fs: &FsRoot,
    path: &Path,
    journal: &Journal,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<bool, ConfigError> {
    if journal.phase != Phase::DeletingAccount {
        return Ok(false);
    }
    let deletion = journal
        .account_deletion
        .as_ref()
        .ok_or_else(|| journal_error(path, io::Error::other("missing account deletion")))?;
    if !deletion.removal_complete(fs).await? {
        return Ok(false);
    }
    // A job admitted just before expiry can finish changing to the account
    // UID while the Unix records are being removed.
    deletion.verify_workers_stopped(runner, deadline).await?;
    Ok(true)
}

async fn record_commit(
    fs: &FsRoot,
    path: &Path,
    mut journal: Journal,
    cleanup: impl FnOnce(&FsRoot, &Path) -> Result<(), ConfigError> + Send + 'static,
) -> Result<(), ConfigError> {
    let fs = fs.clone();
    let path = path.to_owned();
    spawn_blocking(move || {
        // Publish the decision before unlinking. If publication itself has an
        // uncertain outcome, recovery must inspect the journal before writing.
        journal.phase = Phase::Committed;
        journal.site_publication = None;
        journal.store(&fs, &path)?;
        journal.discard_snapshots(&fs)?;
        cleanup(&fs, &path)
    })
    .await?
}

fn app_file_error(app: &AppPublication, source: io::Error) -> ConfigError {
    ConfigError::File {
        action: "publish or restore quick app for",
        path: app.vhost_path(),
        source,
    }
}

fn site_file_error(site: &SiteDocroot, action: &'static str, source: io::Error) -> ConfigError {
    ConfigError::File {
        action,
        path: crate::templates::docroot(&site.user, &site.domain).into(),
        source,
    }
}

async fn stop_rollback_workers(
    runner: &dyn CommandRunner,
    journal: &Journal,
) -> Result<(), ConfigError> {
    if !journal.queue_workers_touched || !journal.backups_ready {
        return Ok(());
    }
    queue::stop(
        runner,
        &journal.queue_workers,
        Instant::now() + queue::LIFECYCLE_TIMEOUT,
    )
    .await
}

async fn restore_workers(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    journal: &Journal,
    report: &mut RecoveryReport,
) -> Result<(), ConfigError> {
    if !journal.queue_workers_touched {
        return Ok(());
    }
    queue::restore(
        fs,
        runner,
        &journal.queue_workers,
        !journal.backups_ready,
        Instant::now() + queue::LIFECYCLE_TIMEOUT,
        report,
    )
    .await
}

async fn rollback_loaded(
    fs: &FsRoot,
    path: &Path,
    runner: &dyn CommandRunner,
    journal: Journal,
    health: &RecoveryHealth,
    attempted: &[JournalCommand],
    live_app: Option<Arc<StagedApp>>,
) -> Vec<ConfigError> {
    if let Err(error) = stop_rollback_workers(runner, &journal).await {
        health
            .record_issue("managed unit rollback", error.to_string())
            .await;
        return vec![error];
    }
    let restore_fs = fs.clone();
    let restore_path = path.to_owned();
    let (journal, mut failures) = match spawn_blocking(move || {
        let mut journal = journal;
        let mut failures = Vec::new();
        if journal.account_deletion.is_none() && journal.phase == Phase::RollingBack {
            // A prior process may have stopped just after renaming this record.
            if let Err(source) = restore_fs.sync_journals() {
                failures.push(journal_error(&restore_path, source));
            }
        }
        failures.extend(restore(
            &restore_fs,
            &restore_path,
            &mut journal,
            live_app.as_deref(),
        )?);
        Ok((journal, failures))
    })
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => return vec![error],
        Err(error) => return vec![error.into()],
    };
    failures.extend(restore_phpmyadmin_storage(fs, runner, &journal).await);
    let mut notices = RecoveryReport::default();
    record_account_rollback_notice(&journal, &mut notices);
    health.record(notices).await;
    // Even a reload with fully restored dependencies requires successful validation.
    if journal.backups_ready
        && (failures.is_empty()
            || journal
                .reloads
                .iter()
                .any(|command| journal.can_reload(command, &failures)))
    {
        failures.extend(validate_restored_config(fs, path, runner, &journal).await);
    }
    let mut reload_failures = Vec::new();
    let mut restoration_errors = failures.iter().map(ToString::to_string).collect::<Vec<_>>();
    let mut journal = Arc::new(journal);
    if journal.backups_ready {
        let mut report = RecoveryReport::default();
        let service_failures = if journal.rebuild {
            reapply_rebuild_services(
                fs,
                path,
                runner,
                &mut journal,
                &failures,
                Some(attempted),
                &mut report,
            )
            .await
        } else {
            reapply_verified_services(
                fs,
                path,
                runner,
                &journal,
                &failures,
                Some(attempted),
                &mut report,
            )
            .await
        };
        reload_failures.extend(service_failures);
        health.record(report).await;
        let retry_needed = if journal.rebuild {
            !failures.is_empty() || !reload_failures.is_empty()
        } else {
            failures.is_empty() && !reload_failures.is_empty()
        };
        if retry_needed {
            health.0.retry.notify_one();
        }
    }
    for command in attempted
        .iter()
        .filter(|command| journal.can_reload(command, &failures))
    {
        let mut reload = command.command();
        let is_systemctl = command.systemctl_args().is_some();
        if let Some(services) = journal.services.as_ref().filter(|_| is_systemctl) {
            let excluded = services.iter().filter(|service| {
                command.affects_service(service)
                    && (service.was_active == Some(false)
                        || journal.uses_verified_apply(command, service))
            });
            for service in excluded {
                reload.args.retain(|arg| arg != service.unit.as_str());
            }
            if !reload.args[1..].iter().any(|arg| arg != "--") {
                continue;
            }
            reload.args[0] = if journal.account_deletion.is_some() && command.is_restart() {
                "restart".into()
            } else {
                "reload-or-restart".into()
            };
        }
        let result = async {
            run_recovery_reload(fs, runner, &reload, "rollback reload").await?;
            for service in journal.services.iter().flatten() {
                if reload.args.iter().any(|arg| arg == service.unit.as_str()) {
                    verify_php_recovery(runner, service).await?;
                }
            }
            Ok::<_, ConfigError>(())
        }
        .await;
        if let Err(error) = result {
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
    if failures.is_empty() {
        let mut report = RecoveryReport::default();
        if let Err(error) = restore_workers(fs, runner, &journal, &mut report).await {
            restoration_errors.push(error.to_string());
            failures.push(error);
            health.0.retry.notify_one();
        }
        health.record(report).await;
    }
    let stop_errors = stop_started_services(runner, &journal, attempted).await;
    restoration_errors.extend(stop_errors.iter().map(ToString::to_string));
    failures.extend(stop_errors);
    if failures.is_empty() {
        let fs = fs.clone();
        let path = path.to_owned();
        match spawn_blocking(move || finish_rollback(&fs, &path, journal)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => failures.push(error),
            Err(error) => failures.push(error.into()),
        }
    }
    if !restoration_errors.is_empty() {
        let mut report = RecoveryReport::default();
        record_service_error(
            &mut report,
            "account/configuration rollback",
            restoration_errors.join("; "),
        );
        health.record(report).await;
    }
    failures
}

async fn load_journal(fs: &FsRoot, path: &Path) -> Result<Journal, ConfigError> {
    let fs = fs.clone();
    let path = path.to_owned();
    spawn_blocking(move || {
        let journal = Journal::load(&fs, &path)?;
        if let Some(deletion) = &journal.account_deletion {
            // Existing deletion journals may predate subordinate reservations.
            deletion.reserve_snapshot(&fs)?;
        }
        Ok(journal)
    })
    .await?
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

fn finish_rollback(fs: &FsRoot, path: &Path, mut journal: Arc<Journal>) -> Result<(), ConfigError> {
    remove_journal(fs, &path.with_extension(COMMIT_GUARD_EXTENSION))?;
    if journal.backups.iter().any(Backup::has_snapshot) {
        // A later recovery must skip restoration once any snapshot is removed.
        let journal = mutable_journal(&mut journal, path)?;
        journal.phase = Phase::RolledBack;
        journal.site_publication = None;
        journal.store(fs, path)?;
        journal.discard_snapshots(fs)?;
    }
    remove_journal(fs, path)
}

/// Attempt recovery before binding the socket. Pending journals block writes
/// through the configuration guard while health RPCs report recovery errors.
pub async fn recover(fs: FsRoot, runner: Arc<dyn CommandRunner>) -> RecoveryReport {
    let _lock = fs.lock_local_configuration().await;
    replay_configuration(&fs, runner.as_ref()).await.0
}

async fn replay_configuration(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
) -> (RecoveryReport, Result<(), ConfigError>) {
    let mut report = RecoveryReport::default();
    let result = match lock_configuration(fs).await {
        Ok(_activation_lock) => {
            Box::pin(recover_inner(fs, runner, &mut report, remove_journal)).await
        }
        Err(error) => Err(error),
    };
    match &result {
        Ok(())
        | Err(ConfigError::ActivationInProgress | ConfigError::ServiceRecoveryPending(_)) => (),
        Err(error) => {
            record_service_error(&mut report, "lpanel-agent", error.to_string());
        }
    }
    (report, result)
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

async fn prepare_configuration(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    health: &RecoveryHealth,
) -> Result<Arc<nix::fcntl::Flock<std::fs::File>>, ConfigError> {
    // Repair any earlier rollback before discovering or staging live files.
    let lock = Arc::new(lock_configuration(fs).await?);
    recover_locked_configuration(fs, runner, health).await?;
    if health.0.startup_suspensions_pending.load(Ordering::Relaxed) {
        if let Err(error) = fs.cleanup_apt_workspaces() {
            tracing::warn!(%error, "could not clean interrupted APT workspaces");
        }
        recover_suspensions(fs, &lock, runner, health).await?;
        if let Err(error) = crate::site::hosting_tools::recover_credentials(fs) {
            health
                .record_issue("site tools credential recovery", error.message)
                .await;
        }
        health
            .0
            .startup_suspensions_pending
            .store(false, Ordering::Relaxed);
    }
    Ok(lock)
}

pub(crate) async fn recover_locked_configuration(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    health: &RecoveryHealth,
) -> Result<(), ConfigError> {
    let mut report = RecoveryReport::default();
    // Keep the recovery state off the stack of every operation that takes the config lock.
    let recovered = Box::pin(recover_inner(fs, runner, &mut report, remove_journal)).await;
    if let Err(error) = &recovered {
        report.service_errors.push(ServiceRecoveryError {
            service: "lpanel-agent".to_owned(),
            message: error.to_string(),
        });
    }
    health.record_replay(report).await;
    if matches!(recovered, Err(ConfigError::ServiceRecoveryPending(_))) {
        health.0.retry.notify_one();
    }
    recovered
}

async fn recover_suspensions(
    fs: &FsRoot,
    activation_lock: &Arc<nix::fcntl::Flock<std::fs::File>>,
    runner: &dyn CommandRunner,
    health: &RecoveryHealth,
) -> Result<(), ConfigError> {
    let users = match account::account_record_names(fs) {
        Ok(users) => users,
        Err(error) => {
            health
                .record_issue(SUSPENSION_RECOVERY, error.message)
                .await;
            return Ok(());
        }
    };
    for user in users {
        let deadline = Instant::now() + crate::REQUEST_TIMEOUT;
        let result = async {
            if let Some(txn) = account::prepare_suspension_recovery(fs, &user, deadline)
                .map_err(|error| error.message)?
            {
                txn.check_commands().map_err(|error| error.to_string())?;
                Box::pin(txn.apply_prepared(
                    activation_lock,
                    runner,
                    deadline,
                    health,
                    remove_journal,
                ))
                .await
                .map_err(|error| error.to_string())?;
            }
            Ok::<_, String>(())
        }
        .await;
        if let Err(error) = result {
            health
                .record_issue(&format!("{SUSPENSION_RECOVERY}: {user}"), error)
                .await;
            // A rejected candidate with successful rollback does not
            // prevent the next account from being converted.
            recover_locked_configuration(fs, runner, health).await?;
        } else {
            health.clear_suspension_error(&user).await;
        }
    }
    Ok(())
}

async fn recover_inner(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    report: &mut RecoveryReport,
    finish_commit: fn(&FsRoot, &Path) -> Result<(), ConfigError>,
) -> Result<(), ConfigError> {
    let listing_fs = fs.clone();
    let paths = spawn_blocking(move || {
        // An earlier unlink may have succeeded before its directory sync
        // failed. Make that unlink durable before permitting new writes.
        if let Err(error) = listing_fs.remove_orphan_journal_staging() {
            tracing::warn!(%error, "cannot remove unfinished transaction staging");
            listing_fs.sync_journals()?;
        }
        listing_fs.journals()
    })
    .await?
    .map_err(|source| journal_error(Path::new(JOURNAL_DIR), source))?;
    if let Some(guard) = paths.iter().find(|path| {
        path.extension()
            .is_some_and(|ext| ext == PHP_PACKAGE_GUARD_EXTENSION)
    }) {
        return Err(ConfigError::PhpPackageChangePending(guard.clone()));
    }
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
            let journal = load_journal(fs, guard).await?;
            if journal.php_host.is_some() {
                Box::pin(php_host::recover(fs, runner, guard, &journal, report)).await?;
                continue;
            }
            if journal.phase == Phase::Committed {
                let cleanup_fs = fs.clone();
                let guard = guard.clone();
                spawn_blocking(move || {
                    journal.discard_snapshots(&cleanup_fs)?;
                    remove_journal(&cleanup_fs, &guard)
                })
                .await??;
                continue;
            }
            return Err(journal_error(
                guard,
                io::Error::other(
                    "commit outcome is uncertain; inspect the retained journal and configuration before clearing the guard",
                ),
            ));
        }
    }
    let mut service_recovery_pending = None;
    for path in &paths {
        if path == Path::new(crate::php_versions::webmail_package::JOURNAL) {
            if let Err(error) = crate::php_versions::webmail_package::recover(
                fs,
                runner,
                Instant::now() + Duration::from_secs(120),
            )
            .await
            {
                record_service_error(report, "Roundcube package transaction", error.message);
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        if path == Path::new(crate::php_versions::app_store_package::JOURNAL) {
            if let Err(error) = crate::php_versions::app_store_package::recover(
                fs,
                runner,
                Instant::now() + Duration::from_secs(150),
            )
            .await
            {
                record_service_error(report, "App store package transaction", error.message);
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        if path == Path::new(crate::php_versions::ftp_package::JOURNAL) {
            if let Err(error) = crate::php_versions::ftp_package::recover(
                fs,
                runner,
                Instant::now() + Duration::from_secs(90),
            )
            .await
            {
                record_service_error(report, "FTPS package transaction", error.message);
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        if path == Path::new(crate::php_versions::hosted_network_package::JOURNAL) {
            if let Err(error) = crate::php_versions::hosted_network_package::recover(
                fs,
                runner,
                Instant::now() + Duration::from_secs(120),
            )
            .await
            {
                record_service_error(
                    report,
                    "Hosted app network package transaction",
                    error.message,
                );
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        if path == Path::new(crate::php_versions::dns_package::JOURNAL) {
            if let Err(error) = crate::php_versions::dns_package::recover(
                fs,
                runner,
                Instant::now() + Duration::from_secs(120),
            )
            .await
            {
                record_service_error(report, "PowerDNS package transaction", error.message);
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        if path == Path::new(crate::php_versions::image_package::JOURNAL) {
            use crate::php_versions::image_package;
            if let Err(error) =
                image_package::recover(fs, runner, Instant::now() + Duration::from_secs(120)).await
            {
                record_service_error(report, image_package::RECOVERY, error.message);
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        if path == Path::new(crate::php_versions::redis_package::JOURNAL) {
            if let Err(error) = crate::php_versions::redis_package::recover(
                fs,
                runner,
                Instant::now() + Duration::from_secs(120),
            )
            .await
            {
                record_service_error(report, "Redis package transaction", error.message);
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        if path == Path::new(crate::postgresql::component::JOURNAL) {
            if let Err(error) = crate::postgresql::component::recover(fs, runner).await {
                record_service_error(report, "PostgreSQL enablement", error.message);
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        if path == Path::new(crate::mail::SPAM_INSTALL_JOURNAL)
            || path == Path::new(crate::modsecurity::JOURNAL)
        {
            continue;
        }
        if path == Path::new(outbound_relay::JOURNAL) {
            if let Err(error) = outbound_relay::recover_locked(fs, runner).await {
                record_service_error(report, "outbound SMTP relay", error.message);
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        if path == Path::new(mail::JOURNAL) || path == Path::new(mail::CREDENTIAL_JOURNAL) {
            if let Err(error) = Box::pin(mail::recover_locked(fs, runner, path)).await {
                record_service_error(report, "mail publication", error.to_string());
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        if path == Path::new(crate::mail::SMTP_POLICY_JOURNAL) {
            if let Err(error) = Box::pin(smtp_policy::recover_locked(fs, runner)).await {
                record_service_error(report, "SMTP policy", error.to_string());
                return Err(ConfigError::ServiceRecoveryPending(path.clone()));
            }
            continue;
        }
        let journal = load_journal(fs, path).await?;
        if journal.php_host.is_some() {
            Box::pin(php_host::recover(fs, runner, path, &journal, report)).await?;
            continue;
        }
        if matches!(journal.phase, Phase::Committed | Phase::RolledBack) {
            record_account_rollback_notice(&journal, report);
            let cleanup_fs = fs.clone();
            let cleanup_path = path.clone();
            let cleanup = spawn_blocking(move || {
                journal.discard_snapshots(&cleanup_fs)?;
                remove_rollback_journal(&cleanup_fs, &cleanup_path)
            })
            .await?;
            if let Err(error) = cleanup {
                record_service_error(report, "lpanel-agent", error.to_string());
            }
            continue;
        }
        if account_deletion_complete(
            fs,
            path,
            &journal,
            runner,
            Instant::now() + crate::REQUEST_TIMEOUT,
        )
        .await?
        {
            record_commit(fs, path, journal, finish_commit).await?;
            continue;
        }
        tracing::warn!(journal = %path.display(), phase = ?journal.phase, "rolling back interrupted configuration transaction before serving operations");
        if let Err(error) = stop_rollback_workers(runner, &journal).await {
            record_service_error(report, "managed unit rollback", error.to_string());
            return Err(ConfigError::ServiceRecoveryPending(path.clone()));
        }
        let restore_fs = fs.clone();
        let restore_path = path.clone();
        let (journal, mut failures) = spawn_blocking(move || {
            let mut journal = journal;
            let mut failures = Vec::new();
            if journal.account_deletion.is_none()
                && journal.phase == Phase::RollingBack
                && let Err(source) = restore_fs.sync_journals()
            {
                failures.push(journal_error(&restore_path, source));
            }
            failures.extend(restore(&restore_fs, &restore_path, &mut journal, None)?);
            Ok::<_, ConfigError>((journal, failures))
        })
        .await??;
        failures.extend(restore_phpmyadmin_storage(fs, runner, &journal).await);
        record_account_rollback_notice(&journal, report);
        if journal.backups_ready
            && (failures.is_empty()
                || journal
                    .reloads
                    .iter()
                    .any(|reload| journal.can_reload(reload, &failures)))
        {
            failures.extend(validate_restored_config(fs, path, runner, &journal).await);
        }
        let restored = failures.is_empty();
        let rebuild = journal.rebuild;
        let mut journal = Arc::new(journal);
        if journal.backups_ready {
            let service_failures = if rebuild {
                reapply_rebuild_services(fs, path, runner, &mut journal, &failures, None, report)
                    .await
            } else {
                reconcile_services(fs, path, runner, &journal, report, &failures).await
            };
            failures.extend(service_failures);
        }
        if failures.is_empty()
            && let Err(error) = restore_workers(fs, runner, &journal, report).await
        {
            record_service_error(report, "managed unit rollback", error.to_string());
            failures.push(error);
        }
        if !failures.is_empty() {
            if !restored {
                record_service_error(
                    report,
                    "account/configuration rollback",
                    failures
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; "),
                );
            }
            if restored || rebuild {
                service_recovery_pending = Some(ConfigError::ServiceRecoveryPending(path.clone()));
                continue;
            }
            for failure in &failures {
                tracing::error!(%failure, journal = %path.display(), "configuration recovery failed; repair the targets, backups, restored configuration or affected services; retain this journal and its snapshots");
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
        spawn_blocking(move || finish_rollback(&cleanup_fs, &cleanup_path, journal)).await??;
        tracing::info!(journal = %path.display(), "interrupted transaction rollback completed");
    }
    if service_recovery_pending.is_none()
        && paths
            .iter()
            .any(|path| path == Path::new(crate::mail::SPAM_INSTALL_JOURNAL))
        && let Err(error) = Box::pin(crate::mail::recover_spam_install(fs, runner)).await
    {
        record_service_error(report, "rspamd installation", error.message);
        return Err(ConfigError::ServiceRecoveryPending(PathBuf::from(
            crate::mail::SPAM_INSTALL_JOURNAL,
        )));
    }
    if let Some(error) = service_recovery_pending {
        return Err(error);
    }
    let waf_journal = Path::new(crate::modsecurity::JOURNAL);
    if paths.iter().any(|path| path == waf_journal)
        && let Err(error) = Box::pin(crate::modsecurity::recover(fs, runner)).await
    {
        record_service_error(report, "ModSecurity package rollback", error.message);
        return Err(ConfigError::ServiceRecoveryPending(waf_journal.to_owned()));
    }
    Ok(())
}

pub(crate) fn is_queue_drain(fs: &FsRoot, path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "json")
        && Journal::load(fs, path).is_ok_and(|journal| {
            journal.phase == Phase::Staged
                && journal.queue_workers_touched
                && !journal.backups_ready
        })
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
        if !(matches!(
            operation.as_slice(),
            b"reload"
                | b"restart"
                | b"try-restart"
                | b"reload-or-restart"
                | b"try-reload-or-restart"
        ) || reload.starts_php_pool()
            || reload.starts_waf_timer())
            || args.len() < 2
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

fn valid_rebuild_commands(reloads: &[JournalCommand], services: &[JournalService]) -> bool {
    // The rebuild replaces all affected PHP services as a group, then nginx.
    reloads.len() == services.len()
        && reloads
            .iter()
            .zip(services)
            .enumerate()
            .all(|(index, (command, service))| {
                let restart = command
                    .args
                    .first()
                    .is_some_and(|operation| operation == b"restart");
                command.program == b"/usr/bin/systemctl"
                    && command.paths.is_some()
                    && command.php_pool.is_none()
                    && command.affects_service(service)
                    && (php_service_version(&service.unit).is_some() && restart
                        || service.is_nginx()
                            && index + 1 == services.len()
                            && (command.is_reload() || restart))
            })
}

async fn stop_started_services(
    runner: &dyn CommandRunner,
    journal: &Journal,
    attempted: &[JournalCommand],
) -> Vec<ConfigError> {
    let mut failures = Vec::new();
    for service in journal.services.iter().flatten() {
        if service.was_active == Some(false)
            && !journal
                .reloads
                .iter()
                .any(|reload| journal.uses_verified_apply(reload, service))
            && attempted.iter().any(|reload| {
                // A site service may have started after the state snapshot
                // and loaded uncommitted configuration.
                reload.may_start(service)
                    || journal.is_site_transaction()
                        && journal.requires_confirmed_restart(reload, service)
            })
        {
            let result = async {
                run(runner, &service.command("stop"), "rollback stop").await?;
                if journal.is_site_transaction()
                    && restart_state(runner, &service.unit, Instant::now() + service.timeout)
                        .await?
                        != ServiceState::Inactive
                {
                    return Err(ConfigError::ServiceUnsettled(service.unit.clone()));
                }
                Ok(())
            }
            .await;
            failures.extend(result.err());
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

async fn snapshot_services(
    journal: &mut Journal,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ConfigError> {
    for service in journal.services.iter_mut().flatten() {
        service.was_active =
            Some(service_is_active(runner, service, deadline, "stage service state").await?);
    }
    Ok(())
}

async fn verify_restart(
    runner: &dyn CommandRunner,
    service: &JournalService,
    require_active: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    match restart_state(runner, &service.unit, deadline).await? {
        ServiceState::Active => Ok(()),
        ServiceState::Inactive if !require_active => Ok(()),
        _ => Err(ConfigError::ServiceUnsettled(service.unit.clone())),
    }
}

enum VerifiedApply<'a> {
    Commit {
        command: &'a Command,
        require_active: bool,
        start_pool: bool,
    },
    Restore {
        restart: bool,
        startup: bool,
        keep_inactive: bool,
    },
}

impl JournalService {
    async fn apply_verified(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        pools: Vec<(&Path, &str)>,
        apply: VerifiedApply<'_>,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        // A pending job may already have read a different version of the files.
        let restoring = matches!(apply, VerifiedApply::Restore { .. });
        let starting_pool = matches!(
            apply,
            VerifiedApply::Commit {
                start_pool: true,
                ..
            }
        );
        let (state, deadline) = if restoring {
            let state = self.settled_restart_state(runner).await?;
            (state, Instant::now() + self.timeout)
        } else {
            (restart_state(runner, &self.unit, deadline).await?, deadline)
        };
        let active = state == ServiceState::Active;
        let applies_pool = !pools.is_empty();
        let (command, expect_active) = match apply {
            VerifiedApply::Commit {
                command,
                start_pool: true,
                ..
            } => {
                let command = if active {
                    let mut restart = command.clone();
                    restart.args[0] = "restart".into();
                    restart
                } else {
                    command.clone()
                };
                (Some(command), true)
            }
            VerifiedApply::Commit {
                command,
                require_active,
                ..
            } => (active.then(|| command.clone()), active || require_active),
            VerifiedApply::Restore {
                restart,
                startup,
                keep_inactive,
            } => {
                let expected = !keep_inactive
                    && (self.was_active == Some(true) || active && (startup || applies_pool));
                let operation = if expected {
                    if restart || startup && applies_pool || !active {
                        Some("restart")
                    } else {
                        Some("reload")
                    }
                } else {
                    active.then_some("stop")
                };
                (operation.map(|operation| self.command(operation)), expected)
            }
        };
        let reload = restoring && command.as_ref().is_some_and(|cmd| cmd.args[0] == "reload");
        let verify = |command, deadline| {
            let pools = pools.as_slice();
            async move {
                if let Some(command) = command {
                    run_before_deadline(runner, &command, "service apply", deadline).await?;
                    // Check systemd state and pool sockets for a signal-based
                    // reload as well as a blocking restart of a notify unit.
                    let state = apply_service_state(
                        runner,
                        &self.unit,
                        applies_pool && expect_active,
                        deadline,
                    )
                    .await?;
                    match state {
                        ServiceState::Active if expect_active => (),
                        ServiceState::Inactive | ServiceState::Failed if !expect_active => (),
                        ServiceState::Inactive | ServiceState::Failed if restoring => {
                            return Err(ConfigError::ServiceInactive(self.unit.clone()));
                        }
                        _ => return Err(ConfigError::ServiceUnsettled(self.unit.clone())),
                    }
                } else if expect_active && !active {
                    return Err(if restoring {
                        ConfigError::ServiceInactive(self.unit.clone())
                    } else {
                        ConfigError::ServiceUnsettled(self.unit.clone())
                    });
                }
                if expect_active
                    && matches!(self.unit.as_str(), "postfix.service" | "postfix@-.service")
                {
                    let probe = Command::new("/usr/sbin/postfix", self.timeout).args(["status"]);
                    run_before_deadline(runner, &probe, "Postfix status", deadline).await?;
                }
                if expect_active && self.unit == crate::database::remote::UNIT {
                    crate::database::remote::verify_listener(fs, runner, deadline).await?;
                }
                let mut sockets = HashSet::new();
                for &(pool, user) in pools {
                    if sockets.insert(user) {
                        if !expect_active {
                            verify_php_socket(fs, user, false, deadline).await?;
                            continue;
                        }
                        let present = match fs.path_exists(pool) {
                            Ok(present) => present,
                            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                            Err(source) => {
                                return Err(ConfigError::File {
                                    action: "check PHP-FPM pool",
                                    path: pool.to_owned(),
                                    source,
                                });
                            }
                        };
                        if starting_pool && !present {
                            return Err(ConfigError::File {
                                action: "check restored PHP-FPM pool",
                                path: pool.to_owned(),
                                source: io::ErrorKind::NotFound.into(),
                            });
                        }
                        verify_php_socket(fs, user, present, deadline).await?;
                    }
                }
                Ok(())
            }
        };
        match verify(command, deadline).await {
            Err(error) if reload => {
                tracing::warn!(service = %self.unit, %error, "rollback reload failed; trying restart");
                if !matches!(error, ConfigError::ServiceInactive(_)) {
                    self.settled_restart_state(runner).await?;
                }
                verify(Some(self.command("restart")), Instant::now() + self.timeout).await
            }
            result => result,
        }
    }

    async fn apply_nginx(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        generation: &str,
        restart: bool,
        require_active: bool,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        let state = restart_state(runner, &self.unit, deadline).await?;
        if state != ServiceState::Active {
            if require_active && matches!(state, ServiceState::Inactive | ServiceState::Failed) {
                return Err(ConfigError::NginxInactive);
            }
            if require_active || self.was_active != Some(false) {
                return Err(ConfigError::ServiceUnsettled(self.unit.clone()));
            }
            return Ok(());
        }
        let operation = if restart { "restart" } else { "reload" };
        run_before_deadline(runner, &self.command(operation), "nginx apply", deadline).await?;
        verify_restart(runner, self, true, deadline).await?;
        verify_nginx_generation(fs, NGINX_PROBE_SOCKET, generation, deadline).await
    }

    async fn restore_nginx(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        startup: bool,
        alias_update: bool,
        restart: bool,
        reload_only: bool,
    ) -> Result<(), ConfigError> {
        let state = self.settled_restart_state(runner).await?;
        let deadline = Instant::now() + self.timeout;
        if !reload_only && self.was_active == Some(false) && !alias_update && !startup {
            if state != ServiceState::Active {
                return Ok(());
            }
            return self.stop_nginx(runner, deadline).await;
        }

        if self.was_active != Some(true) && state != ServiceState::Active {
            return Ok(());
        }
        let (generation, socket) = read_nginx_probe(fs)?;
        let apply = |operation, deadline| {
            let generation = &generation;
            async move {
                run_before_deadline(
                    runner,
                    &self.command(operation),
                    "nginx rollback apply",
                    deadline,
                )
                .await?;
                verify_restart(runner, self, true, deadline).await?;
                verify_nginx_generation(fs, socket, generation, deadline).await
            }
        };
        if reload_only {
            if state != ServiceState::Active {
                return Err(ConfigError::NginxInactive);
            }
            return apply("reload", deadline).await;
        }
        if restart || state != ServiceState::Active || startup && !alias_update {
            return apply("restart", deadline).await;
        }
        match apply("reload", deadline).await {
            Ok(()) => Ok(()),
            Err(error) => {
                tracing::warn!(service = %self.unit, %error, "rollback reload failed; trying restart");
                if !matches!(error, ConfigError::NginxGenerationUnconfirmed) {
                    self.settled_restart_state(runner).await?;
                }
                apply("restart", Instant::now() + self.timeout).await
            }
        }
    }

    async fn stop_nginx(
        &self,
        runner: &dyn CommandRunner,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        stop_and_verify(
            runner,
            &self.command("stop"),
            &self.unit,
            "nginx rollback stop",
            deadline,
            false,
        )
        .await
    }
}

pub(crate) async fn stop_transient_unit(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let stop =
        Command::new("/usr/bin/systemctl", Duration::from_secs(10)).args(["stop", "--", unit]);
    stop_and_verify(runner, &stop, unit, "stop transient unit", deadline, true).await
}

async fn stop_and_verify(
    runner: &dyn CommandRunner,
    stop: &Command,
    unit: &str,
    phase: &'static str,
    deadline: Instant,
    transient: bool,
) -> Result<(), ConfigError> {
    let stopped = run_before_deadline(runner, stop, phase, deadline).await;
    let state = if transient {
        // The unit can be collected before stop reaches systemd.
        timeout_at(deadline, transient_service_state(runner, unit))
            .await
            .map_err(|_| ConfigError::TimedOut)?
    } else {
        stopped?;
        Some(restart_state(runner, unit, deadline).await?)
    };
    match state {
        Some(ServiceState::Inactive | ServiceState::Failed) => Ok(()),
        _ => Err(ConfigError::ServiceUnsettled(unit.to_owned())),
    }
}

fn php_pool_user<'a>(path: &'a Path, unit: &str) -> Option<&'a str> {
    let version = php_service_version(unit)?;
    if path == pma_pool_path(version) {
        return Some(PMA_USER);
    }
    if path == pool_path(crate::webmail::USER, version) {
        return Some(crate::webmail::USER);
    }
    let user = path
        .file_name()?
        .to_str()?
        .strip_prefix("lp-")?
        .strip_suffix(".conf")?;
    (lpanel_proto::validate::account_name(user).is_ok() && path == pool_path(user, version))
        .then_some(user)
}

fn is_disabled_vhost(path: &Path) -> bool {
    path.parent() == Some(Path::new(SITES_DIR))
        && path.extension().is_some_and(|extension| extension == "off")
}

fn webmail_offline_paths<'a>(mut paths: impl Iterator<Item = &'a Path> + Clone) -> bool {
    paths
        .clone()
        .any(|path| path == Path::new(crate::webmail::PUBLICATION))
        && paths.all(|path| crate::webmail::is_config_file(path) || is_disabled_vhost(path))
}

fn quota_offline_paths<'a>(paths: impl Iterator<Item = &'a Path>) -> bool {
    let mut quota = false;
    for path in paths {
        if crate::account_quota::is_policy_path(path)
            || crate::account_quota::is_bandwidth_marker(path)
        {
            quota = true;
        } else if !is_disabled_vhost(path) {
            return false;
        }
    }
    quota
}

fn disabled_php_pool(path: &Path) -> Option<(&str, &str)> {
    php_pool_identity(path, "off")
}

fn php_pool_identity<'a>(path: &'a Path, extension: &str) -> Option<(&'a str, &'a str)> {
    if path.extension()? != extension {
        return None;
    }
    let version = path.ancestors().nth(3)?.file_name()?.to_str()?;
    let user = path.file_stem()?.to_str()?.strip_prefix("lp-")?;
    lpanel_proto::validate::php_version_name(version).ok()?;
    lpanel_proto::validate::account_name(user).ok()?;
    (path == pool_path(user, version).with_extension(extension)).then_some((version, user))
}

fn is_disabled_php_switch(destination: &Path, source: &Path) -> bool {
    is_php_pool_switch(destination, source, "off")
}

fn is_php_pool_switch(destination: &Path, source: &Path, extension: &str) -> bool {
    matches!((php_pool_identity(destination, extension), php_pool_identity(source, extension)),
        (Some((new, user)), Some((old, owner))) if old != new && user == owner)
}

fn is_php_pool_disable(saved: &Path, live: &Path) -> bool {
    disabled_php_pool(saved).is_some() && saved.with_extension("conf") == live
}

async fn check_disabled_php_pool(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    version: &str,
    contents: &[u8],
    deadline: Instant,
) -> Result<(), ConfigError> {
    let directory = Path::new(JOURNAL_DIR);
    let stage = || {
        fs.private_directory(directory)?;
        let scratch = tempfile::Builder::new()
            .prefix(".lpanel-pool-test-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(fs.system_path(JOURNAL_DIR))?;
        let mut config = std::fs::File::create_new(scratch.path().join("php-fpm.conf"))?;
        config.write_all(b"[global]\nerror_log = /dev/stderr\n")?;
        config.write_all(contents)?;
        let host_path = std::fs::canonicalize(scratch.path())?;
        Ok::<_, io::Error>((scratch, host_path))
    };
    check_deadline(deadline)?;
    let (_scratch, host_path) = stage().map_err(|source| ConfigError::File {
        action: "stage disabled PHP-FPM pool test",
        path: directory.to_owned(),
        source,
    })?;
    let command = Command::new(
        format!("/usr/sbin/php-fpm{version}"),
        Duration::from_secs(10),
    )
    .args(["-t", "-y"])
    .args([host_path.join("php-fpm.conf")]);
    run_before_deadline(runner, &command, "config test", deadline).await?;
    Ok(())
}

async fn check_disabled_vhost(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    contents: &[u8],
    deadline: Instant,
) -> Result<(), ConfigError> {
    let directory = Path::new(JOURNAL_DIR);
    let stage = || {
        fs.private_directory(directory)?;
        let scratch = tempfile::Builder::new()
            .prefix(".lpanel-vhost-test-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(fs.system_path(JOURNAL_DIR))?;
        // nginx resolves the rendered vhost's relative include against the
        // main config's directory. Keep the test's runtime paths private.
        std::os::unix::fs::symlink(
            "/etc/nginx/fastcgi.conf",
            scratch.path().join("fastcgi.conf"),
        )?;
        let mut config = std::fs::File::create_new(scratch.path().join("nginx.conf"))?;
        if contents
            .split(|&byte| byte == b'\n')
            .any(|line| line.trim_ascii_start().starts_with(b"fastcgi_cache_path "))
        {
            // nginx -t prepares cache directories using its configured UID.
            // Match the live service so a saved-vhost test leaves ownership intact.
            config.write_all(b"user lpanel-nginx www-data;\n")?;
        }
        config.write_all(
            b"pid nginx.pid;
lock_file nginx.lock;
error_log stderr;
events {}
http {
    access_log off;
    # The standalone check supplies the zone normally defined by lpanel-system.
    map $server_name $lpanel_directory_auth_site { default \"\"; }
    limit_req_zone $lpanel_directory_auth_site zone=lpanel_directory_auth_site_rate:1m rate=2r/s;
map $server_name $lpanel_directory_auth_site_key { default \"\"; }
map $server_name $lpanel_directory_auth_source { default \"\"; }
limit_req_zone $lpanel_directory_auth_site_key zone=lpanel_directory_auth_site_ceiling:2m rate=200r/s;
limit_req_zone $lpanel_directory_auth_source zone=lpanel_directory_auth_source_rate:10m rate=25r/s;
    client_body_temp_path client_body;
    fastcgi_temp_path fastcgi;
    proxy_temp_path proxy;
    scgi_temp_path scgi;
    uwsgi_temp_path uwsgi;
",
        )?;
        let host_path = std::fs::canonicalize(scratch.path())?;
        // The saved vhost test must not bind or unlink a live fill socket.
        for line in contents.split_inclusive(|&byte| byte == b'\n') {
            let directive = line.trim_ascii_start();
            if let Some(cache) = directive.strip_prefix(b"fastcgi_cache_path ") {
                if let Some(space) = cache.iter().position(|&byte| byte == b' ') {
                    let args = &cache[space + 1..];
                    write!(
                        config,
                        "fastcgi_cache_path {} ",
                        host_path.join("cache").display()
                    )?;
                    config.write_all(args)?;
                } else {
                    config.write_all(line)?;
                }
            } else if directive.starts_with(b"listen unix:/var/cache/lpanel-page-cache/site-") {
                writeln!(
                    config,
                    "    listen unix:{};",
                    host_path.join("fill.sock").display()
                )?;
            } else if !directive.starts_with(b"include /etc/nginx/lpanel/waf-enabled/") {
                config.write_all(line)?;
            }
        }
        config.write_all(b"\n}\n")?;
        Ok::<_, io::Error>((scratch, host_path))
    };
    check_deadline(deadline)?;
    let (_scratch, host_path) = stage().map_err(|source| ConfigError::File {
        action: "stage disabled nginx vhost test",
        path: directory.to_owned(),
        source,
    })?;
    let command = Command::new("/usr/sbin/nginx", Duration::from_secs(10))
        .args(["-t", "-c"])
        .args([host_path.join("nginx.conf")])
        .args(["-e", "stderr", "-p"])
        .args([host_path]);
    let output = run_before_deadline(runner, &command, "config test", deadline).await?;
    if !nginx_conflicts(&output)?.is_empty() {
        return Err(ConfigError::NginxValidation("conflicting server name"));
    }
    Ok(())
}

pub(crate) fn nginx_probe_config(generation: &str) -> String {
    render_nginx_probe(NGINX_PROBE_SOCKET, generation)
}

fn render_nginx_probe(socket: &str, generation: &str) -> String {
    format!(
        "{}server {{\n    listen unix:{socket};\n    access_log off;\n    default_type text/plain;\n    return 200 {generation};\n}}\n",
        String::from_utf8_lossy(MANAGED_MARKER)
    )
}

#[cfg(test)]
pub(crate) fn nginx_generation(fs: &FsRoot) -> Result<String, ConfigError> {
    read_nginx_probe(fs).map(|(generation, _)| generation)
}

pub(crate) async fn verify_current_nginx_generation(
    fs: &FsRoot,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let (generation, socket) = read_nginx_probe(fs)?;
    verify_nginx_generation(fs, socket, &generation, deadline).await
}

fn read_nginx_probe(fs: &FsRoot) -> Result<(String, &'static str), ConfigError> {
    let path = Path::new(NGINX_PROBE_CONFIG);
    let read = || {
        let mut config = String::new();
        fs.open_trusted_file(path, 0o022)?
            .take(1024)
            .read_to_string(&mut config)?;
        let generation = config
            .lines()
            .find_map(|line| line.strip_prefix("    return 200 ")?.strip_suffix(';'))
            .filter(|id| id.len() == 32 && HEXLOWER.decode(id.as_bytes()).is_ok())
            .ok_or_else(|| io::Error::other("invalid nginx generation"))?;
        let socket = [NGINX_PROBE_SOCKET, LEGACY_NGINX_PROBE_SOCKET]
            .into_iter()
            .find(|socket| config == render_nginx_probe(socket, generation))
            .ok_or_else(|| io::Error::other("unmanaged nginx generation probe"))?;
        Ok((generation.to_owned(), socket))
    };
    read().map_err(|source| ConfigError::File {
        action: "read nginx generation",
        path: path.to_owned(),
        source,
    })
}

fn prepare_nginx_probe_directory(fs: &FsRoot) -> Result<(), ConfigError> {
    // Offline nginx validators still need a directory in which to test bind.
    let path = Path::new("/run/lpanel-nginx");
    fs.private_directory(path)
        .map_err(|source| ConfigError::File {
            action: "prepare nginx probe directory",
            path: path.to_owned(),
            source,
        })?;
    Ok(())
}

async fn verify_nginx_generation(
    fs: &FsRoot,
    socket: &'static str,
    generation: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let target = fs.system_path(socket);
    while Instant::now() < deadline {
        let attempt = deadline.min(Instant::now() + Duration::from_millis(250));
        let response = timeout_at(attempt, async {
            let mut stream = UnixStream::connect(&target).await?;
            stream
                .write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                .await?;
            let mut response = Vec::new();
            stream.take(4096).read_to_end(&mut response).await?;
            Ok::<_, io::Error>(response)
        })
        .await;
        if let Ok(Ok(response)) = response
            && let Ok(response) = std::str::from_utf8(&response)
            && let Some((headers, body)) = response.split_once("\r\n\r\n")
            && headers
                .lines()
                .next()
                .and_then(|line| line.split_ascii_whitespace().nth(1))
                == Some("200")
            && body == generation
        {
            return Ok(());
        }
        if !wait_for_service(deadline).await {
            break;
        }
    }
    Err(ConfigError::NginxGenerationUnconfirmed)
}

pub(crate) async fn verify_php_socket(
    fs: &FsRoot,
    user: &str,
    listening: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    loop {
        let connected = php_socket_listening(fs, user, deadline).await?;
        if connected == Some(listening) {
            return Ok(());
        }
        if connected.is_none() || !wait_for_service(deadline).await {
            return Err(ConfigError::PhpSocketState {
                path: Path::new("/run/php").join(php_socket_name(user)),
                expected: if listening {
                    "connectable"
                } else {
                    "unavailable"
                },
            });
        }
    }
}

async fn php_socket_listening(
    fs: &FsRoot,
    user: &str,
    deadline: Instant,
) -> Result<Option<bool>, ConfigError> {
    inspect_php_socket(fs, user, deadline, |stream| Ok(stream.is_some())).await
}

async fn inspect_php_socket<T>(
    fs: &FsRoot,
    user: &str,
    deadline: Instant,
    inspect: impl FnOnce(Option<UnixStream>) -> io::Result<T>,
) -> Result<Option<T>, ConfigError> {
    let socket = php_socket_name(user);
    let target = fs.system_path("/run/php").join(&socket);
    let path = Path::new("/run/php").join(socket);
    let stream = match timeout_at(deadline, UnixStream::connect(&target)).await {
        Ok(Ok(stream)) => Some(stream),
        Ok(Err(error))
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            None
        }
        Ok(Err(source)) => {
            return Err(ConfigError::File {
                action: "connect to PHP-FPM",
                path,
                source,
            });
        }
        Err(_) => return Ok(None),
    };
    inspect(stream)
        .map(Some)
        .map_err(|source| ConfigError::File {
            action: "inspect PHP-FPM socket",
            path,
            source,
        })
}

fn php_socket_name(user: &str) -> String {
    if user == PMA_USER {
        format!("{PMA_USER}.sock")
    } else {
        format!("lp-{user}.sock")
    }
}

pub(crate) async fn wait_for_service(deadline: Instant) -> bool {
    sleep_until(deadline.min(Instant::now() + Duration::from_millis(50))).await;
    Instant::now() < deadline
}

async fn reapply_verified_services(
    fs: &FsRoot,
    path: &Path,
    runner: &dyn CommandRunner,
    journal: &Journal,
    failures: &[ConfigError],
    attempted: Option<&[JournalCommand]>,
    report: &mut RecoveryReport,
) -> Vec<ConfigError> {
    if journal.php_pool_switch {
        return restore_php_switch(fs, path, runner, journal, failures, attempted, report).await;
    }
    let startup = attempted.is_none();
    let unsuspend = journal.reloads.iter().any(JournalCommand::starts_php_pool);
    let mut errors = Vec::new();
    for service in journal.services.iter().flatten() {
        let commands = || {
            attempted
                .unwrap_or(&journal.reloads)
                .iter()
                .filter(|command| {
                    journal.uses_verified_apply(command, service)
                        && (!startup
                            || if service.is_nginx() && journal.has_nginx_probe() {
                                journal.may_have_written(Path::new(NGINX_PROBE_CONFIG))
                            } else if command.php_pool.is_some() && command.paths.is_some() {
                                command
                                    .php_pools(service)
                                    .any(|(pool, _)| journal.may_have_written(pool))
                            } else {
                                true
                            })
                })
        };
        let starts_pool = journal
            .reloads
            .iter()
            .any(|command| command.starts_php_pool() && command.affects_service(service));
        // PHP-FPM can have loaded the candidate after the start request or
        // during boot. Returning a previously inactive unit to inactive needs
        // no validator, and the restored configuration may have zero pools.
        let keep_inactive =
            (starts_pool || journal.phpmyadmin.is_some()) && service.was_active == Some(false);
        if commands().next().is_none() {
            continue;
        }
        let files_restored =
            failures.is_empty() || commands().all(|command| journal.can_reload(command, failures));
        if !keep_inactive && !files_restored && !journal.site_tools_update {
            continue;
        }
        if unsuspend
            && !keep_inactive
            && let Err(error) = validate_restored_service(fs, runner, journal, service).await
        {
            record_service_error(report, &service.unit, error.to_string());
            errors.push(error);
            continue;
        }
        let deadline = Instant::now() + service.timeout;
        let result = if service.is_nginx() && journal.has_nginx_probe() {
            let restored = if files_restored {
                let quota_update = journal
                    .backups
                    .iter()
                    .any(|backup| crate::account_quota::is_policy_path(backup.path()));
                service
                    .restore_nginx(
                        fs,
                        runner,
                        startup,
                        journal.nginx_alias_update || journal.site_tools_update,
                        journal.account_deletion.is_none()
                            && commands().any(|command| {
                                command.is_restart()
                                    && command
                                        .paths
                                        .iter()
                                        .flatten()
                                        .any(|path| is_disabled_vhost(path))
                            }),
                        journal.wordpress_cutover
                            || quota_update
                            || journal.account_deletion.is_some(),
                    )
                    .await
            } else {
                Err(ConfigError::NginxValidation(
                    "site tools configuration was not restored",
                ))
            };
            match restored {
                Err(error) if journal.site_tools_update => {
                    // Either verified restoration or verified shutdown prevents
                    // a candidate with weaker rules from remaining live.
                    let stopped = service
                        .stop_nginx(runner, Instant::now() + service.timeout)
                        .await;
                    Err(with_rollback(error, stopped.err().into_iter().collect()))
                }
                result => result,
            }
        } else if service.is_nginx() && journal.account_deletion.is_some() {
            // Older deletion journals may predate the nginx generation probe.
            async {
                if service.settled_restart_state(runner).await? != ServiceState::Active {
                    return if service.was_active == Some(true) {
                        Err(ConfigError::NginxInactive)
                    } else {
                        Ok(())
                    };
                }
                let deadline = Instant::now() + service.timeout;
                run_before_deadline(
                    runner,
                    &service.command("reload"),
                    "nginx rollback apply",
                    deadline,
                )
                .await?;
                verify_restart(runner, service, true, deadline).await
            }
            .await
        } else if let Some(pool) =
            commands().find_map(|command| journal.site_php_reload_pool(command, service))
        {
            service
                .restore_site_php_reload(fs, runner, (path, journal), pool)
                .await
        } else {
            service
                .apply_verified(
                    fs,
                    runner,
                    commands()
                        .flat_map(|command| command.php_pools(service))
                        .collect(),
                    VerifiedApply::Restore {
                        restart: starts_pool
                            || journal.phpmyadmin.is_some()
                            || service.unit == crate::database::remote::UNIT
                            || commands().any(|command| {
                                command.is_restart()
                                    && (startup && command.php_pools(service).next().is_none()
                                        || command
                                            .paths
                                            .iter()
                                            .flatten()
                                            .any(|path| disabled_php_pool(path).is_some()))
                            }),
                        startup,
                        keep_inactive,
                    },
                    deadline,
                )
                .await
        };
        if let Err(error) = result {
            record_service_error(report, &service.unit, error.to_string());
            errors.push(error);
        }
    }
    errors
}

struct RebuildRecovery<'a> {
    fs: &'a FsRoot,
    path: &'a Path,
    report: &'a mut RecoveryReport,
    errors: Vec<ConfigError>,
}

impl RebuildRecovery<'_> {
    fn failed(&mut self, service: &str, error: ConfigError) {
        record_service_error(self.report, service, error.to_string());
        self.errors.push(error);
    }

    async fn checkpoint(
        &mut self,
        journal: &mut Arc<Journal>,
        index: usize,
        next: rebuild_php::UnitProgress,
    ) {
        let previous = rebuild_php::state(journal, index);
        let result = async {
            rebuild_php::set_state(self.path, mutable_journal(journal, self.path)?, index, next)?;
            let fs = self.fs.clone();
            let path = self.path.to_owned();
            let snapshot = journal.clone();
            spawn_blocking(move || snapshot.store(&fs, &path)).await?
        }
        .await;
        if let Err(error) = result {
            if next == rebuild_php::UnitProgress::NeedsStart {
                // A retry must be able to recognize the restored master if
                // the process exits immediately after starting it.
                if let Some(journal) = Arc::get_mut(journal) {
                    let _ = rebuild_php::set_state(self.path, journal, index, previous);
                }
            }
            let service = &journal.services.as_deref().unwrap_or_default()[index];
            self.failed(&service.unit, error);
        }
    }
}

fn mutable_journal<'a>(
    journal: &'a mut Arc<Journal>,
    path: &Path,
) -> Result<&'a mut Journal, ConfigError> {
    Arc::get_mut(journal)
        .ok_or_else(|| journal_error(path, io::Error::other("rebuild journal is in use")))
}

async fn reapply_rebuild_services(
    fs: &FsRoot,
    path: &Path,
    runner: &dyn CommandRunner,
    journal: &mut Arc<Journal>,
    failures: &[ConfigError],
    attempted: Option<&[JournalCommand]>,
    report: &mut RecoveryReport,
) -> Vec<ConfigError> {
    use rebuild_php::UnitProgress;

    let mut recovery = RebuildRecovery {
        fs,
        path,
        report,
        errors: Vec::new(),
    };
    if let Err(error) = mutable_journal(journal, path)
        .and_then(|journal| rebuild_php::prepare_recovery(fs, journal, attempted))
    {
        recovery.failed("lpanel-agent", error);
    }
    rebuild_php::restore(runner, journal, failures, &mut recovery).await;
    if let Some((index, (command, nginx))) = journal
        .reloads
        .iter()
        .zip(journal.services.iter().flatten())
        .enumerate()
        .last()
        && nginx.is_nginx()
        && rebuild_php::state(journal, index) != UnitProgress::Restored
        && (rebuild_php::state(journal, index) == UnitProgress::StartAttempted
            || attempted.map_or_else(
                || journal.started() > index,
                |commands| {
                    commands
                        .iter()
                        .any(|command| command.affects_service(nginx))
                },
            ))
    {
        let files_restored = journal.can_reload(command, failures);
        let result = async {
            if !files_restored {
                return Err(ConfigError::NginxValidation(
                    "configuration files were not restored",
                ));
            }
            if nginx.was_active != Some(false) {
                validate_restored_service(fs, runner, journal, nginx).await?;
            }
            nginx
                .restore_nginx(fs, runner, false, false, false, false)
                .await
        }
        .await;
        if let Err(error) = result {
            // An invalid previous config may still be serving its original
            // generation. Keep it running only if that generation is verified.
            let result = async {
                if nginx.settled_restart_state(runner).await? != ServiceState::Active {
                    return Ok(());
                }
                if files_restored
                    && nginx.was_active != Some(false)
                    && let Ok((generation, socket)) = read_nginx_probe(fs)
                    && verify_nginx_generation(
                        fs,
                        socket,
                        &generation,
                        Instant::now() + Duration::from_millis(250),
                    )
                    .await
                    .is_ok()
                {
                    return Ok(());
                }
                nginx
                    .stop_nginx(runner, Instant::now() + nginx.timeout)
                    .await
            }
            .await;
            let error = with_rollback(error, result.err().into_iter().collect());
            recovery.failed(&nginx.unit, error);
        } else {
            recovery
                .checkpoint(journal, index, UnitProgress::Restored)
                .await;
        }
    }
    recovery.errors
}

async fn verify_php_recovery(
    runner: &dyn CommandRunner,
    service: &JournalService,
) -> Result<(), ConfigError> {
    let unit = service
        .unit
        .strip_suffix(".service")
        .unwrap_or(&service.unit);
    if service.was_active == Some(true)
        && unit.starts_with("php")
        && unit.ends_with("-fpm")
        && !service_is_active(
            runner,
            service,
            Instant::now() + service.timeout,
            "confirm PHP-FPM recovery",
        )
        .await?
    {
        return Err(ConfigError::ServiceInactive(service.unit.clone()));
    }
    Ok(())
}

async fn restart_state(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<ServiceState, ConfigError> {
    apply_service_state(runner, unit, false, deadline).await
}

async fn apply_service_state(
    runner: &dyn CommandRunner,
    unit: &str,
    require_main_notify: bool,
    deadline: Instant,
) -> Result<ServiceState, ConfigError> {
    check_deadline(deadline)?;
    match timeout_at(
        deadline,
        settled_service_state(runner, unit, require_main_notify),
    )
    .await
    .map_err(|_| ConfigError::TimedOut)?
    {
        Some(ServiceState::Settling) => Err(ConfigError::ServiceJobPending(unit.to_owned())),
        Some(state) => Ok(state),
        None => Err(ConfigError::ServiceUnsettled(unit.to_owned())),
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
    fs: &FsRoot,
    path: &Path,
    runner: &dyn CommandRunner,
    journal: &Journal,
    report: &mut RecoveryReport,
    failures: &[ConfigError],
) -> Vec<ConfigError> {
    let mut service_failures =
        reapply_verified_services(fs, path, runner, journal, failures, None, report).await;
    let legacy;
    let services = if let Some(services) = &journal.services {
        services
    } else {
        legacy = services_for(&journal.reloads).unwrap_or_default();
        &legacy
    };
    for service in services {
        if journal.services.is_some()
            && journal
                .reloads
                .iter()
                .any(|reload| journal.uses_verified_apply(reload, service))
        {
            continue;
        }
        let applicable = |reload: &JournalCommand| {
            reload.affects_service(service) && journal.can_reload(reload, failures)
        };
        if !journal.reloads.iter().any(applicable) {
            continue;
        }
        let confirm = journal.reloads.iter().any(|reload| {
            applicable(reload) && journal.requires_confirmed_restart(reload, service)
        });
        let restart = confirm
            || journal.account_deletion.is_some()
                && journal
                    .reloads
                    .iter()
                    .any(|reload| reload.is_restart() && applicable(reload));
        let deadline = Instant::now() + service.timeout;
        let active = if confirm {
            service
                .settled_restart_state(runner)
                .await
                .map(|state| state == ServiceState::Active)
        } else {
            service_is_active(runner, service, deadline, "service recovery state").await
        };
        let active = match active {
            Ok(active) => active,
            Err(error) => {
                record_service_error(report, &service.unit, error.to_string());
                service_failures.push(error);
                continue;
            }
        };
        if active && !restart {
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
                let restarted = async {
                    run(
                        runner,
                        &service.command("restart"),
                        "service recovery restart",
                    )
                    .await?;
                    verify_php_recovery(runner, service).await
                }
                .await;
                if let Err(restart_error) = restarted {
                    record_service_error(
                        report,
                        &service.unit,
                        format!("reload failed: {reload_error}; restart failed: {restart_error}"),
                    );
                    service_failures.push(with_rollback(reload_error, vec![restart_error]));
                }
            }
            continue;
        }
        let should_start = match service.was_active {
            _ if active => true,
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
                        service_failures.push(ConfigError::Command {
                            phase: "service recovery enabled state",
                            program: command.program,
                            source: error,
                        });
                        continue;
                    }
                }
            }
        };
        if !should_start {
            tracing::info!(service = %service.unit, "leaving service stopped: it was inactive when the transaction was staged");
            continue;
        }
        let operation = if restart {
            "restart"
        } else {
            "reload-or-restart"
        };
        let result = async {
            run(runner, &service.command(operation), "service recovery").await?;
            if confirm {
                verify_restart(runner, service, true, Instant::now() + service.timeout).await
            } else {
                verify_php_recovery(runner, service).await
            }
        }
        .await;
        if let Err(error) = result {
            record_service_error(report, &service.unit, error.to_string());
            service_failures.push(error);
        }
    }
    // Retain support for internal non-systemctl reload callbacks.
    for reload in &journal.reloads {
        if reload.systemctl_args().is_none()
            && journal.can_reload(reload, failures)
            && let Err(error) =
                run_recovery_reload(fs, runner, &reload.command(), "service recovery").await
        {
            let program = std::ffi::OsStr::from_bytes(&reload.program);
            record_service_error(report, &program.to_string_lossy(), error.to_string());
            service_failures.push(error);
        }
    }
    service_failures
}

fn record_service_error(report: &mut RecoveryReport, service: &str, message: String) {
    tracing::error!(service, %message, "configuration recovery needs operator attention");
    report.service_errors.push(ServiceRecoveryError {
        service: service.to_owned(),
        message,
    });
}

fn record_account_rollback_notice(journal: &Journal, report: &mut RecoveryReport) {
    if matches!(journal.phase, Phase::RollingBack | Phase::RolledBack)
        && let Some(deletion) = &journal.account_deletion
        && let Some(notice) = deletion.rollback_notice()
    {
        record_service_error(report, ACCOUNT_PRIVILEGES_NOTICE, notice);
    }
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

async fn run_recovery_reload(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    command: &Command,
    phase: &'static str,
) -> Result<(), ConfigError> {
    if let Some((domain, dnssec)) = crate::dns::reload_domain(command) {
        crate::dns::recover_reload(
            fs,
            runner,
            &domain,
            dnssec,
            Instant::now() + command.timeout * 3,
        )
        .await
    } else {
        run(runner, command, phase).await
    }
}

pub(crate) async fn run_before_deadline(
    runner: &dyn CommandRunner,
    command: &Command,
    phase: &'static str,
    deadline: Instant,
) -> Result<Output, ConfigError> {
    check_deadline(deadline)?;
    timeout_at(deadline, run_command(runner, command, phase))
        .await
        .unwrap_or(Err(ConfigError::TimedOut))
}

fn nginx_conflicts(output: &Output) -> Result<HashMap<String, usize>, ConfigError> {
    if output.stderr.len() >= MAX_CAPTURE_BYTES {
        return Err(ConfigError::NginxValidation(
            "diagnostic output limit reached",
        ));
    }
    let mut conflicts = HashMap::new();
    for line in String::from_utf8_lossy(&output.stderr).lines() {
        if let Some((_, warning)) = line.split_once("[warn] conflicting server name ") {
            *conflicts.entry(warning.to_owned()).or_default() += 1;
        }
    }
    Ok(conflicts)
}

pub(crate) async fn run(
    runner: &dyn CommandRunner,
    command: &Command,
    phase: &'static str,
) -> Result<(), ConfigError> {
    run_command(runner, command, phase).await.map(|_| ())
}

async fn run_command(
    runner: &dyn CommandRunner,
    command: &Command,
    phase: &'static str,
) -> Result<Output, ConfigError> {
    let output = runner
        .run(command)
        .await
        .map_err(|source| ConfigError::Command {
            phase,
            program: command.program.clone(),
            source,
        })?;
    if output.status.success() {
        Ok(output)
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
