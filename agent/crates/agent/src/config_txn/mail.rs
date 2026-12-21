//! A single durable decision for Postfix routing and Dovecot users/credentials.
use super::*;
use crate::mail::{
    DOVEADM, DOVECOT, LIST_SERVICE, PASSWD, POSTFIX, POSTFIX_MAPS, POSTFIX_MASTER, ROUTE_BASES,
    SERVICE_TIMEOUT, SIEVE_CURRENT, SIEVE_DIR, SPAM_ACCOUNTS, STATE, SYSTEMCTL, SieveScripts,
    TRACKING_STATE, USERDB, active_routes, admission_generation, admission_master,
    admission_service, dkim, is_route_generation, prepared_postfix_config, read_probe_file,
    reload_spam_accounts, submission, valid_routes, verify_mail_map, verify_routes,
    verify_split_access, verify_users,
};
use tokio::io::{AsyncBufReadExt, BufReader};

pub(super) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/mail.json";
pub(super) const CREDENTIAL_JOURNAL: &str =
    "/var/lib/lpanel-agent/transactions/mail-credentials.json";
const STARTUP_HOOK: &str = "/etc/lpanel/mail-recover-on-start.py";
const STARTUP_COMMAND: &str = "/usr/bin/python3 -I /etc/lpanel/mail-recover-on-start.py";
const ROUTE_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const POSTFIX_LIST_SOCKET: &str = "/var/spool/postfix/private/lpanel-list";
const DELIVERY_GREETING: &[u8] = b"protocol\0delivery_request_protocol\0\0";
const REWRITE_SOCKET: &str = "/var/spool/postfix/private/rewrite";
const REWRITE_GREETING: &[u8] = b"protocol\0trivial_rewrite_protocol\0\0";

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MailPhase {
    Staging,
    Publishing,
    AwaitingSubmissionVerification,
    Committed,
    Restored,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MailJournal {
    boot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    listeners: Option<submission::Listeners>,
    #[serde(default, skip_serializing_if = "is_false")]
    credentials_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    listeners_only: bool,
    phase: MailPhase,
    backups: Vec<Backup>,
    revoke: Vec<String>,
    dovecot_changed: bool,
    #[serde(default)]
    accounts_changed: bool,
    routes_changed: bool,
    previous_routes: Option<Vec<String>>,
    next_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender_map: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_sender_map: Option<String>,
    #[serde(default)]
    prepared_transport: Option<String>,
    users_removed: bool,
    users_added: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sieve_removals: Vec<PathBuf>,
    #[serde(default)]
    next_sieve: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dkim_removal: Option<dkim::Removal>,
}

fn is_false(value: &bool) -> bool {
    !value
}

fn is_sieve(path: &Path) -> bool {
    path.starts_with(SIEVE_DIR) && path.extension().is_some_and(|ext| ext == "sieve")
}

impl MailJournal {
    fn path(&self) -> &'static Path {
        Path::new(if self.credentials_only {
            CREDENTIAL_JOURNAL
        } else {
            JOURNAL
        })
    }

    fn load(fs: &FsRoot, path: &Path) -> Result<Self, ConfigError> {
        let bytes = fs
            .read_journal(path)
            .map_err(|source| journal_error(path, source))?;
        let journal: Self =
            serde_json::from_slice(&bytes).map_err(|error| journal_error(path, error.into()))?;
        if journal.path() != path || !rebuild_php::valid_boot_id(&journal.boot_id) {
            return Err(journal_error(
                path,
                io::Error::other("invalid mail transaction type"),
            ));
        }
        let mut targets = HashSet::new();
        for backup in &journal.backups {
            let target = backup.path();
            let sieve_link = target == Path::new(SIEVE_CURRENT);
            if !targets.insert(target)
                || backup.symlink().is_some() != sieve_link
                || !(matches!(
                    target.to_str(),
                    Some(
                        STATE
                            | TRACKING_STATE
                            | PASSWD
                            | USERDB
                            | DOVECOT
                            | POSTFIX
                            | POSTFIX_MASTER
                            | SPAM_ACCOUNTS
                            | submission::ACTIVE
                    )
                ) || sieve_link
                    || journal
                        .next_routes
                        .iter()
                        .any(|path| target == Path::new(path))
                    || journal
                        .sender_map
                        .as_deref()
                        .is_some_and(|path| target == Path::new(path))
                    || journal
                        .prepared_transport
                        .as_deref()
                        .is_some_and(|path| target == Path::new(path))
                    || is_sieve(target)
                    || journal
                        .dkim_removal
                        .as_ref()
                        .is_some_and(|removal| removal.contains(target)))
            {
                return Err(journal_error(path, io::Error::other("invalid mail backup")));
            }
            fs.validate_backup(backup)
                .map_err(|source| journal_error(path, source))?;
        }
        if let Some(removal) = &journal.dkim_removal
            && (journal.credentials_only
                || journal.listeners_only
                || !removal.valid()
                || removal.changes_config() && !targets.contains(Path::new(dkim::CONFIG))
                || removal
                    .keys
                    .iter()
                    .any(|path| !targets.contains(path.as_path())))
        {
            return Err(journal_error(
                path,
                io::Error::other("invalid mail DKIM removal"),
            ));
        }
        if journal.credentials_only {
            if targets
                != HashSet::from([
                    Path::new(STATE),
                    Path::new(PASSWD),
                    Path::new(submission::ACTIVE),
                ])
                || journal.routes_changed
                || journal.next_sieve.is_some()
            {
                return Err(journal_error(
                    path,
                    io::Error::other("invalid credential journal"),
                ));
            }
        } else if journal.listeners_only {
            if !journal.sender_map.as_deref().is_some_and(|map| {
                submission::generation(map).is_some()
                    && targets
                        == HashSet::from([
                            Path::new(POSTFIX),
                            Path::new(POSTFIX_MASTER),
                            Path::new(map),
                        ])
            }) || journal.listeners.is_none()
                || journal.next_sieve.is_some()
            {
                return Err(journal_error(
                    path,
                    io::Error::other("invalid submission listener journal"),
                ));
            }
        } else if journal.next_sieve.is_some() != targets.contains(Path::new(SIEVE_CURRENT))
            || journal.sender_map.as_deref().is_some_and(|map| {
                submission::generation(map).is_none()
                    || journal.listeners.is_some() && !targets.contains(Path::new(map))
            })
            || journal
                .previous_sender_map
                .as_deref()
                .is_some_and(|map| submission::generation(map).is_none())
            || journal
                .next_sieve
                .as_deref()
                .is_some_and(|name| !valid_sieve_generation(name))
            || !valid_routes(&journal.next_routes)
            || journal
                .previous_routes
                .as_ref()
                .is_some_and(|routes| !valid_routes(routes))
            || journal
                .next_routes
                .iter()
                .any(|route| !targets.contains(Path::new(route)))
            || journal.prepared_transport.as_ref().is_some_and(|route| {
                !is_route_generation(crate::mail::TRANSPORTS, route)
                    || journal.next_routes.contains(route)
                    || !targets.contains(Path::new(route))
                    || !extended_routes(&journal)
            })
            || !targets.contains(Path::new(POSTFIX))
            || !rebuild_php::valid_boot_id(&journal.boot_id)
            || !targets.contains(Path::new(STATE))
            || !targets.contains(Path::new(PASSWD))
            || !targets.contains(Path::new(USERDB))
            || journal
                .sieve_removals
                .iter()
                .any(|path| !is_sieve(path) || !targets.contains(path.as_path()))
            || journal.revoke.iter().any(|address| {
                !address.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
                    || !address
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || b"._-@".contains(&ch))
            })
        {
            return Err(journal_error(
                path,
                io::Error::other("invalid mail journal"),
            ));
        }
        Ok(journal)
    }

    fn store(&self, fs: &FsRoot) -> Result<(), ConfigError> {
        let path = self.path();
        let bytes = serde_json::to_vec(self).map_err(|error| journal_error(path, error.into()))?;
        fs.store_journal(path, &bytes)
            .map_err(|source| journal_error(path, source))
    }

    fn backup(&self, target: &str) -> Result<&Backup, ConfigError> {
        self.backups
            .iter()
            .find(|file| file.path() == Path::new(target))
            .ok_or_else(|| journal_error(self.path(), io::Error::other("missing mail backup")))
    }
}

fn file_error(action: &'static str, path: &Path, source: io::Error) -> ConfigError {
    ConfigError::File {
        action,
        path: path.to_owned(),
        source,
    }
}

pub(super) fn staged(path: &Path, kind: &str) -> PathBuf {
    let mut name = OsString::from(".lpanel-mail-");
    name.push(kind);
    name.push("-");
    name.push(path.file_name().unwrap_or_default());
    path.with_file_name(name)
}

pub(super) fn write_candidate(
    fs: &FsRoot,
    file: &StagedFile,
    kind: &str,
    bytes: &[u8],
) -> Result<(), ConfigError> {
    let content = file
        .content
        .as_ref()
        .ok_or(ConfigError::MissingCommand("mail candidate file"))?;
    let path = staged(&file.path, kind);
    fs.write_atomic(&path, bytes, content.mode, content.owner)
        .map_err(|source| file_error("stage mail file", &path, source))
}

pub(super) fn publish(fs: &FsRoot, backup: &Backup, kind: &str) -> Result<(), ConfigError> {
    fs.publish_staged(&staged(backup.path(), kind), backup)
        .map_err(|source| file_error("publish mail file", backup.path(), source))
}

pub(super) fn is_staged(fs: &FsRoot, target: &Path, kind: &str) -> Result<bool, ConfigError> {
    let path = staged(target, kind);
    fs.path_exists(&path)
        .map_err(|source| file_error("locate mail candidate", &path, source))
}

async fn finish_committed(
    fs: &FsRoot,
    runner: Option<&dyn CommandRunner>,
    journal: &MailJournal,
    cleanup_finished: bool,
) -> Result<(), ConfigError> {
    if journal.listeners_only {
        fs.sync_journals()
            .map_err(|source| journal_error(journal.path(), source))?;
        return if cleanup_finished {
            cleanup(fs, journal)
        } else {
            Ok(())
        };
    }
    // Confirm the commit is durable before permitting delivery or releasing
    // candidate credentials.
    fs.sync_journals()
        .map_err(|source| journal_error(journal.path(), source))?;
    let files = publish_committed_files(fs, journal);
    let delivery = enable_committed_delivery(fs, runner, journal).await;
    if let Err(error) = files {
        return Err(with_rollback(error, delivery.err().into_iter().collect()));
    }
    delivery?;
    if journal.credentials_only
        && let Some(runner) = runner
    {
        reload_dovecot(runner, Instant::now() + crate::REQUEST_TIMEOUT).await?;
    }
    if journal.prepared_transport.is_some() {
        publish_if_staged(fs, journal.backup(POSTFIX)?)?;
        if let Some(runner) = runner {
            let deadline = Instant::now() + crate::REQUEST_TIMEOUT;
            reload_and_verify_postfix(fs, runner, &journal.next_routes, true, deadline).await?;
        }
    }
    if !cleanup_finished {
        return Ok(());
    }
    if journal.routes_changed
        && let Err(error) = retire_routes(fs, journal)
    {
        tracing::warn!(%error, "could not clean up inactive Postfix maps");
    }
    cleanup(fs, journal)
}

fn publish_committed_files(fs: &FsRoot, journal: &MailJournal) -> Result<(), ConfigError> {
    for backup in journal
        .backups
        .iter()
        .filter(|backup| is_sieve(backup.path()))
        .chain([journal.backup(STATE)?, journal.backup(PASSWD)?])
        .chain(journal.backups.iter().filter(|file| {
            file.path() == Path::new(TRACKING_STATE) || file.path() == Path::new(submission::ACTIVE)
        }))
    {
        if journal
            .sieve_removals
            .iter()
            .any(|path| path == backup.path())
        {
            fs.remove_backed_up(backup)
                .map_err(|source| file_error("remove Sieve script", backup.path(), source))?;
            continue;
        }
        publish_if_staged(fs, backup)?;
    }
    Ok(())
}

async fn enable_committed_delivery(
    fs: &FsRoot,
    runner: Option<&dyn CommandRunner>,
    journal: &MailJournal,
) -> Result<(), ConfigError> {
    if journal.next_sieve.is_some() {
        publish_if_staged(fs, journal.backup(DOVECOT)?)?;
        if let Some(runner) = runner {
            resume_delivery(runner, Instant::now() + crate::REQUEST_TIMEOUT).await?;
        }
    }
    Ok(())
}

fn publish_if_staged(fs: &FsRoot, backup: &Backup) -> Result<(), ConfigError> {
    if is_staged(fs, backup.path(), "next")? {
        publish(fs, backup, "next")
    } else {
        fs.sync_published(backup)
            .map_err(|source| file_error("confirm committed mail file", backup.path(), source))
    }
}

fn retire_routes(fs: &FsRoot, journal: &MailJournal) -> io::Result<()> {
    use std::time::SystemTime;

    let now = SystemTime::now();
    // Postfix's graceful reload allows existing processes to finish on the
    // previous map generation. Start its retention window at withdrawal.
    for path in journal
        .previous_routes
        .iter()
        .flatten()
        .chain(&journal.prepared_transport)
        .chain(&journal.previous_sender_map)
    {
        if !journal.next_routes.contains(path) && journal.sender_map.as_ref() != Some(path) {
            fs.open_trusted_file(Path::new(path), 0o022)?
                .set_times(std::fs::FileTimes::new().set_modified(now))?;
        }
    }
    let directory = fs.trusted_directory(Path::new("/etc/postfix"))?;
    for entry in std::fs::read_dir(crate::fs_root::directory_path(&directory))? {
        let entry = entry?;
        let path = Path::new("/etc/postfix").join(entry.file_name());
        let Some(path_str) = path.to_str() else {
            continue;
        };
        if journal.next_routes.iter().any(|route| route == path_str)
            || journal.sender_map.as_deref() == Some(path_str)
        {
            continue;
        }
        if submission::generation(path_str).is_some()
            || ROUTE_BASES
                .iter()
                .any(|base| is_route_generation(base, path_str))
        {
            let file = fs.open_trusted_file(&path, 0o022)?;
            if now
                .duration_since(file.metadata()?.modified()?)
                .is_ok_and(|age| age >= ROUTE_RETENTION)
            {
                fs.remove_file(&path)?;
            }
        }
    }
    Ok(())
}

fn valid_sieve_generation(name: &str) -> bool {
    name.strip_prefix("generation-").is_some_and(|id| {
        id.len() == 32
            && id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    })
}

fn retire_sieve(fs: &FsRoot, journal: &MailJournal) -> io::Result<()> {
    let Some(next) = &journal.next_sieve else {
        return Ok(());
    };
    let active = fs.read_trusted_symlink(Path::new(SIEVE_CURRENT))?;
    let remove = if journal.phase == MailPhase::Committed {
        let directory = fs.trusted_directory(Path::new(SIEVE_DIR))?;
        for entry in std::fs::read_dir(crate::fs_root::directory_path(&directory))? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(valid_sieve_generation)
                && active.as_deref() != Some(Path::new(&entry.file_name()))
            {
                std::fs::remove_dir_all(entry.path())?;
            }
        }
        directory.sync_all()?;
        return Ok(());
    } else {
        next
    };
    if active.as_deref() == Some(Path::new(remove)) {
        return Err(io::Error::other("uncommitted Sieve generation is active"));
    }
    let directory = fs.trusted_directory(Path::new(SIEVE_DIR))?;
    match std::fs::remove_dir_all(crate::fs_root::directory_path(&directory).join(remove)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result.and_then(|()| directory.sync_all()),
    }
}

fn stage_sieve(
    fs: &FsRoot,
    generation: &str,
    scripts: &SieveScripts,
    deadline: Instant,
) -> Result<Vec<PathBuf>, ConfigError> {
    let root = Path::new(SIEVE_DIR).join(generation);
    fs.ensure_public_directory(&root)
        .map_err(|source| file_error("create Sieve generation", &root, source))?;
    // Pigeonhole records the source's absolute path in its binary. The
    // selected include points at the same immutable path used by sievec.
    let location = root.join("location.conf");
    let config = scripts
        .location
        .replace(SIEVE_CURRENT, &root.to_string_lossy());
    fs.write_atomic(&location, config.as_bytes(), 0o644, scripts.owner)
        .map_err(|source| file_error("stage Sieve location", &location, source))?;
    let mut sources = Vec::new();
    for (address, script) in &scripts.entries {
        check_deadline(deadline)?;
        let (local, domain) = address
            .split_once('@')
            .ok_or(ConfigError::MissingCommand("Sieve mailbox identity"))?;
        let directory = root.join(domain);
        fs.ensure_public_directory(&directory)
            .map_err(|source| file_error("create Sieve directory", &directory, source))?;
        let path = directory.join(format!("{local}.sieve"));
        fs.write_atomic(&path, script.as_bytes(), 0o640, scripts.owner)
            .map_err(|source| file_error("stage Sieve source", &path, source))?;
        sources.push(path);
    }
    Ok(sources)
}

fn cleanup(fs: &FsRoot, journal: &MailJournal) -> Result<(), ConfigError> {
    retire_sieve(fs, journal).map_err(|source| {
        file_error(
            "retire inactive Sieve generation",
            Path::new(SIEVE_DIR),
            source,
        )
    })?;
    for backup in &journal.backups {
        for kind in [
            "next",
            "gate",
            "union",
            "bootstrap",
            "validation",
            "delivery-paused",
            "prepared-routes",
        ] {
            if is_staged(fs, backup.path(), kind)? {
                let path = staged(backup.path(), kind);
                fs.remove_file(&path)
                    .map_err(|source| file_error("remove mail candidate", &path, source))?;
            }
        }
        fs.discard_backup(backup)
            .map_err(|source| file_error("discard mail backup", backup.path(), source))?;
    }
    remove_journal(fs, journal.path())
}

// Both mail units run this command before starting. On reboot no process can
// have authenticated or loaded the in-flight files. During the same boot keep
// the journal for the agent to verify the other daemon and retire its maps.
pub async fn recover_mail_on_start(fs: &FsRoot) -> Result<(), ConfigError> {
    let pending = || -> Result<bool, ConfigError> {
        Ok(journal_exists(fs, Path::new(CREDENTIAL_JOURNAL))?
            || journal_exists(fs, Path::new(JOURNAL))?)
    };
    if !pending()? {
        return Ok(());
    }
    let deadline = Instant::now() + crate::REQUEST_TIMEOUT;
    let _lock = loop {
        match lock_configuration(fs).await {
            Err(ConfigError::ActivationInProgress) if Instant::now() < deadline => {
                sleep(Duration::from_millis(50)).await;
            }
            result => break result?,
        }
    };
    let credentials = Path::new(CREDENTIAL_JOURNAL);
    if journal_exists(fs, credentials)? {
        Box::pin(recover(
            fs,
            None,
            MailJournal::load(fs, credentials)?,
            false,
        ))
        .await?;
    }
    let path = Path::new(JOURNAL);
    if !journal_exists(fs, path)? {
        return Ok(());
    }
    let journal = MailJournal::load(fs, path)?;
    if journal.listeners_only {
        return recover(fs, None, journal, false).await;
    }
    if journal.boot_id == rebuild_php::boot_id(fs)? {
        match journal.phase {
            MailPhase::Publishing if extended_routes(&journal) => {
                if journal.users_removed {
                    let users = journal.backup(USERDB)?;
                    if journal.users_added && is_staged(fs, users.path(), "union")? {
                        publish_union(fs, users)?;
                    } else {
                        restore_files(fs, &journal, |path| path == Path::new(USERDB))?;
                    }
                }
                return restore_files(fs, &journal, |path| {
                    journal
                        .dkim_removal
                        .as_ref()
                        .is_some_and(|removal| removal.contains(path))
                        || matches!(
                            path.to_str(),
                            Some(
                                POSTFIX
                                    | POSTFIX_MASTER
                                    | PASSWD
                                    | DOVECOT
                                    | SIEVE_CURRENT
                                    | submission::ACTIVE
                            )
                        )
                });
            }
            MailPhase::Committed if extended_routes(&journal) => {
                return finish_committed(fs, None, &journal, false).await;
            }
            MailPhase::Publishing => {
                return Err(ConfigError::ServiceRecoveryPending(JOURNAL.into()));
            }
            MailPhase::Committed if journal.next_sieve.is_some() => {
                return Err(ConfigError::ServiceRecoveryPending(JOURNAL.into()));
            }
            _ => (),
        }
    }
    recover(fs, None, journal, false).await
}

fn journal_exists(fs: &FsRoot, path: &Path) -> Result<bool, ConfigError> {
    match fs.path_exists(path) {
        Ok(exists) => Ok(exists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(journal_error(path, error)),
    }
}

pub(super) fn allows_credential_recovery(fs: &FsRoot) -> Result<bool, ConfigError> {
    let path = Path::new(JOURNAL);
    Ok(!journal_exists(fs, path)? || MailJournal::load(fs, path)?.listeners_only)
}

pub(super) async fn recover_locked(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    path: &Path,
) -> Result<(), ConfigError> {
    let journal = MailJournal::load(fs, path)?;
    let same_boot = journal.boot_id == rebuild_php::boot_id(fs)?;
    let verify_submission = matches!(
        journal.phase,
        MailPhase::Publishing | MailPhase::AwaitingSubmissionVerification
    ) && submission_changed(&journal);
    recover(
        fs,
        (same_boot || verify_submission).then_some(runner),
        journal,
        false,
    )
    .await
}

async fn recover(
    fs: &FsRoot,
    runner: Option<&dyn CommandRunner>,
    mut journal: MailJournal,
    retain_after_restore: bool,
) -> Result<(), ConfigError> {
    match journal.phase {
        MailPhase::Committed => return finish_committed(fs, runner, &journal, true).await,
        MailPhase::Staging | MailPhase::Restored => return cleanup(fs, &journal),
        MailPhase::AwaitingSubmissionVerification => {
            if let Some(runner) = runner {
                verify_restored_submission(
                    fs,
                    runner,
                    &journal,
                    Instant::now() + crate::REQUEST_TIMEOUT,
                )
                .await?;
                journal.phase = MailPhase::Restored;
                journal.store(fs)?;
                return cleanup(fs, &journal);
            }
            return Ok(());
        }
        MailPhase::Publishing => (),
    }
    if journal.listeners_only {
        restore_files(fs, &journal, |_| true)?;
        if let Some(runner) = runner {
            let deadline = Instant::now() + crate::REQUEST_TIMEOUT;
            reload_postfix(runner, deadline).await?;
            verify_restored_submission(fs, runner, &journal, deadline).await?;
            return cleanup(fs, &journal);
        }
        journal.phase = MailPhase::AwaitingSubmissionVerification;
        return journal.store(fs);
    }
    if journal.credentials_only {
        restore_files(fs, &journal, |_| true)?;
        if let Some(runner) = runner {
            reload_dovecot(runner, Instant::now() + crate::REQUEST_TIMEOUT).await?;
        }
        return cleanup(fs, &journal);
    }
    let deadline = Instant::now() + crate::REQUEST_TIMEOUT;
    let routes = async {
        if let (Some(generation), Some(runner)) = (&journal.next_sieve, runner)
            && fs
                .read_trusted_symlink(Path::new(SIEVE_CURRENT))
                .map_err(|source| {
                    file_error(
                        "inspect live Sieve generation",
                        Path::new(SIEVE_CURRENT),
                        source,
                    )
                })?
                .as_deref()
                == Some(Path::new(generation))
        {
            pause_delivery(runner, deadline).await?;
        }
        // Restore removed user records before restoring their routes. Keep
        // newly added records until Postfix confirms the old routes.
        if journal.users_removed {
            if journal.users_added && runner.is_some() {
                let backup = journal.backup(USERDB)?;
                if is_staged(fs, backup.path(), "union")? {
                    publish_union(fs, backup)?;
                }
            } else {
                restore_files(fs, &journal, |path| path == Path::new(USERDB))?;
            }
            if let Some(runner) = runner {
                reload_dovecot(runner, deadline).await?;
                verify_users(fs, runner, deadline).await?;
            }
        }
        restore_files(fs, &journal, |path| {
            matches!(path.to_str(), Some(POSTFIX | POSTFIX_MASTER))
        })?;
        if journal.routes_changed
            && let Some(runner) = runner
        {
            reload_and_verify_postfix(
                fs,
                runner,
                journal.previous_routes.as_deref().unwrap_or_default(),
                extended_postfix(&journal),
                deadline,
            )
            .await?;
        }
        Ok::<_, ConfigError>(())
    }
    .await;
    // Keep the journal armed for an unverified Postfix rollback. Restore
    // LMTP and the prior filters and credentials even on that error path.
    let files = restore_files(fs, &journal, |path| {
        matches!(
            path.to_str(),
            Some(PASSWD | DOVECOT | SIEVE_CURRENT | dkim::CONFIG)
        ) || journal
            .dkim_removal
            .as_ref()
            .is_some_and(|removal| removal.contains(path))
            || routes.is_ok() && !matches!(path.to_str(), Some(POSTFIX | POSTFIX_MASTER))
    });
    let mut failures = Vec::new();
    if let Some(runner) = runner {
        if files.is_ok()
            && let Some(removal) = &journal.dkim_removal
        {
            failures.extend(
                removal
                    .reload_and_verify(fs, runner, true, deadline)
                    .await
                    .err(),
            );
        }
        if files.is_ok() && routes.is_ok() && journal.accounts_changed {
            failures.extend(reload_spam_accounts(fs, runner, deadline).await.err());
        }
        if journal.dovecot_changed || journal.next_sieve.is_some() {
            // A Postfix or other rollback error must never keep LMTP disabled.
            let deadline = Instant::now() + crate::REQUEST_TIMEOUT;
            let result = async {
                if journal.next_sieve.is_some()
                    && read_probe_file(fs, DOVECOT)?.contains("private/lpanel-lmtp")
                {
                    resume_delivery(runner, deadline).await?;
                } else {
                    reload_dovecot(runner, deadline).await?;
                }
                verify_users(fs, runner, deadline).await
            }
            .await;
            failures.extend(result.err());
        }
        failures.extend(
            kick(
                runner,
                &journal.revoke,
                Instant::now() + crate::REQUEST_TIMEOUT,
            )
            .await
            .err(),
        );
    }
    failures.extend(routes.err());
    failures.extend(files.err());
    if !failures.is_empty() {
        let cause = failures.remove(0);
        return Err(with_rollback(cause, failures));
    }
    journal.phase = MailPhase::Restored;
    journal.store(fs)?;
    if retain_after_restore {
        Ok(())
    } else {
        cleanup(fs, &journal)
    }
}

fn restore_files(
    fs: &FsRoot,
    journal: &MailJournal,
    include: impl Fn(&Path) -> bool,
) -> Result<(), ConfigError> {
    let mut failures = Vec::new();
    for backup in journal.backups.iter().filter(|file| include(file.path())) {
        if let Err(source) = fs.restore_backup(backup) {
            failures.push(file_error("restore mail backup", backup.path(), source));
        }
    }
    match failures.len() {
        0 => Ok(()),
        _ => {
            let cause = failures.remove(0);
            Err(with_rollback(cause, failures))
        }
    }
}

fn read_config(fs: &FsRoot, path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, ConfigError> {
    match fs.open_trusted_file(path, 0o022) {
        Ok(file) => {
            let mut bytes = zeroize::Zeroizing::new(Vec::new());
            file.take(crate::mail::MAX_STATE_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|source| file_error("read mail file", path, source))?;
            if bytes.len() as u64 > crate::mail::MAX_STATE_BYTES {
                return Err(file_error(
                    "read mail file",
                    path,
                    io::Error::other("mail file is too large"),
                ));
            }
            Ok(bytes)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Default::default()),
        Err(source) => Err(file_error("open mail file", path, source)),
    }
}

fn owner_of(fs: &FsRoot, path: &Path) -> Result<Owner, ConfigError> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs
        .open_trusted_file(path, 0o022)
        .and_then(|file| file.metadata())
        .map_err(|source| file_error("inspect mail candidate", path, source))?;
    Ok(Owner {
        uid: meta.uid(),
        gid: meta.gid(),
    })
}

async fn verify_guard(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let command = Command::new(SYSTEMCTL, SERVICE_TIMEOUT)
        .args(["show", "--property=ExecStartPre", "--value", "--", unit])
        .clear_environment();
    let result =
        run_before_deadline(runner, &command, "confirm mail startup guard", deadline).await?;
    let property = String::from_utf8_lossy(&result.stdout);
    if !property.contains(&format!("argv[]={STARTUP_COMMAND} ;"))
        || !property.contains(&format!(
            "path={} ;",
            STARTUP_COMMAND.split(' ').next().unwrap_or_default()
        ))
        || !property.contains("ignore_errors=no")
    {
        return Err(ConfigError::MailStartupGuardMissing(unit.into()));
    }
    Ok(())
}

async fn reload_dovecot(runner: &dyn CommandRunner, deadline: Instant) -> Result<(), ConfigError> {
    let command = Command::new(DOVEADM, SERVICE_TIMEOUT)
        .args(["reload"])
        .clear_environment();
    run_before_deadline(runner, &command, "reload Dovecot", deadline).await?;
    Ok(())
}

async fn lmtp_status(runner: &dyn CommandRunner, deadline: Instant) -> Result<String, ConfigError> {
    let command = Command::new(DOVEADM, SERVICE_TIMEOUT)
        .args(["service", "status", "lmtp"])
        .clear_environment();
    let output = run_before_deadline(runner, &command, "inspect Dovecot LMTP", deadline).await?;
    String::from_utf8(output.stdout).map_err(|_| ConfigError::DovecotUsersUnconfirmed)
}

async fn pause_delivery(runner: &dyn CommandRunner, deadline: Instant) -> Result<(), ConfigError> {
    let status = lmtp_status(runner, deadline).await?;
    if status.trim().is_empty() {
        return Ok(()); // LMTP is disabled in the running generation.
    }
    let command = Command::new(DOVEADM, SERVICE_TIMEOUT)
        .args(["service", "stop", "lmtp"])
        .clear_environment();
    if !status.lines().any(|line| line.trim() == "doveadm_stop: y") {
        run_before_deadline(runner, &command, "pause Dovecot LMTP", deadline).await?;
    }
    loop {
        let status = lmtp_status(runner, deadline).await?;
        if status.lines().any(|line| line.trim() == "doveadm_stop: y")
            && status.lines().any(|line| line.trim() == "process_count: 0")
        {
            return Ok(());
        }
        check_deadline(deadline)?;
        sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_lmtp(runner: &dyn CommandRunner, deadline: Instant) -> Result<(), ConfigError> {
    loop {
        let status = lmtp_status(runner, deadline).await?;
        if status.lines().any(|line| line.trim() == "doveadm_stop: n")
            && status.lines().any(|line| line.trim() == "listening: y")
        {
            return Ok(());
        }
        check_deadline(deadline)?;
        sleep(Duration::from_millis(50)).await;
    }
}

async fn resume_delivery(runner: &dyn CommandRunner, deadline: Instant) -> Result<(), ConfigError> {
    if let Err(first) = reload_dovecot(runner, deadline).await {
        reload_dovecot(runner, deadline)
            .await
            .map_err(|second| with_rollback(first, vec![second]))?;
    }
    wait_for_lmtp(runner, deadline).await
}

async fn reload_postfix(runner: &dyn CommandRunner, deadline: Instant) -> Result<(), ConfigError> {
    let command = Command::new("/usr/sbin/postfix", SERVICE_TIMEOUT)
        .args(["reload"])
        .clear_environment();
    run_before_deadline(runner, &command, "reload Postfix", deadline).await?;
    Ok(())
}

async fn reload_and_verify_postfix(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    routes: &[String],
    extended: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    reload_postfix(runner, deadline).await?;
    verify_routes(fs, runner, deadline).await?;
    let main = read_probe_file(fs, POSTFIX)?;
    let submission_configured = submission::active_map(&main)?.is_some();
    if extended {
        verify_postfix_services(fs, runner, routes, submission_configured, deadline).await?;
    }
    Ok(())
}

fn list_transport_enabled(fs: &FsRoot) -> Result<bool, ConfigError> {
    Ok(read_probe_file(fs, POSTFIX_MASTER)?
        .lines()
        .any(|line| line.split_whitespace().next() == Some("lpanel-list")))
}

fn extended_postfix(journal: &MailJournal) -> bool {
    extended_routes(journal) || submission_changed(journal)
}

fn submission_changed(journal: &MailJournal) -> bool {
    journal.listeners.is_some()
}

async fn verify_restored_submission(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    journal: &MailJournal,
    deadline: Instant,
) -> Result<(), ConfigError> {
    if let Some(expected) = &journal.listeners
        && &submission::listeners(runner, deadline).await? != expected
    {
        return Err(ConfigError::PostfixRoutesUnconfirmed);
    }
    if journal.previous_sender_map.is_some() {
        submission::verify_published(fs, runner, None, deadline).await?;
    }
    Ok(())
}

fn extended_routes(journal: &MailJournal) -> bool {
    journal.routes_changed
        && (journal.next_routes.len() > 3
            || journal
                .previous_routes
                .as_ref()
                .is_some_and(|routes| routes.len() > 3))
}

async fn validate_postfix_candidate(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    routes: &[String],
    main_kind: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let parent = Path::new("/etc/postfix");
    fs.trusted_directory(parent)
        .map_err(|source| file_error("open Postfix directory", parent, source))?;
    let preview = tempfile::Builder::new()
        .prefix(".lpanel-mail-validation-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(fs.system_path("/etc/postfix"))
        .map_err(|source| file_error("create Postfix validation directory", parent, source))?;
    let preview_name = preview.path().file_name().unwrap_or_default();
    let preview_dir = parent.join(preview_name);
    let master = if is_staged(fs, Path::new(POSTFIX_MASTER), "next")? {
        staged(Path::new(POSTFIX_MASTER), "next")
    } else {
        PathBuf::from(POSTFIX_MASTER)
    };
    let master = read_probe_file(fs, master)?;
    let main = read_probe_file(fs, staged(Path::new(POSTFIX), main_kind))?;
    let sender_map = submission::active_map(&main)?;
    let enabled = master.lines().any(|line| line == LIST_SERVICE);
    for (name, config) in [("master.cf", master.as_str()), ("main.cf", main.as_str())] {
        let path = preview_dir.join(name);
        fs.write_atomic(
            &path,
            config.as_bytes(),
            0o600,
            Owner {
                uid: geteuid().as_raw(),
                gid: getegid().as_raw(),
            },
        )
        .map_err(|source| file_error("stage Postfix validation config", &path, source))?;
    }
    let postconf = Command::new("/usr/sbin/postconf", SERVICE_TIMEOUT)
        .args([OsString::from("-c"), preview_dir.into_os_string()])
        .clear_environment();
    let output = run_before_deadline(
        runner,
        &postconf.clone().args([
            "-xh",
            "virtual_mailbox_domains",
            "virtual_mailbox_maps",
            "virtual_alias_maps",
            "transport_maps",
            "smtpd_milters",
            "non_smtpd_milters",
            "smtpd_relay_restrictions",
            "receive_override_options",
            "smtpd_milter_maps",
            "smtpd_proxy_filter",
        ]),
        "validate staged Postfix routing configuration",
        deadline,
    )
    .await?;
    let mut parameters = std::str::from_utf8(&output.stdout)
        .map_err(|_| ConfigError::PostfixRoutesUnconfirmed)?
        .lines();
    for route in routes.iter().take(POSTFIX_MAPS) {
        if !parameters.next().is_some_and(|value| {
            value
                .split_whitespace()
                .any(|map| map.strip_prefix("proxy:texthash:") == Some(route))
        }) {
            return Err(ConfigError::PostfixRoutesUnconfirmed);
        }
    }
    let milters = if routes.len() == 3 {
        parameters.nth(1)
    } else {
        parameters.next()
    };
    let generation = admission_generation(routes);
    if let Some(generation) = generation {
        let expected = format!("unix:private/{},", admission_service(generation));
        let expected_milter = |value: &str| value.split_whitespace().any(|part| part == expected);
        let split_access = format!("check_recipient_access proxy:regexp:{},", routes[5]);
        if !milters.is_some_and(expected_milter)
            || !parameters.next().is_some_and(expected_milter)
            || !parameters
                .next()
                .is_some_and(|value| value.starts_with(&split_access))
            || parameters.next().is_none_or(disables_admission)
            || !(parameters.next() == Some("") && parameters.next() == Some(""))
        {
            return Err(ConfigError::PostfixRoutesUnconfirmed);
        }
    }
    if generation.is_some() || sender_map.is_some() {
        let overrides = run_before_deadline(
            runner,
            &postconf.clone().args(["-P"]),
            "validate SMTP filter overrides",
            deadline,
        )
        .await?;
        let overrides = std::str::from_utf8(&overrides.stdout)
            .map_err(|_| ConfigError::PostfixRoutesUnconfirmed)?;
        if sender_map.is_some() {
            submission::verify_overrides(overrides, &master)?;
        }
        if overrides.lines().any(|line| {
            let (name, value) = line.split_once('=').unwrap_or_default();
            let name = name.trim_end();
            let managed = sender_map.is_some() && submission::service_override(name);
            !managed
                && (name.ends_with("/smtpd_sasl_auth_enable") && value.trim() != "no"
                    || generation.is_some()
                        && (name.ends_with("/smtpd_milters")
                            || name.ends_with("/non_smtpd_milters")
                            || name.ends_with("/smtpd_relay_restrictions")
                            || name.ends_with("/milter_rcpt_macros")
                            || name.ends_with("/milter_end_of_data_macros")
                            || name.ends_with("/smtpd_milter_maps") && !value.trim().is_empty()
                            || name.ends_with("/smtpd_proxy_filter") && !value.trim().is_empty()
                            || name.ends_with("/receive_override_options")
                                && disables_admission(value)))
        }) {
            return Err(ConfigError::PostfixRoutesUnconfirmed);
        }
    }
    let output = run_before_deadline(
        runner,
        &postconf.args(["-M"]),
        "validate Postfix master services",
        deadline,
    )
    .await?;
    let services =
        std::str::from_utf8(&output.stdout).map_err(|_| ConfigError::PostfixRoutesUnconfirmed)?;
    submission::verify_services(services, sender_map.is_some())?;

    verify_master(
        &output.stdout,
        enabled,
        generation,
        main_kind == "prepared-routes",
    )
}

fn verify_master(
    output: &[u8],
    enabled: bool,
    generation: Option<&str>,
    deferred: bool,
) -> Result<(), ConfigError> {
    let output = std::str::from_utf8(output).map_err(|_| ConfigError::PostfixRoutesUnconfirmed)?;
    let mut services = output
        .lines()
        .filter(|line| line.split_whitespace().next() == Some("lpanel-list"));
    let matched = match services.next() {
        Some(line) => enabled && line.split_whitespace().eq(LIST_SERVICE.split_whitespace()),
        None => !enabled,
    };
    if !matched
        || services.next().is_some()
        || !output
            .lines()
            .any(|line| line.split_whitespace().next() == Some("lmtp"))
        || deferred
            && !output.lines().any(|line| {
                let fields = line.split_whitespace().collect::<Vec<_>>();
                fields.first() == Some(&"retry") && fields.get(7) == Some(&"error")
            })
    {
        return Err(ConfigError::PostfixRoutesUnconfirmed);
    }
    let mut admission = output.lines().filter(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|name| name.starts_with("lpanel-admit-"))
    });
    if let Some(generation) = generation
        && !admission.next().is_some_and(|line| {
            line.split_whitespace()
                .eq(admission_master(generation).split_whitespace())
        })
    {
        return Err(ConfigError::PostfixRoutesUnconfirmed);
    }
    if admission.next().is_some() {
        return Err(ConfigError::PostfixRoutesUnconfirmed);
    }
    Ok(())
}

fn disables_admission(options: &str) -> bool {
    options
        .split(|ch: char| ch.is_whitespace() || ch == ',')
        .any(|option| matches!(option, "no_milters" | "no_address_mappings"))
}

async fn verify_postfix_services(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    routes: &[String],
    submission_configured: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let enabled = list_transport_enabled(fs)?;
    let generation = admission_generation(routes);
    let output = run_before_deadline(
        runner,
        &Command::new("/usr/sbin/postconf", SERVICE_TIMEOUT)
            .args(["-M"])
            .clear_environment(),
        "verify published Postfix master services",
        deadline,
    )
    .await?;
    let deferred = if let Some(path) = routes.get(3) {
        read_probe_file(fs, path)?.lines().any(|line| {
            line.split_once(' ')
                .is_some_and(|(_, value)| value.starts_with("retry:"))
        })
    } else {
        false
    };
    verify_master(&output.stdout, enabled, generation, deferred)?;
    let submission_enabled = submission_configured
        && read_probe_file(fs, POSTFIX_MASTER)?
            .lines()
            .any(|line| line == submission::BEGIN);
    let services =
        std::str::from_utf8(&output.stdout).map_err(|_| ConfigError::PostfixRoutesUnconfirmed)?;
    submission::verify_services(services, submission_enabled)?;
    if submission_configured
        && !submission_enabled
        && services.lines().any(submission::managed_listener)
    {
        return Err(ConfigError::PostfixRoutesUnconfirmed);
    }
    if !submission_enabled {
        verify_postfix_socket(
            fs.system_path(submission::POLICY_SOCKET),
            None,
            None,
            deadline,
        )
        .await?;
    }
    let expected = enabled.then_some(DELIVERY_GREETING);
    verify_postfix_socket(
        fs.system_path(POSTFIX_LIST_SOCKET),
        expected,
        None,
        deadline,
    )
    .await?;
    if let Some(generation) = generation {
        verify_admission_socket(fs, generation, deadline).await?;
    }
    if let Some(path) = routes.get(3) {
        verify_delivery_routes(fs, &read_probe_file(fs, path)?, deadline).await?;
    }
    Ok(())
}

pub(crate) async fn verify_admission_socket(
    fs: &FsRoot,
    generation: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let socket = fs
        .system_path("/var/spool/postfix/private")
        .join(admission_service(generation));
    // Milter OPTNEG: version 6, no message modifications or optional callbacks.
    let frame = b"\0\0\0\x0dO\0\0\0\x06\0\0\0\0\0\0\0\0";
    verify_postfix_socket(socket, Some(frame), Some(frame), deadline).await
}

async fn verify_delivery_routes(
    fs: &FsRoot,
    transport_map: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    // Ask the same resolver as qmgr, using the private list domain after
    // alias expansion. No message is queued and no network delivery occurs.
    let probes = transport_map
        .lines()
        .filter_map(|line| {
            let (domain, destination) = line.split_once(' ')?;
            let (transport, next_hop) = destination.split_once(':')?;
            matches!(transport, "smtp" | "retry" | "lpanel-list").then_some((
                domain,
                transport,
                if next_hop.is_empty() {
                    domain
                } else {
                    next_hop
                },
            ))
        })
        .collect::<Vec<_>>();
    if probes.is_empty() {
        return Ok(());
    }
    let until = deadline.min(Instant::now() + Duration::from_secs(2));
    loop {
        let probe = async {
            let mut stream =
                BufReader::new(UnixStream::connect(fs.system_path(REWRITE_SOCKET)).await?);
            let mut greeting = [0; REWRITE_GREETING.len()];
            stream.read_exact(&mut greeting).await?;
            if greeting != REWRITE_GREETING {
                return Ok::<_, io::Error>(false);
            }
            for (domain, transport, next_hop) in &probes {
                // The '~' local part cannot be provisioned as a hosted mailbox.
                let address = format!("lpanel~route-probe@{domain}");
                let request = format!("request\0resolve\0sender\0\0address\0{address}\0\0");
                stream.write_all(request.as_bytes()).await?;
                let mut response = Vec::new();
                let mut limited = (&mut stream).take(4096);
                for _ in 0..10 {
                    if limited.read_until(0, &mut response).await? == 0 {
                        return Ok(false);
                    }
                }
                if limited.read_u8().await? != 0
                    || !matches!(
                        std::str::from_utf8(&response).unwrap_or_default().split_terminator('\0')
                            .collect::<Vec<_>>().as_slice(),
                        ["flags", _, "transport", actual_transport, "nexthop", actual_hop,
                            "recipient", actual_address, "flags", flags]
                        if actual_transport == transport && actual_hop == next_hop
                            && actual_address == &address
                            && flags.parse::<u32>().is_ok_and(|flags| flags & 0b1100 == 0)
                    )
                {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        if matches!(timeout_at(until, probe).await, Ok(Ok(true))) {
            return Ok(());
        }
        if until.saturating_duration_since(Instant::now()) <= Duration::from_millis(50) {
            return Err(ConfigError::PostfixRoutesUnconfirmed);
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn verify_postfix_socket(
    socket: PathBuf,
    expected: Option<&[u8]>,
    request: Option<&[u8]>,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let until = deadline.min(Instant::now() + Duration::from_secs(2));
    loop {
        check_deadline(deadline)?;
        let attempt = async {
            match (UnixStream::connect(&socket).await, expected) {
                (Ok(mut stream), Some(expected)) => {
                    if let Some(request) = request
                        && stream.write_all(request).await.is_err()
                    {
                        return false;
                    }
                    let mut reply = vec![0; expected.len()];
                    stream.read_exact(&mut reply).await.is_ok() && reply == expected
                }
                (Err(error), None) => matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ),
                _ => false,
            }
        };
        if timeout_at(
            until.min(Instant::now() + Duration::from_millis(500)),
            attempt,
        )
        .await
        .unwrap_or(false)
        {
            return Ok(());
        }
        if until.saturating_duration_since(Instant::now()) <= Duration::from_millis(50) {
            return Err(ConfigError::PostfixRoutesUnconfirmed);
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn verify_auth_gate(
    runner: &dyn CommandRunner,
    addresses: &[String],
    deadline: Instant,
) -> Result<(), ConfigError> {
    let reload_grace = deadline.min(Instant::now() + Duration::from_secs(2));
    for address in addresses {
        let command = Command::new(DOVEADM, SERVICE_TIMEOUT)
            .args([
                "auth",
                "lookup",
                "-f",
                "user",
                "-x",
                "service=imap",
                address,
            ])
            .clear_environment();
        loop {
            match run_before_deadline(runner, &command, "confirm Dovecot login gate", deadline)
                .await
            {
                // EX_NOUSER is the expected result. Only ask for the user
                // field so an unexpected match cannot print a password hash.
                Err(ConfigError::CommandExit { output, .. })
                    if output.status.code() == Some(67) =>
                {
                    break;
                }
                Err(ConfigError::TimedOut) => return Err(ConfigError::TimedOut),
                _ if Instant::now() < reload_grace => {
                    sleep(Duration::from_millis(50)).await;
                }
                _ => return Err(ConfigError::DovecotCredentialsUnconfirmed),
            }
        }
    }
    Ok(())
}

async fn kick(
    runner: &dyn CommandRunner,
    addresses: &[String],
    deadline: Instant,
) -> Result<(), ConfigError> {
    let mut failures = Vec::new();
    for address in addresses {
        let command = Command::new(DOVEADM, SERVICE_TIMEOUT)
            .args(["kick", address])
            .clear_environment();
        if let Err(error) =
            run_before_deadline(runner, &command, "revoke Dovecot sessions", deadline).await
        {
            failures.push(error);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        let cause = failures.remove(0);
        Err(ConfigError::MailRevocation(Box::new(with_rollback(
            cause, failures,
        ))))
    }
}

fn records(bytes: &[u8]) -> Result<std::collections::BTreeMap<&str, &str>, ConfigError> {
    std::str::from_utf8(bytes)
        .map_err(|_| ConfigError::DovecotUsersUnconfirmed)?
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.split_once(':')
                .ok_or(ConfigError::DovecotUsersUnconfirmed)
        })
        .collect()
}

fn encode_records<'a>(records: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    records
        .into_iter()
        .map(|(address, fields)| format!("{address}:{fields}\n"))
        .collect()
}

fn read_mail_candidate(
    fs: &FsRoot,
    files: &[StagedFile],
    path: &str,
) -> Result<String, ConfigError> {
    let target = Path::new(path);
    let contents = files
        .iter()
        .find(|file| file.path == target)
        .and_then(|file| file.content.as_ref())
        .ok_or(ConfigError::MissingCommand("mail candidate file"))?
        .saved_bytes(fs, target)?;
    std::str::from_utf8(&contents)
        .map(str::to_owned)
        .map_err(|_| ConfigError::PostfixRoutesUnconfirmed)
}

fn prepare_deferred_transport(
    txn: &mut ConfigTxn,
    previous: Option<&[String]>,
    next: &[String],
) -> Result<Option<String>, ConfigError> {
    if previous == Some(next) {
        return Ok(None);
    }
    let retry = "retry:4.3.0 Mail route activation pending";
    let mut staged_routes = std::collections::BTreeMap::new();
    if let Some(path) = previous.and_then(|routes| routes.get(3)) {
        for line in read_probe_file(&txn.fs, path)?.lines() {
            let (key, value) = line
                .split_once(' ')
                .ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
            if value.starts_with("smtp:[") {
                staged_routes.insert(key.to_owned(), retry.to_owned());
            }
        }
    }
    let Some(transport) = next
        .get(3)
        .or_else(|| previous.and_then(|routes| routes.get(3)))
    else {
        return Ok(None);
    };
    if let Some(next_transport) = next.get(3) {
        for line in read_mail_candidate(&txn.fs, &txn.files, next_transport)?.lines() {
            let (key, route) = line
                .split_once(' ')
                .ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
            if key != "@@@@" {
                let route = if route == "lpanel-list:" || route.starts_with("smtp:[") {
                    retry
                } else {
                    route
                };
                staged_routes.insert(key.to_owned(), route.to_owned());
            }
        }
    }
    if staged_routes.is_empty() {
        return Ok(None);
    }
    let mut deferred = String::new();
    for (key, route) in staged_routes {
        deferred.push_str(&format!("{key} {route}\n"));
    }
    let generation = data_encoding::HEXLOWER
        .encode(ring::digest::digest(&ring::digest::SHA256, deferred.as_bytes()).as_ref());
    let path = format!("{}.{generation}", crate::mail::TRANSPORTS);
    deferred.push_str(&format!("@@@@ {generation}\n"));
    let owner = if next.get(3).is_some() {
        txn.files
            .iter()
            .find(|file| file.path == Path::new(transport))
            .and_then(|file| file.content.as_ref())
            .ok_or(ConfigError::MissingCommand("mail transport owner"))?
            .owner
    } else {
        owner_of(&txn.fs, Path::new(transport))?
    };
    txn.stage(&path, deferred.as_bytes(), 0o640, owner)
        .map_err(|source| {
            file_error("plan deferred Postfix transport", Path::new(&path), source)
        })?;
    Ok(Some(path))
}

impl ConfigTxn {
    pub(crate) async fn apply_submission_listeners(
        self,
        runner: &dyn CommandRunner,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        let fs = &self.fs;
        let listeners = submission::listeners(runner, deadline).await?;
        if let Some(port) = listeners.foreign() {
            return Err(ConfigError::SubmissionPortOccupied(port.to_owned()));
        }
        let previous = read_probe_file(fs, POSTFIX)?;
        let previous_sender_map = submission::active_map(&previous)?;
        if previous_sender_map.is_some() {
            submission::verify_published(fs, runner, None, deadline).await?;
        }
        let candidate = read_mail_candidate(fs, &self.files, POSTFIX)?;
        let sender_map =
            submission::active_map(&candidate)?.ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
        let routes = active_routes(&candidate)
            .flatten()
            .ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
        let backups = self
            .files
            .iter()
            .map(|file| {
                fs.plan_backup(&file.path)
                    .map_err(|source| file_error("plan submission backup", &file.path, source))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut journal = MailJournal {
            boot_id: rebuild_php::boot_id(fs)?,
            phase: MailPhase::Staging,
            credentials_only: false,
            listeners_only: true,
            listeners: Some(listeners),
            backups,
            revoke: Vec::new(),
            dovecot_changed: false,
            accounts_changed: false,
            routes_changed: true,
            previous_routes: None,
            next_routes: routes,
            sender_map: Some(sender_map.clone()),
            previous_sender_map,
            prepared_transport: None,
            users_removed: false,
            users_added: false,
            sieve_removals: Vec::new(),
            next_sieve: None,
            dkim_removal: None,
        };
        journal.store(fs)?;
        let result = async {
            for (file, backup) in self.files.iter().zip(&journal.backups) {
                check_deadline(deadline)?;
                fs.copy_backup(backup).map_err(|source| {
                    file_error("back up submission configuration", &file.path, source)
                })?;
                let content = file
                    .content
                    .as_ref()
                    .ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
                write_candidate(fs, file, "next", &content.saved_bytes(fs, &file.path)?)?;
            }
            verify_mail_map(
                fs,
                runner,
                &staged(Path::new(&sender_map), "next"),
                false,
                deadline,
            )
            .await?;
            validate_postfix_candidate(fs, runner, &journal.next_routes, "next", deadline).await?;
            if Some(submission::listeners(runner, deadline).await?) != journal.listeners {
                return Err(ConfigError::PostfixRoutesUnconfirmed);
            }
            journal.phase = MailPhase::Publishing;
            journal.store(fs)?;
            for path in [sender_map.as_str(), POSTFIX_MASTER, POSTFIX] {
                check_deadline(deadline)?;
                publish(fs, journal.backup(path)?, "next")?;
            }
            reload_and_verify_postfix(fs, runner, &journal.next_routes, true, deadline).await?;
            verify_mail_map(fs, runner, Path::new(&sender_map), true, deadline).await?;
            let live = submission::listeners(runner, deadline).await?;
            if let Some(port) = live.foreign() {
                return Err(ConfigError::SubmissionPortOccupied(port.to_owned()));
            }
            submission::verify_published(fs, runner, None, deadline).await?;
            journal.phase = MailPhase::Committed;
            if let Err(error) = journal.store(fs) {
                journal.phase = MailPhase::Publishing;
                if let Err(rearm) = journal.store(fs) {
                    journal.phase = MailPhase::Committed;
                    return Err(with_rollback(error, vec![rearm]));
                }
                return Err(error);
            }
            finish_committed(fs, Some(runner), &journal, true).await
        }
        .await;
        if let Err(cause) = result {
            if journal.phase == MailPhase::Committed {
                return Err(cause);
            }
            let recovery = recover(fs, Some(runner), journal, false).await;
            return Err(with_rollback(cause, recovery.err().into_iter().collect()));
        }
        Ok(())
    }

    pub(crate) async fn apply_mail_credentials(
        self,
        runner: &dyn CommandRunner,
        revoke: Vec<String>,
        gated_identities: Vec<u8>,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        let fs = &self.fs;
        fs.open_trusted_file(Path::new(STARTUP_HOOK), 0o022)
            .map_err(|_| ConfigError::MailStartupGuardMissing(STARTUP_HOOK.into()))?;
        verify_guard(runner, "dovecot.service", deadline).await?;
        let hook = Path::new(STARTUP_HOOK);
        if crate::mail::legacy_recovery_hook(&read_config(fs, hook)?) {
            check_deadline(deadline)?;
            fs.write_atomic(
                hook,
                include_bytes!("../../../../../packaging/mail-recover-on-start.py"),
                0o644,
                Owner {
                    uid: geteuid().as_raw(),
                    gid: getegid().as_raw(),
                },
            )
            .map_err(|source| {
                file_error("update the installed mail recovery hook", hook, source)
            })?;
        }
        let backups = self
            .files
            .iter()
            .map(|file| {
                fs.plan_backup(&file.path)
                    .map_err(|source| file_error("plan credential backup", &file.path, source))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut journal = MailJournal {
            boot_id: rebuild_php::boot_id(fs)?,
            phase: MailPhase::Staging,
            credentials_only: true,
            listeners_only: false,
            listeners: None,
            backups,
            revoke,
            dovecot_changed: true,
            accounts_changed: false,
            routes_changed: false,
            previous_routes: None,
            next_routes: Vec::new(),
            sender_map: None,
            previous_sender_map: None,
            prepared_transport: None,
            users_removed: false,
            users_added: false,
            sieve_removals: Vec::new(),
            next_sieve: None,
            dkim_removal: None,
        };
        journal.store(fs)?;
        let result = async {
            for (file, backup) in self.files.iter().zip(&journal.backups) {
                check_deadline(deadline)?;
                fs.copy_backup(backup)
                    .map_err(|source| file_error("back up mail credentials", &file.path, source))?;
                let content = file
                    .content
                    .as_ref()
                    .ok_or(ConfigError::DovecotCredentialsUnconfirmed)?;
                write_candidate(fs, file, "next", &content.saved_bytes(fs, &file.path)?)?;
                if file.path == Path::new(submission::ACTIVE) {
                    write_candidate(fs, file, "gate", &gated_identities)?;
                }
                if file.path == Path::new(PASSWD) {
                    let previous = read_config(fs, &file.path)?;
                    let gate = zeroize::Zeroizing::new(encode_records(
                        records(&previous)?.into_iter().filter(|(address, _)| {
                            !journal.revoke.iter().any(|revoked| revoked == address)
                        }),
                    ));
                    write_candidate(fs, file, "gate", gate.as_bytes())?;
                }
            }
            validate_dovecot(runner, Path::new(DOVECOT), deadline).await?;
            journal.phase = MailPhase::Publishing;
            journal.store(fs)?;
            // Do not publish the new identity while Dovecot could still
            // authenticate the old password. Temporarily remove only this login.
            publish(fs, journal.backup(submission::ACTIVE)?, "gate")?;
            publish(fs, journal.backup(PASSWD)?, "gate")?;
            reload_dovecot(runner, deadline).await?;
            verify_auth_gate(runner, &journal.revoke, deadline).await?;
            kick(runner, &journal.revoke, deadline).await?;
            journal.phase = MailPhase::Committed;
            if let Err(error) = journal.store(fs) {
                journal.phase = MailPhase::Publishing;
                if let Err(rearm) = journal.store(fs) {
                    journal.phase = MailPhase::Committed;
                    return Err(with_rollback(error, vec![rearm]));
                }
                return Err(error);
            }
            finish_committed(fs, Some(runner), &journal, true).await
        }
        .await;
        if let Err(cause) = result {
            if journal.phase == MailPhase::Committed {
                return Err(cause);
            }
            let recovery = recover(fs, Some(runner), journal, false).await;
            return Err(with_rollback(cause, recovery.err().into_iter().collect()));
        }
        Ok(())
    }

    pub(crate) async fn apply_mail_locked(
        mut self,
        _guard: &ConfigGuard,
        (sieve, dkim_removal): (SieveScripts, Option<dkim::Removal>),
        runner: &dyn CommandRunner,
        postfix_unit: &str,
        deadline: Instant,
        health: &RecoveryHealth,
    ) -> Result<(), ConfigError> {
        let fs = &self.fs.clone();
        fs.open_trusted_file(Path::new(STARTUP_HOOK), 0o022)
            .map_err(|_| ConfigError::MailStartupGuardMissing(STARTUP_HOOK.into()))?;
        for service in ["dovecot.service", postfix_unit] {
            verify_guard(runner, service, deadline).await?;
        }
        if dkim_removal.as_ref().is_some_and(|removal| removal.scanner) {
            crate::mail::spam::verify_startup_dependency(
                runner,
                crate::mail::spam::RSPAMD,
                deadline,
            )
            .await?;
        }
        let previous_config = read_probe_file(fs, POSTFIX)?;
        let previous_sender_map = submission::active_map(&previous_config)?;
        let previous_routes =
            active_routes(&previous_config).ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
        let candidate = read_mail_candidate(fs, &self.files, POSTFIX)?;
        let sender_map = submission::active_map(&candidate)?;
        let next_routes = active_routes(&candidate)
            .flatten()
            .ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
        let prepared_transport =
            prepare_deferred_transport(&mut self, previous_routes.as_deref(), &next_routes)?;
        let files = &self.files;
        let file = |name: &str| {
            files
                .iter()
                .find(|file| file.path == Path::new(name))
                .ok_or(ConfigError::MissingCommand("mail transaction file"))
        };
        let next = |name: &str| {
            let file = file(name)?;
            file.content
                .as_ref()
                .ok_or(ConfigError::MissingCommand("mail candidate"))?
                .saved_bytes(fs, &file.path)
        };
        let previous_users = read_config(fs, Path::new(USERDB))?;
        let previous_credentials = read_config(fs, Path::new(PASSWD))?;
        let legacy = if !fs
            .path_exists(Path::new(USERDB))
            .map_err(|source| file_error("inspect userdb", Path::new(USERDB), source))?
        {
            read_config(fs, Path::new(crate::mail::LEGACY_PASSWD))?
        } else {
            Default::default()
        };
        let old_users = records(if legacy.is_empty() {
            &previous_users
        } else {
            &legacy
        })?;
        let old_passwords: std::collections::BTreeMap<_, _> = records(if legacy.is_empty() {
            &previous_credentials
        } else {
            &legacy
        })?
        .into_iter()
        .map(|(key, value)| (key, value.split(':').next().unwrap_or_default()))
        .collect();
        let next_users = next(USERDB)?;
        let users = records(&next_users)?;
        let next_passwords = next(PASSWD)?;
        let passwords = records(&next_passwords)?;
        let revoke = old_passwords
            .iter()
            .filter(|(key, hash)| passwords.get(*key) != Some(hash))
            .map(|(key, _)| (*key).to_owned())
            .collect::<Vec<_>>();
        let gate = zeroize::Zeroizing::new(encode_records(
            old_passwords
                .iter()
                .filter(|(key, hash)| passwords.get(*key) == Some(hash))
                .map(|(key, hash)| (*key, *hash)),
        ));
        let users_removed = old_users.keys().any(|address| !users.contains_key(address));
        let users_added = users.keys().any(|address| !old_users.contains_key(address));
        let mut union = old_users;
        union.extend(users);
        let union = union
            .into_iter()
            .map(|(address, fields)| {
                // Skip the password field from both the current and preview userdb.
                let (_, userdb) = fields
                    .split_once(':')
                    .ok_or(ConfigError::DovecotUsersUnconfirmed)?;
                Ok(format!("{address}:*:{userdb}\n"))
            })
            .collect::<Result<String, ConfigError>>()?;
        let mut changed = HashSet::new();
        let mut backups = Vec::new();
        for file in files {
            check_deadline(deadline)?;
            let previous = read_config(fs, &file.path)?;
            let differs = match &file.content {
                Some(content) => {
                    !fs.path_exists(&file.path)
                        .map_err(|source| file_error("inspect mail file", &file.path, source))?
                        || content.saved_bytes(fs, &file.path)?.as_ref() != previous.as_slice()
                }
                None => !previous.is_empty(),
            };
            if differs {
                changed.insert(file.path.as_path());
            }
            backups.push(
                fs.plan_backup(&file.path)
                    .map_err(|source| file_error("plan mail backup", &file.path, source))?,
            );
        }
        let mut id = [0; 16];
        SystemRandom::new().fill(&mut id).map_err(|_| {
            journal_error(
                Path::new(JOURNAL),
                io::Error::other("could not name Sieve generation"),
            )
        })?;
        let generation = format!("generation-{}", data_encoding::HEXLOWER.encode(&id));
        backups.push(
            fs.plan_symlink_backup(Path::new(SIEVE_CURRENT))
                .map_err(|source| {
                    file_error(
                        "back up Sieve generation link",
                        Path::new(SIEVE_CURRENT),
                        source,
                    )
                })?,
        );
        let routes_changed = changed.contains(Path::new(POSTFIX))
            || changed.contains(Path::new(POSTFIX_MASTER))
            || sender_map
                .as_ref()
                .is_some_and(|map| changed.contains(Path::new(map)))
            || next_routes
                .iter()
                .any(|name| changed.contains(Path::new(name)));
        let mut journal = MailJournal {
            boot_id: rebuild_php::boot_id(fs)?,
            phase: MailPhase::Staging,
            listeners: None,
            credentials_only: false,
            listeners_only: false,
            backups,
            revoke,
            dovecot_changed: [DOVECOT, USERDB, PASSWD]
                .iter()
                .any(|name| changed.contains(Path::new(name))),
            accounts_changed: changed.contains(Path::new(SPAM_ACCOUNTS)),
            routes_changed,
            previous_routes,
            next_routes,
            sender_map,
            previous_sender_map,
            prepared_transport,
            users_removed,
            users_added,
            sieve_removals: files
                .iter()
                .filter(|file| is_sieve(&file.path) && file.content.is_none())
                .map(|file| file.path.clone())
                .collect(),
            next_sieve: Some(generation.clone()),
            dkim_removal,
        };
        journal.store(fs)?;
        let result = async {
            for backup in &journal.backups {
                check_deadline(deadline)?;
                fs.copy_backup(backup)
                    .map_err(|source| file_error("back up mail file", backup.path(), source))?;
            }
            for file in files {
                if let Some(content) = &file.content {
                    write_candidate(fs, file, "next", &content.saved_bytes(fs, &file.path)?)?;
                }
            }
            write_candidate(fs, file(PASSWD)?, "gate", gate.as_bytes())?;
            let bootstrap = zeroize::Zeroizing::new(encode_records(
                old_passwords.iter().map(|(key, hash)| (*key, *hash)),
            ));
            write_candidate(fs, file(PASSWD)?, "bootstrap", bootstrap.as_bytes())?;
            write_candidate(fs, file(USERDB)?, "union", union.as_bytes())?;
            let sources = stage_sieve(fs, &generation, &sieve, deadline)?;
            validate_candidates(fs, runner, &journal.next_routes, &generation, deadline).await?;
            let rspamd_changes = files
                .iter()
                .filter(|file| {
                    matches!(file.path.to_str(), Some(dkim::CONFIG | SPAM_ACCOUNTS))
                        && changed.contains(file.path.as_path())
                })
                .collect::<Vec<_>>();
            if !rspamd_changes.is_empty() {
                super::smtp_policy::validate_mail_rspamd(runner, rspamd_changes, deadline).await?;
            }
            if extended_postfix(&journal) {
                validate_postfix_candidate(fs, runner, &journal.next_routes, "next", deadline)
                    .await?;
            }
            let mut prepared_routes = journal.next_routes.clone();
            if let Some(path) = &journal.prepared_transport {
                let main = prepared_postfix_config(
                    &read_mail_candidate(fs, files, POSTFIX)?,
                    journal.next_routes.get(3).map(String::as_str),
                    path,
                );
                if let Some(transport) = prepared_routes.get_mut(3) {
                    *transport = path.clone();
                } else {
                    prepared_routes.push(path.clone());
                }
                if active_routes(&main).flatten().as_ref() != Some(&prepared_routes) {
                    return Err(ConfigError::PostfixRoutesUnconfirmed);
                }
                write_candidate(fs, file(POSTFIX)?, "prepared-routes", main.as_bytes())?;
                verify_mail_map(
                    fs,
                    runner,
                    &staged(Path::new(path), "next"),
                    false,
                    deadline,
                )
                .await?;
                validate_postfix_candidate(
                    fs,
                    runner,
                    &prepared_routes,
                    "prepared-routes",
                    deadline,
                )
                .await?;
            }
            for source in sources {
                let binary = source.with_extension("svbin");
                let command = Command::new("/usr/bin/sievec", SERVICE_TIMEOUT)
                    .args([
                        "-c".into(),
                        staged(Path::new(DOVECOT), "validation").into_os_string(),
                        source.into_os_string(),
                        binary.clone().into_os_string(),
                    ])
                    .clear_environment();
                run_before_deadline(runner, &command, "compile staged mailbox Sieve", deadline)
                    .await?;
                let bytes = read_config(fs, &binary)?;
                if bytes.is_empty() {
                    return Err(file_error(
                        "read compiled Sieve",
                        &binary,
                        io::Error::other("missing Sieve binary"),
                    ));
                }
                fs.write_atomic(&binary, &bytes, 0o640, sieve.owner)
                    .map_err(|source| file_error("sync compiled Sieve", &binary, source))?;
            }
            let paused = disable_lmtp(
                std::str::from_utf8(&next(DOVECOT)?)
                    .map_err(|_| ConfigError::DovecotUsersUnconfirmed)?,
            );
            write_candidate(fs, file(DOVECOT)?, "delivery-paused", paused.as_bytes())?;
            let preview = disable_lmtp(&read_probe_file(
                fs,
                staged(Path::new(DOVECOT), "validation"),
            )?);
            write_candidate(fs, file(DOVECOT)?, "validation", preview.as_bytes())?;
            validate_dovecot(runner, &staged(Path::new(DOVECOT), "validation"), deadline).await?;

            check_deadline(deadline)?;
            journal.phase = MailPhase::Publishing;
            journal.store(fs)?;
            if let Some(removal) = &journal.dkim_removal
                && removal.changes_config()
            {
                let backup = journal.backup(dkim::CONFIG)?;
                if removal.remove_config {
                    fs.remove_backed_up(backup).map_err(|source| {
                        file_error("remove DKIM signing configuration", backup.path(), source)
                    })?;
                } else {
                    publish(fs, backup, "next")?;
                }
                removal
                    .reload_and_verify(fs, runner, false, deadline)
                    .await?;
            }
            // Stop and drain existing LMTP workers before moving the link.
            // Use a listener-free configuration for any Dovecot reload
            // needed while verifying the mailbox and credential changes.
            pause_delivery(runner, deadline).await?;
            publish(fs, journal.backup(DOVECOT)?, "delivery-paused")?;
            // With mixed edits publish the union first. Pure removals retain
            // the original users until Postfix confirms the new routing tables.
            if !fs.path_exists(Path::new(PASSWD)).map_err(|source| {
                file_error("inspect mail credentials", Path::new(PASSWD), source)
            })? {
                publish(fs, journal.backup(PASSWD)?, "bootstrap")?;
            }
            let prepare_users = changed.contains(Path::new(USERDB))
                && (!users_removed || users_added || !legacy.is_empty());
            if prepare_users {
                if users_removed {
                    publish_union(fs, journal.backup(USERDB)?)?;
                } else {
                    publish(fs, journal.backup(USERDB)?, "next")?;
                }
            }
            reload_dovecot(runner, deadline).await?;
            if prepare_users || changed.contains(Path::new(PASSWD)) && !users_removed {
                verify_users(fs, runner, deadline).await?;
            }
            if !journal.revoke.is_empty() {
                // Gate the old passwords before loading the new submission
                // generation. A session authenticated against the old passdb
                // must not be able to wait for the new generation to commit.
                publish(fs, journal.backup(PASSWD)?, "gate")?;
                reload_dovecot(runner, deadline).await?;
                verify_auth_gate(runner, &journal.revoke, deadline).await?;
                kick(runner, &journal.revoke, deadline).await?;
            }
            if journal.accounts_changed {
                publish(fs, journal.backup(SPAM_ACCOUNTS)?, "next")?;
                reload_spam_accounts(fs, runner, deadline).await?;
            }
            fs.write_backed_up_symlink(journal.backup(SIEVE_CURRENT)?, Path::new(&generation))
                .map_err(|source| {
                    file_error("publish Sieve generation", Path::new(SIEVE_CURRENT), source)
                })?;
            if journal.routes_changed {
                // Publish the complete maps and master services before selecting
                // the candidate in main.cf. Keep the rollback journal armed
                // until Postfix has loaded and verified the new configuration.
                for path in journal
                    .next_routes
                    .iter()
                    .chain(&journal.prepared_transport)
                    .chain(&journal.sender_map)
                    .map(String::as_str)
                    .chain([POSTFIX_MASTER])
                {
                    if changed.contains(Path::new(path)) {
                        publish(fs, journal.backup(path)?, "next")?;
                    }
                }
                let main_kind = if journal.prepared_transport.is_some() {
                    "prepared-routes"
                } else {
                    "next"
                };
                publish(fs, journal.backup(POSTFIX)?, main_kind)?;
                reload_and_verify_postfix(
                    fs,
                    runner,
                    &prepared_routes,
                    extended_postfix(&journal),
                    deadline,
                )
                .await?;
            }
            if users_removed && changed.contains(Path::new(USERDB)) {
                publish(fs, journal.backup(USERDB)?, "next")?;
                reload_dovecot(runner, deadline).await?;
                verify_users(fs, runner, deadline).await?;
            }
            if let Some(removal) = &journal.dkim_removal {
                for key in &removal.keys {
                    check_deadline(deadline)?;
                    let backup = journal
                        .backups
                        .iter()
                        .find(|backup| backup.path() == key)
                        .ok_or(ConfigError::MissingCommand("retired DKIM key backup"))?;
                    fs.remove_backed_up(backup)
                        .map_err(|source| file_error("remove retired DKIM key", key, source))?;
                }
            }
            check_deadline(deadline)?;
            journal.phase = MailPhase::Committed;
            if let Err(error) = journal.store(fs) {
                // LMTP is still paused and candidate credentials are gated.
                // Restore the pre-commit decision before rolling back.
                journal.phase = MailPhase::Publishing;
                if let Err(rearm) = journal.store(fs) {
                    journal.phase = MailPhase::Committed;
                    return Err(with_rollback(error, vec![rearm]));
                }
                return Err(error);
            }
            finish_committed(fs, Some(runner), &journal, true).await
        }
        .await;
        if let Err(cause) = result {
            let revocation_failed = matches!(cause, ConfigError::MailRevocation(_));
            let recovery = if journal.phase == MailPhase::Committed {
                async {
                    // If both decision writes failed, the on-disk journal still
                    // decides whether the candidate can deliver.
                    let persisted = MailJournal::load(fs, journal.path())?;
                    if persisted.phase != MailPhase::Committed {
                        return recover(fs, Some(runner), persisted, revocation_failed).await;
                    }
                    fs.sync_journals()
                        .map_err(|source| journal_error(Path::new(JOURNAL), source))?;
                    enable_committed_delivery(fs, Some(runner), &persisted).await?;
                    Err(ConfigError::ServiceRecoveryPending(JOURNAL.into()))
                }
                .await
            } else {
                recover(fs, Some(runner), journal, revocation_failed).await
            };
            if revocation_failed || recovery.is_err() {
                health
                    .record_issue("mail publication", cause.to_string())
                    .await;
                health.0.retry.notify_one();
            }
            return Err(with_rollback(cause, recovery.err().into_iter().collect()));
        }
        Ok(())
    }
}

fn publish_union(fs: &FsRoot, backup: &Backup) -> Result<(), ConfigError> {
    let path = staged(backup.path(), "union");
    let contents = read_config(fs, &path)?;
    fs.write_backed_up(backup, &contents, 0o640, owner_of(fs, &path)?)
        .map_err(|source| file_error("publish transitional userdb", backup.path(), source))
}

async fn validate_candidates(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    routes: &[String],
    generation: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let config = read_probe_file(fs, staged(Path::new(DOVECOT), "next"))?
        .replace(SIEVE_CURRENT, &format!("{SIEVE_DIR}/{generation}"));
    let validation = staged(Path::new(DOVECOT), "validation");
    // Point doveconf at the staged files explicitly. Keep the managed
    // configuration and live daemons from seeing the candidate paths.
    let config = [PASSWD, USERDB].iter().fold(config, |config, path| {
        config.replace(path, &staged(Path::new(path), "next").to_string_lossy())
    });
    fs.write_atomic(
        &validation,
        config.as_bytes(),
        0o600,
        Owner {
            uid: geteuid().as_raw(),
            gid: getegid().as_raw(),
        },
    )
    .map_err(|source| file_error("stage Dovecot validation config", &validation, source))?;
    validate_dovecot(runner, &validation, deadline).await?;
    for route in routes.iter().take(POSTFIX_MAPS) {
        verify_mail_map(
            fs,
            runner,
            &staged(Path::new(route), "next"),
            false,
            deadline,
        )
        .await?;
    }
    if let Some(route) = routes.get(5) {
        verify_split_access(runner, &staged(Path::new(route), "next"), false, deadline).await?;
    }
    Ok(())
}

fn disable_lmtp(config: &str) -> String {
    config
        .split_inclusive('\n')
        .filter(|line| {
            !(line.trim_start().starts_with("!include ")
                && line.trim_end().ends_with("/location.conf"))
        })
        .map(|line| {
            if line == "protocols = imap pop3 lmtp\n" {
                "protocols = imap pop3\n"
            } else {
                line
            }
        })
        .collect()
}

async fn validate_dovecot(
    runner: &dyn CommandRunner,
    config: &Path,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let command = Command::new("/usr/bin/doveconf", SERVICE_TIMEOUT)
        .args(["-c".into(), config.as_os_str().to_owned(), "-n".into()])
        .clear_environment();
    run_before_deadline(runner, &command, "validate staged Dovecot config", deadline).await?;
    Ok(())
}
