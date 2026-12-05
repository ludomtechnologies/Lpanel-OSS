//! A single durable decision for Postfix routing and Dovecot users/credentials.
use super::*;
use crate::mail::{
    DOVEADM, DOVECOT, PASSWD, POSTFIX, ROUTE_BASES, SERVICE_TIMEOUT, SIEVE_CURRENT, SIEVE_DIR,
    SPAM_ACCOUNTS, STATE, SYSTEMCTL, SieveScripts, TRACKING_STATE, USERDB, active_routes,
    is_route_generation, read_probe_file, reload_spam_accounts, valid_routes, verify_mail_map,
    verify_routes, verify_users,
};

pub(super) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/mail.json";
const STARTUP_HOOK: &str = "/etc/lpanel/mail-recover-on-start.py";
const STARTUP_COMMAND: &str = "/usr/bin/python3 -I /etc/lpanel/mail-recover-on-start.py";
const ROUTE_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MailPhase {
    Staging,
    Publishing,
    Committed,
    Restored,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MailJournal {
    boot_id: String,
    phase: MailPhase,
    backups: Vec<Backup>,
    revoke: Vec<String>,
    dovecot_changed: bool,
    #[serde(default)]
    accounts_changed: bool,
    routes_changed: bool,
    previous_routes: Option<[String; 3]>,
    next_routes: [String; 3],
    users_removed: bool,
    users_added: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sieve_removals: Vec<PathBuf>,
    #[serde(default)]
    next_sieve: Option<String>,
}

fn is_sieve(path: &Path) -> bool {
    path.starts_with(SIEVE_DIR) && path.extension().is_some_and(|ext| ext == "sieve")
}

impl MailJournal {
    fn load(fs: &FsRoot) -> Result<Self, ConfigError> {
        let path = Path::new(JOURNAL);
        let bytes = fs
            .read_journal(path)
            .map_err(|source| journal_error(path, source))?;
        let journal: Self =
            serde_json::from_slice(&bytes).map_err(|error| journal_error(path, error.into()))?;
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
                            | SPAM_ACCOUNTS
                    )
                ) || sieve_link
                    || journal
                        .next_routes
                        .iter()
                        .any(|path| target == Path::new(path))
                    || is_sieve(target))
            {
                return Err(journal_error(path, io::Error::other("invalid mail backup")));
            }
            fs.validate_backup(backup)
                .map_err(|source| journal_error(path, source))?;
        }
        if journal.next_sieve.is_some() != targets.contains(Path::new(SIEVE_CURRENT))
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
        let path = Path::new(JOURNAL);
        let bytes = serde_json::to_vec(self).map_err(|error| journal_error(path, error.into()))?;
        fs.store_journal(path, &bytes)
            .map_err(|source| journal_error(path, source))
    }

    fn backup(&self, target: &str) -> Result<&Backup, ConfigError> {
        self.backups
            .iter()
            .find(|file| file.path() == Path::new(target))
            .ok_or_else(|| {
                journal_error(Path::new(JOURNAL), io::Error::other("missing mail backup"))
            })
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
) -> Result<(), ConfigError> {
    // Confirm the commit is durable before permitting delivery or releasing
    // candidate credentials.
    fs.sync_journals()
        .map_err(|source| journal_error(Path::new(JOURNAL), source))?;
    for backup in journal
        .backups
        .iter()
        .filter(|backup| is_sieve(backup.path()))
        .chain([journal.backup(STATE)?, journal.backup(PASSWD)?])
        .chain(
            journal
                .backups
                .iter()
                .filter(|file| file.path() == Path::new(TRACKING_STATE)),
        )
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
        if is_staged(fs, backup.path(), "next")? {
            publish(fs, backup, "next")?;
        } else {
            fs.sync_published(backup).map_err(|source| {
                file_error("confirm committed mail file", backup.path(), source)
            })?;
        }
    }
    if journal.next_sieve.is_some() {
        let config = journal.backup(DOVECOT)?;
        if is_staged(fs, config.path(), "next")? {
            publish(fs, config, "next")?;
        } else {
            fs.sync_published(config).map_err(|source| {
                file_error("confirm committed Dovecot config", config.path(), source)
            })?;
        }
        if let Some(runner) = runner {
            let deadline = Instant::now() + crate::REQUEST_TIMEOUT;
            reload_dovecot(runner, deadline).await?;
            wait_for_lmtp(runner, deadline).await?;
        }
    }
    if journal.routes_changed
        && let Err(error) = retire_routes(fs, journal)
    {
        tracing::warn!(%error, "could not clean up inactive Postfix maps");
    }
    cleanup(fs, journal)
}

fn retire_routes(fs: &FsRoot, journal: &MailJournal) -> io::Result<()> {
    use std::time::SystemTime;

    let now = SystemTime::now();
    // Postfix's graceful reload allows existing processes to finish on the
    // previous map generation. Start its retention window at withdrawal.
    for path in journal.previous_routes.iter().flatten() {
        if !journal.next_routes.contains(path) {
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
        if journal.next_routes.iter().any(|route| route == path_str) {
            continue;
        }
        if ROUTE_BASES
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
    remove_journal(fs, Path::new(JOURNAL))
}

// Both mail units run this command before starting. On reboot no process can
// have authenticated or loaded the in-flight files. During the same boot the
// agent owns recovery, since the other daemon may still be running.
pub async fn recover_mail_on_start(fs: &FsRoot) -> Result<(), ConfigError> {
    if !journal_exists(fs)? {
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
    if !journal_exists(fs)? {
        return Ok(());
    }
    let journal = MailJournal::load(fs)?;
    if journal.boot_id == rebuild_php::boot_id(fs)?
        && (journal.phase == MailPhase::Publishing
            || journal.phase == MailPhase::Committed && journal.next_sieve.is_some())
    {
        return Err(ConfigError::ServiceRecoveryPending(JOURNAL.into()));
    }
    recover(fs, None, journal, false).await
}

fn journal_exists(fs: &FsRoot) -> Result<bool, ConfigError> {
    match fs.path_exists(Path::new(JOURNAL)) {
        Ok(exists) => Ok(exists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(journal_error(Path::new(JOURNAL), error)),
    }
}

pub(super) async fn recover_locked(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
) -> Result<(), ConfigError> {
    let journal = MailJournal::load(fs)?;
    let same_boot = journal.boot_id == rebuild_php::boot_id(fs)?;
    recover(fs, same_boot.then_some(runner), journal, false).await
}

async fn recover(
    fs: &FsRoot,
    runner: Option<&dyn CommandRunner>,
    mut journal: MailJournal,
    retain_after_restore: bool,
) -> Result<(), ConfigError> {
    match journal.phase {
        MailPhase::Committed => return finish_committed(fs, runner, &journal).await,
        MailPhase::Staging | MailPhase::Restored => return cleanup(fs, &journal),
        MailPhase::Publishing => (),
    }
    let deadline = Instant::now() + crate::REQUEST_TIMEOUT;
    let routes = async {
        if journal.next_sieve.is_some()
            && let Some(runner) = runner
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
        restore_files(fs, &journal, |path| path == Path::new(POSTFIX))?;
        if journal.routes_changed
            && let Some(runner) = runner
        {
            reload_postfix(runner, deadline).await?;
            verify_routes(fs, runner, deadline).await?;
        }
        // Keep candidate filters in place until Postfix is back on the old
        // routes. LMTP stays paused through both reversals.
        restore_files(fs, &journal, |path| path == Path::new(SIEVE_CURRENT))?;
        Ok::<_, ConfigError>(())
    }
    .await;
    // Do not let a route or reload failure skip restoring the committed
    // password file or leave revocation unattempted.
    let files = restore_files(fs, &journal, |path| {
        path == Path::new(PASSWD)
            || routes.is_ok() && !matches!(path.to_str(), Some(POSTFIX | SIEVE_CURRENT))
    });
    let mut failures = Vec::new();
    if let Some(runner) = runner {
        if files.is_ok() && routes.is_ok() && journal.accounts_changed {
            failures.extend(reload_spam_accounts(fs, runner, deadline).await.err());
        }
        if files.is_ok()
            && routes.is_ok()
            && (journal.dovecot_changed || journal.next_sieve.is_some())
        {
            let result = async {
                reload_dovecot(runner, deadline).await?;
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

async fn reload_postfix(runner: &dyn CommandRunner, deadline: Instant) -> Result<(), ConfigError> {
    let command = Command::new("/usr/sbin/postfix", SERVICE_TIMEOUT)
        .args(["reload"])
        .clear_environment();
    run_before_deadline(runner, &command, "reload Postfix", deadline).await?;
    Ok(())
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

impl ConfigTxn {
    pub(crate) async fn apply_mail_locked(
        self,
        _guard: &ConfigGuard,
        sieve: SieveScripts,
        runner: &dyn CommandRunner,
        postfix_unit: &str,
        deadline: Instant,
        health: &RecoveryHealth,
    ) -> Result<(), ConfigError> {
        let fs = &self.fs;
        fs.open_trusted_file(Path::new(STARTUP_HOOK), 0o022)
            .map_err(|_| ConfigError::MailStartupGuardMissing(STARTUP_HOOK.into()))?;
        for service in ["dovecot.service", postfix_unit] {
            verify_guard(runner, service, deadline).await?;
        }
        let file = |name: &str| {
            self.files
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
        let previous_routes = active_routes(&read_probe_file(fs, POSTFIX)?)
            .ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
        let next_routes = active_routes(
            std::str::from_utf8(&next(POSTFIX)?)
                .map_err(|_| ConfigError::PostfixRoutesUnconfirmed)?,
        )
        .flatten()
        .ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
        let mut changed = HashSet::new();
        let mut backups = Vec::new();
        for file in &self.files {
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
        let mut journal = MailJournal {
            boot_id: rebuild_php::boot_id(fs)?,
            phase: MailPhase::Staging,
            backups,
            revoke,
            dovecot_changed: [DOVECOT, USERDB, PASSWD]
                .iter()
                .any(|name| changed.contains(Path::new(name))),
            accounts_changed: changed.contains(Path::new(SPAM_ACCOUNTS)),
            routes_changed: changed.contains(Path::new(POSTFIX))
                || next_routes
                    .iter()
                    .any(|name| changed.contains(Path::new(name))),
            previous_routes,
            next_routes,
            users_removed,
            users_added,
            sieve_removals: self
                .files
                .iter()
                .filter(|file| is_sieve(&file.path) && file.content.is_none())
                .map(|file| file.path.clone())
                .collect(),
            next_sieve: Some(generation.clone()),
        };
        journal.store(fs)?;
        let result = async {
            for backup in &journal.backups {
                check_deadline(deadline)?;
                fs.copy_backup(backup)
                    .map_err(|source| file_error("back up mail file", backup.path(), source))?;
            }
            for file in &self.files {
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
            if journal.accounts_changed {
                publish(fs, journal.backup(SPAM_ACCOUNTS)?, "next")?;
                reload_spam_accounts(fs, runner, deadline).await?;
            }
            fs.write_backed_up_symlink(journal.backup(SIEVE_CURRENT)?, Path::new(&generation))
                .map_err(|source| {
                    file_error("publish Sieve generation", Path::new(SIEVE_CURRENT), source)
                })?;
            if journal.routes_changed {
                // Postfix workers already using the old config keep its
                // complete map generation. Switch all three routes at once.
                for route in journal
                    .next_routes
                    .iter()
                    .map(String::as_str)
                    .chain([POSTFIX])
                {
                    if changed.contains(Path::new(route)) {
                        publish(fs, journal.backup(route)?, "next")?;
                    }
                }
                reload_postfix(runner, deadline).await?;
                verify_routes(fs, runner, deadline).await?;
            }
            if !journal.revoke.is_empty() {
                publish(fs, journal.backup(PASSWD)?, "gate")?;
            }
            if users_removed && changed.contains(Path::new(USERDB)) {
                publish(fs, journal.backup(USERDB)?, "next")?;
            }
            if !journal.revoke.is_empty() || users_removed && changed.contains(Path::new(USERDB)) {
                reload_dovecot(runner, deadline).await?;
                verify_users(fs, runner, deadline).await?;
            }
            verify_auth_gate(runner, &journal.revoke, deadline).await?;
            kick(runner, &journal.revoke, deadline).await?;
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
            finish_committed(fs, Some(runner), &journal).await
        }
        .await;
        if let Err(cause) = result {
            let revocation_failed = matches!(cause, ConfigError::MailRevocation(_));
            let recovery = if journal.phase == MailPhase::Committed {
                // A durable commit is always completed forward.
                Err(ConfigError::ServiceRecoveryPending(JOURNAL.into()))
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
    routes: &[String; 3],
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
    for route in routes {
        verify_mail_map(
            fs,
            runner,
            &staged(Path::new(route), "next"),
            false,
            deadline,
        )
        .await?;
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
