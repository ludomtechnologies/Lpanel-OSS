//! Publish and verify SMTP policy as one durable decision.
use super::*;
use crate::mail::{
    POSTFIX, SERVICE_TIMEOUT, SMTP_POLICY_JOURNAL, SPAM_POLICY, SPAM_RESET_RECEIPT, SYSTEMCTL,
    dkim::{CONFIG as DKIM_CONFIG, is_key_path, verify_signing},
    root_owner,
    spam::{
        REDIS_SERVICE, RSPAMD, smtp_policy_file, verify_live_policy, verify_startup_dependency,
    },
};
use mail::{is_staged, publish, staged, write_candidate};

const CANDIDATE: &str = "smtp-next";
fn journal_path() -> &'static Path {
    Path::new(SMTP_POLICY_JOURNAL)
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Staging,
    Applying,
    AwaitingVerification,
    Restored,
    Committed,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum BootState {
    Enabled,
    Disabled,
    Absent,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UnitState {
    boot: BootState,
    active: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    phase: Phase,
    boot_id: String,
    backups: Vec<Backup>,
    rspamd: Option<UnitState>,
    redis: Option<UnitState>,
    reset: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired_dkim_keys: Vec<PathBuf>,
}

fn file_error(action: &'static str, path: &Path, source: io::Error) -> ConfigError {
    ConfigError::File {
        action,
        path: path.to_owned(),
        source,
    }
}

impl Journal {
    fn load(fs: &FsRoot) -> Result<Self, ConfigError> {
        let load = || {
            let journal: Self = serde_json::from_slice(&fs.read_journal(journal_path())?)
                .map_err(io::Error::other)?;
            let mut paths = HashSet::new();
            for backup in &journal.backups {
                let path = backup.path();
                if !paths.insert(path)
                    || backup.symlink().is_some()
                    || !(path.to_str().is_some_and(smtp_policy_file) || is_key_path(path))
                {
                    return Err(io::Error::other("invalid SMTP policy backup"));
                }
                fs.validate_backup(backup)?;
            }
            let has_policy = paths.contains(Path::new(SPAM_POLICY));
            let has_reset = paths.contains(Path::new(SPAM_RESET_RECEIPT));
            let dkim_only = (paths.contains(Path::new(DKIM_CONFIG))
                || !journal.retired_dkim_keys.is_empty())
                && !journal.reset
                && !has_policy
                && !has_reset;
            let key_count = paths.iter().filter(|path| is_key_path(path)).count();
            if !rebuild_php::valid_boot_id(&journal.boot_id)
                || !paths.contains(Path::new(POSTFIX))
                || !(dkim_only || has_policy && has_reset)
                || journal
                    .retired_dkim_keys
                    .iter()
                    .any(|path| !dkim_only || !is_key_path(path) || !paths.contains(path.as_path()))
                || key_count
                    > usize::from(paths.contains(Path::new(DKIM_CONFIG)) && dkim_only)
                        + journal
                            .retired_dkim_keys
                            .iter()
                            .collect::<HashSet<_>>()
                            .len()
                || journal.rspamd.is_some() != journal.redis.is_some()
            {
                return Err(io::Error::other("invalid SMTP policy journal"));
            }
            Ok(journal)
        };
        load().map_err(|source| journal_error(journal_path(), source))
    }

    fn store(&self, fs: &FsRoot) -> Result<(), ConfigError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|error| journal_error(journal_path(), error.into()))?;
        fs.store_journal(journal_path(), &bytes)
            .map_err(|source| journal_error(journal_path(), source))
    }

    fn units(&self) -> impl Iterator<Item = (&'static str, &UnitState)> {
        [
            (REDIS_SERVICE, self.redis.as_ref()),
            (RSPAMD, self.rspamd.as_ref()),
        ]
        .into_iter()
        .filter_map(|(name, state)| state.map(|state| (name, state)))
    }
}

fn state_file(path: &Path) -> bool {
    path == Path::new(SPAM_POLICY) || path == Path::new(SPAM_RESET_RECEIPT)
}

fn cleanup(fs: &FsRoot, journal: &Journal) -> Result<(), ConfigError> {
    for backup in &journal.backups {
        fs.remove_file(&staged(backup.path(), CANDIDATE))
            .and_then(|()| fs.discard_backup(backup))
            .map_err(|source| file_error("discard SMTP staging", backup.path(), source))?;
    }
    remove_journal(fs, journal_path())
}

fn finish_commit(fs: &FsRoot, journal: &Journal) -> Result<(), ConfigError> {
    fs.sync_journals()
        .map_err(|source| journal_error(journal_path(), source))?;
    for backup in journal.backups.iter().filter(|backup| {
        state_file(backup.path())
            || journal
                .retired_dkim_keys
                .iter()
                .any(|path| path == backup.path())
    }) {
        let write = state_file(backup.path())
            && (backup.path() == Path::new(SPAM_RESET_RECEIPT)) == journal.reset;
        if !write {
            fs.remove_backed_up(backup)
                .map_err(|source| file_error("remove retired SMTP file", backup.path(), source))?;
        } else if is_staged(fs, backup.path(), CANDIDATE)? {
            publish(fs, backup, CANDIDATE)?;
        } else {
            fs.sync_published(backup).map_err(|source| {
                file_error("confirm SMTP policy receipt", backup.path(), source)
            })?;
        }
    }
    cleanup(fs, journal)
}

async fn boot_state(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<BootState, ConfigError> {
    let query = Command::new(SYSTEMCTL, SERVICE_TIMEOUT)
        .args(["--root=/", "is-enabled", "--", unit])
        .clear_environment();
    let result =
        match run_before_deadline(runner, &query, "read SMTP service boot state", deadline).await {
            Ok(output) | Err(ConfigError::CommandExit { output, .. }) => output,
            Err(error) => return Err(error),
        };
    match (result.status.code(), result.stdout.as_slice()) {
        (Some(0), b"enabled\n") => Ok(BootState::Enabled),
        (Some(1), b"disabled\n") => Ok(BootState::Disabled),
        (Some(1 | 4), b"not-found\n" | b"") => Ok(BootState::Absent),
        _ => Err(ConfigError::MailSpamUnconfirmed(
            "unsupported SMTP service enablement",
        )),
    }
}

async fn control(
    runner: &dyn CommandRunner,
    args: &[&str],
    phase: &'static str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let command = Command::new(SYSTEMCTL, SERVICE_TIMEOUT)
        .args(args.iter().copied())
        .clear_environment();
    run_before_deadline(runner, &command, phase, deadline).await?;
    Ok(())
}

async fn set_boot(
    runner: &dyn CommandRunner,
    unit: &str,
    enabled: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let state = boot_state(runner, unit, deadline).await?;
    if enabled && state != BootState::Enabled || !enabled && state == BootState::Enabled {
        let op = if enabled { "enable" } else { "disable" };
        // --root operates only on the on-disk links, including before systemd starts the daemons.
        control(
            runner,
            &["--root=/", op, "--", unit],
            "set SMTP service boot state",
            deadline,
        )
        .await?;
    }
    let expected = if enabled {
        BootState::Enabled
    } else {
        BootState::Disabled
    };
    let actual = boot_state(runner, unit, deadline).await?;
    if actual != expected && (enabled || actual != BootState::Absent) {
        return Err(ConfigError::MailSpamUnconfirmed(
            "unexpected SMTP service boot state",
        ));
    }
    Ok(())
}

async fn sync_boot(runner: &dyn CommandRunner, deadline: Instant) -> Result<(), ConfigError> {
    let command = Command::new("/usr/bin/sync", SERVICE_TIMEOUT)
        .args(["-f", "/etc/systemd/system"])
        .clear_environment();
    run_before_deadline(runner, &command, "persist SMTP boot state", deadline).await?;
    Ok(())
}

async fn active_state(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<bool, ConfigError> {
    let command = Command::new(SYSTEMCTL, SERVICE_TIMEOUT)
        .args(["show", "--property=ActiveState", "--value", "--", unit])
        .clear_environment();
    let response =
        run_before_deadline(runner, &command, "inspect SMTP service activity", deadline).await?;
    match response.stdout.as_slice() {
        b"active\n" | b"reloading\n" | b"activating\n" => Ok(true),
        b"inactive\n" | b"failed\n" => Ok(false),
        _ => Err(ConfigError::MailSpamUnconfirmed(
            "SMTP service activity is unsettled",
        )),
    }
}

async fn snapshot(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<UnitState, ConfigError> {
    let boot = boot_state(runner, unit, deadline).await?;
    Ok(UnitState {
        boot,
        active: boot != BootState::Absent && active_state(runner, unit, deadline).await?,
    })
}

async fn reload_postfix(runner: &dyn CommandRunner, deadline: Instant) -> Result<(), ConfigError> {
    let command = Command::new("/usr/sbin/postfix", SERVICE_TIMEOUT)
        .args(["reload"])
        .clear_environment();
    run_before_deadline(runner, &command, "reload SMTP listener", deadline).await?;
    Ok(())
}

async fn reconcile_unit(
    runner: &dyn CommandRunner,
    unit: &str,
    active: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let op = match (active, unit) {
        (true, REDIS_SERVICE) => "start",
        (true, _) => "reload-or-restart",
        (false, _) => "stop",
    };
    if active || active_state(runner, unit, deadline).await? {
        control(
            runner,
            &[op, "--", unit],
            "apply SMTP service state",
            deadline,
        )
        .await?;
    }
    if active_state(runner, unit, deadline).await? != active {
        return Err(ConfigError::MailSpamUnconfirmed(
            "unexpected SMTP service activity",
        ));
    }
    Ok(())
}

async fn validate(
    runner: &dyn CommandRunner,
    scanner: bool,
    files: &[StagedFile],
    deadline: Instant,
) -> Result<(), ConfigError> {
    let rspamd_changed = files
        .iter()
        .any(|file| file.path.starts_with("/etc/rspamd") && !is_key_path(&file.path));
    let changes = files
        .iter()
        .filter(|file| {
            file.path.starts_with("/etc/postfix") || file.path.starts_with("/etc/rspamd")
        })
        .flat_map(validation_change);
    validate_staged(
        runner,
        if scanner {
            "scanner"
        } else if rspamd_changed {
            "postfix-rspamd"
        } else {
            "postfix"
        },
        changes,
        deadline,
    )
    .await
}

fn validation_change(file: &StagedFile) -> [OsString; 2] {
    [
        if file.content.is_some() {
            "write"
        } else {
            "remove"
        }
        .into(),
        file.path.clone().into_os_string(),
    ]
}

pub(super) async fn validate_mail_rspamd(
    runner: &dyn CommandRunner,
    files: Vec<&StagedFile>,
    deadline: Instant,
) -> Result<(), ConfigError> {
    validate_staged(
        runner,
        "dkim",
        files.into_iter().flat_map(validation_change),
        deadline,
    )
    .await
}

async fn validate_staged(
    runner: &dyn CommandRunner,
    mode: &str,
    changes: impl IntoIterator<Item = OsString>,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let command = Command::new("/usr/bin/unshare", SERVICE_TIMEOUT)
        .args([
            "--mount",
            "--propagation",
            "private",
            "--",
            "/usr/bin/python3",
            "-I",
            "-",
        ])
        .args([mode])
        .args(changes)
        .clear_environment()
        .input(zeroize::Zeroizing::new(
            include_bytes!("../mail/spam_validate.py").to_vec(),
        ));
    run_before_deadline(
        runner,
        &command,
        "validate staged SMTP configuration",
        deadline,
    )
    .await?;
    Ok(())
}

impl ConfigTxn {
    pub(crate) async fn apply_smtp_policy(
        self,
        _guard: &ConfigGuard,
        runner: &dyn CommandRunner,
        deadline: Instant,
        health: &RecoveryHealth,
        options: crate::mail::spam::ApplyOptions<'_>,
    ) -> Result<(), ConfigError> {
        let crate::mail::spam::ApplyOptions {
            scanner,
            redis,
            managed,
            reset,
            signing,
        } = options;
        let fs = &self.fs;
        let mut backups = Vec::new();
        for file in &self.files {
            check_deadline(deadline)?;
            backups.push(
                fs.plan_backup(&file.path)
                    .map_err(|source| file_error("plan SMTP backup", &file.path, source))?,
            );
        }
        let mut journal = Journal {
            phase: Phase::Staging,
            boot_id: rebuild_php::boot_id(fs)?,
            backups,
            rspamd: if managed {
                Some(snapshot(runner, RSPAMD, deadline).await?)
            } else {
                None
            },
            redis: if managed {
                Some(snapshot(runner, REDIS_SERVICE, deadline).await?)
            } else {
                None
            },
            reset,
            retired_dkim_keys: self
                .files
                .iter()
                .filter(|file| file.content.is_none() && is_key_path(&file.path))
                .map(|file| file.path.clone())
                .collect(),
        };
        check_deadline(deadline)?;
        journal.store(fs)?;
        let result = async {
            for (backup, file) in journal.backups.iter().zip(&self.files) {
                check_deadline(deadline)?;
                fs.copy_backup(backup).map_err(|source| {
                    file_error("back up SMTP configuration", backup.path(), source)
                })?;
                if let Some(content) = &file.content {
                    let bytes = content.saved_bytes(fs, &file.path)?;
                    if is_key_path(&file.path) {
                        let candidate = staged(&file.path, CANDIDATE);
                        fs.write_atomic(&candidate, bytes.as_ref(), 0o600, root_owner())
                            .map_err(|source| {
                                file_error("stage private DKIM key", &candidate, source)
                            })?;
                    } else {
                        write_candidate(fs, file, CANDIDATE, &bytes)?;
                    }
                }
            }
            validate(runner, scanner, &self.files, deadline).await?;
            check_deadline(deadline)?;
            journal.phase = Phase::Applying;
            journal.store(fs)?;
            for (backup, file) in journal.backups.iter().zip(&self.files) {
                if state_file(backup.path())
                    || journal
                        .retired_dkim_keys
                        .iter()
                        .any(|path| path == backup.path())
                {
                    continue;
                }
                check_deadline(deadline)?;
                if let Some(content) = &file.content {
                    if is_key_path(&file.path) {
                        fs.write_backed_up(
                            backup,
                            &content.saved_bytes(fs, &file.path)?,
                            content.mode,
                            content.owner,
                        )
                        .map_err(|source| file_error("publish DKIM key", backup.path(), source))?;
                        continue;
                    }
                    publish(fs, backup, CANDIDATE)?;
                } else {
                    fs.remove_backed_up(backup).map_err(|source| {
                        file_error("remove SMTP configuration", backup.path(), source)
                    })?;
                }
            }
            if managed {
                set_boot(runner, REDIS_SERVICE, redis, deadline).await?;
                set_boot(runner, RSPAMD, scanner, deadline).await?;
                sync_boot(runner, deadline).await?;
                control(runner, &["daemon-reload"], "load SMTP units", deadline).await?;
                if redis {
                    verify_startup_dependency(runner, REDIS_SERVICE, deadline).await?;
                    // Start is idempotent and preserves existing account buckets.
                    control(
                        runner,
                        &["start", "--", REDIS_SERVICE],
                        "start SMTP Redis",
                        deadline,
                    )
                    .await?;
                    if !active_state(runner, REDIS_SERVICE, deadline).await? {
                        return Err(ConfigError::MailSpamUnconfirmed("SMTP Redis is inactive"));
                    }
                }
                if scanner {
                    verify_startup_dependency(runner, RSPAMD, deadline).await?;
                    reconcile_unit(runner, RSPAMD, true, deadline).await?;
                }
            }
            reload_postfix(runner, deadline).await?;
            verify_live_policy(fs, runner, scanner, true, deadline).await?;
            if let Some((domain, selector)) = signing {
                verify_signing(fs, runner, domain, selector, deadline).await?;
            }
            if managed && !scanner {
                reconcile_unit(runner, RSPAMD, false, deadline).await?;
            }
            if managed && !redis {
                reconcile_unit(runner, REDIS_SERVICE, false, deadline).await?;
            }
            check_deadline(deadline)?;
            journal.phase = Phase::Committed;
            // Re-arm the rollback before restoring anything if the fsync
            // failed after renaming the journal into place.
            if let Err(error) = journal.store(fs) {
                journal.phase = Phase::Applying;
                if let Err(rearm) = journal.store(fs) {
                    journal.phase = Phase::Committed;
                    return Err(with_rollback(error, vec![rearm]));
                }
                return Err(error);
            }
            finish_commit(fs, &journal)
        }
        .await;
        if let Err(cause) = result {
            let recovery = if journal.phase == Phase::Committed {
                Err(ConfigError::ServiceRecoveryPending(
                    journal_path().to_owned(),
                ))
            } else {
                recover(fs, runner, journal, false).await
            };
            if recovery.is_err() {
                health
                    .request_retry("SMTP policy", &cause.to_string())
                    .await;
            }
            return Err(with_rollback(cause, recovery.err().into_iter().collect()));
        }
        Ok(())
    }
}

async fn recover(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    mut journal: Journal,
    before_daemons: bool,
) -> Result<(), ConfigError> {
    match journal.phase {
        Phase::Committed => return finish_commit(fs, &journal),
        Phase::Staging | Phase::Restored => return cleanup(fs, &journal),
        Phase::Applying | Phase::AwaitingVerification => (),
    }
    let deadline = Instant::now() + crate::REQUEST_TIMEOUT;
    if journal.phase == Phase::Applying {
        // Remove a candidate unit's links while its unit file is still present.
        for (unit, state) in journal.units() {
            if state.boot == BootState::Absent {
                set_boot(runner, unit, false, deadline).await?;
                if !before_daemons && boot_state(runner, unit, deadline).await? != BootState::Absent
                {
                    reconcile_unit(runner, unit, false, deadline).await?;
                }
            }
        }
        for backup in journal
            .backups
            .iter()
            .filter(|backup| !state_file(backup.path()))
        {
            fs.restore_backup(backup).map_err(|source| {
                file_error("restore SMTP configuration", backup.path(), source)
            })?;
        }
        for (unit, state) in journal.units() {
            set_boot(runner, unit, state.boot == BootState::Enabled, deadline).await?;
            if boot_state(runner, unit, deadline).await? != state.boot {
                return Err(ConfigError::MailSpamUnconfirmed(
                    "could not restore SMTP boot state",
                ));
            }
        }
        if journal.rspamd.is_some() {
            sync_boot(runner, deadline).await?;
        }
        let scanner = crate::mail::spam::scanner_enabled(fs)?;
        validate(runner, scanner, &[], deadline).await?;
        journal.phase = Phase::AwaitingVerification;
        journal.store(fs)?;
    }
    if before_daemons {
        return Ok(());
    }
    if journal.rspamd.is_some() {
        control(runner, &["daemon-reload"], "restore SMTP units", deadline).await?;
        let new_boot = journal.boot_id != rebuild_php::boot_id(fs)?;
        for (unit, state) in journal.units() {
            if boot_state(runner, unit, deadline).await? != state.boot {
                return Err(ConfigError::MailSpamUnconfirmed(
                    "unexpected restored SMTP boot state",
                ));
            }
            if state.boot != BootState::Absent {
                let active = if new_boot {
                    state.active && state.boot == BootState::Enabled
                } else {
                    state.active
                };
                reconcile_unit(runner, unit, active, deadline).await?;
            }
        }
    }
    // After boot Postfix starts from the restored files. A reload on the
    // interrupted boot is needed to replace any processes using the candidate.
    if journal.boot_id == rebuild_php::boot_id(fs)? {
        reload_postfix(runner, deadline).await?;
    }
    verify_live_policy(
        fs,
        runner,
        crate::mail::spam::scanner_enabled(fs)?,
        true,
        deadline,
    )
    .await?;
    journal.phase = Phase::Restored;
    journal.store(fs)?;
    cleanup(fs, &journal)
}

pub(super) async fn recover_locked(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
) -> Result<(), ConfigError> {
    let journal = Journal::load(fs)?;
    recover(fs, runner, journal, false).await
}

/// Restore files and boot links before daemons start. The agent verifies
/// the restored policy once Postfix can accept SMTP connections again.
pub async fn recover_smtp_policy_on_start(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
) -> Result<(), ConfigError> {
    let pending = || match fs.path_exists(journal_path()) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        result => result.map_err(|source| journal_error(journal_path(), source)),
    };
    if !pending()? {
        return Ok(());
    }
    let deadline = Instant::now() + crate::REQUEST_TIMEOUT;
    let _lock = loop {
        match lock_configuration(fs).await {
            Err(ConfigError::ActivationInProgress) if Instant::now() < deadline => {
                sleep(Duration::from_millis(50)).await
            }
            result => break result?,
        }
    };
    if !pending()? {
        return Ok(());
    }
    let journal = Journal::load(fs)?;
    if journal.phase == Phase::Applying && journal.boot_id == rebuild_php::boot_id(fs)? {
        return Err(ConfigError::ServiceRecoveryPending(
            journal_path().to_owned(),
        ));
    }
    recover(fs, runner, journal, true).await
}
