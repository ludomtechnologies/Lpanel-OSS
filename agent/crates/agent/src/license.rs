use std::{
    env,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use tokio::{
    task::spawn_blocking,
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

use crate::{
    command::Command,
    fs_root::{Backup, FsRoot, Owner, file_path},
    operations::Operations,
};

const CONFIG_DIR: &str = "/etc/lpanel";
const SECRETS: &str = "/etc/lpanel/secrets.env";
const MAX_ENVIRONMENT: u64 = 1024 * 1024;
const LOCK_DIR: &str = "/var/lib/lpanel-agent/license";
const REFUSAL_PATH: &str = "/etc/lpanel/license-status.json";
const REFUSAL_RESERVE: &str = "/etc/lpanel/license-status.json.next";
const RECORD_SIZE: usize = 4096;
const CLEAR: &[u8] = b"{\"state\":\"active\"}\n";
const OFFLINE: &[u8] = b"{\"state\":\"grace\"}\n";
const TOKEN_PATH: &str = "/etc/lpanel/license.token";
const REPLACEMENT: &str = "/var/lib/lpanel-agent/license/replace.json";
const PYTHON: &str = "/opt/lpanel/current/venv/bin/python";

#[derive(Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
enum Refresh {
    Renewed { token: String },
    Refused { code: String },
    Unavailable,
}

pub(crate) async fn store_token(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let stats = validate::license_store_token_params(params)?;
    let refresh = timeout_at(deadline, ops.license_refresh.clone().lock_owned())
        .await
        .map_err(|_| internal("license refresh timed out"))?;
    // Activation locks the same directory through the release switch. Hold it
    // from before contacting the portal until its result has been published.
    let license_lock = lock_license(&ops.fs)?;
    recover_replacement_locked(&ops.fs)?;
    let key_file = read_secrets(&ops.fs)?;
    let result = portal(ops, &stats.to_string(), key_file, deadline).await?;
    let token_path = env::var_os("LPANEL_LICENSE_TOKEN_FILE").unwrap_or_else(|| TOKEN_PATH.into());
    let fs = ops.fs.clone();
    spawn_blocking(move || {
        let _refresh = refresh;
        let _license_lock = license_lock;
        apply(&fs, Path::new(&token_path), result, deadline)
    })
    .await
    .map_err(|_| internal("license state write did not complete"))?
}

fn lock_license(fs: &FsRoot) -> Result<Flock<std::fs::File>, ResponseError> {
    let directory = fs
        .private_directory(Path::new(LOCK_DIR))
        .map_err(|_| internal("could not open the license lock directory"))?;
    Flock::lock(directory, FlockArg::LockExclusiveNonblock)
        .map_err(|_| internal("could not acquire the license lock"))
}

fn read_secrets(fs: &FsRoot) -> Result<Zeroizing<Vec<u8>>, ResponseError> {
    let mut data = Zeroizing::new(Vec::new());
    let path = Path::new(SECRETS);
    let file = match fs.open_trusted_file(path, 0o027) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(data),
        Err(_) => return Err(internal("could not open the installed license key file")),
    };
    let metadata = file
        .metadata()
        .map_err(|_| internal("could not inspect the installed license key file"))?;
    let owner = license_owner(fs)?;
    if metadata.uid() != owner.uid
        || metadata.gid() != owner.gid
        || metadata.mode() & 0o7777 != 0o640
    {
        return Err(internal(
            "invalid installed license key file ownership or permissions",
        ));
    }
    file.take(MAX_ENVIRONMENT + 1)
        .read_to_end(&mut data)
        .map_err(|_| internal("could not read the installed license key file"))?;
    if data.len() as u64 > MAX_ENVIRONMENT {
        return Err(internal(
            "installed license key file exceeds its size limit",
        ));
    }
    Ok(data)
}

async fn portal<T: DeserializeOwned>(
    ops: &Operations,
    action: &str,
    input: Zeroizing<Vec<u8>>,
    deadline: Instant,
) -> Result<T, ResponseError> {
    let command = Command::new(PYTHON, deadline.saturating_duration_since(Instant::now()))
        .args(["-I", "-m", "lpanel.license.portal", action])
        .input(input);
    let output = timeout_at(deadline, ops.runner.run(&command))
        .await
        .map_err(|_| internal("license checker timed out"))?
        .map_err(|_| internal("license checker did not complete"))?;
    if !output.status.success() {
        return Err(internal("license checker failed"));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| internal("invalid result from license checker"))
}

#[derive(Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
enum Activation {
    Renewed {
        token: String,
        key_spans: Vec<(usize, usize)>,
    },
    Refused {
        code: String,
    },
    Unavailable,
}

#[derive(Serialize)]
struct ActivationInput<'a> {
    key: &'a str,
    environment: &'a str,
}

pub(crate) async fn replace_key(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let key = Zeroizing::new(validate::replacement_license_key(params)?);
    let refresh = timeout_at(deadline, ops.license_refresh.clone().lock_owned())
        .await
        .map_err(|_| internal("license activation timed out"))?;
    let license_lock = lock_license(&ops.fs)?;
    recover_replacement_locked(&ops.fs)?;
    let environment = read_secrets(&ops.fs)?;
    let input = ActivationInput {
        key: &key,
        environment: std::str::from_utf8(&environment)
            .map_err(|_| internal("invalid installed license key file"))?,
    };
    let data = Zeroizing::new(
        serde_json::to_vec(&input).map_err(|_| internal("could not prepare license activation"))?,
    );
    let activation = portal(ops, "activate", data, deadline).await;
    let (token, spans) = match activation {
        Ok(Activation::Renewed { token, key_spans }) => (Zeroizing::new(token), key_spans),
        Ok(Activation::Refused { code })
            if matches!(
                code.as_str(),
                "expired"
                    | "suspended"
                    | "revoked"
                    | "unknown_key"
                    | "fingerprint_mismatch"
                    | "validation_error"
                    | "rate_limited"
                    | "not_configured"
            ) =>
        {
            return Ok(json!({"outcome": "refused", "code": code}));
        }
        _ => return Ok(json!({"outcome": "refused", "code": "unavailable"})),
    };
    validate::license_token_shape(&token)?;
    let next = replace_assignment(&environment, &key, &spans)?;
    let token_path = env::var_os("LPANEL_LICENSE_TOKEN_FILE").unwrap_or_else(|| TOKEN_PATH.into());
    let fs = ops.fs.clone();
    spawn_blocking(move || {
        let _refresh = refresh;
        let _license_lock = license_lock;
        let token_path = trusted_token_path(&fs, Path::new(&token_path))?;
        publish_replacement(&fs, &token_path, &token, &next, deadline)?;
        replenish_reserve(&fs);
        Ok(json!({"outcome": "replaced", "state": "active"}))
    })
    .await
    .map_err(|_| internal("license replacement write did not complete"))?
}

fn replace_assignment(
    before: &[u8],
    key: &str,
    spans: &[(usize, usize)],
) -> Result<Zeroizing<Vec<u8>>, ResponseError> {
    let line = Zeroizing::new(format!("LPANEL_LICENSE_KEY=\"{key}\""));
    let mut next = Zeroizing::new(Vec::with_capacity(before.len() + line.len() + 1));
    let mut position = 0;
    for &(start, end) in spans {
        if start < position || end <= start || end > before.len() {
            return Err(internal("invalid installed license key assignment"));
        }
        next.extend(&before[position..start]);
        next.extend(line.as_bytes());
        if before[..end].ends_with(b"\r\n") {
            next.extend(b"\r\n");
        } else if before[..end].ends_with(b"\n") {
            next.push(b'\n');
        } else if before[..end].ends_with(b"\r") {
            next.push(b'\r');
        }
        position = end;
    }
    next.extend(&before[position..]);
    if spans.is_empty() {
        if !next.is_empty() && !next.ends_with(b"\n") {
            next.push(b'\n');
        }
        next.extend(line.as_bytes());
        next.push(b'\n');
    }
    if next.len() as u64 > MAX_ENVIRONMENT {
        return Err(internal(
            "installed license key file exceeds its size limit",
        ));
    }
    Ok(next)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReplacementJournal {
    phase: ReplacementPhase,
    backups: Vec<Backup>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReplacementPhase {
    Staging,
    Applying,
    Settled,
}

impl ReplacementJournal {
    fn store(&self, fs: &FsRoot) -> io::Result<()> {
        let data = serde_json::to_vec(self).map_err(io::Error::other)?;
        fs.store_journal(Path::new(REPLACEMENT), &data)
    }

    fn load(fs: &FsRoot) -> Result<Option<Self>, ResponseError> {
        let bytes = match fs.read_journal(Path::new(REPLACEMENT)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(internal("could not read the license replacement journal")),
        };
        let journal: Self = serde_json::from_slice(&bytes)
            .map_err(|_| internal("invalid license replacement journal"))?;
        let [token, secrets, refusal] = journal.backups.as_slice() else {
            return Err(internal("invalid license replacement backup set"));
        };
        if secrets.path() != Path::new(SECRETS)
            || refusal.path() != Path::new(REFUSAL_PATH)
            || journal
                .backups
                .iter()
                .any(|backup| backup.symlink().is_some())
        {
            return Err(internal("invalid license replacement backup targets"));
        }
        trusted_token_path(fs, token.path())?;
        for backup in &journal.backups {
            fs.validate_backup(backup)
                .map_err(|_| internal("untrusted license replacement backup"))?;
        }
        Ok(Some(journal))
    }

    fn restore(&mut self, fs: &FsRoot) -> io::Result<()> {
        let mut failure = None;
        for backup in self.backups.iter().rev() {
            if let Err(error) = fs.restore_backup(backup) {
                failure = Some(error);
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        self.phase = ReplacementPhase::Settled;
        self.store(fs)
    }

    fn cleanup(&self, fs: &FsRoot) -> io::Result<()> {
        fs.private_directory(Path::new(LOCK_DIR))?.sync_all()?;
        for backup in &self.backups {
            fs.discard_backup(backup)?;
        }
        fs.remove_file(Path::new(REPLACEMENT))
    }
}

pub fn recover_pending_replacement(fs: &FsRoot) -> Result<(), ResponseError> {
    if fs
        .path_exists(Path::new(REPLACEMENT))
        .is_ok_and(|exists| !exists)
    {
        return Ok(());
    }
    let _lock = lock_license(fs)?;
    recover_replacement_locked(fs)
}

fn recover_replacement_locked(fs: &FsRoot) -> Result<(), ResponseError> {
    if let Some(mut journal) = ReplacementJournal::load(fs)? {
        if matches!(journal.phase, ReplacementPhase::Applying) {
            journal
                .restore(fs)
                .map_err(|_| internal("license replacement recovery failed"))?;
        }
        journal
            .cleanup(fs)
            .map_err(|_| internal("could not retire the license replacement journal"))?;
    }
    Ok(())
}

fn publish_replacement(
    fs: &FsRoot,
    token_path: &Path,
    token: &str,
    environment: &[u8],
    deadline: Instant,
) -> Result<(), ResponseError> {
    let owner = license_owner(fs)?;
    let error = |_| internal("could not publish the replacement license");
    let mut journal = ReplacementJournal {
        phase: ReplacementPhase::Staging,
        backups: [token_path, Path::new(SECRETS), Path::new(REFUSAL_PATH)]
            .iter()
            .map(|path| fs.plan_backup(path))
            .collect::<io::Result<_>>()
            .map_err(error)?,
    };
    journal.store(fs).map_err(error)?;
    let result = (|| {
        for backup in &journal.backups {
            fs.copy_backup(backup)?;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("license activation timed out"));
        }
        journal.phase = ReplacementPhase::Applying;
        journal.store(fs)?;
        let token = Zeroizing::new(format!("{token}\n"));
        for (backup, bytes) in journal
            .backups
            .iter()
            .zip([token.as_bytes(), environment, CLEAR])
        {
            fs.write_backed_up(backup, bytes, 0o640, owner)?;
        }
        Ok(())
    })();
    if let Err(failure) = result {
        if matches!(journal.phase, ReplacementPhase::Applying) && journal.restore(fs).is_err() {
            return Err(internal(
                "could not restore the previous license. Recovery is pending.",
            ));
        }
        journal.cleanup(fs).map_err(error)?;
        return Err(error(failure));
    }
    journal.phase = ReplacementPhase::Settled;
    if journal.store(fs).is_err() {
        match ReplacementJournal::load(fs)?.map(|saved| saved.phase) {
            Some(ReplacementPhase::Settled)
                if fs
                    .private_directory(Path::new(LOCK_DIR))
                    .and_then(|dir| dir.sync_all())
                    .is_ok() => {}
            Some(ReplacementPhase::Applying) if journal.restore(fs).is_ok() => {
                journal.cleanup(fs).map_err(error)?;
                return Err(internal("could not commit the replacement license"));
            }
            _ => {
                return Err(internal(
                    "license replacement commit could not be confirmed. Recovery is pending.",
                ));
            }
        }
    }
    if journal.cleanup(fs).is_err() {
        tracing::warn!("license replacement snapshot cleanup is pending");
    }
    Ok(())
}

fn apply(
    fs: &FsRoot,
    token_path: &Path,
    result: Refresh,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    match result {
        Refresh::Renewed { token } => {
            validate::license_token_shape(&token)?;
            let token_path = trusted_token_path(fs, token_path)?;
            let owner = license_owner(fs)?;
            publish_renewal(fs, &token_path, &token, owner, deadline, |backup| {
                fs.write_backed_up(backup, CLEAR, 0o640, owner)
            })?;
            replenish_reserve(fs);
            Ok(json!({"outcome": "renewed"}))
        }
        Refresh::Refused { code } => {
            // A verified refusal must be published even if the RPC deadline
            // elapsed between receiving the response and recording it.
            let checked_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |time| time.as_secs());
            let record = json!({"state": "restricted", "code": code, "checked_at": checked_at});
            // An expiry or an offline result must not relax an existing refusal.
            if code == "expired" && has_prior_refusal(fs) {
                return Ok(json!({"outcome": "refused"}));
            }
            let mut reserved = record.to_string().into_bytes();
            reserved.resize(RECORD_SIZE, b' ');
            let result = fs.replace_from_reserved_file(
                Path::new(CONFIG_DIR),
                "license-status.json.next",
                "license-status.json",
                &reserved,
            );
            match result {
                Ok(()) => {
                    replenish_reserve(fs);
                    Ok(json!({"outcome": "refused"}))
                }
                Err(error) => {
                    tracing::error!(%error, "could not publish verified license refusal");
                    let token_path = trusted_token_path(fs, token_path)?;
                    fs.quarantine_file(&token_path, ".refused")
                        .map_err(|error| {
                            tracing::error!(%error, "could not quarantine the license token");
                            internal("could not quarantine the license token")
                        })?;
                    replenish_reserve(fs);
                    Ok(json!({"outcome": "restricted"}))
                }
            }
        }
        Refresh::Unavailable => {
            if !has_prior_refusal(fs) {
                let result = license_owner(fs).and_then(|owner| {
                    fs.write_atomic(REFUSAL_PATH, OFFLINE, 0o640, owner)
                        .map_err(|_| internal("could not write offline license status"))
                });
                if result.is_err() {
                    tracing::warn!("could not publish offline license status");
                }
            }
            Ok(json!({"outcome": "unavailable"}))
        }
    }
}

// Missing, cleared and offline records allow replacing the portal observation.
// A malformed or older refusal without a timestamp stays restrictive until renewal.
fn has_prior_refusal(fs: &FsRoot) -> bool {
    let mut saved = Vec::new();
    match fs.open_trusted_file(Path::new(REFUSAL_PATH), 0o022) {
        Ok(file) => {
            if file
                .take(RECORD_SIZE as u64 + 1)
                .read_to_end(&mut saved)
                .is_err()
                || saved.len() > RECORD_SIZE
            {
                return true;
            }
        }
        Err(error) => return error.kind() != io::ErrorKind::NotFound,
    }
    !matches!(
        serde_json::from_slice::<Value>(&saved),
        Ok(value) if value == json!({"state": "active"}) || value == json!({"state": "grace"})
    )
}

fn replenish_reserve(fs: &FsRoot) {
    let result = license_owner(fs).and_then(|owner| {
        fs.write_atomic(REFUSAL_RESERVE, &[b' '; RECORD_SIZE], 0o640, owner)
            .map_err(|_| internal("could not replenish license refusal reserve"))
    });
    if result.is_err() {
        tracing::warn!("could not replenish license refusal reserve");
    }
}

fn trusted_token_path(fs: &FsRoot, token_path: &Path) -> Result<PathBuf, ResponseError> {
    let token_path = file_path(token_path).map_err(|_| internal("invalid license token path"))?;
    if [REFUSAL_PATH, REFUSAL_RESERVE, SECRETS]
        .iter()
        .any(|path| token_path == Path::new(path))
    {
        return Err(internal("invalid license token path"));
    }
    fs.trusted_directory(
        token_path
            .parent()
            .ok_or_else(|| internal("invalid license token path"))?,
    )
    .map_err(|_| internal("untrusted license token directory"))?;
    Ok(token_path)
}

fn publish_renewal(
    fs: &FsRoot,
    token_path: &Path,
    token: &str,
    owner: Owner,
    deadline: Instant,
    clear_refusal: impl FnOnce(&Backup) -> io::Result<()>,
) -> Result<(), ResponseError> {
    let refusal_backup = fs
        .backup(REFUSAL_PATH)
        .map_err(|_| internal("could not back up license refusal"))?;
    let token_backup = fs
        .backup(token_path)
        .map_err(|_| internal("could not back up license token"))?;
    let mut rename_attempted = false;
    let result = fs.write_atomic_before_rename(
        token_path,
        format!("{token}\n").as_bytes(),
        0o640,
        owner,
        |_| {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "license refresh timed out",
                ));
            }
            rename_attempted = true;
            Ok(())
        },
    );
    let mut refusal_write_attempted = false;
    let result = result
        .map_err(|_| internal("could not write license state"))
        .and_then(|()| {
            // Keep the refusal in force until the new token is durable.
            refusal_write_attempted = true;
            clear_refusal(&refusal_backup).map_err(|_| internal("could not clear license refusal"))
        });
    if result.is_err() && rename_attempted {
        // A directory sync can fail after a rename. Restore the
        // refusal first so updates stay blocked during token recovery.
        let refusal_result = if refusal_write_attempted {
            fs.restore(refusal_backup)
        } else {
            Ok(())
        };
        let token_result = fs.restore(token_backup);
        if refusal_result.is_err() || token_result.is_err() {
            tracing::error!(
                ?refusal_result,
                ?token_result,
                "license renewal rollback failed"
            );
            return Err(internal("could not restore pre-renewal license state"));
        }
    } else if result.is_ok() {
        // A durable token and refusal update completes this renewal. Remove
        // only the snapshots it created, leaving older recovery copies alone.
        for backup in [&token_backup, &refusal_backup] {
            if let Err(error) = fs.discard_backup(backup) {
                tracing::warn!(%error, "could not remove committed license snapshot");
            }
        }
    }
    result
}

fn license_owner(fs: &FsRoot) -> Result<Owner, ResponseError> {
    // The installer creates this directory as root:lpanel. Its group is also
    // the reader of both license files, including a custom token location.
    let config = fs
        .trusted_directory(Path::new(CONFIG_DIR))
        .and_then(|directory| directory.metadata())
        .map_err(|_| internal("untrusted license configuration directory"))?;
    Ok(Owner {
        uid: config.uid(),
        gid: config.gid(),
    })
}

fn internal(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Internal, message)
}

#[cfg(test)]
mod tests {
    use std::{fs, time::Duration};

    use super::*;

    #[test]
    fn replacement_restores_all_files_after_each_failed_write() {
        use crate::fs_root::TransactionWrite;

        for failure in [TOKEN_PATH, SECRETS, REFUSAL_PATH] {
            let root = tempfile::tempdir().unwrap();
            let fs = FsRoot::new(root.path()).unwrap();
            fs.private_directory(Path::new(CONFIG_DIR)).unwrap();
            let _lock = lock_license(&fs).unwrap();
            let owner = license_owner(&fs).unwrap();
            let paths = [TOKEN_PATH, SECRETS, REFUSAL_PATH];
            for path in paths {
                fs.write_atomic(path, path.as_bytes(), 0o640, owner)
                    .unwrap();
            }
            fs.on_transaction_write(move |path, stage| {
                if path == Path::new(failure) && stage == TransactionWrite::SyncFile {
                    return Err(io::Error::other("injected failure after publish rename"));
                }
                Ok(())
            });
            assert!(
                publish_replacement(
                    &fs,
                    Path::new(TOKEN_PATH),
                    "new token",
                    b"new environment",
                    Instant::now() + Duration::from_secs(5),
                )
                .is_err()
            );
            for path in paths {
                assert_eq!(
                    fs::read(root.path().join(path.trim_start_matches('/'))).unwrap(),
                    path.as_bytes()
                );
            }
            assert!(!fs.path_exists(Path::new(REPLACEMENT)).unwrap());
        }
    }

    #[test]
    fn pending_replacement_is_restored_before_another_license_operation() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        fs.private_directory(Path::new(CONFIG_DIR)).unwrap();
        let owner = license_owner(&fs).unwrap();
        {
            let _lock = lock_license(&fs).unwrap();
            fs.write_atomic(SECRETS, b"original", 0o640, owner).unwrap();
            let journal = ReplacementJournal {
                phase: ReplacementPhase::Applying,
                backups: [TOKEN_PATH, SECRETS, REFUSAL_PATH]
                    .into_iter()
                    .map(|path| fs.backup(path).unwrap())
                    .collect(),
            };
            journal.store(&fs).unwrap();
            fs.write_atomic(SECRETS, b"mid-publication", 0o640, owner)
                .unwrap();
            fs.write_atomic(TOKEN_PATH, b"new token", 0o640, owner)
                .unwrap();
        }
        recover_pending_replacement(&fs).unwrap();
        assert_eq!(read_secrets(&fs).unwrap().as_slice(), b"original");
        assert!(!fs.path_exists(Path::new(TOKEN_PATH)).unwrap());
        assert!(!fs.path_exists(Path::new(REPLACEMENT)).unwrap());
    }

    #[test]
    fn committed_renewals_reclaim_only_their_own_backups() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        fs.private_directory(Path::new(CONFIG_DIR)).unwrap();
        let owner = license_owner(&fs).unwrap();
        let token = Path::new(TOKEN_PATH);
        fs.write_atomic(token, b"old token\n", 0o640, owner)
            .unwrap();
        fs.write_atomic(REFUSAL_PATH, b"old refusal\n", 0o640, owner)
            .unwrap();
        fs.backup(token).unwrap();
        let backup_dir = Path::new(crate::fs_root::CONFIG_BACKUPS);
        let existing = fs.protected_names(backup_dir).unwrap();
        assert_eq!(existing.len(), 1);

        for token_value in ["first renewal", "second renewal"] {
            publish_renewal(
                &fs,
                token,
                token_value,
                owner,
                Instant::now() + Duration::from_secs(5),
                |backup| fs.write_backed_up(backup, CLEAR, 0o640, owner),
            )
            .unwrap();
            assert_eq!(fs.protected_names(backup_dir).unwrap(), existing);
        }
    }

    #[test]
    fn renewal_restores_both_files_when_clearing_the_refusal_fails_after_rename() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        fs.private_directory(Path::new("/var/lib/lpanel/backups"))
            .unwrap();
        fs::create_dir_all(root.path().join("etc/lpanel")).unwrap();
        let owner = license_owner(&fs).unwrap();
        let token_path = Path::new(TOKEN_PATH);
        let refusal_path = Path::new(REFUSAL_PATH);
        let token_file = root.path().join("etc/lpanel/license.token");
        let refusal_file = root.path().join("etc/lpanel/license-status.json");
        let refusal = br#"{"state":"restricted","code":"suspended"}"#;
        fs.write_atomic(refusal_path, refusal, 0o640, owner)
            .unwrap();
        let renewed = format!("e30.e30.{}", "A".repeat(86));
        for previous in [None, Some(b"previous\n".as_slice())] {
            if let Some(previous) = previous {
                fs.write_atomic(token_path, previous, 0o600, owner).unwrap();
            }
            let result = publish_renewal(
                &fs,
                token_path,
                &renewed,
                owner,
                Instant::now() + Duration::from_secs(5),
                |backup| {
                    assert_eq!(
                        fs::read_to_string(&token_file).unwrap(),
                        format!("{renewed}\n")
                    );
                    fs.write_backed_up(backup, CLEAR, 0o640, owner)?;
                    Err(io::Error::other("injected failure after rename"))
                },
            );
            assert_eq!(
                result.unwrap_err().message,
                "could not clear license refusal"
            );
            assert_eq!(fs::read(&refusal_file).unwrap(), refusal);
            if let Some(previous) = previous {
                assert_eq!(fs::read(&token_file).unwrap(), previous);
                assert_eq!(fs::metadata(&token_file).unwrap().mode() & 0o777, 0o600);
            } else {
                assert!(!token_file.exists());
            }
        }
    }
}
