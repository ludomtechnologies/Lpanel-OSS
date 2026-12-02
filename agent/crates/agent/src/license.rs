use std::{
    env,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::fcntl::{Flock, FlockArg};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::{
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

use crate::{
    command::Command,
    fs_root::{Backup, FsRoot, Owner, file_path},
    operations::Operations,
};

const CONFIG_DIR: &str = "/etc/lpanel";
const LOCK_DIR: &str = "/var/lib/lpanel-agent/license";
const REFUSAL_PATH: &str = "/etc/lpanel/license-status.json";
const REFUSAL_RESERVE: &str = "/etc/lpanel/license-status.json.next";
const RECORD_SIZE: usize = 4096;
const CLEAR: &[u8] = b"{\"state\":\"active\"}\n";
const OFFLINE: &[u8] = b"{\"state\":\"grace\"}\n";
const TOKEN_PATH: &str = "/etc/lpanel/license.token";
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
    let directory = ops
        .fs
        .private_directory(Path::new(LOCK_DIR))
        .map_err(|_| internal("could not open the license lock directory"))?;
    let license_lock = Flock::lock(directory, FlockArg::LockExclusiveNonblock)
        .map_err(|_| internal("could not acquire the license lock"))?;
    // The subprocess reads root-provided configuration and authenticates the
    // portal itself. Socket peers cannot supply a token or a refusal to persist.
    let command = Command::new(PYTHON, deadline.saturating_duration_since(Instant::now())).args([
        "-I",
        "-m",
        "lpanel.license.portal",
        &stats.to_string(),
    ]);
    let output = ops
        .runner
        .run(&command)
        .await
        .map_err(|_| internal("license checker did not complete"))?;
    if !output.status.success() {
        return Err(internal("license checker failed"));
    }
    let result = serde_json::from_slice(&output.stdout)
        .map_err(|_| internal("invalid result from license checker"))?;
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
    if token_path == Path::new(REFUSAL_PATH) || token_path == Path::new(REFUSAL_RESERVE) {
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
