use std::{
    io::{self, Read},
    path::Path,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, DbIdentity},
};
use nix::fcntl::{Flock, FlockArg};
use nix::unistd::{getegid, geteuid};
use ring::hmac;
use serde::{Deserialize, Serialize};

use super::{new_operation_lock, valid_operation_lock};
use crate::fs_root::{FsRoot, Owner};

const DIRECTORY: &str = "/var/lib/lpanel-agent/databases";
const LEGACY_PENDING: &str = "/var/lib/lpanel-agent/databases/pending.json";
const PMA_LOCK_KEY: &str = "/var/lib/lpanel-agent/databases/phpmyadmin-lock-key";
const PMA_SWEEP_CURSOR: &str = "/var/lib/lpanel-agent/databases/phpmyadmin-sweep-cursor";
const MAX_BYTES: u64 = 1024;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    CreateSchema,
    CreateLogin,
    CreateReady,
    DeleteSchema,
    DeleteLogin,
    DeleteCommitted,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    pub(super) phase: Phase,
    name: String,
    db_user: String,
    lock: String,
    #[serde(skip)]
    legacy: bool,
}

impl Pending {
    pub(super) fn new(db: &DbIdentity<'_>, phase: Phase) -> Result<Self, ResponseError> {
        Ok(Self::with_lock(db, phase, new_operation_lock()?))
    }

    pub(super) fn create(
        db: &DbIdentity<'_>,
        request_id: Option<&str>,
    ) -> Result<Self, ResponseError> {
        // The panel's random create ID also fences in-flight SQL. Keeping it in
        // the existing lock field lets recovery reconstruct the receipt.
        let lock = match request_id {
            Some(id) => id.to_owned(),
            None => new_operation_lock()?,
        };
        Ok(Self::with_lock(db, Phase::CreateSchema, lock))
    }

    fn with_lock(db: &DbIdentity<'_>, phase: Phase, lock: String) -> Self {
        Self {
            phase,
            name: db.name.to_owned(),
            db_user: db.db_user.to_owned(),
            lock,
            legacy: false,
        }
    }

    pub(super) fn identity(&self) -> DbIdentity<'_> {
        DbIdentity {
            name: &self.name,
            db_user: &self.db_user,
        }
    }

    pub(super) fn account(&self) -> &str {
        self.name.split_once('_').map_or("", |(account, _)| account)
    }

    pub(super) fn lock(&self) -> &str {
        &self.lock
    }

    pub(super) fn load(fs: &FsRoot, account: &str) -> Result<Option<Self>, ResponseError> {
        validate::account_name(account)?;
        fs.durable_private_directory(Path::new(DIRECTORY))
            .map_err(state_error)?;
        if let Some(pending) = Self::read(fs, &Self::account_path(account))? {
            if pending.account() != account {
                return Err(invalid_state());
            }
            return Ok(Some(pending));
        }
        // Releases before per-account journals can leave one entry here.
        // Only its owner can replay, rewrite or remove it.
        Ok(Self::read(fs, LEGACY_PENDING)?
            .filter(|pending| pending.account() == account)
            .map(|mut pending| {
                pending.legacy = true;
                pending
            }))
    }

    fn read(fs: &FsRoot, path: &str) -> Result<Option<Self>, ResponseError> {
        let file = match fs.open_trusted_file(Path::new(path), 0o7177) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(state_error(error)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(state_error)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid_state());
        }
        let pending: Self = serde_json::from_slice(&bytes).map_err(|_| invalid_state())?;
        let (account, _) = pending.name.split_once('_').ok_or_else(invalid_state)?;
        validate::account_name(account).map_err(|_| invalid_state())?;
        validate::db_identifier(account, &pending.name).map_err(|_| invalid_state())?;
        validate::db_identifier(account, &pending.db_user).map_err(|_| invalid_state())?;
        if !valid_operation_lock(&pending.lock) {
            return Err(invalid_state());
        }
        Ok(Some(pending))
    }

    pub(super) fn sync_directory(fs: &FsRoot) -> Result<(), ResponseError> {
        fs.private_directory(Path::new(DIRECTORY))
            .and_then(|directory| directory.sync_all())
            .map_err(state_error)
    }

    pub(super) fn store(&self, fs: &FsRoot) -> Result<(), ResponseError> {
        let bytes = serde_json::to_vec(self).map_err(|error| state_error(error.into()))?;
        let owner = Owner {
            uid: geteuid().as_raw(),
            gid: getegid().as_raw(),
        };
        fs.write_atomic(self.path(), &bytes, 0o600, owner)
            .map_err(state_error)
    }

    pub(super) fn clear(&self, fs: &FsRoot) -> Result<(), ResponseError> {
        fs.remove_file(Path::new(&self.path())).map_err(state_error)
    }

    pub(super) fn store_receipt(&self, fs: &FsRoot) -> Result<(), ResponseError> {
        let db = self.identity();
        let owner = Owner {
            uid: geteuid().as_raw(),
            gid: getegid().as_raw(),
        };
        fs.write_atomic(
            receipt_path(db.name),
            receipt_body(db.db_user, self.lock()).as_bytes(),
            0o600,
            owner,
        )
        .map_err(state_error)
    }

    fn path(&self) -> String {
        if self.legacy {
            LEGACY_PENDING.to_owned()
        } else {
            Self::account_path(self.account())
        }
    }

    fn account_path(account: &str) -> String {
        format!("{DIRECTORY}/pending-{account}.json")
    }
}

pub(super) fn matches_receipt(
    fs: &FsRoot,
    db: &DbIdentity<'_>,
    id: &str,
) -> Result<bool, ResponseError> {
    let file = match fs.open_trusted_file(Path::new(&receipt_path(db.name)), 0o7177) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(state_error(error)),
    };
    let expected = receipt_body(db.db_user, id);
    let mut bytes = Vec::new();
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(state_error)?;
    Ok(bytes == expected.as_bytes())
}

pub(super) fn clear_receipt(fs: &FsRoot, name: &str) -> Result<(), ResponseError> {
    fs.remove_file(Path::new(&receipt_path(name)))
        .map_err(state_error)
}

pub(super) fn phpmyadmin_lock(fs: &FsRoot, subject: &str) -> Result<String, ResponseError> {
    let directory = fs
        .durable_private_directory(Path::new(DIRECTORY))
        .map_err(state_error)?;
    let _lock = Flock::lock(directory, FlockArg::LockExclusive)
        .map_err(|(_, error)| state_error(error.into()))?;
    let path = Path::new(PMA_LOCK_KEY);
    let key = match fs.open_trusted_file(path, 0o7177) {
        Ok(file) => {
            let mut key = String::new();
            file.take(33)
                .read_to_string(&mut key)
                .map_err(state_error)?;
            if !valid_operation_lock(&key) {
                return Err(invalid_state());
            }
            key
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let key = new_operation_lock()?;
            let owner = Owner {
                uid: geteuid().as_raw(),
                gid: getegid().as_raw(),
            };
            fs.write_atomic(path, key.as_bytes(), 0o600, owner)
                .map_err(state_error)?;
            key
        }
        Err(error) => return Err(state_error(error)),
    };
    // MariaDB's advisory locks are accessible to ordinary logins, so the
    // lock name must be independent of the public schema and login names.
    let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    Ok(data_encoding::HEXLOWER.encode(&hmac::sign(&key, subject.as_bytes()).as_ref()[..16]))
}

pub(super) fn phpmyadmin_sweep_cursor(fs: &FsRoot) -> Result<Option<String>, ResponseError> {
    let file = match fs.open_trusted_file(Path::new(PMA_SWEEP_CURSOR), 0o7177) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(state_error(error)),
    };
    let mut cursor = String::new();
    file.take(81)
        .read_to_string(&mut cursor)
        .map_err(state_error)?;
    Ok(Some(cursor))
}

pub(super) fn save_phpmyadmin_sweep_cursor(
    fs: &FsRoot,
    cursor: Option<&str>,
) -> Result<(), ResponseError> {
    let path = Path::new(PMA_SWEEP_CURSOR);
    match cursor {
        Some(name) => fs
            .write_atomic(
                path,
                name.as_bytes(),
                0o600,
                Owner {
                    uid: geteuid().as_raw(),
                    gid: getegid().as_raw(),
                },
            )
            .map_err(state_error),
        None => fs.remove_file(path).map_err(state_error),
    }
}

fn receipt_path(name: &str) -> String {
    format!("{DIRECTORY}/created-{name}")
}

fn receipt_body(db_user: &str, id: &str) -> String {
    format!("{db_user}\n{id}\n")
}

fn invalid_state() -> ResponseError {
    state_error(io::Error::other("invalid database recovery journal"))
}

fn state_error(error: io::Error) -> ResponseError {
    tracing::warn!(%error, "database recovery state unavailable");
    ResponseError::new(ErrorCode::Internal, "database recovery state unavailable")
}
