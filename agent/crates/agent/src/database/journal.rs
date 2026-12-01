use std::{
    io::{self, Read},
    path::Path,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, DbIdentity},
};
use nix::unistd::{getegid, geteuid};
use serde::{Deserialize, Serialize};

use super::{new_operation_lock, valid_operation_lock};
use crate::fs_root::{FsRoot, Owner};

const DIRECTORY: &str = "/var/lib/lpanel-agent/databases";
const LEGACY_PENDING: &str = "/var/lib/lpanel-agent/databases/pending.json";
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) app_id: Option<String>,
    #[serde(skip)]
    legacy: bool,
}

impl Pending {
    pub(super) fn new(db: &DbIdentity<'_>, phase: Phase) -> Result<Self, ResponseError> {
        Self::new_with_app(db, phase, None)
    }

    pub(super) fn new_with_app(
        db: &DbIdentity<'_>,
        phase: Phase,
        app_id: Option<&str>,
    ) -> Result<Self, ResponseError> {
        Ok(Self {
            phase,
            name: db.name.to_owned(),
            db_user: db.db_user.to_owned(),
            // The project path can expose the install ID. MariaDB's advisory
            // lock name must remain private to the agent.
            lock: new_operation_lock()?,
            app_id: app_id.map(str::to_owned),
            legacy: false,
        })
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
        let path = Self::account_path(account);
        if let Some(pending) = Self::read(fs, &path)? {
            if pending.account() != account {
                return Err(invalid_state());
            }
            // Earlier recipe engines shared the ordinary account journal.
            // Write the receipt before unlinking that copy. The account lock
            // serializes migration with subsequent ordinary and app requests.
            if pending.app_id.is_some() {
                if let Some(existing) = Self::read(fs, &Self::app_path(account))?
                    && (existing.lock != pending.lock || existing.app_id != pending.app_id)
                {
                    return Err(invalid_state());
                }
                pending.store(fs)?;
                fs.remove_file(Path::new(&path)).map_err(state_error)?;
                return Ok(None);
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

    pub(super) fn load_app(fs: &FsRoot, account: &str) -> Result<Option<Self>, ResponseError> {
        Self::load(fs, account)?;
        let pending = Self::read(fs, &Self::app_path(account))?;
        if pending
            .as_ref()
            .is_some_and(|p| p.account() != account || p.app_id.is_none())
        {
            return Err(invalid_state());
        }
        Ok(pending)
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
        if !valid_operation_lock(&pending.lock)
            || pending.app_id.as_deref().is_some_and(|id| {
                !valid_operation_lock(id)
                    || pending.name != pending.db_user
                    || !matches!(
                        pending.phase,
                        Phase::CreateSchema | Phase::CreateLogin | Phase::CreateReady
                    )
            })
        {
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

    fn path(&self) -> String {
        if self.legacy {
            LEGACY_PENDING.to_owned()
        } else if self.app_id.is_some() {
            Self::app_path(self.account())
        } else {
            Self::account_path(self.account())
        }
    }

    fn account_path(account: &str) -> String {
        format!("{DIRECTORY}/pending-{account}.json")
    }

    fn app_path(account: &str) -> String {
        format!("{DIRECTORY}/app-{account}.json")
    }
}

fn invalid_state() -> ResponseError {
    state_error(io::Error::other("invalid database recovery journal"))
}

fn state_error(error: io::Error) -> ResponseError {
    tracing::warn!(%error, "database recovery state unavailable");
    ResponseError::new(ErrorCode::Internal, "database recovery state unavailable")
}
