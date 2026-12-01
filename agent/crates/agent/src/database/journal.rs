use std::{
    io::{self, Read},
    path::Path,
};

use data_encoding::HEXLOWER;
use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, DbIdentity},
};
use nix::unistd::{getegid, geteuid};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::fs_root::{FsRoot, Owner};

const DIRECTORY: &str = "/var/lib/lpanel-agent/databases";
const PENDING: &str = "/var/lib/lpanel-agent/databases/pending.json";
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
}

impl Pending {
    pub(super) fn new(db: &DbIdentity<'_>, phase: Phase) -> Result<Self, ResponseError> {
        let mut random = [0; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| state_error(io::Error::other("random generation unavailable")))?;
        Ok(Self {
            phase,
            name: db.name.to_owned(),
            db_user: db.db_user.to_owned(),
            lock: HEXLOWER.encode(&random),
        })
    }

    pub(super) fn identity(&self) -> DbIdentity<'_> {
        DbIdentity {
            name: &self.name,
            db_user: &self.db_user,
        }
    }

    pub(super) fn lock_name(&self) -> String {
        format!("lpanel.db.{}", self.lock)
    }

    pub(super) fn load(fs: &FsRoot) -> Result<Option<Self>, ResponseError> {
        fs.durable_private_directory(Path::new(DIRECTORY))
            .map_err(state_error)?;
        let file = match fs.open_trusted_file(Path::new(PENDING), 0o7177) {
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
        validate::db_identifier(account, &pending.name).map_err(|_| invalid_state())?;
        validate::db_identifier(account, &pending.db_user).map_err(|_| invalid_state())?;
        if pending.lock.len() != 32 || HEXLOWER.decode(pending.lock.as_bytes()).is_err() {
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
        fs.write_atomic(PENDING, &bytes, 0o600, owner)
            .map_err(state_error)
    }

    pub(super) fn clear(fs: &FsRoot) -> Result<(), ResponseError> {
        fs.remove_file(Path::new(PENDING)).map_err(state_error)
    }
}

fn invalid_state() -> ResponseError {
    state_error(io::Error::other("invalid database recovery journal"))
}

fn state_error(error: io::Error) -> ResponseError {
    tracing::warn!(%error, "database recovery state unavailable");
    ResponseError::new(ErrorCode::Internal, "database recovery state unavailable")
}
