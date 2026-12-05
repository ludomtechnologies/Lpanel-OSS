use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

use nix::{
    fcntl::{Flock, FlockArg},
    unistd::{getegid, geteuid},
};
use serde::{Deserialize, Serialize};

use super::{FsRoot, ResponseError, State, confirmed, storage_error};
use crate::fs_root::Owner;

pub(super) const DIRECTORY: &str = "/var/lib/lpanel-agent/firewall";
const SLOTS: [&str; 2] = [
    "/var/lib/lpanel-agent/firewall/generation-0.json",
    "/var/lib/lpanel-agent/firewall/generation-1.json",
];
const LEGACY_STATE: &str = "/var/lib/lpanel-agent/firewall/state.json";
const LEGACY_ROLLBACK: &str = "/var/lib/lpanel-agent/firewall/rollback.json";
const LEGACY_GUARD: &str = "/var/lib/lpanel-agent/firewall/commit-guard.json";
const MAX_STATE_BYTES: u64 = 512 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Previewing,
    Applying,
    Committed,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    generation: u64,
    status: Status,
    state: State,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRecord {
    state: State,
    applying: bool,
}

// One record format in alternating slots. Each candidate uses the slot outside
// the latest commit, which remains intact throughout validation and publication.
#[derive(Default)]
pub(super) struct Journal {
    generation: u64,
    committed: Option<usize>,
}

pub(super) fn lock(fs: &FsRoot) -> io::Result<Flock<File>> {
    let directory = fs.private_directory(Path::new(DIRECTORY))?;
    Flock::lock(directory, FlockArg::LockExclusiveNonblock).map_err(|(_, error)| error.into())
}

impl Journal {
    pub(super) fn load(fs: &FsRoot) -> Result<(Self, Option<State>), ResponseError> {
        let mut journal = Self::default();
        let mut committed = None;
        let mut latest = None;
        for (slot, path) in SLOTS.iter().enumerate() {
            let Some(record) = read::<Record>(fs, path)? else {
                continue;
            };
            if record.generation > journal.generation {
                journal.generation = record.generation;
                latest = Some((record.status, record.state.revision));
            }
            if record.status == Status::Committed
                && committed
                    .as_ref()
                    .is_none_or(|(generation, _)| record.generation > *generation)
            {
                journal.committed = Some(slot);
                committed = Some((record.generation, record.state));
            }
        }
        let saved = match committed {
            Some((_, state)) => Some(state),
            None => legacy(fs)?,
        };
        let exists = journal.generation > 0 || saved.is_some();
        let mut state = saved.unwrap_or_default();
        if let Some((status, revision)) = latest
            && status != Status::Committed
        {
            // Invalidate the preview revision after a restart, including when
            // the first preview had no previous persisted policy.
            state.revision = state.revision.max(revision.saturating_add(1));
        }
        Ok((journal, exists.then(|| confirmed(state))))
    }

    fn slot(&self) -> usize {
        self.committed.map_or(0, |slot| 1 - slot)
    }

    pub(super) fn begin(
        &mut self,
        fs: &FsRoot,
        state: &State,
        status: Status,
    ) -> Result<(), ResponseError> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| storage_error("firewall generation overflow"))?;
        fs.durable_private_directory(Path::new(DIRECTORY))
            .map_err(storage_error)?;
        let bytes = self.encode(state, status)?;
        fs.write_atomic(SLOTS[self.slot()], &bytes, 0o600, owner())
            .map_err(storage_error)
    }

    pub(super) fn commit(&mut self, fs: &FsRoot, state: &State) -> Result<(), ResponseError> {
        let slot = self.slot();
        let bytes = self.encode(state, Status::Committed)?;
        // If directory sync fails after rename, reinstate the durable applying
        // record before reporting the failure. Startup will ignore that record.
        fs.replace_atomic_with_rollback(Path::new(SLOTS[slot]), &bytes, 0o600, owner())
            .map_err(storage_error)?;
        self.committed = Some(slot);
        Ok(())
    }

    fn encode(&self, state: &State, status: Status) -> Result<Vec<u8>, ResponseError> {
        serde_json::to_vec(&Record {
            generation: self.generation,
            status,
            state: state.clone(),
        })
        .map_err(storage_error)
    }
}

fn owner() -> Owner {
    Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    }
}

fn legacy(fs: &FsRoot) -> Result<Option<State>, ResponseError> {
    let state = read::<LegacyRecord>(fs, LEGACY_STATE)?;
    // Prefer the latest confirmed policy when migrating old guard-based state.
    if let Some(record) = state.as_ref().filter(|record| !record.applying) {
        return Ok(Some(record.state.clone()));
    }
    let rollback = read::<LegacyRecord>(fs, LEGACY_ROLLBACK)?;
    let guard = read::<LegacyRecord>(fs, LEGACY_GUARD)?;
    Ok(rollback.or(guard).or(state).map(|record| record.state))
}

fn read<T: serde::de::DeserializeOwned>(
    fs: &FsRoot,
    path: &str,
) -> Result<Option<T>, ResponseError> {
    let file = match fs.open_trusted_file(Path::new(path), 0o077) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(storage_error(error)),
    };
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(storage_error)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(storage_error("invalid firewall state size"));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(storage_error)
}
