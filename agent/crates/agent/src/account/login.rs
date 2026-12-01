use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::PathBuf,
};

use lpanel_proto::{ResponseError, validate};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{
    SavedExpiry, conflict, database, fs_error, local_entry, open_local_db, owned_entry,
    passwd_entry, verify_owner,
};
use crate::{
    config_txn::ConfigError,
    fs_root::{FsRoot, Owner},
};

pub(super) const SHADOW: &str = "/etc/shadow";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExpiryWrite {
    Pending,
    Applying,
    Applied(ShadowStamp),
    Prepared(PreparedShadow),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreparedShadow {
    device: u64,
    inode: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    digest: [u8; 32],
}

impl PreparedShadow {
    fn read(mut file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        file.seek(SeekFrom::Start(0))?;
        let mut hash = Context::new(&SHA256);
        let mut buffer = [0; 8192];
        loop {
            let size = file.read(&mut buffer)?;
            if size == 0 {
                break;
            }
            hash.update(&buffer[..size]);
        }
        let mut digest = [0; 32];
        digest.copy_from_slice(hash.finish().as_ref());
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            digest,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShadowStamp {
    inode: u64,
    change_seconds: i64,
    change_nanoseconds: i64,
}

impl ShadowStamp {
    fn read(fs: &FsRoot) -> io::Result<Self> {
        let metadata = open_local_db(fs, SHADOW)?.metadata()?;
        Ok(Self {
            inode: metadata.ino(),
            change_seconds: metadata.ctime(),
            change_nanoseconds: metadata.ctime_nsec(),
        })
    }
}

/// The journal stores only the expiry field and the identity it belongs to.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoginExpiry {
    user: String,
    owner: Owner,
    previous: Option<i64>,
    suspended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resume_expiry: Option<i64>,
}

impl LoginExpiry {
    pub(super) fn transition(
        fs: &FsRoot,
        user: &str,
        owner: Owner,
        suspended: bool,
        saved: Option<SavedExpiry>,
    ) -> Result<Self, ResponseError> {
        let resume_expiry = if suspended {
            None
        } else {
            saved
                .ok_or_else(|| {
                    conflict(
                        "pre-suspension login expiry is unknown; account needs operator repair",
                    )
                })?
                .day
        };
        let previous = read_expiry(fs, user)?;
        if !suspended && previous != Some(1) {
            return Err(conflict(
                "login expiry changed while the account was suspended",
            ));
        }
        Ok(Self {
            user: user.to_owned(),
            owner,
            previous,
            suspended,
            resume_expiry,
        })
    }

    pub(super) fn saved(&self) -> SavedExpiry {
        SavedExpiry { day: self.previous }
    }

    pub(super) fn needs_write(&self) -> bool {
        self.previous != self.target()
    }

    pub(crate) fn suspended_uid(&self) -> Option<u32> {
        self.suspended.then_some(self.owner.uid)
    }

    pub(super) fn locks(&self, user: &str, owner: Owner) -> bool {
        self.suspended && self.user == user && self.owner == owner
    }

    pub(super) fn previous(&self) -> Option<i64> {
        self.previous
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        validate::account_name(&self.user).map_err(|error| io::Error::other(error.message))?;
        if self.owner.uid < 1000
            || self.owner.gid < 1000
            || self.previous.is_some_and(|day| day < 0)
            || self
                .resume_expiry
                .is_some_and(|day| self.suspended || day < 0)
        {
            return Err(io::Error::other("invalid account identity or login expiry"));
        }
        Ok(())
    }

    pub(crate) fn apply(
        &self,
        fs: &FsRoot,
        deadline: Instant,
        record: impl FnOnce(ExpiryWrite) -> Result<(), ConfigError>,
    ) -> Result<(), ConfigError> {
        let file_error = |source| expiry_error("set account expiry", source);
        let _locks = database::Locks::acquire(fs).map_err(file_error)?;
        let current = self.current(fs, file_error)?;
        if current != self.previous {
            return Err(file_error(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "login expiry changed before the transaction could update it",
            )));
        }
        let target = self.target();
        if current == target {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(ConfigError::TimedOut);
        }
        // Rename changes ctime. Record the staged inode, its mtime and its
        // contents before publishing so the receipt survives the rename.
        let mut journal_error = None;
        let result = database::write_expiry(fs, SHADOW, &self.user, target, |file| {
            let stamp = PreparedShadow::read(file)?;
            if let Err(error) = record(ExpiryWrite::Prepared(stamp)) {
                journal_error = Some(error);
                return Err(io::Error::other("could not record staged shadow identity"));
            }
            if Instant::now() >= deadline {
                journal_error = Some(ConfigError::TimedOut);
                return Err(io::Error::other("login expiry deadline expired"));
            }
            Ok(())
        });
        journal_error.map_or_else(|| result.map_err(file_error), Err)
    }

    pub(crate) fn restore(
        &self,
        fs: &FsRoot,
        progress: Option<ExpiryWrite>,
    ) -> Result<(), ConfigError> {
        if progress == Some(ExpiryWrite::Pending) {
            return Ok(());
        }
        let file_error = |source| expiry_error("restore account expiry", source);
        let _locks = database::Locks::acquire(fs).map_err(file_error)?;
        let current = self.current(fs, file_error)?;
        if current == self.previous {
            return database::sync(fs, SHADOW).map_err(file_error);
        }
        let matches_write = match progress {
            Some(ExpiryWrite::Prepared(stamp)) => {
                let file = open_local_db(fs, SHADOW).map_err(file_error)?;
                PreparedShadow::read(&file).map_err(file_error)? == stamp
            }
            Some(ExpiryWrite::Applied(stamp)) => {
                ShadowStamp::read(fs).map_err(file_error)? == stamp
            }
            _ => false,
        };
        if current != self.target() || !matches_write {
            return Err(file_error(io::Error::other(
                "login expiry outcome is uncertain or changed externally; operator repair required",
            )));
        }
        database::write_expiry(fs, SHADOW, &self.user, self.previous, |_| Ok(()))
            .map_err(file_error)
    }

    fn current(
        &self,
        fs: &FsRoot,
        file_error: impl Fn(io::Error) -> ConfigError,
    ) -> Result<Option<i64>, ConfigError> {
        let account_error = |error: ResponseError| file_error(io::Error::other(error.message));
        let home = format!("/home/{}", self.user);
        let entry = passwd_entry(fs, &self.user).map_err(account_error)?;
        verify_owner(
            owned_entry(entry, &home).map_err(account_error)?,
            self.owner,
        )
        .map_err(account_error)?;
        read_expiry(fs, &self.user).map_err(account_error)
    }

    fn target(&self) -> Option<i64> {
        if self.suspended {
            Some(1)
        } else {
            self.resume_expiry
        }
    }
}

fn expiry_error(action: &'static str, source: io::Error) -> ConfigError {
    ConfigError::File {
        action,
        path: PathBuf::from(SHADOW),
        source,
    }
}

pub(super) fn read_expiry(fs: &FsRoot, user: &str) -> Result<Option<i64>, ResponseError> {
    parse_expiry(local_entry(fs, SHADOW, user)?.as_deref())
}

pub(super) fn parse_expiry(entry: Option<&[u8]>) -> Result<Option<i64>, ResponseError> {
    let invalid = || fs_error(io::Error::other("missing or invalid local shadow expiry"));
    let entry = entry.ok_or_else(invalid)?;
    let fields: Vec<_> = entry.split(|&byte| byte == b':').collect();
    let [_, _, _, _, _, _, _, expiry, _] = fields.as_slice() else {
        return Err(invalid());
    };
    match *expiry {
        b"" | b"-1" => Ok(None),
        bytes => std::str::from_utf8(bytes)
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|&day| day >= 0)
            .map(Some)
            .ok_or_else(invalid),
    }
}
