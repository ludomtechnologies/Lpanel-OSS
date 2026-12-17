use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read},
    num::NonZeroU64,
    ops::Bound::{Excluded, Included, Unbounded},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use lpanel_proto::validate::{GuardListKind, GuardSeverity, account_name, guard_id};
use nix::{
    errno::Errno,
    fcntl::{AtFlags, OFlag, openat},
    sys::{
        stat::{Mode, fchmod, fstatat, mkdirat},
        statvfs::fstatvfs,
    },
    unistd::{Gid, Uid, UnlinkatFlags, fchown, getegid, geteuid, unlinkat},
};
use ring::rand::{SecureRandom, SystemRandom};
use rustix::fs::{RenameFlags, renameat_with};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::fs_root::{FsRoot, Owner, directory_path};

use super::{
    Scan,
    detectors::Detection,
    files::{self, Fingerprint, MAX_FILE_BYTES},
};

pub(super) const ROOT: &str = "/home/.lpanel-guard";
const INCARNATIONS: &str = "/var/lib/lpanel-agent/guard-incarnations";
const QUARANTINE_AUDIT: &str = "/var/lib/lpanel-agent/guard-quarantine-audit";
pub(super) const MAX_ACCOUNT_AUDITS: usize = 64;
pub(super) const MAX_RECORDS: usize = 512;
const MAX_ALLOW: usize = 128;
const MAX_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
const MIN_AVAILABLE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
const PAGE_SIZE: usize = 40;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Detected,
    Capturing,
    Quarantined,
    Restoring,
    Restored,
    Deleted,
    Conflict,
    Returning,
    Recovered,
    Expiring,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Finding {
    pub(super) id: String,
    pub(super) relative: Vec<u8>,
    pub(super) file: Fingerprint,
    pub(super) sha256: String,
    pub(super) detections: Vec<Detection>,
    pub(super) severity: GuardSeverity,
    pub(super) detected_at: u64,
    pub(super) changed_at: u64,
    pub(super) status: Status,
    pub(super) source_parent: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) acl_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) recovery_id: Option<String>,
}

impl Finding {
    pub(super) fn relative_path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.relative))
    }

    pub(super) fn view(&self, user: &str) -> Value {
        json!({
            "id": self.id,
            "account": user,
            "path": files::display_path(user, &self.relative),
            "uid": self.file.uid,
            "gid": self.file.gid,
            "mode": format!("{:04o}", self.file.mode),
            "size": self.file.size,
            "sha256": self.sha256,
            "detections": self.detections,
            "severity": self.severity,
            "detected_at": self.detected_at,
            "recovery_available": matches!(self.status, Status::Capturing | Status::Conflict | Status::Returning),
            "recovered_path": (self.status == Status::Recovered).then(|| {
                self.recovery_id.as_ref().map_or_else(
                    || files::display_path(user, &self.relative),
                    |id| files::display_path(user, format!("{}/entry", recovery_directory(id)).as_bytes()),
                )
            }),
            "status": match self.status {
                Status::Capturing | Status::Restoring | Status::Returning => Status::Conflict,
                Status::Expiring => Status::Deleted,
                status => status,
            },
        })
    }
}

fn recovery_directory(id: &str) -> String {
    format!(".lpanel-guard-recovery-{id}")
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Exception {
    Hash(String),
    Path(Vec<u8>),
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Allow {
    id: String,
    entry: Exception,
}

pub(super) fn allowed(exceptions: &[Allow], relative: &[u8], sha256: &str) -> bool {
    exceptions.iter().any(|allow| match &allow.entry {
        Exception::Hash(hash) => hash == sha256,
        Exception::Path(path) => path == relative,
    })
}

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn new_id() -> io::Result<String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis() as u64;
    let mut value = [0; 16];
    value[..8].copy_from_slice(&millis.to_be_bytes());
    SystemRandom::new()
        .fill(&mut value[8..])
        .map_err(|_| io::Error::other("cannot create Guard ID"))?;
    Ok(data_encoding::HEXLOWER.encode(&value))
}

fn agent_owner() -> Owner {
    Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    }
}

pub(super) struct Store<'a> {
    fs: &'a FsRoot,
    path: PathBuf,
    dir: File,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct QuarantineAudit {
    pub(super) id: String,
    pub(super) user: String,
    account_id: NonZeroU64,
    incarnation: String,
    path: String,
    severity: GuardSeverity,
}

impl QuarantineAudit {
    fn scope(&self) -> PathBuf {
        account_scope(&self.user, self.account_id, &self.incarnation)
    }
}

fn account_scope(user: &str, account_id: NonZeroU64, incarnation: &str) -> PathBuf {
    Path::new(ROOT).join(format!("{user}-{account_id}-{incarnation}"))
}

pub(super) struct AuditQueue<'a> {
    store: Store<'a>,
}

impl<'a> AuditQueue<'a> {
    pub(super) fn open(fs: &'a FsRoot) -> io::Result<Self> {
        let path = PathBuf::from(QUARANTINE_AUDIT);
        Ok(Self {
            store: Store {
                fs,
                dir: fs.private_directory(&path)?,
                path,
            },
        })
    }

    fn account(&self, user: &str) -> io::Result<Option<Self>> {
        let path = self.store.path.join(user);
        match self.store.fs.trusted_directory(&path) {
            Ok(dir) => Ok(Some(Self {
                store: Store {
                    fs: self.store.fs,
                    path,
                    dir,
                },
            })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    // All captures and acknowledgments for a username share its lifecycle lock.
    fn reserve(&self, user: &str) -> io::Result<Self> {
        let store = Store::open(self.store.fs, self.store.path.join(user))?;
        if store.ids()?.len() >= MAX_ACCOUNT_AUDITS {
            return Err(io::Error::other(
                "Guard account quarantine audit queue is full",
            ));
        }
        Ok(Self { store })
    }

    fn record(&self, store: &Store<'_>, finding: &Finding) -> io::Result<()> {
        if self.read(&finding.id)?.is_some() {
            return Err(io::Error::other("Guard quarantine audit ID already exists"));
        }
        let (user, account_id, incarnation) = store.audit_identity()?;
        let event = QuarantineAudit {
            id: finding.id.clone(),
            user: user.to_owned(),
            account_id,
            incarnation: incarnation.to_owned(),
            path: files::display_path(user, &finding.relative),
            severity: finding.severity,
        };
        self.store
            .write_json(&self.store.record_path(&event.id, "json"), &event)
    }

    fn read(&self, id: &str) -> io::Result<Option<QuarantineAudit>> {
        match self
            .store
            .read_json::<QuarantineAudit>(&self.store.record_path(id, "json"))
        {
            Ok(event) => {
                if event.id != id
                    || !guard_id(&event.incarnation)
                    || account_name(&event.user).is_err()
                {
                    return Err(io::Error::other("Invalid Guard quarantine audit event"));
                }
                Ok(Some(event))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn pending(&self, last: &mut String) -> io::Result<Option<QuarantineAudit>> {
        let mut accounts = BTreeMap::<String, Option<QuarantineAudit>>::new();
        for entry in fs::read_dir(directory_path(&self.store.dir))? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if account_name(&name).is_ok() && entry.file_type()?.is_dir() {
                accounts.entry(name).or_default();
            } else if let Some(id) = name.strip_suffix(".json").filter(|id| guard_id(id))
                && let Some(event) = self.read(id)?
            {
                // Earlier releases stored all receipts at the root. Include
                // their oldest receipt per username in the same rotation.
                let oldest = accounts.entry(event.user.clone()).or_default();
                if oldest
                    .as_ref()
                    .is_none_or(|previous| event.id < previous.id)
                {
                    *oldest = Some(event);
                }
            }
        }
        let ordered = accounts
            .range::<String, _>((Excluded(&*last), Unbounded))
            .chain(accounts.range::<String, _>((Unbounded, Included(&*last))));
        for (user, legacy) in ordered {
            last.clone_from(user);
            if let Some(event) = legacy {
                return Ok(Some(event.clone()));
            }
            if let Some(queue) = self.account(user)?
                && let Some(event) = queue.oldest()?
            {
                return Ok(Some(event));
            }
        }
        Ok(None)
    }

    fn oldest(&self) -> io::Result<Option<QuarantineAudit>> {
        for id in self.store.ids()?.iter().rev() {
            if let Some(event) = self.read(id)? {
                return Ok(Some(event));
            }
        }
        Ok(None)
    }

    pub(super) fn receipt(
        &self,
        id: &str,
        user: Option<&str>,
    ) -> io::Result<Option<(Self, QuarantineAudit)>> {
        if let Some(user) = user
            && let Some(queue) = self.account(user)?
            && let Some(event) = queue.read(id)?
            && event.user == user
        {
            return Ok(Some((queue, event)));
        }
        if let Some(event) = self.read(id)?
            && user.is_none_or(|user| event.user == user)
        {
            return Ok(Some((
                Self {
                    store: Store {
                        fs: self.store.fs,
                        path: self.store.path.clone(),
                        dir: self.store.dir.try_clone()?,
                    },
                },
                event,
            )));
        }
        // Older callers can acknowledge by ID alone. Current callers supply
        // the username and go directly to the matching queue.
        if user.is_none() {
            for entry in fs::read_dir(directory_path(&self.store.dir))? {
                let entry = entry?;
                if let Ok(user) = entry.file_name().into_string()
                    && account_name(&user).is_ok()
                    && entry.file_type()?.is_dir()
                    && let Some(queue) = self.account(&user)?
                    && let Some(event) = queue.read(id)?
                    && event.user == user
                {
                    return Ok(Some((queue, event)));
                }
            }
        }
        Ok(None)
    }

    // The caller holds the account lifecycle lock. Finish an interrupted
    // commit before removing the audit record that also serves as its decision.
    pub(super) fn acknowledge(&self, event: &QuarantineAudit, queue: &Self) -> io::Result<()> {
        // Another acknowledgment may have removed the decision before this
        // caller acquired the lifecycle lock.
        if queue.read(&event.id)?.is_none() {
            return Ok(());
        }
        let store = Store::open(self.store.fs, event.scope())?;
        match store.read(&event.id) {
            Ok(mut finding) if finding.status == Status::Conflict => {
                queue.store.dir.sync_all()?;
                store.finish_capture(&mut finding)?;
            }
            Ok(_) => queue.store.dir.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        queue.store.remove(&event.id, "json")?;
        if queue.store.path != self.store.path {
            match unlinkat(
                &self.store.dir,
                event.user.as_str(),
                UnlinkatFlags::RemoveDir,
            ) {
                Ok(()) => self.store.dir.sync_all()?,
                Err(Errno::ENOTEMPTY | Errno::ENOENT) => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

pub(crate) fn forget_account(fs: &FsRoot, user: &str) -> io::Result<()> {
    match fs.remove_file(&Path::new(INCARNATIONS).join(user)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Incarnation {
    id: String,
    home_inode: u64,
    home_created: Option<SystemTime>,
}

impl<'a> Store<'a> {
    fn audit_identity(&self) -> io::Result<(&str, NonZeroU64, &str)> {
        let mut scope = self
            .path
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default()
            .split('-');
        let (Some(user), Some(id), Some(incarnation), None) =
            (scope.next(), scope.next(), scope.next(), scope.next())
        else {
            return Err(io::Error::other("Invalid Guard account scope"));
        };
        account_name(user).map_err(|error| io::Error::other(error.message))?;
        Ok((user, id.parse().map_err(io::Error::other)?, incarnation))
    }

    pub(super) fn account(
        fs: &'a FsRoot,
        user: &str,
        account_id: NonZeroU64,
        home: &File,
    ) -> io::Result<Self> {
        let id = Self::incarnation(fs, user, home)?;
        Self::for_incarnation(fs, user, account_id, &id)
    }

    pub(super) fn incarnation(fs: &FsRoot, user: &str, home: &File) -> io::Result<String> {
        fs.durable_private_directory(Path::new(INCARNATIONS))?;
        let marker = Path::new(INCARNATIONS).join(user);
        let metadata = home.metadata()?;
        let home_inode = metadata.ino();
        let home_created = metadata.created().ok();
        let incarnation = match fs.open_trusted_file(&marker, 0o7077) {
            Ok(file) => {
                let value: Incarnation = serde_json::from_reader(file.take(1024))?;
                if !guard_id(&value.id) {
                    return Err(io::Error::other("invalid Guard account incarnation"));
                }
                (value.home_inode == home_inode && value.home_created == home_created)
                    .then_some(value)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok(match incarnation {
            Some(value) => value.id,
            None => {
                let value = Incarnation {
                    id: new_id()?,
                    home_inode,
                    home_created,
                };
                fs.write_atomic(&marker, &serde_json::to_vec(&value)?, 0o600, agent_owner())?;
                value.id
            }
        })
    }

    pub(super) fn for_incarnation(
        fs: &'a FsRoot,
        user: &str,
        account_id: NonZeroU64,
        id: &str,
    ) -> io::Result<Self> {
        // A database rollback can rewind the panel's ID sequence independently
        // of the filesystem. Keep the store scoped to the real Unix home.
        Self::open(fs, account_scope(user, account_id, id))
    }

    #[cfg(test)]
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn open(fs: &'a FsRoot, path: PathBuf) -> io::Result<Self> {
        let dir = fs.durable_private_directory(&path)?;
        Ok(Self { fs, path, dir })
    }

    fn record_path(&self, id: &str, extension: &str) -> PathBuf {
        self.path.join(id).with_extension(extension)
    }

    pub(super) fn read(&self, id: &str) -> io::Result<Finding> {
        let finding: Finding = self.read_json(&self.record_path(id, "json"))?;
        if finding.id != id
            || finding
                .recovery_id
                .as_deref()
                .is_some_and(|id| !guard_id(id))
        {
            return Err(io::Error::other("Invalid Guard finding or recovery ID"));
        }
        Ok(finding)
    }

    pub(super) fn save(&self, finding: &Finding) -> io::Result<()> {
        self.write_json(&self.record_path(&finding.id, "json"), finding)
    }

    pub(super) fn scan(&self) -> io::Result<Option<Scan>> {
        match self.read_json(&self.path.join("scan-state.json")) {
            Ok(scan) => Ok(Some(scan)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn save_scan(&self, scan: &Scan) -> io::Result<()> {
        self.write_json(&self.path.join("scan-state.json"), scan)
    }

    fn read_json<T: DeserializeOwned>(&self, path: &Path) -> io::Result<T> {
        let source = self.fs.open_trusted_file(path, 0o7077)?;
        let mut bytes = Vec::new();
        source.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(io::Error::other("Guard metadata exceeds its size limit"));
        }
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    fn write_json<T: Serialize>(&self, path: &Path, data: &T) -> io::Result<()> {
        self.fs
            .write_atomic(path, &serde_json::to_vec(data)?, 0o600, agent_owner())
    }

    pub(super) fn ids(&self) -> io::Result<Vec<String>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(directory_path(&self.dir))? {
            let name = entry?.file_name();
            if let Some(id) = name
                .to_str()
                .and_then(|name| name.strip_suffix(".json"))
                .filter(|name| guard_id(name))
            {
                ids.push(id.to_owned());
            }
        }
        ids.sort_unstable_by(|a, b| b.cmp(a));
        Ok(ids)
    }

    pub(super) fn records(&self) -> io::Result<Vec<Finding>> {
        self.ids()?.iter().map(|id| self.read(id)).collect()
    }

    pub(super) fn list(
        &self,
        user: &str,
        before: Option<&str>,
        quarantined: bool,
    ) -> io::Result<Value> {
        let ids = self.ids()?;
        let mut page = ids
            .iter()
            .filter(|id| before.is_none_or(|before| id.as_str() < before));
        let mut items = Vec::new();
        let mut last = None;
        let budget = if quarantined {
            PAGE_SIZE * 4
        } else {
            PAGE_SIZE
        };
        for id in page.by_ref().take(budget) {
            last = Some(id);
            match self.read(id) {
                Ok(finding) if !quarantined || finding.status == Status::Quarantined => {
                    items.push(finding.view(user));
                    if items.len() == PAGE_SIZE {
                        break;
                    }
                }
                Ok(_) => (),
                // Retention may remove an entry after this page snapshots IDs.
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        let next_before = page.next().and(last);
        let exceptions: Vec<Value> = if before.is_none() {
            self.exceptions()?.into_iter().map(|allow| match allow.entry {
                Exception::Hash(hash) => json!({"id": allow.id, "kind": "hash", "value": hash}),
                Exception::Path(path) => json!({"id": allow.id, "kind": "path", "value": files::display_path(user, &path)}),
            }).collect()
        } else {
            Vec::new()
        };
        Ok(json!({
            "items": items,
            "next_before": next_before,
            "allow_list": exceptions,
        }))
    }

    pub(super) fn exceptions(&self) -> io::Result<Vec<Allow>> {
        match self.read_json(&self.path.join("allow-list.json")) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            result => result,
        }
    }

    pub(super) fn allow(&self, finding: &Finding, kind: GuardListKind) -> io::Result<()> {
        let mut exceptions = self.exceptions()?;
        let entry = match kind {
            GuardListKind::Hash => Exception::Hash(finding.sha256.clone()),
            GuardListKind::Path => Exception::Path(finding.relative.clone()),
        };
        if exceptions.iter().any(|allow| match (&allow.entry, &entry) {
            (Exception::Hash(a), Exception::Hash(b)) => a == b,
            (Exception::Path(a), Exception::Path(b)) => a == b,
            _ => false,
        }) {
            return Ok(());
        }
        if exceptions.len() >= MAX_ALLOW {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Guard allow-list is full",
            ));
        }
        exceptions.push(Allow {
            id: new_id()?,
            entry,
        });
        self.write_json(&self.path.join("allow-list.json"), &exceptions)
    }

    pub(super) fn unallow(&self, id: &str) -> io::Result<()> {
        let mut exceptions = self.exceptions()?;
        let count = exceptions.len();
        exceptions.retain(|allow| allow.id != id);
        if count != exceptions.len() {
            self.write_json(&self.path.join("allow-list.json"), &exceptions)?;
        }
        Ok(())
    }

    pub(super) fn make_room(
        &self,
        home: &File,
        records: &mut Vec<Finding>,
        stale: &mut Option<HashSet<String>>,
        capture_size: Option<u64>,
    ) -> io::Result<bool> {
        let space = fstatvfs(&self.dir)?;
        if space
            .blocks_available()
            .saturating_mul(space.fragment_size())
            <= MIN_AVAILABLE_BYTES
        {
            return Ok(false);
        }
        if records.len() < MAX_RECORDS {
            return Ok(true);
        }
        // Only displace active findings when there is room for the payload.
        let for_capture = match capture_size {
            Some(size) => self.can_capture(records, size)?,
            None => false,
        };
        let stale = stale.get_or_insert_with(|| {
            records
                .iter()
                .filter(|record| {
                    record.status == Status::Detected
                        && files::is_stale(home, record.relative_path(), record.file)
                })
                .map(|record| record.id.clone())
                .collect()
        });
        let Some(oldest) = records
            .iter()
            .enumerate()
            .filter_map(|(index, record)| {
                let priority = match record.status {
                    Status::Deleted | Status::Restored | Status::Recovered | Status::Expiring => 0,
                    Status::Detected if stale.contains(&record.id) => 0,
                    Status::Detected if for_capture => {
                        if record
                            .detections
                            .iter()
                            .all(|detection| detection.detect_only)
                        {
                            1
                        } else {
                            2
                        }
                    }
                    _ => return None,
                };
                Some((priority, record.changed_at, &record.id, index))
            })
            .min()
            .map(|(_, _, _, index)| index)
        else {
            return Ok(false);
        };
        self.remove_expired(&mut records[oldest])?;
        stale.remove(&records[oldest].id);
        records.remove(oldest);
        Ok(records.len() < MAX_RECORDS)
    }

    pub(super) fn can_capture(&self, records: &[Finding], size: u64) -> io::Result<bool> {
        let used: u64 = records
            .iter()
            .filter(|record| {
                matches!(
                    record.status,
                    Status::Capturing
                        | Status::Quarantined
                        | Status::Restoring
                        | Status::Conflict
                        | Status::Returning
                        | Status::Expiring
                )
            })
            .map(|record| record.file.size)
            .sum();
        let space = fstatvfs(&self.dir)?;
        Ok(used + size <= MAX_PAYLOAD_BYTES
            && space
                .blocks_available()
                .saturating_mul(space.fragment_size())
                > MIN_AVAILABLE_BYTES + size)
    }

    fn remove(&self, id: &str, extension: &str) -> io::Result<()> {
        match self.fs.remove_file(&self.record_path(id, extension)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    pub(super) fn delete(&self, finding: &mut Finding) -> io::Result<()> {
        if finding.status == Status::Deleted {
            // An earlier attempt may have committed the decision before cleanup.
            return self.remove(&finding.id, "payload");
        }
        if finding.status != Status::Quarantined {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Only quarantined files can be deleted.",
            ));
        }
        self.transition(finding, Status::Deleted)?;
        self.remove(&finding.id, "payload")
    }

    pub(super) fn expire(&self, finding: &mut Finding, cutoff: u64) -> io::Result<bool> {
        if finding.status != Status::Expiring
            && (finding.changed_at > cutoff
                || matches!(
                    finding.status,
                    Status::Capturing | Status::Restoring | Status::Conflict | Status::Returning
                ))
        {
            return Ok(false);
        }
        self.remove_expired(finding)?;
        Ok(true)
    }

    fn remove_expired(&self, finding: &mut Finding) -> io::Result<()> {
        if finding.status != Status::Expiring {
            self.transition(finding, Status::Expiring)?;
        }
        self.remove(&finding.id, "captured")?;
        self.remove(&finding.id, "payload")?;
        self.remove(&finding.id, "restore")?;
        self.remove(&finding.id, "json")
    }

    fn transition(&self, finding: &mut Finding, status: Status) -> io::Result<()> {
        let previous = (finding.status, finding.changed_at);
        finding.status = status;
        finding.changed_at = now();
        if let Err(error) = self.save(finding) {
            (finding.status, finding.changed_at) = previous;
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn capture(
        &self,
        home: &File,
        finding: &mut Finding,
        bytes: &[u8],
        automatic: bool,
        deadline: Instant,
    ) -> io::Result<()> {
        files::check_deadline(deadline)?;
        let (parent, name) = files::parent(home, finding.relative_path())?;
        files::ensure_writable_parent(&parent, finding.file.uid)?;
        let lease = files::capture_preflight(&parent, &name, finding.file, deadline)?;
        let audit = if automatic {
            let (user, _, _) = self.audit_identity()?;
            let root = AuditQueue::open(self.fs)?;
            if root.read(&finding.id)?.is_some() {
                return Err(io::Error::other("Guard quarantine audit ID already exists"));
            }
            Some(root.reserve(user)?)
        } else {
            None
        };
        finding.source_parent = Some(files::identity(&parent)?);
        self.fs.write_atomic(
            self.record_path(&finding.id, "payload"),
            bytes,
            0o600,
            agent_owner(),
        )?;
        finding.acl_verified = false;
        // Conflict is a rollback decision understood by the previous release.
        // Automatic capture overrides it only after the audit record is durable.
        self.transition(
            finding,
            if automatic {
                Status::Conflict
            } else {
                Status::Capturing
            },
        )?;
        let captured = format!("{}.captured", finding.id);
        let moved = lease.check().and_then(|()| {
            files::check_deadline(deadline)?;
            Ok(renameat_with(
                &parent,
                name.as_os_str(),
                &self.dir,
                captured.as_str(),
                RenameFlags::NOREPLACE,
            )?)
        });
        parent.sync_all()?;
        self.dir.sync_all()?;
        if let Err(error) = self.recover_capture(
            finding,
            Some((&parent, &name)),
            Some(&lease),
            audit.as_ref(),
            deadline,
        ) {
            if finding.status == Status::Conflict
                && let Some(audit) = &audit
                && matches!(audit.read(&finding.id), Ok(None))
            {
                self.rollback_capture(finding, Some((&parent, &name)))?;
            }
            return Err(error);
        }
        moved?;
        if finding.status != Status::Quarantined {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "The file changed during quarantine.",
            ));
        }
        Ok(())
    }

    fn recover_capture(
        &self,
        finding: &mut Finding,
        source: Option<(&File, &OsStr)>,
        lease: Option<&files::CaptureLease>,
        audit: Option<&AuditQueue<'_>>,
        deadline: Instant,
    ) -> io::Result<()> {
        let captured = format!("{}.captured", finding.id);
        match fstatat(&self.dir, captured.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Err(Errno::ENOENT) => {
                self.remove(&finding.id, "payload")?;
                return self.transition(finding, Status::Detected);
            }
            Err(error) => return Err(error.into()),
            Ok(_) => (),
        }

        if let (Some((parent, _)), Some(lease)) = (source, lease) {
            let verified = files::capture_snapshot(
                &self.dir,
                OsStr::new(&captured),
                finding.file.uid,
                deadline,
            )
            .is_ok_and(|(file, bytes)| {
                file.matches_after_rename(finding.file) && files::sha256(&bytes) == finding.sha256
            });
            if verified {
                parent.sync_all()?;
                self.dir.sync_all()?;
                if lease.check().is_ok() && files::check_deadline(deadline).is_ok() {
                    if let Some(audit) = audit {
                        audit.record(self, finding)?;
                    }
                    return self.finish_capture(finding);
                }
            }
        }
        // Persist the rollback decision before touching either directory entry.
        // A later retry must return this inode even if it then passes verification.
        self.transition(finding, Status::Conflict)?;
        self.rollback_capture(finding, source)
    }

    fn finish_capture(&self, finding: &mut Finding) -> io::Result<()> {
        // Publish the decision before discarding the original inode.
        finding.acl_verified = true;
        self.transition(finding, Status::Quarantined)?;
        self.remove(&finding.id, "captured")
    }

    fn rollback_capture(
        &self,
        finding: &mut Finding,
        source: Option<(&File, &OsStr)>,
    ) -> io::Result<()> {
        let Some((parent, name)) = source else {
            return Ok(());
        };
        let captured = format!("{}.captured", finding.id);
        match renameat_with(
            &self.dir,
            captured.as_str(),
            parent,
            name,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => (),
            Err(rustix::io::Errno::NOENT) => {
                match fstatat(&self.dir, captured.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                    // The destination directory may have been removed.
                    Ok(_) => return Ok(()),
                    Err(Errno::ENOENT) => (),
                    Err(error) => return Err(error.into()),
                }
            }
            Err(rustix::io::Errno::EXIST) => return Ok(()),
            Err(error) => {
                tracing::warn!(finding = %finding.id, %error, "Guard could not return the displaced entry to its original path");
                return Ok(());
            }
        }
        parent.sync_all()?;
        self.dir.sync_all()?;
        self.transition(finding, Status::Recovered)?;
        self.remove(&finding.id, "payload")
    }

    pub(super) fn recover_displaced(
        &self,
        home: &File,
        owner: Owner,
        finding: &mut Finding,
        deadline: Instant,
    ) -> io::Result<()> {
        if matches!(finding.status, Status::Capturing | Status::Conflict) {
            self.recover(home, finding, deadline)?;
        }
        if finding.status == Status::Conflict {
            let captured = format!("{}.captured", finding.id);
            fstatat(&self.dir, captured.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW)?;
            finding.recovery_id = Some(new_id()?);
            self.transition(finding, Status::Returning)?;
        }
        if finding.status == Status::Returning {
            self.return_under_home(home, owner, finding)?;
        }
        if finding.status != Status::Recovered {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "This finding has no displaced entry to recover.",
            ));
        }
        self.remove(&finding.id, "payload")
    }

    fn return_under_home(
        &self,
        home: &File,
        owner: Owner,
        finding: &mut Finding,
    ) -> io::Result<()> {
        let destination = recovery_directory(finding.recovery_id.as_deref().ok_or_else(|| {
            io::Error::other("Guard recovery directory is missing from the journal")
        })?);
        let captured = format!("{}.captured", finding.id);
        let stage = format!("{}.return", finding.id);
        let has_captured = match fstatat(&self.dir, captured.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW)
        {
            Ok(_) => true,
            Err(Errno::ENOENT) => false,
            Err(error) => return Err(error.into()),
        };
        if has_captured {
            match mkdirat(&self.dir, stage.as_str(), Mode::S_IRWXU) {
                Ok(()) | Err(Errno::EEXIST) => (),
                Err(error) => return Err(error.into()),
            }
            self.dir.sync_all()?;
        }
        let directory: Option<File> = match openat(
            &self.dir,
            stage.as_str(),
            OFlag::O_DIRECTORY | OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(dir) => Some(dir.into()),
            Err(Errno::ENOENT) if !has_captured => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(directory) = directory {
            // Stage the inode inside the private store, then publish its whole
            // 0700 directory. A displaced symlink or directory is never opened.
            if has_captured {
                renameat_with(
                    &self.dir,
                    captured.as_str(),
                    &directory,
                    "entry",
                    RenameFlags::NOREPLACE,
                )?;
            }
            fstatat(&directory, "entry", AtFlags::AT_SYMLINK_NOFOLLOW)?;
            fchown(
                &directory,
                Some(Uid::from_raw(owner.uid)),
                Some(Gid::from_raw(owner.gid)),
            )?;
            fchmod(&directory, Mode::S_IRWXU)?;
            directory.sync_all()?;
            self.dir.sync_all()?;
            match renameat_with(
                &self.dir,
                stage.as_str(),
                home,
                destination.as_str(),
                RenameFlags::NOREPLACE,
            ) {
                Ok(()) => (),
                Err(rustix::io::Errno::EXIST) => {
                    finding.recovery_id = Some(new_id()?);
                    self.save(finding)?;
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "The Guard recovery location was occupied. Retry recovery.",
                    ));
                }
                Err(error) => return Err(error.into()),
            }
        }
        // If both private names are gone, a prior publish moved the directory.
        home.sync_all()?;
        self.dir.sync_all()?;
        self.transition(finding, Status::Recovered)?;
        self.remove(&finding.id, "payload")
    }

    pub(super) fn recover(
        &self,
        home: &File,
        finding: &mut Finding,
        deadline: Instant,
    ) -> io::Result<()> {
        match finding.status {
            Status::Capturing | Status::Conflict => {
                let source =
                    files::parent(home, finding.relative_path())
                        .ok()
                        .filter(|(parent, _)| {
                            files::identity(parent)
                                .ok()
                                .is_some_and(|identity| Some(identity) == finding.source_parent)
                        });
                let source = source
                    .as_ref()
                    .map(|(parent, name)| (parent, name.as_os_str()));
                if finding.status == Status::Capturing {
                    let captured = format!("{}.captured", finding.id);
                    let name = OsStr::new(&captured);
                    let lease = files::fingerprint(&self.dir, name)
                        .ok()
                        .filter(|file| file.matches_after_rename(finding.file))
                        .and_then(|file| {
                            files::capture_preflight(&self.dir, name, file, deadline).ok()
                        });
                    self.recover_capture(finding, source, lease.as_ref(), None, deadline)
                } else {
                    let audit = AuditQueue::open(self.fs)?;
                    let (user, _, _) = self.audit_identity()?;
                    if let Some((queue, event)) = audit.receipt(&finding.id, Some(user))?
                        && event.scope() == self.path
                    {
                        queue.store.dir.sync_all()?;
                        return self.finish_capture(finding);
                    }
                    self.rollback_capture(finding, source)
                }
            }
            Status::Recovered | Status::Restored => self.remove(&finding.id, "payload"),
            Status::Quarantined | Status::Deleted => {
                if finding.acl_verified || finding.status == Status::Deleted {
                    self.remove(&finding.id, "captured")?;
                }
                self.remove(&finding.id, "restore")?;
                if finding.status == Status::Deleted {
                    self.remove(&finding.id, "payload")?;
                }
                Ok(())
            }
            Status::Restoring => {
                let name = format!("{}.restore", finding.id);
                let status = match fstatat(&self.dir, name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                    Ok(_) => Status::Quarantined,
                    Err(Errno::ENOENT) => {
                        let (parent, _) = files::parent(home, finding.relative_path())?;
                        if Some(files::identity(&parent)?) != finding.source_parent {
                            return Err(io::Error::other(
                                "Guard cannot verify the restore destination directory",
                            ));
                        }
                        parent.sync_all()?;
                        self.dir.sync_all()?;
                        Status::Restored
                    }
                    Err(error) => return Err(error.into()),
                };
                // Commit the interrupted decision before clearing its evidence.
                self.transition(finding, status)?;
                if status == Status::Restored {
                    self.remove(&finding.id, "payload")
                } else {
                    self.remove(&finding.id, "restore")
                }
            }
            _ => Ok(()),
        }
    }

    pub(super) fn read_payload(&self, finding: &Finding) -> io::Result<Vec<u8>> {
        let file = self
            .fs
            .open_trusted_file(&self.record_path(&finding.id, "payload"), 0o7177)?;
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != finding.file.size || files::sha256(&bytes) != finding.sha256 {
            return Err(io::Error::other(
                "Guard quarantine payload failed integrity verification",
            ));
        }
        Ok(bytes)
    }

    pub(super) fn verify_restorable(&self, finding: &Finding) -> io::Result<()> {
        if !finding.acl_verified {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Guard has no verified access permissions for this older quarantine.",
            ));
        }
        Ok(())
    }

    pub(super) fn restore(
        &self,
        home: &File,
        finding: &mut Finding,
        bytes: &[u8],
    ) -> io::Result<()> {
        self.verify_restorable(finding)?;
        let (parent, name) = files::parent(home, finding.relative_path())?;
        files::ensure_writable_parent(&parent, finding.file.uid)?;
        finding.source_parent = Some(files::identity(&parent)?);
        let staged = format!("{}.restore", finding.id);
        self.remove(&finding.id, "restore")?;
        self.fs.write_atomic_before_rename(
            &self.record_path(&finding.id, "restore"),
            bytes,
            finding.file.mode & 0o777,
            Owner {
                uid: finding.file.uid,
                gid: finding.file.gid,
            },
            files::require_no_access_acl,
        )?;
        self.transition(finding, Status::Restoring)?;
        if let Err(error) = renameat_with(
            &self.dir,
            staged.as_str(),
            &parent,
            name.as_os_str(),
            RenameFlags::NOREPLACE,
        ) {
            self.transition(finding, Status::Quarantined)?;
            self.remove(&finding.id, "restore")?;
            return Err(error.into());
        }
        parent.sync_all()?;
        self.dir.sync_all()?;
        self.transition(finding, Status::Restored)?;
        self.remove(&finding.id, "payload")
    }
}
