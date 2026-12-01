use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

use nix::{
    errno::Errno,
    fcntl::{FcntlArg, fcntl},
    libc,
    sys::signal::kill,
    unistd::{Pid, geteuid},
};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::{fs_error, identity, numeric_field, open_local_db, owned_entry};
use crate::fs_root::{FsRoot, Owner};

pub(super) const PATHS: [&str; 6] = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/subuid",
    "/etc/subgid",
];

pub(super) fn is_subordinate(path: &str) -> bool {
    matches!(path, "/etc/subuid" | "/etc/subgid")
}

fn optional(path: &str) -> bool {
    path == "/etc/gshadow" || is_subordinate(path)
}

pub(super) fn open(fs: &FsRoot, path: &str) -> io::Result<Option<File>> {
    match open_local_db(fs, path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if optional(path) && error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    position: usize,
    bytes: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Membership {
    group: Vec<u8>,
    gid: u32,
    field: usize,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entries {
    rows: Vec<Row>,
    memberships: Vec<Membership>,
}

#[derive(Deserialize, Serialize)]
#[serde(transparent)]
pub(super) struct Snapshot([Entries; PATHS.len()]);

impl Snapshot {
    pub(super) fn set_shadow_expiry(&mut self, expiry: Option<i64>) -> io::Result<()> {
        for row in &mut self.0[1].rows {
            replace_expiry(&mut row.bytes, expiry)?;
        }
        Ok(())
    }

    // The caller holds the Unix database locks through capture, journal
    // publication and removal.
    pub(super) fn capture(fs: &FsRoot, user: &str, owner: Owner) -> io::Result<Self> {
        let groups = Database::read(fs, "/etc/group")?;
        let mut snapshot = Self(Default::default());
        for (path, entries) in PATHS.into_iter().zip(&mut snapshot.0) {
            let db = Database::read(fs, path)?;
            for (position, row) in db.lines().enumerate() {
                let name = field(row, 0).unwrap_or_default();
                if owns_row(path, row, user, Some(owner.uid)) {
                    entries.rows.push(Row {
                        position,
                        bytes: row.to_vec(),
                    });
                    continue;
                }
                for &index in membership_fields(path) {
                    if has_member(row, index, user) {
                        entries.memberships.push(Membership {
                            group: name.to_vec(),
                            gid: group_id(&groups, name)?,
                            field: index,
                        });
                    }
                }
            }
        }
        Ok(snapshot)
    }

    pub(super) fn reserve_subordinate(&self, fs: &FsRoot, deadline: Instant) -> io::Result<()> {
        for (path, entries) in PATHS.into_iter().zip(&self.0) {
            if is_subordinate(path) {
                identity::reserve_subordinate(
                    fs,
                    path,
                    entries.rows.iter().map(|row| subordinate_range(&row.bytes)),
                    deadline,
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn validate(&self, user: &str, uid: u32) -> io::Result<()> {
        for (path, entries) in PATHS.into_iter().zip(&self.0) {
            if entries.rows.iter().any(|row| {
                row.bytes.contains(&b'\n') || !owns_row(path, &row.bytes, user, Some(uid))
            }) || entries.memberships.iter().any(|membership| {
                membership.group.is_empty()
                    || membership
                        .group
                        .iter()
                        .any(|byte| matches!(byte, b':' | b'\n'))
                    || !membership_fields(path).contains(&membership.field)
            }) {
                return Err(io::Error::other(
                    "invalid account database rollback records",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn rollback_notice(&self, user: &str) -> Option<String> {
        let mut groups: Vec<_> = self
            .0
            .iter()
            .flat_map(|entries| &entries.memberships)
            .map(|membership| {
                format!(
                    "{} (gid {})",
                    String::from_utf8_lossy(&membership.group),
                    membership.gid
                )
            })
            .collect();
        groups.sort();
        groups.dedup();
        let mut notices = Vec::new();
        if !groups.is_empty() {
            notices.push(format!("supplementary memberships for {user} were not restored: {}; an administrator must re-add them deliberately", groups.join(", ")));
        }
        let grants: Vec<_> = PATHS
            .into_iter()
            .zip(&self.0)
            .filter(|(path, entries)| is_subordinate(path) && !entries.rows.is_empty())
            .map(|(path, _)| path)
            .collect();
        if !grants.is_empty() {
            notices.push(format!(
                "subordinate grants for {user} from {} were not re-granted by rollback",
                grants.join(", ")
            ));
        }
        (!notices.is_empty()).then(|| notices.join("; "))
    }

    pub(super) fn restore(
        &self,
        fs: &FsRoot,
        user: &str,
        owner: Owner,
    ) -> Vec<(&'static str, io::Error)> {
        PATHS
            .into_iter()
            .zip(&self.0)
            .filter_map(|(path, entries)| {
                restore_entries(fs, path, user, owner, entries)
                    .err()
                    .map(|error| (path, error))
            })
            .collect()
    }
}

pub(super) fn verify_owner(fs: &FsRoot, user: &str, owner: Owner) -> io::Result<()> {
    let checked = (|| {
        let entry = super::passwd_entry(fs, user)?;
        if let Some(actual) = owned_entry(entry, &format!("/home/{user}"))?
            && actual != owner
        {
            return Err(super::conflict(
                "managed account identity changed during deletion",
            ));
        }
        identity::verify_partial_owner(fs, user, owner)
    })();
    checked.map_err(|error| io::Error::other(error.message))
}

pub(super) fn verify_removable(fs: &FsRoot, user: &str, owner: Owner) -> io::Result<()> {
    verify_owner(fs, user, owner)?;
    for path in ["/etc/group", "/etc/gshadow"] {
        let db = Database::read(fs, path)?;
        for row in db.lines().filter(|row| owns_row(path, row, user, None)) {
            if membership_fields(path)
                .iter()
                .filter_map(|&index| field(row, index))
                .flat_map(|list| list.split(|&byte| byte == b','))
                .any(|member| !member.is_empty() && member != user.as_bytes())
            {
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    "account's private group has other members or administrators",
                ));
            }
        }
    }
    Ok(())
}

fn restore_entries(
    fs: &FsRoot,
    path: &str,
    user: &str,
    owner: Owner,
    entries: &Entries,
) -> io::Result<()> {
    // Identity recovery may recreate only the login and its primary group.
    // Never grant supplementary memberships or subordinate delegations from a
    // stale snapshot. Strip surviving target memberships too, including group
    // administration in gshadow, while preserving other users' current records.
    if is_subordinate(path) {
        return Ok(());
    }
    if entries.rows.is_empty() && membership_fields(path).is_empty() {
        return Ok(());
    }
    let db = Database::read(fs, path)?;
    let mut rows: Vec<_> = db.lines().map(ToOwned::to_owned).collect();
    for row in &entries.rows {
        if rows
            .iter()
            .any(|existing| owns_row(path, existing, user, Some(owner.uid)))
        {
            // Preserve changes to an account record that shadow-utils left in place.
            continue;
        }
        let position = rows
            .iter()
            .position(|row| matches!(row.first(), Some(b'+' | b'-')))
            .unwrap_or(rows.len())
            .min(row.position);
        let mut bytes = row.bytes.clone();
        if !membership_fields(path).is_empty() {
            let mut fields: Vec<_> = bytes
                .split(|&byte| byte == b':')
                .map(ToOwned::to_owned)
                .collect();
            for &index in membership_fields(path) {
                if let Some(members) = fields.get_mut(index) {
                    members.clear();
                }
            }
            bytes = fields.join(&b':');
        }
        rows.insert(position, bytes);
    }
    for row in &mut rows {
        *row = remove_memberships(path, row, user);
    }
    db.write(fs, path, &rows)
}

pub(super) fn reserve_current_subordinate(
    fs: &FsRoot,
    user: &str,
    owner: Owner,
    _locks: &Locks,
    deadline: Instant,
) -> io::Result<()> {
    for path in ["/etc/subuid", "/etc/subgid"] {
        Database::read(fs, path)?.reserve_subordinate(fs, path, user, owner, deadline)?;
    }
    Ok(())
}

// The caller retires the matching grants under these same locks before the
// first live change. Using userdel here would reopen the reservation window.
pub(super) fn remove_records(
    fs: &FsRoot,
    user: &str,
    owner: Owner,
    _locks: &Locks,
    deadline: Instant,
) -> io::Result<()> {
    for path in PATHS {
        let db = Database::read(fs, path)?;
        let rows: Vec<_> = db
            .lines()
            .filter(|row| !owns_row(path, row, user, Some(owner.uid)))
            .map(|row| remove_memberships(path, row, user))
            .collect();
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "account cleanup deadline expired",
            ));
        }
        db.write(fs, path, &rows)?;
        #[cfg(test)]
        fs.after_account_database_write(path)?;
    }
    Ok(())
}

pub(super) fn removal_complete(fs: &FsRoot, user: &str, uid: Option<u32>) -> io::Result<bool> {
    let _locks = Locks::acquire(fs)?;
    for path in PATHS {
        if let Some(mut file) = open(fs, path)? {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            if lines(&bytes).any(|row| {
                owns_row(path, row, user, uid)
                    || membership_fields(path)
                        .iter()
                        .any(|&index| has_member(row, index, user))
            }) {
                return Ok(false);
            }
            file.sync_all()?;
        }
    }
    fs.trusted_directory(Path::new("/etc"))?.sync_all()?;
    Ok(true)
}

pub(super) fn subordinate_ranges(
    fs: &FsRoot,
    path: &str,
) -> io::Result<Vec<std::ops::RangeInclusive<u32>>> {
    Database::read(fs, path)?
        .lines()
        .filter(|row| !ignore_line(row))
        .map(subordinate_range)
        .collect()
}

fn ignore_line(row: &[u8]) -> bool {
    row.is_empty() || row.starts_with(b"#")
}

fn subordinate_range(row: &[u8]) -> io::Result<std::ops::RangeInclusive<u32>> {
    let invalid = || io::Error::other("invalid subordinate ID range");
    let fields: Vec<_> = row.split(|&byte| byte == b':').collect();
    let [name, start, count] = fields.as_slice() else {
        return Err(invalid());
    };
    if name.is_empty() {
        return Err(invalid());
    }
    let start = numeric_field(start).ok_or_else(invalid)?;
    let count = numeric_field(count).ok_or_else(invalid)?;
    let end = count
        .checked_sub(1)
        .and_then(|offset| start.checked_add(offset))
        .ok_or_else(invalid)?;
    Ok(start..=end)
}

fn owns_row(path: &str, row: &[u8], user: &str, uid: Option<u32>) -> bool {
    field(row, 0).is_some_and(|name| {
        name == user.as_bytes()
            || (is_subordinate(path) && uid.is_some() && numeric_field(name) == uid)
    })
}

fn membership_fields(path: &str) -> &'static [usize] {
    match path {
        "/etc/group" => &[3],
        "/etc/gshadow" => &[2, 3],
        _ => &[],
    }
}

fn field(row: &[u8], index: usize) -> Option<&[u8]> {
    row.split(|&byte| byte == b':').nth(index)
}

fn has_member(row: &[u8], index: usize, user: &str) -> bool {
    field(row, index).is_some_and(|list| {
        list.split(|&byte| byte == b',')
            .any(|member| member == user.as_bytes())
    })
}

fn group_id(db: &Database, name: &[u8]) -> io::Result<u32> {
    let mut rows = db.lines().filter(|row| field(row, 0) == Some(name));
    let gid = rows
        .next()
        .and_then(|row| field(row, 2))
        .and_then(numeric_field);
    if let Some(gid) = gid
        && rows.next().is_none()
    {
        return Ok(gid);
    }
    Err(io::Error::other(
        "missing, invalid or duplicate supplementary group",
    ))
}

fn remove_memberships(path: &str, row: &[u8], user: &str) -> Vec<u8> {
    let mut fields: Vec<_> = row
        .split(|&byte| byte == b':')
        .map(ToOwned::to_owned)
        .collect();
    for &index in membership_fields(path) {
        if let Some(list) = fields.get_mut(index) {
            *list = list
                .split(|&byte| byte == b',')
                .filter(|member| *member != user.as_bytes())
                .collect::<Vec<_>>()
                .join(&b',');
        }
    }
    fields.join(&b':')
}

fn lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes
        .split_inclusive(|&byte| byte == b'\n')
        .map(|line| line.strip_suffix(b"\n").unwrap_or(line))
}

struct Database {
    bytes: Vec<u8>,
    metadata: Option<fs::Metadata>,
}

impl Database {
    fn read(fs: &FsRoot, path: &str) -> io::Result<Self> {
        let mut bytes = Vec::new();
        let metadata = if let Some(mut file) = open(fs, path)? {
            file.read_to_end(&mut bytes)?;
            Some(file.metadata()?)
        } else {
            None
        };
        Ok(Self { bytes, metadata })
    }

    fn lines(&self) -> impl Iterator<Item = &[u8]> {
        lines(&self.bytes)
    }

    fn reserve_subordinate(
        &self,
        fs: &FsRoot,
        path: &str,
        user: &str,
        owner: Owner,
        deadline: Instant,
    ) -> io::Result<()> {
        identity::reserve_subordinate(
            fs,
            path,
            self.lines()
                .filter(|row| owns_row(path, row, user, Some(owner.uid)))
                .map(subordinate_range),
            deadline,
        )
    }

    fn write(&self, fs: &FsRoot, path: &str, rows: &[Vec<u8>]) -> io::Result<()> {
        self.write_before_rename(fs, path, rows, |_| Ok(()))
    }

    fn write_before_rename(
        &self,
        fs: &FsRoot,
        path: &str,
        rows: &[Vec<u8>],
        before_rename: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut bytes = rows.join(&b'\n');
        if !rows.is_empty() && (self.bytes.ends_with(b"\n") || self.bytes.is_empty()) {
            bytes.push(b'\n');
        }
        if bytes == self.bytes {
            // A prior write may have renamed the file before its directory
            // sync failed. Make the existing result durable on replay.
            return fs.trusted_directory(Path::new("/etc"))?.sync_all();
        }
        let metadata = self
            .metadata
            .as_ref()
            .ok_or_else(|| io::Error::other("account database disappeared during rollback"))?;
        fs.write_atomic_before_rename(
            Path::new(path),
            &bytes,
            metadata.mode() & 0o7777,
            Owner {
                uid: metadata.uid(),
                gid: metadata.gid(),
            },
            before_rename,
        )
    }
}

// Shadow-utils takes libc's POSIX password lock and then the individual PID
// hard-link locks. Prefix mode still takes the individual locks.
pub(crate) struct Locks {
    paths: Vec<PathBuf>,
    _global: File,
    _directory: File,
}

impl Locks {
    pub(super) fn acquire(fs: &FsRoot) -> io::Result<Self> {
        let directory = fs.trusted_directory(Path::new("/etc"))?;
        let etc = Path::new("/proc/self/fd").join(directory.as_raw_fd().to_string());
        let global = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(etc.join(".pwd.lock"))?;
        let metadata = global.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err(io::Error::other("untrusted Unix password lock"));
        }
        fcntl(
            &global,
            FcntlArg::F_SETLK(&libc::flock {
                l_type: libc::F_WRLCK as _,
                l_whence: libc::SEEK_SET as _,
                l_start: 0,
                l_len: 0,
                l_pid: 0,
            }),
        )?;
        let mut locks = Self {
            paths: Vec::new(),
            _global: global,
            _directory: directory,
        };
        for path in PATHS {
            let mut pid_file = tempfile::NamedTempFile::new_in(&etc)?;
            write!(pid_file, "{}\0", std::process::id())?;
            pid_file.as_file().sync_data()?;
            let mut name = OsString::from(&path["/etc/".len()..]);
            name.push(".lock");
            let lock = etc.join(name);
            if let Err(error) = fs::hard_link(pid_file.path(), &lock) {
                if error.kind() != io::ErrorKind::AlreadyExists || !remove_stale_lock(&lock)? {
                    return Err(error);
                }
                fs::hard_link(pid_file.path(), &lock)?;
            }
            locks.paths.push(lock);
        }
        Ok(locks)
    }
}

impl Drop for Locks {
    fn drop(&mut self) {
        for path in self.paths.iter().rev() {
            if let Err(error) = fs::remove_file(path) {
                tracing::error!(%error, lock = %path.display(), "failed to release Unix database lock");
            }
        }
    }
}

fn remove_stale_lock(path: &Path) -> io::Result<bool> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::other("untrusted Unix database lock"));
    }
    let mut bytes = Vec::new();
    file.take(32).read_to_end(&mut bytes)?;
    let pid = bytes
        .strip_suffix(b"\0")
        .and_then(numeric_field)
        .and_then(|pid| i32::try_from(pid).ok());
    if let Some(pid @ 1..) = pid
        && kill(Pid::from_raw(pid), None) == Err(Errno::ESRCH)
    {
        let current = fs::symlink_metadata(path)?;
        if (metadata.dev(), metadata.ino()) == (current.dev(), current.ino()) {
            fs::remove_file(path)?;
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn check_removal(
    fs: &FsRoot,
    user: &str,
    uid: Option<u32>,
) -> Result<(), lpanel_proto::ResponseError> {
    if removal_complete(fs, user, uid).map_err(fs_error)? {
        Ok(())
    } else {
        Err(super::conflict("local account cleanup is incomplete"))
    }
}

// The caller holds the Unix account database locks across the comparison,
// replacement and recording of the result.
pub(super) fn write_expiry(
    fs: &FsRoot,
    path: &str,
    user: &str,
    expiry: Option<i64>,
    before_rename: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let db = Database::read(fs, path)?;
    let mut rows: Vec<_> = db.lines().map(ToOwned::to_owned).collect();
    let row = rows
        .iter_mut()
        .find(|row| field(row, 0) == Some(user.as_bytes()))
        .ok_or_else(|| io::Error::other("local shadow entry disappeared"))?;
    replace_expiry(row, expiry)?;
    db.write_before_rename(fs, path, &rows, before_rename)
}

fn replace_expiry(row: &mut Vec<u8>, expiry: Option<i64>) -> io::Result<()> {
    let mut fields: Vec<_> = row.split(|&byte| byte == b':').collect();
    let expiry = expiry.map_or_else(String::new, |day| day.to_string());
    let field = fields
        .get_mut(7)
        .ok_or_else(|| io::Error::other("invalid local shadow expiry"))?;
    *field = expiry.as_bytes();
    *row = fields.join(&b':');
    Ok(())
}

pub(super) fn sync(fs: &FsRoot, path: &str) -> io::Result<()> {
    open_local_db(fs, path)?.sync_all()?;
    fs.trusted_directory(Path::new("/etc"))?.sync_all()
}
