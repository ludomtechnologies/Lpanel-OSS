use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

use rustix::fs::{AtFlags, Mode, OFlags, fchown, mkdirat, openat, unlinkat};
use rustix::io::Errno;

use nix::sys::statvfs::fstatvfs;

use crate::fs_root::{FsRoot, directory_path};

pub(crate) const AUDIT_DIR: &str = "/run/lpanel-waf/sites";
pub(crate) const EVENTS: &str = "events";
const PRIVATE: Mode = Mode::RWXU;
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const RECORD: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const RETAIN_FILES: usize = 128;
const RETAIN_BYTES: u64 = 2 * 1024 * 1024;
const READ_FILES: usize = 50;
const READ_BYTES: u64 = 1024 * 1024;
const RECORD_BYTES: u64 = 256 * 1024;
const EMPTY_ENTRY_AGE: Duration = Duration::from_secs(2);

pub(super) fn worker_uid(fs: &FsRoot) -> io::Result<u32> {
    let passwd = fs.open_trusted_file(Path::new("/etc/passwd"), 0o022)?;
    for line in BufReader::new(passwd).lines() {
        let line = line?;
        let mut fields = line.split(':');
        if fields.next() == Some("lpanel-nginx")
            && let Some(uid) = fields.nth(1).and_then(|uid| uid.parse().ok())
            && uid != 0
        {
            return Ok(uid);
        }
    }
    Err(io::Error::other("missing dedicated nginx worker UID"))
}

pub(super) fn ensure_parent(fs: &FsRoot) -> io::Result<File> {
    ensure_traversable(fs, Path::new("/run/lpanel-waf"))?;
    ensure_traversable(fs, Path::new(AUDIT_DIR))
}

fn ensure_traversable(fs: &FsRoot, path: &Path) -> io::Result<File> {
    fs.ensure_public_directory(path)?;
    let directory = fs.trusted_directory(path)?;
    if directory.metadata()?.mode() & 0o777 != 0o711 {
        directory.set_permissions(fs::Permissions::from_mode(0o711))?;
    }
    Ok(directory)
}

fn hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

pub(super) fn site_directory_name(name: &OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    bytes.len() == 64 && hex(bytes)
}

pub(super) fn prepare_events(fs: &FsRoot, site: &Path, uid: u32) -> io::Result<()> {
    let mount = fs.trusted_directory(site)?;
    match mkdirat(&mount, EVENTS, PRIVATE) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let events = File::from(openat(&mount, EVENTS, DIRECTORY, Mode::empty())?);
    let metadata = events.metadata()?;
    let device = mount.metadata()?.dev();
    if metadata.dev() == device
        && metadata.uid() == 0
        && metadata.mode() & 0o077 == 0
        && fs::read_dir(directory_path(&events))?.next().is_none()
    {
        // Finish an interrupted mkdir as well as one we just performed.
        fchown(&events, Some(rustix::fs::Uid::from_raw(uid)), None)?;
    }
    check_directory(&events, uid, device)
}

fn check_directory(directory: &File, uid: u32, device: u64) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if metadata.uid() != uid || metadata.dev() != device || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::other("untrusted WAF event directory"));
    }
    Ok(())
}

fn open_events(fs: &FsRoot, path: &Path, parent_device: u64) -> io::Result<Option<File>> {
    let Some(mount) = missing(fs.trusted_directory(path))? else {
        return Ok(None);
    };
    if mount.metadata()?.dev() == parent_device {
        // Storage is still being mounted, or was reclaimed.
        return Ok(None);
    }
    super::verify_audit_mount(&mount, parent_device)?;
    Ok(
        missing(openat(&mount, EVENTS, DIRECTORY, Mode::empty()).map_err(io::Error::from))?
            .map(File::from),
    )
}

fn missing<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

// The only writable directories belong to the dedicated nginx worker. Walk
// its fixed audit layout by descriptor, rejecting symlinks and foreign files.
struct AuditFile {
    directory: Arc<File>,
    name: OsString,
    modified: SystemTime,
    bytes: u64,
    allocated: u64,
}

fn open_record(directory: &File, name: &OsStr, uid: u32, device: u64) -> io::Result<Option<File>> {
    let file = match openat(directory, name, RECORD, Mode::empty()) {
        Ok(file) => File::from(file),
        Err(Errno::NOENT | Errno::LOOP | Errno::NXIO) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let meta = file.metadata()?;
    Ok((meta.is_file()
        && meta.uid() == uid
        && meta.dev() == device
        && meta.nlink() == 1
        && meta.mode() & 0o077 == 0)
        .then_some(file))
}

fn date_prefix(name: &[u8]) -> Option<&[u8]> {
    let date = name.get(..8)?;
    date.iter().all(u8::is_ascii_digit).then_some(date)
}

fn bucket(parent: &File, name: &OsStr, uid: u32, device: u64) -> io::Result<Option<File>> {
    let child = match openat(parent, name, DIRECTORY, Mode::empty()) {
        Ok(file) => File::from(file),
        Err(Errno::NOENT | Errno::LOOP | Errno::NOTDIR) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    check_directory(&child, uid, device)?;
    Ok(Some(child))
}

fn remove_old_bucket(parent: &File, name: &OsStr, child: &File) -> io::Result<()> {
    if child
        .metadata()?
        .modified()?
        .elapsed()
        .is_ok_and(|age| age >= EMPTY_ENTRY_AGE)
    {
        match unlinkat(parent, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT | Errno::NOTEMPTY) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn records(events: &File, uid: u32, clean_empty: bool) -> io::Result<Vec<AuditFile>> {
    let device = events.metadata()?.dev();
    check_directory(events, uid, device)?;
    let mut files = Vec::new();
    for day in fs::read_dir(directory_path(events))? {
        let name = day?.file_name();
        let date = name.as_encoded_bytes();
        if date.len() != 8 || date_prefix(date).is_none() {
            continue;
        }
        let Some(day) = bucket(events, &name, uid, device)? else {
            continue;
        };
        for minute in fs::read_dir(directory_path(&day))? {
            let name = minute?.file_name();
            let prefix = name.as_encoded_bytes();
            if prefix.len() != 13
                || !prefix.starts_with(date)
                || prefix[8] != b'-'
                || !prefix[9..].iter().all(u8::is_ascii_digit)
            {
                continue;
            }
            let Some(minute) = bucket(&day, &name, uid, device)? else {
                continue;
            };
            let directory = Arc::new(minute);
            for entry in fs::read_dir(directory_path(&directory))? {
                let name = entry?.file_name();
                let stamp = name.as_encoded_bytes();
                if stamp.len() != 48
                    || !stamp.starts_with(prefix)
                    || !stamp[13..15].iter().all(u8::is_ascii_digit)
                    || stamp[15] != b'-'
                    || !hex(&stamp[16..])
                {
                    continue;
                }
                if let Some(file) = open_record(&directory, &name, uid, device)? {
                    let meta = file.metadata()?;
                    files.push(AuditFile {
                        directory: directory.clone(),
                        name,
                        modified: meta.modified()?,
                        bytes: meta.len(),
                        allocated: meta.blocks().saturating_mul(512),
                    });
                }
            }
            if clean_empty {
                remove_old_bucket(&day, &name, &directory)?;
            }
        }
        if clean_empty {
            remove_old_bucket(events, &name, &day)?;
        }
    }
    files.sort_unstable_by(|a, b| (b.modified, &b.name).cmp(&(a.modified, &a.name)));
    Ok(files)
}

fn under_pressure(events: &File) -> io::Result<bool> {
    let stats = fstatvfs(events)?;
    let used = stats
        .blocks()
        .saturating_sub(stats.blocks_free())
        .saturating_mul(stats.fragment_size());
    let inodes = stats.files().saturating_sub(stats.files_free());
    Ok(used > RETAIN_BYTES * 3 / 2 || inodes > RETAIN_FILES as u64 * 3 / 2)
}

fn retain(events: &File, uid: u32) -> io::Result<()> {
    let mut count = 0;
    let mut bytes = 0u64;
    let now = SystemTime::now();
    for file in records(events, uid, true)? {
        if file.bytes == 0
            && now.duration_since(file.modified).unwrap_or_default() < EMPTY_ENTRY_AGE
        {
            continue;
        }
        let used = bytes.saturating_add(file.allocated);
        if file.bytes != 0
            && count < RETAIN_FILES
            && used <= RETAIN_BYTES
            && file.bytes <= RECORD_BYTES
        {
            count += 1;
            bytes = used;
        } else {
            match unlinkat(&*file.directory, &file.name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

pub fn retain_audit_events(fs: &FsRoot) -> io::Result<()> {
    if !super::enabled(fs).map_err(|error| io::Error::other(error.message))? {
        return Ok(());
    }
    let parent_path = Path::new(AUDIT_DIR);
    let Some(parent) = missing(fs.trusted_directory(parent_path))? else {
        return Ok(());
    };
    let device = parent.metadata()?.dev();
    let uid = worker_uid(fs)?;
    let mut result = Ok(());
    for entry in fs::read_dir(directory_path(&parent))? {
        let name = entry?.file_name();
        if site_directory_name(&name)
            && let Err(error) =
                open_events(fs, &parent_path.join(&name), device).and_then(|events| {
                    if let Some(events) = events
                        && under_pressure(&events)?
                    {
                        retain(&events, uid)?;
                    }
                    Ok(())
                })
        {
            // A broken mount must not prevent reclaiming other sites' storage.
            tracing::warn!(?name, %error, "could not retain WAF audit events");
            result = Err(error);
        }
    }
    result
}

pub(crate) fn recent_records<T>(
    fs: &FsRoot,
    path: &Path,
    parse: impl Fn(&[u8]) -> Option<T>,
) -> io::Result<Vec<T>> {
    let parent = fs.trusted_directory(Path::new(AUDIT_DIR));
    let Some(parent) = missing(parent)? else {
        return Ok(Vec::new());
    };
    let Some(events) = open_events(fs, path, parent.metadata()?.dev())? else {
        return Ok(Vec::new());
    };
    read_records(&events, worker_uid(fs)?, parse)
}

fn read_records<T>(
    events: &File,
    uid: u32,
    parse: impl Fn(&[u8]) -> Option<T>,
) -> io::Result<Vec<T>> {
    let device = events.metadata()?.dev();
    let mut output = Vec::new();
    let mut remaining = READ_BYTES;
    for file in records(events, uid, false)? {
        if file.bytes > RECORD_BYTES || file.bytes > remaining || file.bytes == 0 {
            continue;
        }
        let Some(record) = open_record(&file.directory, &file.name, uid, device)? else {
            continue;
        };
        let mut bytes = Vec::new();
        record.take(file.bytes).read_to_end(&mut bytes)?;
        remaining -= bytes.len() as u64;
        output.extend(parse(&bytes));
        if remaining == 0 || output.len() == READ_FILES {
            break;
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests;
