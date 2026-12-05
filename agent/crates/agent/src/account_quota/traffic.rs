use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::Path,
};

use lpanel_proto::{ErrorCode, ResponseError};
use nix::{
    fcntl::{OFlag, openat},
    sys::stat::Mode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{Date, Month, OffsetDateTime};
use tokio::time::Instant;

use crate::{fs_root::FsRoot, operations::timed_out, site::agent_owner};

use super::{STATE_DIR, fs_error, log_path, read_json};

const SCAN_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    device: u64,
    inode: u64,
    offset: u64,
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    month: String,
    bytes: u64,
    cursors: Vec<Cursor>,
}

pub(super) struct Reading {
    pub month: String,
    pub bytes: u64,
    pub pending: bool,
}

struct Period {
    label: String,
    start: i64,
    end: i64,
}

impl Period {
    fn new(now: OffsetDateTime) -> Result<Self, ResponseError> {
        let utc = now.to_utc();
        let first = |year, month| {
            Date::from_calendar_date(year, month, 1)
                .map(|day| day.midnight().assume_utc().unix_timestamp())
                .map_err(|error| fs_error(io::Error::other(error)))
        };
        Ok(Self {
            label: format!("{:04}-{:02}", utc.year(), u8::from(utc.month())),
            start: first(utc.year(), utc.month())?,
            end: first(
                utc.year() + i32::from(utc.month() == Month::December),
                utc.month().next(),
            )?,
        })
    }
}

fn record(line: &[u8]) -> Option<(i64, u64)> {
    let mut fields = std::str::from_utf8(line).ok()?.split(' ');
    let (seconds, millis) = fields.next()?.split_once('.')?;
    if millis.len() != 3 || !millis.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let seconds = seconds.parse().ok()?;
    let bytes = fields.next()?.parse().ok()?;
    fields.next().is_none().then_some((seconds, bytes))
}

fn open_log(fs: &FsRoot, path: &Path) -> io::Result<Option<File>> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("invalid log path"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("invalid log filename"))?;
    let directory = match fs.trusted_directory(parent) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if directory.metadata()?.mode() & 0o077 != 0 {
        return Err(io::Error::other("nginx hosting logs must be private"));
    }
    // nginx owns its log descriptor after a reopen. The root-only directory
    // controls file names, and opening relative to it forbids symlinks.
    let file = match openat(
        &directory,
        name,
        OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC | OFlag::O_RDWR,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(nix::errno::Errno::ENOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(io::Error::other("invalid nginx hosting log"));
    }
    Ok(Some(file))
}

fn scan(
    file: &mut File,
    cursor: &mut Cursor,
    end: u64,
    period: &Period,
    bytes: &mut u64,
    remaining: &mut u64,
) -> io::Result<()> {
    file.seek(SeekFrom::Start(cursor.offset))?;
    let mut data = Vec::new();
    file.take(end.saturating_sub(cursor.offset).min(*remaining))
        .read_to_end(&mut data)?;
    *remaining -= data.len() as u64;
    let mut complete = 0;
    for line in data.split_inclusive(|byte| *byte == b'\n') {
        let Some(record_bytes) = line.strip_suffix(b"\n") else {
            break;
        };
        if let Some((seconds, length)) = record(record_bytes) {
            if seconds >= period.end {
                // A request can finish in the next month while this scan runs.
                break;
            }
            if seconds >= period.start {
                *bytes = bytes.saturating_add(length);
            }
        }
        complete += line.len();
    }
    if complete == 0 && !data.contains(&b'\n') && data.len() as u64 == SCAN_BYTES {
        return Err(io::Error::other(
            "nginx quota log has no complete record within the scan budget",
        ));
    }
    cursor.offset += complete as u64;
    Ok(())
}

pub(super) fn ledger_path(uid: u32) -> std::path::PathBuf {
    Path::new(STATE_DIR).join(format!("{uid}.traffic"))
}

pub(super) fn collect(fs: &FsRoot, uid: u32, deadline: Instant) -> Result<Reading, ResponseError> {
    collect_at(fs, uid, deadline, OffsetDateTime::now_utc())
}

pub(super) fn has_logs(fs: &FsRoot, uid: u32) -> Result<bool, ResponseError> {
    let log = log_path(uid);
    Ok(open_log(fs, &log).map_err(fs_error)?.is_some()
        || open_log(fs, &log.with_extension("log.1"))
            .map_err(fs_error)?
            .is_some())
}

pub(super) fn final_reading(
    fs: &FsRoot,
    uid: u32,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let reading = collect(fs, uid, deadline)?;
    if reading.pending {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "account bandwidth logs are not fully accounted for; retry deletion",
        ));
    }
    Ok(json!({
        "bandwidth_month": reading.month,
        "bandwidth_bytes": reading.bytes,
    }))
}

fn collect_at(
    fs: &FsRoot,
    uid: u32,
    deadline: Instant,
    now: OffsetDateTime,
) -> Result<Reading, ResponseError> {
    let period = Period::new(now)?;
    let path = ledger_path(uid);
    let previous: Ledger = read_json(fs, &path)?.unwrap_or_default();
    let mut ledger = previous.clone();
    // Preserve the newest observed period if the system clock steps backwards.
    if ledger.month < period.label {
        ledger.month.clone_from(&period.label);
        ledger.bytes = 0;
    }
    let active = log_path(uid);
    let mut cursors = Vec::new();
    let mut consumed = Vec::new();
    let mut remaining = SCAN_BYTES;
    let mut pending = false;
    // Pin the active file before opening the renamed generation. A rotation
    // between opens may present the same inode twice, but cannot skip it.
    let current = open_log(fs, &active).map_err(fs_error)?;
    let rotated = open_log(fs, &active.with_extension("log.1")).map_err(fs_error)?;
    for mut file in [rotated, current].into_iter().flatten() {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let metadata = file.metadata().map_err(fs_error)?;
        let end = metadata.len();
        let mut cursor = ledger
            .cursors
            .iter()
            .find(|cursor| {
                cursor.device == metadata.dev()
                    && cursor.inode == metadata.ino()
                    && cursor.offset <= end
            })
            .copied()
            .unwrap_or(Cursor {
                device: metadata.dev(),
                inode: metadata.ino(),
                offset: 0,
            });
        if cursors
            .iter()
            .any(|seen: &Cursor| seen.device == cursor.device && seen.inode == cursor.inode)
        {
            continue;
        }
        let start = cursor.offset;
        // Avoid consuming records for the current period during a backward clock step.
        if ledger.month == period.label {
            scan(
                &mut file,
                &mut cursor,
                end,
                &period,
                &mut ledger.bytes,
                &mut remaining,
            )
            .map_err(fs_error)?;
        }
        pending |= cursor.offset < end;
        if cursor.offset > start {
            consumed.push((file, start, cursor.offset));
        }
        cursors.push(cursor);
    }
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    ledger.cursors = cursors;
    if ledger != previous {
        fs.durable_private_directory(Path::new(STATE_DIR))
            .map_err(fs_error)?;
        fs.write_atomic(
            &path,
            serde_json::to_vec(&ledger)
                .map_err(|error| fs_error(error.into()))?
                .as_slice(),
            0o600,
            agent_owner(),
        )
        .map_err(fs_error)?;
    }

    // Only punch blocks below the committed cursor. Appending workers keep
    // their descriptor and nobody has to truncate or re-open a live log.
    for (file, start, end) in consumed {
        discard_accounted_blocks(&file, start, end);
    }
    Ok(Reading {
        month: ledger.month,
        bytes: ledger.bytes,
        pending,
    })
}

fn discard_accounted_blocks(file: &File, start: u64, end: u64) {
    use nix::fcntl::{FallocateFlags, fallocate};

    const BLOCK: u64 = 4096;
    let start = start / BLOCK * BLOCK;
    let end = end / BLOCK * BLOCK;
    if start < end
        && let (Ok(start), Ok(length)) = (i64::try_from(start), i64::try_from(end - start))
        && let Err(error) = fallocate(
            file,
            FallocateFlags::FALLOC_FL_PUNCH_HOLE | FallocateFlags::FALLOC_FL_KEEP_SIZE,
            start,
            length,
        )
        && error != nix::errno::Errno::EOPNOTSUPP
    {
        tracing::warn!(%error, "could not discard accounted nginx quota log blocks");
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, OpenOptions, Permissions},
        io::Write,
        os::unix::fs::{PermissionsExt, symlink},
        time::Duration,
    };

    use time::macros::datetime;

    use super::*;
    use crate::templates::SITES_DIR;

    fn fixture() -> (tempfile::TempDir, FsRoot) {
        let root = tempfile::tempdir().unwrap();
        for path in [SITES_DIR, "/var/log/nginx/domains"] {
            fs::create_dir_all(root.path().join(path.trim_start_matches('/'))).unwrap();
        }
        fs::set_permissions(
            root.path().join("var/log/nginx/domains"),
            Permissions::from_mode(0o700),
        )
        .unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        (root, fs)
    }

    fn local(fs: &FsRoot, path: std::path::PathBuf) -> std::path::PathBuf {
        fs.system_path("/").join(path.strip_prefix("/").unwrap())
    }

    fn append(fs: &FsRoot, uid: u32, line: &str) {
        writeln!(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(local(fs, log_path(uid)))
                .unwrap(),
            "{line}"
        )
        .unwrap();
    }

    #[test]
    fn accounting_persists_across_refresh_rotation_and_calendar_rollover() {
        let (_root, fs) = fixture();
        let uid = 2101;
        let older = datetime!(2026-10-31 23:59:59 UTC);
        let november = datetime!(2026-11-30 23:59:59 UTC);
        let december = datetime!(2026-12-01 0:00:00 UTC);
        let check =
            |now| collect_at(&fs, uid, Instant::now() + Duration::from_secs(5), now).unwrap();
        append(&fs, uid, &format!("{}.000 1000", older.unix_timestamp()));
        append(&fs, uid, &format!("{}.999 60", november.unix_timestamp()));
        append(
            &fs,
            uid + 1,
            &format!("{}.999 500", november.unix_timestamp()),
        );
        assert_eq!(check(november).bytes, 60);
        assert_eq!(check(november).bytes, 60);
        let active = local(&fs, log_path(uid));
        fs::rename(&active, active.with_extension("log.1")).unwrap();
        append(&fs, uid, &format!("{}.999 40", november.unix_timestamp()));
        assert_eq!(check(november).bytes, 100);
        append(&fs, uid, &format!("{}.000 15", december.unix_timestamp()));
        assert!(check(november).pending);
        let next = check(december);
        assert_eq!(next.bytes, 15);
        assert_eq!(next.month, "2026-12");
    }

    #[test]
    fn malformed_and_incomplete_records_cannot_charge_or_skip_the_next_read() {
        let (_root, fs) = fixture();
        let now = datetime!(2026-12-15 0:00:00 UTC);
        let check = || collect_at(&fs, 2102, Instant::now() + Duration::from_secs(5), now).unwrap();
        append(&fs, 2102, "invalid_line");
        let active = local(&fs, log_path(2102));
        let mut log = OpenOptions::new().append(true).open(active).unwrap();
        write!(log, "{}.123 80", now.unix_timestamp()).unwrap();
        assert!(check().pending);
        assert_eq!(check().bytes, 0);
        writeln!(log).unwrap();
        assert_eq!(check().bytes, 80);
        assert!(!check().pending);
    }

    #[test]
    fn account_logs_reject_symlinks_and_hard_links() {
        let (root, fs) = fixture();
        let file = root.path().join("protected");
        fs::write(&file, b"outside the nginx log directory").unwrap();
        let path = local(&fs, log_path(2100));
        symlink(&file, &path).unwrap();
        assert!(open_log(&fs, &log_path(2100)).is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&file, &path).unwrap();
        assert!(open_log(&fs, &log_path(2100)).is_err());
    }
}
