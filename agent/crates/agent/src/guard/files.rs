use std::{
    ffi::{OsStr, OsString},
    fs::{File, Metadata},
    io::{self, Read},
    marker::PhantomData,
    os::fd::AsRawFd,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    rc::Rc,
    time::{Duration, SystemTime},
};

use nix::{
    errno::Errno as NixErrno,
    fcntl::{OFlag, OpenHow, ResolveFlag, openat2},
    libc,
    sys::signal::{SigSet, SigmaskHow, Signal},
    unistd::gettid,
};
use ring::digest::{SHA256, digest};
use rustix::{
    fs::{Dir, FileType, fgetxattr},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::fs_root::{FsRoot, Owner, directory_path, open_account_home};

pub(super) const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DEPTH: usize = 64;
const FILE_READ_TIME: Duration = Duration::from_secs(1);

pub(super) fn home(fs: &FsRoot, user: &str, owner: Owner) -> io::Result<File> {
    open_account_home(
        &fs.trusted_directory(Path::new("/home"))?,
        user,
        owner,
        false,
    )?
    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "account home is missing"))
}

fn confined(parent: &File, path: &OsStr, flags: OFlag) -> io::Result<File> {
    Ok(openat2(
        parent,
        path,
        OpenHow::new().flags(flags | OFlag::O_CLOEXEC).resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_XDEV
                | ResolveFlag::RESOLVE_NO_SYMLINKS,
        ),
    )?
    .into())
}

pub(super) fn directory(parent: &File, path: &Path) -> io::Result<File> {
    confined(
        parent,
        path.as_os_str(),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY,
    )
}

pub(super) fn parent(home: &File, path: &Path) -> io::Result<(File, OsString)> {
    if !path
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(io::Error::other("invalid stored relative path"));
    }
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing file name"))?;
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let directory = match parent {
        Some(parent) => confined(
            home,
            parent.as_os_str(),
            OFlag::O_RDONLY | OFlag::O_DIRECTORY,
        )?,
        None => home.try_clone()?,
    };
    Ok((directory, name.to_owned()))
}

pub(super) fn fingerprint(dir: &File, name: &OsStr) -> io::Result<Fingerprint> {
    let entry = confined(dir, name, OFlag::O_PATH)?;
    Fingerprint::from_file(&entry.metadata()?)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fingerprint {
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) mode: u32,
    pub(super) size: u64,
    device: u64,
    inode: u64,
    mtime: (i64, i64),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ctime: Option<(i64, i64)>,
}

impl Fingerprint {
    fn from_file(metadata: &Metadata) -> io::Result<Self> {
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > MAX_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "not a scannable regular file",
            ));
        }
        Ok(Self {
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode() & 0o7777,
            size: metadata.len(),
            device: metadata.dev(),
            inode: metadata.ino(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: Some((metadata.ctime(), metadata.ctime_nsec())),
        })
    }

    pub(super) fn matches_after_rename(self, other: Self) -> bool {
        Self {
            ctime: None,
            ..self
        } == Self {
            ctime: None,
            ..other
        }
    }

    pub(super) fn still_matches(self, current: Self) -> bool {
        self.matches_after_rename(current)
            && self.ctime.is_none_or(|ctime| Some(ctime) == current.ctime)
    }
}

pub(super) fn is_stale(home: &File, path: &Path, previous: Fingerprint) -> bool {
    match parent(home, path).and_then(|(parent, name)| fingerprint(&parent, &name)) {
        Ok(current) => !previous.still_matches(current),
        Err(error) => {
            matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::Unsupported
            ) || matches!(
                error.raw_os_error(),
                Some(nix::libc::ELOOP | nix::libc::EXDEV)
            )
        }
    }
}

pub(super) fn require_no_access_acl(file: &File) -> io::Result<()> {
    match fgetxattr(file, "system.posix_acl_access", &mut [0u8; 1]) {
        Err(Errno::NODATA) => Ok(()),
        Ok(_) | Err(Errno::RANGE) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Guard cannot quarantine or restore files with extended access ACLs.",
        )),
        Err(error) => Err(error.into()),
    }
}

/// Inspect an O_PATH descriptor before doing a readable open. A tenant can
/// replace a directory entry between syscalls, including with a device or FIFO.
fn open_regular(dir: &File, name: &OsStr, uid: u32) -> io::Result<(File, Fingerprint)> {
    let entry = confined(dir, name, OFlag::O_PATH)?;
    let fingerprint = Fingerprint::from_file(&entry.metadata()?)?;
    if fingerprint.uid != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file does not belong to the account",
        ));
    }
    // A write lease on the pinned inode must fail the reopen with EWOULDBLOCK.
    let file = File::options()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(directory_path(&entry))?;
    Ok((file, fingerprint))
}

pub(super) fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

pub(super) struct CaptureLease {
    // Close the lease before unblocking notifications.
    file: File,
    _signals: LeaseSignals,
}

struct LeaseSignals {
    previous_mask: SigSet,
    _thread: PhantomData<Rc<()>>,
}

impl CaptureLease {
    fn acquire(file: File) -> io::Result<Self> {
        // Linux F_SETOWN_EX accepts a struct f_owner_ex with these two ints.
        const F_SETOWN_EX: libc::c_int = 15;
        const F_OWNER_TID: libc::c_int = 0;
        #[repr(C)]
        struct SignalOwner {
            kind: libc::c_int,
            pid: libc::pid_t,
        }
        let owner = SignalOwner {
            kind: F_OWNER_TID,
            pid: gettid().as_raw(),
        };
        let fd = file.as_raw_fd();
        let signals = SigSet::from_iter([Signal::SIGIO]);
        let previous_mask = signals.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        let lease = Self {
            file,
            _signals: LeaseSignals {
                previous_mask,
                _thread: PhantomData,
            },
        };
        // SAFETY: owner matches the Linux f_owner_ex ABI, and fd stays open.
        NixErrno::result(unsafe { libc::fcntl(fd, F_SETOWN_EX, &owner) })?;
        // SAFETY: F_SETLEASE takes an integer and fd is open for reading.
        NixErrno::result(unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK) })?;
        Ok(lease)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        // SAFETY: the leased descriptor remains open.
        if unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETLEASE) } != libc::F_RDLCK {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "a writer is waiting for the file",
            ));
        }
        Ok(())
    }
}

impl Drop for LeaseSignals {
    fn drop(&mut self) {
        // Close first so there can be no new lease notifications. Discard any
        // pending thread-directed SIGIO before restoring the worker's mask.
        let signals = SigSet::from_iter([Signal::SIGIO]);
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: the signal set and timeout are valid for the duration of the call.
        unsafe {
            while libc::sigtimedwait(signals.as_ref(), std::ptr::null_mut(), &zero) == -1
                && NixErrno::last() == NixErrno::EINTR
            {}
        }
        let _ = self.previous_mask.thread_set_mask();
    }
}

pub(super) fn capture_preflight(
    dir: &File,
    name: &OsStr,
    expected: Fingerprint,
    deadline: Instant,
) -> io::Result<CaptureLease> {
    check_deadline(deadline)?;
    let (file, before) = open_regular(dir, name, expected.uid)?;
    let lease = CaptureLease::acquire(file)?;
    require_no_access_acl(&lease.file)?;
    if before != expected || Fingerprint::from_file(&lease.file.metadata()?)? != before {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "The file changed before quarantine.",
        ));
    }
    check_deadline(deadline)?;
    Ok(lease)
}

pub(super) fn snapshot(
    dir: &File,
    name: &OsStr,
    uid: u32,
    deadline: Instant,
) -> io::Result<(Fingerprint, Vec<u8>)> {
    sample(dir, name, uid, false, deadline)
}

pub(super) fn capture_snapshot(
    dir: &File,
    name: &OsStr,
    uid: u32,
    deadline: Instant,
) -> io::Result<(Fingerprint, Vec<u8>)> {
    sample(dir, name, uid, true, deadline)
}

fn sample(
    dir: &File,
    name: &OsStr,
    uid: u32,
    check_acl: bool,
    deadline: Instant,
) -> io::Result<(Fingerprint, Vec<u8>)> {
    let deadline = deadline.min(Instant::now() + FILE_READ_TIME);
    check_deadline(deadline)?;
    let (file, fingerprint) = open_regular(dir, name, uid)?;
    if check_acl {
        require_no_access_acl(&file)?;
    }
    let mut bytes = Vec::with_capacity(fingerprint.size as usize);
    let mut input = file.take(fingerprint.size + 1);
    let mut chunk = [0; 64 * 1024];
    // Regular-file I/O can wait on storage. Check the budget between reads.
    loop {
        check_deadline(deadline)?;
        match input.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    if bytes.len() as u64 != fingerprint.size
        || Fingerprint::from_file(&input.get_ref().metadata()?)? != fingerprint
    {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "file changed during scan",
        ));
    }
    check_deadline(deadline)?;
    Ok((fingerprint, bytes))
}

pub(super) fn ensure_writable_parent(dir: &File, uid: u32) -> io::Result<()> {
    let metadata = dir.metadata()?;
    if metadata.uid() != uid || metadata.mode() & 0o300 != 0o300 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Guard requires an account-owned writable directory",
        ));
    }
    Ok(())
}

pub(super) fn identity(dir: &File) -> io::Result<(u64, u64)> {
    let meta = dir.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

pub(super) fn sha256(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(digest(&SHA256, bytes).as_ref())
}

pub(super) fn display_path(user: &str, relative: &[u8]) -> String {
    use std::fmt::Write;
    let mut escaped = format!("/home/{user}/");
    for chunk in relative.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch == '\\' {
                escaped.push_str("\\\\");
            } else if ch.is_control()
                || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                escaped.extend(ch.escape_unicode());
            } else {
                escaped.push(ch);
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(escaped, "\\x{byte:02x}");
        }
    }
    escaped
}

pub(super) enum Entry {
    Directory(PathBuf, File),
    File(PathBuf),
}

pub(super) struct Walk {
    frames: Vec<Frame>,
}

struct Frame {
    relative: PathBuf,
    entries: Dir,
    position: Position,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Position {
    name: Vec<u8>,
    directory: (u64, u64),
    created: Option<SystemTime>,
    offset: i64,
}

impl Frame {
    fn new(relative: PathBuf, directory: &File) -> io::Result<Self> {
        let metadata = directory.metadata()?;
        let position = Position {
            name: relative
                .file_name()
                .map_or_else(Vec::new, |name| name.as_bytes().to_vec()),
            directory: (metadata.dev(), metadata.ino()),
            created: metadata.created().ok(),
            offset: 0,
        };
        let entries = Dir::read_from(directory)?;
        Ok(Self {
            relative,
            entries,
            position,
        })
    }
}

impl Walk {
    pub(super) fn new(home: &File) -> io::Result<Self> {
        Ok(Self {
            frames: vec![Frame::new(PathBuf::new(), home)?],
        })
    }

    pub(super) fn positions(self) -> Vec<Position> {
        self.frames
            .into_iter()
            .map(|frame| frame.position)
            .collect()
    }

    pub(super) fn resume(home: &File, positions: &[Position]) -> io::Result<Self> {
        let [root, descendants @ ..] = positions else {
            return Err(io::Error::other("Guard scan cursor is empty"));
        };
        if !root.name.is_empty() || positions.len() > MAX_DEPTH {
            return Err(io::Error::other("invalid Guard scan cursor"));
        }
        let mut base = Frame::new(PathBuf::new(), home)?;
        if base.position.directory != root.directory || base.position.created != root.created {
            return Err(io::Error::other("Guard scan home changed"));
        }
        base.entries.seek(root.offset)?;
        base.position.offset = root.offset;
        let mut frames = vec![base];
        let mut relative = PathBuf::new();
        for saved in descendants {
            let name = OsStr::from_bytes(&saved.name);
            if name.is_empty() || saved.name.contains(&b'/') || name == "." || name == ".." {
                return Err(io::Error::other("invalid Guard scan directory"));
            }
            relative.push(name);
            let dir = match confined(
                home,
                relative.as_os_str(),
                OFlag::O_RDONLY | OFlag::O_DIRECTORY,
            ) {
                Ok(dir) => dir,
                Err(error) if super::is_skip(&error) => break,
                Err(error) => return Err(error),
            };
            let mut frame = Frame::new(relative.clone(), &dir)?;
            if frame.position.directory != saved.directory
                || frame.position.created != saved.created
            {
                // The old cookie belongs to a different directory. Walk the replacement.
                frames.push(frame);
                break;
            }
            frame.entries.seek(saved.offset)?;
            frame.position.offset = saved.offset;
            frames.push(frame);
        }
        Ok(Self { frames })
    }

    /// Return one directory entry per step so skipped entries and empty
    /// directories are included in the caller's batch budget.
    pub(super) fn step(&mut self, home: &File) -> Option<io::Result<Entry>> {
        while let Some(frame) = self.frames.last_mut() {
            let Some(entry) = frame.entries.read() else {
                self.frames.pop();
                continue;
            };
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => return Some(Err(error.into())),
            };
            frame.position.offset = entry.offset();
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            let relative = frame.relative.join(OsStr::from_bytes(name));
            let result = (|| {
                let kind = match entry.file_type() {
                    FileType::Unknown => {
                        let metadata =
                            confined(home, relative.as_os_str(), OFlag::O_PATH)?.metadata()?;
                        FileType::from_raw_mode(metadata.mode())
                    }
                    kind => kind,
                };
                if kind == FileType::Directory {
                    if self.frames.len() == MAX_DEPTH {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "Guard directory depth limit",
                        ));
                    }
                    let child = directory(home, &relative)?;
                    self.frames.push(Frame::new(relative.clone(), &child)?);
                    Ok(Entry::Directory(relative, child))
                } else if kind == FileType::RegularFile {
                    Ok(Entry::File(relative))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Guard skips special files and symlinks",
                    ))
                }
            })();
            return Some(result);
        }
        None
    }
}
