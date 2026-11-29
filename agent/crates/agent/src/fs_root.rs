use std::{
    env,
    ffi::OsString,
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use nix::{
    errno::Errno,
    fcntl::{AtFlags, Flock, FlockArg, OFlag, open, openat},
    sys::{
        stat::{Mode, SFlag, fstatat, mkdirat},
        statvfs::fstatvfs,
    },
    unistd::{Gid, Uid, UnlinkatFlags, fchown, getegid, geteuid, unlinkat},
};
use serde::{Deserialize, Serialize};

const BACKUP_PARENT: &str = "/var/lib/lpanel/backups";
pub(crate) const JOURNAL_DIR: &str = "/var/lib/lpanel-agent/transactions";
pub(crate) const COMMIT_GUARD_EXTENSION: &str = "commit";
pub(crate) const RESTART_GUARD_EXTENSION: &str = "restart";
pub(crate) const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
const DIRECTORY: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

#[derive(Clone, Copy, Debug)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone)]
pub struct FsRoot {
    root: Arc<File>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    path: PathBuf,
    previous: Option<PathBuf>,
    directory_dev: u64,
    directory_ino: u64,
}

impl Backup {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl FsRoot {
    pub fn from_env() -> io::Result<Self> {
        let root = env::var_os("LPANEL_ROOT").unwrap_or_else(|| "/".into());
        Self::new(root)
    }

    pub fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        if !root.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "filesystem root must be absolute",
            ));
        }
        Ok(Self {
            root: Arc::new(open(root, DIRECTORY, Mode::empty())?.into()),
        })
    }

    /// Resolve a fixed, trusted system path for read-only inventory. System
    /// files may be symlinks (for example, /etc/os-release and the active release).
    pub(crate) fn system_path(&self, path: &'static str) -> PathBuf {
        directory_path(&self.root).join(path.trim_start_matches('/'))
    }

    pub(crate) fn root_disk_space(&self) -> io::Result<(u64, u64)> {
        let stats = fstatvfs(self.root.as_ref())?;
        Ok((
            stats.blocks().saturating_mul(stats.fragment_size()),
            stats
                .blocks_available()
                .saturating_mul(stats.fragment_size()),
        ))
    }

    pub(crate) fn open_trusted_file(&self, path: &Path, forbidden_mode: u32) -> io::Result<File> {
        let path = file_path(path)?;
        let file = self
            .target(&path)?
            .open_existing()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing trusted file"))?;
        let metadata = file.metadata()?;
        if metadata.uid() != geteuid().as_raw() || metadata.mode() & forbidden_mode != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted file ownership or permissions",
            ));
        }
        Ok(file)
    }

    pub fn write_atomic(
        &self,
        path: impl AsRef<Path>,
        bytes: &[u8],
        mode: u32,
        owner: Owner,
    ) -> io::Result<()> {
        let path = file_path(path.as_ref())?;
        self.target(&path)?.write_atomic(bytes, mode, owner)
    }

    /// Save a persistent, independent byte copy with the original attributes.
    /// Restoring a file that was missing removes the newly installed file.
    pub fn backup(&self, path: impl AsRef<Path>) -> io::Result<Backup> {
        let backup = self.plan_backup(path.as_ref())?;
        self.copy_backup(&backup)?;
        Ok(backup)
    }

    pub(crate) fn plan_backup(&self, path: &Path) -> io::Result<Backup> {
        let path = file_path(path)?;
        let target = self.target(&path)?;
        let previous = if target.exists_regular()? {
            Some(self.backup_path(&target.name)?)
        } else {
            None
        };
        let directory = target.directory.metadata()?;
        Ok(Backup {
            path,
            previous,
            directory_dev: directory.dev(),
            directory_ino: directory.ino(),
        })
    }

    pub(crate) fn copy_backup(&self, backup: &Backup) -> io::Result<()> {
        let target = self.backup_target(backup)?;
        if let Some(path) = &backup.previous {
            let mut source = target.open_existing()?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "original disappeared before backup",
                )
            })?;
            let destination = self.target(path)?;
            if destination.exists_regular()? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "backup already exists",
                ));
            }
            let metadata = source.metadata()?;
            destination.write_atomic(&mut source, metadata.mode() & 0o7777, owner_of(&metadata))
        } else if target.exists_regular()? {
            Err(io::Error::other("target appeared before backup"))
        } else {
            Ok(())
        }
    }

    pub fn restore(&self, backup: Backup) -> io::Result<()> {
        self.restore_backup(&backup)
    }

    pub(crate) fn write_backed_up(
        &self,
        backup: &Backup,
        bytes: &[u8],
        mode: u32,
        owner: Owner,
    ) -> io::Result<()> {
        self.backup_target(backup)?.write_atomic(bytes, mode, owner)
    }

    pub(crate) fn restore_backup(&self, backup: &Backup) -> io::Result<()> {
        let target = self.backup_target(backup)?;
        match &backup.previous {
            Some(path) => {
                let mut source = self.target(path)?.open_existing()?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "transaction backup is missing")
                })?;
                let metadata = source.metadata()?;
                target.write_atomic(&mut source, metadata.mode() & 0o7777, owner_of(&metadata))
            }
            None => target.remove(),
        }
    }

    fn backup_target(&self, backup: &Backup) -> io::Result<Target> {
        self.validate_backup(backup)?;
        let target = self.target(&backup.path)?;
        let current_dir = target.directory.metadata()?;
        if (backup.directory_dev, backup.directory_ino) != (current_dir.dev(), current_dir.ino()) {
            return Err(io::Error::other("config directory changed since backup"));
        }
        Ok(target)
    }

    pub(crate) fn validate_backup(&self, backup: &Backup) -> io::Result<()> {
        if file_path(&backup.path)? != backup.path {
            return Err(io::Error::other("noncanonical backup target"));
        }
        if let Some(path) = &backup.previous {
            let base = Path::new(BACKUP_PARENT).join("config");
            let relative = path.strip_prefix(base).map_err(io::Error::other)?;
            if file_path(path)? != *path || relative.components().count() != 2 {
                return Err(io::Error::other("invalid snapshot path"));
            }
        }
        Ok(())
    }

    fn directory(&self, path: &Path) -> io::Result<File> {
        let mut directory = self.root.try_clone()?;
        for component in path.components() {
            if let Component::Normal(name) = component {
                directory = openat(&directory, name, DIRECTORY, Mode::empty())?.into();
            }
        }
        Ok(directory)
    }

    fn target(&self, path: &Path) -> io::Result<Target> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a file path",
            ));
        };
        let directory = self.directory(parent)?;
        // Only the agent may swap names while a config is being staged.
        check_directory(&directory, 0o022)?;
        Ok(Target {
            directory,
            name: name.to_owned(),
        })
    }

    fn backup_path(&self, name: &std::ffi::OsStr) -> io::Result<PathBuf> {
        let parent = self.directory(Path::new(BACKUP_PARENT))?;
        check_directory(&parent, 0o077)?;
        match mkdirat(&parent, "config", Mode::S_IRWXU) {
            Ok(()) => parent.sync_all()?,
            Err(Errno::EEXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let config = File::from(openat(&parent, "config", DIRECTORY, Mode::empty())?);
        check_directory(&config, 0o077)?;
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let snapshot = tempfile::Builder::new()
            .prefix(&format!("{seconds}-"))
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(directory_path(&config))?;
        let snapshot_name = snapshot
            .path()
            .file_name()
            .ok_or_else(|| io::Error::other("missing snapshot name"))?
            .to_owned();
        File::open(snapshot.path())?.sync_all()?;
        config.sync_all()?;
        let _ = snapshot.keep();
        Ok(Path::new(BACKUP_PARENT)
            .join("config")
            .join(snapshot_name)
            .join(name))
    }

    fn journal_directory(&self) -> io::Result<File> {
        let mut directory = self.root.try_clone()?;
        for component in Path::new(JOURNAL_DIR).components() {
            if let Component::Normal(name) = component {
                check_directory(&directory, 0o022)?;
                match mkdirat(&directory, name, Mode::S_IRWXU) {
                    Ok(()) => directory.sync_all()?,
                    Err(Errno::EEXIST) => {}
                    Err(error) => return Err(error.into()),
                }
                directory = openat(&directory, name, DIRECTORY, Mode::empty())?.into();
            }
        }
        check_directory(&directory, 0o077)?;
        Ok(directory)
    }

    pub(crate) fn journals(&self) -> io::Result<Vec<PathBuf>> {
        let directory = self.journal_directory()?;
        let mut paths = Vec::new();
        for entry in fs::read_dir(directory_path(&directory))? {
            let name = entry?.file_name();
            if Path::new(&name).extension().is_some_and(|ext| {
                ext == "json" || ext == COMMIT_GUARD_EXTENSION || ext == RESTART_GUARD_EXTENSION
            }) {
                paths.push(Path::new(JOURNAL_DIR).join(name));
            }
        }
        paths.sort();
        Ok(paths)
    }

    pub(crate) fn create_journal(&self, bytes: &[u8]) -> io::Result<PathBuf> {
        let directory = self.journal_directory()?;
        let mut temporary = tempfile::Builder::new()
            .prefix(".pending-")
            .tempfile_in(directory_path(&directory))?;
        temporary
            .as_file()
            .set_permissions(Permissions::from_mode(0o600))?;
        temporary.write_all(bytes)?;
        temporary.as_file().sync_all()?;
        let name = Path::new(
            temporary
                .path()
                .file_name()
                .ok_or_else(|| io::Error::other("missing journal name"))?,
        )
        .with_extension("json");
        let path = Path::new(JOURNAL_DIR).join(&name);
        temporary
            .persist(directory_path(&directory).join(name))
            .map_err(|error| error.error)?;
        directory.sync_all()?;
        Ok(path)
    }

    pub(crate) fn read_journal(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.journal_directory()?;
        let source = self
            .target(path)?
            .open_existing()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing journal"))?;
        let metadata = source.metadata()?;
        if metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o7777 != 0o600
            || metadata.len() > MAX_JOURNAL_BYTES as u64
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted transaction journal",
            ));
        }
        let mut bytes = Vec::new();
        source
            .take(MAX_JOURNAL_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err(io::Error::other("transaction journal exceeds size limit"));
        }
        Ok(bytes)
    }

    pub(crate) fn store_journal(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.journal_directory()?;
        self.write_atomic(
            path,
            bytes,
            0o600,
            Owner {
                uid: geteuid().as_raw(),
                gid: getegid().as_raw(),
            },
        )
    }

    pub(crate) fn sync_journals(&self) -> io::Result<()> {
        self.journal_directory()?.sync_all()
    }

    pub(crate) fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.target(path)?.remove()
    }

    /// Hold for the agent lifetime so a second process cannot recover live work.
    /// Panel activation also takes an exclusive flock on this directory inode.
    pub(crate) fn lock_configuration(&self) -> io::Result<Flock<File>> {
        Flock::lock(self.journal_directory()?, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, error)| error.into())
    }

    pub fn lock_agent_state(&self) -> io::Result<Flock<File>> {
        let directory = self.journal_directory()?;
        let file = File::from(openat(
            &directory,
            ".agent.lock",
            OFlag::O_RDWR
                | OFlag::O_CREAT
                | OFlag::O_NOFOLLOW
                | OFlag::O_CLOEXEC
                | OFlag::O_NONBLOCK,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )?);
        if !file.metadata()?.is_file() {
            return Err(not_regular());
        }
        Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, error)| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("agent state is already locked: {error}"),
            )
        })
    }
}

pub(crate) fn file_path(path: &Path) -> io::Result<PathBuf> {
    let raw = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute()
        || path.file_name().is_none()
        || raw.ends_with(b"/")
        || raw.ends_with(b"/.")
        || raw.contains(&0)
        || path.components().any(|part| part == Component::ParentDir)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an absolute file path without parent traversal",
        ));
    }
    Ok(path.components().collect())
}

struct Target {
    directory: File,
    name: OsString,
}

impl Target {
    fn entry_path(&self) -> PathBuf {
        directory_path(&self.directory).join(&self.name)
    }

    fn staging_dir(&self) -> io::Result<tempfile::TempDir> {
        tempfile::Builder::new()
            .prefix(".lpanel-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(directory_path(&self.directory))
    }

    fn open_existing(&self) -> io::Result<Option<File>> {
        if !self.exists_regular()? {
            return Ok(None);
        }
        let file = File::from(openat(
            &self.directory,
            self.name.as_os_str(),
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?);
        if !file.metadata()?.is_file() {
            return Err(not_regular());
        }
        Ok(Some(file))
    }

    fn exists_regular(&self) -> io::Result<bool> {
        match fstatat(
            &self.directory,
            self.name.as_os_str(),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(stat)
                if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT == SFlag::S_IFREG =>
            {
                Ok(true)
            }
            Ok(_) => Err(not_regular()),
            Err(Errno::ENOENT) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn write_atomic(&self, mut content: impl Read, mode: u32, owner: Owner) -> io::Result<()> {
        self.exists_regular()?;
        if mode & !0o7777 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid file mode",
            ));
        }
        let staging = self.staging_dir()?;
        let staged_path = staging.path().join("content");
        let mut temporary = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged_path)?;
        io::copy(&mut content, &mut temporary)?;
        set_attributes(&temporary, mode, owner)?;
        temporary.sync_all()?;
        fs::rename(staged_path, self.entry_path())?;
        staging.close()?;
        self.directory.sync_all()
    }

    fn remove(&self) -> io::Result<()> {
        self.exists_regular()?;
        match unlinkat(
            &self.directory,
            self.name.as_os_str(),
            UnlinkatFlags::NoRemoveDir,
        ) {
            Ok(()) | Err(Errno::ENOENT) => self.directory.sync_all(),
            Err(error) => Err(error.into()),
        }
    }
}

fn owner_of(metadata: &std::fs::Metadata) -> Owner {
    Owner {
        uid: metadata.uid(),
        gid: metadata.gid(),
    }
}

fn set_attributes(file: &File, mode: u32, owner: Owner) -> io::Result<()> {
    let metadata = file.metadata()?;
    if metadata.uid() != owner.uid || metadata.gid() != owner.gid {
        fchown(
            file,
            Some(Uid::from_raw(owner.uid)),
            Some(Gid::from_raw(owner.gid)),
        )?;
    }
    file.set_permissions(Permissions::from_mode(mode))
}

fn check_directory(directory: &File, forbidden_mode: u32) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if metadata.uid() != geteuid().as_raw() || metadata.mode() & forbidden_mode != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted config or backup directory",
        ));
    }
    Ok(())
}

fn directory_path(directory: &File) -> PathBuf {
    // Keep the parent pinned while tempfile creates and renames entries in it.
    Path::new("/proc/self/fd").join(directory.as_raw_fd().to_string())
}

fn not_regular() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "target must be a regular file")
}
