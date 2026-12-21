use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString},
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex as SyncMutex, Weak},
    time::{SystemTime, UNIX_EPOCH},
};

use nix::{
    errno::Errno,
    fcntl::{
        AtFlags, Flock, FlockArg, OFlag, OpenHow, ResolveFlag, open, openat, openat2, renameat,
    },
    sys::{
        stat::{Mode, SFlag, fstatat, mkdirat},
        statfs::{BTRFS_SUPER_MAGIC, EXT4_SUPER_MAGIC, fstatfs},
        statvfs::fstatvfs,
    },
    unistd::{Gid, Uid, UnlinkatFlags, fchown, getegid, geteuid, linkat, unlinkat},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex, OwnedMutexGuard},
    time::Instant,
};

use crate::templates::TLS_KEY_FILE;

pub(crate) mod acme;
pub(crate) mod appinstall;
mod phpmyadmin;
mod site;

pub(crate) use phpmyadmin::{
    PMA_ROOT, PMA_STATE, PMA_STORAGE, PhpMyAdminAcl, PhpMyAdminRelease, PhpMyAdminStorage,
    PhpMyAdminStore, phpmyadmin_archive_hash, prepare_phpmyadmin_release,
};
pub(crate) use site::{SiteDocroot, SitePublication};

pub(crate) const CONFIG_BACKUPS: &str = "/var/lib/lpanel-agent/config-backups";
pub(crate) const REBUILD_SNAPSHOT_PREFIX: &str = "rebuild-";
pub(crate) const LEGACY_BACKUP_PARENT: &str = "/var/lib/lpanel/backups";
const LEGACY_CONFIG_BACKUPS: &str = "/var/lib/lpanel/backups/config";
const DELETING_HOMES: &str = "/home/.lpanel-deleting";
const APT_WORKSPACES: &str = "/var/lib/lpanel-agent/apt-workspaces";
const APT_WORKSPACE_PREFIX: &str = "apt-";
pub(crate) const JOURNAL_DIR: &str = "/var/lib/lpanel-agent/transactions";
pub(crate) const COMMIT_GUARD_EXTENSION: &str = "commit";
pub(crate) const RESTART_GUARD_EXTENSION: &str = "restart";
pub(crate) const PHP_PACKAGE_GUARD_EXTENSION: &str = "php-package";
pub(crate) const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
// A rebuild expands the 16 MiB desired state into full paths, backup records,
// and service dependencies, including separate live and saved vhosts.
pub(crate) const MAX_REBUILD_JOURNAL_BYTES: usize = 256 * 1024 * 1024;
const REBUILD_JOURNAL_PREFIX: &str = ".pending-rebuild-";
const DIRECTORY: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone)]
pub struct FsRoot {
    root: Arc<File>,
    root_identity: (u64, u64),
    root_filesystem: Option<FilesystemId>,
    config_lock: Arc<Mutex<()>>,
    #[cfg(test)]
    test_backup_filesystem: Option<FilesystemId>,
    #[cfg(test)]
    test_mount_usage: Option<MountUsage>,
    #[cfg(test)]
    pub(crate) page_cache_quotas: Option<Arc<crate::site::page_cache::FakeQuotas>>,
    #[cfg(test)]
    protected_directory_sync_failure: Arc<std::sync::Mutex<Option<&'static str>>>,
    #[cfg(test)]
    atomic_write_failure: Arc<std::sync::Mutex<Option<AtomicWriteStep>>>,
    #[cfg(test)]
    account_database_write: Arc<std::sync::Mutex<Option<AccountDatabaseWriteHook>>>,
    #[cfg(test)]
    site_publication: Arc<std::sync::Mutex<Option<site::SitePublicationHook>>>,
    #[cfg(test)]
    transaction_write: Arc<std::sync::Mutex<Option<TransactionWriteHook>>>,
}

#[cfg(test)]
type MountUsage = fn(&str) -> io::Result<[u64; 4]>;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct FilesystemId {
    kind: u64,
    id: [i32; 2],
}

fn stable_filesystem_id(directory: &File) -> io::Result<Option<FilesystemId>> {
    let stats = fstatfs(directory)?;
    let kind = stats.filesystem_type();
    // These filesystems derive f_fsid from an on-disk UUID. Btrfs also
    // incorporates the subvolume ID, which matters when inode numbers repeat.
    // Other filesystem drivers can derive f_fsid from the device number.
    if !matches!(kind, BTRFS_SUPER_MAGIC | EXT4_SUPER_MAGIC) {
        return Ok(None);
    }
    // SAFETY: Linux's fsid_t is a repr(C) wrapper around two c_ints.
    let id = unsafe { std::mem::transmute::<nix::libc::fsid_t, [i32; 2]>(stats.filesystem_id()) };
    Ok((id != [0, 0]).then_some(FilesystemId {
        kind: kind.0 as u64,
        id,
    }))
}

fn local_config_lock(root_identity: (u64, u64)) -> Arc<Mutex<()>> {
    // Independently opened handles to the same filesystem root share a queue.
    type Locks = BTreeMap<(u64, u64), Weak<Mutex<()>>>;
    static LOCKS: SyncMutex<Locks> = SyncMutex::new(BTreeMap::new());
    let mut locks = LOCKS.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(lock) = locks.get(&root_identity).and_then(Weak::upgrade) {
        return lock;
    }
    locks.retain(|_, lock| lock.strong_count() != 0);
    let lock = Arc::new(Mutex::new(()));
    locks.insert(root_identity, Arc::downgrade(&lock));
    lock
}

#[cfg(test)]
type AccountDatabaseWriteHook = (&'static str, Box<dyn FnOnce() -> io::Result<()> + Send>);

#[cfg(test)]
type TransactionWriteHook = Box<dyn FnMut(&Path, TransactionWrite) -> io::Result<()> + Send>;

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransactionWrite {
    Write,
    SyncFile,
    Remove,
    SyncLink,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    path: PathBuf,
    previous: Option<PathBuf>,
    directory_dev: u64,
    directory_ino: u64,
    // Earlier on-disk journals bind the target directory only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_identity: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_filesystem: Option<FilesystemId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    directory_filesystem: Option<FilesystemId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    symlink: Option<SymlinkBackup>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum SymlinkBackup {
    Missing,
    Present { target: PathBuf, snapshot: String },
}

impl Backup {
    pub(crate) fn has_snapshot(&self) -> bool {
        self.previous.is_some() || matches!(self.symlink, Some(SymlinkBackup::Present { .. }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn has_tls_key_snapshot(&self) -> bool {
        self.previous.is_some()
            && self
                .path
                .file_name()
                .is_some_and(|name| name == TLS_KEY_FILE)
            && self.path.parent().and_then(Path::parent) == Some(Path::new("/etc/lpanel/ssl"))
    }

    pub(crate) fn symlink(&self) -> Option<&SymlinkBackup> {
        self.symlink.as_ref()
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
        let root = File::from(open(root, DIRECTORY, Mode::empty())?);
        let metadata = root.metadata()?;
        let root_identity = (metadata.dev(), metadata.ino());
        let root_filesystem = stable_filesystem_id(&root)?;
        Ok(Self {
            root: Arc::new(root),
            root_identity,
            root_filesystem,
            config_lock: local_config_lock(root_identity),
            #[cfg(test)]
            test_backup_filesystem: None,
            #[cfg(test)]
            test_mount_usage: None,
            #[cfg(test)]
            page_cache_quotas: None,
            #[cfg(test)]
            protected_directory_sync_failure: Arc::default(),
            #[cfg(test)]
            atomic_write_failure: Arc::default(),
            #[cfg(test)]
            account_database_write: Arc::default(),
            #[cfg(test)]
            site_publication: Arc::default(),
            #[cfg(test)]
            transaction_write: Arc::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn on_transaction_write(
        &self,
        hook: impl FnMut(&Path, TransactionWrite) -> io::Result<()> + Send + 'static,
    ) {
        *self.transaction_write.lock().unwrap() = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn inject_transaction_write(&self, path: &Path, write: TransactionWrite) -> io::Result<()> {
        let mut hook = self.transaction_write.lock().unwrap();
        hook.as_mut().map_or(Ok(()), |hook| hook(path, write))
    }

    #[cfg(test)]
    pub(crate) fn with_backup_filesystem_ids(mut self, root: [i32; 2], target: [i32; 2]) -> Self {
        let filesystem = |id| FilesystemId {
            kind: BTRFS_SUPER_MAGIC.0 as u64,
            id,
        };
        self.root_filesystem = Some(filesystem(root));
        self.test_backup_filesystem = Some(filesystem(target));
        self
    }

    fn backup_filesystem_id(&self, directory: &File) -> io::Result<Option<FilesystemId>> {
        #[cfg(test)]
        if let Some(id) = self.test_backup_filesystem {
            return Ok(Some(id));
        }
        stable_filesystem_id(directory)
    }

    #[cfg(test)]
    pub(crate) fn on_account_database_write(
        &self,
        path: &'static str,
        hook: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) {
        *self.account_database_write.lock().unwrap() = Some((path, Box::new(hook)));
    }

    #[cfg(test)]
    pub(crate) fn after_account_database_write(&self, path: &str) -> io::Result<()> {
        let mut pending = self.account_database_write.lock().unwrap();
        if pending.as_ref().is_some_and(|(target, _)| *target == path) {
            let (_, hook) = pending.take().unwrap();
            drop(pending);
            hook()?;
        }
        Ok(())
    }

    /// Resolve a fixed system path for use within the agent process. System
    /// files may be symlinks (for example, /etc/os-release and the active release).
    /// The root descriptor is close-on-exec, so children need a host path.
    pub(crate) fn system_path(&self, path: &'static str) -> PathBuf {
        directory_path(&self.root).join(path.trim_start_matches('/'))
    }

    pub(crate) fn root_disk_space(&self) -> io::Result<(u64, u64)> {
        let [total, available, _, _] = self.mount_usage("/")?;
        Ok((total, available))
    }

    #[cfg(test)]
    pub(crate) fn with_mount_usage(mut self, usage: MountUsage) -> Self {
        self.test_mount_usage = Some(usage);
        self
    }

    pub(crate) fn mount_usage(&self, mount: &str) -> io::Result<[u64; 4]> {
        #[cfg(test)]
        if let Some(usage) = self.test_mount_usage {
            return usage(mount);
        }
        let stats = if mount == "/" {
            fstatvfs(self.root.as_ref())?
        } else {
            let path = Path::new(mount)
                .strip_prefix("/")
                .map_err(io::Error::other)?;
            let how = OpenHow::new()
                .flags(OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
                .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
            let directory = openat2(self.root.as_ref(), path, how)?;
            fstatvfs(&directory)?
        };
        Ok([
            stats.blocks().saturating_mul(stats.fragment_size()),
            stats
                .blocks_available()
                .saturating_mul(stats.fragment_size()),
            stats.files(),
            stats.files_available(),
        ])
    }

    pub(crate) fn open_trusted_file(&self, path: &Path, forbidden_mode: u32) -> io::Result<File> {
        let path = file_path(path)?;
        let parent = path.parent().ok_or_else(not_regular)?;
        let name = path.file_name().ok_or_else(not_regular)?;
        // Resolve the whole parent at once. A rebuild can inspect certificates
        // and app manifests for tens of thousands of sites under the same root.
        let how = OpenHow::new()
            .flags(DIRECTORY)
            .resolve(ResolveFlag::RESOLVE_IN_ROOT | ResolveFlag::RESOLVE_NO_SYMLINKS);
        let directory = match openat2(self.root.as_ref(), parent, how) {
            Ok(directory) => File::from(directory),
            // Keep the component walk for older kernels, long paths, and
            // callers that rely on its error for a symlinked parent.
            Err(Errno::ENOSYS | Errno::ENAMETOOLONG | Errno::ELOOP) => self.directory(parent)?,
            Err(error) => return Err(error.into()),
        };
        check_directory(&directory, 0o022)?;
        Self::open_trusted_file_at(&directory, name, forbidden_mode)
    }

    /// Open a file in an already verified directory, without resolving its parents again.
    pub(crate) fn open_trusted_file_at(
        directory: &File,
        name: &OsStr,
        forbidden_mode: u32,
    ) -> io::Result<File> {
        if Path::new(name).file_name() != Some(name) {
            return Err(not_regular());
        }
        let (file, metadata) = open_existing_at(directory, name)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing trusted file"))?;
        if metadata.uid() != geteuid().as_raw() || metadata.mode() & forbidden_mode != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted file ownership or permissions",
            ));
        }
        Ok(file)
    }

    pub(crate) fn open_private_log_at(directory: &File, name: &OsStr) -> io::Result<File> {
        // nginx can chown reopened logs to its worker user. Only trust logs in
        // a directory the worker and hosting accounts cannot traverse.
        check_directory(directory, 0o077)?;
        if Path::new(name).file_name() != Some(name) {
            return Err(not_regular());
        }
        let (file, metadata) = open_existing_at(directory, name)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing hosted log"))?;
        if metadata.nlink() != 1 || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted hosted log",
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

    pub(crate) fn copy_atomic(
        &self,
        path: &Path,
        source: &mut File,
        mode: u32,
        owner: Owner,
    ) -> io::Result<()> {
        self.target(&file_path(path)?)?
            .write_atomic(source, mode, owner)
    }

    pub(crate) fn replace_atomic_with_rollback(
        &self,
        path: &Path,
        bytes: &[u8],
        mode: u32,
        owner: Owner,
    ) -> io::Result<()> {
        self.target(path)?.publish_atomic(
            bytes,
            mode,
            owner,
            |_| Ok(()),
            true,
            |_step| {
                #[cfg(test)]
                {
                    let mut failure = self.atomic_write_failure.lock().unwrap();
                    if *failure == Some(_step) {
                        *failure = None;
                        return Err(io::Error::other("injected atomic replacement failure"));
                    }
                }
                Ok(())
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn fail_next_atomic_replacement(&self, step: AtomicWriteStep) {
        *self.atomic_write_failure.lock().unwrap() = Some(step);
    }

    pub(crate) fn write_atomic_before_rename(
        &self,
        path: &Path,
        bytes: &[u8],
        mode: u32,
        owner: Owner,
        before_rename: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        let path = file_path(path)?;
        self.target(&path)?
            .write_atomic_before_rename(bytes, mode, owner, before_rename)
    }

    /// Save a persistent, independent byte copy with the original attributes.
    /// Restoring a file that was missing removes the newly installed file.
    pub fn backup(&self, path: impl AsRef<Path>) -> io::Result<Backup> {
        let backup = self.plan_backup(path.as_ref())?;
        self.copy_backup(&backup)?;
        Ok(backup)
    }

    pub(crate) fn plan_backup(&self, path: &Path) -> io::Result<Backup> {
        self.plan_backup_with(path, Self::backup_path)
    }

    // Package scripts can create or replace directories under /etc/php.
    // Keep the ordinary snapshot format, but bind this restore to the trusted
    // path under the recorded root rather than a package-owned directory inode.
    pub(crate) fn plan_php_host_backup(&self, path: &Path) -> io::Result<Backup> {
        match self.plan_backup(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Backup {
                path: file_path(path)?,
                previous: None,
                directory_dev: 0,
                directory_ino: 0,
                root_identity: Some(self.root_identity),
                root_filesystem: self.root_filesystem,
                directory_filesystem: None,
                symlink: None,
            }),
            result => result,
        }
    }

    pub(crate) fn copy_php_host_backup(&self, backup: &Backup) -> io::Result<()> {
        if backup.directory_ino == 0 {
            return self.verify_php_host_backup(backup);
        }
        self.copy_backup(backup)
    }

    pub(crate) fn write_php_host_file(
        &self,
        backup: &Backup,
        bytes: &[u8],
        mode: u32,
        owner: Owner,
    ) -> io::Result<()> {
        self.validate_backup(backup)?;
        self.target(backup.path())?
            .write_atomic(bytes, mode, owner)?;
        #[cfg(test)]
        self.inject_transaction_write(backup.path(), TransactionWrite::SyncFile)?;
        Ok(())
    }

    pub(crate) fn restore_php_host_backup(&self, backup: &Backup) -> io::Result<()> {
        self.validate_backup(backup)?;
        match &backup.previous {
            Some(path) => {
                let mut source = self.target(path)?.open_existing()?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "transaction backup is missing")
                })?;
                let metadata = source.metadata()?;
                self.ensure_public_directory(backup.path.parent().ok_or_else(not_regular)?)?;
                self.target(&backup.path)?.write_atomic(
                    &mut source,
                    metadata.mode() & 0o7777,
                    owner_of(&metadata),
                )
            }
            None => match self.target(&backup.path) {
                Ok(target) => target.remove(),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            },
        }
    }

    pub(crate) fn verify_php_host_backup(&self, backup: &Backup) -> io::Result<()> {
        self.validate_backup(backup)?;
        let current = match self.target(&backup.path) {
            Ok(target) => target.open_existing()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        match (&backup.previous, current) {
            (None, None) => return Ok(()),
            (Some(path), Some(mut current)) => {
                let mut source = self.target(path)?.open_existing()?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "transaction backup is missing")
                })?;
                let old = source.metadata()?;
                let new = current.metadata()?;
                if new.mode() == old.mode()
                    && owner_of(&new) == owner_of(&old)
                    && new.len() == old.len()
                {
                    let mut remaining = old.len();
                    let mut previous = [0; 8192];
                    let mut observed = [0; 8192];
                    while remaining > 0 {
                        let n = remaining.min(previous.len() as u64) as usize;
                        source.read_exact(&mut previous[..n])?;
                        current.read_exact(&mut observed[..n])?;
                        if previous[..n] != observed[..n] {
                            return Err(io::Error::other("restored file content differs"));
                        }
                        remaining -= n as u64;
                    }
                    return Ok(());
                }
            }
            _ => (),
        }
        Err(io::Error::other(
            "restored file attributes or existence differ",
        ))
    }

    pub(crate) fn read_trusted_symlink(&self, path: &Path) -> io::Result<Option<PathBuf>> {
        self.target(path)?.read_symlink()
    }

    pub(crate) fn plan_symlink_backup(&self, path: &Path) -> io::Result<Backup> {
        let path = file_path(path)?;
        let entry = self.target(&path)?;
        let symlink = match entry.read_symlink()? {
            None => SymlinkBackup::Missing,
            Some(target) => {
                let mut id = [0; 16];
                SystemRandom::new()
                    .fill(&mut id)
                    .map_err(|_| io::Error::other("random generation unavailable"))?;
                let snapshot = format!(".stage-link-{}", data_encoding::HEXLOWER.encode(&id));
                SymlinkBackup::Present { target, snapshot }
            }
        };
        let directory = entry.directory.metadata()?;
        Ok(Backup {
            path,
            previous: None,
            directory_dev: directory.dev(),
            directory_ino: directory.ino(),
            root_identity: Some(self.root_identity),
            root_filesystem: self.root_filesystem,
            directory_filesystem: self.backup_filesystem_id(&entry.directory)?,
            symlink: Some(symlink),
        })
    }

    pub(crate) fn plan_rebuild_backup(
        &self,
        path: &Path,
        snapshot_group: &str,
        index: usize,
    ) -> io::Result<Backup> {
        self.plan_backup_with(path, |_| {
            Ok(Path::new(CONFIG_BACKUPS)
                .join(snapshot_group)
                .join(index.to_string()))
        })
    }

    fn plan_backup_with(
        &self,
        path: &Path,
        snapshot_path: impl FnOnce(&OsStr) -> io::Result<PathBuf>,
    ) -> io::Result<Backup> {
        let path = file_path(path)?;
        let target = self.target(&path)?;
        let previous = if target.exists_regular()? {
            Some(snapshot_path(&target.name)?)
        } else {
            None
        };
        let directory = target.directory.metadata()?;
        Ok(Backup {
            path,
            previous,
            directory_dev: directory.dev(),
            directory_ino: directory.ino(),
            root_identity: Some(self.root_identity),
            root_filesystem: self.root_filesystem,
            directory_filesystem: self.backup_filesystem_id(&target.directory)?,
            symlink: None,
        })
    }

    pub(crate) fn create_rebuild_snapshots(&self, backups: &[Backup]) -> io::Result<()> {
        if let Some(path) = backups.iter().find_map(|backup| backup.previous.as_deref()) {
            self.create_snapshot_group(snapshot_group(path)?)?;
        }
        Ok(())
    }

    fn create_snapshot_group(&self, group: &OsStr) -> io::Result<File> {
        let config = self.durable_private_directory(Path::new(CONFIG_BACKUPS))?;
        mkdirat(&config, group, Mode::S_IRWXU)?;
        config.sync_all()?;
        Ok(config)
    }

    pub(crate) fn copy_backup(&self, backup: &Backup) -> io::Result<()> {
        let target = self.backup_target(backup)?;
        if let Some(symlink) = &backup.symlink {
            return target.copy_symlink(symlink);
        }
        if let Some(path) = &backup.previous {
            let mut source = target.open_existing()?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "original disappeared before backup",
                )
            })?;
            let group = snapshot_group(path)?;
            let config = if group
                .as_bytes()
                .starts_with(REBUILD_SNAPSHOT_PREFIX.as_bytes())
            {
                let config = self.trusted_directory(Path::new(CONFIG_BACKUPS))?;
                check_directory(&config, 0o077)?;
                config
            } else {
                self.create_snapshot_group(group)?
            };
            let destination = Self::snapshot_target(&config, group, path)?;
            if destination.exists_regular()? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "backup already exists",
                ));
            }
            let metadata = source.metadata()?;
            if backup.has_tls_key_snapshot() {
                // The journal prevents live writes until the snapshot is durable.
                // Use its recorded name from the start so even a partial key copy
                // can be removed during recovery.
                let mut file = File::from(openat(
                    &destination.directory,
                    destination.name.as_os_str(),
                    OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC,
                    Mode::S_IRUSR | Mode::S_IWUSR,
                )?);
                io::copy(&mut source, &mut file)?;
                set_attributes(&file, metadata.mode() & 0o7777, owner_of(&metadata))?;
                file.sync_all()?;
                return destination.directory.sync_all();
            }
            destination.write_atomic(&mut source, metadata.mode() & 0o7777, owner_of(&metadata))
        } else if target.exists_regular()? {
            Err(io::Error::other("target appeared before backup"))
        } else {
            Ok(())
        }
    }

    pub(crate) fn discard_backup(&self, backup: &Backup) -> io::Result<()> {
        self.validate_backup(backup)?;
        if backup.symlink.is_some() {
            return self.discard_symlink_backup(backup);
        }
        if let Some(path) = &backup.previous {
            let base = path
                .parent()
                .and_then(Path::parent)
                .ok_or_else(not_regular)?;
            let config = match self.trusted_directory(base) {
                Ok(config) => config,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            check_directory(&config, 0o077)?;
            let group = snapshot_group(path)?;
            match Self::snapshot_target(&config, group, path) {
                Ok(target) => target.remove()?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return config.sync_all(),
                Err(error) => return Err(error),
            }
            match unlinkat(&config, group, UnlinkatFlags::RemoveDir) {
                Ok(()) | Err(Errno::ENOENT) => config.sync_all()?,
                // Rebuild snapshots share a directory.
                Err(Errno::ENOTEMPTY) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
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
        self.backup_target(backup)?
            .write_atomic(bytes, mode, owner)?;
        #[cfg(test)]
        self.inject_transaction_write(backup.path(), TransactionWrite::SyncFile)?;
        Ok(())
    }

    pub(crate) fn remove_backed_up(&self, backup: &Backup) -> io::Result<()> {
        self.backup_target(backup)?.remove()
    }

    pub(crate) fn write_backed_up_symlink(&self, backup: &Backup, next: &Path) -> io::Result<()> {
        #[cfg(test)]
        self.inject_transaction_write(backup.path(), TransactionWrite::Write)?;
        let target = self.backup_target(backup)?;
        if target.read_symlink()?.as_deref() != Some(next) {
            let staging = target.staging_dir()?;
            let link = staging.path().join("link");
            std::os::unix::fs::symlink(next, &link)?;
            File::open(staging.path())?.sync_all()?;
            fs::rename(link, target.entry_path())?;
            staging.close()?;
        }
        #[cfg(test)]
        self.inject_transaction_write(backup.path(), TransactionWrite::SyncLink)?;
        target.verify_symlink(Some(next))
    }

    pub(crate) fn restore_backup(&self, backup: &Backup) -> io::Result<()> {
        let target = self.backup_target(backup)?;
        if let Some(symlink) = &backup.symlink {
            return target.restore_symlink(symlink);
        }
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

    fn discard_symlink_backup(&self, backup: &Backup) -> io::Result<()> {
        if let Some(SymlinkBackup::Present { snapshot, .. }) = &backup.symlink {
            let target = self.backup_target(backup)?;
            match unlinkat(
                &target.directory,
                snapshot.as_str(),
                UnlinkatFlags::NoRemoveDir,
            ) {
                Ok(()) | Err(Errno::ENOENT) => target.directory.sync_all()?,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn backup_target(&self, backup: &Backup) -> io::Result<Target> {
        self.validate_backup(backup)?;
        let target = self.target(&backup.path)?;
        let current_dir = target.directory.metadata()?;
        let same_filesystem = match backup.directory_filesystem {
            Some(id) => self.backup_filesystem_id(&target.directory)? == Some(id),
            None => backup.directory_dev == current_dir.dev(),
        };
        if !same_filesystem || backup.directory_ino != current_dir.ino() {
            return Err(io::Error::other("config directory changed since backup"));
        }
        Ok(target)
    }

    pub(crate) fn validate_backup(&self, backup: &Backup) -> io::Result<()> {
        let same_root = match (backup.root_identity, backup.root_filesystem) {
            (Some((_, inode)), Some(id)) => {
                self.root_filesystem == Some(id) && self.root_identity.1 == inode
            }
            (Some(identity), None) => self.root_identity == identity,
            (None, None) => true,
            (None, Some(_)) => false,
        };
        if !same_root {
            return Err(io::Error::other(
                "backup belongs to a different filesystem root",
            ));
        }
        if file_path(&backup.path)? != backup.path {
            return Err(io::Error::other("noncanonical backup target"));
        }
        if let Some(path) = &backup.previous {
            let relative = path
                .strip_prefix(CONFIG_BACKUPS)
                .or_else(|_| path.strip_prefix(LEGACY_CONFIG_BACKUPS))
                .map_err(io::Error::other)?;
            if file_path(path)? != *path || relative.components().count() != 2 {
                return Err(io::Error::other("invalid snapshot path"));
            }
        }
        if let Some(symlink) = &backup.symlink {
            if backup.previous.is_some() {
                return Err(io::Error::other("symlink backup has a file snapshot"));
            }
            if let SymlinkBackup::Present { snapshot, .. } = symlink
                && !snapshot.strip_prefix(".stage-link-").is_some_and(|id| {
                    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            {
                return Err(io::Error::other("invalid symlink snapshot name"));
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

    fn snapshot_target(config: &File, group: &OsStr, path: &Path) -> io::Result<Target> {
        let directory = File::from(openat(config, group, DIRECTORY, Mode::empty())?);
        check_directory(&directory, 0o077)?;
        Ok(Target {
            directory,
            name: path.file_name().ok_or_else(not_regular)?.to_owned(),
        })
    }

    fn backup_path(name: &OsStr) -> io::Result<PathBuf> {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let mut id = [0; 16];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| io::Error::other("cannot generate snapshot name"))?;
        let snapshot_name = format!("{seconds}-{}", data_encoding::HEXLOWER.encode(&id));
        Ok(Path::new(CONFIG_BACKUPS).join(snapshot_name).join(name))
    }

    pub(crate) fn trusted_directory(&self, path: &Path) -> io::Result<File> {
        self.service_directory(path, geteuid().as_raw())
    }

    pub(crate) fn hosted_log_directory(&self) -> io::Result<File> {
        let contextualize =
            |path, error: io::Error| io::Error::new(error.kind(), format!("{path}: {error}"));
        let mut directory = self
            .trusted_directory(Path::new("/var"))
            .map_err(|error| contextualize("/var or its ancestors", error))?;
        for (name, path, forbidden_mode) in [
            ("log", "/var/log", 0o022),
            ("nginx", "/var/log/nginx", 0o022),
            ("domains", "/var/log/nginx/domains", 0o077),
        ] {
            directory = File::from(
                openat(&directory, name, DIRECTORY, Mode::empty())
                    .map_err(|error| contextualize(path, error.into()))?,
            );
            if let Err(error) = check_directory(&directory, forbidden_mode) {
                if path == "/var/log" && error.kind() == io::ErrorKind::PermissionDenied {
                    self.check_syslog_directory(&directory)
                        .map_err(|error| contextualize(path, error))?;
                } else {
                    return Err(contextualize(path, error));
                }
            }
        }
        Ok(directory)
    }

    fn check_syslog_directory(&self, directory: &File) -> io::Result<()> {
        let untrusted = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "group write requires an agent-owned directory and a dedicated local syslog group without an access ACL or world write",
            )
        };
        let metadata = directory.metadata()?;
        let gid = metadata.gid();
        // Ubuntu may grant its syslog daemon write access to /var/log. Use the
        // dedicated system group here only. An ACL's group bits can mask grants
        // to unrelated users and groups, so require ordinary Unix permissions.
        if metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o022 != 0o020
            || !(1..1000).contains(&gid)
            || !matches!(
                rustix::fs::fgetxattr(directory, "system.posix_acl_access", &mut [0_u8][..]),
                Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP)
            )
        {
            return Err(untrusted());
        }
        let etc = self
            .trusted_directory(Path::new("/etc"))
            .map_err(|_| untrusted())?;
        let read = |name| {
            let mut content = String::new();
            Self::open_trusted_file_at(&etc, OsStr::new(name), 0o022)?
                .read_to_string(&mut content)?;
            Ok::<_, io::Error>(content)
        };
        let passwd = read("passwd").map_err(|_| untrusted())?;
        let mut syslog_user = false;
        for line in passwd.lines() {
            let mut fields = line.split(':');
            if let (Some(name), Some(uid), Some(primary_gid)) =
                (fields.next(), fields.nth(1), fields.next())
            {
                let uid = uid.parse::<u32>().ok();
                let is_syslog = name == "syslog" && uid.is_some_and(|uid| (1..1000).contains(&uid));
                if (name == "syslog" && (!is_syslog || syslog_user))
                    || (primary_gid.parse().ok() == Some(gid) && !is_syslog && uid != Some(0))
                {
                    return Err(untrusted());
                }
                syslog_user |= is_syslog;
            }
        }
        let groups = read("group").map_err(|_| untrusted())?;
        let mut syslog_group = false;
        for line in groups.lines() {
            let mut fields = line.splitn(4, ':');
            if let (Some(name), Some(id), Some(members)) =
                (fields.next(), fields.nth(1), fields.next())
            {
                let matches_gid = id.parse().ok() == Some(gid);
                if name != "syslog" && !matches_gid {
                    continue;
                }
                if syslog_group
                    || name != "syslog"
                    || !matches_gid
                    || (!members.is_empty()
                        && !members
                            .split(',')
                            .all(|member| member == "root" || (member == "syslog" && syslog_user)))
                {
                    return Err(untrusted());
                }
                syslog_group = true;
            }
        }
        if !syslog_group {
            return Err(untrusted());
        }
        Ok(())
    }

    // Some distribution services own their configuration directories.
    // Allow only this specific service UID in addition to the agent UID.
    pub(crate) fn service_directory(&self, path: &Path, uid: u32) -> io::Result<File> {
        let mut directory = self.root.try_clone()?;
        for component in path.components() {
            if let Component::Normal(name) = component {
                check_directory_owner(&directory, 0o022, uid)?;
                directory = openat(&directory, name, DIRECTORY, Mode::empty())?.into();
            }
        }
        check_directory_owner(&directory, 0o022, uid)?;
        Ok(directory)
    }

    pub(crate) fn service_path_exists(&self, path: &Path, uid: u32) -> io::Result<bool> {
        let (parent, name) = self.service_target(path, uid)?;
        Ok(symlink_metadata_optional(&directory_path(&parent).join(name))?.is_some())
    }

    pub(crate) fn write_service_config(
        &self,
        path: &Path,
        bytes: &[u8],
        uid: u32,
    ) -> io::Result<()> {
        let (directory, name) = self.service_target(path, uid)?;
        Target { directory, name }.write_atomic(
            bytes,
            0o644,
            Owner {
                uid: geteuid().as_raw(),
                gid: getegid().as_raw(),
            },
        )
    }

    pub(crate) fn sync_service_files(
        &self,
        path: &Path,
        uid: u32,
        files: &[&str],
    ) -> io::Result<()> {
        let directory = self.service_directory(path, uid)?;
        for name in files {
            let (file, _) = open_existing_at(&directory, OsStr::new(name))?
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing service config"))?;
            file.sync_all()?;
        }
        directory.sync_all()?;
        for ancestor in path.ancestors().skip(1) {
            self.service_directory(ancestor, uid)?.sync_all()?;
        }
        Ok(())
    }

    fn service_target(&self, path: &Path, uid: u32) -> io::Result<(File, OsString)> {
        let path = file_path(path)?;
        let parent = self.service_directory(path.parent().ok_or_else(not_regular)?, uid)?;
        let name = path.file_name().ok_or_else(not_regular)?.to_owned();
        Ok((parent, name))
    }

    pub(crate) fn remove_service_tree(
        &self,
        path: &Path,
        uid: u32,
        deadline: Instant,
    ) -> io::Result<()> {
        let (parent, name) = self.service_target(path, uid)?;
        let root = File::from(open_same_mount(&parent, &name)?);
        check_directory_owner(&root, 0o022, uid)?;
        let meta = root.metadata()?;
        while !remove_account_tree_batch(&root, meta.dev(), deadline, 4096)? {}
        open_tree_directory(&parent, &name, meta.dev(), meta.ino())?;
        unlinkat(&parent, name.as_os_str(), UnlinkatFlags::RemoveDir)?;
        parent.sync_all()
    }

    pub(crate) fn remove_empty_service_directory(&self, path: &Path, uid: u32) -> io::Result<()> {
        let (parent, name) = match self.service_target(path, uid) {
            Ok(target) => target,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        match unlinkat(&parent, name.as_os_str(), UnlinkatFlags::RemoveDir) {
            Ok(()) | Err(Errno::ENOENT) | Err(Errno::ENOTEMPTY) => parent.sync_all(),
            Err(error) => Err(error.into()),
        }
    }

    // Debian permits the postgres group to write its log and socket directories.
    pub(crate) fn postgresql_entries(
        &self,
        path: &Path,
        owner: Owner,
        matches: impl Fn(&OsStr) -> bool,
        remove: bool,
    ) -> io::Result<bool> {
        let (parent, name) = match self.service_target(path, owner.uid) {
            Ok(target) => target,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let directory = match openat(&parent, name.as_os_str(), DIRECTORY, Mode::empty()) {
            Ok(directory) => File::from(directory),
            Err(Errno::ENOENT) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let info = directory.metadata()?;
        let forbidden = if info.gid() == owner.gid {
            0o002
        } else {
            0o022
        };
        check_directory_owner(&directory, forbidden, owner.uid)?;
        let mut found = false;
        for entry in fs::read_dir(directory_path(&directory))? {
            let name = entry?.file_name();
            if matches(&name) {
                found = true;
                if remove {
                    match unlinkat(&directory, name.as_os_str(), UnlinkatFlags::NoRemoveDir) {
                        Ok(()) | Err(Errno::ENOENT) => (),
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
        if remove {
            directory.sync_all()?;
        }
        Ok(found)
    }

    pub(crate) fn verify_service_config(
        &self,
        path: &Path,
        expected: &[u8],
        uid: u32,
    ) -> io::Result<()> {
        let (directory, name) = self.service_target(path, uid)?;
        let (file, _) = open_existing_at(&directory, &name)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing service config"))?;
        let mut actual = Vec::with_capacity(expected.len() + 1);
        (&file)
            .take((expected.len() + 1) as u64)
            .read_to_end(&mut actual)?;
        if actual != expected {
            return Err(io::Error::other("unexpected service config contents"));
        }
        file.sync_all()?;
        directory.sync_all()
    }

    pub(crate) fn ensure_public_directory(&self, path: &Path) -> io::Result<PathBuf> {
        let path = file_path(path)?;
        let parent = self.trusted_directory(path.parent().ok_or_else(not_regular)?)?;
        let name = path.file_name().ok_or_else(not_regular)?;
        let created = match mkdirat(&parent, name, Mode::from_bits_truncate(0o755)) {
            Ok(()) => true,
            Err(Errno::EEXIST) => false,
            Err(error) => return Err(error.into()),
        };
        let child = File::from(openat(&parent, name, DIRECTORY, Mode::empty())?);
        check_directory(&child, 0o022)?;
        if created {
            child.set_permissions(Permissions::from_mode(0o755))?;
            child.sync_all()?;
        }
        parent.sync_all()?;
        fs::read_link(directory_path(&child))
    }

    pub(crate) fn path_exists(&self, path: &Path) -> io::Result<bool> {
        self.service_path_exists(path, geteuid().as_raw())
    }

    pub(crate) fn replace_from_reserved_file(
        &self,
        directory: &Path,
        staged: &str,
        destination: &str,
        bytes: &[u8],
    ) -> io::Result<()> {
        let directory = self.trusted_directory(directory)?;
        let mut file = File::from(openat(
            &directory,
            staged,
            OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?);
        let info = file.metadata()?;
        if !info.is_file()
            || info.uid() != geteuid().as_raw()
            || info.mode() & 0o022 != 0
            || info.nlink() != 1
            || info.len() != bytes.len() as u64
        {
            return Err(io::Error::other("invalid reserved file"));
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        renameat(&directory, staged, &directory, destination)?;
        directory.sync_all()
    }

    /// Publish an already synced, validated candidate in the target directory.
    pub(crate) fn publish_staged(&self, staged: &Path, backup: &Backup) -> io::Result<()> {
        let target = self.backup_target(backup)?;
        let name = staged.file_name().ok_or_else(not_regular)?;
        if staged.parent() != backup.path().parent() || !exists_regular_at(&target.directory, name)?
        {
            return Err(not_regular());
        }
        self.open_trusted_file(staged, 0o022)?;
        target.exists_regular()?;
        renameat(
            &target.directory,
            name,
            &target.directory,
            target.name.as_os_str(),
        )?;
        self.sync_published(backup)
    }

    pub(crate) fn sync_published(&self, backup: &Backup) -> io::Result<()> {
        self.backup_target(backup)?.directory.sync_all()?;
        #[cfg(test)]
        self.inject_transaction_write(backup.path(), TransactionWrite::SyncFile)?;
        Ok(())
    }

    pub(crate) fn quarantine_file(&self, path: &Path, suffix: &str) -> io::Result<()> {
        let directory = self.trusted_directory(path.parent().ok_or_else(not_regular)?)?;
        let name = path.file_name().ok_or_else(not_regular)?;
        let mut quarantine = name.to_os_string();
        quarantine.push(suffix);
        match renameat(&directory, name, &directory, quarantine.as_os_str()) {
            Ok(()) | Err(Errno::ENOENT) => directory.sync_all(),
            Err(error) => Err(error.into()),
        }
    }

    /// Resolve a config entry within this root without opening its contents.
    pub(crate) fn resolved_config_path(&self, path: &Path) -> io::Result<PathBuf> {
        let path = file_path(path)?;
        let file = File::from(openat2(
            self.root.as_ref(),
            &path,
            OpenHow::new()
                .flags(OFlag::O_PATH | OFlag::O_CLOEXEC)
                .resolve(ResolveFlag::RESOLVE_IN_ROOT | ResolveFlag::RESOLVE_NO_MAGICLINKS),
        )?);
        if !file.metadata()?.is_file() {
            return Err(not_regular());
        }
        let root = fs::read_link(directory_path(&self.root))?;
        let target = fs::read_link(directory_path(&file))?;
        Ok(Path::new("/").join(target.strip_prefix(root).map_err(io::Error::other)?))
    }

    pub(crate) fn shadow_prefix(&self) -> io::Result<Option<PathBuf>> {
        let root = self.root.metadata()?;
        let host = fs::metadata("/")?;
        Ok(
            ((root.dev(), root.ino()) != (host.dev(), host.ino())).then(|| {
                PathBuf::from(format!(
                    "/proc/{}/fd/{}",
                    std::process::id(),
                    self.root.as_raw_fd()
                ))
            }),
        )
    }

    pub(crate) fn create_account_home(
        &self,
        user: &str,
        owner: Owner,
        web_gid: u32,
    ) -> io::Result<File> {
        self.create_account_home_with_sync(user, owner, web_gid, |home, parent| {
            home.sync_all()?;
            parent.sync_all()
        })
    }

    fn create_account_home_with_sync(
        &self,
        user: &str,
        owner: Owner,
        web_gid: u32,
        sync: impl FnOnce(&File, &File) -> io::Result<()>,
    ) -> io::Result<File> {
        let parent = self.trusted_directory(Path::new("/home"))?;
        let home = account_directory(&parent, user)?;
        let metadata = home.metadata()?;
        let web_owner = Owner {
            uid: owner.uid,
            gid: web_gid,
        };
        if metadata.uid() == geteuid().as_raw() && matches!(metadata.mode() & 0o7777, 0o700 | 0o711)
        {
            let web = account_directory(&home, "web")?;
            set_attributes(&web, 0o750, web_owner)?;
            web.sync_all()?;
            home.set_permissions(Permissions::from_mode(0o711))?;
            set_attributes(&home, 0o711, owner)?;
        } else if owner_of(&metadata) != owner || metadata.mode() & 0o7777 != 0o711 {
            return Err(io::Error::other(
                "account home has unexpected ownership or permissions",
            ));
        }
        // A retry can reach this point after chown succeeded but a sync failed.
        sync(&home, &parent)?;
        Ok(home)
    }

    pub(crate) fn open_account_home(
        &self,
        user: &str,
        owner: Owner,
        provisioning_home: bool,
    ) -> io::Result<Option<File>> {
        let parent = self.trusted_directory(Path::new("/home"))?;
        open_account_home(&parent, user, owner, provisioning_home)
    }

    pub(crate) fn has_account_home(
        &self,
        user: &str,
        owner: Owner,
        provisioning_home: bool,
    ) -> io::Result<bool> {
        if self
            .open_account_home(user, owner, provisioning_home)?
            .is_some()
        {
            return Ok(true);
        }
        match self.trusted_directory(Path::new(DELETING_HOMES)) {
            Ok(directory) => {
                check_directory(&directory, 0o077)?;
                Ok(open_account_home(&directory, user, owner, provisioning_home)?.is_some())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn quarantine_account_home(
        &self,
        user: &str,
        owner: Owner,
        provisioning_home: bool,
        deadline: Instant,
    ) -> io::Result<()> {
        check_home_deadline(deadline)?;
        self.check_account_mounts(user)?;
        let parent = self.trusted_directory(Path::new("/home"))?;
        let quarantine = self.private_directory(Path::new(DELETING_HOMES))?;
        let original = open_account_home(&parent, user, owner, provisioning_home)?;
        let moved = open_account_home(&quarantine, user, owner, provisioning_home)?;
        if original.is_some() && moved.is_some() {
            return Err(io::Error::other(
                "both account home and quarantined home exist",
            ));
        }
        if original.is_some() {
            // Mountinfo covers nested mounts, including same-device bind
            // mounts, without enumerating tenant-controlled files.
            check_home_deadline(deadline)?;
            renameat(&parent, user, &quarantine, user)?;
        }
        // Repeat both syncs on retry, including after a prior rename succeeded
        // with an uncertain outcome.
        quarantine.sync_all()?;
        parent.sync_all()
    }

    pub(crate) fn restore_quarantined_home(
        &self,
        user: &str,
        owner: Owner,
        provisioning_home: bool,
        home_required: bool,
    ) -> io::Result<()> {
        self.check_account_mounts(user)?;
        let parent = self.trusted_directory(Path::new("/home"))?;
        let original_exists = open_account_home(&parent, user, owner, provisioning_home)?.is_some();
        let mut restored = original_exists;
        let quarantine = self
            .trusted_directory(Path::new(DELETING_HOMES))
            .and_then(|directory| {
                check_directory(&directory, 0o077)?;
                Ok(directory)
            });
        match quarantine {
            Ok(directory) => {
                if open_account_home(&directory, user, owner, provisioning_home)?.is_some() {
                    if original_exists {
                        return Err(io::Error::other(
                            "both account home and quarantined home exist",
                        ));
                    }
                    renameat(&directory, user, &parent, user)?;
                    restored = true;
                }
                // Sync on retries too, including a completed rename with an
                // uncertain persistence result.
                directory.sync_all()?;
            }
            Err(error) if original_exists || error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        if home_required && !restored {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "required account home /home/{user} cannot be restored: live and quarantine paths are both missing"
                ),
            ));
        }
        parent.sync_all()
    }

    pub(crate) fn remove_quarantined_home(
        &self,
        user: &str,
        owner: Owner,
        provisioning_home: bool,
        deadline: Instant,
        remaining: usize,
    ) -> io::Result<bool> {
        check_home_deadline(deadline)?;
        self.check_account_mounts(user)?;
        if self
            .open_account_home(user, owner, provisioning_home)?
            .is_some()
        {
            return Err(io::Error::other("account home is still at its live path"));
        }
        let quarantine = self.private_directory(Path::new(DELETING_HOMES))?;
        if let Some(home) = open_account_home(&quarantine, user, owner, provisioning_home)? {
            let device = home.metadata()?.dev();
            if !remove_account_tree_batch(&home, device, deadline, remaining)? {
                return Ok(false);
            }
            check_home_deadline(deadline)?;
            unlinkat(&quarantine, user, UnlinkatFlags::RemoveDir)?;
        }
        quarantine.sync_all()?;
        Ok(true)
    }

    /// Bind mounts may share the home's device. Check mountinfo before any
    /// destructive work; unreadable or malformed inventory also fails closed.
    pub(crate) fn check_account_mounts(&self, user: &str) -> io::Result<()> {
        let homes = [
            Path::new("/home").join(user),
            Path::new(DELETING_HOMES).join(user),
        ];
        let mounts = fs::read(self.system_path("/proc/self/mountinfo"))?;
        for line in mounts
            .split(|&byte| byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            let fields: Vec<_> = line.split(|&byte| byte == b' ').collect();
            if fields.len() < 10 || !fields[6..].contains(&b"-".as_slice()) {
                return Err(io::Error::other("invalid /proc/self/mountinfo"));
            }
            let mount = decode_mount_path(fields[4])?;
            if homes.iter().any(|home| mount.starts_with(home)) {
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    format!(
                        "refusing account deletion: mount point at {} must be unmounted first",
                        mount.display()
                    ),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn protected_names(&self, path: &Path) -> io::Result<Vec<OsString>> {
        let directory = self.trusted_directory(path)?;
        let mut names = fs::read_dir(directory_path(&directory))?
            .map(|entry| Ok(entry?.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort_unstable();
        Ok(names)
    }

    /// The caller holds the lock for the private state being written here.
    pub(crate) fn private_names_recovering_atomic_writes(
        &self,
        path: &Path,
    ) -> io::Result<Vec<OsString>> {
        let directory = match self.trusted_directory(path) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        check_directory(&directory, 0o077)?;
        let mut names = Vec::new();
        for entry in fs::read_dir(directory_path(&directory))? {
            let entry = entry?;
            let name = entry.file_name();
            if name.as_encoded_bytes().starts_with(b".lpanel-") {
                if entry.file_type()?.is_dir() {
                    remove_atomic_staging(&directory, &name)?;
                } else {
                    unlinkat(&directory, name.as_os_str(), UnlinkatFlags::NoRemoveDir)?;
                }
            } else {
                names.push(name);
            }
        }
        directory.sync_all()?;
        names.sort_unstable();
        Ok(names)
    }

    pub(crate) fn private_directory(&self, path: &Path) -> io::Result<File> {
        self.ensure_protected_directory(path, 0o077, false)
    }

    pub(crate) fn apt_workspace(&self) -> io::Result<tempfile::TempDir> {
        let parent = self.private_directory(Path::new(APT_WORKSPACES))?;
        // Pass a host path to APT so both the agent and systemd units can open it.
        let parent_path = fs::read_link(directory_path(&parent))?;
        tempfile::Builder::new()
            .prefix(APT_WORKSPACE_PREFIX)
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(parent_path)
    }

    // Startup calls this under the configuration lock after package recovery.
    pub(crate) fn cleanup_apt_workspaces(&self) -> io::Result<()> {
        let path = Path::new(APT_WORKSPACES);
        let directory = match self.trusted_directory(path) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        check_directory(&directory, 0o077)?;
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        for entry in fs::read_dir(directory_path(&directory))? {
            let entry = entry?;
            let name = entry.file_name();
            if staging_name(&name, APT_WORKSPACE_PREFIX.as_bytes()) && entry.file_type()?.is_dir() {
                self.remove_service_tree(&path.join(name), geteuid().as_raw(), deadline)?;
            }
        }
        Ok(())
    }

    pub(crate) fn durable_private_directory(&self, path: &Path) -> io::Result<File> {
        self.ensure_protected_directory(path, 0o077, true)
    }

    pub(crate) fn durable_protected_directory(&self, path: &Path) -> io::Result<File> {
        self.ensure_protected_directory(path, 0o022, true)
    }

    #[cfg(test)]
    pub(crate) fn fail_next_protected_directory_parent_sync(&self, child: &'static str) {
        *self.protected_directory_sync_failure.lock().unwrap() = Some(child);
    }

    fn ensure_protected_directory(
        &self,
        path: &Path,
        forbidden_mode: u32,
        sync_parents: bool,
    ) -> io::Result<File> {
        let mut directory = self.root.try_clone()?;
        for component in path.components() {
            if let Component::Normal(name) = component {
                check_directory(&directory, 0o022)?;
                let created = match mkdirat(&directory, name, Mode::S_IRWXU) {
                    Ok(()) => true,
                    Err(Errno::EEXIST) => false,
                    Err(error) => return Err(error.into()),
                };
                // A previous mkdir may have succeeded before its parent sync failed.
                if created || sync_parents {
                    #[cfg(test)]
                    {
                        let mut failure = self.protected_directory_sync_failure.lock().unwrap();
                        if failure.is_some_and(|child| name == child) {
                            *failure = None;
                            return Err(io::Error::other(
                                "injected protected directory sync failure",
                            ));
                        }
                    }
                    directory.sync_all()?;
                }
                directory = openat(&directory, name, DIRECTORY, Mode::empty())?.into();
            }
        }
        check_directory(&directory, forbidden_mode)?;
        Ok(directory)
    }

    fn journal_directory(&self) -> io::Result<File> {
        self.private_directory(Path::new(JOURNAL_DIR))
    }

    pub(crate) fn journals(&self) -> io::Result<Vec<PathBuf>> {
        let directory = self.journal_directory()?;
        Self::journal_entries(&directory)
    }

    // The caller holds the cross-process configuration lock. Only unpublished
    // scratch entries in this private directory belong to this cleanup.
    pub(crate) fn remove_orphan_journal_staging(&self) -> io::Result<()> {
        let directory = self.journal_directory()?;
        for entry in fs::read_dir(directory_path(&directory))? {
            let entry = entry?;
            let name = entry.file_name();
            if (staging_name(&name, b".pending-") || staging_name(&name, b".pending-rebuild-"))
                && entry.file_type()?.is_file()
            {
                unlinkat(&directory, name.as_os_str(), UnlinkatFlags::NoRemoveDir)?;
            } else if staging_name(&name, b".lpanel-") && entry.file_type()?.is_dir() {
                remove_atomic_staging(&directory, &name)?;
            }
        }
        directory.sync_all()
    }

    fn journal_entries(directory: &File) -> io::Result<Vec<PathBuf>> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(directory_path(directory))? {
            let name = entry?.file_name();
            if Path::new(&name).extension().is_some_and(|ext| {
                ext == "json"
                    || ext == COMMIT_GUARD_EXTENSION
                    || ext == RESTART_GUARD_EXTENSION
                    || ext == PHP_PACKAGE_GUARD_EXTENSION
            }) {
                paths.push(Path::new(JOURNAL_DIR).join(name));
            }
        }
        paths.sort();
        Ok(paths)
    }

    pub(crate) fn create_journal(&self, bytes: &[u8], rebuild: bool) -> io::Result<PathBuf> {
        let directory = self.journal_directory()?;
        let mut temporary = tempfile::Builder::new()
            .prefix(if rebuild {
                REBUILD_JOURNAL_PREFIX
            } else {
                ".pending-"
            })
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
        let limit = if path.file_name().is_some_and(|name| {
            name.as_encoded_bytes()
                .starts_with(REBUILD_JOURNAL_PREFIX.as_bytes())
        }) {
            MAX_REBUILD_JOURNAL_BYTES
        } else {
            MAX_JOURNAL_BYTES
        };
        let source = self
            .target(path)?
            .open_existing()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing journal"))?;
        let metadata = source.metadata()?;
        if metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o7777 != 0o600
            || metadata.len() > limit as u64
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted transaction journal",
            ));
        }
        let mut bytes = Vec::new();
        source.take(limit as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(io::Error::other("transaction journal exceeds size limit"));
        }
        Ok(bytes)
    }

    pub(crate) fn store_journal(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        self.inject_transaction_write(path, TransactionWrite::Write)?;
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
        self.target(path)?.remove()?;
        #[cfg(test)]
        self.inject_transaction_write(path, TransactionWrite::Remove)?;
        Ok(())
    }

    /// Queue agent operations on this root before taking the activation lock.
    pub(crate) async fn lock_local_configuration(&self) -> OwnedMutexGuard<()> {
        self.config_lock.clone().lock_owned().await
    }

    /// Lock the same directory inode as panel activation. Make its path durable
    /// before a writer can publish a transaction journal or restart guard.
    pub(crate) fn lock_configuration(&self) -> io::Result<Flock<File>> {
        let directory = self.durable_private_directory(Path::new(JOURNAL_DIR))?;
        Flock::lock(directory, FlockArg::LockExclusiveNonblock).map_err(|(_, error)| error.into())
    }

    pub(crate) fn author_agent_start_requested(&self) -> io::Result<bool> {
        let directory = self.journal_directory()?;
        let journal = File::from(openat(
            &directory,
            "system-nginx.restart",
            DIRECTORY,
            Mode::empty(),
        )?);
        check_directory(&journal, 0o077)?;
        let Some((marker, metadata)) =
            open_existing_at(&journal, OsStr::new("author-agent-start"))?
        else {
            return Ok(false);
        };
        if metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted author agent start marker",
            ));
        }
        match Flock::lock(marker, FlockArg::LockSharedNonblock) {
            Ok(_) => Ok(false),
            Err((_, Errno::EWOULDBLOCK)) => Ok(true),
            Err((_, error)) => Err(error.into()),
        }
    }

    /// A planner can hold the configuration lock without creating or replaying journals.
    pub(crate) fn lock_configuration_for_read(&self) -> io::Result<Option<Flock<File>>> {
        self.lock_configuration_for_inspection(|_| false)
    }

    pub(crate) fn lock_configuration_for_schedule(&self) -> io::Result<Option<Flock<File>>> {
        self.lock_configuration_for_inspection(|path| crate::config_txn::is_queue_drain(self, path))
    }

    fn lock_configuration_for_inspection(
        &self,
        readable_journal: impl FnOnce(&Path) -> bool,
    ) -> io::Result<Option<Flock<File>>> {
        let directory = match self.trusted_directory(Path::new(JOURNAL_DIR)) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        check_directory(&directory, 0o077)?;
        let lock = Flock::lock(directory, FlockArg::LockSharedNonblock)
            .map_err(|(_, error)| io::Error::from(error))?;
        let journals = Self::journal_entries(&lock)?;
        if !(journals.is_empty() || matches!(journals.as_slice(), [path] if readable_journal(path)))
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "configuration recovery is pending",
            ));
        }
        Ok(Some(lock))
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

fn open_existing_at(directory: &File, name: &OsStr) -> io::Result<Option<(File, fs::Metadata)>> {
    if !exists_regular_at(directory, name)? {
        return Ok(None);
    }
    let file = File::from(openat(
        directory,
        name,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(not_regular());
    }
    Ok(Some((file, metadata)))
}

fn exists_regular_at(directory: &File, name: &OsStr) -> io::Result<bool> {
    match fstatat(directory, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT == SFlag::S_IFREG => {
            Ok(true)
        }
        Ok(_) => Err(not_regular()),
        Err(Errno::ENOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AtomicWriteStep {
    Write,
    SyncFile,
    SyncBackup,
    Rename,
    SyncDirectory,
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

    fn read_symlink(&self) -> io::Result<Option<PathBuf>> {
        let path = self.entry_path();
        let Some(metadata) = symlink_metadata_optional(&path)? else {
            return Ok(None);
        };
        if !metadata.is_symlink() || metadata.uid() != geteuid().as_raw() {
            return Err(io::Error::other("expected a trusted symlink"));
        }
        fs::read_link(path).map(Some)
    }

    fn verify_symlink(&self, expected: Option<&Path>) -> io::Result<()> {
        if self.read_symlink()?.as_deref().map(Path::as_os_str) != expected.map(Path::as_os_str) {
            return Err(io::Error::other("unexpected symlink target"));
        }
        self.directory.sync_all()
    }

    fn copy_symlink(&self, backup: &SymlinkBackup) -> io::Result<()> {
        match backup {
            SymlinkBackup::Missing => self.verify_symlink(None),
            SymlinkBackup::Present { target, snapshot } => {
                self.verify_symlink(Some(target))?;
                // Keep the old inode in the same directory so rollback needs no allocation.
                linkat(
                    &self.directory,
                    self.name.as_os_str(),
                    &self.directory,
                    snapshot.as_str(),
                    AtFlags::empty(),
                )?;
                self.directory.sync_all()
            }
        }
    }

    fn restore_symlink(&self, backup: &SymlinkBackup) -> io::Result<()> {
        let current = self.read_symlink()?;
        match backup {
            SymlinkBackup::Missing => self.remove_symlink(),
            SymlinkBackup::Present { target, snapshot } => {
                if current.as_deref().map(Path::as_os_str) != Some(target.as_os_str()) {
                    let restored = (|| {
                        let staged = directory_path(&self.directory).join(snapshot);
                        if fs::read_link(&staged)?.as_os_str() != target.as_os_str() {
                            return Err(io::Error::other("unexpected symlink snapshot target"));
                        }
                        renameat(
                            &self.directory,
                            snapshot.as_str(),
                            &self.directory,
                            self.name.as_os_str(),
                        )?;
                        Ok(())
                    })();
                    if let Err(error) = restored {
                        // Withdraw the uncommitted link and keep its journal for recovery.
                        if current.is_some()
                            && let Err(withdrawal) = self.remove_symlink()
                        {
                            tracing::error!(link = ?self.name, %withdrawal, "could not withdraw tool link");
                        }
                        return Err(error);
                    }
                }
                self.verify_symlink(Some(target))
            }
        }
    }

    fn remove_symlink(&self) -> io::Result<()> {
        if self.read_symlink()?.is_some() {
            unlinkat(
                &self.directory,
                self.name.as_os_str(),
                UnlinkatFlags::NoRemoveDir,
            )?;
        }
        self.verify_symlink(None)
    }

    fn open_existing(&self) -> io::Result<Option<File>> {
        Ok(open_existing_at(&self.directory, &self.name)?.map(|(file, _)| file))
    }

    fn exists_regular(&self) -> io::Result<bool> {
        exists_regular_at(&self.directory, &self.name)
    }

    fn write_atomic(&self, content: impl Read, mode: u32, owner: Owner) -> io::Result<()> {
        self.write_atomic_before_rename(content, mode, owner, |_| Ok(()))
    }

    fn write_atomic_before_rename(
        &self,
        content: impl Read,
        mode: u32,
        owner: Owner,
        before_rename: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        self.publish_atomic(content, mode, owner, before_rename, false, |_| Ok(()))
    }

    fn publish_atomic(
        &self,
        mut content: impl Read,
        mode: u32,
        owner: Owner,
        before_rename: impl FnOnce(&File) -> io::Result<()>,
        rollback: bool,
        step: impl Fn(AtomicWriteStep) -> io::Result<()>,
    ) -> io::Result<()> {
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
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged_path)?;
        step(AtomicWriteStep::Write)?;
        io::copy(&mut content, &mut temporary)?;
        set_attributes(&temporary, mode, owner)?;
        step(AtomicWriteStep::SyncFile)?;
        temporary.sync_all()?;
        before_rename(&temporary)?;
        let entry = self.entry_path();
        let previous = staging.path().join("previous");
        if rollback {
            // Reserve the rollback inode before publishing, including on a full filesystem.
            fs::hard_link(&entry, &previous)?;
            step(AtomicWriteStep::SyncBackup)?;
            File::open(staging.path())?.sync_all()?;
        }
        step(AtomicWriteStep::Rename)?;
        fs::rename(staged_path, &entry)?;
        if !rollback {
            staging.close()?;
            return self.directory.sync_all();
        }
        if let Err(error) =
            step(AtomicWriteStep::SyncDirectory).and_then(|()| self.directory.sync_all())
        {
            // The caller retains the earlier commit in its other slot. If the
            // candidate slot cannot be restored, withdraw it instead.
            fs::rename(&previous, &entry)
                .or_else(|_| fs::remove_file(&entry))
                .and_then(|()| self.directory.sync_all())
                .map_err(|restore| {
                    io::Error::other(format!(
                        "publication failed: {error}; could not persist rollback: {restore}"
                    ))
                })?;
            return Err(error);
        }
        Ok(())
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

fn symlink_metadata_optional(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn account_directory(parent: &File, name: &str) -> io::Result<File> {
    match mkdirat(parent, name, Mode::S_IRWXU) {
        Ok(()) | Err(Errno::EEXIST) => (),
        Err(error) => return Err(error.into()),
    }
    Ok(openat(parent, name, DIRECTORY, Mode::empty())?.into())
}

pub(crate) fn open_account_home(
    parent: &File,
    user: &str,
    owner: Owner,
    provisioning_home: bool,
) -> io::Result<Option<File>> {
    let home = match open_same_mount(parent, OsStr::new(user)) {
        Ok(fd) => File::from(fd),
        Err(Errno::ENOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = home.metadata()?;
    let agent_owned = provisioning_home
        && metadata.uid() == geteuid().as_raw()
        && matches!(metadata.mode() & 0o7777, 0o700 | 0o711);
    if owner_of(&metadata) != owner && !agent_owned {
        return Err(io::Error::other("account home has unexpected ownership"));
    }
    Ok(Some(home))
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
    check_directory_owner(directory, forbidden_mode, geteuid().as_raw())
}

fn check_directory_owner(directory: &File, forbidden_mode: u32, uid: u32) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if (metadata.uid() != geteuid().as_raw() && metadata.uid() != uid)
        || metadata.mode() & forbidden_mode != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted config or backup directory",
        ));
    }
    Ok(())
}

pub(crate) fn directory_path(directory: &File) -> PathBuf {
    // Keep the parent pinned while tempfile creates and renames entries in it.
    Path::new("/proc/self/fd").join(directory.as_raw_fd().to_string())
}

#[cfg(test)]
pub(crate) fn test_syslog_directory(root: &Path) {
    // Setting an arbitrary system GID requires root. Unprivileged runs still
    // exercise the same callers with the standard non-writable ancestor.
    if !geteuid().is_root() {
        return;
    }
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(
        root.join("etc/passwd"),
        "syslog:x:104:110::/nonexistent:/usr/sbin/nologin\n",
    )
    .unwrap();
    fs::write(root.join("etc/group"), "syslog:x:110:\n").unwrap();
    let log = File::open(root.join("var/log")).unwrap();
    fchown(&log, None, Some(Gid::from_raw(110))).unwrap();
    log.set_permissions(Permissions::from_mode(0o775)).unwrap();
}

#[cfg(test)]
mod hosted_log_tests {
    use super::*;

    #[test]
    fn only_the_syslog_ancestor_can_be_group_writable() {
        let root = tempfile::tempdir().unwrap();
        let logs = root.path().join("var/log");
        let nginx = logs.join("nginx");
        let domains = nginx.join("domains");
        fs::create_dir_all(&domains).unwrap();
        fs::set_permissions(&domains, Permissions::from_mode(0o700)).unwrap();
        test_syslog_directory(root.path());
        let fs = FsRoot::new(root.path()).unwrap();
        fs.hosted_log_directory().unwrap();
        if geteuid().is_root() {
            assert_eq!(fs::metadata(&logs).unwrap().mode() & 0o777, 0o775);
            // The special case never applies to configuration and backup walks.
            assert!(
                fs.trusted_directory(Path::new("/var/log/nginx/domains"))
                    .is_err()
            );
        }

        for (path, mode, logical) in [
            (&nginx, 0o775, "/var/log/nginx:"),
            (&domains, 0o770, "/var/log/nginx/domains:"),
            (&logs, 0o777, "/var/log:"),
        ] {
            let original = fs::metadata(path).unwrap().permissions();
            fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
            let error = fs.hosted_log_directory().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(error.to_string().starts_with(logical));
            fs::set_permissions(path, original).unwrap();
        }
    }

    #[test]
    fn rejects_tenant_access_to_the_syslog_ancestor() {
        let root = tempfile::tempdir().unwrap();
        let logs = root.path().join("var/log");
        fs::create_dir_all(logs.join("nginx/domains")).unwrap();
        fs::set_permissions(logs.join("nginx/domains"), Permissions::from_mode(0o700)).unwrap();
        test_syslog_directory(root.path());
        let fs = FsRoot::new(root.path()).unwrap();
        let group = root.path().join("etc/group");
        let passwd = root.path().join("etc/passwd");
        if geteuid().is_root() {
            fs.hosted_log_directory().unwrap();
            for record in ["syslog:x:110:alice\n", "syslog:x:110:\nlpanel:x:110:\n"] {
                fs::write(&group, record).unwrap();
                assert_eq!(
                    fs.hosted_log_directory().unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
            }
            fs::write(&group, "syslog:x:110:\n").unwrap();
            fs::write(
                &passwd,
                "syslog:x:104:110::/:/bin/false\nalice:x:2001:110::/:/bin/false\n",
            )
            .unwrap();
            assert_eq!(
                fs.hosted_log_directory().unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            let log = File::open(&logs).unwrap();
            fchown(&log, None, Some(Gid::from_raw(2001))).unwrap();
        }
        fs::set_permissions(&logs, Permissions::from_mode(0o775)).unwrap();
        assert_eq!(
            fs.hosted_log_directory().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn rejects_a_tenant_acl_on_the_syslog_ancestor() {
        if !geteuid().is_root() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let logs = root.path().join("var/log");
        fs::create_dir_all(logs.join("nginx/domains")).unwrap();
        fs::set_permissions(logs.join("nginx/domains"), Permissions::from_mode(0o700)).unwrap();
        test_syslog_directory(root.path());
        let fs = FsRoot::new(root.path()).unwrap();
        fs.hosted_log_directory().unwrap();

        let mut acl = 2_u32.to_le_bytes().to_vec();
        for (tag, mode, id) in [
            (1_u16, 7_u16, u32::MAX), // owner
            (2, 7, 2001),             // named tenant user
            (4, 7, u32::MAX),         // owning group
            (16, 7, u32::MAX),        // mask
            (32, 5, u32::MAX),        // other
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(mode.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        let directory = File::open(&logs).unwrap();
        match rustix::fs::fsetxattr(
            &directory,
            "system.posix_acl_access",
            &acl,
            rustix::fs::XattrFlags::empty(),
        ) {
            Ok(()) => assert_eq!(
                fs.hosted_log_directory().unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            ),
            Err(rustix::io::Errno::NOTSUP) => (),
            Err(error) => panic!("could not install the test ACL: {error}"),
        }
    }
}

fn staging_name(name: &OsStr, prefix: &[u8]) -> bool {
    name.as_bytes()
        .strip_prefix(prefix)
        .is_some_and(|suffix| suffix.len() == 6 && suffix.iter().all(u8::is_ascii_alphanumeric))
}

fn remove_atomic_staging(directory: &File, name: &OsStr) -> io::Result<()> {
    let staging = File::from(open_same_mount(directory, name)?);
    check_directory(&staging, 0o077)?;
    match unlinkat(&staging, "content", UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => (),
        Err(error) => return Err(error.into()),
    }
    unlinkat(directory, name, UnlinkatFlags::RemoveDir)?;
    Ok(())
}

fn snapshot_group(path: &Path) -> io::Result<&OsStr> {
    path.parent()
        .and_then(Path::file_name)
        .ok_or_else(not_regular)
}

fn not_regular() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "target must be a regular file")
}

fn decode_mount_path(bytes: &[u8]) -> io::Result<PathBuf> {
    let mut decoded = Vec::new();
    let mut rest = bytes;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'\\' {
            let escape = rest
                .get(1..4)
                .ok_or_else(|| io::Error::other("invalid mountinfo escape"))?;
            let value = match escape {
                b"040" => b' ',
                b"011" => b'\t',
                b"012" => b'\n',
                b"134" => b'\\',
                _ => return Err(io::Error::other("invalid mountinfo escape")),
            };
            decoded.push(value);
            rest = &rest[4..];
        } else {
            decoded.push(byte);
            rest = tail;
        }
    }
    let path = Path::new(OsStr::from_bytes(&decoded));
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(io::Error::other("invalid mount point"));
    }
    Ok(path.to_owned())
}

fn check_home_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "account home operation timed out",
        ))
    } else {
        Ok(())
    }
}

// Walk depth first without collecting a directory's entries or retaining a
// descriptor per level. Each batch unlinks up to `remaining` entries. On retry
// the entries still present in the quarantined tree are the remaining work.
pub(crate) fn remove_account_tree_batch(
    root: &File,
    device: u64,
    deadline: Instant,
    mut remaining: usize,
) -> io::Result<bool> {
    check_tree_device(root.metadata()?.dev(), device)?;
    let mut directory = root.try_clone()?;
    let mut parents = Vec::<(OsString, u64)>::new();
    loop {
        check_home_deadline(deadline)?;
        let mut child = None;
        let entries = nix::dir::Dir::openat(&directory, ".", DIRECTORY, Mode::empty())?;
        for entry in entries {
            check_home_deadline(deadline)?;
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            if remaining == 0 {
                directory.sync_all()?;
                return Ok(false);
            }
            let stat = fstatat(&directory, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
            check_tree_device(stat.st_dev, device)?;
            if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT == SFlag::S_IFDIR {
                child = Some((OsStr::from_bytes(name.to_bytes()).to_owned(), stat.st_ino));
                break;
            }
            check_home_deadline(deadline)?;
            unlinkat(&directory, name, UnlinkatFlags::NoRemoveDir)?;
            remaining -= 1;
        }
        let inode = directory.metadata()?.ino();
        if let Some((name, child_inode)) = child {
            let child = open_tree_directory(&directory, &name, device, child_inode)?;
            parents.push((name, inode));
            directory = child;
            continue;
        }
        directory.sync_all()?;
        let Some((name, parent_inode)) = parents.pop() else {
            return Ok(true);
        };
        if remaining == 0 {
            return Ok(false);
        }
        // Verify both ends of the relationship before unlinking the child.
        let parent = open_tree_directory(&directory, OsStr::new(".."), device, parent_inode)?;
        open_tree_directory(&parent, &name, device, inode)?;
        check_home_deadline(deadline)?;
        unlinkat(&parent, name.as_os_str(), UnlinkatFlags::RemoveDir)?;
        remaining -= 1;
        directory = parent;
    }
}

fn open_tree_directory(parent: &File, name: &OsStr, device: u64, inode: u64) -> io::Result<File> {
    let directory = File::from(open_same_mount(parent, name)?);
    let metadata = directory.metadata()?;
    check_tree_device(metadata.dev(), device)?;
    if metadata.ino() != inode {
        return Err(io::Error::other("account directory changed during removal"));
    }
    Ok(directory)
}

fn open_same_mount(parent: &File, name: &OsStr) -> nix::Result<std::os::fd::OwnedFd> {
    openat2(
        parent,
        name,
        OpenHow::new()
            .flags(DIRECTORY)
            .resolve(ResolveFlag::RESOLVE_NO_XDEV | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
}

fn check_tree_device(actual: u64, expected: u64) -> io::Result<()> {
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "refusing to cross a filesystem boundary in account home",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod account_removal_tests {
    use super::*;

    #[test]
    fn deep_home_cleanup_stays_within_fd_limit() {
        const CHILD: &str = "LPANEL_DEEP_HOME_TEST_CHILD";
        if env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "fs_root::account_removal_tests::deep_home_cleanup_stays_within_fd_limit",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }

        use nix::libc;
        let limit = libc::rlimit {
            rlim_cur: 64,
            rlim_max: 64,
        };
        // SAFETY: the pointer references an initialized rlimit. This test runs
        // in its own process, so reducing the limit cannot affect other tests.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);

        let temp = tempfile::tempdir().unwrap();
        let root = File::open(temp.path()).unwrap();
        let mut directory = root.try_clone().unwrap();
        for _ in 0..600 {
            // Exercise the descriptor limit without exhausting the path length on overlayfs.
            directory = account_directory(&directory, "d").unwrap();
        }
        fs::write(directory_path(&directory).join("leaf"), b"tenant data").unwrap();
        drop(directory);

        let device = root.metadata().unwrap().dev();
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        assert!(!remove_account_tree_batch(&root, device, deadline, 300).unwrap());
        assert!(remove_account_tree_batch(&root, device, deadline, 350).unwrap());
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    #[test]
    fn device_mismatch_aborts_the_walk_without_removing_any_entries() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("child")).unwrap();
        fs::write(root.path().join("child/keep"), b"retained").unwrap();
        let directory = File::open(root.path()).unwrap();
        let wrong_device = directory.metadata().unwrap().dev() ^ 1;
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        assert_eq!(
            remove_account_tree_batch(&directory, wrong_device, deadline, 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::ResourceBusy
        );
        assert_eq!(
            fs::read(root.path().join("child/keep")).unwrap(),
            b"retained"
        );
    }

    #[test]
    fn expired_home_cleanup_leaves_remaining_entries_for_retry() {
        let root = tempfile::tempdir().unwrap();
        let leaf = root.path().join("keep");
        fs::write(&leaf, b"retained").unwrap();
        let directory = File::open(root.path()).unwrap();
        let device = directory.metadata().unwrap().dev();
        assert_eq!(
            remove_account_tree_batch(&directory, device, Instant::now(), 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(fs::read(&leaf).unwrap(), b"retained");
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        assert!(remove_account_tree_batch(&directory, device, deadline, 10).unwrap());
        assert!(!leaf.exists());
    }

    #[test]
    fn provisioning_retry_syncs_after_home_ownership_was_already_transferred() {
        if !geteuid().is_root() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = FsRoot::new(temp.path()).unwrap();
        fs::create_dir(temp.path().join("home")).unwrap();
        let owner = Owner {
            uid: 23001,
            gid: 23001,
        };
        let error = root
            .create_account_home_with_sync("alice", owner, 33, |home, _| {
                assert_eq!(owner_of(&home.metadata()?), owner);
                Err(io::Error::other("interrupted directory sync"))
            })
            .unwrap_err();
        assert_eq!(error.to_string(), "interrupted directory sync");
        let mut retried = false;
        root.create_account_home_with_sync("alice", owner, 33, |home, parent| {
            retried = true;
            home.sync_all()?;
            parent.sync_all()
        })
        .unwrap();
        assert!(retried);
    }
}
