use std::{ffi::CString, os::unix::fs::symlink};

use nix::sys::{
    statfs::{TMPFS_MAGIC, fstatfs},
    statvfs::FsFlags,
};
use ring::digest::{Context, SHA256};
use rustix::fs::{RenameFlags, XattrFlags, fgetxattr, fremovexattr, fsetxattr, renameat_with};
use rustix::io::Errno as XattrError;
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

use super::*;

pub(crate) const PMA_ROOT: &str = "/opt/lpanel/tools/phpmyadmin";
pub(crate) const PMA_STATE: &str = "/var/lib/lpanel";
pub(crate) const PMA_STORAGE: &str = "/var/lib/lpanel/pma-tmp";
const ACCESS_ACL: &str = "system.posix_acl_access";
const ACL_LIMIT: usize = 64 * 1024;
const PMA_TMP: &str = "pma-tmp";
const PMA_TMP_BYTES: u64 = 64 * 1024 * 1024;
const PMA_TMP_INODES: u64 = 4096;

pub(crate) struct PhpMyAdminStore {
    path: PathBuf,
}

impl FsRoot {
    pub(crate) fn phpmyadmin_store(&self) -> io::Result<PhpMyAdminStore> {
        self.ensure_public_directory(Path::new("/opt/lpanel/tools"))?;
        // ensure_public_directory returns the host path used by curl, gpgv,
        // tar and PHP when they reopen files in the staging directory.
        Ok(PhpMyAdminStore {
            path: self.ensure_public_directory(Path::new(PMA_ROOT))?,
        })
    }

    pub(crate) fn current_phpmyadmin_version(&self) -> io::Result<Option<String>> {
        let directory = match self.trusted_directory(Path::new(PMA_ROOT)) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        PhpMyAdminStore {
            path: directory_path(&directory),
        }
        .current()
    }

    fn phpmyadmin_state(&self) -> io::Result<File> {
        // The API owns /var/lib/lpanel. Use directory descriptors and refuse
        // symlinks when preparing the worker's private directory beneath it.
        let lib = self.trusted_directory(Path::new("/var/lib"))?;
        let state = File::from(openat(&lib, "lpanel", DIRECTORY, Mode::empty())?);
        if state.metadata()?.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe panel state directory",
            ));
        }
        Ok(state)
    }

    pub(crate) fn mount_phpmyadmin_tmp(&self, owner: Owner) -> io::Result<()> {
        let state = self.phpmyadmin_state()?;
        check_storage_owner(&state, owner)?;
        let temp = open_pma_tmp(&state)?;
        let metadata = temp.metadata()?;
        if metadata.dev() != state.metadata()?.dev() {
            return check_tmpfs(&state, &temp, owner);
        }
        // At boot, only remount storage sealed by an install transaction.
        if owner_of(&metadata) != agent_owner() || metadata.mode() & 0o7777 != 0 {
            return Err(io::Error::other(
                "phpMyAdmin temporary directory is not sealed",
            ));
        }
        let options = format!(
            "size={PMA_TMP_BYTES},nr_inodes={PMA_TMP_INODES},mode=0700,uid={},gid={}",
            owner.uid, owner.gid,
        );
        let options = CString::new(options).map_err(io::Error::other)?;
        mount(
            "lpanel-pma",
            directory_path(&temp).as_path(),
            "tmpfs",
            MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC,
            options.as_c_str(),
        )?;
        check_tmpfs(&state, &open_pma_tmp(&state)?, owner)
    }

    pub(crate) fn unmount_phpmyadmin_tmp(&self) -> io::Result<()> {
        let state = self.phpmyadmin_state()?;
        if let Some(temp) = optional_pma_tmp(&state)?
            && temp.metadata()?.dev() != state.metadata()?.dev()
        {
            if fstatfs(&temp)?.filesystem_type() != TMPFS_MAGIC {
                return Err(io::Error::other(
                    "unexpected filesystem at phpMyAdmin mount point",
                ));
            }
            // A candidate worker may still hold files open. Detach the mount
            // before reopening and restoring the original directory.
            unmount(
                directory_path(&state).join(PMA_TMP).as_path(),
                UnmountFlags::DETACH | UnmountFlags::NOFOLLOW,
            )?;
        }
        Ok(())
    }
}

fn open_pma_tmp(state: &File) -> io::Result<File> {
    Ok(openat(state, PMA_TMP, DIRECTORY, Mode::empty())?.into())
}

fn optional_pma_tmp(state: &File) -> io::Result<Option<File>> {
    match openat(state, PMA_TMP, DIRECTORY | OFlag::O_PATH, Mode::empty()) {
        Ok(temp) => Ok(Some(temp.into())),
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn agent_owner() -> Owner {
    Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    }
}

fn check_storage_owner(state: &File, owner: Owner) -> io::Result<()> {
    if state.metadata()?.uid() == owner.uid
        || owner.uid == agent_owner().uid
        || owner.uid == 0
        || owner.gid == 0
        || owner.uid == u32::MAX
        || owner.gid == u32::MAX
    {
        return Err(io::Error::other(
            "unsafe phpMyAdmin temporary storage owner",
        ));
    }
    Ok(())
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) enum PhpMyAdminStorage {
    Mounted,
    Absent,
    Directory {
        dev: u64,
        ino: u64,
        mode: u32,
        owner: Owner,
    },
}

impl PhpMyAdminStorage {
    pub(crate) fn capture(fs: &FsRoot, worker: Owner) -> io::Result<Self> {
        let state = fs.phpmyadmin_state()?;
        check_storage_owner(&state, worker)?;
        let Some(temp) = optional_pma_tmp(&state)? else {
            return Ok(Self::Absent);
        };
        let metadata = temp.metadata()?;
        if metadata.dev() != state.metadata()?.dev() {
            check_tmpfs(&state, &temp, worker)?;
            return Ok(Self::Mounted);
        }
        let owner = owner_of(&metadata);
        let mode = metadata.mode() & 0o7777;
        if (owner.uid != agent_owner().uid && owner != worker) || mode & 0o077 != 0 {
            return Err(io::Error::other("unsafe phpMyAdmin temporary directory"));
        }
        Ok(Self::Directory {
            dev: metadata.dev(),
            ino: metadata.ino(),
            mode,
            owner,
        })
    }

    pub(crate) fn validate(&self, worker_uid: u32) -> io::Result<()> {
        if let Self::Directory { mode, owner, .. } = self
            && (mode & !0o7700 != 0
                || (owner.uid != agent_owner().uid && owner.uid != worker_uid)
                || owner.gid == u32::MAX)
        {
            return Err(io::Error::other("invalid phpMyAdmin storage snapshot"));
        }
        Ok(())
    }

    pub(crate) fn needs_mount(&self) -> bool {
        !matches!(self, Self::Mounted)
    }

    pub(crate) fn seal(&self, fs: &FsRoot) -> io::Result<()> {
        let state = fs.phpmyadmin_state()?;
        if matches!(self, Self::Absent) {
            mkdirat(&state, PMA_TMP, Mode::S_IRWXU)?;
        }
        let temp = open_pma_tmp(&state)?;
        let metadata = temp.metadata()?;
        self.check_backing(&state, &metadata)?;
        if let Self::Directory { mode, owner, .. } = self
            && (owner_of(&metadata) != *owner || metadata.mode() & 0o7777 != *mode)
        {
            return Err(io::Error::other(
                "phpMyAdmin backing directory permissions changed",
            ));
        }
        set_attributes(&temp, 0, agent_owner())?;
        temp.sync_all()?;
        state.sync_all()
    }

    pub(crate) fn restore(&self, fs: &FsRoot) -> io::Result<()> {
        let state = fs.phpmyadmin_state()?;
        let temp = optional_pma_tmp(&state)?;
        match (self, temp) {
            (Self::Absent, None) => (),
            (Self::Absent, Some(temp)) => {
                let metadata = temp.metadata()?;
                self.check_backing(&state, &metadata)?;
                if metadata.uid() != agent_owner().uid
                    || !matches!(metadata.mode() & 0o777, 0 | 0o700)
                {
                    return Err(io::Error::other("unexpected phpMyAdmin backing directory"));
                }
                unlinkat(&state, PMA_TMP, UnlinkatFlags::RemoveDir)?;
            }
            (Self::Directory { mode, owner, .. }, Some(temp)) => {
                let metadata = temp.metadata()?;
                self.check_backing(&state, &metadata)?;
                let pinned = directory_path(&temp);
                if owner_of(&metadata) != *owner {
                    std::os::unix::fs::chown(&pinned, Some(owner.uid), Some(owner.gid))?;
                }
                if owner_of(&metadata) != *owner || metadata.mode() & 0o7777 != *mode {
                    fs::set_permissions(&pinned, Permissions::from_mode(*mode))?;
                    File::open(pinned)?.sync_all()?;
                }
            }
            _ => return Err(io::Error::other("phpMyAdmin backing directory disappeared")),
        }
        state.sync_all()
    }

    fn check_backing(&self, state: &File, metadata: &fs::Metadata) -> io::Result<()> {
        if metadata.dev() != state.metadata()?.dev()
            || matches!(self, Self::Directory { dev, ino, .. } if (*dev, *ino) != (metadata.dev(), metadata.ino()))
        {
            return Err(io::Error::other("phpMyAdmin backing directory changed"));
        }
        Ok(())
    }
}

fn check_tmpfs(state: &File, temp: &File, owner: Owner) -> io::Result<()> {
    let metadata = temp.metadata()?;
    let stats = fstatvfs(temp)?;
    let bytes = stats.blocks().saturating_mul(stats.fragment_size());
    if metadata.dev() == state.metadata()?.dev()
        || fstatfs(temp)?.filesystem_type() != TMPFS_MAGIC
        || owner_of(&metadata) != owner
        || metadata.mode() & 0o7777 != 0o700
        || !(1..=PMA_TMP_BYTES).contains(&bytes)
        || !(1..=PMA_TMP_INODES).contains(&stats.files())
        || !stats
            .flags()
            .contains(FsFlags::ST_NODEV | FsFlags::ST_NOSUID | FsFlags::ST_NOEXEC)
        || stats.flags().contains(FsFlags::ST_RDONLY)
    {
        return Err(io::Error::other(
            "phpMyAdmin requires its private, size- and inode-limited tmpfs",
        ));
    }
    Ok(())
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PhpMyAdminAcl {
    dev: u64,
    ino: u64,
    mode: u32,
    access: Option<Vec<u8>>,
    worker_uid: u32,
}

impl PhpMyAdminAcl {
    pub(crate) fn worker_uid(&self) -> u32 {
        self.worker_uid
    }

    pub(crate) fn capture(fs: &FsRoot, worker_uid: u32) -> io::Result<Self> {
        let state = fs.phpmyadmin_state()?;
        let metadata = state.metadata()?;
        if metadata.uid() == worker_uid {
            return Err(io::Error::other(
                "phpMyAdmin worker owns panel state directory",
            ));
        }
        Ok(Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            mode: metadata.mode() & 0o7777,
            access: read_access_acl(&state)?,
            worker_uid,
        })
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.worker_uid == 0
            || self.worker_uid == u32::MAX
            || self.mode & !0o7777 != 0
            || self.access.as_ref().is_some_and(|acl| {
                acl.len() > ACL_LIMIT
                    || !acl.starts_with(&2u32.to_le_bytes())
                    || (acl.len() - 4) % 8 != 0
            })
        {
            return Err(io::Error::other("invalid phpMyAdmin ACL snapshot"));
        }
        Ok(())
    }

    fn directory(&self, fs: &FsRoot) -> io::Result<File> {
        let directory = fs.phpmyadmin_state()?;
        let metadata = directory.metadata()?;
        if (metadata.dev(), metadata.ino()) != (self.dev, self.ino)
            || metadata.uid() == self.worker_uid
        {
            return Err(io::Error::other("panel state directory changed"));
        }
        Ok(directory)
    }

    pub(crate) fn grant_traverse(&self, fs: &FsRoot) -> io::Result<()> {
        let directory = self.directory(fs)?;
        if read_access_acl(&directory)? != self.access
            || directory.metadata()?.mode() & 0o7777 != self.mode
        {
            return Err(io::Error::other(
                "panel state directory permissions changed",
            ));
        }
        let acl = self.traverse_acl();
        if self.access.as_deref() != Some(&acl) {
            fsetxattr(&directory, ACCESS_ACL, &acl, XattrFlags::empty())?;
            directory.sync_all()?;
        }
        Ok(())
    }

    pub(crate) fn restore(&self, fs: &FsRoot) -> io::Result<()> {
        let directory = self.directory(fs)?;
        if let Some(acl) = &self.access {
            if read_access_acl(&directory)?.as_ref() != Some(acl) {
                fsetxattr(&directory, ACCESS_ACL, acl, XattrFlags::empty())?;
            }
        } else {
            if directory.metadata()?.mode() & 0o7777 != self.mode {
                directory.set_permissions(Permissions::from_mode(self.mode))?;
            }
            if let Err(error) = fremovexattr(&directory, ACCESS_ACL)
                && error != XattrError::NODATA
            {
                return Err(error.into());
            }
        }
        directory.sync_all()
    }

    fn traverse_acl(&self) -> Vec<u8> {
        // Linux POSIX ACL xattr header and entries (tag, permissions, ID).
        const USER: u16 = 0x02;
        const MASK: u16 = 0x10;
        const EXECUTE: u16 = 0x01;
        let entry = |tag: u16, perms: u16, id: u32| {
            let mut bytes = [0; 8];
            bytes[..2].copy_from_slice(&tag.to_le_bytes());
            bytes[2..4].copy_from_slice(&perms.to_le_bytes());
            bytes[4..].copy_from_slice(&id.to_le_bytes());
            bytes
        };
        let worker = entry(USER, EXECUTE, self.worker_uid);
        let group_mode = ((self.mode >> 3) & 7) as u16;
        let mut acl = 2u32.to_le_bytes().to_vec();
        if let Some(previous) = &self.access {
            let mut inserted = false;
            for old in previous[4..].as_chunks::<8>().0 {
                let tag = u16::from_le_bytes([old[0], old[1]]);
                let id = u32::from_le_bytes([old[4], old[5], old[6], old[7]]);
                if !inserted && (tag > USER || tag == USER && id >= self.worker_uid) {
                    acl.extend(worker);
                    inserted = true;
                }
                if tag == USER && id == self.worker_uid {
                    continue;
                }
                let mut perms = u16::from_le_bytes([old[2], old[3]]);
                if tag == MASK {
                    perms |= EXECUTE;
                } else if matches!(tag, USER | 0x04 | 0x08) && group_mode & EXECUTE == 0 {
                    // Raising the mask must preserve other entries' effective access.
                    perms &= !EXECUTE;
                }
                acl.extend(entry(tag, perms, id));
            }
        } else {
            acl.extend(entry(0x01, ((self.mode >> 6) & 7) as u16, u32::MAX));
            acl.extend(worker);
            acl.extend(entry(0x04, group_mode, u32::MAX));
            acl.extend(entry(MASK, group_mode | EXECUTE, u32::MAX));
            acl.extend(entry(0x20, (self.mode & 7) as u16, u32::MAX));
        }
        acl
    }
}

fn read_access_acl(directory: &File) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::with_capacity(ACL_LIMIT);
    match fgetxattr(
        directory,
        ACCESS_ACL,
        rustix::buffer::spare_capacity(&mut bytes),
    ) {
        Ok(_) => Ok(Some(bytes)),
        Err(XattrError::NODATA) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

impl PhpMyAdminStore {
    pub(crate) fn stage(&self) -> io::Result<tempfile::TempDir> {
        tempfile::Builder::new()
            .prefix(".stage-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&self.path)
    }

    pub(crate) fn reclaim_stages(
        &self,
        current_stage: Option<&Path>,
        deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        for entry in fs::read_dir(&self.path)? {
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "phpMyAdmin staging cleanup timed out",
                ));
            }
            let path = entry?.path();
            if current_stage == Some(&path)
                || !path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|name| name.len() == ".stage-".len() + 6 && valid_stage_name(name))
            {
                continue;
            }
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.is_dir()
                && metadata.uid() == geteuid().as_raw()
                && metadata.mode() & 0o022 == 0
            {
                fs::remove_dir_all(path)?;
            }
        }
        File::open(&self.path)?.sync_all()
    }

    pub(crate) fn current(&self) -> io::Result<Option<String>> {
        let version = match fs::read_link(self.path.join("current")) {
            Ok(version) => version,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        version
            .to_str()
            .filter(|version| lpanel_proto::validate::phpmyadmin_version(version).is_ok())
            .map(|version| Some(version.to_owned()))
            .ok_or_else(|| io::Error::other("unexpected phpMyAdmin current link target"))
    }

    pub(crate) fn has_release(&self, version: &str, worker: Owner) -> io::Result<bool> {
        let release = self.path.join(version);
        let metadata = match fs::symlink_metadata(&release) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        if !metadata.is_dir()
            || metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o022 != 0
        {
            return Err(io::Error::other("untrusted phpMyAdmin release directory"));
        }
        let index = fs::symlink_metadata(release.join("index.php"))?;
        let config = fs::symlink_metadata(release.join("config.inc.php"))?;
        if !index.is_file()
            || index.uid() != geteuid().as_raw()
            || index.mode() & 0o022 != 0
            || !config.is_file()
            || config.uid() != geteuid().as_raw()
            || config.gid() != worker.gid
            || config.mode() & 0o7777 != 0o640
        {
            return Err(io::Error::other("untrusted phpMyAdmin release files"));
        }
        Ok(true)
    }

    pub(crate) fn publish_release(&self, version: &str, package: &Path) -> io::Result<()> {
        if self.current()?.as_deref() == Some(version) {
            return Err(io::Error::other(
                "publishing would activate a dangling phpMyAdmin current link",
            ));
        }
        renameat_with(
            rustix::fs::CWD,
            package,
            rustix::fs::CWD,
            self.path.join(version),
            RenameFlags::NOREPLACE,
        )?;
        File::open(&self.path)?.sync_all()?;
        File::open(
            package
                .parent()
                .ok_or_else(|| io::Error::other("missing release stage"))?,
        )?
        .sync_all()
    }

    pub(crate) fn switch_current(
        &self,
        expected: Option<&str>,
        target: Option<&str>,
    ) -> io::Result<()> {
        if self.current()?.as_deref() != expected {
            return Err(io::Error::other("phpMyAdmin current link changed"));
        }
        let current = self.path.join("current");
        if target != expected {
            match target {
                Some(version) => {
                    let stage = self.stage()?;
                    let next = stage.path().join("next");
                    symlink(version, &next)?;
                    File::open(stage.path())?.sync_all()?;
                    fs::rename(next, &current)?;
                }
                None => fs::remove_file(&current)?,
            }
        }
        File::open(&self.path)?.sync_all()?;
        if self.current()?.as_deref() != target {
            return Err(io::Error::other(
                "phpMyAdmin current link was not published",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PhpMyAdminRelease {
    stage: String,
    dev: u64,
    ino: u64,
}

impl PhpMyAdminRelease {
    pub(crate) fn capture(
        store: &PhpMyAdminStore,
        version: &str,
        package: &Path,
    ) -> io::Result<Self> {
        let stage = package
            .parent()
            .and_then(Path::file_name)
            .and_then(OsStr::to_str)
            .ok_or_else(|| io::Error::other("missing phpMyAdmin release stage"))?;
        let metadata = fs::symlink_metadata(package)?;
        let release = Self {
            stage: stage.to_owned(),
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        release.validate()?;
        if release.package_path(store, version) != package || !release.matches(&metadata) {
            return Err(io::Error::other("unexpected phpMyAdmin staged release"));
        }
        Ok(release)
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        if !valid_stage_name(&self.stage) {
            return Err(io::Error::other("invalid phpMyAdmin release stage"));
        }
        Ok(())
    }

    pub(crate) fn publish(&self, store: &PhpMyAdminStore, version: &str) -> io::Result<()> {
        let package = self.package_path(store, version);
        if !self.matches(&fs::symlink_metadata(&package)?) {
            return Err(io::Error::other("phpMyAdmin staged release changed"));
        }
        store.publish_release(version, &package)
    }

    pub(crate) fn restore(&self, store: &PhpMyAdminStore, version: &str) -> io::Result<()> {
        let path = store.path.join(version);
        if let Some(metadata) = symlink_metadata_optional(&path)? {
            if !self.matches(&metadata) || store.current()?.as_deref() == Some(version) {
                return Err(io::Error::other(
                    "cannot remove phpMyAdmin candidate release",
                ));
            }
            let stage = store.stage()?;
            fs::rename(path, stage.path().join("discarded"))?;
        }
        File::open(&store.path)?.sync_all()
    }

    fn matches(&self, metadata: &fs::Metadata) -> bool {
        metadata.is_dir()
            && metadata.uid() == agent_owner().uid
            && (metadata.dev(), metadata.ino()) == (self.dev, self.ino)
    }

    fn package_path(&self, store: &PhpMyAdminStore, version: &str) -> PathBuf {
        store
            .path
            .join(&self.stage)
            .join(format!("phpMyAdmin-{version}-all-languages"))
    }
}

fn valid_stage_name(name: &str) -> bool {
    name.strip_prefix(".stage-").is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

pub(crate) fn phpmyadmin_archive_hash(archive: &Path, max_size: u64) -> io::Result<[u8; 32]> {
    let mut file = File::open(archive)?;
    if file.metadata()?.len() > max_size {
        return Err(io::Error::other(
            "phpMyAdmin archive exceeds the download limit",
        ));
    }
    let mut hash = Context::new(&SHA256);
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    hash.finish().as_ref().try_into().map_err(io::Error::other)
}

pub(crate) fn prepare_phpmyadmin_release(package: &Path) -> io::Result<()> {
    // The vendor tarball uses one directory and contains only regular files.
    // Never publish links, special files or tar-supplied permissions.
    let metadata = fs::symlink_metadata(package)?;
    if metadata.uid() != geteuid().as_raw() {
        return Err(io::Error::other(
            "unexpected phpMyAdmin archive entry owner",
        ));
    }
    let mode = if metadata.is_dir() {
        for entry in fs::read_dir(package)? {
            prepare_phpmyadmin_release(&entry?.path())?;
        }
        0o755
    } else if metadata.is_file() && metadata.nlink() == 1 {
        0o644
    } else {
        return Err(io::Error::other("unexpected phpMyAdmin archive entry type"));
    };
    let entry = File::open(package)?;
    entry.set_permissions(Permissions::from_mode(mode))?;
    entry.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage_fixture() -> (tempfile::TempDir, FsRoot, PathBuf, Owner) {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("var/lib/lpanel");
        fs::create_dir_all(&state).unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let worker = Owner {
            uid: geteuid().as_raw() ^ 1,
            gid: 50_012,
        };
        (root, fs, state.join(PMA_TMP), worker)
    }

    #[test]
    fn temporary_storage_refuses_a_symlink_before_attempting_to_mount() {
        let (root, fs, temp, worker) = storage_fixture();
        let target = root.path().join("unrelated");
        fs::create_dir(&target).unwrap();
        let before = fs::metadata(&target).unwrap();
        symlink(&target, temp).unwrap();

        assert!(PhpMyAdminStorage::capture(&fs, worker).is_err());
        assert!(fs.mount_phpmyadmin_tmp(worker).is_err());
        let after = fs::metadata(target).unwrap();
        assert_eq!((after.uid(), after.mode()), (before.uid(), before.mode()));
    }

    #[test]
    fn storage_helper_refuses_to_mount_over_an_unsealed_directory() {
        let (_root, fs, temp, worker) = storage_fixture();
        fs::create_dir(&temp).unwrap();
        fs::set_permissions(&temp, Permissions::from_mode(0o700)).unwrap();
        if geteuid().is_root() {
            std::os::unix::fs::chown(&temp, Some(worker.uid), Some(worker.gid)).unwrap();
        }
        let before = fs::metadata(&temp).unwrap();
        let error = fs.mount_phpmyadmin_tmp(worker).unwrap_err();
        assert!(error.to_string().contains("not sealed"));
        let after = fs::metadata(temp).unwrap();
        assert_eq!(owner_of(&after), owner_of(&before));
        assert_eq!(after.mode(), before.mode());
    }

    #[test]
    fn traverse_grant_preserves_other_effective_access_and_restores_exact_acl() {
        let root = tempfile::tempdir().unwrap();
        let state_path = root.path().join("var/lib/lpanel");
        fs::create_dir_all(&state_path).unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let state = fs.phpmyadmin_state().unwrap();
        state
            .set_permissions(Permissions::from_mode(0o750))
            .unwrap();
        let other_uid = 50_011;
        let worker_uid = 50_012;
        PhpMyAdminAcl::capture(&fs, other_uid)
            .unwrap()
            .grant_traverse(&fs)
            .unwrap();
        // The other ACL entry contains execute, but this mask suppresses it.
        state
            .set_permissions(Permissions::from_mode(0o740))
            .unwrap();
        let snapshot = PhpMyAdminAcl::capture(&fs, worker_uid).unwrap();
        let before = read_access_acl(&state).unwrap().unwrap();

        snapshot.grant_traverse(&fs).unwrap();
        let after = read_access_acl(&state).unwrap().unwrap();
        let permissions = |acl: &[u8], uid: u32| {
            let uid = uid.to_le_bytes();
            acl[4..]
                .as_chunks::<8>()
                .0
                .iter()
                .find(|entry| entry[..2] == [2, 0] && entry[4..] == uid)
                .map(|entry| entry[2])
        };
        assert_eq!(permissions(&before, other_uid), Some(1));
        assert_eq!(permissions(&after, other_uid), Some(0));
        assert_eq!(permissions(&after, worker_uid), Some(1));
        assert_eq!(state.metadata().unwrap().mode() & 0o777, 0o750);

        snapshot.restore(&fs).unwrap();
        assert_eq!(read_access_acl(&state).unwrap(), Some(before));
        assert_eq!(state.metadata().unwrap().mode() & 0o777, 0o740);
    }
}
