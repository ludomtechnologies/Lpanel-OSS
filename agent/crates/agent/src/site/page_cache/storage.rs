use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    os::fd::AsRawFd,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use nix::{
    libc,
    sys::statfs::{FsType, fstatfs},
    unistd::syncfs,
};
use rustix::fs::{
    AtFlags, Dir, Gid, Mode, OFlags, ResolveFlags, Uid, fchown, mkdirat, openat2, unlinkat,
};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::fs_root::{FsRoot, directory_path};

use super::{agent_owner, cache_id};

pub(crate) const ROOT: &str = "/var/cache/lpanel-page-cache";
const REGISTRY: &str = "/var/cache/lpanel-page-cache/projects";
const CURSOR: &str = "/var/cache/lpanel-page-cache/projects/cursor";
const FIRST_PROJECT: u32 = 0x8000_0000;
const CLEANUP_BATCH: usize = 16;
const TEMP_SHARDS: u16 = 0x1000; // nginx cache_path levels=1:2
const STALE_TEMP_AGE: Duration = Duration::from_secs(300);
const XFS: FsType = FsType(0x5846_5342);
const PROJECT_QUOTA: u32 = 2;
const Q_XGETQSTATV: u32 = 0x5808;
const PROJECT_QUOTA_ENFORCED: u16 = 1 << 5;
const PROJECT_INHERIT: u32 = 1 << 9;
const INODES_PER_MIB: u64 = 256;

// Linux fs_quota_statv v1 and fsxattr UAPI layouts.
#[repr(C, align(8))]
struct QuotaStatus {
    version: u8,
    padding: u8,
    flags: u16,
    rest: [u8; 156],
}

#[repr(C)]
#[derive(Default)]
struct ProjectAttrs {
    flags: u32,
    extent_size: u32,
    extents: u32,
    project: u32,
    cow_extent_size: u32,
    padding: [u8; 8],
}

nix::ioctl_read!(get_project, b'X', 31, ProjectAttrs);
nix::ioctl_write_ptr!(set_project, b'X', 32, ProjectAttrs);

fn preferred_project(id: &str) -> u32 {
    u32::from_str_radix(&id[..8], 16).unwrap_or_default() | FIRST_PROJECT
}

pub(super) fn site_dir(id: &str) -> PathBuf {
    Path::new(ROOT).join(format!("site-{id}"))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Site {
    user: String,
    domain: String,
}

impl Site {
    fn id(&self) -> String {
        cache_id(&self.user, &self.domain)
    }

    fn valid(&self) -> bool {
        lpanel_proto::validate::account_name(&self.user).is_ok()
            && lpanel_proto::validate::normalize_domain(&self.domain)
                .is_ok_and(|d| d == self.domain)
    }
}

pub(super) fn open_store(fs: &FsRoot) -> io::Result<File> {
    let store = fs.trusted_directory(Path::new(ROOT))?;
    let device = store.metadata()?.dev();
    for path in ["/", "/home", "/var", "/var/cache", "/var/lib/lpanel"] {
        match std::fs::metadata(fs.system_path(path)) {
            Ok(metadata) if metadata.dev() == device => {
                return Err(io::Error::other(
                    "page cache requires a dedicated filesystem",
                ));
            }
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    if fstatfs(&store)?.filesystem_type() != XFS {
        return Err(io::Error::other("page cache storage requires XFS"));
    }
    let mut status = QuotaStatus {
        version: 1,
        padding: 0,
        flags: 0,
        rest: [0; 156],
    };
    quota_call(&store, Q_XGETQSTATV, 0, &mut status)?;
    if status.flags & PROJECT_QUOTA_ENFORCED == 0 {
        return Err(io::Error::other("XFS project quotas are not enforced"));
    }
    Ok(store)
}

fn open_dir(parent: &File, name: &str) -> io::Result<File> {
    Ok(File::from(openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?))
}

fn mkdir(parent: &File, name: &str, mode: Mode) -> io::Result<()> {
    match mkdirat(parent, name, mode) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn open_project(store: &File, name: &str) -> io::Result<File> {
    let project = open_dir(store, name)?;
    let meta = project.metadata()?;
    if meta.uid() != agent_owner().uid || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other("untrusted cache project directory"));
    }
    Ok(project)
}

fn read_registry<T: serde::de::DeserializeOwned>(
    parent: &File,
    name: &str,
) -> io::Result<Option<T>> {
    match FsRoot::open_trusted_file_at(parent, OsStr::new(name), 0o077) {
        Ok(file) => serde_json::from_reader(file.take(1024))
            .map(Some)
            .map_err(io::Error::other),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn write_registry(fs: &FsRoot, path: &Path, value: &impl Serialize) -> io::Result<()> {
    fs.write_atomic(path, &serde_json::to_vec(value)?, 0o600, agent_owner())
}

fn registry(store: &File) -> io::Result<File> {
    mkdir(store, "projects", Mode::RWXU)?;
    store.sync_all()?;
    open_project(store, "projects")
}

fn reserve_project(fs: &FsRoot, registry: &File, parent: &File, site: &Site) -> io::Result<u32> {
    let path = site_dir(&site.id()).join("project");
    let saved = read_registry::<u32>(parent, "project")?;
    if saved.is_some_and(|id| id < FIRST_PROJECT) {
        return Err(io::Error::other("invalid reserved page cache project ID"));
    }
    let first = saved.unwrap_or_else(|| preferred_project(&site.id()));
    let mut project = first;
    loop {
        let name = project.to_string();
        match read_registry::<Site>(registry, &name)? {
            Some(owner) if &owner == site => {
                if saved != Some(project) {
                    write_registry(fs, &path, &project)?;
                }
                return Ok(project);
            }
            None => {
                // Write the hint first so activation after an interrupted
                // reservation retries this slot. Each slot has one durable owner.
                write_registry(fs, &path, &project)?;
                write_registry(fs, &Path::new(REGISTRY).join(name), site)?;
                return Ok(project);
            }
            Some(_) => (),
        }
        project = project.checked_add(1).unwrap_or(FIRST_PROJECT);
        if project == first {
            return Err(io::Error::other("no page cache project IDs available"));
        }
    }
}

pub(super) fn prepare(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    size_mb: u32,
) -> io::Result<Option<Change>> {
    let site = Site {
        user: user.to_owned(),
        domain: domain.to_owned(),
    };
    let id = site.id();
    let desired = Limits::for_size(size_mb);
    #[cfg(test)]
    if let Some(fake) = &fs.page_cache_quotas {
        return Ok(Change::new(
            site,
            preferred_project(&id),
            fake.read(&id),
            desired,
        ));
    }
    let store = open_store(fs)?;
    let uid = crate::modsecurity::audit::worker_uid(fs)?;
    let registry = registry(&store)?;
    let name = format!("site-{id}");
    mkdir(&store, &name, Mode::from_bits_truncate(0o711))?;
    store.sync_all()?;
    let parent = open_project(&store, &name)?;
    let project = reserve_project(fs, &registry, &parent, &site)?;

    mkdir(&parent, "fill", Mode::RWXU)?;
    let fill = open_dir(&parent, "fill")?;
    ensure_private_directory(&fill, uid)?;
    fchown(
        &fill,
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(agent_owner().gid)),
    )?;
    fill.sync_all()?;

    mkdir(&parent, "cache", Mode::RWXU)?;
    let cache = open_dir(&parent, "cache")?;
    ensure_private_directory(&cache, uid)?;
    let metadata = cache.metadata()?;
    let mut attrs = ProjectAttrs::default();
    // SAFETY: the open directory and the fsxattr ABI storage remain valid.
    unsafe { get_project(cache.as_raw_fd(), &mut attrs) }?;
    if attrs.project != project || attrs.flags & PROJECT_INHERIT == 0 {
        if attrs.project != 0
            || metadata.uid() != agent_owner().uid
            || std::fs::read_dir(directory_path(&cache))?.next().is_some()
        {
            return Err(io::Error::other(
                "page cache lacks project quota inheritance",
            ));
        }
        attrs.project = project;
        attrs.flags |= PROJECT_INHERIT;
        // SAFETY: the open directory and initialized fsxattr remain valid.
        unsafe { set_project(cache.as_raw_fd(), &attrs) }?;
        // SAFETY: read back the attributes on the same open directory.
        unsafe { get_project(cache.as_raw_fd(), &mut attrs) }?;
        if attrs.project != project || attrs.flags & PROJECT_INHERIT == 0 {
            return Err(io::Error::other(
                "could not verify cache project inheritance",
            ));
        }
    }
    let previous = read_limits(&store, project)?;
    if !previous.enforced() && metadata.uid() != agent_owner().uid {
        return Err(io::Error::other(
            "existing page cache has unenforced limits",
        ));
    }
    cache.sync_all()?;
    parent.sync_all()?;
    if previous == desired {
        // A reused, empty project can already have exactly these limits.
        set_cache_owner(&cache, uid)?;
    }
    Ok(Change::new(site, project, previous, desired))
}

fn ensure_private_directory(directory: &File, uid: u32) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if metadata.mode() & 0o7777 != 0o700 || ![agent_owner().uid, uid].contains(&metadata.uid()) {
        return Err(io::Error::other("untrusted page cache directory"));
    }
    Ok(())
}

fn set_cache_owner(cache: &File, uid: u32) -> io::Result<()> {
    if cache.metadata()?.uid() == uid {
        return Ok(());
    }
    fchown(
        cache,
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(agent_owner().gid)),
    )?;
    cache.sync_all()
}

pub(super) fn clean_unused(fs: &FsRoot, deadline: Instant) -> io::Result<()> {
    let Ok(store) = open_store(fs) else {
        return Ok(());
    };
    let uid = crate::modsecurity::audit::worker_uid(fs)?;
    clean_projects(fs, &store, uid, deadline, |project| {
        syncfs(&store)?;
        let quota = read_quota(&store, project)?;
        if quota.dqb_valid & libc::QIF_USAGE != libc::QIF_USAGE {
            return Err(io::Error::other(
                "could not verify page cache project usage",
            ));
        }
        Ok(quota.dqb_curspace == 0 && quota.dqb_curinodes == 0)
    })
}

fn clean_projects(
    fs: &FsRoot,
    store: &File,
    uid: u32,
    deadline: Instant,
    quota_empty: impl Fn(u32) -> io::Result<bool>,
) -> io::Result<()> {
    let registry = registry(store)?;
    sweep_registry(fs, &registry, deadline, |name, project, site| {
        let id = site.id();
        let parent = site_dir(&id);
        let directory = match open_project(store, &format!("site-{id}")) {
            Ok(dir) => Some(dir),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let owned = match &directory {
            Some(dir) => read_registry::<u32>(dir, "project")? == Some(project),
            None => false,
        };
        if owned
            && super::read(fs, &site.user, &site.domain)
                .map_err(|error| io::Error::other(error.message))?
                .is_some()
            && let Some(directory) = &directory
        {
            return clean_temps(fs, &parent, directory, uid, deadline);
        }
        if owned {
            for child in ["cache", "fill"] {
                if let Err(error) = fs.remove_service_tree(&parent.join(child), uid, deadline)
                    && error.kind() != io::ErrorKind::NotFound
                {
                    return Err(error);
                }
            }
        }
        // An old nginx worker can still hold an unlinked inode. Reuse the
        // project only after the filesystem has dropped that charge.
        if !quota_empty(project)? {
            return Ok(());
        }
        if owned && let Some(directory) = directory {
            for file in ["temp-cursor", "project"] {
                if let Err(error) = unlinkat(&directory, file, AtFlags::empty())
                    && error != rustix::io::Errno::NOENT
                {
                    return Err(error.into());
                }
            }
            directory.sync_all()?;
            fs.remove_empty_service_directory(&parent, uid)?;
        }
        unlinkat(&registry, name, AtFlags::empty())?;
        registry.sync_all()
    })
}

fn clean_temps(
    fs: &FsRoot,
    parent: &Path,
    directory: &File,
    uid: u32,
    deadline: Instant,
) -> io::Result<()> {
    let cache = open_dir(directory, "cache")?;
    ensure_private_directory(&cache, uid)?;
    let deadline = deadline.min(Instant::now() + Duration::from_millis(50));
    let mut cursor = read_registry::<(u16, i64)>(directory, "temp-cursor")?.unwrap_or_default();
    let now = SystemTime::now();
    while cursor.0 < TEMP_SHARDS && Instant::now() < deadline {
        let first = format!("{:x}", cursor.0 >> 8);
        let second = format!("{:02x}", cursor.0 & 0xff);
        match open_dir(&cache, &first).and_then(|dir| open_dir(&dir, &second)) {
            Ok(shard) => {
                let mut entries = Dir::read_from(&shard)?;
                entries.seek(cursor.1)?;
                for entry in entries {
                    let entry = entry?;
                    remove_stale_temp(&shard, &entry, uid, now)?;
                    cursor.1 = entry.offset();
                    if Instant::now() >= deadline {
                        return write_registry(fs, &parent.join("temp-cursor"), &cursor);
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        cursor = (cursor.0 + 1, 0);
    }
    if cursor.0 >= TEMP_SHARDS {
        cursor = (0, 0);
    }
    write_registry(fs, &parent.join("temp-cursor"), &cursor)
}

fn remove_stale_temp(
    directory: &File,
    entry: &rustix::fs::DirEntry,
    uid: u32,
    now: SystemTime,
) -> io::Result<()> {
    let name = entry.file_name();
    let bytes = name.to_bytes();
    if bytes.len() != 43
        || bytes[32] != b'.'
        || !bytes[..32].iter().all(u8::is_ascii_hexdigit)
        || !bytes[33..].iter().all(u8::is_ascii_digit)
    {
        return Ok(());
    }
    let path = directory_path(directory).join(OsStr::from_bytes(bytes));
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata.is_file()
        && metadata.uid() == uid
        && metadata
            .modified()
            .ok()
            .and_then(|time| now.duration_since(time).ok())
            .is_some_and(|age| age >= STALE_TEMP_AGE)
        && let Err(error) = unlinkat(directory, name, AtFlags::empty())
        && error != rustix::io::Errno::NOENT
    {
        return Err(error.into());
    }
    Ok(())
}

fn sweep_registry(
    fs: &FsRoot,
    registry: &File,
    deadline: Instant,
    mut visit: impl FnMut(&str, u32, &Site) -> io::Result<()>,
) -> io::Result<()> {
    let mut cursor = read_registry::<i64>(registry, "cursor")?.unwrap_or(0);
    let mut entries = Dir::read_from(registry)?;
    entries.seek(cursor)?;
    for _ in 0..CLEANUP_BATCH {
        if Instant::now() >= deadline {
            break;
        }
        let Some(entry) = entries.next() else {
            cursor = 0;
            break;
        };
        let entry = entry?;
        cursor = entry.offset();
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        let Ok(project) = name.parse::<u32>() else {
            continue;
        };
        if project < FIRST_PROJECT {
            continue;
        }
        let outcome = (|| {
            if let Some(site) = read_registry::<Site>(registry, name)? {
                if !site.valid() {
                    return Err(io::Error::other("invalid page cache project owner"));
                }
                visit(name, project, &site)?;
            }
            Ok::<_, io::Error>(())
        })();
        if let Err(error) = outcome {
            tracing::debug!(project, %error, "page cache cleanup deferred");
        }
    }
    write_registry(fs, Path::new(CURSOR), &cursor)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    blocks: u64,
    inodes: u64,
    soft_blocks: u64,
    soft_inodes: u64,
}

const LIMIT_FIELDS: u32 = libc::QIF_BLIMITS | libc::QIF_ILIMITS;

impl Limits {
    fn for_size(size_mb: u32) -> Self {
        Self {
            blocks: u64::from(size_mb) * 1024,
            inodes: u64::from(size_mb) * INODES_PER_MIB,
            soft_blocks: 0,
            soft_inodes: 0,
        }
    }

    fn enforced(self) -> bool {
        self.blocks != 0 && self.inodes != 0
    }

    fn from_quota(quota: libc::dqblk) -> io::Result<Self> {
        if quota.dqb_valid & LIMIT_FIELDS != LIMIT_FIELDS {
            return Err(io::Error::other(
                "could not read both page cache quota limits",
            ));
        }
        Ok(Self {
            blocks: quota.dqb_bhardlimit,
            inodes: quota.dqb_ihardlimit,
            soft_blocks: quota.dqb_bsoftlimit,
            soft_inodes: quota.dqb_isoftlimit,
        })
    }
}

fn read_quota(store: &File, project: u32) -> io::Result<libc::dqblk> {
    // SAFETY: dqblk is a C integer-only struct; zero initializes its fields.
    let mut quota: libc::dqblk = unsafe { std::mem::zeroed() };
    if let Err(error) = quota_call(store, libc::Q_GETQUOTA as u32, project, &mut quota) {
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
        quota.dqb_valid = LIMIT_FIELDS | libc::QIF_USAGE;
    }
    Ok(quota)
}

fn read_limits(store: &File, project: u32) -> io::Result<Limits> {
    Limits::from_quota(read_quota(store, project)?)
}

fn write_limits(store: &File, project: u32, limits: Limits) -> io::Result<()> {
    let mut quota = libc::dqblk {
        dqb_bhardlimit: limits.blocks,
        dqb_bsoftlimit: limits.soft_blocks,
        dqb_curspace: 0,
        dqb_ihardlimit: limits.inodes,
        dqb_isoftlimit: limits.soft_inodes,
        dqb_curinodes: 0,
        dqb_btime: 0,
        dqb_itime: 0,
        dqb_valid: LIMIT_FIELDS,
    };
    quota_call(store, libc::Q_SETQUOTA as u32, project, &mut quota)?;
    if read_limits(store, project)? != limits {
        return Err(io::Error::other("could not verify page cache quota limits"));
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    site: Site,
    project: u32,
    previous: Limits,
    desired: Limits,
}

impl Change {
    fn new(site: Site, project: u32, previous: Limits, desired: Limits) -> Option<Self> {
        (previous != desired).then_some(Self {
            site,
            project,
            previous,
            desired,
        })
    }

    pub(crate) fn validate(&self) -> io::Result<u32> {
        if !self.site.valid()
            || self.project < FIRST_PROJECT
            || !self.desired.enforced()
            || self.desired.blocks > 256 * 1024
            || Limits::for_size((self.desired.blocks / 1024) as u32) != self.desired
            || self.previous == self.desired
        {
            return Err(io::Error::other("invalid page cache quota change"));
        }
        Ok(self.project)
    }

    pub(crate) fn write(&self, fs: &FsRoot, restore: bool) -> io::Result<()> {
        let project = self.validate()?;
        let limits = if restore { self.previous } else { self.desired };
        let id = self.site.id();
        #[cfg(test)]
        if let Some(fake) = &fs.page_cache_quotas {
            return fake.write(&id, limits);
        }
        let store = open_store(fs)?;
        let registry = open_project(&store, "projects")?;
        let parent = open_project(&store, &format!("site-{id}"))?;
        if read_registry::<Site>(&registry, &project.to_string())?.as_ref() != Some(&self.site)
            || read_registry::<u32>(&parent, "project")? != Some(project)
        {
            return Err(io::Error::other("page cache project reservation changed"));
        }
        let cache = open_dir(&parent, "cache")?;
        let uid = crate::modsecurity::audit::worker_uid(fs)?;
        ensure_private_directory(&cache, uid)?;
        if !limits.enforced() {
            set_cache_owner(&cache, agent_owner().uid)?;
        }
        if read_limits(&store, project)? != limits {
            write_limits(&store, project, limits)?;
        }
        if limits.enforced() {
            set_cache_owner(&cache, uid)?;
        }
        // The quota log lives on a different filesystem from the journal.
        syncfs(&store)?;
        Ok(())
    }
}

fn quota_call<T>(store: &File, command: u32, project: u32, data: *mut T) -> io::Result<()> {
    // SAFETY: the fd identifies the quota filesystem and each caller supplies
    // the writable Linux ABI structure for its quotactl command.
    let result = unsafe {
        libc::syscall(
            libc::SYS_quotactl_fd,
            store.as_raw_fd(),
            (command << 8) | PROJECT_QUOTA,
            project,
            data,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct FakeQuotas {
    limits: std::sync::Mutex<std::collections::BTreeMap<String, Limits>>,
    fail_next_write: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl FakeQuotas {
    fn read(&self, id: &str) -> Limits {
        self.limits
            .lock()
            .unwrap()
            .get(id)
            .copied()
            .unwrap_or(Limits::for_size(1))
    }

    fn write(&self, id: &str, limits: Limits) -> io::Result<()> {
        self.limits.lock().unwrap().insert(id.to_owned(), limits);
        if self
            .fail_next_write
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(io::Error::other("injected quota readback failure"));
        }
        Ok(())
    }

    pub(crate) fn set(&self, id: &str, size_mb: u32) {
        self.write(id, Limits::for_size(size_mb)).unwrap();
    }

    pub(crate) fn has_size(&self, id: &str, size_mb: u32) -> bool {
        self.read(id) == Limits::for_size(size_mb)
    }

    pub(crate) fn fail_next_write(&self) {
        self.fail_next_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_both_hard_limits_at_the_selected_size() {
        let mut quota = libc::dqblk {
            dqb_bhardlimit: 24 * 1024,
            dqb_bsoftlimit: 0,
            dqb_curspace: 0,
            dqb_ihardlimit: 24 * 256,
            dqb_isoftlimit: 0,
            dqb_curinodes: 0,
            dqb_btime: 0,
            dqb_itime: 0,
            dqb_valid: LIMIT_FIELDS,
        };
        assert_eq!(Limits::from_quota(quota).unwrap(), Limits::for_size(24));
        quota.dqb_ihardlimit = 0;
        assert!(!Limits::from_quota(quota).unwrap().enforced());
        quota.dqb_valid = libc::QIF_ILIMITS;
        assert!(Limits::from_quota(quota).is_err());
    }

    fn test_store() -> (tempfile::TempDir, FsRoot, File, File) {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        std::fs::create_dir_all(fs.system_path(ROOT)).unwrap();
        let store = fs.trusted_directory(Path::new(ROOT)).unwrap();
        let registry = registry(&store).unwrap();
        (root, fs, store, registry)
    }

    fn test_site(n: usize) -> Site {
        Site {
            user: "alice".to_owned(),
            domain: format!("site{n}.example.com"),
        }
    }

    fn test_parent(store: &File, site: &Site) -> File {
        let name = format!("site-{}", site.id());
        mkdir(store, &name, Mode::RWXU).unwrap();
        open_project(store, &name).unwrap()
    }

    #[test]
    fn project_ids_probe_collisions_retry_and_reuse_released_slots() {
        let (_root, fs, store, registry) = test_store();
        let site = test_site(0);
        let other = test_site(1);
        let parent = test_parent(&store, &site);
        let project = preferred_project(&site.id());
        let collision = Path::new(REGISTRY).join(project.to_string());
        write_registry(&fs, &collision, &other).unwrap();

        let allocated = reserve_project(&fs, &registry, &parent, &site).unwrap();
        assert_ne!(allocated, project);
        assert_eq!(
            reserve_project(&fs, &registry, &parent, &site).unwrap(),
            allocated
        );
        assert_eq!(
            read_registry::<Site>(&registry, &project.to_string()).unwrap(),
            Some(other)
        );
        unlinkat(&registry, project.to_string(), AtFlags::empty()).unwrap();
        let replacement = test_site(2);
        let replacement_dir = test_parent(&store, &replacement);
        // An interrupted activation has recorded its candidate but has yet to claim it.
        write_registry(&fs, &site_dir(&replacement.id()).join("project"), &project).unwrap();
        assert_eq!(
            reserve_project(&fs, &registry, &replacement_dir, &replacement).unwrap(),
            project
        );
    }

    #[test]
    fn retired_project_is_released_only_after_its_last_inode_is_gone() {
        let (_root, fs, store, registry) = test_store();
        let site = test_site(0);
        let uid = agent_owner().uid;
        let parent = test_parent(&store, &site);
        mkdir(&parent, "cache", Mode::RWXU).unwrap();
        mkdir(&parent, "fill", Mode::RWXU).unwrap();
        let project = reserve_project(&fs, &registry, &parent, &site).unwrap();
        let slot = project.to_string();
        let deadline = Instant::now() + Duration::from_secs(3);

        clean_projects(&fs, &store, uid, deadline, |id| {
            assert_eq!(project, id);
            Ok(false)
        })
        .unwrap();
        assert_eq!(
            read_registry::<Site>(&registry, &slot).unwrap(),
            Some(site.clone())
        );
        assert!(
            !fs.system_path(ROOT)
                .join(format!("site-{}/cache", site.id()))
                .exists()
        );
        clean_projects(&fs, &store, uid, deadline, |_| Ok(true)).unwrap();
        assert_eq!(read_registry::<Site>(&registry, &slot).unwrap(), None);
        assert!(
            !fs.system_path(ROOT)
                .join(format!("site-{}", site.id()))
                .exists()
        );
    }

    #[test]
    fn stale_temp_cleanup_keeps_cache_entries_and_recent_fills() {
        let (_root, fs, store, _) = test_store();
        let site = test_site(0);
        let parent = test_parent(&store, &site);
        let directory = fs
            .system_path(ROOT)
            .join(format!("site-{}/cache", site.id()));
        std::fs::create_dir(&directory).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let shard = directory.join("0/00");
        std::fs::create_dir_all(&shard).unwrap();
        let cached = shard.join("a".repeat(32));
        let stale = cached.with_extension("0000000001");
        let recent = cached.with_extension("0000000002");
        let symlink = cached.with_extension("0000000003");
        let past = SystemTime::now() - STALE_TEMP_AGE - Duration::from_secs(1);
        for path in [&cached, &stale] {
            File::create_new(path).unwrap().set_modified(past).unwrap();
        }
        File::create_new(&recent).unwrap();
        std::os::unix::fs::symlink(&cached, &symlink).unwrap();
        clean_temps(
            &fs,
            &site_dir(&site.id()),
            &parent,
            agent_owner().uid,
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        assert!(cached.exists());
        assert!(!stale.exists());
        assert!(recent.exists());
        assert!(symlink.is_symlink());
    }

    #[test]
    fn cleanup_persists_progress_across_bounded_registry_passes() {
        let (_root, fs, store, registry) = test_store();
        let count = CLEANUP_BATCH * 4;
        for n in 0..count {
            let site = test_site(n);
            let parent = test_parent(&store, &site);
            reserve_project(&fs, &registry, &parent, &site).unwrap();
        }
        let mut visited = std::collections::BTreeSet::new();
        sweep_registry(
            &fs,
            &registry,
            Instant::now() + std::time::Duration::from_secs(3),
            |_, project, _| {
                visited.insert(project);
                Ok(())
            },
        )
        .unwrap();
        assert!(!visited.is_empty() && visited.len() <= CLEANUP_BATCH);
        assert_ne!(read_registry::<i64>(&registry, "cursor").unwrap(), Some(0));
        for _ in 0..5 {
            let reopened = open_project(&store, "projects").unwrap();
            sweep_registry(
                &fs,
                &reopened,
                Instant::now() + std::time::Duration::from_secs(3),
                |_, project, _| {
                    visited.insert(project);
                    Ok(())
                },
            )
            .unwrap();
        }
        assert_eq!(visited.len(), count);
    }
}
