use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

use nix::{
    fcntl::{OFlag, openat},
    libc,
    sys::{
        stat::{Mode, mkdirat},
        statfs::{EXT4_SUPER_MAGIC, FsType, fstatfs},
        statvfs::{fstatvfs, statvfs},
    },
    unistd::{Gid, Uid, UnlinkatFlags, fchown, unlinkat},
};

use super::{
    Domains, HOME, MAX_STATE_BYTES, ResponseError, VMAIL, account, conflict, local_ids, read_file,
};
use crate::fs_root::{FsRoot, directory_path};

const MIB: u64 = 1024 * 1024;
const INODES_PER_MIB: u64 = 64;
const PRJQUOTA: u32 = 2;
const Q_XGETQSTATV: u32 = 0x5808;
const PROJECT_QUOTA_ENFORCED: u16 = 1 << 5;
const FS_XFLAG_PROJINHERIT: u32 = 1 << 9;
// Linux magic.h defines the XFS identifier for both glibc and musl builds.
const XFS_SUPER_MAGIC: FsType = FsType(0x5846_5342);

// Linux fs_quota_statv v1 and fsxattr UAPI layouts.
#[repr(C, align(8))]
struct QuotaStatus {
    version: u8,
    padding: u8,
    flags: u16,
    rest: [u8; 156],
}

#[derive(Default)]
#[repr(C)]
struct ProjectAttrs {
    flags: u32,
    extent_size: u32,
    extents: u32,
    project: u32,
    cow_extent_size: u32,
    padding: [u8; 8],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Capacity {
    bytes: u64,
    inodes: u64,
}

impl Capacity {
    fn for_account(mib: u64) -> Self {
        Self {
            bytes: mib * MIB,
            inodes: mib * INODES_PER_MIB,
        }
    }

    fn plus(self, other: Self) -> Self {
        Self {
            bytes: self.bytes.saturating_add(other.bytes),
            inodes: self.inodes.saturating_add(other.inodes),
        }
    }

    fn fits(self, total: Self, free: Self, charged: Self) -> bool {
        let reserve = Self {
            bytes: (total.bytes / 10).max(1024 * MIB),
            inodes: (total.inodes / 10).max(1024),
        };
        let capacity = free.plus(charged);
        self.bytes
            <= total
                .bytes
                .min(capacity.bytes)
                .saturating_sub(reserve.bytes)
            && self.inodes
                <= total
                    .inodes
                    .min(capacity.inodes)
                    .saturating_sub(reserve.inodes)
            && free.bytes >= reserve.bytes
            && free.inodes >= reserve.inodes
    }
}

pub(super) fn prepare(
    fs: &FsRoot,
    domains: &mut Domains,
    allocating_for: Option<&str>,
) -> Result<(), ResponseError> {
    let published_projects = domains
        .values()
        .filter_map(|entry| entry.project)
        .collect::<BTreeSet<_>>();
    let mut accounts = BTreeMap::new();
    for entry in domains
        .values_mut()
        .filter(|entry| !entry.settings.mailboxes.is_empty() || !entry.retired.is_empty())
    {
        let (project, account_disk) = account::mail_allocation(fs, &entry.settings.user)?;
        let limit = entry
            .settings
            .mail_quota_mb
            .map_or(account_disk.min(1024), u64::from);
        if entry.project.is_some_and(|previous| previous != project) {
            return Err(conflict(
                "mail storage project does not match the hosting account",
            ));
        }
        entry.project = Some(project);
        let (quota, _, _) =
            accounts
                .entry(project)
                .or_insert((0, limit, entry.settings.user.clone()));
        *quota += entry
            .settings
            .mailboxes
            .iter()
            .map(|mailbox| u64::from(mailbox.quota_mb))
            .sum::<u64>();
        if allocating_for == Some(entry.settings.user.as_str()) && *quota > limit {
            return Err(conflict(
                "mailbox quotas exceed the hosting account's mail storage limit",
            ));
        }
    }
    if accounts.is_empty() {
        return Ok(());
    }
    let passwd = read_file(fs, "/etc/passwd", MAX_STATE_BYTES).map_err(super::file_error)?;
    let (uid, gid) = local_ids(&passwd, VMAIL)?;
    let store = open_store(fs, gid)?;
    let mut requested: BTreeMap<_, _> = accounts
        .into_iter()
        .map(|(project, (quota, mib, user))| {
            (
                user,
                (project, Capacity::for_account(mib.max(quota).max(1))),
            )
        })
        .collect();
    let mut charged = Capacity::default();
    let mut reserved = Capacity::default();
    let mut quota_changes = Vec::new();
    for item in std::fs::read_dir(directory_path(&store)).map_err(storage_error)? {
        let item = item.map_err(storage_error)?;
        let name = item.file_name();
        if name == "lost+found" {
            continue;
        }
        let user = name
            .to_str()
            .ok_or_else(|| conflict("invalid mail storage directory"))?;
        let dir = open_project(&store, user).map_err(storage_error)?;
        if !requested.contains_key(user)
            && std::fs::read_dir(directory_path(&dir))
                .map_err(storage_error)?
                .next()
                .is_none()
        {
            unlinkat(&store, name.as_os_str(), UnlinkatFlags::RemoveDir)
                .map_err(io::Error::from)
                .map_err(storage_error)?;
            store.sync_all().map_err(storage_error)?;
            continue;
        }
        let (project, next_limit) = if let Some((project, expected)) = requested.remove(user) {
            // An interruption can leave an empty root-owned directory after
            // setting its limits and before attaching its project ID.
            prepare_directory(&dir, project, uid, gid).map_err(storage_error)?;
            (project, Some(expected))
        } else {
            let project = attrs(&dir).map_err(storage_error)?.project;
            if requested.values().any(|(id, _)| *id == project) {
                return Err(conflict(
                    "move the existing mail project to its account directory first",
                ));
            }
            (project, None)
        };
        let (limits, used) = get_quota(&store, project).map_err(storage_error)?;
        let next_limit = next_limit.unwrap_or(limits);
        if next_limit != limits {
            quota_changes.push((project, limits, next_limit));
        }
        reserved = reserved.plus(next_limit);
        charged = charged.plus(used);
    }
    for (_, limits) in requested.values() {
        reserved = reserved.plus(*limits);
    }
    let stats = fstatvfs(&store)
        .map_err(io::Error::from)
        .map_err(storage_error)?;
    let usable_blocks = stats
        .blocks()
        .saturating_sub(stats.blocks_free().saturating_sub(stats.blocks_available()));
    let total = Capacity {
        bytes: usable_blocks.saturating_mul(stats.fragment_size()),
        inodes: stats.files(),
    };
    let free = Capacity {
        bytes: stats
            .blocks_available()
            .saturating_mul(stats.fragment_size()),
        inodes: stats.files_available(),
    };
    let raises_limit = quota_changes
        .iter()
        .any(|(_, previous, next)| next.bytes > previous.bytes || next.inodes > previous.inodes);
    if (allocating_for.is_some()
        || raises_limit
        || requested
            .values()
            .any(|(project, _)| !published_projects.contains(project)))
        && !reserved.fits(total, free, charged)
    {
        return Err(conflict(
            "mail storage would exceed the server's reserved block or inode capacity",
        ));
    }
    for (project, _, limits) in quota_changes {
        set_quota(&store, project, limits).map_err(storage_error)?;
    }
    for (user, (project, limits)) in requested {
        // Set both hard limits before giving Dovecot access to the directory.
        set_quota(&store, project, limits).map_err(storage_error)?;
        mkdirat(&store, user.as_str(), Mode::S_IRWXU)
            .map_err(io::Error::from)
            .map_err(storage_error)?;
        let dir = open_project(&store, &user).map_err(storage_error)?;
        prepare_directory(&dir, project, uid, gid).map_err(storage_error)?;
        store.sync_all().map_err(storage_error)?;
    }
    for entry in domains
        .values()
        .filter(|entry| !entry.settings.mailboxes.is_empty())
    {
        let project = entry
            .project
            .ok_or_else(|| conflict("mail storage project is missing"))?;
        let directory = open_project(&store, &entry.settings.user).map_err(storage_error)?;
        for mailbox in &entry.settings.mailboxes {
            match open_dir(&directory, &mailbox.id) {
                Ok(home) => {
                    let attrs = attrs(&home).map_err(storage_error)?;
                    if attrs.project != project
                        || attrs.flags & FS_XFLAG_PROJINHERIT == 0
                        || home.metadata().map_err(storage_error)?.dev()
                            != directory.metadata().map_err(storage_error)?.dev()
                    {
                        return Err(conflict(
                            "mailbox directory is outside its enforced quota project",
                        ));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(storage_error(error)),
            }
        }
    }
    Ok(())
}

pub(super) fn check(fs: &FsRoot) -> Result<(), ResponseError> {
    let passwd = read_file(fs, "/etc/passwd", MAX_STATE_BYTES).map_err(super::file_error)?;
    let (_, gid) = local_ids(&passwd, VMAIL)?;
    open_store(fs, gid)?;
    Ok(())
}

fn open_store(fs: &FsRoot, gid: u32) -> Result<File, ResponseError> {
    let store = fs
        .trusted_directory(Path::new(HOME))
        .map_err(storage_error)?;
    let meta = store.metadata().map_err(storage_error)?;
    if meta.gid() != gid || meta.mode() & 0o777 != 0o710 {
        return Err(conflict(
            "mail storage requires a root-owned directory with mode 0710 and the dedicated mail group",
        ));
    }
    let stats = fstatvfs(&store)
        .map_err(io::Error::from)
        .map_err(storage_error)?;
    for path in [
        "/",
        "/home",
        "/var",
        "/var/lib/lpanel",
        "/var/spool/postfix",
    ] {
        let path = fs.system_path(path);
        if std::fs::metadata(&path).map_err(storage_error)?.dev() == meta.dev()
            || statvfs(path.as_path())
                .map_err(io::Error::from)
                .map_err(storage_error)?
                .filesystem_id()
                == stats.filesystem_id()
        {
            return Err(conflict("mailbox storage requires a dedicated filesystem"));
        }
    }
    let filesystem = fstatfs(&store)
        .map_err(io::Error::from)
        .map_err(storage_error)?
        .filesystem_type();
    if ![XFS_SUPER_MAGIC, EXT4_SUPER_MAGIC].contains(&filesystem)
        || !enforced(&store).map_err(storage_error)?
    {
        return Err(conflict(
            "mailbox storage requires XFS or ext4 with enforced project quotas",
        ));
    }
    Ok(store)
}

fn storage_error(error: io::Error) -> ResponseError {
    tracing::warn!(%error, "could not verify mailbox filesystem quotas");
    conflict("could not verify enforced mailbox filesystem quotas")
}

fn open_dir(parent: &File, name: &str) -> io::Result<File> {
    openat(
        parent,
        name,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(io::Error::from)
}

fn open_project(root: &File, user: &str) -> io::Result<File> {
    let dir = open_dir(root, user)?;
    if dir.metadata()?.dev() != root.metadata()?.dev() {
        return Err(io::Error::other(
            "mail project is on a different filesystem",
        ));
    }
    Ok(dir)
}

fn prepare_directory(dir: &File, project: u32, uid: u32, gid: u32) -> io::Result<()> {
    let meta = dir.metadata()?;
    let mut attrs = attrs(dir)?;
    if meta.uid() == super::root_owner().uid
        && attrs.project == 0
        && std::fs::read_dir(directory_path(dir))?.next().is_none()
    {
        attrs.project = project;
        attrs.flags |= FS_XFLAG_PROJINHERIT;
        // SAFETY: dir is an open directory and attrs has the kernel fsxattr layout.
        checked(unsafe {
            libc::ioctl(
                dir.as_raw_fd(),
                libc::_IOW::<ProjectAttrs>(b'X'.into(), 32),
                &attrs,
            )
        })?;
    }
    let actual = self::attrs(dir)?;
    if actual.project != project
        || actual.flags & FS_XFLAG_PROJINHERIT == 0
        || meta.mode() & 0o777 != 0o700
    {
        return Err(io::Error::other(
            "mail project does not have quota inheritance or private permissions",
        ));
    }
    if meta.uid() == super::root_owner().uid {
        fchown(dir, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))?;
    } else if meta.uid() != uid || meta.gid() != gid {
        return Err(io::Error::other(
            "unexpected owner of mail project directory",
        ));
    }
    dir.sync_all()
}

fn attrs(dir: &File) -> io::Result<ProjectAttrs> {
    let mut attrs = ProjectAttrs::default();
    // SAFETY: dir stays open and attrs is writable ABI storage.
    checked(unsafe {
        libc::ioctl(
            dir.as_raw_fd(),
            libc::_IOR::<ProjectAttrs>(b'X'.into(), 31),
            &mut attrs,
        )
    })?;
    Ok(attrs)
}

fn enforced(store: &File) -> io::Result<bool> {
    let mut status = QuotaStatus {
        version: 1,
        padding: 0,
        flags: 0,
        rest: [0; 156],
    };
    quota_call(store, Q_XGETQSTATV, 0, &mut status)?;
    Ok(status.flags & PROJECT_QUOTA_ENFORCED != 0)
}

fn get_quota(store: &File, project: u32) -> io::Result<(Capacity, Capacity)> {
    let mut usage = std::mem::MaybeUninit::<libc::dqblk>::zeroed();
    quota_call(store, libc::Q_GETQUOTA as u32, project, usage.as_mut_ptr())?;
    // SAFETY: the successful Q_GETQUOTA syscall filled the zeroed dqblk.
    let usage = unsafe { usage.assume_init() };
    decode_quota(usage)
}

fn decode_quota(usage: libc::dqblk) -> io::Result<(Capacity, Capacity)> {
    let required = libc::QIF_BLIMITS | libc::QIF_ILIMITS | libc::QIF_SPACE | libc::QIF_INODES;
    if usage.dqb_valid & required != required
        || usage.dqb_bhardlimit == 0
        || usage.dqb_ihardlimit == 0
    {
        return Err(io::Error::other(
            "mail project is missing a hard block or inode quota",
        ));
    }
    Ok((
        Capacity {
            bytes: usage.dqb_bhardlimit.saturating_mul(1024),
            inodes: usage.dqb_ihardlimit,
        },
        Capacity {
            bytes: usage.dqb_curspace,
            inodes: usage.dqb_curinodes,
        },
    ))
}

fn set_quota(store: &File, project: u32, limits: Capacity) -> io::Result<()> {
    let mut quota = encode_quota(limits);
    quota_call(store, libc::Q_SETQUOTA as u32, project, &mut quota)?;
    if get_quota(store, project)?.0 != limits {
        return Err(io::Error::other(
            "could not confirm hard mailbox filesystem quotas",
        ));
    }
    Ok(())
}

fn encode_quota(limits: Capacity) -> libc::dqblk {
    libc::dqblk {
        dqb_bhardlimit: limits.bytes / 1024,
        dqb_bsoftlimit: 0,
        dqb_curspace: 0,
        dqb_ihardlimit: limits.inodes,
        dqb_isoftlimit: 0,
        dqb_curinodes: 0,
        dqb_btime: 0,
        dqb_itime: 0,
        dqb_valid: libc::QIF_BLIMITS | libc::QIF_ILIMITS,
    }
}

fn quota_call<T>(store: &File, command: u32, project: u32, data: *mut T) -> io::Result<()> {
    // SAFETY: callers pass the correct readable or writable ABI struct for
    // the respective command. The borrowed fd identifies the dedicated mount.
    let result = unsafe {
        libc::syscall(
            libc::SYS_quotactl_fd,
            store.as_raw_fd(),
            (command << 8) | PRJQUOTA,
            project,
            data,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn checked(result: libc::c_int) -> io::Result<()> {
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_quota_requires_hard_block_and_inode_limits() {
        let limits = Capacity::for_account(500);
        let mut quota = encode_quota(limits);
        assert_eq!(quota.dqb_valid, libc::QIF_BLIMITS | libc::QIF_ILIMITS);
        assert_eq!(quota.dqb_bhardlimit, 512_000);
        assert_eq!(quota.dqb_ihardlimit, 32_000);
        quota.dqb_curinodes = 50;
        quota.dqb_curspace = 4096;
        quota.dqb_valid |= libc::QIF_SPACE | libc::QIF_INODES;
        assert_eq!(
            decode_quota(quota).unwrap(),
            (
                limits,
                Capacity {
                    bytes: 4096,
                    inodes: 50
                }
            )
        );
        quota.dqb_ihardlimit = 0;
        assert!(decode_quota(quota).is_err());
        quota.dqb_ihardlimit = 32_000;
        quota.dqb_valid &= !libc::QIF_BLIMITS;
        assert!(decode_quota(quota).is_err());
    }

    #[test]
    fn host_admission_reserves_blocks_and_inodes_independently() {
        let total = Capacity::for_account(10_240);
        let free = Capacity::for_account(3_000);
        let charged = Capacity::for_account(6_500);
        assert!(Capacity::for_account(8_000).fits(total, free, charged));
        let few_inodes = Capacity {
            inodes: 1023,
            ..free
        };
        assert!(!Capacity::for_account(1).fits(total, few_inodes, charged));
        let few_blocks = Capacity {
            bytes: 1023 * MIB,
            ..free
        };
        assert!(!Capacity::for_account(1).fits(total, few_blocks, charged));
        let inode_overcommit = Capacity {
            inodes: total.inodes,
            ..Capacity::for_account(20)
        };
        assert!(!inode_overcommit.fits(total, free, charged));
        assert!(!Capacity::for_account(9217).fits(total, total, Capacity::default()));
    }
}
