use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

use nix::{
    dir::Dir,
    fcntl::AtFlags,
    libc,
    sys::{
        stat::{Mode, fstatat, mkdirat},
        statfs::{EXT4_SUPER_MAGIC, FsType, fstatfs},
        statvfs::{fstatvfs, statvfs},
    },
    unistd::{Gid, Uid, UnlinkatFlags, fchown, unlinkat},
};
use rustix::fs::{RenameFlags, renameat_with};
use tokio::time::Instant;

use super::{
    Domains, HOME, MAX_STATE_BYTES, ResponseError, VMAIL, account, conflict, local_ids, read_file,
};
use crate::fs_root::{FsRoot, Owner, directory_path};

const MIB: u64 = 1024 * 1024;
const INODES_PER_MIB: u64 = 64;
const PRJQUOTA: u32 = 2;
const Q_XGETQSTATV: u32 = 0x5808;
const PROJECT_QUOTA_ENFORCED: u16 = 1 << 5;
const FS_XFLAG_PROJINHERIT: u32 = 1 << 9;
// Linux magic.h defines the XFS identifier for both glibc and musl builds.
const XFS_SUPER_MAGIC: FsType = FsType(0x5846_5342);
pub(super) const CPANEL_WORKSPACE: &str = ".cpanel-import";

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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Capacity {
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

    fn max(self, other: Self) -> Self {
        Self {
            bytes: self.bytes.max(other.bytes),
            inodes: self.inodes.max(other.inodes),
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
    prepare_projects(fs, domains, allocating_for, None)
}

pub(super) fn prepare_import(
    fs: &FsRoot,
    domains: &mut Domains,
    user: &str,
) -> Result<(), ResponseError> {
    prepare_projects(fs, domains, Some(user), Some(user))
}

fn prepare_projects(
    fs: &FsRoot,
    domains: &mut Domains,
    allocating_for: Option<&str>,
    import_user: Option<&str>,
) -> Result<(), ResponseError> {
    let published_projects = domains
        .values()
        .filter_map(|entry| entry.project)
        .collect::<BTreeSet<_>>();
    let mut accounts = BTreeMap::new();
    for entry in domains
        .values_mut()
        .filter(|entry| import_user.is_none_or(|user| entry.settings.user == user))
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
        if import_user != Some(user)
            && let Some(previous) = super::cpanel::reservation(fs, user)?
        {
            // Another request owns this project's reservation until its
            // journal is resolved. Count its current capacity and leave it alone.
            requested.remove(user);
            let project = attrs(&dir).map_err(storage_error)?.project;
            if project == 0 {
                // An interruption may have left an empty directory before
                // attaching its project ID. The recovery worker removes it.
                continue;
            }
            let (limits, used) = get_quota(&store, project).map_err(storage_error)?;
            reserved = reserved.plus(limits.max(previous));
            charged = charged.plus(used);
            continue;
        }
        if !requested.contains_key(user)
            && std::fs::read_dir(directory_path(&dir))
                .map_err(storage_error)?
                .next()
                .is_none()
        {
            if import_user.is_none() {
                unlinkat(&store, name.as_os_str(), UnlinkatFlags::RemoveDir)
                    .map_err(io::Error::from)
                    .map_err(storage_error)?;
                store.sync_all().map_err(storage_error)?;
                continue;
            }
            if attrs(&dir).map_err(storage_error)?.project == 0 {
                continue;
            }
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
        reserved = reserved.plus(if import_user == Some(user) {
            next_limit.max(limits)
        } else {
            next_limit
        });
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
        .filter(|entry| import_user.is_none_or(|user| entry.settings.user == user))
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

pub(super) struct ImportProject {
    pub(super) owner: Owner,
    pub(super) directory: File,
    pub(super) mail_owner: Owner,
}

impl ImportProject {
    pub(super) fn workspace(&self) -> io::Result<File> {
        match mkdirat(&self.directory, CPANEL_WORKSPACE, Mode::S_IRWXU) {
            Ok(()) => self.directory.sync_all()?,
            Err(nix::errno::Errno::EEXIST) => (),
            Err(error) => return Err(error.into()),
        }
        let workspace = open_dir(&self.directory, CPANEL_WORKSPACE)?;
        let meta = workspace.metadata()?;
        if meta.mode() & 0o7777 != 0o700 {
            return Err(io::Error::other("unexpected cPanel workspace permissions"));
        }
        if meta.uid() != self.owner.uid || meta.gid() != self.owner.gid {
            if meta.uid() != super::root_owner().uid
                || std::fs::read_dir(directory_path(&workspace))?
                    .next()
                    .is_some()
            {
                return Err(io::Error::other("unexpected cPanel workspace owner"));
            }
            fchown(
                &workspace,
                Some(Uid::from_raw(self.owner.uid)),
                Some(Gid::from_raw(self.owner.gid)),
            )?;
        }
        workspace.sync_all()?;
        Ok(workspace)
    }

    pub(super) fn prepare_handoff(
        &self,
        workspace: &File,
        ids: &[String],
        deadline: Instant,
    ) -> io::Result<()> {
        // The account worker has published complete mailbox trees inside the
        // private workspace. Install them under the mail service's identity
        // before any delivery configuration can refer to their IDs.
        for id in ids {
            let mailbox = open_dir(workspace, id)?;
            change_tree_owner(&mailbox, self.mail_owner, Some(self.owner), deadline, 0)?;
        }
        Ok(())
    }

    pub(super) fn handoff(
        &self,
        workspace: &File,
        ids: &[String],
        deadline: Instant,
    ) -> io::Result<()> {
        for id in ids {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            renameat_with(
                workspace,
                id.as_str(),
                &self.directory,
                id.as_str(),
                RenameFlags::NOREPLACE,
            )?;
        }
        workspace.sync_all()?;
        // Keep the workspace available for rollback even if the quota is full.
        self.directory.sync_all()
    }

    pub(super) fn reclaim(&self, ids: &[String], deadline: Instant) -> io::Result<Option<File>> {
        let names = ids
            .iter()
            .flat_map(|id| [id.clone(), crate::backup::cpanel::mail_stage_name(id)]);
        let mut workspace = match open_dir(&self.directory, CPANEL_WORKSPACE) {
            Ok(_) => Some(self.workspace()?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        for name in names.clone() {
            match open_dir(&self.directory, &name) {
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            }
            if workspace.is_none() {
                workspace = Some(self.workspace()?);
            }
            if let Some(workspace) = &workspace {
                // Direct staging names can remain from older import workers.
                renameat_with(
                    &self.directory,
                    name.as_str(),
                    workspace,
                    name.as_str(),
                    RenameFlags::NOREPLACE,
                )?;
            }
        }
        if let Some(workspace) = &workspace {
            self.directory.sync_all()?;
            for name in names {
                match open_dir(workspace, &name) {
                    Ok(mailbox) => change_tree_owner(&mailbox, self.owner, None, deadline, 0)?,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    Err(error) => return Err(error),
                }
            }
            workspace.sync_all()?;
        }
        Ok(workspace)
    }

    pub(super) fn remove_workspace(&self) -> io::Result<()> {
        match unlinkat(&self.directory, CPANEL_WORKSPACE, UnlinkatFlags::RemoveDir) {
            Ok(()) | Err(nix::errno::Errno::ENOENT) => (),
            Err(error) => return Err(error.into()),
        }
        self.directory.sync_all()
    }
}

// For handoff, change ownership only on worker-created private directories
// and regular files with one link. For rollback, account ownership of the
// directories is enough for the worker to remove their contents.
fn change_tree_owner(
    directory: &File,
    owner: Owner,
    source: Option<Owner>,
    deadline: Instant,
    depth: usize,
) -> io::Result<()> {
    if depth > 8 {
        return Err(io::Error::other("unexpected cPanel Maildir depth"));
    }
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let meta = directory.metadata()?;
    let uid = Some(Uid::from_raw(owner.uid));
    let gid = Some(Gid::from_raw(owner.gid));
    if source.is_some_and(|expected| {
        meta.uid() != expected.uid || meta.gid() != expected.gid || meta.mode() & 0o7777 != 0o700
    }) {
        return Err(io::Error::other(
            "unexpected cPanel Maildir directory ownership or permissions",
        ));
    }
    for entry in Dir::openat(
        directory,
        ".",
        nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY,
        Mode::empty(),
    )? {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let stat = fstatat(directory, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
        let kind =
            nix::sys::stat::SFlag::from_bits_truncate(stat.st_mode) & nix::sys::stat::SFlag::S_IFMT;
        if kind == nix::sys::stat::SFlag::S_IFDIR {
            let child = open_dir(directory, name)?;
            change_tree_owner(&child, owner, source, deadline, depth + 1)?;
        } else if let Some(expected) = source {
            if kind != nix::sys::stat::SFlag::S_IFREG {
                return Err(io::Error::other("unexpected cPanel Maildir entry type"));
            }
            let file = open_import_entry(directory, name, rustix::fs::OFlags::NONBLOCK)?;
            let meta = file.metadata()?;
            if !meta.is_file()
                || meta.nlink() != 1
                || meta.uid() != expected.uid
                || meta.gid() != expected.gid
                || meta.mode() & 0o7777 != 0o600
            {
                return Err(io::Error::other(
                    "unexpected cPanel Maildir file ownership or permissions",
                ));
            }
            fchown(&file, uid, gid)?;
            file.sync_all()?;
        }
    }
    fchown(directory, uid, gid)?;
    directory.sync_all()
}

fn open_import_entry(
    parent: &File,
    name: impl rustix::path::Arg,
    flags: rustix::fs::OFlags,
) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
    Ok(File::from(openat2(
        parent,
        name,
        flags | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?))
}

pub(super) fn import_project(
    fs: &FsRoot,
    user: &str,
    expected: u32,
) -> Result<ImportProject, ResponseError> {
    let (mail_owner, store) = import_store(fs)?;
    let directory = open_project(&store, user).map_err(storage_error)?;
    verify_import_directory(&directory, expected, mail_owner)?;
    import_identity(fs, user, expected, directory, mail_owner)
}

fn import_identity(
    fs: &FsRoot,
    user: &str,
    project: u32,
    directory: File,
    mail_owner: Owner,
) -> Result<ImportProject, ResponseError> {
    let (owner, _) = account::ready_account(fs, user)?;
    if owner.uid != project {
        return Err(conflict(
            "hosting account identity changed during mail import",
        ));
    }
    Ok(ImportProject {
        owner,
        directory,
        mail_owner,
    })
}

pub(super) fn before_import(
    fs: &FsRoot,
    user: &str,
    project: u32,
    names: impl IntoIterator<Item = String>,
) -> Result<Option<Capacity>, ResponseError> {
    let (owner, store) = import_store(fs)?;
    let Some(directory) = optional_project(&store, user)? else {
        // Do not arm a rollback that could clear a different directory's
        // quota, even if it would subsequently be rejected by admission.
        for item in std::fs::read_dir(directory_path(&store)).map_err(storage_error)? {
            let name = item.map_err(storage_error)?.file_name();
            if name == "lost+found" {
                continue;
            }
            let name = name
                .to_str()
                .ok_or_else(|| conflict("invalid mail storage directory"))?;
            let other = open_project(&store, name).map_err(storage_error)?;
            if attrs(&other).map_err(storage_error)?.project == project {
                return Err(conflict("mail storage project is already in use"));
            }
        }
        require_unused_quota(&store, project).map_err(storage_error)?;
        return Ok(None);
    };
    for name in names.into_iter().chain([CPANEL_WORKSPACE.to_owned()]) {
        match fstatat(&directory, name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Err(nix::errno::Errno::ENOENT) => (),
            Err(error) => return Err(storage_error(error.into())),
            Ok(_) => return Err(conflict("cPanel mailbox storage already exists")),
        }
    }
    verify_import_directory(&directory, project, owner)?;
    Ok(Some(get_quota(&store, project).map_err(storage_error)?.0))
}

pub(super) fn rollback_directory(
    fs: &FsRoot,
    user: &str,
    project: u32,
    previous: Option<Capacity>,
) -> Result<Option<ImportProject>, ResponseError> {
    let (mail_owner, store) = import_store(fs)?;
    let Some(directory) = optional_project(&store, user)? else {
        return Ok(None);
    };
    if previous.is_none() && empty_root_project(&directory, project).map_err(storage_error)? {
        return Ok(None);
    }
    verify_import_directory(&directory, project, mail_owner)?;
    import_identity(fs, user, project, directory, mail_owner).map(Some)
}

pub(super) fn rollback_quota(
    fs: &FsRoot,
    user: &str,
    project: u32,
    previous: Option<Capacity>,
) -> Result<File, ResponseError> {
    let (owner, store) = import_store(fs)?;
    if let Some(limits) = previous {
        let directory = open_project(&store, user).map_err(storage_error)?;
        verify_import_directory(&directory, project, owner)?;
        set_quota(&store, project, limits).map_err(storage_error)?;
        return Ok(store);
    }
    if let Some(directory) = optional_project(&store, user)? {
        if !empty_root_project(&directory, project).map_err(storage_error)? {
            verify_import_directory(&directory, project, owner)?;
        }
        unlinkat(&store, user, UnlinkatFlags::RemoveDir)
            .map_err(io::Error::from)
            .map_err(storage_error)?;
        store.sync_all().map_err(storage_error)?;
    }
    clear_quota(&store, project).map_err(storage_error)?;
    Ok(store)
}

pub(super) async fn sync_quota(directory: File) -> Result<File, ResponseError> {
    tokio::task::spawn_blocking(move || {
        nix::unistd::syncfs(&directory)
            .map_err(io::Error::from)
            .map_err(storage_error)?;
        Ok(directory)
    })
    .await
    .map_err(|_| conflict("mail quota sync worker failed"))?
}

fn import_store(fs: &FsRoot) -> Result<(Owner, File), ResponseError> {
    let passwd = read_file(fs, "/etc/passwd", MAX_STATE_BYTES).map_err(super::file_error)?;
    let (uid, gid) = local_ids(&passwd, VMAIL)?;
    Ok((Owner { uid, gid }, open_store(fs, gid)?))
}

fn optional_project(store: &File, user: &str) -> Result<Option<File>, ResponseError> {
    match open_project(store, user) {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(storage_error(error)),
    }
}

fn empty_root_project(directory: &File, project: u32) -> io::Result<bool> {
    Ok(directory.metadata()?.uid() == super::root_owner().uid
        && [0, project].contains(&attrs(directory)?.project)
        && std::fs::read_dir(directory_path(directory))?
            .next()
            .is_none())
}

fn verify_import_directory(
    directory: &File,
    project: u32,
    owner: Owner,
) -> Result<(), ResponseError> {
    let actual = attrs(directory).map_err(storage_error)?;
    let meta = directory.metadata().map_err(storage_error)?;
    if actual.project != project
        || actual.flags & FS_XFLAG_PROJINHERIT == 0
        || meta.uid() != owner.uid
        || meta.gid() != owner.gid
        || meta.mode() & 0o777 != 0o700
    {
        return Err(conflict(
            "mail import requires the account's enforced quota project",
        ));
    }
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

fn open_dir(parent: &File, name: impl rustix::path::Arg) -> io::Result<File> {
    open_import_entry(parent, name, rustix::fs::OFlags::DIRECTORY)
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
    decode_quota(raw_quota(store, project)?)
}

fn raw_quota(store: &File, project: u32) -> io::Result<libc::dqblk> {
    let mut usage = std::mem::MaybeUninit::<libc::dqblk>::zeroed();
    quota_call(store, libc::Q_GETQUOTA as u32, project, usage.as_mut_ptr())?;
    // SAFETY: the successful Q_GETQUOTA syscall filled the zeroed dqblk.
    Ok(unsafe { usage.assume_init() })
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

fn require_unused_quota(store: &File, project: u32) -> io::Result<()> {
    let fields = libc::QIF_SPACE | libc::QIF_INODES;
    match raw_quota(store, project) {
        Ok(actual)
            if actual.dqb_valid & fields == fields
                && actual.dqb_curspace == 0
                && actual.dqb_curinodes == 0 =>
        {
            Ok(())
        }
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other("mail project still has charged storage")),
    }
}

fn clear_quota(store: &File, project: u32) -> io::Result<()> {
    require_unused_quota(store, project)?;
    let mut quota = encode_quota(Capacity::default());
    quota_call(store, libc::Q_SETQUOTA as u32, project, &mut quota)?;
    match raw_quota(store, project) {
        Ok(actual)
            if actual.dqb_valid & quota.dqb_valid == quota.dqb_valid
                && actual.dqb_bhardlimit == 0
                && actual.dqb_ihardlimit == 0 =>
        {
            Ok(())
        }
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other(
            "could not confirm release of mail project quota",
        )),
    }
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
