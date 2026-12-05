use std::{fs::File, io, os::fd::AsRawFd, os::unix::fs::MetadataExt, path::Path};

use nix::libc;
use rustix::fs::{Mode, OFlags, ResolveFlags, fstatfs, fstatvfs, openat2};

use super::*;

const MIB: u64 = 1024 * 1024;
const RESERVE: u64 = 256 * MIB;
const MAX_PROJECT_BYTES: u64 = 1024 * MIB;
const MAX_PROJECT_INODES: u64 = 8192;
const PROJECT_QUOTA: u32 = 2;
const Q_XGETQSTATV: u32 = ((b'X' as u32) << 8) | 8;
const PROJECT_QUOTA_ENFORCED: u16 = 1 << 5;
const PROJECT_INHERIT: u32 = 0x200;

#[repr(C, align(8))]
struct QuotaStatus {
    version: u8,
    padding: u8,
    flags: u16,
    remaining_fields: [u8; 156],
}

#[repr(C)]
#[derive(Default)]
struct FileProject {
    flags: u32,
    extent_size: u32,
    extents: u32,
    id: u32,
    cow_extent_size: u32,
    padding: [u8; 8],
}

nix::ioctl_read!(read_project, b'X', 31, FileProject);
nix::ioctl_write_ptr!(write_project, b'X', 32, FileProject);

pub(super) struct Storage {
    datadir: File,
    project: u32,
    limit: u64,
}

impl Storage {
    pub(super) async fn check(
        admin: &mut Conn,
        fs: &FsRoot,
        sql_bytes: u64,
        deadline: Instant,
    ) -> Result<Self, ResponseError> {
        let project = restore_project().ok_or_else(unavailable)?;
        let (datadir, protected): (String, u8) = timeout_at(
            deadline,
            admin.query_first("SELECT @@GLOBAL.datadir, @@GLOBAL.innodb_file_per_table = 1 AND @@GLOBAL.log_bin = 0 AND @@GLOBAL.general_log = 0 AND @@GLOBAL.slow_query_log = 0"),
        )
        .await
        .map_err(|_| timed_out())?
        .map_err(restore_error)?
        .ok_or_else(unavailable)?;
        if protected != 1 || Path::new(&datadir) != Path::new("/var/lib/mysql") {
            return Err(unavailable());
        }

        let fs = fs.clone();
        crate::backup::blocking(move || {
            check_deadline(deadline)?;
            let datadir = data_directory(&fs).map_err(storage_error)?;
            let quota = read_quota(&datadir, project).map_err(storage_error)?;
            let limit = quota_limit(&quota, sql_bytes).map_err(storage_error)?;
            check_headroom(&datadir, limit).map_err(storage_error)?;
            Ok(Self {
                datadir,
                project,
                limit,
            })
        })
        .await
    }

    pub(super) fn limit_schema(&self, schema: &str) -> Result<(), ResponseError> {
        let dir = self.schema_dir(schema)?;
        let mut project = file_project(&dir).map_err(storage_error)?;
        if project.id != 0 || project.flags & PROJECT_INHERIT != 0 {
            return Err(unavailable());
        }
        // CREATE DATABASE has only written db.opt. All subsequent table
        // data and index files inherit this enforced project quota.
        project.id = self.project;
        project.flags |= PROJECT_INHERIT;
        set_project(&dir, &project).map_err(storage_error)
    }

    pub(super) fn release_for_rename(&self, schema: &str) -> Result<(), ResponseError> {
        let dir = self.schema_dir(schema)?;
        // The import login has already been revoked. Clear inheritance
        // first so the server can also rename files back on statement rollback.
        let mut root_project = file_project(&dir).map_err(storage_error)?;
        if root_project.id != self.project || root_project.flags & PROJECT_INHERIT == 0 {
            return Err(unavailable());
        }
        root_project.id = 0;
        root_project.flags &= !PROJECT_INHERIT;
        set_project(&dir, &root_project).map_err(storage_error)?;
        for entry in
            std::fs::read_dir(crate::fs_root::directory_path(&dir)).map_err(storage_error)?
        {
            let entry = entry.map_err(storage_error)?;
            let file = File::from(
                openat2(
                    &dir,
                    entry.file_name(),
                    OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
                )
                .map_err(io::Error::from)
                .map_err(storage_error)?,
            );
            if !file.metadata().map_err(storage_error)?.is_file() {
                return Err(unavailable());
            }
            let mut project = file_project(&file).map_err(storage_error)?;
            if project.id != 0 && project.id != self.project {
                return Err(unavailable());
            }
            project.id = 0;
            set_project(&file, &project).map_err(storage_error)?;
        }
        Ok(())
    }

    pub(super) fn check_publication_space(&self, live: &str) -> Result<(), ResponseError> {
        let mut live_bytes = 0u64;
        let live = self.schema_dir(live)?;
        for entry in
            std::fs::read_dir(crate::fs_root::directory_path(&live)).map_err(storage_error)?
        {
            let meta = std::fs::symlink_metadata(entry.map_err(storage_error)?.path())
                .map_err(storage_error)?;
            if !meta.is_file() {
                return Err(unavailable());
            }
            live_bytes =
                live_bytes.saturating_add(meta.len().max(meta.blocks().saturating_mul(512)));
        }
        // Leave room for the transaction's row copies and undo records on
        // the actual database filesystem, while the old pages are still live.
        check_headroom(&self.datadir, live_bytes.saturating_add(self.limit)).map_err(storage_error)
    }

    fn schema_dir(&self, schema: &str) -> Result<File, ResponseError> {
        open_dir(&self.datadir, schema, ResolveFlags::NO_XDEV).map_err(storage_error)
    }
}

fn open_dir(parent: &File, name: &str, flags: ResolveFlags) -> io::Result<File> {
    Ok(File::from(openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | flags,
    )?))
}

fn restore_project() -> Option<u32> {
    std::env::var("LPANEL_DATABASE_RESTORE_PROJECT_ID")
        .ok()
        .and_then(|id| id.parse::<u32>().ok())
        .filter(|&id| id != 0)
}

fn data_directory(fs: &FsRoot) -> io::Result<File> {
    open_dir(
        &fs.trusted_directory(Path::new("/var/lib"))?,
        "mysql",
        ResolveFlags::empty(),
    )
}

pub(crate) fn backup_restore_storage_warning(fs: &FsRoot) -> Option<&'static str> {
    let check = || {
        let project = restore_project().ok_or(io::ErrorKind::Unsupported)?;
        let quota = read_quota(&data_directory(fs)?, project)?;
        check_quota_limits(&quota).map(|_| ())
    };
    check().err().map(|_| "an enforced XFS project quota with hard byte and inode limits for the restore project is unavailable on /var/lib/mysql")
}

fn read_quota(dir: &File, id: u32) -> io::Result<libc::dqblk> {
    if fstatfs(dir)?.f_type != libc::XFS_SUPER_MAGIC {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let mut status = QuotaStatus {
        version: 1,
        padding: 0,
        flags: 0,
        remaining_fields: [0; 156],
    };
    // SAFETY: dir remains open, and status is the writable version-1 kernel ABI.
    if unsafe {
        libc::syscall(
            libc::SYS_quotactl_fd,
            dir.as_raw_fd(),
            (Q_XGETQSTATV << 8) | PROJECT_QUOTA,
            0u32,
            &mut status,
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    if status.flags & PROJECT_QUOTA_ENFORCED == 0 {
        return Err(io::ErrorKind::Unsupported.into());
    }

    let mut quota = std::mem::MaybeUninit::<libc::dqblk>::zeroed();
    // SAFETY: dir remains open, and quota is writable for Q_GETQUOTA.
    if unsafe {
        libc::syscall(
            libc::SYS_quotactl_fd,
            dir.as_raw_fd(),
            ((libc::Q_GETQUOTA as u32) << 8) | PROJECT_QUOTA,
            id,
            quota.as_mut_ptr(),
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel initialized quota on successful return.
    Ok(unsafe { quota.assume_init() })
}

fn check_quota_limits(quota: &libc::dqblk) -> io::Result<u64> {
    let limit = quota.dqb_bhardlimit.saturating_mul(1024);
    if quota.dqb_valid & libc::QIF_LIMITS != libc::QIF_LIMITS
        || !(1..=MAX_PROJECT_BYTES).contains(&limit)
        || !(1..=MAX_PROJECT_INODES).contains(&quota.dqb_ihardlimit)
    {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(limit)
}

fn quota_limit(quota: &libc::dqblk, sql_bytes: u64) -> io::Result<u64> {
    let limit = check_quota_limits(quota)?;
    if sql_bytes > limit
        || quota.dqb_curspace >= limit
        || quota.dqb_curinodes >= quota.dqb_ihardlimit
    {
        return Err(io::ErrorKind::StorageFull.into());
    }
    Ok(limit)
}

fn check_headroom(dir: &File, size: u64) -> io::Result<()> {
    let stats = fstatvfs(dir)?;
    if stats.f_bavail.saturating_mul(stats.f_frsize)
        < RESERVE.saturating_add(size.saturating_mul(8))
        || stats.f_favail < 2 * MAX_PROJECT_INODES
    {
        return Err(io::ErrorKind::StorageFull.into());
    }
    Ok(())
}

fn file_project(file: &File) -> io::Result<FileProject> {
    let mut project = FileProject::default();
    // SAFETY: file remains open and project is writable for FS_IOC_FSGETXATTR.
    unsafe { read_project(file.as_raw_fd(), &mut project) }?;
    Ok(project)
}

fn set_project(file: &File, project: &FileProject) -> io::Result<()> {
    // SAFETY: file remains open and project matches the FS_IOC_FSSETXATTR ABI.
    unsafe { write_project(file.as_raw_fd(), project) }?;
    let current = file_project(file)?;
    if current.id != project.id
        || current.flags & PROJECT_INHERIT != project.flags & PROJECT_INHERIT
    {
        return Err(io::ErrorKind::Unsupported.into());
    }
    file.sync_all()
}

fn unavailable() -> ResponseError {
    ResponseError::new(
        ErrorCode::Conflict,
        "database restore requires enforced project quotas on the MySQL-compatible volume and a supported storage configuration",
    )
}

fn storage_error(error: io::Error) -> ResponseError {
    tracing::warn!(kind = ?error.kind(), "database restore storage preflight failed");
    if error.kind() == io::ErrorKind::StorageFull {
        return ResponseError::new(
            ErrorCode::Conflict,
            "not enough restore space on the MySQL-compatible volume",
        );
    }
    unavailable()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_requires_hard_byte_and_inode_limits_and_refuses_oversized_dumps() {
        let mut quota = libc::dqblk {
            dqb_valid: libc::QIF_LIMITS,
            dqb_bhardlimit: 32 * 1024,
            dqb_ihardlimit: 4096,
            dqb_bsoftlimit: 0,
            dqb_curspace: 0,
            dqb_isoftlimit: 0,
            dqb_curinodes: 0,
            dqb_btime: 0,
            dqb_itime: 0,
        };
        assert_eq!(quota_limit(&quota, 8 * MIB).unwrap(), 32 * MIB);
        assert_eq!(
            quota_limit(&quota, 64 * MIB).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        quota.dqb_ihardlimit = 0;
        assert_eq!(
            quota_limit(&quota, 8 * MIB).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        quota.dqb_ihardlimit = 4096;
        quota.dqb_bhardlimit = 0;
        assert!(quota_limit(&quota, 8 * MIB).is_err());
    }
}
