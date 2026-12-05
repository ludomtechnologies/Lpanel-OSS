use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::fd::AsRawFd,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use nix::libc;
use nix::unistd::{User, geteuid};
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
const DEFAULT_DATA_DIRECTORY: &str = "/var/lib/mysql";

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
        let (path, protected) = server_storage(admin, deadline).await?;
        if !protected {
            return Err(unavailable());
        }

        let fs = fs.clone();
        crate::backup::blocking(move || {
            check_deadline(deadline)?;
            let datadir = open_data_directory(&fs, &path).map_err(storage_error)?;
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
        open_dir(&self.datadir, OsStr::new(schema), ResolveFlags::NO_XDEV).map_err(storage_error)
    }
}

fn open_dir(parent: &File, name: &OsStr, flags: ResolveFlags) -> io::Result<File> {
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

async fn server_storage(
    admin: &mut Conn,
    deadline: Instant,
) -> Result<(PathBuf, bool), ResponseError> {
    let (datadir, protected): (Option<String>, u8) = timeout_at(
        deadline,
        admin.query_first("SELECT @@GLOBAL.datadir, @@GLOBAL.innodb_file_per_table = 1 AND @@GLOBAL.log_bin = 0 AND @@GLOBAL.general_log = 0 AND @@GLOBAL.slow_query_log = 0"),
    )
    .await
    .map_err(|_| timed_out())?
    .map_err(restore_error)?
    .ok_or_else(unavailable)?;
    let path = data_directory(datadir.as_deref()).map_err(storage_error)?;
    Ok((path, protected == 1))
}

fn data_directory(configured: Option<&str>) -> io::Result<PathBuf> {
    let path = Path::new(
        configured
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_DATA_DIRECTORY),
    );
    if !path.is_absolute()
        || path.file_name().is_none()
        || path.components().any(|part| part == Component::ParentDir)
        || path.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(path.components().collect())
}

fn open_data_directory(fs: &FsRoot, path: &Path) -> io::Result<File> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let dir = open_dir(&fs.trusted_directory(parent)?, name, ResolveFlags::empty())?;
    let meta = dir.metadata()?;
    // Tenants must not be able to swap staging directories under the datadir.
    if meta.mode() & 0o022 != 0
        || (meta.uid() != geteuid().as_raw()
            && User::from_name("mysql")?.is_none_or(|user| user.uid.as_raw() != meta.uid()))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(dir)
}

#[derive(serde::Serialize)]
pub(crate) struct RestoreStorageStatus {
    datadir: PathBuf,
    pub(crate) reason: Option<String>,
}

pub(crate) async fn backup_restore_storage_status(
    fs: &FsRoot,
    deadline: Instant,
) -> Result<RestoreStorageStatus, ResponseError> {
    let deadline = deadline.min(Instant::now() + Duration::from_secs(3));
    let mut admin = connect_before_deadline(fs, deadline).await?;
    let (datadir, protected) = server_storage(&mut admin, deadline).await?;
    let fs = fs.clone();
    crate::backup::blocking(move || {
        check_deadline(deadline)?;
        let reason = storage_warning(&fs, &datadir, restore_project(), protected);
        Ok(RestoreStorageStatus { datadir, reason })
    })
    .await
}

fn storage_warning(
    fs: &FsRoot,
    path: &Path,
    project: Option<u32>,
    protected: bool,
) -> Option<String> {
    let check = || {
        let dir = open_data_directory(fs, path)?;
        let project = project.ok_or(io::ErrorKind::Unsupported)?;
        let quota = read_quota(&dir, project)?;
        check_quota_limits(&quota).map(|_| ())
    };
    if check().is_err() {
        Some(format!(
            "an enforced XFS project quota with hard byte and inode limits for the restore project is unavailable on {}",
            path.display(),
        ))
    } else if !protected {
        Some("the database server needs InnoDB file-per-table with binary, general and slow-query logs disabled".into())
    } else {
        None
    }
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
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn storage_uses_the_effective_datadir_or_the_mysql_default_when_unset() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let mysql = DEFAULT_DATA_DIRECTORY;
        let mariadb = "/var/lib/mariadb";
        for path in [mysql, mariadb] {
            std::fs::create_dir_all(fs.system_path(path)).unwrap();
        }
        for (reported, expected) in [
            (Some("/var/lib/mariadb/"), mariadb),
            (Some("/var/lib/mysql/"), mysql),
            (None, mysql),
            (Some(""), mysql),
        ] {
            let path = data_directory(reported).unwrap();
            assert_eq!(path, Path::new(expected));
            let dir = open_data_directory(&fs, &path).unwrap();
            assert_eq!(
                dir.metadata().unwrap().ino(),
                fs.system_path(expected).metadata().unwrap().ino()
            );
            assert!(
                storage_warning(&fs, &path, None, true)
                    .unwrap()
                    .ends_with(expected)
            );
        }
        std::fs::remove_dir(fs.system_path(mariadb)).unwrap();
        let path = data_directory(Some("/var/lib/mariadb/")).unwrap();
        assert_eq!(
            open_data_directory(&fs, &path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(
            storage_warning(&fs, &path, Some(1), true)
                .unwrap()
                .ends_with("/var/lib/mariadb")
        );
        std::fs::remove_dir(fs.system_path(mysql)).unwrap();
        assert_eq!(
            open_data_directory(&fs, &data_directory(None).unwrap())
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn datadir_resolution_refuses_unsafe_paths_and_symlinks() {
        for path in ["mysql", "/", "/var/lib/../mysql", "/var/lib/mysql\0"] {
            assert!(data_directory(Some(path)).is_err(), "{path:?}");
        }
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        std::fs::create_dir_all(fs.system_path("/var/lib/mysql")).unwrap();
        std::os::unix::fs::symlink("mysql", fs.system_path("/var/lib/mariadb")).unwrap();
        let path = data_directory(Some("/var/lib/mariadb")).unwrap();
        assert!(open_data_directory(&fs, &path).is_err());

        std::fs::set_permissions(
            fs.system_path(DEFAULT_DATA_DIRECTORY),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert_eq!(
            open_data_directory(&fs, Path::new(DEFAULT_DATA_DIRECTORY))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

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
