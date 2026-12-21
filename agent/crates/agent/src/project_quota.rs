use std::{fs::File, io, os::fd::AsRawFd};

use nix::{libc, sys::statfs::FsType};

const PRJQUOTA: u32 = 2;
const Q_XGETQSTATV: u32 = 0x5808;
const PROJECT_QUOTA_ENFORCED: u16 = 1 << 5;
pub(crate) const FS_XFLAG_PROJINHERIT: u32 = 1 << 9;
// Linux magic.h defines the XFS identifier for both glibc and musl builds.
pub(crate) const XFS_SUPER_MAGIC: FsType = FsType(0x5846_5342);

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
pub(crate) struct ProjectAttrs {
    pub(crate) flags: u32,
    extent_size: u32,
    extents: u32,
    pub(crate) project: u32,
    cow_extent_size: u32,
    padding: [u8; 8],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Capacity {
    pub(crate) bytes: u64,
    pub(crate) inodes: u64,
}

pub(crate) fn set_attrs(dir: &File, attrs: &ProjectAttrs) -> io::Result<()> {
    // SAFETY: dir is an open directory and attrs has the kernel fsxattr layout.
    checked(unsafe {
        libc::ioctl(
            dir.as_raw_fd(),
            libc::_IOW::<ProjectAttrs>(b'X'.into(), 32),
            attrs,
        )
    })
}

pub(crate) fn attrs(dir: &File) -> io::Result<ProjectAttrs> {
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

pub(crate) fn enforced(store: &File) -> io::Result<bool> {
    let mut status = QuotaStatus {
        version: 1,
        padding: 0,
        flags: 0,
        rest: [0; 156],
    };
    quota_call(store, Q_XGETQSTATV, 0, &mut status)?;
    Ok(status.flags & PROJECT_QUOTA_ENFORCED != 0)
}

pub(crate) fn get_quota(store: &File, project: u32) -> io::Result<(Capacity, Capacity)> {
    decode_quota(raw_quota(store, project)?)
}

fn raw_quota(store: &File, project: u32) -> io::Result<libc::dqblk> {
    let mut usage = std::mem::MaybeUninit::<libc::dqblk>::zeroed();
    quota_call(store, libc::Q_GETQUOTA as u32, project, usage.as_mut_ptr())?;
    // SAFETY: the successful Q_GETQUOTA syscall filled the zeroed dqblk.
    Ok(unsafe { usage.assume_init() })
}

pub(crate) fn require_unused_quota(store: &File, project: u32) -> io::Result<()> {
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

pub(crate) fn clear_quota(store: &File, project: u32) -> io::Result<()> {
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

pub(crate) fn decode_quota(usage: libc::dqblk) -> io::Result<(Capacity, Capacity)> {
    let required = libc::QIF_BLIMITS | libc::QIF_ILIMITS | libc::QIF_SPACE | libc::QIF_INODES;
    if usage.dqb_valid & required != required
        || usage.dqb_bhardlimit == 0
        || usage.dqb_ihardlimit == 0
    {
        return Err(io::Error::other(
            "filesystem project is missing a hard block or inode quota",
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

pub(crate) fn set_quota(store: &File, project: u32, limits: Capacity) -> io::Result<()> {
    let mut quota = encode_quota(limits);
    quota_call(store, libc::Q_SETQUOTA as u32, project, &mut quota)?;
    if get_quota(store, project)?.0 != limits {
        return Err(io::Error::other(
            "could not confirm hard project filesystem quotas",
        ));
    }
    Ok(())
}

pub(crate) fn encode_quota(limits: Capacity) -> libc::dqblk {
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
