use std::{fs::File, io, os::fd::AsRawFd};

use nix::libc::{self, Q_SETQUOTA, QIF_BLIMITS, SYS_quotactl_fd, dqblk};

const Q_XGETQSTATV: libc::c_int = (b'X' as libc::c_int) << 8 | 8;
const USER_QUOTA_ENFORCED: u16 = 1 << 1;

// Linux fs_quota_statv version 1. Only the version and flags are used.
#[repr(C, align(8))]
struct QuotaStatus {
    version: u8,
    padding: u8,
    flags: u16,
    remaining_fields: [u8; 156],
}

pub(crate) fn set_limits(
    home: &File,
    uid: u32,
    blocks: u64,
    inodes: Option<u64>,
) -> io::Result<bool> {
    set_selected_limits(home, uid, Some(blocks), inodes)
}

pub(crate) fn set_selected_limits(
    home: &File,
    uid: u32,
    blocks: Option<u64>,
    inodes: Option<u64>,
) -> io::Result<bool> {
    if !user_quota_enforced(home)? {
        return Ok(false);
    }

    let requested = |existing: &dqblk| {
        blocks.is_none_or(|limit| {
            existing.dqb_bhardlimit == limit && existing.dqb_bsoftlimit == limit
        }) && inodes.is_none_or(|limit| {
            existing.dqb_ihardlimit == limit && existing.dqb_isoftlimit == limit
        })
    };
    if read(home, uid).is_ok_and(|existing| requested(&existing)) {
        return Ok(true);
    }

    let limits = dqblk {
        dqb_bhardlimit: blocks.unwrap_or(0),
        dqb_bsoftlimit: blocks.unwrap_or(0),
        dqb_curspace: 0,
        dqb_ihardlimit: inodes.unwrap_or(0),
        dqb_isoftlimit: inodes.unwrap_or(0),
        dqb_curinodes: 0,
        dqb_btime: 0,
        dqb_itime: 0,
        dqb_valid: blocks.map_or(0, |_| QIF_BLIMITS) | inodes.map_or(0, |_| libc::QIF_ILIMITS),
    };
    // SAFETY: the fd is borrowed and limits matches the kernel's if_dqblk layout.
    // The validity mask selects the limits to update. The low bits select USRQUOTA.
    let result = unsafe {
        libc::syscall(
            SYS_quotactl_fd,
            home.as_raw_fd(),
            (Q_SETQUOTA as u32) << 8,
            uid,
            &limits,
        )
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(requested(&read(home, uid)?))
    }
}

fn user_quota_enforced(home: &File) -> io::Result<bool> {
    let mut status = QuotaStatus {
        version: 1,
        padding: 0,
        flags: 0,
        remaining_fields: [0; 156],
    };
    // The fd identifies the home filesystem even when /home is a separate mount.
    // SAFETY: the borrowed fd stays open and status is writable for the kernel ABI.
    let result = unsafe {
        libc::syscall(
            SYS_quotactl_fd,
            home.as_raw_fd(),
            Q_XGETQSTATV << 8,
            0u32,
            &mut status,
        )
    };
    if result == -1 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL | libc::ESRCH) => Ok(false),
            _ => Err(error),
        };
    }
    Ok(status.flags & USER_QUOTA_ENFORCED != 0)
}

pub(crate) fn read_enforced(home: &File, uid: u32) -> io::Result<dqblk> {
    if !user_quota_enforced(home)? {
        return Err(io::Error::other("user quota is not enforced"));
    }
    read(home, uid)
}

/// Read allocated space for this account UID on the home filesystem.
pub(super) fn used_bytes(home: &File, uid: u32) -> io::Result<u64> {
    let usage = read(home, uid)?;
    if usage.dqb_valid & libc::QIF_SPACE == 0 {
        return Err(io::Error::other("filesystem quota space is unavailable"));
    }
    Ok(usage.dqb_curspace)
}

pub(crate) fn read(home: &File, uid: u32) -> io::Result<dqblk> {
    let mut usage = std::mem::MaybeUninit::<dqblk>::zeroed();
    // SAFETY: the fd is borrowed and the destination matches the kernel's if_dqblk ABI.
    let result = unsafe {
        libc::syscall(
            SYS_quotactl_fd,
            home.as_raw_fd(),
            (libc::Q_GETQUOTA as u32) << 8,
            uid,
            usage.as_mut_ptr(),
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful syscall initialized the ABI struct.
    Ok(unsafe { usage.assume_init() })
}
