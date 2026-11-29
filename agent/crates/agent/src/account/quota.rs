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

pub(super) fn set(home: &File, uid: u32, blocks: u64) -> io::Result<bool> {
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
    if status.flags & USER_QUOTA_ENFORCED == 0 {
        return Ok(false);
    }

    let limits = dqblk {
        dqb_bhardlimit: blocks,
        dqb_bsoftlimit: blocks,
        dqb_curspace: 0,
        dqb_ihardlimit: 0,
        dqb_isoftlimit: 0,
        dqb_curinodes: 0,
        dqb_btime: 0,
        dqb_itime: 0,
        dqb_valid: QIF_BLIMITS,
    };
    // SAFETY: the fd is borrowed and limits matches the kernel's if_dqblk layout.
    // The mask updates only the block limits. The low 8 command bits select USRQUOTA.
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
        Ok(true)
    }
}
