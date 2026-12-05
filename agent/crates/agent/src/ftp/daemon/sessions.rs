use std::{
    collections::BTreeSet,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use nix::libc;

use super::*;

pub(super) fn revoke(retired: &BTreeSet<u64>) -> io::Result<()> {
    let mut signaled = Vec::new();
    for item in service_members()?.lines() {
        let pid: i32 = item.parse().map_err(io::Error::other)?;
        if pid <= 1 {
            return Err(io::Error::other("invalid FTPS service PID"));
        }
        // SAFETY: pidfd_open accepts a positive kernel PID and zero flags.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
        if fd < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                continue;
            }
            return Err(error);
        }
        // SAFETY: a successful pidfd_open returned a new owned file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let root = mount_id(Path::new(&format!("/proc/{pid}/root")));
        match root {
            Ok(id) if retired.contains(&id) => {}
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
        // The pidfd prevents PID reuse from signaling a different process.
        // SAFETY: this fd is a pidfd, SIGKILL needs no siginfo, and flags are zero.
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        } < 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        signaled.push(fd);
    }
    let mut pending: Vec<_> = signaled
        .iter()
        .map(|fd| libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !pending.is_empty() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::other(
                "could not confirm revocation of an FTPS session",
            ));
        }
        // SAFETY: pending points at a writable array of pollfd entries for this call.
        if unsafe {
            libc::poll(
                pending.as_mut_ptr(),
                pending.len() as libc::nfds_t,
                remaining.as_millis() as i32,
            )
        } < 0
        {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        pending.retain(|poll| poll.revents & libc::POLLIN == 0);
    }
    Ok(())
}
