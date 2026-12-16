use std::{
    mem,
    net::{Ipv4Addr, SocketAddrV4},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::net::UnixListener as StdListener,
    },
    process::Command as Process,
};

use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    libc,
};
use std::sync::Arc;
use tokio::{
    net::{TcpStream, UnixListener},
    process::Command,
    sync::Semaphore,
};

use super::*;

pub(super) fn allocate(id: &str) -> u16 {
    // Ports only need to be unique within one app's namespace.
    20000 + u16::from_str_radix(&id[..4], 16).unwrap_or_default() % 10000
}

pub(super) fn restrictions(port: u16) -> String {
    format!(
        "PrivateNetwork=yes\nRestrictNamespaces=yes\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n\
         SocketBindDeny=any\nSocketBindAllow=ipv4:tcp:{port}\n"
    )
}

fn cookie(socket: &impl AsRawFd) -> io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut size = mem::size_of::<u64>() as libc::socklen_t;
    // The kernel writes a u64 network namespace cookie to the supplied buffer.
    let status = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            (&raw mut cookie).cast(),
            &raw mut size,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if size as usize != mem::size_of::<u64>() || cookie == 0 {
        return Err(io::Error::other("invalid network namespace cookie"));
    }
    Ok(cookie)
}

fn socket_for_cookie() -> io::Result<std::os::fd::OwnedFd> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};
    Ok(socket_with(
        AddressFamily::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

fn activated_socket() -> io::Result<StdListener> {
    if env::var("LISTEN_PID")
        .ok()
        .and_then(|pid| pid.parse::<u32>().ok())
        != Some(std::process::id())
        || env::var("LISTEN_FDS").as_deref() != Ok("1")
    {
        return Err(io::Error::other("missing hosted app activation socket"));
    }
    // systemd supplied exactly one descriptor starting at fd 3.
    let socket = unsafe { StdListener::from_raw_fd(3) };
    fcntl(&socket, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub(super) async fn serve(mut process: Process, port: u16) -> io::Result<()> {
    let inherited = activated_socket()?;
    // An inherited Unix listener retains its original namespace. Fail closed
    // before launching user code if systemd did not isolate this service.
    let local = socket_for_cookie()?;
    if cookie(&inherited)? == cookie(&local)? {
        return Err(io::Error::other(
            "hosted TCP ports require a private network namespace",
        ));
    }
    drop(local);
    let listener = UnixListener::from_std(inherited)?;
    process
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_FDNAMES");
    let mut child = Command::from(process).kill_on_drop(true).spawn()?;
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let slots = Arc::new(Semaphore::new(128));
    loop {
        tokio::select! {
            exit = child.wait() => {
                return if exit?.success() { Ok(()) } else { Err(io::Error::other("hosted app process exited")) };
            }
            connection = listener.accept() => {
                let (mut downstream, _) = connection?;
                let Ok(slot) = slots.clone().try_acquire_owned() else { continue; };
                tokio::spawn(async move {
                    let _slot = slot;
                    if let Ok(mut upstream) = TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_reports_the_same_namespace_for_local_tcp_and_unix_sockets() {
        let (socket, _) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(
            cookie(&socket).unwrap(),
            cookie(&socket_for_cookie().unwrap()).unwrap()
        );
    }
}
