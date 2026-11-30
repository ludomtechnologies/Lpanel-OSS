use std::{
    collections::HashMap,
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::Path,
};

use nix::libc;
use tokio::io::unix::AsyncFd;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const TCP_LISTEN: u8 = 10;
const UDIAG_SHOW_VFS: u32 = 2;
const UNIX_DIAG_VFS: u16 = 1;

#[derive(Default)]
pub(super) struct ListenerInventory(HashMap<(u32, u32), u32>);

impl ListenerInventory {
    /// Match by the bound file's VFS identity. Socket names in /proc/net/unix
    /// can contain unescaped data from other users.
    pub(super) fn inode(&self, path: &Path) -> io::Result<Option<u32>> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_socket() => metadata,
            Ok(_) => return Err(io::Error::other("PHP-FPM socket path is not a socket")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        // unix_diag_vfs uses the kernel dev_t encoding, with 20 minor bits.
        let device = libc::major(metadata.dev()) << 20 | libc::minor(metadata.dev());
        Ok(self.0.get(&(metadata.ino() as u32, device)).copied())
    }
}

pub(super) async fn listener_inventory() -> io::Result<ListenerInventory> {
    // SAFETY: OwnedFd holds the unique, nonblocking socket descriptor until
    // AsyncFd deregisters it. The I/O callbacks only borrow the descriptor.
    let socket = unsafe { AsyncFd::register(diag_socket()?)? };
    // Linux nlmsghdr and unix_diag_req, both in native byte order.
    let mut request = Vec::with_capacity(40);
    request.extend(40u32.to_ne_bytes());
    request.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request.extend(((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    request.extend(
        [
            1, // Sequence number
            0, // Port ID assigned by the kernel
            u32::from_ne_bytes([libc::AF_UNIX as u8, 0, 0, 0]),
            1 << TCP_LISTEN,
            0,
            UDIAG_SHOW_VFS,
            0,
            0,
        ]
        .into_iter()
        .flat_map(u32::to_ne_bytes),
    );
    socket
        .async_io(tokio::io::Interest::WRITABLE, |fd| {
            // SAFETY: request is valid for its length and fd is a connected netlink socket.
            let length =
                unsafe { libc::send(fd.as_raw_fd(), request.as_ptr().cast(), request.len(), 0) };
            if length < 0 {
                return Err(io::Error::last_os_error());
            }
            if length as usize != request.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "incomplete UNIX socket diagnostic request",
                ));
            }
            Ok(())
        })
        .await?;

    let mut inventory = ListenerInventory::default();
    let mut buffer = vec![0; 65536];
    loop {
        let len = socket
            .async_io(tokio::io::Interest::READABLE, |fd| {
                receive_from_kernel(fd, &mut buffer)
            })
            .await?;
        let mut packet = &buffer[..len];
        while !packet.is_empty() {
            let (header, payload) = packet.split_at_checked(16).ok_or_else(malformed)?;
            let length = word(header, 0) as usize;
            let message = payload
                .get(..length.checked_sub(16).ok_or_else(malformed)?)
                .ok_or_else(malformed)?;
            if halfword(header, 6) & libc::NLM_F_DUMP_INTR as u16 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "UNIX socket inventory changed",
                ));
            }
            match i32::from(halfword(header, 4)) {
                libc::NLMSG_DONE | libc::NLMSG_ERROR => {
                    let status = message.get(..4).ok_or_else(malformed)?;
                    let status = word(status, 0) as i32;
                    return if status == 0 {
                        Ok(inventory)
                    } else {
                        Err(io::Error::from_raw_os_error(status.saturating_neg()))
                    };
                }
                kind if kind == i32::from(SOCK_DIAG_BY_FAMILY) => {
                    if let Some((vfs, inode)) = message_inode(message)? {
                        inventory.0.insert(vfs, inode);
                    }
                }
                _ => return Err(malformed()),
            }
            packet = packet
                .get(length.next_multiple_of(4)..)
                .ok_or_else(malformed)?;
        }
    }
}

type ListenerIdentity = ((u32, u32), u32);

fn message_inode(message: &[u8]) -> io::Result<Option<ListenerIdentity>> {
    let (socket, mut attrs) = message.split_at_checked(16).ok_or_else(malformed)?;
    if socket[0] != libc::AF_UNIX as u8
        || socket[1] != libc::SOCK_STREAM as u8
        || socket[2] != TCP_LISTEN
    {
        return Ok(None);
    }
    while let Some((header, data)) = attrs.split_at_checked(4) {
        let length = usize::from(halfword(header, 0));
        let attr = data
            .get(..length.checked_sub(4).ok_or_else(malformed)?)
            .ok_or_else(malformed)?;
        if halfword(header, 2) == UNIX_DIAG_VFS && attr.len() == 8 {
            return Ok(Some(((word(attr, 0), word(attr, 4)), word(socket, 4))));
        }
        attrs = attrs
            .get(length.next_multiple_of(4)..)
            .ok_or_else(malformed)?;
    }
    Ok(None)
}

fn diag_socket() -> io::Result<OwnedFd> {
    // SAFETY: socket takes only integer arguments. On success we own the fd.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was just opened above, and the zeroed address denotes the kernel.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: address has the Linux sockaddr_nl layout and stays live for connect.
    if unsafe { libc::connect(fd.as_raw_fd(), (&raw const address).cast(), len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn receive_from_kernel(fd: &OwnedFd, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: sockaddr_nl consists of integers. Both receive buffers are
    // properly initialized and writable for their supplied lengths.
    let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut sender_len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    let len = unsafe {
        libc::recvfrom(
            fd.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_TRUNC,
            (&raw mut sender).cast(),
            &mut sender_len,
        )
    };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    let len = len as usize;
    if len == 0
        || len > buffer.len()
        || sender_len as usize != size_of::<libc::sockaddr_nl>()
        || sender.nl_family != libc::AF_NETLINK as libc::sa_family_t
        || sender.nl_pid != 0
        || sender.nl_groups != 0
    {
        return Err(malformed());
    }
    Ok(len)
}

fn halfword(bytes: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes([bytes[offset], bytes[offset + 1]])
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "malformed UNIX socket diagnostic",
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::*;

    #[tokio::test]
    async fn identifies_the_bound_file_even_when_its_accept_queue_is_full() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pool.sock");
        let previous = UnixListener::bind(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        // SAFETY: listener owns a valid UNIX stream socket. A backlog of zero
        // on Linux still permits one pending connection.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let _busy = UnixStream::connect(&path).unwrap();

        let inode = nix::sys::stat::fstat(&listener).unwrap().st_ino as u32;
        assert_eq!(
            listener_inventory().await.unwrap().inode(&path).unwrap(),
            Some(inode)
        );
        drop(listener);
        assert!(path.exists());
        assert_eq!(
            listener_inventory().await.unwrap().inode(&path).unwrap(),
            None
        );
        drop(previous);
    }
}
