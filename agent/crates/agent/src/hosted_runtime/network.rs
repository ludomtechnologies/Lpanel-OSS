use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{
            fs::OpenOptionsExt,
            net::{SocketAddr as UnixAddr, UnixDatagram},
        },
    },
};

use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    libc,
    sched::{CloneFlags, setns},
    unistd::{User, setgid, setgroups, setuid},
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::Semaphore,
    time::timeout,
};

use super::*;
use crate::command::{CommandRunner, RealRunner};
use std::sync::Arc;

pub(crate) const SLIRP: &str = "/usr/bin/slirp4netns";
pub(crate) const IP: &str = "/usr/sbin/ip";
pub(crate) const NFT: &str = "/usr/sbin/nft";
const TAP: &std::ffi::CStr = c"lpanel-egress";
const MTU: &str = "1500";
const GUEST_V4: &str = "192.0.2.100";
const GATEWAY_V4: &str = "192.0.2.2";
const GUEST_V6: &str = "fd00::100";
const GATEWAY_V6: &str = "fd00::2";
const TRANSPORT_DIR: &str = "/run/lpanel-egress";
const TRANSPORT: &str = "/run/lpanel-egress/transport.sock";
const LOCAL_TCP: [u16; 2] = [587, 3306];
pub(crate) const SMTP_RELAY_PREFIX: &str = "fd6c:7061:6e65::/48";
const DNS_PORT: u16 = 53;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn available(fs: &FsRoot) -> bool {
    [SLIRP, IP, NFT]
        .iter()
        .all(|program| tool_available(fs, program))
}

pub(crate) fn tool_available(fs: &FsRoot, program: &str) -> bool {
    trusted_executable(fs, Path::new(program), Path::new("/usr")).is_some()
}

pub(super) fn require(fs: &FsRoot) -> Result<(), ResponseError> {
    if available(fs) {
        Ok(())
    } else {
        Err(conflict(
            "Install port-mode networking from App runtimes first",
        ))
    }
}

pub(super) fn require_link() -> io::Result<()> {
    // This name can only be created by the privileged setup in the app's namespace.
    if unsafe { libc::if_nametoindex(TAP.as_ptr()) } == 0 {
        return Err(io::Error::other(
            "hosted app outbound network is unavailable",
        ));
    }
    Ok(())
}

fn open_tap() -> io::Result<File> {
    let tap = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")?;
    // TUNSETIFF expects a zero-initialized ifreq with a terminated interface name.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(TAP.to_bytes()) {
        *slot = *byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
    if unsafe { libc::ioctl(tap.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(tap)
}

async fn checked(runner: &dyn CommandRunner, cmd: Command) -> io::Result<()> {
    let result = runner.run(&cmd).await?;
    if result.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} failed: {}",
            cmd.program.to_string_lossy(),
            String::from_utf8_lossy(&result.stderr)
        )))
    }
}

async fn configure(runner: &dyn CommandRunner) -> io::Result<()> {
    let name = TAP.to_str().map_err(io::Error::other)?;
    let command = |program| Command::new(program, Duration::from_secs(2)).clear_environment();
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "set", name, "mtu", MTU, "addrgenmode", "none", "up"],
        vec!["addr", "add", &format!("{GUEST_V4}/24"), "dev", name],
        vec!["-6", "addr", "add", "fe80::2/64", "dev", name, "nodad"],
        vec![
            "-6",
            "addr",
            "add",
            &format!("{GUEST_V6}/64"),
            "dev",
            name,
            "nodad",
        ],
        vec!["route", "add", "default", "via", GATEWAY_V4, "dev", name],
        vec![
            "-6", "route", "add", "default", "via", GATEWAY_V6, "dev", name,
        ],
    ] {
        checked(runner, command(IP).args(args)).await?;
    }
    let rules = format!(
        "table inet lpanel_egress {{
            chain input {{
                type filter hook input priority filter; policy accept;
                iifname \"{name}\" ct state established,related accept
                iifname \"{name}\" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
                iifname \"{name}\" drop
            }}
            chain output {{
                type filter hook output priority filter; policy accept;
                oifname \"{name}\" ip daddr {{ 0.0.0.0, 127.0.0.0/8 }} drop
                oifname \"{name}\" ip6 daddr {{ ::, ::1, ::ffff:0:0/96 }} drop
            }}
        }}\n"
    );
    checked(
        runner,
        command(NFT)
            .args(["-f", "-"])
            .input(zeroize::Zeroizing::new(rules.into_bytes())),
    )
    .await
}

fn local_resolvers(contents: &str) -> BTreeSet<IpAddr> {
    contents
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            (fields.next()? == "nameserver").then_some(())?;
            fields.next()?.parse::<IpAddr>().ok()
        })
        .map(|address| address.to_canonical())
        .filter(IpAddr::is_loopback)
        .collect()
}

// All listeners are opened in the guest before changing namespaces. The
// connector will run after switching to the host and dropping privileges.
struct LocalListeners {
    tcp: Vec<(TcpListener, SocketAddr)>,
    udp: Vec<(UdpSocket, SocketAddr)>,
}

fn local_listeners(resolvers: BTreeSet<IpAddr>) -> io::Result<LocalListeners> {
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for port in LOCAL_TCP {
        let host = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        for guest in [host, SocketAddr::from((Ipv6Addr::LOCALHOST, port))] {
            tcp.push((bind_tcp(guest)?, host));
        }
    }
    for address in resolvers {
        let socket = SocketAddr::new(address, DNS_PORT);
        tcp.push((bind_tcp(socket)?, socket));
        let listener = std::net::UdpSocket::bind(socket)?;
        listener.set_nonblocking(true)?;
        udp.push((UdpSocket::from_std(listener)?, socket));
    }
    Ok(LocalListeners { tcp, udp })
}

fn bind_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    let listener = std::net::TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener)
}

async fn relay_tcp(
    listener: TcpListener,
    host: SocketAddr,
    slots: Arc<Semaphore>,
    smtp_source: Ipv6Addr,
) -> io::Result<()> {
    loop {
        let (mut guest, _) = listener.accept().await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        tokio::spawn(async move {
            let _slot = slot;
            if let Ok(Ok(mut upstream)) =
                timeout(CONNECT_TIMEOUT, connect_local(host, smtp_source)).await
            {
                let _ = tokio::io::copy_bidirectional(&mut guest, &mut upstream).await;
            }
        });
    }
}

pub(crate) fn submission_source(uid: u32) -> Ipv6Addr {
    let [first, second, third, fourth] = uid.to_be_bytes();
    Ipv6Addr::new(
        0xfd6c,
        0x7061,
        0x6e65,
        u16::from_be_bytes([first, second]),
        u16::from_be_bytes([third, fourth]),
        0,
        0,
        1,
    )
}

async fn connect_local(host: SocketAddr, smtp_source: Ipv6Addr) -> io::Result<TcpStream> {
    if host.port() != 587 {
        return TcpStream::connect(host).await;
    }
    let socket = TcpSocket::new_v6()?;
    let enabled: libc::c_int = 1;
    // The host installs a local route for the reserved relay prefix. Freebind
    // permits a distinct local source for every UID without assigning addresses.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_FREEBIND,
            std::ptr::from_ref(&enabled).cast(),
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    socket.bind(SocketAddr::from((smtp_source, 0)))?;
    socket
        .connect(SocketAddr::from((Ipv6Addr::LOCALHOST, host.port())))
        .await
}

async fn relay_dns(listener: UdpSocket, host: SocketAddr, slots: Arc<Semaphore>) -> io::Result<()> {
    let listener = Arc::new(listener);
    let mut buffer = vec![0; 65535];
    loop {
        let (count, guest) = listener.recv_from(&mut buffer).await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let listener = listener.clone();
        let query = buffer[..count].to_vec();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = timeout(CONNECT_TIMEOUT, async {
                let any = if host.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let upstream = UdpSocket::bind(any).await?;
                upstream.connect(host).await?;
                upstream.send(&query).await?;
                let mut response = vec![0; 65535];
                let count = upstream.recv(&mut response).await?;
                listener.send_to(&response[..count], guest).await
            })
            .await;
        });
    }
}

fn slirp_args(ready: i32) -> Vec<String> {
    [
        "--target-type=bess",
        "--enable-ipv6",
        "--enable-seccomp",
        "--disable-host-loopback",
        "--disable-dns",
        "--cidr=192.0.2.0/24",
        "--mtu",
        MTU,
        "--ready-fd",
        &ready.to_string(),
        TRANSPORT,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

async fn connect_transport() -> io::Result<AsyncFd<OwnedFd>> {
    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with,
    };

    let address = SocketAddrUnix::new(TRANSPORT)?;
    loop {
        let stream = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        match connect(&stream, &address) {
            Ok(()) => {
                fs::remove_file(TRANSPORT)?;
                // This owned, nonblocking descriptor is used only by this reactor.
                return unsafe { AsyncFd::register(stream) }.map_err(Into::into);
            }
            Err(
                rustix::io::Errno::NOENT
                | rustix::io::Errno::CONNREFUSED
                | rustix::io::Errno::AGAIN,
            ) => {
                sleep(Duration::from_millis(20)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn notify_ready() -> io::Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;

    let socket =
        env::var_os("NOTIFY_SOCKET").ok_or_else(|| io::Error::other("missing notify socket"))?;
    let addr = match socket.as_bytes().strip_prefix(b"@") {
        Some(name) => UnixAddr::from_abstract_name(name)?,
        None => UnixAddr::from_pathname(socket)?,
    };
    UnixDatagram::unbound()?
        .send_to_addr(b"READY=1", &addr)
        .map(drop)
}

async fn carry_frames(tap: AsyncFd<OwnedFd>, transport: AsyncFd<OwnedFd>) -> io::Result<()> {
    // The BESS transport and TAP both carry one Ethernet frame per operation.
    let outbound = copy_frames(&tap, &transport);
    let inbound = copy_frames(&transport, &tap);
    tokio::try_join!(outbound, inbound).map(|((), ())| ())
}

async fn copy_frames(source: &AsyncFd<OwnedFd>, destination: &AsyncFd<OwnedFd>) -> io::Result<()> {
    let mut frame = vec![0; 65535];
    loop {
        let size = source
            .async_io(Interest::READABLE, |fd| {
                nix::unistd::read(fd, &mut frame).map_err(io::Error::from)
            })
            .await?;
        if size < 14 {
            return Err(io::Error::other(
                "hosted app Ethernet transport closed or delivered a short frame",
            ));
        }
        let written = destination
            .async_io(Interest::WRITABLE, |fd| {
                nix::unistd::write(fd, &frame[..size]).map_err(io::Error::from)
            })
            .await?;
        if written != size {
            return Err(io::Error::other(
                "incomplete hosted app Ethernet frame write",
            ));
        }
    }
}

/// Invoked in a dedicated systemd service. Only setup runs as root.
pub async fn serve(user: &str) -> io::Result<()> {
    lpanel_proto::validate::account_name(user).map_err(|error| io::Error::other(error.message))?;
    let user = User::from_name(user)?
        .filter(|user| user.uid.as_raw() >= 1000 && user.gid.as_raw() >= 1000)
        .ok_or_else(|| io::Error::other("missing hosted app account"))?;
    let host_ns = File::open("/proc/1/ns/net")?;
    let guest_ns = fs::metadata("/proc/self/ns/net")?;
    let host_meta = host_ns.metadata()?;
    let host_mounts = fs::metadata("/proc/1/ns/mnt")?;
    let private_mounts = fs::metadata("/proc/self/ns/mnt")?;
    if !geteuid().is_root()
        || (guest_ns.dev(), guest_ns.ino()) == (host_meta.dev(), host_meta.ino())
        || (private_mounts.dev(), private_mounts.ino()) == (host_mounts.dev(), host_mounts.ino())
    {
        return Err(io::Error::other(
            "hosted app networking requires an isolated setup process",
        ));
    }
    let tap = open_tap()?;
    configure(&RealRunner).await?;
    let resolvers = fs::read_to_string("/etc/resolv.conf")?;
    let LocalListeners { tcp, udp } = local_listeners(local_resolvers(&resolvers))?;

    // The current-thread runtime stays on this thread. Keep the guest TAP and
    // listeners open, but create all upstream sockets in the host namespace.
    setns(&host_ns, CloneFlags::CLONE_NEWNET)?;
    drop(host_ns);
    let smtp_source = submission_source(user.uid.as_raw());
    let relay = format!(
        "add element inet lpanel_smtp_local relay_uids {{ {smtp_source} . {} }}\n",
        user.uid
    );
    checked(
        &RealRunner,
        Command::new(NFT, Duration::from_secs(2))
            .args(["-f", "-"])
            .clear_environment()
            .input(zeroize::Zeroizing::new(relay.into_bytes())),
    )
    .await?;
    // systemd mounts this directory only in the helper's mount namespace.
    nix::unistd::chown(TRANSPORT_DIR, Some(user.uid), Some(user.gid))?;
    setgroups(&[])?;
    setgid(user.gid)?;
    setuid(user.uid)?;
    nix::sys::prctl::set_dumpable(false)?;

    let (write_ready, read_ready) = tokio::net::unix::pipe::pipe()?;
    let write_ready = write_ready.into_nonblocking_fd()?;
    let mut child = tokio::process::Command::new(SLIRP);
    child
        .env_clear()
        .args(slirp_args(write_ready.as_raw_fd()))
        .kill_on_drop(true);
    // Only the child needs the readiness write descriptor.
    unsafe {
        child.pre_exec(move || {
            fcntl(&write_ready, FcntlArg::F_SETFD(FdFlag::empty()))?;
            Ok(())
        });
    }
    let mut slirp = child.spawn()?;
    drop(child); // Close the write end held by the spawn closure.
    let transport = tokio::select! {
        result = timeout(Duration::from_secs(3), connect_transport()) => result??,
        result = slirp.wait() => return Err(io::Error::other(format!("slirp4netns exited: {}", result?))),
    };
    let mut ready = [0];
    let count = timeout(Duration::from_secs(4), async {
        loop {
            read_ready.readable().await?;
            match read_ready.try_read(&mut ready) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => break result,
            }
        }
    })
    .await??;
    if count != 1 || ready != *b"1" || slirp.try_wait()?.is_some() {
        return Err(io::Error::other(
            "slirp4netns exited before enabling hosted app networking",
        ));
    }

    // The owned TAP was opened with O_NONBLOCK and has no other reactor.
    let tap = unsafe { AsyncFd::register(OwnedFd::from(tap)) }?;
    let mut relays = JoinSet::new();
    let tcp_slots = Arc::new(Semaphore::new(128));
    let smtp_slots = Arc::new(Semaphore::new(8));
    let dns_slots = Arc::new(Semaphore::new(32));
    for (listener, host) in tcp {
        let slots = if host.port() == 587 {
            &smtp_slots
        } else {
            &tcp_slots
        };
        relays.spawn(relay_tcp(listener, host, slots.clone(), smtp_source));
    }
    for (listener, host) in udp {
        relays.spawn(relay_dns(listener, host, dns_slots.clone()));
    }
    notify_ready()?;
    tokio::select! {
        result = slirp.wait() => Err(io::Error::other(format!("slirp4netns exited: {}", result?))),
        result = carry_frames(tap, transport) => result,
        result = relays.join_next() => {
            result.ok_or_else(|| io::Error::other("hosted app loopback relay stopped"))??
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slirp_uses_a_private_packet_socket_without_inbound_forwarding() {
        let args = slirp_args(4);
        assert!(args.windows(2).any(|args| args == ["--ready-fd", "4"]));
        assert!(args.iter().any(|arg| arg == "--target-type=bess"));
        assert!(args.iter().any(|arg| arg == "--disable-host-loopback"));
        assert!(args.iter().any(|arg| arg == "--disable-dns"));
        assert!(!args.iter().any(|arg| arg == "--api-socket" || arg == "-a"));
        assert_eq!(args.last().map(String::as_str), Some(TRANSPORT));
    }

    #[test]
    fn host_stub_resolvers_keep_their_exact_loopback_addresses() {
        assert_eq!(
            local_resolvers(
                "nameserver 127.0.0.53\nnameserver 192.0.2.4\nnameserver ::1\nnameserver ::ffff:127.0.0.54 # DNS\n"
            ),
            BTreeSet::from([
                "127.0.0.53".parse().unwrap(),
                "::1".parse().unwrap(),
                "127.0.0.54".parse().unwrap()
            ])
        );
        assert_eq!(LOCAL_TCP, [587, 3306]);
    }

    #[test]
    fn smtp_relay_prefix_preserves_all_bits_of_the_account_uid() {
        let sources: BTreeSet<_> = [0, 1000, 1001, 0xfe0000, 0x8000_0000, u32::MAX - 1]
            .map(submission_source)
            .into_iter()
            .collect();
        assert_eq!(sources.len(), 6);
        for address in sources {
            assert_eq!(&address.segments()[..3], &[0xfd6c, 0x7061, 0x6e65]);
            assert_eq!(address.segments()[5], 0);
        }
        assert_eq!(
            submission_source(u32::MAX - 1).segments()[3..5],
            [0xffff, 0xfffe]
        );
    }
}
