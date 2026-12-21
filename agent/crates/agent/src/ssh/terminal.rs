use std::{
    ffi::CString,
    io,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::{fs::PermissionsExt, net::UnixStream as StdUnixStream, process::CommandExt},
    },
    path::Path,
    process::Stdio,
    time::Duration,
};

use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    libc,
    pty::{Winsize, openpty},
    unistd::{Gid, Uid, chdir, chroot, read, setgroups, setresgid, setresuid, setsid, write},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, unix::AsyncFd},
    net::UnixStream,
    process::{Child, Command},
    time::{Instant, Sleep, sleep, timeout},
};

use super::{
    BUSYBOX, JAILS, bind, component, php, populate_jail, require_isolation, require_jail_storage,
    sessions,
};
use crate::{
    account,
    command::RealRunner,
    fs_root::{FsRoot, Owner},
};

const MAX_FRAME: usize = 16 * 1024 + 1;
const IDLE: Duration = Duration::from_secs(5 * 60);
const PTY_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const READY: u8 = 0;
const UNAVAILABLE: u8 = 1;
const BUSY: u8 = 2;
const TASK_LIMIT: u8 = 3;
const SESSION_CAPACITY: u8 = 4;
const PROBE_REPLY: &[u8] = b"lpanel-terminal-v1\n";

pub async fn serve_terminal(allowed_uid: u32) -> io::Result<()> {
    require_isolation()?;
    let socket = StdUnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    socket.set_nonblocking(true)?;
    let mut socket = UnixStream::from_std(socket)?;
    let peer = socket.peer_cred()?.uid();
    if peer != 0 && peer != allowed_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid terminal peer",
        ));
    }

    let fs = FsRoot::new("/")?;
    require_jail_storage(&fs)?;
    if sessions::verify_connection(&fs)? != sessions::Connection::Terminal {
        return Err(io::Error::other(
            "terminal requires its isolated connection unit",
        ));
    }
    let request = timeout(Duration::from_secs(3), read_request(&mut socket)).await??;
    let Some(user) = request else {
        // Activation holds the configuration lock. Check the worker and PTY
        // without enrolling an account or starting a shell.
        verify_terminal_startup(&fs)?;
        return socket.write_all(PROBE_REPLY).await;
    };
    let Some(owner) = enroll(&fs, &user, &mut socket).await? else {
        return Ok(());
    };
    let home = fs
        .open_account_home(&user, owner, false)?
        .ok_or_else(|| io::Error::other("hosting account home is missing"))?;
    let php = php::policy(&fs, &RealRunner, &user)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "could not read terminal PHP policy");
            php::PhpCli::default()
        });
    populate_jail(&fs, &user, &home, None, Some((&php, owner)), bind).await?;
    socket.write_u8(READY).await?;
    // The API commits the audit entry before authorizing the shell to start.
    match timeout(Duration::from_secs(5), socket.read_u8()).await? {
        Ok(1) => (),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
        Ok(_) => return Err(invalid_frame()),
        Err(error) => return Err(error),
    }
    if let Err(error) = sessions::place(&fs, &user).await {
        let status = match error.get_ref().and_then(|cause| cause.downcast_ref()) {
            Some(sessions::Refusal::Tasks) => TASK_LIMIT,
            Some(sessions::Refusal::Capacity) => SESSION_CAPACITY,
            None => return Err(error),
        };
        return socket.write_u8(status).await;
    }
    let (mut shell, master) = launch(&user, owner)?;
    socket.write_u8(READY).await?;

    let (mut incoming, mut outgoing) = socket.split();
    let idle = sleep(IDLE);
    let relay_output = output(&master, &mut outgoing);
    tokio::pin!(idle);
    tokio::pin!(relay_output);
    let result = tokio::select! {
        result = input(&mut incoming, &master, idle.as_mut()) => result,
        result = &mut relay_output => result,
        result = shell.wait() => {
            result?;
            // Flush pending output briefly. A background job can keep the
            // slave open after the login shell exits.
            timeout(Duration::from_secs(1), &mut relay_output)
                .await
                .unwrap_or(Ok(()))
        },
    };
    // Exiting the service's PID namespace kills every descendant, including
    // jobs that left the shell's process group or still hold its PTY open.
    match result {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<String>> {
    let length = usize::from(stream.read_u8().await?);
    if length == 0 {
        return Ok(None);
    }
    let mut username = [0; 32];
    let bytes = username.get_mut(..length).ok_or_else(invalid_frame)?;
    stream.read_exact(bytes).await?;
    let username = std::str::from_utf8(bytes).map_err(|_| invalid_frame())?;
    lpanel_proto::validate::account_name(username).map_err(|_| invalid_frame())?;
    Ok(Some(username.to_owned()))
}

fn verify_terminal_startup(fs: &FsRoot) -> io::Result<()> {
    if component::recovery_pending(fs)? {
        return Err(io::Error::other("SSH component recovery is pending"));
    }
    fs.open_trusted_file(Path::new(component::CONFIG), 0o077)?;
    let tool = fs.open_trusted_file(Path::new(BUSYBOX), 0o022)?;
    if tool.metadata()?.permissions().mode() & 0o111 == 0 {
        return Err(io::Error::other("SSH component tool is not executable"));
    }
    openpty(None, None)?;
    Ok(())
}

async fn enroll(fs: &FsRoot, user: &str, socket: &mut UnixStream) -> io::Result<Option<Owner>> {
    let (owner, status) = {
        let lock = fs.lock_configuration_for_read()?;
        if lock.is_none()
            || component::recovery_pending(fs)?
            || fs
                .open_trusted_file(Path::new(component::CONFIG), 0o077)
                .is_err()
        {
            (None, UNAVAILABLE)
        } else if let Ok((owner, false)) = account::ready_account(fs, user) {
            if owner.uid == 0 || owner.gid == 0 {
                (None, UNAVAILABLE)
            } else if sessions::enroll_terminal(fs, user)? {
                (Some(owner), READY)
            } else {
                (None, BUSY)
            }
        } else {
            (None, UNAVAILABLE)
        }
    };
    if owner.is_none() {
        socket.write_u8(status).await?;
    }
    Ok(owner)
}

fn launch(user: &str, owner: Owner) -> io::Result<(Child, AsyncFd<OwnedFd>)> {
    let pty = openpty(Some(&winsize(80, 24)), None)?;
    fcntl(&pty.master, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
    // SAFETY: AsyncFd owns the nonblocking master and the callbacks only
    // borrow it. The slave is a separate descriptor.
    let master = unsafe { AsyncFd::register(pty.master)? };
    let jail = CString::new(format!("{JAILS}/{user}"))?;
    let home = format!("/home/{user}");
    let working_directory = CString::new(home.as_str())?;
    let uid = Uid::from_raw(owner.uid);
    let gid = Gid::from_raw(owner.gid);

    let mut command = Command::new("/usr/sbin/nologin");
    command
        .kill_on_drop(true)
        .env_clear()
        .env("HOME", home)
        .env("USER", user)
        .env("LOGNAME", user)
        .env("PATH", "/usr/bin:/bin")
        .env("TERM", "xterm-256color")
        .env("LANG", "C.UTF-8")
        .stdin(Stdio::from(pty.slave.try_clone()?))
        .stdout(Stdio::from(pty.slave.try_clone()?))
        .stderr(Stdio::from(pty.slave));

    // The fixed launcher resolves inside the R7.5 jail. This hook runs in the
    // forked child with the slave PTY on fds 0–2. Use only syscalls here and
    // keep the exec status pipe open until exec via CLOSE_RANGE_CLOEXEC.
    unsafe {
        command.as_std_mut().pre_exec(move || {
            setsid()?;
            if libc::ioctl(0, libc::TIOCSCTTY, 0) == -1
                || libc::syscall(
                    libc::SYS_close_range,
                    3_u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) == -1
            {
                return Err(io::Error::last_os_error());
            }
            chroot(jail.as_c_str())?;
            chdir(c"/")?;
            setgroups(&[])?;
            setresgid(gid, gid, gid)?;
            setresuid(uid, uid, uid)?;
            chdir(working_directory.as_c_str())?;
            Ok(())
        });
    }
    Ok((command.spawn()?, master))
}

enum Frame<'a> {
    Input(&'a [u8]),
    Resize(Winsize),
}

fn decode_frame(bytes: &[u8]) -> io::Result<Frame<'_>> {
    match bytes {
        [0, input @ ..] if !input.is_empty() && bytes.len() <= MAX_FRAME => Ok(Frame::Input(input)),
        [1, ca, cb, ra, rb] => {
            let cols = u16::from_be_bytes([*ca, *cb]);
            let rows = u16::from_be_bytes([*ra, *rb]);
            if !(1..=512).contains(&cols) || !(1..=512).contains(&rows) {
                return Err(invalid_frame());
            }
            Ok(Frame::Resize(winsize(cols, rows)))
        }
        _ => Err(invalid_frame()),
    }
}

fn winsize(cols: u16, rows: u16) -> Winsize {
    Winsize {
        ws_col: cols,
        ws_row: rows,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

async fn input(
    stream: &mut (impl AsyncRead + Unpin),
    master: &AsyncFd<OwnedFd>,
    mut idle: std::pin::Pin<&mut Sleep>,
) -> io::Result<()> {
    let mut buffer = [0; MAX_FRAME];
    loop {
        let frame = tokio::select! {
            biased;
            () = &mut idle => return Ok(()),
            frame = read_frame(stream, &mut buffer) => frame?,
        };
        match frame {
            Frame::Resize(size) => {
                // The size is a fixed native struct with validated dimensions.
                if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) } == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Frame::Input(mut bytes) => {
                idle.as_mut().reset(Instant::now() + IDLE);
                timeout(PTY_WRITE_TIMEOUT, async {
                    while !bytes.is_empty() {
                        let wrote = master
                            .async_io(tokio::io::Interest::WRITABLE, |fd| {
                                write(fd, bytes).map_err(Into::into)
                            })
                            .await?;
                        if wrote == 0 {
                            return Err(io::ErrorKind::WriteZero.into());
                        }
                        bytes = &bytes[wrote..];
                    }
                    Ok::<(), io::Error>(())
                })
                .await??;
            }
        }
    }
}

async fn read_frame<'a>(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &'a mut [u8; MAX_FRAME],
) -> io::Result<Frame<'a>> {
    let size = usize::from(stream.read_u16().await?);
    let bytes = buffer.get_mut(..size).ok_or_else(invalid_frame)?;
    stream.read_exact(bytes).await?;
    decode_frame(bytes)
}

async fn output(
    master: &AsyncFd<OwnedFd>,
    stream: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let mut buffer = [0; 16 * 1024];
    loop {
        match master
            .async_io(tokio::io::Interest::READABLE, |fd| {
                read(fd, &mut buffer).map_err(Into::into)
            })
            .await
        {
            Ok(0) => return Ok(()),
            Ok(size) => stream.write_all(&buffer[..size]).await?,
            // Linux reports EIO on the master after the last slave closes.
            Err(error) if error.raw_os_error() == Some(libc::EIO) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid terminal frame")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_invalid_account_names_and_frames() {
        assert_eq!(
            read_request(&mut &b"\x05alice"[..])
                .await
                .unwrap()
                .as_deref(),
            Some("alice")
        );
        assert_eq!(read_request(&mut &b"\x00"[..]).await.unwrap(), None);
        for invalid in [&b"\x04root"[..], b"\x03../", b"\x21", b"\x05ali", b""] {
            assert!(read_request(&mut &*invalid).await.is_err());
        }
        assert!(matches!(
            decode_frame(b"\x00hello").unwrap(),
            Frame::Input(b"hello")
        ));
        assert!(matches!(
            decode_frame(b"\x01\x00\x50\x00\x18").unwrap(),
            Frame::Resize(Winsize {
                ws_col: 80,
                ws_row: 24,
                ..
            })
        ));
        for invalid in [
            &b""[..],
            b"\x00",
            b"\x01\x00\x00\x00\x18",
            b"\x01\x00\x50\x02\x01",
            b"\x02",
        ] {
            assert!(decode_frame(invalid).is_err());
        }
        let mut buffer = [0; MAX_FRAME];
        assert!(
            read_frame(&mut &b"\xff\xff"[..], &mut buffer)
                .await
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn idle_deadline_resets_for_input_but_not_resize() {
        let pty = openpty(None, None).unwrap();
        fcntl(&pty.master, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
        // SAFETY: This is a uniquely owned nonblocking PTY master.
        let master = unsafe { AsyncFd::register(pty.master).unwrap() };
        let (mut sender, mut receiver) = tokio::io::duplex(128);
        let start = Instant::now();
        let half = IDLE / 2;
        let idle = sleep(IDLE);
        tokio::pin!(idle);
        let send = async {
            sleep(half).await;
            sender.write_all(b"\x00\x02\x00x").await.unwrap();
            sleep(half).await;
            sender
                .write_all(b"\x00\x05\x01\x00\x50\x00\x18")
                .await
                .unwrap();
            std::future::pending::<()>().await;
        };
        tokio::select! {
            result = input(&mut receiver, &master, idle.as_mut()) => result.unwrap(),
            () = send => unreachable!(),
        }
        assert_eq!(start.elapsed(), IDLE + half);
    }

    #[test]
    fn terminal_unit_reuses_ssh_isolation_policy() {
        let ssh = include_str!("../../../../../packaging/systemd/panel/lpanel-ssh@.service");
        let terminal =
            include_str!("../../../../../packaging/systemd/panel/lpanel-terminal@.service");
        for directive in [
            "PrivateMounts=",
            "PrivateNetwork=",
            "PrivateIPC=",
            "PrivateDevices=",
            "TemporaryFileSystem=/run/lpanel-ssh:",
            "NoNewPrivileges=",
            "RestrictNamespaces=",
            "RestrictAddressFamilies=",
            "SystemCallArchitectures=",
            "SystemCallFilter=",
            "TasksMax=",
            "MemoryMax=",
            "KillMode=",
            "RuntimeDirectory=",
            "RuntimeDirectoryMode=",
        ] {
            let expected = ssh
                .lines()
                .find(|line| line.starts_with(directive))
                .unwrap();
            assert!(terminal.lines().any(|line| line == expected), "{directive}");
        }
        assert!(terminal.contains(" --pid --fork --kill-child -- "));
        assert!(terminal.lines().any(|line| line == "RuntimeMaxSec=1h"));
    }
}
