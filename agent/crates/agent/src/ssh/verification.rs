use std::{io, path::Path, time::Duration};

use data_encoding::HEXLOWER;
use lpanel_proto::ResponseError;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::{
    net::{TcpListener, UnixStream},
    time::Instant,
};

use super::{
    checked_key,
    component::{
        BINARY, HOST_KEY, command_error, exists, fs_error, read, run, stop_unit, systemctl, write,
    },
};
use crate::{
    command::{Command, CommandRunner, RealRunner},
    fs_root::FsRoot,
};

pub(super) const SOCKET: &str = "lpanel-ssh-verify.socket";
pub(super) const USER: &str = "lpanel-ssh-verify";
pub(super) const PROOF: &str = "/var/lib/lpanel-agent/ssh/verify-nonce";
pub(super) const JAILED_PROOF: &str = ".lpanel-ssh-proof";
const HOST_HOME: &str = "/home/lpanel-ssh-verify";
const IDENTITY: &str = "/var/lib/lpanel-agent/ssh/verify-key";
const PUBLIC_KEY: &str = "/var/lib/lpanel-agent/ssh/verify-key.pub";
const KNOWN_HOSTS: &str = "/var/lib/lpanel-agent/ssh/verify-known-hosts";
const HOST_ALIAS: &str = "lpanel-ssh-verification";
const ENDPOINT: &str = "/run/lpanel-ssh-verify/connection";
const UID: u32 = 65534;
const PASSWD: &str = "/var/lib/lpanel-agent/ssh/verify-passwd";
const SHADOW: &str = "/var/lib/lpanel-agent/ssh/verify-shadow";

pub(super) const ACCOUNT_BINDS: &str = concat!(
    "BindReadOnlyPaths=/var/lib/lpanel-agent/ssh/verify-passwd:/etc/passwd ",
    "/var/lib/lpanel-agent/ssh/verify-shadow:/etc/shadow\n",
);

fn prepare_identity(fs: &FsRoot) -> Result<(), ResponseError> {
    use io::BufRead;

    // Keep the host's OpenSSH privilege-separation user. The verification
    // principal and its locked shadow entry exist only in the probe service.
    let passwd = fs
        .open_trusted_file(Path::new("/etc/passwd"), 0o022)
        .map_err(fs_error)?;
    let mut private = String::new();
    for line in io::BufReader::new(passwd).lines() {
        let line = line.map_err(fs_error)?;
        let mut fields = line.split(':');
        if fields.next() != Some(USER) && fields.nth(1) != Some("65534") {
            private.push_str(&line);
            private.push('\n');
        }
    }
    private.push_str(&format!(
        "{USER}:x:{UID}:{UID}::{HOST_HOME}:/usr/sbin/nologin\n"
    ));
    write(fs, PASSWD, private.as_bytes(), 0o644)?;
    write(
        fs,
        SHADOW,
        format!("{USER}:!:1:0:99999:7:::\n").as_bytes(),
        0o600,
    )
}

pub(super) fn authorized_key(
    fs: &FsRoot,
    uid: u32,
    fingerprint: &str,
) -> io::Result<Option<String>> {
    if uid != UID || !exists(fs, IDENTITY, 0o077)? {
        return Ok(None);
    }
    let public_key = read(fs, Path::new(PUBLIC_KEY), 0o022)?;
    let Some(key) = key_fields(&public_key) else {
        return Err(io::Error::other("invalid verification public key"));
    };
    Ok(checked_key(key, fingerprint).ok())
}

fn key_fields(bytes: &[u8]) -> Option<&str> {
    let key = std::str::from_utf8(bytes).ok()?.trim_end();
    let (kind, rest) = key.split_once(' ')?;
    let end = rest.find(' ').map_or(key.len(), |idx| kind.len() + 1 + idx);
    let blob = &key[kind.len() + 1..end];
    (kind == "ssh-ed25519"
        && !blob.is_empty()
        && blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')))
    .then_some(&key[..end])
}

pub(super) async fn login(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ResponseError> {
    stop(fs, runner, deadline).await?;
    let result = async {
        prepare_identity(fs)?;
        let action = "Verify authenticated jailed SSH login";
        let mut nonce = [0; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| command_error(action))?;
        let proof = format!("{}\n", HEXLOWER.encode(&nonce));
        write(fs, PROOF, proof.as_bytes(), 0o600)?;
        run(
            runner,
            Command::new("/usr/bin/ssh-keygen", Duration::from_secs(5))
                .args(["-q", "-t", "ed25519", "-N", "", "-f", IDENTITY]),
            deadline,
            action,
        )
        .await?;
        let host_key = run(
            runner,
            Command::new("/usr/bin/ssh-keygen", Duration::from_secs(5))
                .args(["-y", "-f", HOST_KEY]),
            deadline,
            action,
        )
        .await?;
        let host_key = key_fields(&host_key).ok_or_else(|| command_error(action))?;
        write(
            fs,
            KNOWN_HOSTS,
            format!("{HOST_ALIAS} {host_key}\n").as_bytes(),
            0o600,
        )?;

        systemctl(runner, &["start", SOCKET], deadline).await?;
        let output = run(
            runner,
            Command::new("/usr/bin/systemd-run", Duration::from_secs(18)).args([
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                "--property=Type=exec",
                "--property=PrivateNetwork=yes",
                "--property=RuntimeMaxSec=15s",
                "--",
                BINARY,
                "ssh-probe",
            ]),
            deadline,
            action,
        )
        .await?;
        if output != proof.as_bytes() {
            return Err(command_error(action));
        }
        Ok(())
    }
    .await;
    // Give cleanup its own budget even if the RPC or the client timed out.
    stop(fs, runner, Instant::now() + Duration::from_secs(15)).await?;
    result
}

pub(super) async fn stop(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if fs
        .path_exists(&Path::new("/etc/systemd/system").join(SOCKET))
        .map_err(fs_error)?
    {
        stop_unit(runner, SOCKET, deadline).await?;
    }
    for path in [IDENTITY, PUBLIC_KEY, KNOWN_HOSTS, PROOF, PASSWD, SHADOW] {
        fs.remove_file(Path::new(path)).map_err(fs_error)?;
    }
    Ok(())
}

/// A TCP bridge reachable only inside the transient client network namespace
/// lets OpenSSH use the root-only Unix socket without invoking a ProxyCommand.
pub(super) async fn probe() -> io::Result<()> {
    super::require_private_namespace("net")?;
    let bridge = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let port = bridge.local_addr()?.port().to_string();
    let transport = async {
        let (mut tcp, _) = bridge.accept().await?;
        let mut unix = UnixStream::connect(ENDPOINT).await?;
        tokio::io::copy_bidirectional(&mut tcp, &mut unix).await?;
        Ok::<_, io::Error>(())
    };
    let client = Command::new("/usr/bin/ssh", Duration::from_secs(12))
        .args([
            "-4",
            "-F",
            "/dev/null",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            &format!("UserKnownHostsFile={KNOWN_HOSTS}"),
            "-o",
            &format!("HostKeyAlias={HOST_ALIAS}"),
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            "-o",
            "PreferredAuthentications=publickey",
            "-i",
            IDENTITY,
            "-p",
            &port,
            "-l",
            USER,
            "127.0.0.1",
            "/bin/cat /.lpanel-ssh-proof",
        ])
        .clear_environment();
    let mut transport = std::pin::pin!(transport);
    let mut client = RealRunner.run(&client);
    let output = tokio::select! {
        result = &mut client => result?,
        result = &mut transport => {
            if let Err(error) = result {
                tracing::debug!(%error, "SSH verification transport closed");
            }
            client.await?
        }
    };
    if !output.status.success() {
        return Err(io::Error::other("authenticated jailed SSH probe failed"));
    }
    use io::Write;
    io::stdout().lock().write_all(&output.stdout)
}

#[cfg(test)]
mod tests {
    use data_encoding::{BASE64, BASE64_NOPAD};
    use ring::digest::{SHA256, digest};

    use super::*;
    use crate::ssh::{KEY_HEADER, component::STATE};

    #[test]
    fn verification_identity_is_private_locked_and_pinned_to_its_key() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        std::fs::create_dir(root.path().join("etc")).unwrap();
        fs.durable_private_directory(Path::new(STATE)).unwrap();
        let passwd = b"sshd:x:111:65534::/run/sshd:/usr/sbin/nologin\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n";
        write(&fs, "/etc/passwd", passwd, 0o644).unwrap();
        prepare_identity(&fs).unwrap();
        assert_eq!(read(&fs, Path::new("/etc/passwd"), 0o022).unwrap(), passwd);
        let scoped_entries = read(&fs, Path::new(PASSWD), 0o022).unwrap();
        assert!(scoped_entries.starts_with(b"sshd:x:111:65534:"));
        assert!(!scoped_entries.windows(7).any(|part| part == b"nobody:"));
        assert!(scoped_entries.ends_with(
            b"lpanel-ssh-verify:x:65534:65534::/home/lpanel-ssh-verify:/usr/sbin/nologin\n"
        ));
        assert!(
            read(&fs, Path::new(SHADOW), 0o077)
                .unwrap()
                .starts_with(b"lpanel-ssh-verify:!:")
        );

        let blob = [KEY_HEADER, &[8; 32]].concat();
        let fingerprint = format!(
            "SHA256:{}",
            BASE64_NOPAD.encode(digest(&SHA256, &blob).as_ref())
        );
        let key = format!("ssh-ed25519 {}", BASE64.encode(&blob));
        write(
            &fs,
            PUBLIC_KEY,
            format!("{key} root@fixture\n").as_bytes(),
            0o644,
        )
        .unwrap();
        assert_eq!(authorized_key(&fs, UID, &fingerprint).unwrap(), None);
        write(&fs, IDENTITY, b"fixture", 0o600).unwrap();
        assert_eq!(authorized_key(&fs, 1000, &fingerprint).unwrap(), None);
        assert_eq!(authorized_key(&fs, UID, "SHA256:wrong").unwrap(), None);
        assert_eq!(authorized_key(&fs, UID, &fingerprint).unwrap(), Some(key));
    }

    #[test]
    fn verifier_listener_has_a_root_only_connection_queue() {
        let unit = include_str!("../../../../../packaging/systemd/panel/lpanel-ssh-verify.socket");
        for setting in [
            "ListenStream=/run/lpanel-ssh-verify/connection",
            "DirectoryMode=0700",
            "SocketMode=0600",
            "SocketUser=root",
            "Accept=yes",
            "MaxConnections=1",
        ] {
            assert!(unit.lines().any(|line| line == setting));
        }
        assert!(!unit.contains("[Install]"));
    }
}
