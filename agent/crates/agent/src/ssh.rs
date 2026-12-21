use std::{
    ffi::OsString,
    fs::{File, metadata},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::MetadataExt, net::UnixDatagram, process::CommandExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use data_encoding::{BASE64, BASE64_NOPAD};
use lpanel_proto::validate;
use nix::{
    sys::{
        prctl::get_no_new_privs,
        statfs::{TMPFS_MAGIC, fstatfs},
    },
    unistd::{getegid, geteuid},
};
use ring::digest::{SHA256, digest};
use rustix::mount::{MountFlags, mount_bind, mount_remount};

use crate::{
    account,
    command::{Command, CommandRunner, RealRunner},
    fs_root::{FsRoot, Owner},
};

const JAILS: &str = "/run/lpanel-ssh";
pub(crate) mod component;
pub(crate) mod php;
mod sessions;
mod terminal;
mod tool;
mod verification;
pub(crate) use sessions::drain;
pub(crate) use sessions::run as place_sessions;

pub async fn open_ssh_session() -> io::Result<()> {
    require_isolation()?;
    let fs = FsRoot::new("/")?;
    let user = std::env::var("PAM_USER").map_err(io::Error::other)?;
    match sessions::verify_connection(&fs)? {
        sessions::Connection::Public => sessions::place(&fs, &user).await,
        sessions::Connection::Verification if user == verification::USER => Ok(()),
        _ => Err(io::Error::other("invalid SSH session service")),
    }
}
pub use terminal::serve_terminal;

const BUSYBOX: &str = "/var/lib/lpanel-agent/ssh/busybox";
const CLI: &str = "/opt/lpanel/current/venv/bin/lpanel";
const KEY_HEADER: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
const SHELL: &[u8] = b"#!/bin/sh\nexport PATH=/usr/bin:/bin\nexec /bin/sh -l \"$@\"\n";
const TOOLS: &[&str] = &[
    "sh", "awk", "basename", "dirname", "cut", "egrep", "tr", "cat", "chmod", "cp", "du", "find",
    "grep", "head", "id", "ls", "mkdir", "mv", "pwd", "rm", "rmdir", "sed", "sort", "tail", "tar",
    "touch", "wc",
];
const DEVICES: &[&str] = &["null", "zero", "urandom", "tty"];

pub fn serve_connection() -> io::Result<()> {
    require_isolation()?;
    let fs = FsRoot::new("/")?;
    require_jail_storage(&fs)?;
    match sessions::verify_connection(&fs)? {
        sessions::Connection::Verification => {
            use rustix::net::{AddressFamily, sockopt};

            if sockopt::socket_domain(io::stdin())? != AddressFamily::UNIX
                || sockopt::socket_peercred(io::stdin())?.uid.as_raw() != 0
            {
                return Err(io::Error::other(
                    "SSH verification requires a root Unix peer",
                ));
            }
        }
        sessions::Connection::Public if component::recovery_pending(&fs)? => {
            return Err(io::Error::other("SSH component recovery is pending"));
        }
        sessions::Connection::Public => (),
        sessions::Connection::Terminal => {
            return Err(io::Error::other("SSH requires an SSH connection unit"));
        }
    }
    let tool = fs.open_trusted_file(Path::new(BUSYBOX), 0o022)?;
    if tool.metadata()?.mode() & 0o111 == 0 {
        return Err(io::Error::other("SSH jail tool is not executable"));
    }
    Err(std::process::Command::new(component::SSHD)
        .args(["-i", "-e", "-f", component::CONFIG])
        .exec())
}

pub async fn authorize(args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let args: Vec<_> = args.collect();
    let [user, uid, fingerprint] = args.as_slice() else {
        return Err(io::Error::other("invalid SSH authorization arguments"));
    };
    let (Some(user), Some(uid), Some(fingerprint)) =
        (user.to_str(), uid.to_str(), fingerprint.to_str())
    else {
        return Ok(());
    };
    let uid = uid.parse::<u32>().map_err(io::Error::other)?;
    if !valid_fingerprint(fingerprint) {
        return Ok(());
    }
    require_isolation()?;
    let fs = FsRoot::new("/")?;
    let connection = sessions::verify_connection(&fs)?;
    if connection == sessions::Connection::Verification {
        if user != verification::USER {
            return Ok(());
        }
        let Some(key) = verification::authorized_key(&fs, uid, fingerprint)? else {
            return Ok(());
        };
        require_jail_storage(&fs)?;
        let home = Path::new(JAILS).join(".verify-home");
        fs.ensure_public_directory(&home)?;
        let home = fs.trusted_directory(&home)?;
        let proof = component::read(&fs, Path::new(verification::PROOF), 0o077)?;
        populate_jail(&fs, user, &home, Some(&proof), None, bind).await?;
        return writeln!(io::stdout().lock(), "restrict {key}");
    }
    if connection != sessions::Connection::Public || validate::account_name(user).is_err() {
        return Ok(());
    }
    let owner = {
        // Enroll before the key lookup. Suspension can stop this whole unit
        // as soon as enrollment releases the lock, even during authentication.
        let Some(_configuration) = fs.lock_configuration_for_read()? else {
            return Ok(());
        };
        if component::recovery_pending(&fs)? {
            return Ok(());
        }
        let Ok((owner, false)) = account::ready_account(&fs, user) else {
            return Ok(());
        };
        if owner.uid != uid {
            return Ok(());
        }
        sessions::enroll(&fs, user)?;
        owner
    };
    let Some(key) = lookup_key(&RealRunner, user, fingerprint).await? else {
        return Ok(());
    };
    let home = fs
        .open_account_home(user, owner, false)?
        .ok_or_else(|| io::Error::other("hosting account home is missing"))?;
    // The helper shares the OpenSSH monitor's mount namespace. Its jail is
    // ready before an authorized key is visible on stdout.
    require_jail_storage(&fs)?;
    let php = php::policy(&fs, &RealRunner, user)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "could not read SSH PHP policy");
            php::PhpCli::default()
        });
    populate_jail(&fs, user, &home, None, Some((&php, owner)), bind).await?;
    writeln!(io::stdout().lock(), "restrict,pty {key}")
}

pub async fn recover_component(fs: &FsRoot) {
    if let Err(error) = component::recover(fs).await {
        tracing::warn!(error = %error.message, "could not recover jailed SSH activation");
    }
}

pub async fn activate_release_component() -> Result<(), String> {
    if !geteuid().is_root() {
        return Err("Jailed SSH release activation requires root.".into());
    }
    let fs = FsRoot::new("/").map_err(|error| error.to_string())?;
    component::release(&fs).await.map_err(|error| error.message)
}

pub async fn verify_release_connection() -> io::Result<()> {
    verification::probe().await
}

fn require_private_namespace(name: &str) -> io::Result<()> {
    // /proc still refers to the host PID namespace before the chroot.
    let current = metadata(format!("/proc/self/ns/{name}"))?;
    let host = metadata(format!("/proc/1/ns/{name}"))?;
    if (current.dev(), current.ino()) == (host.dev(), host.ino()) {
        return Err(io::Error::other("SSH helper requires private namespaces"));
    }
    Ok(())
}

fn require_isolation() -> io::Result<()> {
    if !geteuid().is_root() || !get_no_new_privs()? {
        return Err(io::Error::other(
            "SSH helper requires the jailed socket service",
        ));
    }
    for name in ["mnt", "pid", "net", "ipc"] {
        require_private_namespace(name)?;
    }
    if !matches!(UnixDatagram::unbound(), Err(error) if error.raw_os_error() == Some(nix::libc::EAFNOSUPPORT))
    {
        return Err(io::Error::other(
            "SSH helper requires Unix socket filtering",
        ));
    }
    Ok(())
}

fn valid_fingerprint(fingerprint: &str) -> bool {
    fingerprint.strip_prefix("SHA256:").is_some_and(|encoded| {
        encoded.len() == 43
            && BASE64_NOPAD
                .decode(encoded.as_bytes())
                .is_ok_and(|bytes| bytes.len() == 32)
    })
}

async fn lookup_key(
    runner: &dyn CommandRunner,
    user: &str,
    fingerprint: &str,
) -> io::Result<Option<String>> {
    let result = runner
        .run(
            &Command::new(CLI, Duration::from_secs(5))
                .args(["ssh-authorized-key", user, fingerprint])
                .clear_environment()
                .stdout_limit(128)
                .stop_after_stdout_limit(),
        )
        .await?;
    if !result.status.success() {
        return Err(io::Error::other("SSH authorization lookup failed"));
    }
    if result.stdout.is_empty() {
        return Ok(None);
    }
    let key = std::str::from_utf8(&result.stdout).map_err(io::Error::other)?;
    checked_key(key.strip_suffix('\n').unwrap_or(key), fingerprint).map(Some)
}

fn checked_key(key: &str, fingerprint: &str) -> io::Result<String> {
    let encoded = key
        .strip_prefix("ssh-ed25519 ")
        .ok_or_else(|| io::Error::other("invalid stored SSH key"))?;
    let blob = BASE64
        .decode(encoded.as_bytes())
        .map_err(io::Error::other)?;
    let hash = BASE64_NOPAD.encode(digest(&SHA256, &blob).as_ref());
    if blob.len() != KEY_HEADER.len() + 32
        || !blob.starts_with(KEY_HEADER)
        || Some(hash.as_str()) != fingerprint.strip_prefix("SHA256:")
    {
        return Err(io::Error::other("invalid stored SSH key"));
    }
    Ok(format!("ssh-ed25519 {}", BASE64.encode(&blob)))
}

fn require_jail_storage(fs: &FsRoot) -> io::Result<()> {
    let jails = fs.trusted_directory(Path::new(JAILS))?;
    let run = fs.trusted_directory(Path::new("/run"))?;
    if fstatfs(&jails)?.filesystem_type() != TMPFS_MAGIC
        || jails.metadata()?.dev() == run.metadata()?.dev()
    {
        return Err(io::Error::other(
            "SSH jail directory is not on its own tmpfs",
        ));
    }
    Ok(())
}

async fn populate_jail(
    fs: &FsRoot,
    user: &str,
    home: &File,
    proof: Option<&[u8]>,
    cli: Option<(&php::PhpCli, Owner)>,
    bind_mount: impl Fn(&Path, &Path, MountFlags) -> io::Result<()>,
) -> io::Result<()> {
    let root = Path::new(JAILS).join(user);
    let ready = root.join(".ready");
    if fs.open_trusted_file(&ready, 0o022).is_ok() {
        return Ok(());
    }
    // If a previous setup was interrupted, refuse this connection. A new
    // connection starts with a fresh tmpfs and no leftover mounts.
    if fs.path_exists(&root)? {
        return Err(io::Error::other("incomplete SSH jail setup"));
    }
    let jail_path = fs.ensure_public_directory(&root)?;
    let agent = Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    };
    for directory in ["bin", "dev", "home", "usr", "usr/sbin"] {
        fs.ensure_public_directory(&root.join(directory))?;
    }
    let home_target = fs.ensure_public_directory(&root.join("home").join(user))?;
    let busybox_target = root.join("bin/busybox");
    fs.write_atomic(&busybox_target, b"", 0o755, agent)?;
    let busybox = fs.open_trusted_file(Path::new(BUSYBOX), 0o022)?;
    let busybox_source = descriptor_path(&busybox);
    bind_mount(
        &busybox_source,
        &jail_path.join("bin/busybox"),
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
    )?;
    for tool in TOOLS {
        std::os::unix::fs::symlink("busybox", jail_path.join("bin").join(tool))?;
    }
    // Keep the host account's nologin shell. OpenSSH resolves this path
    // after chrooting and invokes the launcher as the account, never as root.
    fs.write_atomic(root.join("usr/sbin/nologin"), SHELL, 0o755, agent)?;
    for device in DEVICES {
        fs.write_atomic(root.join("dev").join(device), b"", 0o644, agent)?;
        bind_mount(
            &Path::new("/dev").join(device),
            &jail_path.join("dev").join(device),
            MountFlags::NOSUID | MountFlags::NOEXEC,
        )?;
    }
    bind_mount(
        &descriptor_path(home),
        &home_target,
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
    )?;
    if let Some(proof) = proof {
        fs.write_atomic(root.join(verification::JAILED_PROOF), proof, 0o444, agent)?;
    }
    if let Some((cli, owner)) = cli {
        php::jail(fs, &RealRunner, &root, owner, cli, &bind_mount).await?;
    }
    fs.write_atomic(ready, b"", 0o644, agent)
}

fn descriptor_path(file: &File) -> PathBuf {
    Path::new("/proc/self/fd").join(file.as_raw_fd().to_string())
}

fn bind(source: &Path, target: &Path, flags: MountFlags) -> io::Result<()> {
    mount_bind(source, target)?;
    mount_remount(target, MountFlags::BIND | flags, c"")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, fs, os::unix::process::ExitStatusExt, process::Output};

    use super::*;
    use crate::command::test_support::FakeRunner;

    #[tokio::test]
    async fn key_lookup_checks_format_and_matches_the_presented_fingerprint() {
        let blob = [KEY_HEADER, &[3; 32]].concat();
        let key = format!("ssh-ed25519 {}", BASE64.encode(&blob));
        let fingerprint = format!(
            "SHA256:{}",
            BASE64_NOPAD.encode(digest(&SHA256, &blob).as_ref())
        );
        let response = |stdout: String| {
            Ok(Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: stdout.into_bytes(),
                stderr: Vec::new(),
            })
        };
        let runner = FakeRunner::new([
            response(format!("{key}\n")),
            response(format!("command=ls {key}\n")),
            response(format!("{key}\n{key}\n")),
            response(format!("{key}\n")),
            response(String::new()),
        ]);
        assert!(valid_fingerprint(&fingerprint));
        assert_eq!(
            lookup_key(&runner, "alice", &fingerprint).await.unwrap(),
            Some(key)
        );
        assert_eq!(
            runner.calls()[0].args,
            ["ssh-authorized-key", "alice", &fingerprint]
        );
        for offered in [
            &fingerprint,
            &fingerprint,
            &format!("SHA256:{}", "A".repeat(43)),
        ] {
            assert!(lookup_key(&runner, "alice", offered).await.is_err());
        }
        assert_eq!(
            lookup_key(&runner, "alice", &fingerprint).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn jail_renders_only_its_own_home_tools_and_selected_devices() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path();
        for path in [
            "run/lpanel-ssh",
            "var/lib/lpanel-agent/ssh",
            "home/alice",
            "home/bob",
        ] {
            fs::create_dir_all(base.join(path)).unwrap();
        }
        fs::write(
            base.join(BUSYBOX.trim_start_matches('/')),
            "fixture executable",
        )
        .unwrap();
        let fs = FsRoot::new(base).unwrap();
        let home = File::open(base.join("home/alice")).unwrap();
        let root = base.join("run/lpanel-ssh/alice");
        let mounts = RefCell::new(Vec::new());
        populate_jail(&fs, "alice", &home, None, None, |source, target, flags| {
            mounts
                .borrow_mut()
                .push((source.to_owned(), target.to_owned(), flags));
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(fs::read(root.join("usr/sbin/nologin")).unwrap(), SHELL);
        assert_eq!(
            fs::read_link(root.join("bin/sh")).unwrap(),
            Path::new("busybox")
        );
        assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o755);
        for excluded in ["home/bob", "proc", "sys", "dev/fd", "run", "etc/shadow"] {
            assert!(!root.join(excluded).exists());
        }
        let mounts = mounts.into_inner();
        assert_eq!(mounts.len(), DEVICES.len() + 2);
        assert_eq!(
            mounts.last().unwrap(),
            &(
                descriptor_path(&home),
                root.join("home/alice"),
                MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            )
        );
        populate_jail(&fs, "alice", &home, None, None, |_, _, _| {
            panic!("mounted twice")
        })
        .await
        .unwrap();

        assert!(
            populate_jail(&fs, "bob", &home, None, None, |_, _, _| Err(
                io::Error::other("stub failure")
            ))
            .await
            .is_err()
        );
        assert!(!base.join("run/lpanel-ssh/bob/.ready").exists());
        assert!(
            populate_jail(&fs, "bob", &home, None, None, |_, _, _| panic!(
                "reused incomplete jail"
            ))
            .await
            .is_err()
        );
    }

    #[test]
    fn packaged_listener_requires_the_jail_and_disallows_forwarding() {
        let config = include_str!("../../../../packaging/ssh/sshd_config");
        for directive in [
            "ChrootDirectory /run/lpanel-ssh/%u",
            "UsePAM yes",
            "AuthorizedKeysFile none",
            "AuthenticationMethods publickey",
            "PubkeyAcceptedAlgorithms ssh-ed25519",
            "DisableForwarding yes",
            "PermitTunnel no",
            "PermitUserRC no",
            "PermitUserEnvironment no",
        ] {
            assert!(config.lines().any(|line| line == directive));
        }
        let unit = include_str!("../../../../packaging/systemd/panel/lpanel-ssh@.service");
        for directive in [
            "CollectMode=inactive-or-failed",
            "TasksMax=64",
            "MemoryMax=128M",
            "KillMode=control-group",
            "Slice=lpanel-ssh.slice",
            "RuntimeDirectory=lpanel-ssh-sessions/%n",
            "PrivateMounts=yes",
            "PrivateNetwork=yes",
            "PrivateIPC=yes",
            "NoNewPrivileges=yes",
            "RestrictNamespaces=pid",
            "RestrictAddressFamilies=AF_INET AF_INET6",
            "SystemCallArchitectures=native",
            "SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register",
        ] {
            assert!(unit.lines().any(|line| line == directive));
        }
        assert!(unit.contains(" --pid --fork --kill-child -- "));
        assert!(unit.contains(" /var/lib/lpanel-agent/ssh/lpanel-agent ssh-serve"));
    }
}
