use std::{
    collections::BTreeSet,
    env,
    fs::{self, File},
    io,
    net::IpAddr,
    os::fd::AsRawFd,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
};

use lpanel_proto::validate::{ftp::*, normalize_domain};
use nix::{
    errno::Errno,
    fcntl::{OFlag, OpenHow, ResolveFlag, openat2},
    sys::stat::{Mode, mkdirat},
    unistd::{Gid, Uid, fchown, geteuid},
};
use ring::digest::{Context, SHA256};
use rustix::{
    fs::{AtFlags, CWD, RenameFlags, StatxFlags, renameat_with, statx},
    mount::{MountFlags, UnmountFlags, mount_bind, mount_remount, unmount},
};
use rustls_pki_types::{CertificateDer, pem::PemObject};

mod sessions;

use super::*;
use crate::{command::RealRunner, fs_root::directory_path};

const RUNTIME: &str = "/run/lpanel-ftp";
const DB: &str = "/run/lpanel-ftp/users.pdb";
pub(super) const PUBLISHED: &str = "/run/lpanel-ftp/published-roots.json";
pub(super) const STAGING: &str = ".lpanel-ftp";
const PURE_FTPD: &str = "/usr/sbin/pure-ftpd";
const PURE_PW: &str = "/usr/bin/pure-pw";
const QUOTA_CHECK: &str = "/usr/sbin/pure-quotacheck";
const OPENSSL: &str = "/usr/bin/openssl";
// Pure-FTPd caps this at half the size of the passive port range.
const MAX_CONNECTIONS: u32 = 50;

fn service_cgroup() -> String {
    format!("/{SLICE}/{UNIT}")
}

fn service_members() -> io::Result<String> {
    fs::read_to_string(format!("/sys/fs/cgroup{}/cgroup.procs", service_cgroup()))
}

pub(super) fn staging_directory(
    fs: &FsRoot,
    user: &str,
    owner: Owner,
    site: &str,
    create: bool,
) -> io::Result<File> {
    if !normalize_domain(site).is_ok_and(|canonical| canonical == site) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid hosted site domain",
        ));
    }
    let home = fs
        .open_account_home(user, owner, false)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "hosting home is absent"))?;
    let how = OpenHow::new()
        .flags(OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_RDONLY)
        .resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_XDEV,
        );
    // Keep the delegation outside the web tree. The agent owns the staging
    // parent, and the account owns the contents of each per-site directory.
    let staging = File::from(match openat2(&home, STAGING, how) {
        Err(Errno::ENOENT) if create => {
            create_staging_parent(fs, &home, owner.gid)?;
            openat2(&home, STAGING, how)?
        }
        result => result?,
    });
    let meta = staging.metadata()?;
    if meta.uid() != geteuid().as_raw() || meta.gid() != owner.gid || meta.mode() & 0o7777 != 0o750
    {
        return Err(io::Error::other(
            "unexpected FTP staging parent permissions",
        ));
    }
    if create {
        make_directory(&staging, site)?;
    }
    let directory = File::from(openat2(&staging, site, how)?);
    let stat = directory.metadata()?;
    if create && stat.uid() == geteuid().as_raw() && stat.mode() & 0o7777 == 0o700 {
        fchown(
            &directory,
            Some(Uid::from_raw(owner.uid)),
            Some(Gid::from_raw(owner.gid)),
        )?;
        directory.sync_all()?;
        staging.sync_all()?;
    }
    let stat = directory.metadata()?;
    if stat.uid() != owner.uid || stat.gid() != owner.gid || stat.mode() & 0o7777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected FTP staging directory ownership or permissions",
        ));
    }
    Ok(directory)
}

fn create_staging_parent(fs: &FsRoot, home: &File, gid: u32) -> io::Result<()> {
    // Set permissions before publishing into the tenant-writable home.
    let homes = fs.trusted_directory(Path::new("/home"))?;
    let temporary = tempfile::Builder::new()
        .prefix(".lpanel-ftp-")
        .tempdir_in(directory_path(&homes))?;
    let staging = File::open(temporary.path())?;
    fchown(&staging, None, Some(Gid::from_raw(gid)))?;
    staging.set_permissions(fs::Permissions::from_mode(0o750))?;
    staging.sync_all()?;
    let name = temporary
        .path()
        .file_name()
        .ok_or_else(|| io::Error::other("missing staging name"))?;
    match renameat_with(&homes, name, home, STAGING, RenameFlags::NOREPLACE) {
        Ok(()) => {
            home.sync_all()?;
            homes.sync_all()
        }
        Err(rustix::io::Errno::EXIST) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn make_directory(parent: &File, name: &str) -> io::Result<()> {
    match mkdirat(parent, name, Mode::S_IRWXU) {
        Ok(()) | Err(Errno::EEXIST) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn certificate(fs: &FsRoot) -> io::Result<(String, PathBuf, PathBuf)> {
    let host = env::var("LPANEL_MAIL_HOST")
        .ok()
        .and_then(|value| normalize_domain(&value).ok())
        .ok_or_else(|| io::Error::other("invalid FTPS hostname"))?;
    for (base, let_s_encrypt) in [
        ("/etc/letsencrypt/live", true),
        ("/etc/lpanel/ssl/system", false),
    ] {
        let path = fs.system_path(base).join(&host);
        let candidate = |part: &str, mode| {
            let file = path.join(part);
            let resolved = fs::canonicalize(&file)?;
            let trusted = if let_s_encrypt {
                let archive =
                    fs::canonicalize(fs.system_path("/etc/letsencrypt/archive").join(&host))?;
                resolved.parent() == Some(archive.as_path())
            } else {
                resolved
                    == fs::canonicalize(fs.system_path("/etc/lpanel/ssl/system"))?
                        .join(&host)
                        .join(part)
            };
            if !trusted {
                return Err(io::Error::other("unexpected FTPS certificate location"));
            }
            let relative = if let_s_encrypt {
                Path::new("/etc/letsencrypt/archive").join(&host).join(
                    resolved
                        .file_name()
                        .ok_or_else(|| io::Error::other("invalid certificate filename"))?,
                )
            } else {
                Path::new(base).join(&host).join(part)
            };
            fs.open_trusted_file(&relative, mode)?;
            Ok(resolved)
        };
        if let (Ok(cert), Ok(key)) = (
            candidate("fullchain.pem", 0o022),
            candidate("privkey.pem", 0o077),
        ) {
            return Ok((host, cert, key));
        }
    }
    Err(io::Error::other("the FTPS TLS certificate is unavailable"))
}

fn arguments(database: &Path, cert: &Path, key: &Path, public_ip: Option<IpAddr>) -> Vec<String> {
    let mut args = [
        "-A", "-E", "-H", "-R", "-X", "-Y", "3", "-u", "1000", "-I", "1", "-U", "133:022", "-k",
        "95",
    ]
    .map(str::to_owned)
    .to_vec();
    args.extend([
        "-c".to_owned(),
        MAX_CONNECTIONS.to_string(),
        "-C".to_owned(),
        CONNECTIONS_PER_SOURCE.to_string(),
        "-S".to_owned(),
        FTP_PORT.to_string(),
        "-p".to_owned(),
        format!("{FTP_PASSIVE_FIRST}:{FTP_PASSIVE_LAST}"),
        "-l".to_owned(),
        format!("puredb:{}", database.display()),
        "-2".to_owned(),
        format!("{},{}", cert.display(), key.display()),
        "-g".to_owned(),
        format!("{RUNTIME}/pure-ftpd.pid"),
    ]);
    if let Some(IpAddr::V4(ip)) = public_ip.filter(|ip| !ip.is_unspecified()) {
        args.extend(["-P".to_owned(), ip.to_string()]);
    }
    args
}

fn puredb_row(login: &Login, root: &Path) -> String {
    format!(
        "{}:{}:{}:{}::{}/./:::::{}:{}:{}:::::\n",
        login.username(),
        login.hash,
        login.uid,
        login.gid,
        root.display(),
        login.sessions,
        login.quota_files,
        u64::from(login.quota_mb) * 1024 * 1024,
    )
}

fn root(fs: &FsRoot, login: &Login) -> io::Result<File> {
    if !login.uses_staging {
        return Err(io::Error::other("FTP login has no staging authorization"));
    }
    let (owner, suspended) = ready_account(fs, &login.user)
        .map_err(|_| io::Error::other("hosting identity is unavailable"))?;
    if suspended || owner.uid != login.uid || owner.gid != login.gid {
        return Err(io::Error::other(
            "hosting identity has changed or is suspended",
        ));
    }
    crate::site::require_active_ftp_site(
        fs,
        &login.user,
        &login.site,
        Instant::now() + Duration::from_secs(2),
    )
    .map_err(|_| io::Error::other("hosted site is unavailable"))?;
    staging_directory(fs, &login.user, owner, &login.site, false)
}

pub(super) fn target_for(login: &Login, directory: &File) -> io::Result<PathBuf> {
    let mut digest = Context::new(&SHA256);
    digest.update(&serde_json::to_vec(login)?);
    let meta = directory.metadata()?;
    digest.update(&meta.dev().to_be_bytes());
    digest.update(&meta.ino().to_be_bytes());
    let id = data_encoding::HEXLOWER.encode(digest.finish().as_ref());
    Ok(Path::new(RUNTIME).join(format!("site-{id}")))
}

fn mount_id(path: &Path) -> io::Result<u64> {
    let data = statx(CWD, path, AtFlags::empty(), StatxFlags::MNT_ID)?;
    if data.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(io::Error::other("Linux mount IDs are unavailable"));
    }
    Ok(data.stx_mnt_id)
}

fn bind_site(directory: &File, target: &Path, parent_mount: u64) -> io::Result<()> {
    match fs::create_dir(target) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    if mount_id(target)? == parent_mount {
        // Bind the resolved inode, even if the tenant replaces the original path.
        mount_bind(directory_path(directory), target)?;
    }
    mount_remount(
        target,
        MountFlags::BIND | MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC,
        "",
    )?;
    let expected = directory.metadata()?;
    let actual = fs::metadata(target)?;
    if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
        return Err(io::Error::other(
            "FTPS mount does not match its pinned site directory",
        ));
    }
    Ok(())
}

fn has_quota_file(target: &Path, uid: u32) -> io::Result<bool> {
    match fs::symlink_metadata(target.join(".ftpquota")) {
        Ok(meta) if meta.is_file() && meta.uid() == uid && meta.nlink() == 1 => Ok(true),
        Ok(_) => Err(io::Error::other("invalid FTP quota file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) async fn initialize_quota(
    runner: &dyn CommandRunner,
    login: &Login,
    directory: &File,
    deadline: Instant,
) -> io::Result<()> {
    let pinned = directory_path(directory);
    if has_quota_file(&pinned, login.uid)? {
        return Ok(());
    }
    let budget = Duration::from_secs(3).min(deadline.saturating_duration_since(Instant::now()));
    if budget.is_zero() {
        return Err(io::Error::other(
            "FTP quota initialization budget exhausted",
        ));
    }
    let uid = login.uid.to_string();
    let gid = login.gid.to_string();
    let command = Command::new(QUOTA_CHECK, budget)
        .clear_environment()
        .wait_for_exit_on_failure()
        .args(["-u", &uid, "-g", &gid, "-d"])
        .args([format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            directory.as_raw_fd()
        )])
        .wrap(
            "/usr/bin/prlimit",
            ["--as=67108864", "--fsize=4096", "--"],
            budget,
        );
    // The utility opens the agent's still-live fd before chroot and UID/GID drop.
    crate::config_txn::run(runner, &command, "initialize site FTP quota")
        .await
        .map_err(io::Error::other)?;
    if !has_quota_file(&pinned, login.uid)? {
        return Err(io::Error::other("site FTP quota file was not initialized"));
    }
    Ok(())
}

async fn make_database(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    workspace: &Path,
    live: bool,
) -> io::Result<(PathBuf, BTreeSet<PathBuf>)> {
    let parent_mount = if live {
        mount_id(Path::new(RUNTIME))?
    } else {
        0
    };
    let mut rows = Vec::new();
    let mut aliases = BTreeSet::new();
    for login in logins(fs)? {
        let Ok(directory) = root(fs, &login) else {
            continue;
        };
        if !has_quota_file(&directory_path(&directory), login.uid).unwrap_or(false) {
            tracing::warn!(
                site = login.site,
                "skipping FTP login without a safe quota file"
            );
            continue;
        }
        let target = target_for(&login, &directory)?;
        if live {
            bind_site(&directory, &target, parent_mount)?;
            aliases.insert(target.clone());
        }
        rows.extend_from_slice(puredb_row(&login, &target).as_bytes());
    }
    let passwd = workspace.join("users");
    let db = workspace.join("pure.pdb");
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&passwd)?
        .write_all(&rows)?;
    let result = crate::config_txn::run(
        runner,
        &Command::new(PURE_PW, Duration::from_secs(10))
            .clear_environment()
            .args([
                std::ffi::OsStr::new("mkdb"),
                db.as_os_str(),
                std::ffi::OsStr::new("-f"),
                passwd.as_os_str(),
            ]),
        "compile the FTPS login database",
    )
    .await;
    fs::remove_file(passwd)?;
    result.map_err(|_| io::Error::other("Pure-FTPd rejected its virtual-user database"))?;
    let stat = fs::symlink_metadata(&db)?;
    if !stat.file_type().is_file() || stat.uid() != geteuid().as_raw() || stat.mode() & 0o077 != 0 {
        return Err(io::Error::other("unexpected FTPS database permissions"));
    }
    Ok((db, aliases))
}

pub async fn check(fs: &FsRoot) -> io::Result<()> {
    if enabled(fs)? {
        certificate(fs)?;
        let dir = fs.durable_private_directory(Path::new(DIR))?;
        let temp = tempfile::tempdir_in(directory_path(&dir))?;
        make_database(fs, &RealRunner, &fs::canonicalize(temp.path())?, false).await?;
    }
    Ok(())
}

pub async fn launch(fs: &FsRoot) -> io::Result<()> {
    if !geteuid().is_root()
        || !enabled(fs)?
        || !crate::firewall::ftp_ports_open(fs)?
        || fs::canonicalize(fs.system_path("/"))? != Path::new("/")
        || fs::read_link("/proc/self/ns/mnt")? == fs::read_link("/proc/1/ns/mnt")?
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "FTPS requires the enabled host systemd unit",
        ));
    }
    let (_, cert, key) = certificate(fs)?;
    let parent = fs.trusted_directory(Path::new(RUNTIME))?;
    if parent.metadata()?.mode() & 0o777 != 0o700 {
        return Err(io::Error::other(
            "unexpected FTPS runtime directory permissions",
        ));
    }
    publish(fs).await?;
    let public_ip = env::var("LPANEL_PUBLIC_IP")
        .ok()
        .and_then(|value| value.parse().ok());
    Err(std::process::Command::new(PURE_FTPD)
        .env_clear()
        .args(arguments(Path::new(DB), &cert, &key, public_ip))
        .exec())
}

pub async fn reload(pid: i32) -> io::Result<()> {
    if !geteuid().is_root() || pid <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "FTPS reload requires systemd",
        ));
    }
    let members = service_members()?;
    if !members.lines().any(|id| id.parse::<i32>() == Ok(pid)) {
        return Err(io::Error::other("invalid FTPS main process"));
    }
    let process = File::open(format!("/proc/{pid}"))?;
    let process_path = directory_path(&process);
    let namespace = File::open(process_path.join("ns/mnt"))?;
    let root = File::open(process_path.join("root"))?;
    let host = fs::metadata("/")?;
    let target = root.metadata()?;
    if (host.dev(), host.ino()) != (target.dev(), target.ino())
        || fs::read_link(process_path.join("exe"))? != Path::new(PURE_FTPD)
        || !fs::read_to_string(process_path.join("cgroup"))?
            .lines()
            .any(|entry| {
                entry
                    .strip_prefix("0::")
                    .is_some_and(|path| path == service_cgroup())
            })
    {
        return Err(io::Error::other("FTPS main process identity changed"));
    }
    // This helper's only thread joins the daemon mount namespace. CLONE_FS
    // also separates any process-global cwd/root state before setns.
    // SAFETY: both calls use valid flags and the open fd pins the mount namespace.
    if unsafe { nix::libc::unshare(nix::libc::CLONE_FS) } != 0
        || unsafe { nix::libc::setns(namespace.as_raw_fd(), nix::libc::CLONE_NEWNS) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    nix::unistd::fchdir(&root)?;
    nix::unistd::chroot(".")?;
    env::set_current_dir("/")?;
    let fs = FsRoot::new("/")?;
    if !enabled(&fs)? {
        return Err(io::Error::other("FTPS is disabled"));
    }
    publish(&fs).await
}

async fn publish(fs: &FsRoot) -> io::Result<()> {
    let parent = Path::new(RUNTIME);
    let root_mount = mount_id(parent)?;
    let retirement = parent.join("retired-mounts.json");
    let mut retired: BTreeSet<u64> = match fs::read(&retirement) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeSet::new(),
        Err(error) => return Err(error),
    };
    if !retired.is_empty() {
        sessions::revoke(&retired)?;
    }
    let workspace = tempfile::tempdir_in(parent)?;
    let (database, aliases) = make_database(fs, &RealRunner, workspace.path(), true).await?;
    let mut obsolete = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_name().as_encoded_bytes().starts_with(b"site-") || aliases.contains(&path) {
            continue;
        }
        let id = mount_id(&path)?;
        if id != root_mount {
            retired.insert(id);
        }
        obsolete.push((path, id));
    }
    // Pure-FTPd opens the database anew for authentication. Publish the complete
    // set before invalidating the old chroot paths and their live sessions.
    fs.remove_file(Path::new(PUBLISHED))?;
    fs::rename(database, DB)?;
    if !retired.is_empty() {
        use std::io::Write;
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        staged.write_all(&serde_json::to_vec(&retired)?)?;
        staged.persist(&retirement)?;
    }
    for (path, id) in obsolete {
        if id != root_mount {
            unmount(&path, UnmountFlags::DETACH)?;
        }
        fs::remove_dir(path)?;
    }
    if !retired.is_empty() {
        sessions::revoke(&retired)?;
        fs::remove_file(retirement)?;
    }
    fs.write_atomic(
        PUBLISHED,
        &serde_json::to_vec(&aliases)?,
        0o600,
        agent_owner(),
    )
}

pub(super) fn require_published(fs: &FsRoot, target: &Path) -> io::Result<()> {
    let file = fs.open_trusted_file(Path::new(PUBLISHED), 0o077)?;
    let published: BTreeSet<PathBuf> = serde_json::from_reader(file.take(128 * 1024))?;
    if published.contains(target) {
        Ok(())
    } else {
        Err(io::Error::other(
            "the requested FTP login was not published",
        ))
    }
}

pub async fn probe(fs: &FsRoot) -> io::Result<()> {
    let (host, cert, _) = certificate(fs)?;
    let expected = CertificateDer::from_pem_slice(&fs::read(&cert)?).map_err(io::Error::other)?;
    let args = [
        "s_client",
        "-showcerts",
        "-starttls",
        "ftp",
        "-connect",
        "127.0.0.1:21",
        "-verify_return_error",
        "-partial_chain",
        "-verify_hostname",
        &host,
        "-CAfile",
    ];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let command = Command::new(OPENSSL, Duration::from_secs(2))
            .clear_environment()
            .args(args)
            .args([cert.as_os_str()]);
        if RealRunner.run(&command).await.is_ok_and(|result| {
            result.status.success()
                && CertificateDer::from_pem_slice(&result.stdout)
                    .is_ok_and(|served| served == expected)
        }) {
            return Ok(());
        }
        if tokio::time::timeout(Duration::from_millis(500), probe_busy())
            .await
            .is_ok_and(|result| result.is_ok_and(|busy| busy))
        {
            tracing::info!("FTPS listener is healthy and at its connection limit");
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(io::Error::other(
        "Pure-FTPd did not serve the expected TLS certificate",
    ))
}

async fn probe_busy() -> io::Result<bool> {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader};

    let stream = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, FTP_PORT)).await?;
    let mut line = Vec::new();
    BufReader::new(stream)
        .take(256)
        .read_until(b'\n', &mut line)
        .await?;
    Ok(busy_banner(&line))
}

fn busy_banner(line: &[u8]) -> bool {
    line == format!("421 {MAX_CONNECTIONS} users (the maximum) are already logged in, sorry\r\n")
        .as_bytes()
        || line
            == format!("421 Too many connections ({CONNECTIONS_PER_SOURCE}) from this IP\r\n")
                .as_bytes()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::command::test_support::FakeRunner;

    fn login() -> Login {
        Login {
            user: "alice".into(),
            name: "publish".into(),
            site: "site.example.org".into(),
            uid: 1001,
            gid: 1002,
            hash: "test-hash".into(),
            quota_mb: 1024,
            quota_files: 500,
            sessions: 2,
            uses_staging: true,
        }
    }

    #[test]
    fn puredb_and_daemon_args_enforce_chroot_tls_and_limits() {
        let login = login();
        let row = puredb_row(&login, Path::new("/run/lpanel-ftp/private/alice.publish"));
        let fields: Vec<_> = row.trim_end().split(':').collect();
        assert_eq!(fields.len(), 18);
        assert_eq!(
            &fields[..6],
            [
                "alice.publish",
                "test-hash",
                "1001",
                "1002",
                "",
                "/run/lpanel-ftp/private/alice.publish/./"
            ]
        );
        assert_eq!(&fields[10..13], ["2", "500", "1073741824"]);
        let args = arguments(
            Path::new("/run/lpanel-ftp/pure.pdb"),
            Path::new("/etc/cert.pem"),
            Path::new("/etc/key.pem"),
            Some("192.0.2.1".parse().unwrap()),
        );
        assert!(args.iter().any(|value| value == "-A"));
        assert!(args.iter().any(|value| value == "-E"));
        assert!(args.iter().any(|value| value == "-X"));
        assert!(args.windows(2).any(|args| args == ["-Y", "3"]));
        assert!(args.windows(2).any(|args| args == ["-I", "1"]));
        assert!(args.windows(2).any(|args| args == ["-p", "50000:50127"]));
        assert!(
            args.windows(2)
                .any(|args| args == ["-l", "puredb:/run/lpanel-ftp/pure.pdb"])
        );
        assert!(
            !args
                .iter()
                .any(|value| value.contains("test-hash") || value == "-j")
        );
    }

    #[test]
    fn connection_cap_reserves_memory_for_daemon_work_outside_authentication() {
        let unit = include_str!("../../../../../packaging/systemd/panel/lpanel-ftp.service");
        let memory_mib: u32 = unit
            .lines()
            .find_map(|line| line.strip_prefix("MemoryMax="))
            .unwrap()
            .strip_suffix('M')
            .unwrap()
            .parse()
            .unwrap();
        let args = arguments(
            Path::new(DB),
            Path::new("/cert.pem"),
            Path::new("/key.pem"),
            None,
        );
        let limit = |flag: &str| -> u32 {
            args.windows(2).find(|pair| pair[0] == flag).unwrap()[1]
                .parse()
                .unwrap()
        };
        assert_eq!(memory_mib, 512);
        assert!(limit("-c") * 7 + 128 <= memory_mib);
        assert_eq!(limit("-c"), 50);
        assert_eq!(limit("-C"), 4);
        assert!(limit("-c") <= u32::from(FTP_PASSIVE_LAST - FTP_PASSIVE_FIRST + 1) / 2);
        assert!(unit.lines().any(|line| line == format!("Slice={SLICE}")));
        assert!(
            unit.lines()
                .any(|line| line.ends_with("lpanel-agent ftp-probe"))
        );
        assert!(unit.lines().any(|line| line == "Restart=on-failure"));
        assert!(unit.lines().any(|line| line == "OOMPolicy=kill"));
    }

    #[test]
    fn probe_accepts_capacity_replies_and_rejects_other_421_errors() {
        assert!(busy_banner(
            b"421 50 users (the maximum) are already logged in, sorry\r\n"
        ));
        assert!(busy_banner(
            b"421 Too many connections (4) from this IP\r\n"
        ));
        assert!(!busy_banner(b"421 Unable to start a standalone server\r\n"));
        assert!(!busy_banner(
            b"421 TLS: Invalid TLSCipherSuite specified\r\n"
        ));
        assert!(!busy_banner(b"220 Ready\r\n"));
        assert!(!busy_banner(b"421 Too many connections (4) from this IP"));
    }

    #[test]
    fn accepts_only_a_regular_site_owned_quota_file() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let quota = root.join(".ftpquota");
        let uid = geteuid().as_raw();
        assert!(!has_quota_file(root, uid).unwrap());
        fs::write(&quota, "5 15000\n").unwrap();
        assert!(has_quota_file(root, uid).unwrap());
        assert!(has_quota_file(root, uid + 1).is_err());
        fs::rename(&quota, root.join("other")).unwrap();
        symlink("other", &quota).unwrap();
        assert!(has_quota_file(root, uid).is_err());
    }

    #[test]
    fn alias_changes_with_credentials_and_filesystem_identity() {
        let temp = tempfile::tempdir().unwrap();
        let mut login = login();
        let original = File::open(temp.path()).unwrap();
        let before = target_for(&login, &original).unwrap();
        assert_eq!(before, target_for(&login, &original).unwrap());
        login.hash = "after".into();
        let updated = target_for(&login, &original).unwrap();
        assert_ne!(updated, before);
        let replacement = tempfile::tempdir().unwrap();
        let new_directory = File::open(replacement.path()).unwrap();
        assert_ne!(updated, target_for(&login, &new_directory).unwrap());
    }

    #[test]
    fn ftp_staging_is_separate_from_the_served_site_and_rejects_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(temp.path()).unwrap();
        let docroot = crate::templates::docroot("alice", "site.example.org");
        let web = fs.system_path("/").join(docroot.trim_start_matches('/'));
        fs::create_dir_all(&web).unwrap();
        fs::write(web.join("index.php"), b"site fixture").unwrap();
        let owner = agent_owner();
        let resolve = |create| staging_directory(&fs, "alice", owner, "site.example.org", create);
        let staging = fs.system_path("/home/alice/.lpanel-ftp");
        assert!(resolve(false).is_err());
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(resolve(true).is_err());
        assert_eq!(fs::metadata(&staging).unwrap().mode() & 0o7777, 0o700);
        fs::remove_dir(&staging).unwrap();
        let directory = resolve(true).unwrap();
        let site = staging.join("site.example.org");
        let receipt = login().view();
        assert_eq!(receipt["directory"], ".lpanel-ftp/site.example.org");
        assert_eq!(directory.metadata().unwrap().mode() & 0o7777, 0o700);
        assert!(!site.starts_with(&web));
        assert!(!directory_path(&directory).join("index.php").exists());
        assert_eq!(fs::read(web.join("index.php")).unwrap(), b"site fixture");
        let mut old_record = serde_json::to_value(login()).unwrap();
        old_record.as_object_mut().unwrap().remove("uses_staging");
        let old: Login = serde_json::from_value(old_record).unwrap();
        assert_eq!(
            root(&fs, &old).unwrap_err().to_string(),
            "FTP login has no staging authorization"
        );
        let moved = site.with_extension("moved");
        fs::rename(&site, &moved).unwrap();
        symlink(&web, &site).unwrap();
        assert!(resolve(true).is_err());
        assert_eq!(
            fs::metadata(&moved).unwrap().ino(),
            directory.metadata().unwrap().ino()
        );
        fs::rename(&staging, staging.with_extension("moved")).unwrap();
        symlink(web.parent().unwrap(), &staging).unwrap();
        assert!(resolve(true).is_err());
    }

    #[tokio::test]
    async fn quota_initialization_requires_the_utility_to_create_the_quota_file() {
        let temp = tempfile::tempdir().unwrap();
        let directory = File::open(temp.path()).unwrap();
        let login = login();
        for status in [0, 1] {
            let runner = FakeRunner::new([Ok(super::super::tests::output(status))]);
            assert!(
                initialize_quota(
                    &runner,
                    &login,
                    &directory,
                    Instant::now() + Duration::from_secs(5)
                )
                .await
                .is_err()
            );
            let calls = runner.calls();
            assert_eq!(calls[0].program, "/usr/bin/prlimit");
            assert_eq!(calls[0].args[3], QUOTA_CHECK);
            assert_eq!(
                calls[0].args.last().unwrap(),
                &std::ffi::OsString::from(format!(
                    "/proc/{}/fd/{}",
                    std::process::id(),
                    directory.as_raw_fd()
                ))
            );
        }
    }
}
