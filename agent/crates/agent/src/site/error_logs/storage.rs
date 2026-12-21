use std::{
    collections::HashSet,
    ffi::CString,
    fs::{File, Permissions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use nix::sys::{
    statfs::{TMPFS_MAGIC, fstatfs},
    statvfs::{FsFlags, fstatvfs},
};
use rustix::{
    fs::{AtFlags, Gid, Mode, OFlags, fchown, openat, unlinkat},
    mount::{MountFlags, UnmountFlags, mount, unmount},
};
use tokio::time::Instant;

use crate::{
    account::recorded_owner,
    command::Command,
    fs_root::{FsRoot, directory_path},
    site::traffic_configurations,
    system_info::PHP_ROOT,
    templates::pool_directory,
};

pub(crate) const ROOT: &str = "/var/log/lpanel-site-errors";
const CAPACITY: u64 = 32 * 1024 * 1024;
const INODES: u64 = 16;
const ROTATE_AT: u64 = 8 * 1024 * 1024;
const SLOW_LOG: &str = "slow.log";
const FILE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

pub(super) fn site_path(id: &str) -> PathBuf {
    Path::new(ROOT).join(id)
}

pub(super) fn nginx_directory(id: &str) -> PathBuf {
    site_path(id).join("nginx")
}

pub(super) fn pool_path(uid: u32) -> PathBuf {
    site_path(&format!("pool-{uid}"))
}

pub(crate) fn pool_directives(uid: u32) -> String {
    format!(
        "\nslowlog = {}/{}\nrequest_slowlog_timeout = 5s\n",
        pool_path(uid).display(),
        SLOW_LOG
    )
}

pub(super) fn pool_label(user: &str, uid: u32) -> String {
    format!("lp-{user}-{uid}")
}

pub(crate) fn configure_pool(config: &mut String, user: &str, uid: u32) {
    let current = format!("\n[lp-{user}]\n");
    let label = pool_label(user, uid);
    *config = config.replace(&current, &format!("\n[{label}]\n"));
    config.push_str(&pool_directives(uid));
}

pub(crate) fn pool_enabled(config: &str, uid: u32) -> bool {
    config.contains(&pool_directives(uid))
}

pub fn detach(fs: &FsRoot) -> io::Result<()> {
    let parent = match fs.trusted_directory(Path::new(ROOT)) {
        Ok(parent) => parent,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let device = parent.metadata()?.dev();
    for name in fs.protected_names(Path::new(ROOT))? {
        let path = Path::new(ROOT).join(&name);
        let directory = fs.trusted_directory(&path)?;
        if directory.metadata()?.dev() == device {
            continue;
        }
        if !name.to_str().is_some_and(log_directory) {
            return Err(io::Error::other("unexpected mount under site log root"));
        }
        verify_mount(&directory, device)?;
        unmount(
            directory_path(&parent).join(name),
            UnmountFlags::DETACH | UnmountFlags::NOFOLLOW,
        )?;
    }
    Ok(())
}

fn log_directory(name: &str) -> bool {
    crate::traffic::valid_id(name)
        || name
            .strip_prefix("pool-")
            .is_some_and(|uid| uid.parse::<u32>().is_ok())
}

pub(crate) fn storage_command() -> Command {
    Command::new("/usr/bin/systemctl", Duration::from_secs(15)).args([
        "start",
        "--",
        "lpanel-site-log-storage.service",
    ])
}

pub fn prepare(fs: &FsRoot) -> io::Result<()> {
    fs.ensure_public_directory(Path::new(ROOT))?;
    let parent = fs.trusted_directory(Path::new(ROOT))?;
    parent.set_permissions(Permissions::from_mode(0o711))?;
    let device = parent.metadata()?.dev();
    for site in traffic_configurations(fs, Instant::now() + Duration::from_secs(12))
        .map_err(|error| io::Error::other(error.message))?
        .into_iter()
        .filter(|site| site.error_logging)
    {
        let Some(id) = site.id else { continue };
        lpanel_proto::validate::account_name(&site.user)
            .map_err(|error| io::Error::other(error.message))?;
        let writer = recorded_owner(fs, &site.user)
            .map_err(|error| io::Error::other(error.message))?
            .map(|owner| owner.gid);
        let directory = mount_storage(fs, &site_path(&id), device)?;
        let nginx = fs.private_directory(&nginx_directory(&id))?;
        prepare_file(fs, &nginx, "nginx.log", None)?;
        prepare_file(fs, &directory, "php.log", writer)?;
    }
    // Pools can remain provisioned without a vhost, and a suspended pool
    // can be reactivated without passing through site creation.
    for uid in diagnostic_pools(fs)? {
        let directory = mount_storage(fs, &pool_path(uid), device)?;
        prepare_file(fs, &directory, SLOW_LOG, None)?;
    }
    Ok(())
}

fn diagnostic_pools(fs: &FsRoot) -> io::Result<HashSet<u32>> {
    let mut uids = HashSet::new();
    let log_prefix = format!("slowlog = {ROOT}/pool-");
    let versions = match fs.protected_names(Path::new(PHP_ROOT)) {
        Ok(versions) => versions,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(uids),
        Err(error) => return Err(error),
    };
    for version in versions {
        let Some(version) = version.to_str() else {
            continue;
        };
        if lpanel_proto::validate::php_version_name(version).is_err() {
            continue;
        }
        for (directory, prefix) in [
            (pool_directory(version), "lp-"),
            (crate::site::account_php::directory(version), "lpanel-pool-"),
        ] {
            let pools = match fs.protected_names(&directory) {
                Ok(pools) => pools,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for name in pools {
                let Some(user) = Path::new(&name)
                    .file_stem()
                    .and_then(|name| name.to_str()?.strip_prefix(prefix))
                else {
                    continue;
                };
                if lpanel_proto::validate::account_name(user).is_err()
                    || !matches!(
                        Path::new(&name).extension().and_then(|ext| ext.to_str()),
                        Some("conf" | "off")
                    )
                {
                    continue;
                }
                let mut contents = String::new();
                fs.open_trusted_file(&directory.join(&name), 0o022)?
                    .take(64 * 1024)
                    .read_to_string(&mut contents)?;
                if !contents.contains(&log_prefix) {
                    continue;
                }
                // The UID is part of the root-rendered path and survives a
                // boot between publishing a pool and rolling it back.
                if let Some(uid) = contents.lines().find_map(|line| {
                    let uid = line
                        .strip_prefix(&log_prefix)?
                        .strip_suffix("/slow.log")?
                        .parse::<u32>()
                        .ok()?;
                    (uid != 0 && pool_enabled(&contents, uid)).then_some(uid)
                }) {
                    uids.insert(uid);
                }
            }
        }
    }
    Ok(uids)
}

fn mount_storage(fs: &FsRoot, path: &Path, parent_device: u64) -> io::Result<File> {
    fs.ensure_public_directory(path)?;
    let backing = fs.trusted_directory(path)?;
    if backing.metadata()?.dev() == parent_device {
        if !fs.protected_names(path)?.is_empty() {
            return Err(io::Error::other("site log mount point is not empty"));
        }
        // The PHP worker can reach only its pre-created, group-write-only
        // file. The backing directory denies traversal until mounted.
        backing.set_permissions(Permissions::from_mode(0o700))?;
        let options = CString::new(format!(
            "size={CAPACITY},nr_inodes={INODES},mode=0711,uid=0,gid=0"
        ))
        .map_err(io::Error::other)?;
        mount(
            "lpanel-site-errors",
            directory_path(&backing).as_path(),
            "tmpfs",
            MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC,
            options.as_c_str(),
        )?;
    }
    let storage = fs.trusted_directory(path)?;
    verify_mount(&storage, parent_device)?;
    Ok(storage)
}

fn verify_mount(storage: &File, parent_device: u64) -> io::Result<()> {
    let stats = fstatvfs(storage)?;
    let metadata = storage.metadata()?;
    if metadata.dev() == parent_device
        || metadata.mode() & 0o7777 != 0o711
        || fstatfs(storage)?.filesystem_type() != TMPFS_MAGIC
        || stats.blocks().saturating_mul(stats.fragment_size()) != CAPACITY
        || stats.files() != INODES
        || !stats
            .flags()
            .contains(FsFlags::ST_NODEV | FsFlags::ST_NOSUID | FsFlags::ST_NOEXEC)
        || stats.flags().contains(FsFlags::ST_RDONLY)
    {
        return Err(io::Error::other(
            "site logs require a capped writable tmpfs",
        ));
    }
    Ok(())
}

fn prepare_file(fs: &FsRoot, directory: &File, name: &str, writer: Option<u32>) -> io::Result<()> {
    let file = File::from(openat(
        directory,
        name,
        FILE_FLAGS | OFlags::RDWR | OFlags::CREATE,
        Mode::RUSR | Mode::WUSR,
    )?);
    verify_file(fs, &file, name)?;
    if let Some(gid) = writer {
        if file.metadata()?.gid() != gid {
            fchown(&file, None, Some(Gid::from_raw(gid)))?;
        }
        file.set_permissions(Permissions::from_mode(0o620))?;
    }
    Ok(())
}

fn verify_file(fs: &FsRoot, file: &File, name: &str) -> io::Result<()> {
    let metadata = file.metadata()?;
    // The nginx master can transfer ownership on a distro-wide USR1.
    // Its dedicated worker UID is the only non-root nginx log owner.
    let trusted_owner = metadata.uid() == nix::unistd::geteuid().as_raw()
        || (name == "nginx.log"
            && crate::modsecurity::audit::worker_uid(fs).ok() == Some(metadata.uid()));
    if !metadata.is_file()
        || !trusted_owner
        || metadata.nlink() != 1
        || (metadata.mode() & 0o7777 != 0o600
            && !(name == "php.log" && metadata.mode() & 0o7777 == 0o620))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted site log",
        ));
    }
    Ok(())
}

pub(super) fn open_log(fs: &FsRoot, directory: &File, name: &str) -> io::Result<File> {
    let file = File::from(openat(
        directory,
        name,
        FILE_FLAGS | OFlags::RDONLY,
        Mode::empty(),
    )?);
    verify_file(fs, &file, name)?;
    Ok(file)
}

pub fn rotate(fs: &FsRoot) -> io::Result<()> {
    let parent = match fs.trusted_directory(Path::new(ROOT)) {
        Ok(parent) => parent,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let parent_device = parent.metadata()?.dev();
    let mut result = Ok(());
    for name in fs.protected_names(Path::new(ROOT))? {
        let Some(name) = name.to_str() else { continue };
        if !log_directory(name) {
            continue;
        }
        let directory = fs.trusted_directory(&site_path(name))?;
        if directory.metadata()?.dev() == parent_device {
            // A boot or transaction may still be creating this mount.
            continue;
        }
        verify_mount(&directory, parent_device)?;
        let attempt = |dir: &File, log| rotate_log(fs, dir, log, ROTATE_AT);
        let rotated = if crate::traffic::valid_id(name) {
            fs.trusted_directory(&nginx_directory(name))
                .and_then(|nginx| attempt(&nginx, "nginx.log").and(attempt(&directory, "php.log")))
        } else {
            attempt(&directory, SLOW_LOG)
        };
        if let Err(error) = rotated {
            tracing::warn!(%name, %error, "site log rotation failed");
            result = Err(error);
        }
    }
    result
}

fn rotate_log(fs: &FsRoot, directory: &File, name: &str, threshold: u64) -> io::Result<()> {
    let active = match openat(directory, name, FILE_FLAGS | OFlags::RDWR, Mode::empty()) {
        Ok(file) => File::from(file),
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    verify_file(fs, &active, name)?;
    let length = active.metadata()?.len();
    if length < threshold {
        return Ok(());
    }
    let start = length - threshold;
    // Snapshot at most one rotation's worth of data before freeing space.
    // This still works when the site volume is full. Appends racing the
    // snapshot and truncate may be lost, as with ordinary copytruncate.
    let mut reader = &active;
    reader.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    reader.take(threshold).read_to_end(&mut bytes)?;
    let bytes = if start != 0 {
        bytes
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(&[][..], |newline| &bytes[newline + 1..])
    } else {
        bytes.as_slice()
    };
    let archive = format!("{name}.1");
    match unlinkat(directory, archive.as_str(), AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => (),
        Err(error) => return Err(error.into()),
    }
    active.set_len(0)?;
    let mut archive = File::from(openat(
        directory,
        archive.as_str(),
        FILE_FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::RUSR | Mode::WUSR,
    )?);
    archive.write_all(bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs, fs::OpenOptions};

    use super::*;

    #[test]
    fn diagnostics_find_shared_and_suspended_dedicated_pools() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let pools = [
            (crate::templates::pool_path("alice", "8.3"), 1201),
            (
                crate::site::account_php::pool_path("bob", "8.3").with_extension("off"),
                1202,
            ),
        ];
        for (path, uid) in pools {
            let path = root.path().join(path.strip_prefix("/").unwrap());
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, pool_directives(uid)).unwrap();
        }
        assert_eq!(diagnostic_pools(&fs).unwrap(), HashSet::from([1201, 1202]));
    }

    #[test]
    fn rotation_keeps_append_descriptors_on_the_active_file_and_caps_the_archive() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let directory = File::open(root.path()).unwrap();
        let path = root.path().join("nginx.log");
        prepare_file(&fs, &directory, "nginx.log", None).unwrap();
        let mut worker = OpenOptions::new().append(true).open(&path).unwrap();
        let inode = worker.metadata().unwrap().ino();
        worker.write_all(b"first\nsecond\nthird\n").unwrap();
        rotate_log(&fs, &directory, "nginx.log", 13).unwrap();
        worker.write_all(b"after\n").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        assert_eq!(fs::read(&path).unwrap(), b"after\n");
        let snapshot = path.with_extension("log.1");
        assert_ne!(fs::metadata(&snapshot).unwrap().ino(), inode);
        assert_eq!(fs::read(&snapshot).unwrap(), b"third\n");
        assert!(fs::metadata(&snapshot).unwrap().len() <= 13);
        rotate_log(&fs, &directory, "nginx.log", 13).unwrap();
        assert_eq!(fs::read(path).unwrap(), b"after\n");
    }

    #[test]
    fn a_full_site_volume_cannot_consume_more_blocks_and_rotation_resumes_writes() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let parent = root.path().join(ROOT.trim_start_matches('/'));
        fs::create_dir_all(&parent).unwrap();
        let logical = site_path("test");
        let device = fs::metadata(&parent).unwrap().dev();
        let directory = match mount_storage(&fs, &logical, device) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return,
            Err(error) => panic!("mount test log volume: {error}"),
        };
        struct Mount(PathBuf);
        impl Drop for Mount {
            fn drop(&mut self) {
                unmount(&self.0, UnmountFlags::DETACH).unwrap();
            }
        }
        let _mount = Mount(parent.join("test"));
        prepare_file(&fs, &directory, "nginx.log", None).unwrap();
        let path = parent.join("test/nginx.log");
        let mut worker = OpenOptions::new().append(true).open(&path).unwrap();
        let mut line = [b'x'; 4096];
        line[4095] = b'\n';
        for _ in 0..CAPACITY / 4096 {
            worker.write_all(&line).unwrap();
        }
        assert_eq!(
            worker.write_all(&line).unwrap_err().raw_os_error(),
            Some(28)
        );
        assert_eq!(worker.metadata().unwrap().len(), CAPACITY);
        rotate_log(&fs, &directory, "nginx.log", ROTATE_AT).unwrap();
        worker.write_all(b"still logging\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"still logging\n");
        assert!(fs::metadata(path.with_extension("log.1")).unwrap().len() <= ROTATE_AT);
    }
}
