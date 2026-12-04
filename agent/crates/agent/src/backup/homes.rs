use std::{
    fs::{self, File, Permissions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    time::Duration,
};

use nix::unistd::{Gid, Uid, fchown};
use rustix::{
    fs::{
        AtFlags, Mode, OFlags, RenameFlags, ResolveFlags, mkdirat, openat, openat2, renameat_with,
        unlinkat,
    },
    io::Errno,
};
use tokio::time::Instant;

use crate::fs_root::{FsRoot, Owner, directory_path, remove_account_tree_batch};

const STAGING: &str = "/home/.lpanel-backup-restore";
const LEGACY_HOME: &str = "home";
const STAGED: &str = "files";
const LEGACY_PREFIX: &str = ".legacy-";
const PENDING: &str = "pending";

pub(super) struct Workspace {
    parent: File,
    staging: File,
    pub(super) staged: File,
    pub(super) entry_limit: usize,
    user: String,
}

impl Workspace {
    pub(super) fn new(fs: &FsRoot, user: &str, owner: Owner, bytes: u64) -> io::Result<Self> {
        fs.check_account_mounts(user)?;
        let parent = fs.trusted_directory(Path::new("/home"))?;
        let staging = fs.durable_private_directory(Path::new(STAGING))?;
        parent.sync_all()?;
        cleanup_slot(&parent, &staging, user)?;
        let stats = rustix::fs::fstatvfs(&parent)?;
        let space = super::available_scratch(&stats)
            .checked_sub(bytes)
            .ok_or(io::ErrorKind::StorageFull)?;
        let space_entries = space / stats.f_frsize.max(4096);
        let inodes = if stats.f_files == 0 {
            u64::MAX
        } else {
            stats.f_favail.saturating_sub(1024).min(stats.f_files / 10)
        };
        let entry_limit =
            (space_entries.min(inodes) / 2).min(super::files::MAX_ENTRIES as u64) as usize;
        if entry_limit == 0 {
            return Err(io::ErrorKind::StorageFull.into());
        }
        mkdirat(&staging, user, Mode::RUSR | Mode::WUSR | Mode::XUSR)?;
        let slot = open_directory(&staging, user)?;
        mkdirat(&slot, STAGED, Mode::RUSR | Mode::WUSR | Mode::XUSR)?;
        let staged = open_directory(&slot, STAGED)?;
        fchown(
            &staged,
            Some(Uid::from_raw(owner.uid)),
            Some(Gid::from_raw(owner.gid)),
        )?;
        Ok(Self {
            parent,
            staging,
            staged,
            entry_limit,
            user: user.into(),
        })
    }

    pub(super) fn prepare_web(&self, owner: Owner, web_gid: u32) -> io::Result<()> {
        let web = match open_directory(&self.staged, "web") {
            Ok(web) => web,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if web.metadata()?.uid() != owner.uid {
            return Err(io::Error::other("unexpected staged web directory owner"));
        }
        // Existing live directories keep their ownership and mode. A new
        // web root needs the same group and permissions as account.create.
        fchown(&web, None, Some(Gid::from_raw(web_gid)))?;
        web.set_permissions(Permissions::from_mode(0o750))?;
        web.sync_all()
    }

    pub(super) fn cleanup(&self) -> io::Result<()> {
        cleanup_slot(&self.parent, &self.staging, &self.user)
    }
}

fn identity(dir: &File) -> io::Result<(u64, u64)> {
    let meta = dir.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

fn open_directory(parent: &File, name: &str) -> io::Result<File> {
    Ok(File::from(openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?))
}

fn exchange(parent: &File, slot: &File, user: &str) -> io::Result<()> {
    Ok(renameat_with(
        slot,
        LEGACY_HOME,
        parent,
        user,
        RenameFlags::EXCHANGE,
    )?)
}

fn clear_pending(slot: &File) -> io::Result<()> {
    unlinkat(slot, PENDING, AtFlags::empty())?;
    slot.sync_all()
}

#[cfg(test)]
fn record_pending(slot: &File, previous: (u64, u64)) -> io::Result<()> {
    let mut pending = File::from(openat(
        slot,
        PENDING,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    use std::io::Write;
    writeln!(pending, "{} {}", previous.0, previous.1)?;
    pending.sync_all()?;
    slot.sync_all()
}

fn recover(parent: &File, staging: &File, slot: &File, user: &str) -> io::Result<()> {
    let pending = match openat(
        slot,
        PENDING,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(pending) => File::from(pending),
        Err(Errno::NOENT) => return retain_legacy_home(staging, slot, user),
        Err(error) => return Err(error.into()),
    };
    let mut entry = String::new();
    pending.take(128).read_to_string(&mut entry)?;
    let expected = entry
        .trim()
        .split_once(' ')
        .and_then(|(dev, ino)| Some((dev.parse::<u64>().ok()?, ino.parse::<u64>().ok()?)))
        .ok_or_else(|| io::Error::other("invalid backup home recovery marker"))?;
    restore_previous(parent, slot, user, expected)?;
    retain_legacy_home(staging, slot, user)?;
    clear_pending(slot)
}

fn retain_legacy_home(staging: &File, slot: &File, user: &str) -> io::Result<()> {
    let home = match open_directory(slot, LEGACY_HOME) {
        Ok(home) => home,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    // A previous implementation exchanged whole homes. Either inode
    // could have been live, including after that implementation's commit.
    let name = format!("{LEGACY_PREFIX}{user}-{}", home.metadata()?.ino());
    renameat_with(slot, LEGACY_HOME, staging, &name, RenameFlags::NOREPLACE)?;
    staging.sync_all()?;
    slot.sync_all()?;
    tracing::warn!(
        user,
        directory = name,
        "retained backup home from an interrupted exchange"
    );
    Ok(())
}

fn restore_previous(
    parent: &File,
    slot: &File,
    user: &str,
    expected: (u64, u64),
) -> io::Result<()> {
    if identity(&open_directory(parent, user)?)? != expected {
        if identity(&open_directory(slot, LEGACY_HOME)?)? != expected {
            return Err(io::Error::other("pre-restore home is missing"));
        }
        exchange(parent, slot, user)?;
    }
    parent.sync_all()?;
    slot.sync_all()
}

fn cleanup_slot(parent: &File, staging: &File, user: &str) -> io::Result<()> {
    let slot = match open_directory(staging, user) {
        Ok(slot) => slot,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    recover(parent, staging, &slot, user)?;
    match open_directory(&slot, STAGED) {
        Ok(home) => {
            if !remove_account_tree_batch(
                &home,
                home.metadata()?.dev(),
                Instant::now() + Duration::from_secs(30),
                usize::MAX,
            )? {
                return Err(io::Error::other("incomplete backup home cleanup"));
            }
            unlinkat(&slot, STAGED, AtFlags::REMOVEDIR)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    unlinkat(staging, user, AtFlags::REMOVEDIR)?;
    staging.sync_all()
}

pub(super) fn cleanup_staging(fs: &FsRoot) -> io::Result<()> {
    let staging = match fs.trusted_directory(Path::new(STAGING)) {
        Ok(staging) => staging,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let parent = fs.trusted_directory(Path::new("/home"))?;
    parent.sync_all()?;
    for entry in fs::read_dir(directory_path(&staging))? {
        let name = entry?.file_name();
        if let Some(user) = name.to_str()
            && !user.starts_with(LEGACY_PREFIX)
            && let Err(error) = cleanup_slot(&parent, &staging, user)
        {
            tracing::warn!(user, %error, "could not clean up backup restore workspace");
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn startup_restores_the_old_home_when_interrupted_before_commit() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home/alice");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(root.path().join("proc/self")).unwrap();
    fs::write(root.path().join("proc/self/mountinfo"), "").unwrap();
    fs::write(home.join("index"), b"previous").unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let owner = Owner {
        uid: nix::unistd::geteuid().as_raw(),
        gid: nix::unistd::getegid().as_raw(),
    };
    let workspace = Workspace::new(&fs, "alice", owner, 4096).unwrap();
    fs::write(directory_path(&workspace.staged).join("index"), b"staged").unwrap();
    let previous = open_directory(&workspace.parent, "alice").unwrap();
    let slot = open_directory(&workspace.staging, "alice").unwrap();
    let staged_ino = workspace.staged.metadata().unwrap().ino();
    renameat_with(&slot, STAGED, &slot, LEGACY_HOME, RenameFlags::NOREPLACE).unwrap();
    record_pending(&slot, identity(&previous).unwrap()).unwrap();
    exchange(&workspace.parent, &slot, "alice").unwrap();
    workspace.parent.sync_all().unwrap();
    slot.sync_all().unwrap();
    assert_eq!(fs::read(home.join("index")).unwrap(), b"staged");
    fs::write(
        home.join("late-upload"),
        b"uploaded during interrupted exchange",
    )
    .unwrap();
    drop(workspace);
    cleanup_staging(&fs).unwrap();
    assert_eq!(fs::read(home.join("index")).unwrap(), b"previous");
    cleanup_staging(&fs).unwrap();
    assert_eq!(
        fs::read(root.path().join(format!(
            "home/.lpanel-backup-restore/{LEGACY_PREFIX}alice-{staged_ino}/late-upload"
        )))
        .unwrap(),
        b"uploaded during interrupted exchange",
    );
    assert!(
        !root
            .path()
            .join("home/.lpanel-backup-restore/alice")
            .exists()
    );
}
