use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, File, Permissions},
    io::{self, BufReader, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use nix::unistd::geteuid;
use rustix::{
    fs::{
        Mode, OFlags, RenameFlags, ResolveFlags, mkdirat, openat2, readlinkat, renameat_with,
        symlinkat,
    },
    io::Errno,
};

use super::archive::{inspect, invalid, walk};
use crate::fs_root::directory_path;

fn open(dir: &File, name: &OsStr, flags: OFlags) -> Result<File, Errno> {
    openat2(
        dir,
        name,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map(File::from)
}

fn directories(stage: &File, path: &Path, limit: &mut usize) -> io::Result<File> {
    let mut directory = stage.try_clone()?;
    for (depth, name) in path.iter().enumerate() {
        let mode = if depth == 0 && name == "cpanel-home" {
            0o700
        } else {
            0o755
        };
        let created = match mkdirat(&directory, name, Mode::from_raw_mode(mode)) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(error) => return Err(error.into()),
        };
        let child = open(&directory, name, OFlags::RDONLY | OFlags::DIRECTORY)?;
        if created {
            charge(limit)?;
            child.set_permissions(Permissions::from_mode(mode))?;
            child.sync_all()?;
            directory.sync_all()?;
        }
        directory = child;
    }
    Ok(directory)
}

fn charge(limit: &mut usize) -> io::Result<()> {
    *limit = limit
        .checked_sub(1)
        .ok_or_else(|| invalid("cPanel staging exceeds its inode budget"))?;
    Ok(())
}

pub(super) fn prepare(
    stage: &File,
    archive: &File,
    mut limit: usize,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    let report = inspect(archive, deadline, false)?;
    let mut source_modes = BTreeMap::new();
    let mut destination_modes = BTreeMap::new();
    for site in &report.sites {
        let root = Path::new("web").join(&site.domain).join("public_html");
        directories(stage, &root, &mut limit)?;
        destination_modes.insert(root, Path::new("homedir").join(&site.docroot));
    }
    walk(archive, deadline, |path, kind, size, mode, link, input| {
        if kind.is_dir() && path.starts_with("homedir") {
            source_modes.insert(path.to_owned(), mode & 0o777);
        }
        let Some((target, _)) = report.destination(path) else {
            return Ok(());
        };
        if kind.is_dir() {
            directories(stage, &target, &mut limit)?;
            destination_modes.insert(target, path.to_owned());
            return Ok(());
        }
        let name = target
            .file_name()
            .ok_or_else(|| invalid("missing cPanel file name"))?;
        let parent = target
            .parent()
            .ok_or_else(|| invalid("missing cPanel file parent"))?;
        if kind.is_file() {
            let directory = directories(stage, parent, &mut limit)?;
            charge(&mut limit)?;
            let fd = rustix::fs::openat(
                &directory,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )?;
            let mut file = File::from(fd);
            if io::copy(&mut &mut *input, &mut file)? != size {
                return Err(invalid("truncated cPanel file"));
            }
            file.set_permissions(Permissions::from_mode(mode & 0o777))?;
            file.sync_all()?;
            directory.sync_all()?;
        } else if kind.is_symlink()
            && let Some(target) = link.and_then(|link| report.link(path, link))
        {
            let directory = directories(stage, parent, &mut limit)?;
            charge(&mut limit)?;
            symlinkat(target, &directory, name)?;
            directory.sync_all()?;
        }
        Ok(())
    })?;
    // Apply archived modes only after all children are staged. In reverse
    // path order, descendants remain reachable even if a parent loses search access.
    for (target, source) in destination_modes.into_iter().rev() {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mode = directory_mode(&target, &source, &source_modes);
        let directory = directories(stage, &target, &mut limit)?;
        directory.set_permissions(Permissions::from_mode(mode))?;
        directory.sync_all()?;
    }
    Ok(())
}

fn directory_mode(target: &Path, source: &Path, modes: &BTreeMap<PathBuf, u32>) -> u32 {
    let mut mode = modes.get(source).copied().unwrap_or(0o755);
    if target.ends_with("public_html") && target.iter().count() == 3 {
        // A nested source docroot becomes a separate site. Retain the
        // search restrictions of the source ancestors it no longer has.
        for parent in source
            .ancestors()
            .skip(1)
            .filter_map(|path| modes.get(path))
        {
            for (search, access) in [(0o100, 0o700), (0o010, 0o070), (0o001, 0o007)] {
                if parent & search == 0 {
                    mode &= !access;
                }
            }
        }
    }
    mode
}

pub(super) fn publish(
    home: &File,
    stage: &File,
    check_only: bool,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    // account.create establishes the web root's www-data group and mode.
    open(home, OsStr::new("web"), OFlags::RDONLY | OFlags::DIRECTORY)?;
    overlay(home, stage, false, true, deadline)?;
    if !check_only {
        overlay(home, stage, true, true, deadline)?;
    }
    Ok(())
}

fn overlay(
    live: &File,
    stage: &File,
    publish: bool,
    account_root: bool,
    deadline: Instant,
) -> io::Result<()> {
    let uid = geteuid().as_raw();
    if live.metadata()?.uid() != uid {
        return Err(invalid("unexpected cPanel destination owner"));
    }
    // Collect names before publication so renames do not change directory iteration.
    let names = fs::read_dir(directory_path(stage))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    for name in names {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let saved = open(stage, &name, OFlags::PATH | OFlags::NOFOLLOW)?;
        let saved_meta = saved.metadata()?;
        if saved_meta.uid() != uid {
            return Err(invalid("unexpected cPanel staged owner"));
        }
        let existing = match open(live, &name, OFlags::PATH | OFlags::NOFOLLOW) {
            Ok(existing) => existing,
            Err(Errno::NOENT) => {
                if publish {
                    renameat_with(stage, &name, live, &name, RenameFlags::NOREPLACE)?;
                    live.sync_all()?;
                    stage.sync_all()?;
                }
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let actual = existing.metadata()?;
        let same = if actual.uid() != uid {
            false
        } else if actual.is_dir() && saved_meta.is_dir() {
            if actual.mode() & 0o777 & !saved_meta.mode() != 0 {
                return Err(invalid("existing cPanel directory grants wider access"));
            }
            let actual = File::open(directory_path(&existing))?;
            let saved = File::open(directory_path(&saved))?;
            // Private imported home files must never merge into a public directory.
            if account_root
                && name == "cpanel-home"
                && actual.metadata()?.permissions().mode() & 0o077 != 0
            {
                return Err(invalid("existing cPanel home destination is not private"));
            }
            overlay(&actual, &saved, publish, false, deadline)?;
            true
        } else if actual.is_file() && saved_meta.is_file() && actual.len() == saved_meta.len() {
            actual.mode() & 0o7777 & !saved_meta.mode() == 0
                && same_bytes(
                    File::open(directory_path(&existing))?,
                    File::open(directory_path(&saved))?,
                    deadline,
                )?
        } else if actual.is_symlink() && saved_meta.is_symlink() {
            readlinkat(&existing, "", Vec::new())? == readlinkat(&saved, "", Vec::new())?
        } else {
            false
        };
        if !same {
            return Err(invalid(
                "a destination already contains different cPanel import files",
            ));
        }
    }
    Ok(())
}

fn same_bytes(first: File, second: File, deadline: Instant) -> io::Result<bool> {
    let mut first = BufReader::new(first);
    let mut second = BufReader::new(second);
    let mut a = [0; 8192];
    let mut b = [0; 8192];
    loop {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let left = read_block(&mut first, &mut a)?;
        let right = read_block(&mut second, &mut b)?;
        if left != right || a[..left] != b[..right] {
            return Ok(false);
        }
        if left == 0 {
            return Ok(true);
        }
    }
}

fn read_block(input: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut count = 0;
    while count < buffer.len() {
        let read = input.read(&mut buffer[count..])?;
        if read == 0 {
            break;
        }
        count += read;
    }
    Ok(count)
}
