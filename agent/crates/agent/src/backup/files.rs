use std::{
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

use nix::unistd::geteuid;
use rustix::{
    fs::{
        Mode, OFlags, RenameFlags, ResolveFlags, mkdirat, openat2, readlinkat, renameat,
        renameat_with, symlinkat,
    },
    io::Errno,
};

use crate::fs_root::directory_path;

const MAX_DEPTH: usize = 128;
pub(super) const MAX_ENTRIES: usize = 500_000;

pub(super) fn open_home(path: &Path) -> io::Result<File> {
    let fd = openat2(
        rustix::fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    check_home(File::from(fd))
}

pub(super) fn check_home(home: File) -> io::Result<File> {
    let meta = home.metadata()?;
    if !meta.is_dir() || meta.uid() != geteuid().as_raw() {
        return Err(invalid("unexpected home directory or owner"));
    }
    Ok(home)
}

fn open_inside(home: &File, path: &Path, flags: OFlags) -> Result<File, Errno> {
    openat2(
        home,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map(File::from)
}

pub(super) fn archive(home: &File, output: impl Write) -> io::Result<()> {
    archive_files(home, output, false)
}

pub(super) fn archive_site_copy(home: &File, output: impl Write) -> io::Result<()> {
    archive_files(home, output, true)
}

fn archive_files(home: &File, output: impl Write, links: bool) -> io::Result<()> {
    let mut archive = tar::Builder::new(output);
    archive_directory(home, Path::new("."), &mut archive, 0, &mut 0, links)?;
    archive.finish()
}

fn archive_directory(
    home: &File,
    path: &Path,
    output: &mut tar::Builder<impl Write>,
    depth: usize,
    count: &mut usize,
    links: bool,
) -> io::Result<()> {
    let directory = open_inside(home, path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    for entry in fs::read_dir(directory_path(&directory))? {
        *count += 1;
        if *count > MAX_ENTRIES || depth >= MAX_DEPTH {
            return Err(invalid("account file inventory exceeds the backup limit"));
        }
        let path = path.join(entry?.file_name());
        // Inspect the pinned entry before opening it for data. Never open
        // special files or follow links or mounts supplied by a tenant.
        let inode = match open_inside(home, &path, OFlags::PATH | OFlags::NOFOLLOW) {
            Ok(inode) => inode,
            Err(Errno::NOENT | Errno::LOOP | Errno::XDEV) => continue,
            Err(error) => return Err(error.into()),
        };
        let meta = inode.metadata()?;
        if meta.uid() != home.metadata()?.uid() {
            continue;
        }
        let mut header = tar::Header::new_gnu();
        header.set_mode(meta.mode() & 0o777);
        header.set_mtime(meta.mtime().max(0) as u64);
        if meta.is_dir() {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            output.append_data(&mut header, &path, io::empty())?;
            archive_directory(home, &path, output, depth + 1, count, links)?;
        } else if meta.is_file() {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(meta.len());
            let mut contents = File::open(directory_path(&inode))?.take(meta.len());
            output.append_data(&mut header, &path, &mut contents)?;
            if contents.limit() != 0 {
                return Err(invalid("file changed during backup"));
            }
        } else if links && meta.is_symlink() {
            let target = readlinkat(&inode, "", Vec::new())?;
            let target = Path::new(std::ffi::OsStr::from_bytes(target.as_bytes()));
            let path = archive_path(&path)?;
            if let Ok(target) = crate::files::snapshot_link(home, &path, target) {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                output.append_link(&mut header, path, target)?;
            }
        }
    }
    Ok(())
}

fn validate_restored_links(root: &File, path: &Path) -> io::Result<()> {
    let directory = open_inside(root, path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    for entry in fs::read_dir(directory_path(&directory))? {
        let entry = entry?;
        let path = path.join(entry.file_name());
        let inode = open_inside(root, &path, OFlags::PATH | OFlags::NOFOLLOW)?;
        let kind = inode.metadata()?.file_type();
        if kind.is_dir() {
            validate_restored_links(root, &path)?;
        } else if kind.is_symlink() {
            let target = readlinkat(&inode, "", Vec::new())?;
            let target = Path::new(std::ffi::OsStr::from_bytes(target.as_bytes()));
            crate::files::snapshot_link(root, &archive_path(&path)?, target)?;
        }
    }
    Ok(())
}

pub(super) fn prepare(stage: &File, input: impl Read, limit: usize) -> io::Result<()> {
    let mut directories = Vec::new();
    let links = unpack(stage, input, &mut directories, limit)?;
    if links {
        validate_restored_links(stage, Path::new("."))?;
    }
    for (path, mode) in directories.into_iter().rev() {
        let directory = open_inside(stage, &path, OFlags::RDONLY | OFlags::DIRECTORY)?;
        directory.set_permissions(Permissions::from_mode(mode))?;
        directory.sync_all()?;
    }
    stage.sync_all()
}

pub(super) fn apply(live: &File, stage: &File) -> io::Result<()> {
    // Validate existing paths before publishing anything. A concurrent
    // conflict can still interrupt publication, so every rename must also
    // enforce its own constraints.
    overlay(live, stage, false, 0)?;
    overlay(live, stage, true, 0)
}

fn overlay(live: &File, stage: &File, publish: bool, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH || live.metadata()?.uid() != geteuid().as_raw() {
        return Err(invalid("unsupported live restore directory"));
    }
    // Publication removes names from staging. Collect the inventory first
    // so directory iteration never depends on those removals.
    let names = fs::read_dir(directory_path(stage))?
        .map(|entry| Ok(entry?.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    for name in names {
        let path = Path::new(&name);
        let saved = open_inside(stage, path, OFlags::PATH | OFlags::NOFOLLOW)?;
        let meta = saved.metadata()?;
        if meta.uid() != geteuid().as_raw() {
            return Err(invalid("unexpected restore entry owner"));
        }
        if meta.is_dir() {
            let target = match open_inside(live, path, OFlags::RDONLY | OFlags::DIRECTORY) {
                Ok(target) => target,
                Err(Errno::NOENT) if !publish => continue,
                Err(Errno::NOENT) => {
                    match renameat_with(stage, path, live, path, RenameFlags::NOREPLACE) {
                        Ok(()) => continue,
                        Err(Errno::EXIST) => {
                            open_inside(live, path, OFlags::RDONLY | OFlags::DIRECTORY)?
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                Err(error) => return Err(error.into()),
            };
            let saved = open_inside(stage, path, OFlags::RDONLY | OFlags::DIRECTORY)?;
            overlay(&target, &saved, publish, depth + 1)?;
        } else if meta.is_file() || meta.is_symlink() {
            match open_inside(live, path, OFlags::PATH | OFlags::NOFOLLOW) {
                Ok(target) if target.metadata()?.is_dir() => {
                    return Err(invalid("a live directory occupies an archived file path"));
                }
                Ok(_) | Err(Errno::NOENT) => (),
                Err(error) => return Err(error.into()),
            }
            if publish {
                // A file rename cannot replace a directory, and replaces
                // a symlink entry without following it.
                renameat(stage, path, live, path)?;
            }
        } else {
            return Err(invalid("unsupported staged restore entry"));
        }
    }
    if publish {
        live.sync_all()?;
        stage.sync_all()?;
    }
    Ok(())
}

fn unpack(
    home: &File,
    input: impl Read,
    directories: &mut Vec<(PathBuf, u32)>,
    limit: usize,
) -> io::Result<bool> {
    let mut links = false;
    let mut archive = tar::Archive::new(input);
    for (count, entry) in archive.entries()?.enumerate() {
        if count >= limit {
            return Err(invalid("account file inventory exceeds the restore limit"));
        }
        let mut entry = entry?;
        let path = archive_path(&entry.path()?)?;
        let name = path
            .file_name()
            .ok_or_else(|| invalid("empty archive path"))?;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let parent = open_inside(
            home,
            parent.unwrap_or(Path::new(".")),
            OFlags::RDONLY | OFlags::DIRECTORY,
        )?;
        let mode = entry.header().mode()? & 0o777;
        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                match mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
                    Ok(()) => directories.push((path.clone(), mode)),
                    Err(Errno::EXIST) => (),
                    Err(error) => return Err(error.into()),
                }
                open_inside(home, &path, OFlags::RDONLY | OFlags::DIRECTORY)?;
            }
            tar::EntryType::Regular => {
                let size = entry.size();
                let mut stage = tempfile::NamedTempFile::new_in(directory_path(&parent))?;
                if io::copy(&mut entry, &mut stage)? != size {
                    return Err(invalid("incomplete archive entry"));
                }
                stage
                    .as_file()
                    .set_permissions(Permissions::from_mode(mode))?;
                stage.as_file().sync_all()?;
                // Atomic replacement never writes through existing symlinks
                // or hard links. Keep the directory anchored during rename.
                stage.persist(directory_path(&parent).join(name))?;
                parent.sync_all()?;
            }
            tar::EntryType::Symlink if entry.size() == 0 => {
                let target = entry
                    .link_name()?
                    .ok_or_else(|| invalid("missing backup link target"))?;
                let target = crate::files::site_copy_link(
                    &target,
                    None,
                    path.components().count().saturating_sub(1),
                )?;
                symlinkat(target, &parent, name)?;
                links = true;
                parent.sync_all()?;
            }
            _ => return Err(invalid("unsupported archive entry")),
        }
    }
    Ok(links)
}

pub(super) fn archive_path(raw: &Path) -> io::Result<PathBuf> {
    let mut path = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::Normal(name) => path.push(name),
            Component::CurDir => (),
            _ => return Err(invalid("invalid archive path")),
        }
    }
    if path.as_os_str().is_empty() || path.components().count() > MAX_DEPTH {
        return Err(invalid("invalid archive path depth"));
    }
    Ok(path)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
