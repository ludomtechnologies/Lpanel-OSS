use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{self, Read, Seek, Write},
    os::fd::AsRawFd,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use data_encoding::{BASE64, HEXLOWER};
use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::files::{self, Action, DELETE_PREFIX, PATH_DEPTH, TEXT_LIMIT, TRANSFER_LIMIT},
};
use nix::{
    errno::Errno,
    fcntl::{OFlag, OpenHow, ResolveFlag, openat2},
    libc,
    sys::stat::{Mode, mkdirat},
    unistd::{UnlinkatFlags, getegid, geteuid, unlinkat},
};
use ring::{
    digest::{Context, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use rustix::{
    fs::{
        Access, AtFlags, CWD, Dir, RenameFlags, XattrFlags, accessat, fgetxattr, fremovexattr,
        fsetxattr, linkat, readlinkat, renameat_with, symlinkat,
    },
    io::Errno as FsErrno,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{archive, io_error, validation};

const PAGE_SIZE: usize = 256;
pub(super) const MAX_ENTRIES: usize = 2048;
const WORDPRESS_MAX_ENTRIES: usize = 32 * 1024;
pub(super) const MAX_EXPANDED: u64 = 64 * 1024 * 1024;
const STAGED: &str = "data";
const ORIGINAL: &str = "original";
const ACCESS_ACL: &str = "system.posix_acl_access";
const EDIT_PREFIX: &str = ".lpanel-files-edit-";

pub(super) fn execute(
    home: &File,
    action: Action,
    input: &mut impl Read,
) -> Result<Value, ResponseError> {
    match action {
        Action::Stat { path } => {
            let metadata = if path.is_empty() {
                home.metadata()
            } else {
                inspect(home, OsStr::new(&path))
            }
            .map_err(io_error)?;
            dav_kind(&metadata).map_err(io_error)?;
            Ok(entry(
                path.rsplit('/').next().unwrap_or_default(),
                &metadata,
                true,
            ))
        }
        Action::DavPut {
            path,
            size,
            create_only,
        } => {
            let (parent, name) = parent(home, &path).map_err(io_error)?;
            let stage = Stage::new(&parent).map_err(io_error)?;
            if stage.write(input, size as u64).map_err(io_error)? != size as u64 {
                return Err(validation("upload does not match its declared size"));
            }
            let created = dav_rename(&stage.dir, OsStr::new(STAGED), &parent, name, !create_only)
                .map_err(io_error)?;
            Ok(json!({"created": created}))
        }
        Action::DavTransfer {
            path,
            destination,
            copy: duplicate,
            shallow,
            overwrite,
        } => {
            let (from, name) = parent(home, &path).map_err(io_error)?;
            let (to, target) = parent(home, &destination).map_err(io_error)?;
            let metadata = inspect(&from, name).map_err(io_error)?;
            dav_kind(&metadata).map_err(io_error)?;
            let created = if duplicate {
                let mut stage = Stage::new(&to).map_err(io_error)?;
                let staged = OsStr::new(STAGED);
                if shallow && metadata.is_dir() {
                    mkdirat(&stage.dir, staged, Mode::S_IRWXU)
                        .map_err(io::Error::from)
                        .map_err(io_error)?;
                } else {
                    copy(&from, name, &stage.dir, staged, &mut Budget::default(), 1)
                        .map_err(io_error)?;
                }
                if let Some(previous) =
                    publish_dav_transfer(&stage.dir, staged, &to, target, overwrite)?
                {
                    // Drop must not remove an entry that retirement could not verify.
                    stage.retained = true;
                    retire_dav_destination(&stage.dir, staged, &to, &previous)?;
                    stage.retained = false;
                    false
                } else {
                    true
                }
            } else {
                move_dav_transfer(&from, name, &to, target, overwrite, |_| Ok(()))?
            };
            Ok(json!({"created": created}))
        }
        Action::Browse { path, after } => {
            browse(home, &path, after.as_deref(), false).map_err(io_error)
        }
        Action::DavBrowse { path, after } => {
            browse(home, &path, after.as_deref(), true).map_err(io_error)
        }
        Action::Download { path } => {
            let data = read(home, &path, TRANSFER_LIMIT).map_err(io_error)?;
            Ok(json!({"data": BASE64.encode(&data)}))
        }
        Action::ReadText { path } => {
            let (mut file, metadata) = open_regular(home, OsStr::new(&path)).map_err(io_error)?;
            let (text, revision) = read_revision(&mut file, &metadata)?;
            Ok(json!({"text": text, "revision": revision}))
        }
        Action::WriteText {
            path,
            text,
            revision,
        } => {
            write_text(home, &path, &text, &revision)?;
            Ok(json!({}))
        }
        action => {
            mutate(home, action, input).map_err(io_error)?;
            Ok(json!({}))
        }
    }
}

fn dav_kind(metadata: &Metadata) -> io::Result<()> {
    if metadata.is_dir() || (metadata.is_file() && metadata.nlink() == 1) {
        Ok(())
    } else {
        Err(Errno::ENOENT.into())
    }
}

fn dav_rename(
    from: &File,
    source: &OsStr,
    to: &File,
    target: &OsStr,
    overwrite: bool,
) -> io::Result<bool> {
    match renameat_with(from, source, to, target, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(true),
        Err(FsErrno::EXIST) if overwrite => {
            dav_kind(&inspect(to, target)?)?;
            // rename replaces a file or empty directory atomically. It cannot
            // follow a symlink or partially remove a populated collection.
            match renameat_with(from, source, to, target, RenameFlags::empty()) {
                Err(FsErrno::ISDIR | FsErrno::NOTDIR) => return Err(Errno::ENOTEMPTY.into()),
                result => result?,
            }
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

fn publish_dav_transfer(
    from: &File,
    source: &OsStr,
    to: &File,
    target: &OsStr,
    overwrite: bool,
) -> Result<Option<File>, ResponseError> {
    let source_handle = open_file(from, source, OFlag::O_PATH, 0).map_err(io_error)?;
    let original = source_handle.metadata().map_err(io_error)?;
    dav_kind(&original).map_err(io_error)?;
    match renameat_with(from, source, to, target, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(None),
        Err(FsErrno::EXIST) if overwrite => {
            let previous =
                check_dav_destination(from, source, to, target, &original).map_err(io_error)?;
            renameat_with(from, source, to, target, RenameFlags::EXCHANGE)
                .map_err(|error| io_error(error.into()))?;
            Ok(Some(previous))
        }
        Err(error) => Err(io_error(error.into())),
    }
}

fn check_dav_destination(
    from: &File,
    source: &OsStr,
    to: &File,
    target: &OsStr,
    original: &Metadata,
) -> io::Result<File> {
    let previous = open_file(to, target, OFlag::O_PATH, 0)?;
    let destination = previous.metadata()?;
    dav_kind(&destination)?;
    walk(to, target, 0, &mut Budget::default(), false)?;
    let current = inspect(from, source)?;
    dav_kind(&current)?;
    if !same_file(original, &current) || !same_file(&destination, &inspect(to, target)?) {
        return Err(Errno::EEXIST.into());
    }
    Ok(previous)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MoveStep {
    RecoveryEntry,
    SyncRecovery,
    StageSource,
    Publish,
    RetireDestination,
    RemoveMarker,
}

fn move_dav_transfer(
    from: &File,
    source: &OsStr,
    to: &File,
    target: &OsStr,
    overwrite: bool,
    check: impl Fn(MoveStep) -> io::Result<()>,
) -> Result<bool, ResponseError> {
    let source_handle = open_file(from, source, OFlag::O_PATH, 0).map_err(io_error)?;
    let original = source_handle.metadata().map_err(io_error)?;
    dav_kind(&original).map_err(io_error)?;
    match renameat_with(from, source, to, target, RenameFlags::NOREPLACE) {
        Ok(()) => return Ok(true),
        Err(FsErrno::EXIST) if overwrite => (),
        Err(error) => return Err(io_error(error.into())),
    }

    // Reserve an inode and a directory entry as the account user before
    // touching either live name. Staging beside the source keeps the move's
    // original directory permissions, including for read-only collections.
    check(MoveStep::RecoveryEntry).map_err(io_error)?;
    let mut stage = MoveRecovery::reserve(from).map_err(io_error)?;
    let staged = OsStr::new(&stage.name);
    check(MoveStep::SyncRecovery).map_err(io_error)?;
    from.sync_all().map_err(io_error)?;
    let previous = check_dav_destination(from, source, to, target, &original).map_err(io_error)?;
    require_entry(from, staged, &stage.entry).map_err(io_error)?;
    check(MoveStep::StageSource).map_err(io_error)?;
    renameat_with(from, source, from, staged, RenameFlags::EXCHANGE)
        .map_err(|error| io_error(error.into()))?;

    stage.retained = true;
    let mut published = false;
    let result = (|| {
        require_entry(from, source, &stage.entry)?;
        require_entry(from, staged, &source_handle)?;
        require_entry(to, target, &previous)?;
        check(MoveStep::Publish)?;
        renameat_with(from, staged, to, target, RenameFlags::EXCHANGE)?;
        published = true;
        // Retire the old destination in recovery before removing the marker.
        // Both rollback exchanges reuse directory entries reserved up front.
        check(MoveStep::RetireDestination)?;
        to.sync_all()?;
        from.sync_all()?;
        require_entry(from, staged, &previous)?;
        require_entry(to, target, &source_handle)?;
        require_entry(from, source, &stage.entry)?;
        check(MoveStep::RemoveMarker)?;
        Ok(unlinkat(from, source, UnlinkatFlags::NoRemoveDir)?)
    })();
    if let Err(error) = result {
        let rollback = (|| {
            if published {
                require_entry(to, target, &source_handle)?;
                require_entry(from, staged, &previous)?;
                renameat_with(from, staged, to, target, RenameFlags::EXCHANGE)?;
            }
            require_entry(from, staged, &source_handle)?;
            require_entry(from, source, &stage.entry)?;
            renameat_with(from, staged, from, source, RenameFlags::EXCHANGE)?;
            Ok::<_, io::Error>(())
        })();
        if rollback.is_err() {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                format!(
                    "Could not restore the MOVE. Check recovery entry {}.",
                    stage.name
                ),
            ));
        }
        stage.retained = false;
        let _ = from.sync_all();
        let _ = to.sync_all();
        return Err(io_error(error));
    }
    // The old tree can now be removed without affecting the committed MOVE.
    stage.entry = previous;
    stage.retained = false;
    Ok(false)
}

struct MoveRecovery<'a> {
    parent: &'a File,
    name: String,
    entry: File,
    retained: bool,
}

impl<'a> MoveRecovery<'a> {
    fn reserve(parent: &'a File) -> io::Result<Self> {
        let name = staging_name(DELETE_PREFIX)?;
        // A stopped worker may leave this marker at the source. WebDAV rejects
        // symlinks as transfer sources, so retries cannot move it over the target.
        symlinkat(".lpanel-files-move-pending", parent, name.as_str())?;
        let entry = open_file(parent, OsStr::new(&name), OFlag::O_PATH, 0)?;
        Ok(Self {
            parent,
            name,
            entry,
            retained: false,
        })
    }
}

impl Drop for MoveRecovery<'_> {
    fn drop(&mut self) {
        let name = OsStr::new(&self.name);
        if !self.retained && require_entry(self.parent, name, &self.entry).is_ok() {
            let _ = walk(self.parent, name, 0, &mut Budget::default(), true);
        }
    }
}

fn require_entry(parent: &File, name: &OsStr, expected: &File) -> io::Result<()> {
    if !same_file(&expected.metadata()?, &inspect(parent, name)?) {
        return Err(Errno::EEXIST.into());
    }
    Ok(())
}

fn retire_dav_destination(
    from: &File,
    source: &OsStr,
    to: &File,
    previous: &File,
) -> Result<(), ResponseError> {
    to.sync_all().map_err(io_error)?;
    from.sync_all().map_err(io_error)?;
    let expected = previous.metadata().map_err(io_error)?;
    let path = source
        .to_str()
        .ok_or_else(|| validation("invalid WebDAV path"))?;
    let pending = detach_with(from, path.to_owned(), |parent, name, recovery| {
        if !same_file(&expected, &inspect(parent, name)?) {
            return Err(Errno::EEXIST.into());
        }
        Ok(renameat_with(
            parent,
            name,
            recovery,
            name,
            RenameFlags::NOREPLACE,
        )?)
    })?;
    let _ = pending.remove(from);
    Ok(())
}

pub(super) fn webdav_directory(home: &File, name: &OsStr) -> io::Result<File> {
    let root = directory(home, name)?;
    let metadata = root.metadata()?;
    if metadata.uid() != geteuid().as_raw()
        || metadata.gid() != getegid().as_raw()
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(invalid(
            "WebDAV directory must be owned by the account with mode 0700",
        ));
    }
    Ok(root)
}

pub(super) fn provision_webdav(home: &File, name: &OsStr) -> io::Result<()> {
    match mkdirat(home, name, Mode::S_IRWXU) {
        Ok(()) | Err(Errno::EEXIST) => (),
        Err(error) => return Err(error.into()),
    }
    webdav_directory(home, name)?.sync_all()?;
    File::open(crate::fs_root::directory_path(home))?.sync_all()
}

fn mutate(home: &File, action: Action, input: &mut impl Read) -> io::Result<()> {
    match action {
        Action::Upload { path, size } => {
            let (parent, name) = parent(home, &path)?;
            let stage = Stage::new(&parent)?;
            if stage.write(input, size as u64)? != size as u64 {
                return Err(invalid("upload does not match its declared size"));
            }
            stage.publish(name)
        }
        Action::Create { path, directory } => {
            let (parent, target) = parent(home, &path)?;
            let stage = Stage::new(&parent)?;
            let name = OsStr::new(STAGED);
            if directory {
                create_public_directory(&stage.dir, name)?;
            } else {
                create_file(&stage.dir, name)?.set_permissions(Permissions::from_mode(0o644))?;
            }
            stage.publish(target)
        }
        Action::Chmod { path, mode } => chmod(home, &path, mode),
        Action::Move { path, destination } => {
            let (from, name) = parent(home, &path)?;
            let (to, target) = parent(home, &destination)?;
            inspect(&from, name)?;
            renameat_with(&from, name, &to, target, RenameFlags::NOREPLACE)?;
            Ok(())
        }
        Action::Copy { path, destination } => {
            let (from, name) = parent(home, &path)?;
            let (to, target) = parent(home, &destination)?;
            let stage = Stage::new(&to)?;
            copy(
                &from,
                name,
                &stage.dir,
                OsStr::new(STAGED),
                &mut Budget::default(),
                1,
            )?;
            stage.publish(target)
        }
        Action::Extract {
            path,
            destination,
            format,
        } => {
            let (to, target) = parent(home, &destination)?;
            let (file, metadata) = open_regular(home, OsStr::new(&path))?;
            if metadata.len() > TRANSFER_LIMIT as u64 {
                return Err(invalid("compressed archive exceeds 16 MiB"));
            }
            let stage = Stage::new(&to)?;
            let contents = create_public_directory(&stage.dir, OsStr::new(STAGED))?;
            archive::extract(file, &contents, format)?;
            stage.publish(target)
        }
        Action::Compress {
            path,
            destination,
            format,
        } => {
            let (source, name) = parent(home, &path)?;
            let (to, target) = parent(home, &destination)?;
            let stage = Stage::new(&to)?;
            let output = create_file(&stage.dir, OsStr::new(STAGED))?;
            archive::compress(&source, name, output, format)?;
            stage.publish(target)
        }
        _ => Err(invalid("invalid file mutation")),
    }
}

fn can_chmod(metadata: &Metadata) -> bool {
    metadata.uid() == geteuid().as_raw()
        && (metadata.is_dir() || (metadata.is_file() && metadata.nlink() == 1))
}

fn chmod(home: &File, path: &str, mode: u32) -> io::Result<()> {
    let handle = open_file(home, OsStr::new(path), OFlag::O_PATH, 0)?;
    if !can_chmod(&handle.metadata()?) {
        return Err(invalid(
            "permissions can only be changed on account-owned directories and single-link regular files",
        ));
    }
    // Landlock does not mediate chmod. Use the pinned inode, enforce account
    // ownership, and let the kernel recheck ownership under the worker UID.
    // An O_PATH handle also works when the old mode is 000.
    fs::set_permissions(
        crate::fs_root::directory_path(&handle),
        Permissions::from_mode(mode),
    )
}

fn browse(home: &File, path: &str, after: Option<&str>, webdav: bool) -> io::Result<Value> {
    let directory = directory(home, OsStr::new(if path.is_empty() { "." } else { path }))?;
    let validate = if webdav {
        files::webdav_component
    } else {
        files::component
    };
    let mut names = BTreeSet::new();
    let mut more = false;
    for entry in Dir::read_from(&directory)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if validate(name).is_err() || after.is_some_and(|after| name <= after) {
            continue;
        }
        names.insert(name.to_owned());
        if names.len() > PAGE_SIZE {
            names.pop_last();
            more = true;
        }
    }
    let next = if more { names.last().cloned() } else { None };
    let mut entries = Vec::new();
    for name in names {
        let metadata = match inspect(&directory, OsStr::new(&name)) {
            Ok(metadata) => metadata,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(Errno::EXDEV as i32) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        if !webdav || dav_kind(&metadata).is_ok() {
            entries.push(entry(&name, &metadata, webdav));
        }
    }
    Ok(json!({"entries": entries, "next": next}))
}

fn entry(name: &str, metadata: &Metadata, webdav: bool) -> Value {
    let kind = if metadata.is_dir() {
        "directory"
    } else if metadata.is_file() && metadata.nlink() == 1 {
        "file"
    } else if metadata.is_symlink() {
        "symlink"
    } else {
        "other"
    };
    if webdav {
        json!({"name": name, "kind": kind, "size": metadata.len(), "modified": metadata.mtime()})
    } else {
        json!({
            "name": name, "kind": kind, "size": metadata.len(),
            "mode": metadata.mode() & 0o777, "can_chmod": can_chmod(metadata),
        })
    }
}

fn read(home: &File, path: &str, maximum: usize) -> io::Result<Vec<u8>> {
    let (file, _) = open_regular(home, OsStr::new(path))?;
    let mut data = Vec::new();
    limited_copy(&mut &file, &mut data, maximum as u64)?;
    Ok(data)
}

fn read_revision(file: &mut File, metadata: &Metadata) -> Result<(String, String), ResponseError> {
    let text = check_text(file)?;
    if !same_revision(metadata, &file.metadata().map_err(io_error)?) {
        return Err(edit_conflict());
    }
    let mut hash = Context::new(&SHA256);
    for attribute in [
        metadata.dev(),
        metadata.ino(),
        metadata.ctime() as u64,
        metadata.ctime_nsec() as u64,
        metadata.mtime() as u64,
        metadata.mtime_nsec() as u64,
    ] {
        hash.update(&attribute.to_le_bytes());
    }
    hash.update(text.as_bytes());
    Ok((text, HEXLOWER.encode(hash.finish().as_ref())))
}

fn write_text(home: &File, path: &str, text: &str, revision: &str) -> Result<(), ResponseError> {
    let (parent, name) = parent(home, path).map_err(io_error)?;
    let (mut file, metadata) = open_regular(&parent, name).map_err(io_error)?;
    let (original, current_revision) = read_revision(&mut file, &metadata)?;
    if revision != current_revision {
        return Err(edit_conflict());
    }
    if metadata.mode() & 0o7000 != 0 {
        return Err(validation("cannot replace a file with special permissions"));
    }
    // Check write access on the pinned inode without reopening the tenant-controlled name.
    OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(crate::fs_root::directory_path(&file))
        .map_err(io_error)?;
    let stage = Stage::with_prefix(&parent, EDIT_PREFIX).map_err(io_error)?;
    // Set metadata while the new inode has no name a tenant could move or link.
    let mut replacement = open_file(
        &stage.dir,
        OsStr::new("."),
        OFlag::O_TMPFILE | OFlag::O_WRONLY,
        0o600,
    )
    .map_err(io_error)?;
    let replacement_metadata = replacement.metadata().map_err(io_error)?;
    if (metadata.uid(), metadata.gid()) != (replacement_metadata.uid(), replacement_metadata.gid())
    {
        return Err(validation("editing would change file ownership"));
    }
    replacement.write_all(text.as_bytes()).map_err(io_error)?;
    replacement
        .set_permissions(Permissions::from_mode(metadata.mode() & 0o777))
        .map_err(io_error)?;
    let acl = access_acl(&file).map_err(io_error)?;
    set_access_acl(&replacement, acl.as_deref()).map_err(io_error)?;
    replacement.sync_all().map_err(io_error)?;
    linkat(
        CWD,
        crate::fs_root::directory_path(&replacement),
        &stage.dir,
        STAGED,
        AtFlags::SYMLINK_FOLLOW,
    )
    .map_err(io::Error::from)
    .map_err(io_error)?;
    let snapshot = TextSnapshot {
        metadata,
        original,
        acl,
    };
    publish_edit(&stage, name, &mut file, &snapshot)
}

struct TextSnapshot {
    metadata: Metadata,
    original: String,
    acl: Option<Vec<u8>>,
}

fn publish_edit(
    stage: &Stage<'_>,
    name: &OsStr,
    file: &mut File,
    snapshot: &TextSnapshot,
) -> Result<(), ResponseError> {
    acquire_read_lease(file)?;
    if !same_revision(
        &snapshot.metadata,
        &inspect(stage.parent, name).map_err(io_error)?,
    ) {
        return Err(edit_conflict());
    }
    // Take the actual directory entry. A concurrent rename can change which
    // inode this moves. Verify the displaced entry before publishing anything.
    renameat_with(
        stage.parent,
        name,
        &stage.dir,
        ORIGINAL,
        RenameFlags::NOREPLACE,
    )
    .map_err(io::Error::from)
    .map_err(io_error)?;
    finish_edit(stage, name, file, snapshot)
}

fn finish_edit(
    stage: &Stage<'_>,
    name: &OsStr,
    file: &mut File,
    snapshot: &TextSnapshot,
) -> Result<(), ResponseError> {
    let result = (|| {
        stage.dir.sync_all().map_err(io_error)?;
        stage.parent.sync_all().map_err(io_error)?;
        let detached = inspect(&stage.dir, OsStr::new(ORIGINAL)).map_err(io_error)?;
        let expected = &snapshot.metadata;
        // Rename updates ctime. Recheck identity, content and the attributes
        // carried over to the replacement while the old entry is detached.
        file.rewind().map_err(io_error)?;
        if !same_file(expected, &detached)
            || detached.nlink() != 1
            || detached.mode() != expected.mode()
            || detached.uid() != expected.uid()
            || detached.gid() != expected.gid()
            || detached.len() != expected.len()
            || (detached.mtime(), detached.mtime_nsec())
                != (expected.mtime(), expected.mtime_nsec())
            || check_text(file).map_err(|_| edit_conflict())? != snapshot.original
            || access_acl(file).map_err(io_error)? != snapshot.acl
            || !same_revision(&detached, &file.metadata().map_err(io_error)?)
        {
            return Err(edit_conflict());
        }
        if !has_read_lease(file) {
            return Err(edit_conflict());
        }
        stage.publish(name).map_err(io_error)
    })();
    if let Err(error) = result {
        if renameat_with(
            &stage.dir,
            ORIGINAL,
            stage.parent,
            name,
            RenameFlags::NOREPLACE,
        )
        .is_err()
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                format!(
                    "The original file could not be restored to its name. Recovery location in this folder: {}/{}.",
                    stage.name, ORIGINAL
                ),
            ));
        }
        return Err(error);
    }
    // Once published, keep the detached file if a writer requested a lease
    // break, or if the directory changes could not be synced. Stage cleanup
    // never removes a retained original.
    if stage.parent.sync_all().is_ok() && stage.dir.sync_all().is_ok() && has_read_lease(file) {
        let _ = unlinkat(&stage.dir, ORIGINAL, UnlinkatFlags::NoRemoveDir);
    }
    Ok(())
}

fn acquire_read_lease(file: &File) -> Result<(), ResponseError> {
    // A read lease refuses existing writers and delays new write opens and
    // truncations while held. The worker blocks SIGIO notifications.
    let retry_until = Instant::now() + Duration::from_millis(100);
    loop {
        // SAFETY: file is open for reading and F_SETLEASE takes an integer argument.
        let result = Errno::result(unsafe {
            libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK)
        });
        match result {
            Ok(_) => return Ok(()),
            // Even a close-on-exec writer can remain open in a child until exec.
            // Give transient contention time to clear before checking the revision again.
            Err(Errno::EAGAIN) if Instant::now() < retry_until => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "The file is in use or its filesystem does not support safe editing.",
                ));
            }
        }
    }
}

fn has_read_lease(file: &File) -> bool {
    // SAFETY: file remains open and F_GETLEASE takes no additional argument.
    unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLEASE) == libc::F_RDLCK }
}

fn same_revision(left: &Metadata, right: &Metadata) -> bool {
    same_file(left, right)
        && right.nlink() == 1
        && left.len() == right.len()
        && (left.ctime(), left.ctime_nsec()) == (right.ctime(), right.ctime_nsec())
        && (left.mtime(), left.mtime_nsec()) == (right.mtime(), right.mtime_nsec())
}

fn edit_conflict() -> ResponseError {
    ResponseError::new(
        ErrorCode::Conflict,
        "File changed since it was opened. Reopen it before saving.",
    )
}

fn access_acl(file: &File) -> io::Result<Option<Vec<u8>>> {
    let mut acl = vec![0; 64 * 1024];
    match fgetxattr(file, ACCESS_ACL, acl.as_mut_slice()) {
        Ok(size) => {
            acl.truncate(size);
            Ok(Some(acl))
        }
        Err(FsErrno::NODATA | FsErrno::NOTSUP) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn set_access_acl(file: &File, acl: Option<&[u8]>) -> io::Result<()> {
    match acl {
        Some(acl) => fsetxattr(file, ACCESS_ACL, acl, XattrFlags::empty())?,
        None => match fremovexattr(file, ACCESS_ACL) {
            Ok(()) | Err(FsErrno::NODATA | FsErrno::NOTSUP) => (),
            Err(error) => return Err(error.into()),
        },
    }
    Ok(())
}

fn check_text(file: &mut File) -> Result<String, ResponseError> {
    let mut data = Vec::new();
    limited_copy(file, &mut data, TEXT_LIMIT as u64).map_err(io_error)?;
    let text = String::from_utf8(data).map_err(|_| validation("file is not UTF-8 text"))?;
    files::text_content(&text)?;
    Ok(text)
}

pub(super) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    (left.dev(), left.ino()) == (right.dev(), right.ino())
}

fn parent<'a>(home: &File, path: &'a str) -> io::Result<(File, &'a OsStr)> {
    let (parent, name) = path.rsplit_once('/').unwrap_or((".", path));
    Ok((directory(home, OsStr::new(parent))?, OsStr::new(name)))
}

pub(super) fn directory(parent: &File, path: &OsStr) -> io::Result<File> {
    open_file(parent, path, OFlag::O_RDONLY | OFlag::O_DIRECTORY, 0)
}

pub(super) fn inspect(parent: &File, path: &OsStr) -> io::Result<Metadata> {
    open_file(parent, path, OFlag::O_PATH, 0)?.metadata()
}

pub(super) fn open_regular(parent: &File, path: &OsStr) -> io::Result<(File, Metadata)> {
    let handle = open_file(parent, path, OFlag::O_PATH, 0)?;
    let expected = handle.metadata()?;
    if !expected.is_file() || expected.nlink() != 1 {
        return Err(invalid("expected a single-link regular file"));
    }
    // Reopen the pinned inode. This never opens a FIFO or device swapped in by a tenant.
    let file = File::open(crate::fs_root::directory_path(&handle))?;
    let metadata = file.metadata()?;
    if metadata.nlink() != 1 {
        return Err(invalid("hard-linked files are not supported"));
    }
    Ok((file, metadata))
}

pub(crate) fn create_file(parent: &File, name: &OsStr) -> io::Result<File> {
    open_file(
        parent,
        name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
        0o600,
    )
}

pub(super) fn create_public_directory(parent: &File, name: &OsStr) -> io::Result<File> {
    mkdirat(parent, name, Mode::from_bits_truncate(0o700))?;
    let dir = directory(parent, name)?;
    // Set the final mode on the descriptor, stripping inherited setgid.
    dir.set_permissions(Permissions::from_mode(0o755))?;
    Ok(dir)
}

fn open_file(parent: &File, path: &OsStr, flags: OFlag, mode: u32) -> io::Result<File> {
    Ok(File::from(openat2(
        parent,
        path,
        OpenHow::new()
            .flags(flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .mode(Mode::from_bits_truncate(mode))
            .resolve(
                ResolveFlag::RESOLVE_BENEATH
                    | ResolveFlag::RESOLVE_NO_SYMLINKS
                    | ResolveFlag::RESOLVE_NO_XDEV,
            ),
    )?))
}

pub(super) fn limited_copy(
    input: &mut impl Read,
    output: &mut impl Write,
    limit: u64,
) -> io::Result<u64> {
    let copied = io::copy(&mut input.take(limit), output)?;
    if input.read(&mut [0])? != 0 {
        return Err(invalid("file or archive exceeds its byte limit"));
    }
    Ok(copied)
}

#[derive(Default)]
pub(super) struct Budget {
    entries: usize,
    bytes: u64,
}

impl Budget {
    pub(super) fn entry(&mut self, depth: usize) -> io::Result<()> {
        self.entry_with_limit(depth, MAX_ENTRIES)
    }

    fn entry_with_limit(&mut self, depth: usize, limit: usize) -> io::Result<()> {
        self.entries += 1;
        if self.entries > limit || depth > PATH_DEPTH {
            return Err(invalid("tree exceeds the entry or depth limit"));
        }
        Ok(())
    }

    pub(super) fn write(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> io::Result<u64> {
        let copied = limited_copy(input, output, MAX_EXPANDED - self.bytes)?;
        self.bytes += copied;
        Ok(copied)
    }

    pub(super) fn account_bytes(&mut self, bytes: u64) {
        self.bytes += bytes;
    }

    pub(super) fn remaining(&self) -> u64 {
        MAX_EXPANDED - self.bytes
    }
}

fn walk(
    parent: &File,
    name: &OsStr,
    depth: usize,
    budget: &mut Budget,
    remove: bool,
) -> io::Result<()> {
    // The limit counts the children of a directory in addition to its root.
    if depth != 0 {
        budget.entry(depth)?;
    }
    let metadata = inspect(parent, name)?;
    if !remove {
        check_removal(parent, &metadata)?;
    }
    if metadata.is_dir() {
        let child = directory(parent, name)?;
        for entry in Dir::read_from(&child)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if !matches!(name, b"." | b"..") {
                walk(&child, OsStr::from_bytes(name), depth + 1, budget, remove)?;
            }
        }
    }
    if remove {
        let flags = if metadata.is_dir() {
            UnlinkatFlags::RemoveDir
        } else {
            UnlinkatFlags::NoRemoveDir
        };
        unlinkat(parent, name, flags)?;
    }
    Ok(())
}

fn check_removal(parent: &File, entry: &Metadata) -> io::Result<()> {
    accessat(
        parent,
        ".",
        Access::WRITE_OK | Access::EXEC_OK,
        AtFlags::EACCESS,
    )?;
    let parent = parent.metadata()?;
    let uid = geteuid();
    if parent.mode() & 0o1000 != 0
        && !uid.is_root()
        && uid.as_raw() != parent.uid()
        && uid.as_raw() != entry.uid()
    {
        return Err(Errno::EPERM.into());
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PendingDelete {
    pub(super) path: String,
    pub(super) record: String,
    device: u64,
    inode: u64,
    entry_inode: u64,
    entry_type: u32,
}

pub(super) fn detach(home: &File, path: String) -> Result<PendingDelete, ResponseError> {
    detach_with(home, path, |from, name, to| {
        Ok(renameat_with(from, name, to, name, RenameFlags::NOREPLACE)?)
    })
}

fn detach_with(
    home: &File,
    path: String,
    rename: impl FnOnce(&File, &OsStr, &File) -> io::Result<()>,
) -> Result<PendingDelete, ResponseError> {
    let (parent, name) = parent(home, &path).map_err(io_error)?;
    let handle = open_file(&parent, name, OFlag::O_PATH, 0).map_err(io_error)?;
    let source = handle.metadata().map_err(io_error)?;
    walk(&parent, name, 0, &mut Budget::default(), false).map_err(io_error)?;
    let home = directory(home, OsStr::new(".")).map_err(io_error)?;
    // Stage at the account root under a browseable name. If a concurrent
    // change blocks restoration, the entry is already in its recovery folder.
    let mut stage = Stage::with_prefix(&home, DELETE_PREFIX).map_err(io_error)?;
    let metadata = stage.dir.metadata().map_err(io_error)?;
    if !same_file(&source, &inspect(&parent, name).map_err(io_error)?) {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "Deletion target changed.",
        ));
    }
    rename(&parent, name, &stage.dir).map_err(io_error)?;
    // Keep the checked inode pinned through rename so its inode number cannot
    // be reused. Never schedule cleanup until the displaced entry is verified.
    stage.retained = true;
    let verified = (|| {
        let detached = inspect(&stage.dir, name).map_err(io_error)?;
        if !same_file(&source, &detached) || source.file_type() != detached.file_type() {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "Deletion target changed.",
            ));
        }
        stage.dir.sync_all().map_err(io_error)?;
        parent.sync_all().map_err(io_error)?;
        home.sync_all().map_err(io_error)
    })();
    if let Err(error) = verified {
        if renameat_with(&stage.dir, name, &parent, name, RenameFlags::NOREPLACE).is_ok() {
            stage.retained = false;
            return Err(error);
        }
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            format!(
                "Deletion could not restore the moved entry. Recovery folder: /{}.",
                stage.name
            ),
        ));
    }
    Ok(PendingDelete {
        path,
        record: stage.name.clone(),
        device: metadata.dev(),
        inode: metadata.ino(),
        entry_inode: source.ino(),
        entry_type: source.mode() & libc::S_IFMT,
    })
}

impl PendingDelete {
    pub(super) fn cleanup(self, home: &File) -> Result<(), ResponseError> {
        files::relative_path(&self.path)?;
        if !self
            .record
            .strip_prefix(DELETE_PREFIX)
            .is_some_and(|suffix| suffix.len() == 32 && HEXLOWER.decode(suffix.as_bytes()).is_ok())
        {
            return Err(validation("invalid file deletion record"));
        }
        self.remove(home).map_err(io_error)
    }

    fn open_record(&self, parent: &File, name: &OsStr) -> io::Result<(File, Metadata)> {
        let record = OsStr::new(&self.record);
        let dir = directory(parent, record)?;
        let metadata = dir.metadata()?;
        if (metadata.dev(), metadata.ino()) != (self.device, self.inode) {
            return Err(invalid("file deletion record changed"));
        }
        let entry = inspect(&dir, name)?;
        if (entry.dev(), entry.ino(), entry.mode() & libc::S_IFMT)
            != (self.device, self.entry_inode, self.entry_type)
        {
            return Err(invalid("detached entry changed"));
        }
        Ok((dir, metadata))
    }

    fn clear_record(&self, parent: &File, metadata: &Metadata) -> io::Result<()> {
        let record = OsStr::new(&self.record);
        if !same_file(metadata, &inspect(parent, record)?) {
            return Err(invalid("file deletion record changed"));
        }
        unlinkat(parent, record, UnlinkatFlags::RemoveDir)?;
        Ok(())
    }

    fn remove(&self, home: &File) -> io::Result<()> {
        let name = OsStr::new(self.path.rsplit('/').next().unwrap_or(&self.path));
        let parent = directory(home, OsStr::new("."))?;
        let (dir, metadata) = self.open_record(&parent, name)?;
        walk(&dir, name, 0, &mut Budget::default(), true)?;
        self.clear_record(&parent, &metadata)
    }
}

fn copy(
    from: &File,
    name: &OsStr,
    to: &File,
    target: &OsStr,
    budget: &mut Budget,
    depth: usize,
) -> io::Result<()> {
    budget.entry(depth)?;
    if inspect(from, name)?.is_dir() {
        mkdirat(to, target, Mode::from_bits_truncate(0o700))?;
        let from = directory(from, name)?;
        let to = directory(to, target)?;
        for entry in Dir::read_from(&from)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if !matches!(name, b"." | b"..") {
                let name = OsStr::from_bytes(name);
                copy(&from, name, &to, name, budget, depth + 1)?;
            }
        }
    } else {
        let (mut file, _) = open_regular(from, name)?;
        let mut target = create_file(to, target)?;
        budget.write(&mut file, &mut target)?;
        target.sync_all()?;
    }
    Ok(())
}

pub(crate) fn copy_wordpress(source: &File, destination: &File) -> io::Result<()> {
    copy_site(source, destination, 1024 * 1024 * 1024, true).map(|_| ())
}

pub(crate) fn copy_site(
    source: &File,
    destination: &File,
    limit: u64,
    wordpress: bool,
) -> io::Result<u64> {
    struct CopyBudget {
        used: Budget,
        limit: u64,
        wordpress: bool,
        owner: u32,
        source: Option<PathBuf>,
    }

    fn visit(
        path: &Path,
        source: &File,
        destination: &File,
        budget: &mut CopyBudget,
        depth: usize,
    ) -> io::Result<()> {
        for entry in Dir::read_from(source)? {
            let entry = entry?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if matches!(name.as_bytes(), b"." | b"..") {
                continue;
            }
            let path = path.join(name);
            if budget.wordpress
                && matches!(
                    path.as_os_str().as_bytes(),
                    b"wp-config.php"
                        | b".maintenance"
                        | b"wp-content/db.php"
                        | b"wp-content/object-cache.php"
                        | b"wp-content/advanced-cache.php"
                        | b"wp-content/mu-plugins/lpanel-admin-login.php"
                        | b"wp-content/mu-plugins/lpanel-staging.php"
                )
            {
                continue;
            }
            budget.used.entry_with_limit(depth, WORDPRESS_MAX_ENTRIES)?;
            let entry = open_file(source, name, OFlag::O_PATH, 0)?;
            let metadata = entry.metadata()?;
            if metadata.uid() != budget.owner {
                return Err(invalid(
                    "Site copy encountered a file owned by another account",
                ));
            }
            if metadata.is_dir() {
                let from = directory(source, name)?;
                if !same_file(&metadata, &from.metadata()?) {
                    return Err(invalid("Site copy source changed"));
                }
                let to = create_public_directory(destination, name)?;
                visit(&path, &from, &to, budget, depth + 1)?;
                to.set_permissions(Permissions::from_mode(metadata.mode() & 0o777))?;
                to.sync_all()?;
            } else if metadata.is_symlink() && !budget.wordpress {
                let target = readlinkat(&entry, "", Vec::new())?;
                let target = Path::new(OsStr::from_bytes(target.as_bytes()));
                let relocated = site_copy_link(target, budget.source.as_deref(), depth)?;
                symlinkat(relocated, destination, name)?;
            } else {
                let (mut from, actual) = open_regular(source, name)?;
                if !same_file(&metadata, &actual) {
                    return Err(invalid("Site copy source changed"));
                }
                let mut to = create_file(destination, name)?;
                budget.used.bytes +=
                    limited_copy(&mut from, &mut to, budget.limit - budget.used.bytes)?;
                to.set_permissions(Permissions::from_mode(metadata.mode() & 0o777))?;
                to.sync_all()?;
            }
        }
        Ok(())
    }

    let mut budget = CopyBudget {
        used: Budget::default(),
        limit,
        wordpress,
        owner: geteuid().as_raw(),
        source: if wordpress {
            None
        } else {
            Some(fs::read_link(crate::fs_root::directory_path(source))?)
        },
    };
    visit(Path::new(""), source, destination, &mut budget, 0)?;
    destination.sync_all()?;
    Ok(budget.used.bytes)
}

pub(crate) fn sync_site_copy_tree(root: &File, static_only: bool) -> io::Result<()> {
    fn visit(
        root: &File,
        dir: &File,
        path: &Path,
        budget: &mut Budget,
        depth: usize,
        static_only: bool,
    ) -> io::Result<()> {
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if matches!(name.as_bytes(), b"." | b"..") {
                continue;
            }
            budget.entry_with_limit(depth, WORDPRESS_MAX_ENTRIES)?;
            let path = path.join(name);
            let file = open_file(dir, name, OFlag::O_PATH, 0)?;
            let kind = file.metadata()?.file_type();
            if kind.is_dir() {
                visit(
                    root,
                    &directory(dir, name)?,
                    &path,
                    budget,
                    depth + 1,
                    static_only,
                )?;
                continue;
            }
            if static_only
                && !path.extension().and_then(OsStr::to_str).is_some_and(|ext| {
                    matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "html"
                            | "htm"
                            | "css"
                            | "js"
                            | "mjs"
                            | "txt"
                            | "xml"
                            | "json"
                            | "avif"
                            | "gif"
                            | "ico"
                            | "jpeg"
                            | "jpg"
                            | "png"
                            | "svg"
                            | "webp"
                            | "otf"
                            | "ttf"
                            | "woff"
                            | "woff2"
                            | "mp3"
                            | "mp4"
                            | "webm"
                            | "pdf"
                    )
                })
            {
                return Err(invalid("Files-only copies require a static site"));
            }
            if kind.is_symlink() {
                // Resolve the entire chain against the staged tree. A link's
                // own relative target is insufficient to prove containment.
                openat2(
                    root,
                    &path,
                    OpenHow::new()
                        .flags(OFlag::O_PATH | OFlag::O_CLOEXEC)
                        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_XDEV),
                )?;
            } else if kind.is_file() {
                File::open(crate::fs_root::directory_path(&file))?.sync_all()?;
            } else {
                return Err(invalid("Unsupported site copy file type"));
            }
        }
        dir.sync_all()
    }
    visit(
        root,
        root,
        Path::new(""),
        &mut Budget::default(),
        0,
        static_only,
    )
}

pub(crate) fn site_copy_link(
    target: &Path,
    source: Option<&Path>,
    depth: usize,
) -> io::Result<PathBuf> {
    let outside = || invalid("Site copy encountered a link outside the site");
    if target.is_absolute() {
        // Laravel's storage link can name its original project absolutely.
        // Convert an internal target to the equivalent relative link so it
        // continues to refer to the copied files after publication.
        let relative = source
            .and_then(|source| target.strip_prefix(source).ok())
            .ok_or_else(outside)?;
        let target = site_copy_link(relative, None, 0)?;
        let mut relocated = PathBuf::new();
        relocated.extend(std::iter::repeat_n("..", depth));
        relocated.push(target);
        return Ok(relocated);
    }
    let mut levels = depth;
    let mut descended = false;
    for part in target.components() {
        match part {
            Component::CurDir => (),
            Component::ParentDir if !descended && levels > 0 => levels -= 1,
            Component::Normal(_) => descended = true,
            _ => return Err(outside()),
        }
    }
    Ok(if target.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        target.to_owned()
    })
}

/// Validate and normalize a link as a relative entry in the snapshot.
pub(crate) fn snapshot_link(root: &File, path: &Path, target: &Path) -> io::Result<PathBuf> {
    let root_path = fs::read_link(crate::fs_root::directory_path(root))?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing link parent"))?;
    let relative = site_copy_link(target, Some(&root_path), parent.components().count())?;
    let resolved = parent.join(&relative);
    openat2(
        root,
        &resolved,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_XDEV),
    )?;
    Ok(relative)
}

// Detect changes by other account writers while PHP admission is closed.
// ctime also changes when a writer restores the previous mtime or contents.
pub(crate) fn fingerprint_wordpress(source: &File) -> io::Result<ring::digest::Digest> {
    fingerprint_tree(source, false, false)
}

pub(crate) fn fingerprint_site_copy(
    source: &File,
    backup: bool,
) -> io::Result<ring::digest::Digest> {
    fingerprint_tree(source, true, backup)
}

fn fingerprint_tree(
    source: &File,
    relocatable_root: bool,
    backup: bool,
) -> io::Result<ring::digest::Digest> {
    fn fingerprint(metadata: &Metadata, digest: &mut Context, relocated: bool) {
        digest.update(&metadata.dev().to_le_bytes());
        digest.update(&metadata.ino().to_le_bytes());
        digest.update(&metadata.mode().to_le_bytes());
        digest.update(&metadata.len().to_le_bytes());
        if !relocated {
            digest.update(&metadata.ctime().to_le_bytes());
            digest.update(&metadata.ctime_nsec().to_le_bytes());
        }
        digest.update(&metadata.mtime().to_le_bytes());
        digest.update(&metadata.mtime_nsec().to_le_bytes());
    }

    fn visit(
        source: &File,
        path: &Path,
        root: &File,
        budget: &mut Budget,
        digest: &mut Context,
        relocatable_root: bool,
        backup: bool,
    ) -> io::Result<()> {
        let depth = path.components().count();
        // Exchanging the document root changes its own ctime. Its child
        // entries still have their original metadata after the exchange.
        fingerprint(&source.metadata()?, digest, relocatable_root && depth == 0);
        let mut names = BTreeSet::new();
        for entry in Dir::read_from(source)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if !matches!(name, b"." | b"..") {
                budget.entry_with_limit(depth, WORDPRESS_MAX_ENTRIES)?;
                names.insert(name.to_vec());
            }
        }
        for name in names {
            digest.update(&name.len().to_le_bytes());
            digest.update(&name);
            let name = OsStr::from_bytes(&name);
            let metadata = inspect(source, name)?;
            if backup
                && (metadata.uid() != root.metadata()?.uid()
                    || !(metadata.is_dir() || metadata.is_file() || metadata.is_symlink()))
            {
                return Err(invalid(
                    "The account backup cannot capture this live site entry",
                ));
            }
            if metadata.is_dir() {
                let directory = directory(source, name)?;
                if !same_file(&metadata, &directory.metadata()?) {
                    return Err(invalid("WordPress copy source changed"));
                }
                visit(
                    &directory,
                    &path.join(name),
                    root,
                    budget,
                    digest,
                    relocatable_root,
                    backup,
                )?;
            } else {
                if backup && metadata.is_symlink() {
                    let inode = open_file(source, name, OFlag::O_PATH, 0)?;
                    let target = readlinkat(&inode, "", Vec::new())?;
                    snapshot_link(
                        root,
                        &path.join(name),
                        Path::new(OsStr::from_bytes(target.as_bytes())),
                    )?;
                }
                fingerprint(&metadata, digest, false);
            }
        }
        // Boundary between a directory's entries and its parent's next entry.
        digest.update(&0usize.to_le_bytes());
        Ok(())
    }

    let mut digest = Context::new(&SHA256);
    visit(
        source,
        Path::new(""),
        source,
        &mut Budget::default(),
        &mut digest,
        relocatable_root,
        backup,
    )?;
    Ok(digest.finish())
}

struct Stage<'a> {
    parent: &'a File,
    name: String,
    dir: File,
    retained: bool,
}

fn staging_name(prefix: &str) -> io::Result<String> {
    let mut random = [0; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| io::Error::other("random source unavailable"))?;
    Ok(format!("{prefix}{}", HEXLOWER.encode(&random)))
}

impl<'a> Stage<'a> {
    fn new(parent: &'a File) -> io::Result<Self> {
        Self::with_prefix(parent, files::STAGING_PREFIX)
    }

    fn with_prefix(parent: &'a File, prefix: &str) -> io::Result<Self> {
        let name = staging_name(prefix)?;
        mkdirat(parent, name.as_str(), Mode::from_bits_truncate(0o700))?;
        let dir = directory(parent, OsStr::new(&name))?;
        Ok(Self {
            parent,
            name,
            dir,
            retained: false,
        })
    }

    fn write(&self, input: &mut impl Read, limit: u64) -> io::Result<u64> {
        let mut file = create_file(&self.dir, OsStr::new(STAGED))?;
        let bytes = limited_copy(input, &mut file, limit)?;
        file.set_permissions(Permissions::from_mode(0o644))?;
        file.sync_all()?;
        Ok(bytes)
    }

    fn publish(&self, destination: &OsStr) -> io::Result<()> {
        Ok(renameat_with(
            &self.dir,
            STAGED,
            self.parent,
            destination,
            RenameFlags::NOREPLACE,
        )?)
    }
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        if self.retained {
            return;
        }
        let _ = walk(
            &self.dir,
            OsStr::new(STAGED),
            0,
            &mut Budget::default(),
            true,
        );
        if self
            .dir
            .metadata()
            .ok()
            .zip(inspect(self.parent, OsStr::new(&self.name)).ok())
            .is_some_and(|(opened, named)| same_file(&opened, &named))
        {
            let _ = unlinkat(self.parent, self.name.as_str(), UnlinkatFlags::RemoveDir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_copy_backup_fingerprint_survives_root_exchange_and_detects_new_files() {
        let root = tempfile::tempdir().unwrap();
        let live = root.path().join("live");
        let displaced = root.path().join("displaced");
        fs::create_dir(&live).unwrap();
        fs::write(live.join("index.html"), b"backed up").unwrap();
        let directory = File::open(&live).unwrap();
        let expected = fingerprint_site_copy(&directory, true).unwrap();
        fs::rename(live, &displaced).unwrap();
        assert_eq!(
            fingerprint_site_copy(&directory, false).unwrap().as_ref(),
            expected.as_ref()
        );
        fs::write(displaced.join("upload.html"), b"new upload").unwrap();
        assert_ne!(
            fingerprint_site_copy(&directory, false).unwrap().as_ref(),
            expected.as_ref()
        );
        std::os::unix::fs::symlink("index.html", displaced.join("symlink.html")).unwrap();
        assert!(fingerprint_site_copy(&directory, true).is_ok());
        std::os::unix::fs::symlink("../outside", displaced.join("outside.html")).unwrap();
        assert!(fingerprint_site_copy(&directory, true).is_err());
    }

    #[test]
    fn site_copy_relocates_internal_links_and_enforces_the_byte_budget() {
        let source = tempfile::tempdir().unwrap();
        let copy = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("public")).unwrap();
        fs::create_dir(source.path().join("storage")).unwrap();
        fs::write(source.path().join("storage/example"), b"data").unwrap();
        for (name, target) in [
            ("relative", PathBuf::from("../storage")),
            ("absolute", source.path().join("storage")),
        ] {
            std::os::unix::fs::symlink(target, source.path().join("public").join(name)).unwrap();
        }
        let src = File::open(source.path()).unwrap();
        let dest = File::open(copy.path()).unwrap();
        assert_eq!(copy_site(&src, &dest, 4, false).unwrap(), 4);
        for name in ["relative", "absolute"] {
            let copied = copy.path().join("public").join(name);
            assert_eq!(fs::read_link(&copied).unwrap(), Path::new("../storage"));
            assert_eq!(fs::read(copied.join("example")).unwrap(), b"data");
        }
        let limited = tempfile::tempdir().unwrap();
        assert!(copy_site(&src, &File::open(limited.path()).unwrap(), 3, false).is_err());
        assert!(site_copy_link(Path::new("../../outside"), Some(source.path()), 1).is_err());
        assert!(site_copy_link(Path::new("/var/tmp"), Some(source.path()), 1).is_err());
    }

    #[test]
    fn dav_copy_overwrite_keeps_destination_mapped_before_retirement() {
        for duplicate in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let source_parent = root.path().join(if duplicate {
                ".lpanel-files-test"
            } else {
                "from"
            });
            let source = source_parent.join("data");
            let target = root.path().join("target");
            fs::create_dir_all(&source).unwrap();
            fs::write(source.join("new"), "replacement").unwrap();
            fs::create_dir(&target).unwrap();
            fs::write(target.join("old"), "original").unwrap();
            let from = File::open(&source_parent).unwrap();
            let to = File::open(root.path()).unwrap();
            let error =
                publish_dav_transfer(&from, OsStr::new("data"), &to, OsStr::new("target"), false)
                    .unwrap_err();
            assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
            assert_eq!(fs::read(target.join("old")).unwrap(), b"original");
            assert_eq!(fs::read(source.join("new")).unwrap(), b"replacement");

            let displaced =
                publish_dav_transfer(&from, OsStr::new("data"), &to, OsStr::new("target"), true)
                    .unwrap()
                    .unwrap();
            // Observe the filesystem at the publication boundary, without retirement.
            drop((displaced, from, to));
            assert_eq!(fs::read(target.join("new")).unwrap(), b"replacement");
            assert_eq!(fs::read(source.join("old")).unwrap(), b"original");
        }
    }

    #[test]
    fn dav_move_rolls_back_space_errors_and_retries_the_same_source() {
        for limit in [Errno::ENOSPC, Errno::EDQUOT] {
            for failure in [
                MoveStep::RecoveryEntry,
                MoveStep::SyncRecovery,
                MoveStep::StageSource,
                MoveStep::Publish,
                MoveStep::RetireDestination,
                MoveStep::RemoveMarker,
            ] {
                let root = tempfile::tempdir().unwrap();
                let source_parent = root.path().join("from");
                let source = source_parent.join("source");
                let target = root.path().join("target");
                fs::create_dir_all(&source).unwrap();
                fs::write(source.join("new"), "replacement").unwrap();
                fs::write(&target, "original").unwrap();
                let source_inode = fs::metadata(&source).unwrap().ino();
                let target_inode = fs::metadata(&target).unwrap().ino();
                let from = File::open(&source_parent).unwrap();
                let to = File::open(root.path()).unwrap();
                let move_with = |check: &dyn Fn(MoveStep) -> io::Result<()>| {
                    move_dav_transfer(
                        &from,
                        OsStr::new("source"),
                        &to,
                        OsStr::new("target"),
                        true,
                        check,
                    )
                };
                let error = move_with(&|step| {
                    if step != failure {
                        return Ok(());
                    }
                    if matches!(step, MoveStep::RetireDestination | MoveStep::RemoveMarker) {
                        // At the publication boundary, even a retry after an
                        // interruption cannot move the old target into place.
                        assert_eq!(fs::read(target.join("new")).unwrap(), b"replacement");
                        let retry = move_with(&|_| Ok(())).unwrap_err();
                        assert!(matches!(retry.code, ErrorCode::NotFound), "{retry:?}");
                    }
                    Err(limit.into())
                })
                .unwrap_err();
                assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
                assert_eq!(fs::metadata(&source).unwrap().ino(), source_inode);
                assert_eq!(fs::metadata(&target).unwrap().ino(), target_inode);
                assert_eq!(fs::read(source.join("new")).unwrap(), b"replacement");
                assert_eq!(fs::read(&target).unwrap(), b"original");
                assert_eq!(fs::read_dir(&source_parent).unwrap().count(), 1);

                assert!(!move_with(&|_| Ok(())).unwrap());
                assert_eq!(fs::metadata(&target).unwrap().ino(), source_inode);
                assert_eq!(fs::read(target.join("new")).unwrap(), b"replacement");
                assert_eq!(fs::read_dir(&source_parent).unwrap().count(), 0);
                let retry = move_with(&|_| Ok(())).unwrap_err();
                assert!(matches!(retry.code, ErrorCode::NotFound), "{retry:?}");
            }
        }
    }

    #[test]
    fn delete_swap_returns_conflict_and_restores_or_exposes_the_displaced_entry() {
        for reoccupy in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let root = home.path();
            fs::create_dir(root.join("site")).unwrap();
            let live = root.join("site/data");
            fs::write(&live, "original").unwrap();
            let handle = File::open(root).unwrap();
            let result = detach_with(&handle, "site/data".into(), |parent, name, stage| {
                fs::rename(&live, root.join("original"))?;
                if reoccupy {
                    fs::create_dir(&live)?;
                    fs::write(live.join("new"), "replacement")?;
                } else {
                    fs::write(&live, "replacement")?;
                }
                renameat_with(parent, name, stage, name, RenameFlags::NOREPLACE)?;
                if reoccupy {
                    fs::write(&live, "latest")?;
                }
                Ok(())
            });
            let error = result.err().unwrap();
            assert!(matches!(error.code, ErrorCode::Conflict));
            assert_eq!(
                fs::read_to_string(root.join("original")).unwrap(),
                "original"
            );
            let page = browse(&handle, "", None, false).unwrap();
            let recovery = page["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find_map(|entry| {
                    entry["name"]
                        .as_str()
                        .filter(|name| name.starts_with(DELETE_PREFIX))
                });
            if reoccupy {
                assert_eq!(fs::read_to_string(&live).unwrap(), "latest");
                let recovery = recovery.unwrap();
                assert!(error.message.contains(recovery));
                let recovered = format!("{recovery}/data/new");
                files::relative_path(&recovered).unwrap();
                assert_eq!(read(&handle, &recovered, 32).unwrap(), b"replacement");
            } else {
                assert!(recovery.is_none());
                assert_eq!(fs::read_to_string(&live).unwrap(), "replacement");
            }
        }
    }

    #[test]
    fn text_publication_preserves_the_actual_entry_and_refuses_to_clobber_a_new_name() {
        for replace_before_detach in [true, false] {
            let home = tempfile::tempdir().unwrap();
            let live = home.path().join("file");
            fs::write(&live, "original").unwrap();
            let parent = File::open(home.path()).unwrap();
            let name = OsStr::new("file");
            let (mut file, metadata) = open_regular(&parent, name).unwrap();
            let (original, _) = read_revision(&mut file, &metadata).unwrap();
            let acl = access_acl(&file).unwrap();
            let snapshot = TextSnapshot {
                metadata,
                original,
                acl,
            };
            let stage = Stage::with_prefix(&parent, EDIT_PREFIX).unwrap();
            stage.write(&mut &b"panel edit"[..], 20).unwrap();
            acquire_read_lease(&file).unwrap();

            if replace_before_detach {
                let newer = home.path().join("new-version");
                fs::write(&newer, "newest edit").unwrap();
                fs::rename(newer, &live).unwrap();
            }
            renameat_with(&parent, name, &stage.dir, ORIGINAL, RenameFlags::NOREPLACE).unwrap();
            if !replace_before_detach {
                fs::write(&live, "newest edit").unwrap();
            }

            let conflict = finish_edit(&stage, name, &mut file, &snapshot).unwrap_err();
            assert!(matches!(conflict.code, ErrorCode::Conflict));
            assert_eq!(fs::read_to_string(&live).unwrap(), "newest edit");
            let recovery = home.path().join(&stage.name).join(ORIGINAL);
            drop(stage);
            if replace_before_detach {
                assert!(!recovery.exists());
            } else {
                assert_eq!(fs::read_to_string(recovery).unwrap(), "original");
            }
        }
    }
}
