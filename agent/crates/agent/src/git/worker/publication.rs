use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    os::unix::fs::MetadataExt,
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError};
use nix::{
    errno::Errno,
    fcntl::{OFlag, OpenHow, openat2},
    unistd::{UnlinkatFlags, unlinkat},
};
use rustix::fs::{RenameFlags, renameat_with};
use tokio::time::Instant;

use super::{RESOLVE, conflict, directory, internal, path_error};
use crate::fs_root::{directory_path, remove_account_tree_batch};

type Location<'a> = (&'a File, &'a OsStr);
pub(in crate::git) type Identity = (u64, u64);

pub(super) fn stage(parent: &File, prefix: &str) -> Result<(OsString, File), ResponseError> {
    let path = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(directory_path(parent))
        .map_err(internal)?
        .keep();
    let name = path
        .file_name()
        .ok_or_else(|| internal("missing staging name"))?
        .to_owned();
    let file = directory(parent, &name).map_err(path_error)?;
    Ok((name, file))
}

pub(super) fn publish(
    source: Location<'_>,
    destination: Location<'_>,
    staged: &File,
    previous: Option<&File>,
) -> Result<(), ResponseError> {
    let staged = identity(staged).map_err(internal)?;
    let previous = previous.map(identity).transpose().map_err(internal)?;
    let before = [Some(staged), previous];
    if identities(&observe(source, destination).map_err(internal)?) != before {
        return Err(conflict("Git publication paths changed before the switch"));
    }
    let flags = if previous.is_some() {
        RenameFlags::EXCHANGE
    } else {
        RenameFlags::NOREPLACE
    };
    renameat_with(source.0, source.1, destination.0, destination.1, flags)
        .map_err(|_| conflict("could not publish the Git directory"))?;
    finish(source, destination, staged, previous, || {
        sync_parents(source, destination)
    })
}

fn finish(
    source: Location<'_>,
    destination: Location<'_>,
    staged: Identity,
    previous: Option<Identity>,
    sync: impl FnOnce() -> io::Result<()>,
) -> Result<(), ResponseError> {
    // Hold descriptors for the observed entries until commit or rollback.
    let observed = observe(source, destination);
    let expected = [previous, Some(staged)];
    let error = match &observed {
        Ok(entries) if identities(entries) == expected => {
            match sync().and_then(|()| observe(source, destination)) {
                Ok(after_sync) if identities(&after_sync) == expected => return Ok(()),
                Ok(_) => conflict("Git publication paths changed during sync"),
                Err(error) => internal(error),
            }
        }
        Ok(_) => conflict("Git publication paths changed during the switch"),
        Err(error) => internal(error),
    };

    let current = observe(source, destination).map_err(rollback_error)?;
    let actual = identities(&current);
    if actual != observed.as_ref().map_or(expected, identities) {
        return Err(rollback_error(
            "Git publication entries changed before rollback",
        ));
    }
    let flags = match (previous, actual) {
        (None, [None, Some(_)]) => RenameFlags::NOREPLACE,
        (Some(previous), [Some(old), Some(new)]) if old == previous || new == staged => {
            RenameFlags::EXCHANGE
        }
        _ => return Err(rollback_error("unexpected Git publication entries")),
    };
    renameat_with(destination.0, destination.1, source.0, source.1, flags)
        .map_err(rollback_error)?;
    if identities(&observe(source, destination).map_err(rollback_error)?) != [actual[1], actual[0]]
    {
        return Err(rollback_error(
            "Git publication entries changed during rollback",
        ));
    }
    sync_parents(source, destination).map_err(rollback_error)?;
    Err(error)
}

fn sync_parents(source: Location<'_>, destination: Location<'_>) -> io::Result<()> {
    destination.0.sync_all()?;
    if !std::ptr::eq(source.0, destination.0) {
        source.0.sync_all()?;
    }
    Ok(())
}

pub(super) fn verify_live(
    destination: Location<'_>,
    live: &File,
    staging_parent: &File,
) -> Result<(), ResponseError> {
    let expected = identity(live).map_err(internal)?;
    live.sync_all()
        .and_then(|()| destination.0.sync_all())
        .and_then(|()| staging_parent.sync_all())
        .map_err(internal)?;
    if entry(destination).map_err(internal)?.map(|(_, id)| id) != Some(expected) {
        return Err(conflict("Git release changed during recovery"));
    }
    Ok(())
}

pub(in crate::git) fn identity(file: &File) -> io::Result<Identity> {
    let metadata = file.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

fn entry((parent, name): Location<'_>) -> io::Result<Option<(File, Identity)>> {
    match openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(RESOLVE),
    ) {
        Ok(fd) => {
            let file = File::from(fd);
            let id = identity(&file)?;
            Ok(Some((file, id)))
        }
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

type Entries = [Option<(File, Identity)>; 2];

fn observe(source: Location<'_>, destination: Location<'_>) -> io::Result<Entries> {
    Ok([entry(source)?, entry(destination)?])
}

fn identities(entries: &Entries) -> [Option<Identity>; 2] {
    entries
        .each_ref()
        .map(|item| item.as_ref().map(|(_, id)| *id))
}

pub(super) fn remove_stage(location: Location<'_>, stage: &File, limit: usize) {
    if let Ok((device, inode)) = identity(stage)
        && entry(location).is_ok_and(|named| named.is_some_and(|(_, id)| id == (device, inode)))
        && remove_account_tree_batch(
            stage,
            device,
            Instant::now() + Duration::from_secs(2),
            limit,
        )
        .unwrap_or(false)
        && entry(location).is_ok_and(|named| named.is_some_and(|(_, id)| id == (device, inode)))
    {
        let _ = unlinkat(location.0, location.1, UnlinkatFlags::RemoveDir);
    }
}

fn rollback_error(error: impl std::fmt::Display) -> ResponseError {
    tracing::error!(%error, "Git publication rollback could not be verified");
    ResponseError::new(
        ErrorCode::Internal,
        "Git publication rollback could not be verified",
    )
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink, path::Path};

    use super::*;

    #[test]
    fn staging_open_rejects_symlinks_and_mount_crossings() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("other")).unwrap();
        symlink("other", root.path().join("stage")).unwrap();
        let parent = File::open(root.path()).unwrap();
        assert_eq!(directory(&parent, "stage").unwrap_err(), Errno::ELOOP);

        let system_root = File::open("/").unwrap();
        assert_eq!(directory(&system_root, "proc").unwrap_err(), Errno::EXDEV);
    }

    #[test]
    fn initialization_rejects_a_replaced_stage_and_keeps_its_replacement() {
        let root = tempfile::tempdir().unwrap();
        let parent = File::open(root.path()).unwrap();
        let (name, repo) = stage(&parent, ".init-").unwrap();
        let staged = root.path().join(&name);
        fs::write(staged.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::rename(&staged, root.path().join("moved")).unwrap();
        fs::create_dir(&staged).unwrap();
        let source = (&parent, name.as_os_str());

        let error = publish(source, (&parent, OsStr::new("repo.git")), &repo, None).unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        remove_stage(source, &repo, 128);
        assert!(staged.is_dir());
        assert!(root.path().join("moved/HEAD").is_file());
        assert!(!root.path().join("repo.git").exists());
    }

    #[test]
    fn sync_failure_restores_the_previous_release_or_leaves_no_first_release() {
        for replace in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let site = File::open(root.path()).unwrap();
            let docroot = root.path().join("public_html");
            fs::create_dir(&docroot).unwrap();
            let web = File::open(&docroot).unwrap();
            let (name, staged) = stage(&site, ".stage-").unwrap();
            fs::write(root.path().join(&name).join("index.html"), "new").unwrap();
            let live = docroot.join("live");
            let (previous, flags) = if replace {
                fs::create_dir(&live).unwrap();
                fs::write(live.join("index.html"), "old").unwrap();
                (
                    Some(directory(&web, "live").unwrap()),
                    RenameFlags::EXCHANGE,
                )
            } else {
                (None, RenameFlags::NOREPLACE)
            };
            let before = previous.as_ref().map(|file| identity(file).unwrap());
            let source = (&site, name.as_os_str());
            let destination = (&web, OsStr::new("live"));
            renameat_with(source.0, source.1, destination.0, destination.1, flags).unwrap();

            let error = finish(
                source,
                destination,
                identity(&staged).unwrap(),
                before,
                || {
                    assert_eq!(fs::read_to_string(live.join("index.html")).unwrap(), "new");
                    Err(io::Error::other("injected sync error"))
                },
            )
            .unwrap_err();
            assert_eq!(error.message, "Git operation could not complete");
            if replace {
                assert_eq!(fs::read_to_string(live.join("index.html")).unwrap(), "old");
            } else {
                assert!(!live.exists());
            }
            assert_eq!(
                fs::read_to_string(root.path().join(&name).join("index.html")).unwrap(),
                "new"
            );
        }
    }

    #[test]
    fn exchange_verification_rejects_and_restores_an_unexpected_displaced_entry() {
        let root = tempfile::tempdir().unwrap();
        let parent = File::open(root.path()).unwrap();
        fs::create_dir(root.path().join("live")).unwrap();
        let previous = directory(&parent, "live").unwrap();
        let (name, staged) = stage(&parent, ".stage-").unwrap();
        fs::rename(root.path().join("live"), root.path().join("previous")).unwrap();
        symlink("previous", root.path().join("live")).unwrap();
        let source = (&parent, name.as_os_str());
        let destination = (&parent, OsStr::new("live"));
        renameat_with(
            source.0,
            source.1,
            destination.0,
            destination.1,
            RenameFlags::EXCHANGE,
        )
        .unwrap();

        let error = finish(
            source,
            destination,
            identity(&staged).unwrap(),
            Some(identity(&previous).unwrap()),
            || panic!("unverified exchange must not be synced as a success"),
        )
        .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert_eq!(
            fs::read_link(root.path().join("live")).unwrap(),
            Path::new("previous")
        );
        assert_eq!(
            identity(&directory(&parent, &name).unwrap()).unwrap(),
            identity(&staged).unwrap()
        );
    }
}
