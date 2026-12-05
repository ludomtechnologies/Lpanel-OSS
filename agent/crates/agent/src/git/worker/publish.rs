use std::{
    ffi::OsStr,
    fs::{File, Permissions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path},
};

use lpanel_proto::{
    ResponseError,
    validate::git::{self, Deployment},
};
use nix::{
    errno::Errno,
    fcntl::{OFlag, OpenHow, openat2},
    sys::stat::{Mode, mkdirat},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    RESOLVE, conflict, directory, git_command, internal, path_error, publication, small_output,
};
use crate::git::StagedRelease;

const MARKER: &str = ".lpanel-git-release";
const ARCHIVE_LIMIT: u64 = 64 * 1024 * 1024;
const ENTRY_LIMIT: usize = 10_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Script {
    publish: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Release {
    repository: String,
    attempt: String,
    revision: String,
    inode: u64,
}

enum Marker {
    Legacy(String),
    Release(Release),
}

impl Marker {
    fn repository(&self) -> &str {
        match self {
            Self::Legacy(id) => id,
            Self::Release(release) => &release.repository,
        }
    }
}

pub(in crate::git) struct Destination {
    site: File,
    docroot: File,
    name: String,
}

impl Destination {
    pub(in crate::git) fn open(
        home: &File,
        target: &Deployment,
        docroot: &str,
    ) -> Result<Self, ResponseError> {
        let mut components = Path::new(docroot).components().peekable();
        if components.peek().is_none()
            || !components.all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(internal("invalid managed document root"));
        }
        let site = directory(home, format!("web/{}", target.domain)).map_err(path_error)?;
        let docroot = directory(&site, docroot).map_err(path_error)?;
        Ok(Self {
            site,
            docroot,
            name: format!("git-{}", target.name),
        })
    }

    pub(super) fn site(&self) -> &File {
        &self.site
    }

    pub(super) fn docroot(&self) -> &File {
        &self.docroot
    }

    pub(in crate::git) fn paths(&self) -> Result<[publication::Identity; 2], ResponseError> {
        Ok([
            publication::identity(&self.site).map_err(internal)?,
            publication::identity(&self.docroot).map_err(internal)?,
        ])
    }

    pub(super) fn status(&self, id: &str, target: &Deployment) -> Result<Value, ResponseError> {
        let live = match directory(&self.docroot, &self.name) {
            Err(Errno::ENOENT) => return Ok(json!({})),
            Err(Errno::ENOTDIR | Errno::ELOOP) => return Ok(json!({"error": occupied().message})),
            result => result.map_err(path_error)?,
        };
        if let Some(Marker::Release(release)) = read_marker(&live)?
            && release.repository == id
            && release.attempt == target.attempt
        {
            if release.inode != live.metadata().map_err(internal)?.ino() {
                return Err(occupied());
            }
            // The marker travels in the atomic rename. If the worker was killed,
            // verify and sync the live directory before recording the attempt.
            publication::verify_live((&self.docroot, OsStr::new(&self.name)), &live, &self.site)?;
            return Ok(json!({"revision": release.revision}));
        }
        Ok(json!({}))
    }

    pub(super) fn prepare(
        &self,
        repo: &File,
        id: &str,
        target: &Deployment,
        revision: &str,
    ) -> Result<StagedRelease, ResponseError> {
        let script_ref = format!("{revision}:.lpanel-deploy.json");
        let script = small_output(repo, &["cat-file", "blob", &script_ref], 4096)?
            .ok_or_else(|| conflict("main must contain a .lpanel-deploy.json deployment script"))?;
        let script: Script = serde_json::from_slice(&script)
            .map_err(|_| conflict("deployment script must contain a single publish directory"))?;
        git::publish_tree(&script.publish)?;
        let tree = format!("{revision}:{}", script.publish);
        if small_output(repo, &["cat-file", "-t", &tree], 16)?.as_deref() != Some(b"tree\n") {
            return Err(conflict(
                "the deployment script must publish a committed directory",
            ));
        }
        let (archive, success) =
            git_command(repo, &["archive", "--format=tar", &tree], None, false)?;
        if !success || archive.metadata().map_err(internal)?.len() > ARCHIVE_LIMIT {
            return Err(conflict(
                "could not archive the deployment tree within 64 MiB",
            ));
        }

        let stage_name = stage_name(target);
        mkdirat(&self.site, stage_name.as_os_str(), Mode::S_IRWXU).map_err(path_error)?;
        let stage = directory(&self.site, &stage_name).map_err(path_error)?;
        let source = (&self.site, stage_name.as_os_str());
        let result = (|| {
            extract(&stage, archive)?;
            write_marker(&stage, id, &target.attempt, revision)?;
            stage
                .set_permissions(Permissions::from_mode(0o755))
                .map_err(internal)?;
            stage.sync_all().map_err(internal)?;
            self.site.sync_all().map_err(internal)?;
            Ok(StagedRelease {
                revision: revision.to_owned(),
                directory: publication::identity(&stage).map_err(internal)?,
                paths: self.paths()?,
            })
        })();
        if result.is_err() {
            publication::remove_stage(source, &stage, ENTRY_LIMIT * 2);
        }
        result
    }

    pub(super) fn publish(
        &self,
        id: &str,
        target: &Deployment,
        release: &StagedRelease,
    ) -> Result<Option<publication::Identity>, ResponseError> {
        if self.paths()? != release.paths {
            return Err(conflict("site directories changed during Git deployment"));
        }
        let stage_name = stage_name(target);
        let stage = directory(&self.site, &stage_name).map_err(path_error)?;
        if publication::identity(&stage).map_err(internal)? != release.directory
            || !matches!(read_marker(&stage)?, Some(Marker::Release(marker))
                if marker.repository == id && marker.attempt == target.attempt
                    && marker.revision == release.revision && marker.inode == release.directory.1)
        {
            return Err(conflict("staged Git release changed before publication"));
        }
        let previous = match directory(&self.docroot, &self.name) {
            Err(Errno::ENOENT) => None,
            Ok(previous) => {
                if !read_marker(&previous)?.is_some_and(|marker| marker.repository() == id) {
                    return Err(occupied());
                }
                Some(previous)
            }
            Err(_) => return Err(occupied()),
        };
        let previous_identity = previous
            .as_ref()
            .map(publication::identity)
            .transpose()
            .map_err(internal)?;
        publication::publish(
            (&self.site, stage_name.as_os_str()),
            (&self.docroot, OsStr::new(&self.name)),
            &stage,
            previous.as_ref(),
        )?;
        Ok(previous_identity)
    }

    pub(super) fn cleanup(&self, target: &Deployment, identity: publication::Identity) {
        let name = stage_name(target);
        if let Ok(stage) = directory(&self.site, &name)
            && publication::identity(&stage).is_ok_and(|current| current == identity)
        {
            publication::remove_stage((&self.site, name.as_os_str()), &stage, ENTRY_LIMIT * 2);
        }
    }
}

fn stage_name(target: &Deployment) -> std::ffi::OsString {
    format!(".lpanel-git-stage-{}", target.attempt).into()
}

fn write_marker(
    stage: &File,
    id: &str,
    attempt: &str,
    revision: &str,
) -> Result<(), ResponseError> {
    let mut marker = new_file(stage, Path::new(MARKER), 0o600)?;
    let release = Release {
        repository: id.to_owned(),
        attempt: attempt.to_owned(),
        revision: revision.to_owned(),
        inode: stage.metadata().map_err(internal)?.ino(),
    };
    serde_json::to_writer(&mut marker, &release).map_err(internal)?;
    marker.sync_all().map_err(internal)
}

fn read_marker(directory: &File) -> Result<Option<Marker>, ResponseError> {
    let marker = match openat2(
        directory,
        MARKER,
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC)
            .resolve(RESOLVE),
    ) {
        Ok(fd) => File::from(fd),
        Err(Errno::ENOENT) => return Ok(None),
        Err(_) => return Err(occupied()),
    };
    if !marker.metadata().map_err(internal)?.is_file() {
        return Err(occupied());
    }
    let mut contents = Vec::new();
    marker
        .take(513)
        .read_to_end(&mut contents)
        .map_err(internal)?;
    if contents.len() > 512 {
        return Err(occupied());
    }
    if let Ok(id) = std::str::from_utf8(&contents)
        && git::id(id)
    {
        return Ok(Some(Marker::Legacy(id.to_owned())));
    }
    let release: Release = serde_json::from_slice(&contents).map_err(|_| occupied())?;
    if !git::id(&release.repository)
        || !git::id(&release.attempt)
        || !git::revision(&release.revision)
    {
        return Err(occupied());
    }
    Ok(Some(Marker::Release(release)))
}

fn extract(root: &File, archive: File) -> Result<(), ResponseError> {
    for (index, entry) in tar::Archive::new(archive)
        .entries()
        .map_err(internal)?
        .enumerate()
    {
        let mut entry = entry.map_err(internal)?;
        let path = entry.path().map_err(internal)?.into_owned();
        if index >= ENTRY_LIMIT || path.as_os_str().len() > 512 {
            return Err(conflict(
                "deployment tree exceeds the path or file count limit",
            ));
        }
        let components: Vec<_> = path.components().collect();
        if components.is_empty() || components.len() > 32 || !components.iter().all(|part| {
            matches!(part, Component::Normal(name) if name.to_str().is_some_and(|name| {
                !name.starts_with('.') && !name.contains('\\') && !name.chars().any(char::is_control)
            }))
        }) {
            return Err(conflict("deployment paths must be relative and contain no hidden files"));
        }
        let mut directory_fd = root.try_clone().map_err(internal)?;
        for component in &components[..components.len() - 1] {
            directory_fd = create_dir(&directory_fd, component.as_os_str())?;
        }
        let name = components[components.len() - 1].as_os_str();
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            create_dir(&directory_fd, name)?;
        } else if kind.is_file() {
            let mode = if entry.header().mode().map_err(internal)? & 0o111 != 0 {
                0o755
            } else {
                0o644
            };
            let file = &mut new_file(&directory_fd, Path::new(name), mode)?;
            io::copy(&mut entry, file).map_err(internal)?;
            file.sync_all().map_err(internal)?;
            directory_fd.sync_all().map_err(internal)?;
        } else {
            return Err(conflict(
                "deployment trees may contain only files and directories",
            ));
        }
    }
    Ok(())
}

fn create_dir(parent: &File, name: &std::ffi::OsStr) -> Result<File, ResponseError> {
    let name = name
        .to_str()
        .ok_or_else(|| conflict("invalid deployment directory"))?;
    let created = match mkdirat(parent, name, Mode::S_IRWXU) {
        Ok(()) => true,
        Err(Errno::EEXIST) => false,
        Err(error) => return Err(path_error(error)),
    };
    let file = directory(parent, name).map_err(path_error)?;
    file.set_permissions(Permissions::from_mode(0o755))
        .map_err(internal)?;
    if created {
        file.sync_all()
            .and_then(|()| parent.sync_all())
            .map_err(internal)?;
    }
    Ok(file)
}

fn new_file(parent: &File, path: &Path, mode: u32) -> Result<File, ResponseError> {
    let file = File::from(
        openat2(
            parent,
            path,
            OpenHow::new()
                .flags(OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC)
                .mode(Mode::S_IRUSR | Mode::S_IWUSR)
                .resolve(RESOLVE),
        )
        .map_err(path_error)?,
    );
    file.set_permissions(Permissions::from_mode(mode))
        .map_err(internal)?;
    Ok(file)
}

fn occupied() -> ResponseError {
    conflict("deployment path is already in use")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rustix::fs::{RenameFlags, renameat_with};

    use super::*;

    #[test]
    fn interrupted_exchange_is_confirmed_only_after_the_attempt_reaches_the_live_path() {
        let id = "a".repeat(32);
        let old_attempt = "b".repeat(32);
        let old_revision = "c".repeat(40);
        let revision = "d".repeat(40);
        let target = Deployment {
            domain: "example.test".to_owned(),
            name: "repo".to_owned(),
            attempt: "e".repeat(32),
        };
        let home = tempfile::tempdir().unwrap();
        let site = home.path().join("web/example.test");
        let live = site.join("public_html/git-repo");
        fs::create_dir_all(&live).unwrap();
        write_marker(
            &File::open(&live).unwrap(),
            &id,
            &old_attempt,
            &old_revision,
        )
        .unwrap();
        let destination =
            Destination::open(&File::open(home.path()).unwrap(), &target, "public_html").unwrap();
        let (name, stage) = publication::stage(destination.site(), ".stage-").unwrap();
        write_marker(&stage, &id, &target.attempt, &revision).unwrap();
        assert_eq!(destination.status(&id, &target).unwrap(), json!({}));

        // Leave the filesystem at the point where the worker is killed between
        // renameat2 and its verification. Recovery needs neither repo nor main.
        renameat_with(
            destination.site(),
            &name,
            destination.docroot(),
            "git-repo",
            RenameFlags::EXCHANGE,
        )
        .unwrap();
        assert_eq!(
            destination.status(&id, &target).unwrap(),
            json!({"revision": revision})
        );
        assert_eq!(
            destination.status(&"f".repeat(32), &target).unwrap(),
            json!({})
        );

        fs::rename(&live, site.join("removed")).unwrap();
        fs::create_dir(&live).unwrap();
        fs::copy(site.join("removed").join(MARKER), live.join(MARKER)).unwrap();
        assert!(destination.status(&id, &target).is_err());
    }
}
