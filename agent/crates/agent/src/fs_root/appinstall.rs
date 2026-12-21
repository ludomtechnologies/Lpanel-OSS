use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use nix::{
    fcntl::{Flock, FlockArg, OFlag, OpenHow, ResolveFlag, openat2},
    sys::stat::{Mode, mkdirat},
    unistd::{UnlinkatFlags, unlinkat},
};
use tokio::time::Instant;

use super::{
    FsRoot, Owner, SiteDocroot, check_directory, directory_path, open_same_mount, owner_of,
    remove_account_tree_batch, set_attributes,
    site::{PLACEHOLDER, rename_noreplace, rename_with_flags},
};

const STAGING: &str = "/home/.lpanel-appinstall";
const PAYLOAD: &str = "payload";
const RETAINED: &str = ".retained";
const WORDPRESS_LOGIN_PLUGIN: &str = "lpanel-admin-login.php";

impl FsRoot {
    pub(crate) fn lock_app_schedule(&self, directory: &Path) -> io::Result<Flock<File>> {
        self.app_schedule_flock(directory, FlockArg::LockExclusiveNonblock)
    }

    pub(crate) fn lock_app_schedule_for_launch(&self, directory: &Path) -> io::Result<Flock<File>> {
        self.app_schedule_flock(directory, FlockArg::LockSharedNonblock)
    }

    fn app_schedule_flock(&self, directory: &Path, mode: FlockArg) -> io::Result<Flock<File>> {
        Flock::lock(self.durable_private_directory(directory)?, mode)
            .map_err(|(_, error)| error.into())
    }
}

pub(crate) fn app_root(project: Option<&str>, subdir: Option<&str>) -> PathBuf {
    let mut root = match project {
        Some(id) => PathBuf::from(format!(".lpanel-app-{id}")),
        None => PathBuf::from("public_html"),
    };
    if let Some(subdir) = subdir {
        root.push(subdir);
    }
    root
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Identity {
    device: u64,
    inode: u64,
}

impl Identity {
    pub(crate) fn of(meta: &fs::Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
        }
    }

    pub(crate) fn device_inode(self) -> (u64, u64) {
        (self.device, self.inode)
    }
}

pub(crate) struct Destination {
    home: File,
    parent: File,
    name: OsString,
    placeholder: Option<Identity>,
    replace_installed: bool,
    copy_directory: Option<File>,
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Publication {
    parent: Identity,
    payload: Identity,
    placeholder: Option<Identity>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    replace_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restore: Option<Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    copy_config: Option<crate::config_txn::AppTree>,
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AppPublication {
    pub(crate) id: String,
    pub(crate) site: SiteDocroot,
    pub(crate) identity: Identity,
    pub(crate) path: String,
    pub(crate) project: Option<String>,
    pub(crate) base: Option<String>,
    pub(crate) docroot: Option<String>,
    pub(crate) files: Publication,
}

pub(crate) struct StagedApp {
    pub(crate) record: AppPublication,
    pub(crate) workspace: std::sync::Arc<Workspace>,
    pub(crate) target: std::sync::Arc<Destination>,
}

impl AppPublication {
    pub(crate) fn validate(&self) -> io::Result<()> {
        self.site.validate()?;
        lpanel_proto::validate::appinstall_path(&self.path)
            .map_err(|error| io::Error::other(error.message))?;
        if !crate::database::valid_operation_lock(&self.id)
            || self
                .project
                .as_deref()
                .is_some_and(|id| !crate::database::valid_operation_lock(id))
            || [self.base.as_deref(), self.docroot.as_deref()]
                .into_iter()
                .flatten()
                .any(|dir| !crate::appinstall::relative_path(dir))
            || self.docroot.is_some()
                && (self.path != "/" || self.project.as_ref() != Some(&self.id))
            || self.base.is_some() && self.path == "/"
            || self.files.copy_config.as_ref().is_some_and(|tree| {
                self.path != "/"
                    || self.docroot.is_some()
                    || self.files.replaces_installed()
                    || !tree.is_site_copy_config()
            })
        {
            return Err(io::Error::other("invalid quick app publication"));
        }
        Ok(())
    }

    pub(crate) fn vhost_path(&self) -> PathBuf {
        Path::new(crate::templates::SITES_DIR).join(format!("{}.conf", self.site.domain))
    }

    fn root(&self) -> PathBuf {
        app_root(self.project.as_deref(), self.base.as_deref())
    }

    pub(crate) fn rollback(
        &self,
        fs: &FsRoot,
        live: Option<&StagedApp>,
        record_restore: impl FnOnce(&Publication) -> io::Result<()>,
    ) -> io::Result<()> {
        let recovered;
        let workspace = if let Some(live) = live {
            &live.workspace
        } else {
            recovered = Workspace::open(fs, &self.id)?
                .ok_or_else(|| io::Error::other("quick app staging directory is missing"))?;
            &recovered
        };
        let mut files = self.files.clone();
        if let Some(tree) = &files.copy_config {
            let staged = workspace.copy_config_directory()?;
            let reopened;
            let target = if let Some(live) = live {
                live.target.copy_directory.as_ref().ok_or_else(|| {
                    io::Error::other("site copy rollback lost its directory descriptor")
                })?
            } else {
                // After a restart the journal can only replay against the original
                // inode. An unverified restore must retain the journal and database.
                reopened = self.site.app_directory(fs, &self.path, &self.root())?;
                &reopened
            };
            return tree.rollback_copy_config(&staged, target);
        }
        workspace.restore_from_quarantine(&self.site.user, &files)?;
        if workspace.prepare_rollback(&mut files)? {
            record_restore(&files)?;
        }
        if let Some(live) = live {
            workspace.unpublish(&live.target, &files, &self.site.user)
        } else {
            workspace.recover_publication(fs, &self.site, &self.path, &self.root(), &files)
        }
    }
}

impl StagedApp {
    pub(crate) fn publish(&self, fs: &FsRoot) -> io::Result<()> {
        if let Some(tree) = &self.record.files.copy_config {
            let live = self.target.copy_directory.as_ref().ok_or_else(|| {
                io::Error::other("site copy publication lost its directory descriptor")
            })?;
            tree.publish(&self.workspace.copy_config_directory()?, live)?;
        } else {
            self.workspace
                .publish(&self.target, &self.record.files, self.record.site.owner)?;
        }
        self.check(fs)
    }

    pub(crate) fn check(&self, fs: &FsRoot) -> io::Result<()> {
        let record = &self.record;
        let root = record.root();
        if let Some(tree) = &record.files.copy_config {
            let live = record.site.app_directory(fs, &record.path, &root)?;
            tree.verify(&self.workspace.copy_config_directory()?, &live)?;
        } else {
            let reopened = record.site.open_app_destination(fs, &record.path, &root)?;
            Workspace::check_publication(&reopened, &record.files)?;
        }
        if record.site.app_site_identity(fs)? != record.identity {
            return Err(io::Error::other(
                "site directory changed during publication",
            ));
        }
        if let Some(subdir) = &record.docroot {
            record.site.app_workdir(fs, "/", &root.join(subdir))?;
        }
        Ok(())
    }

    pub(crate) fn quarantine(&self) -> io::Result<()> {
        if self.record.files.copy_config.is_none() && self.record.files.placeholder.is_some() {
            self.workspace.quarantine_payload(&self.record.site.user)?;
        }
        Ok(())
    }
}

pub(crate) struct Workspace {
    staging: File,
    directory: File,
    id: String,
}

impl SiteDocroot {
    pub(crate) fn app_destination(
        &self,
        fs: &FsRoot,
        path: &str,
        root: &Path,
    ) -> io::Result<Destination> {
        let mut target = self.open_app_destination(fs, path, root)?;
        let current = current_entry(&target.parent, &target.name)?;
        if path == "/" && root == Path::new("public_html") {
            let directory = open_directory(&target.parent, Path::new(&target.name))?;
            if is_placeholder(&directory, self.owner)? {
                target.placeholder = Some(Identity::of(&directory.metadata()?));
                return Ok(target);
            }
        } else if current.is_none() {
            return Ok(target);
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "install path is occupied",
        ))
    }

    pub(crate) fn open_app_destination(
        &self,
        fs: &FsRoot,
        path: &str,
        root: &Path,
    ) -> io::Result<Destination> {
        let site = self.app_site_directory(fs)?;
        let relative = root.join(path.trim_start_matches('/'));
        let (parent, name) = split(&relative)?;
        let parent = open_directory(&site, parent)?;
        if owner_of(&parent.metadata()?) != self.owner {
            return Err(io::Error::other("unexpected install parent owner"));
        }
        Ok(Destination {
            home: self.app_account_home(fs)?,
            parent,
            name: name.to_owned(),
            placeholder: None,
            replace_installed: false,
            copy_directory: None,
        })
    }

    fn app_account_home(&self, fs: &FsRoot) -> io::Result<File> {
        fs.open_account_home(&self.user, self.owner, false)?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "application account home is missing",
                )
            })
    }

    pub(crate) fn app_site_directory(&self, fs: &FsRoot) -> io::Result<File> {
        let site = File::from(open_same_mount(
            &self.open_web(fs, true)?,
            OsStr::new(&self.domain),
        )?);
        if owner_of(&site.metadata()?) != self.owner {
            return Err(io::Error::other("unexpected site directory owner"));
        }
        Ok(site)
    }

    pub(crate) fn app_site_identity(&self, fs: &FsRoot) -> io::Result<Identity> {
        Ok(Identity::of(&self.app_site_directory(fs)?.metadata()?))
    }

    pub(crate) fn app_workdir(&self, fs: &FsRoot, path: &str, root: &Path) -> io::Result<PathBuf> {
        let relative = root.join(path.trim_start_matches('/'));
        self.app_directory(fs, path, root)?;
        Ok(self
            .app_home(fs)?
            .join("web")
            .join(&self.domain)
            .join(relative))
    }

    pub(crate) fn app_directory(&self, fs: &FsRoot, path: &str, root: &Path) -> io::Result<File> {
        let site = self.app_site_directory(fs)?;
        let relative = root.join(path.trim_start_matches('/'));
        let directory = open_directory(&site, &relative)?;
        if owner_of(&directory.metadata()?) != self.owner {
            return Err(io::Error::other("unexpected installed application owner"));
        }
        Ok(directory)
    }

    pub(crate) fn app_home(&self, fs: &FsRoot) -> io::Result<PathBuf> {
        Ok(fs::read_link(directory_path(&fs.root))?
            .join("home")
            .join(&self.user))
    }
}

impl Destination {
    pub(crate) fn retain_copy_directory(mut self, directory: File) -> Self {
        self.copy_directory = Some(directory);
        self
    }

    pub(crate) fn for_update(mut self, owner: Owner) -> io::Result<Self> {
        let source = open_directory(&self.parent, Path::new(&self.name))?;
        let metadata = source.metadata()?;
        if owner_of(&metadata) != owner {
            return Err(io::Error::other("unexpected installed application owner"));
        }
        self.placeholder = Some(Identity::of(&metadata));
        self.replace_installed = true;
        Ok(self)
    }

    pub(crate) fn source_path(&self) -> io::Result<PathBuf> {
        Ok(fs::read_link(directory_path(&self.parent))?.join(&self.name))
    }

    pub(crate) fn check_update_source(&self, expected: Identity) -> io::Result<()> {
        if self.placeholder != Some(expected) {
            return Err(io::Error::other("site document root changed"));
        }
        Ok(())
    }
}

impl Workspace {
    pub(crate) fn create(fs: &FsRoot, id: &str, owner: Owner) -> io::Result<Self> {
        let staging = fs.durable_protected_directory(Path::new(STAGING))?;
        let mode = staging.metadata()?.mode() & 0o7777;
        if mode == 0o700 {
            set_attributes(&staging, 0o711, super::owner_of(&staging.metadata()?))?;
        } else if mode != 0o711 {
            return Err(io::Error::other(
                "unexpected application staging permissions",
            ));
        }
        let dir_name = OsStr::new(id);
        mkdirat(&staging, dir_name, Mode::S_IRWXU)?;
        let directory = open_directory(&staging, Path::new(dir_name))?;
        let result = (|| -> io::Result<()> {
            check_directory(&directory, 0o077)?;
            mkdirat(&directory, PAYLOAD, Mode::S_IRWXU)?;
            let payload = open_directory(&directory, Path::new(PAYLOAD))?;
            mkdirat(&directory, "home", Mode::S_IRWXU)?;
            set_attributes(
                &open_directory(&directory, Path::new("home"))?,
                0o700,
                owner,
            )?;
            set_attributes(&payload, 0o755, owner)?;
            set_attributes(
                &directory,
                0o710,
                Owner {
                    uid: directory.metadata()?.uid(),
                    gid: owner.gid,
                },
            )?;
            payload.sync_all()?;
            directory.sync_all()?;
            staging.sync_all()?;
            Ok(())
        })();
        result?;
        Ok(Self {
            staging,
            directory,
            id: id.to_owned(),
        })
    }

    pub(crate) fn create_vendor(fs: &FsRoot, id: &str, owner: Owner) -> io::Result<Self> {
        // Fake extractors run with the test process's credentials.
        #[cfg(test)]
        let owner = if nix::unistd::geteuid().is_root() {
            owner
        } else {
            crate::site::agent_owner()
        };
        let workspace = Self::create(fs, id, owner)?;
        // Vendor files contain public data. The isolated verifier can traverse
        // this directory, while only the agent can list or modify its entries.
        workspace
            .directory
            .set_permissions(fs::Permissions::from_mode(0o711))?;
        Ok(workspace)
    }

    pub(crate) fn open(fs: &FsRoot, id: &str) -> io::Result<Option<Self>> {
        let workspace = (|| -> io::Result<Self> {
            let staging = fs.trusted_directory(Path::new(STAGING))?;
            let directory = open_directory(&staging, Path::new(id))?;
            check_directory(&directory, 0o067)?;
            Ok(Self {
                staging,
                directory,
                id: id.to_owned(),
            })
        })();
        match workspace {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            result => result.map(Some),
        }
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn payload(&self) -> io::Result<File> {
        open_directory(&self.directory, Path::new(PAYLOAD))
    }

    pub(crate) fn path(&self, part: &str) -> io::Result<PathBuf> {
        Ok(fs::read_link(directory_path(&self.directory))?.join(part))
    }

    pub(crate) fn root_path(&self, file: &str) -> PathBuf {
        directory_path(&self.directory).join(file)
    }

    pub(crate) fn staging_file(&self, name: &str) -> io::Result<File> {
        Ok(openat2(
            &self.directory,
            name,
            OpenHow::new()
                .flags(OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC)
                .mode(Mode::S_IRUSR | Mode::S_IWUSR)
                .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
        )?
        .into())
    }

    pub(crate) fn write_launcher(&self, bytes: &[u8], group: u32) -> io::Result<PathBuf> {
        let name = "laravel-composer.php";
        let mut file = self.staging_file(name)?;
        file.write_all(bytes)?;
        set_attributes(
            &file,
            0o440,
            Owner {
                uid: self.directory.metadata()?.uid(),
                gid: group,
            },
        )?;
        self.path(name)
    }

    pub(crate) fn write_protected(&self, name: &str, bytes: &[u8], group: u32) -> io::Result<()> {
        let mut file = self.staging_file(name)?;
        file.write_all(bytes)?;
        nix::unistd::fchown(&file, None, Some(nix::unistd::Gid::from_raw(group)))?;
        file.set_permissions(fs::Permissions::from_mode(0o440))?;
        file.sync_all()?;
        self.directory.sync_all()
    }

    pub(crate) fn filesystem_device(&self) -> io::Result<u64> {
        Ok(self.directory.metadata()?.dev())
    }

    pub(crate) fn sync_staging(&self) -> io::Result<()> {
        self.directory.sync_all()
    }

    pub(crate) fn write_file(
        &self,
        path: &str,
        bytes: &[u8],
        mode: u32,
        owner: Owner,
    ) -> io::Result<()> {
        let (parent, name) = split(Path::new(path))?;
        let dir = open_directory(&self.payload()?, parent)?;
        let fd = openat2(
            &dir,
            name,
            OpenHow::new()
                .flags(OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC)
                .mode(Mode::S_IRUSR | Mode::S_IWUSR)
                .resolve(
                    ResolveFlag::RESOLVE_BENEATH
                        | ResolveFlag::RESOLVE_NO_SYMLINKS
                        | ResolveFlag::RESOLVE_NO_XDEV,
                ),
        )?;
        let mut file = File::from(fd);
        file.write_all(bytes)?;
        set_attributes(&file, mode, owner)?;
        file.sync_all()?;
        dir.sync_all()
    }

    pub(crate) fn remove_copy_input(&self, name: &str) -> io::Result<()> {
        unlinkat(&self.directory, name, UnlinkatFlags::NoRemoveDir)?;
        self.directory.sync_all()
    }

    pub(crate) fn check_docroot(&self, path: &str, owner: Owner) -> io::Result<()> {
        let directory = open_directory(&self.payload()?, Path::new(path))?;
        if owner_of(&directory.metadata()?) != owner {
            return Err(io::Error::other(
                "unexpected application document root owner",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_private_file(&self, name: &str, owner: Owner) -> io::Result<()> {
        let file = File::from(openat2(
            &self.payload()?,
            name,
            OpenHow::new()
                .flags(OFlag::O_PATH | OFlag::O_CLOEXEC)
                .resolve(
                    ResolveFlag::RESOLVE_BENEATH
                        | ResolveFlag::RESOLVE_NO_SYMLINKS
                        | ResolveFlag::RESOLVE_NO_XDEV,
                ),
        )?);
        let metadata = file.metadata()?;
        if !metadata.is_file() || owner_of(&metadata) != owner || metadata.mode() & 0o7777 != 0o600
        {
            return Err(io::Error::other(
                "application configuration is not a private site file",
            ));
        }
        Ok(())
    }

    pub(crate) fn protect_copy_config(&self, name: &str) -> io::Result<File> {
        mkdirat(&self.directory, "copy-config", Mode::S_IRWXU)?;
        let protected = open_directory(&self.directory, Path::new("copy-config"))?;
        let payload = self.payload()?;
        rename_noreplace(&payload, OsStr::new(name), &protected, OsStr::new(name))?;
        protected.sync_all()?;
        payload.sync_all()?;
        self.directory.sync_all()?;
        Ok(protected)
    }

    fn copy_config_directory(&self) -> io::Result<File> {
        match open_directory(&self.directory, Path::new("copy-config")) {
            Ok(protected) => {
                check_directory(&protected, 0o077)?;
                Ok(protected)
            }
            // Older interrupted copies saved the connection file in the payload.
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.payload(),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn publication(&self, target: &Destination) -> io::Result<Publication> {
        Ok(Publication {
            parent: Identity::of(&target.parent.metadata()?),
            payload: Identity::of(&self.payload()?.metadata()?),
            placeholder: target.placeholder,
            replace_installed: target.replace_installed,
            restore: None,
            copy_config: None,
        })
    }

    pub(crate) fn sync_payload(&self, deadline: Instant) -> io::Result<()> {
        sync_tree(&self.payload()?, deadline, 0, true)?;
        self.directory.sync_all()
    }

    pub(crate) fn seal(&self) -> io::Result<()> {
        self.directory
            .set_permissions(fs::Permissions::from_mode(0o700))
    }

    pub(crate) fn sync_update_payload(&self, deadline: Instant) -> io::Result<()> {
        sync_tree(&self.payload()?, deadline, 0, false)?;
        self.directory.sync_all()
    }

    pub(crate) fn publish(
        &self,
        target: &Destination,
        publication: &Publication,
        owner: Owner,
    ) -> io::Result<()> {
        if let Some(previous) = publication.placeholder {
            let current = open_directory(&target.parent, Path::new(&target.name))?;
            if !publication.matches_previous(&current, previous, owner)? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "site document root changed",
                ));
            }
            self.exchange(target)?;
            let displaced = open_directory(&self.directory, Path::new(PAYLOAD))?;
            if !publication.matches_previous(&displaced, previous, owner)? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "site document root changed",
                ));
            }
        } else {
            rename_noreplace(
                &self.directory,
                OsStr::new(PAYLOAD),
                &target.parent,
                OsStr::new(&target.name),
            )?;
        }
        target.parent.sync_all()?;
        self.directory.sync_all()
    }

    pub(crate) fn check_publication(
        target: &Destination,
        publication: &Publication,
    ) -> io::Result<()> {
        if Identity::of(&target.parent.metadata()?) != publication.parent
            || current_entry(&target.parent, &target.name)? != Some(publication.payload)
        {
            return Err(io::Error::other(
                "install destination changed during publication",
            ));
        }
        Ok(())
    }

    pub(crate) fn recover_publication(
        &self,
        fs: &FsRoot,
        site: &SiteDocroot,
        path: &str,
        root: &Path,
        publication: &Publication,
    ) -> io::Result<()> {
        let target = site.open_app_destination(fs, path, root);
        let target = match target {
            Ok(target) if Identity::of(&target.parent.metadata()?) == publication.parent => target,
            _ => {
                let home = site.app_account_home(fs)?;
                let Some(parent) = find_directory(&home, publication.parent, recovery_deadline())?
                else {
                    // The original parent can be unlinked or moved outside
                    // the account. Preserve the old root in that case.
                    if publication.restore.is_some()
                        && current_entry(&self.directory, PAYLOAD)? == publication.restore
                    {
                        self.quarantine_payload(&site.user)?;
                    }
                    tracing::warn!(user = %site.user, domain = %site.domain, "app publication parent is outside the account tree or was removed");
                    return self.directory.sync_all();
                };
                let relative = root.join(path.trim_start_matches('/'));
                Destination {
                    home,
                    parent,
                    name: split(&relative)?.1.to_owned(),
                    placeholder: None,
                    replace_installed: false,
                    copy_directory: None,
                }
            }
        };
        self.unpublish(&target, publication, &site.user)
    }

    // Record the actual displaced inode before undoing an exchange. A tenant
    // may have replaced the destination between preflight and publication.
    pub(crate) fn prepare_rollback(&self, publication: &mut Publication) -> io::Result<bool> {
        if publication.placeholder.is_none() || publication.restore.is_some() {
            return Ok(false);
        }
        let Some(saved) = current_entry(&self.directory, PAYLOAD)? else {
            return Err(io::Error::other("displaced document root is missing"));
        };
        if saved == publication.payload {
            return Ok(false);
        }
        publication.restore = Some(saved);
        Ok(true)
    }

    pub(crate) fn unpublish(
        &self,
        target: &Destination,
        publication: &Publication,
        user: &str,
    ) -> io::Result<()> {
        let saved = current_entry(&self.directory, PAYLOAD)?;
        if saved == Some(publication.payload) {
            target.parent.sync_all()?;
            return self.directory.sync_all();
        }
        if let Some(restore) = publication.restore {
            if saved == Some(restore) {
                if target.parent.metadata()?.nlink() == 0 {
                    return self.quarantine_payload(user);
                }
                self.restore_displaced(target)?;
            }
            target.parent.sync_all()?;
            self.directory.sync_all()?;
            if current_entry(&self.directory, PAYLOAD)? != Some(publication.payload) {
                self.retain_payload()?;
                self.reclaim_payload(target, publication)?;
            }
            return Ok(());
        }
        self.reclaim_payload(target, publication)
    }

    fn reclaim_payload(&self, target: &Destination, publication: &Publication) -> io::Result<()> {
        let moved_parent;
        let moved_name;
        let (parent, name) = if current_entry(&target.parent, &target.name)?
            == Some(publication.payload)
        {
            (&target.parent, target.name.as_os_str())
        } else {
            let deadline = recovery_deadline();
            let Some(moved) = find_directory(&target.home, publication.payload, deadline)? else {
                return Ok(());
            };
            // The descriptor pins the moved inode. Recheck its entry under the
            // pinned parent before renaming, and verify what the rename took.
            let link = fs::read_link(directory_path(&moved))?;
            let Some(name) = link.file_name() else {
                return Ok(());
            };
            moved_name = name.to_owned();
            moved_parent = open_directory(&moved, Path::new(".."))?;
            if current_entry(&moved_parent, &moved_name)? != Some(publication.payload) {
                return Ok(());
            }
            (&moved_parent, moved_name.as_os_str())
        };
        rename_noreplace(parent, name, &self.directory, OsStr::new(PAYLOAD))?;
        if current_entry(&self.directory, PAYLOAD)? != Some(publication.payload) {
            // Preserve an entry swapped by the tenant between check and rename.
            rename_noreplace(&self.directory, OsStr::new(PAYLOAD), parent, name)?;
            return Err(io::Error::other("application changed during rollback"));
        }
        parent.sync_all()?;
        self.directory.sync_all()
    }

    fn restore_displaced(&self, target: &Destination) -> io::Result<()> {
        for _ in 0..8 {
            match rename_noreplace(
                &self.directory,
                OsStr::new(PAYLOAD),
                &target.parent,
                OsStr::new(&target.name),
            ) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
            match self.exchange(target) {
                Ok(()) => return Ok(()),
                // The destination disappeared between the two renames.
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other(
            "document root kept moving during rollback",
        ))
    }

    fn exchange(&self, target: &Destination) -> io::Result<()> {
        rename_with_flags(
            &self.directory,
            OsStr::new(PAYLOAD),
            &target.parent,
            OsStr::new(&target.name),
            nix::libc::RENAME_EXCHANGE,
        )
    }

    fn retain_payload(&self) -> io::Result<()> {
        if current_entry(&self.directory, PAYLOAD)?.is_none() {
            // A prior rename can have succeeded before the directory sync.
            match open_directory(&self.staging, Path::new(RETAINED)) {
                Ok(retained) => {
                    check_directory(&retained, 0o077)?;
                    retained.sync_all()?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
            return self.directory.sync_all();
        }
        match mkdirat(&self.staging, RETAINED, Mode::S_IRWXU) {
            Ok(()) | Err(nix::errno::Errno::EEXIST) => (),
            Err(error) => return Err(error.into()),
        }
        let retained = open_directory(&self.staging, Path::new(RETAINED))?;
        check_directory(&retained, 0o077)?;
        self.staging.sync_all()?;
        rename_noreplace(
            &self.directory,
            OsStr::new(PAYLOAD),
            &retained,
            OsStr::new(&self.id),
        )?;
        retained.sync_all()?;
        self.directory.sync_all()?;
        tracing::warn!(path = %Path::new(STAGING).join(RETAINED).join(&self.id).display(), "retained tenant files from quick app publication");
        Ok(())
    }

    fn quarantine_payload(&self, user: &str) -> io::Result<()> {
        let quarantine = self.account_quarantine(user, true)?;
        rename_noreplace(
            &self.directory,
            OsStr::new(PAYLOAD),
            &quarantine,
            OsStr::new(&self.id),
        )?;
        quarantine.sync_all()?;
        self.directory.sync_all()
    }

    fn restore_from_quarantine(&self, user: &str, publication: &Publication) -> io::Result<()> {
        let quarantine = match self.account_quarantine(user, false) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if let Some(saved) = current_entry(&quarantine, &self.id)? {
            if Some(saved) != publication.restore.or(publication.placeholder) {
                return Err(io::Error::other("unexpected quarantined document root"));
            }
            rename_noreplace(
                &quarantine,
                OsStr::new(&self.id),
                &self.directory,
                OsStr::new(PAYLOAD),
            )?;
        }
        quarantine.sync_all()?;
        self.directory.sync_all()
    }

    fn account_quarantine(&self, user: &str, create: bool) -> io::Result<File> {
        let mut dir = self.staging.try_clone()?;
        for name in [RETAINED, user] {
            if create {
                match mkdirat(&dir, name, Mode::S_IRWXU) {
                    Ok(()) | Err(nix::errno::Errno::EEXIST) => dir.sync_all()?,
                    Err(error) => return Err(error.into()),
                }
            }
            dir = open_directory(&dir, Path::new(name))?;
            check_directory(&dir, 0o077)?;
        }
        Ok(dir)
    }

    pub(crate) fn discard(
        &self,
        deadline: Instant,
        committed_user: Option<&str>,
    ) -> io::Result<()> {
        // A committed exchange leaves the old tenant tree under PAYLOAD.
        // An open descriptor can still write into it after publication.
        if let Some(user) = committed_user
            && current_entry(&self.directory, PAYLOAD)?.is_some()
        {
            self.quarantine_payload(user)?;
        }
        let device = self.directory.metadata()?.dev();
        if !remove_account_tree_batch(&self.directory, device, deadline, 200_000)? {
            return Err(io::Error::other(
                "application staging cleanup exceeded its entry limit",
            ));
        }
        unlinkat(&self.staging, self.id.as_str(), UnlinkatFlags::RemoveDir)?;
        self.staging.sync_all()
    }
}

impl Publication {
    pub(crate) fn with_copy_config(mut self, tree: crate::config_txn::AppTree) -> Self {
        self.copy_config = Some(tree);
        self.replace_installed = false;
        self
    }

    pub(crate) fn replaces_installed(&self) -> bool {
        self.replace_installed
    }

    fn matches_previous(
        &self,
        directory: &File,
        previous: Identity,
        owner: Owner,
    ) -> io::Result<bool> {
        let metadata = directory.metadata()?;
        if Identity::of(&metadata) != previous {
            return Ok(false);
        }
        if self.replace_installed {
            Ok(owner_of(&metadata) == owner)
        } else {
            is_placeholder(directory, owner)
        }
    }
}

#[derive(serde::Serialize)]
pub(crate) struct RetainedTree {
    id: String,
    size_bytes: Option<u64>,
}

pub(crate) struct RetainedTrees(File);

impl RetainedTrees {
    pub(crate) fn open(fs: &FsRoot, user: &str) -> io::Result<Option<Self>> {
        let open = || -> io::Result<Self> {
            let staging = fs.trusted_directory(Path::new(STAGING))?;
            let retained = open_directory(&staging, Path::new(RETAINED))?;
            check_directory(&retained, 0o077)?;
            let account = open_directory(&retained, Path::new(user))?;
            check_directory(&account, 0o077)?;
            Ok(Self(account))
        };
        match open() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            result => result.map(Some),
        }
    }

    fn tree(&self, id: &str, owner: Owner) -> io::Result<Option<File>> {
        let directory = match open_directory(&self.0, Path::new(id)) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok((owner_of(&directory.metadata()?) == owner).then_some(directory))
    }

    pub(crate) fn list(
        &self,
        owner: Owner,
        pending: Option<&str>,
        deadline: Instant,
    ) -> io::Result<Vec<RetainedTree>> {
        let mut trees = Vec::new();
        // Return a bounded page. Deleting entries makes room for older trees.
        for entry in fs::read_dir(directory_path(&self.0))? {
            let name = entry?.file_name();
            let Some(id) = name
                .to_str()
                .filter(|id| crate::database::valid_operation_lock(id) && Some(*id) != pending)
            else {
                continue;
            };
            if let Some(directory) = self.tree(id, owner)? {
                trees.push(RetainedTree {
                    id: id.to_owned(),
                    size_bytes: allocated_tree(
                        &directory,
                        owner.uid,
                        deadline,
                        0,
                        &mut HashSet::new(),
                    )
                    .ok(),
                });
            }
            if trees.len() == 256 {
                break;
            }
        }
        trees.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        Ok(trees)
    }

    pub(crate) fn delete(&self, id: &str, owner: Owner, deadline: Instant) -> io::Result<()> {
        if let Some(directory) = self.tree(id, owner)? {
            let device = directory.metadata()?.dev();
            while !remove_account_tree_batch(&directory, device, deadline, 200_000)? {}
            unlinkat(&self.0, id, UnlinkatFlags::RemoveDir)?;
        }
        self.0.sync_all()
    }
}

fn allocated_tree(
    file: &File,
    uid: u32,
    deadline: Instant,
    depth: usize,
    counted: &mut HashSet<u64>,
) -> io::Result<u64> {
    super::check_home_deadline(deadline)?;
    let meta = file.metadata()?;
    let mut bytes = if meta.uid() == uid
        && (meta.is_dir() || meta.nlink() <= 1 || counted.insert(meta.ino()))
    {
        meta.blocks().saturating_mul(512)
    } else {
        0
    };
    if meta.is_dir() {
        if depth == 128 {
            return Err(io::Error::other("retained directory is too deeply nested"));
        }
        for entry in fs::read_dir(directory_path(file))? {
            super::check_home_deadline(deadline)?;
            let child = File::from(openat2(
                file,
                entry?.file_name().as_os_str(),
                OpenHow::new()
                    .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
                    .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_NO_XDEV),
            )?);
            bytes =
                bytes.saturating_add(allocated_tree(&child, uid, deadline, depth + 1, counted)?);
        }
    }
    Ok(bytes)
}

fn current_entry(parent: &File, name: impl AsRef<OsStr>) -> io::Result<Option<Identity>> {
    match fs::symlink_metadata(directory_path(parent).join(Path::new(name.as_ref()))) {
        Ok(metadata) => Ok(Some(Identity::of(&metadata))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn split(path: &Path) -> io::Result<(&Path, &OsStr)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing application path name"))?;
    Ok((path.parent().unwrap_or(Path::new("")), name))
}

pub(crate) fn open_directory(directory: &File, path: &Path) -> io::Result<File> {
    let relative = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    Ok(open_same_mount(directory, relative.as_os_str())?.into())
}

pub(crate) fn publish_wordpress_login_plugin(
    fs: &FsRoot,
    app: &File,
    owner: Owner,
    bytes: &str,
) -> io::Result<()> {
    let directory = open_directory(app, Path::new("wp-content/mu-plugins"))?;
    publish_wordpress_file(fs, &directory, owner, WORDPRESS_LOGIN_PLUGIN, bytes, 0o644)
}

pub(crate) fn publish_wordpress_file(
    fs: &FsRoot,
    directory: &File,
    owner: Owner,
    filename: &str,
    bytes: &str,
    mode: u32,
) -> io::Result<()> {
    if owner_of(&directory.metadata()?) != owner {
        return Err(io::Error::other(
            "unexpected WordPress plugin directory owner",
        ));
    }
    if current_entry(directory, filename)?.is_some() {
        if read_app_metadata(directory, Path::new(filename), owner, bytes.len() as u64)? == bytes {
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "unexpected WordPress drop-in or plugin",
        ));
    }

    // Use the same protected filesystem staging as app installation. The
    // final rename publishes the exact inode and refuses to replace a site file.
    let staging = fs.durable_protected_directory(Path::new(STAGING))?;
    let temporary = tempfile::Builder::new()
        .prefix("wordpress-file-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(directory_path(&staging))?;
    let staged = File::open(temporary.path())?;
    let name = OsStr::new(filename);
    let mut file = File::create_new(directory_path(&staged).join(name))?;
    file.write_all(bytes.as_bytes())?;
    set_attributes(&file, mode, owner)?;
    file.sync_all()?;
    let identity = Identity::of(&file.metadata()?);
    rename_noreplace(&staged, name, directory, name)?;
    let verified = directory.sync_all().and_then(|()| {
        if current_entry(directory, name)? == Some(identity) {
            Ok(())
        } else {
            Err(io::Error::other(
                "WordPress drop-in or plugin changed during publication",
            ))
        }
    });
    if let Err(error) = verified {
        if current_entry(directory, name)? == Some(identity) {
            unlinkat(directory, name, UnlinkatFlags::NoRemoveDir)?;
            directory.sync_all()?;
        }
        return Err(error);
    }
    Ok(())
}

pub(crate) fn remove_wordpress_login_plugin(
    app: &File,
    owner: Owner,
    bytes: &str,
) -> io::Result<()> {
    let directory = match open_directory(app, Path::new("wp-content/mu-plugins")) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    remove_wordpress_file(&directory, owner, WORDPRESS_LOGIN_PLUGIN, bytes)
}

pub(crate) fn remove_wordpress_file(
    directory: &File,
    owner: Owner,
    name: &str,
    bytes: &str,
) -> io::Result<()> {
    let Some(identity) = current_entry(directory, name)? else {
        return Ok(());
    };
    // Never remove a tenant's replacement for the managed file.
    if read_app_metadata(directory, Path::new(name), owner, bytes.len() as u64)
        .is_ok_and(|contents| contents == bytes)
        && current_entry(directory, name)? == Some(identity)
    {
        unlinkat(directory, name, UnlinkatFlags::NoRemoveDir)?;
        directory.sync_all()?;
    }
    Ok(())
}

pub(crate) fn remove_wordpress_cache_file(
    fs: &FsRoot,
    directory: &File,
    owner: Owner,
    name: &str,
    bytes: &str,
) -> io::Result<()> {
    remove_wordpress_cache_file_with_sync(fs, directory, owner, name, bytes, |from, to| {
        to.sync_all()?;
        from.sync_all()
    })
}

fn remove_wordpress_cache_file_with_sync(
    fs: &FsRoot,
    directory: &File,
    owner: Owner,
    name: &str,
    bytes: &str,
    sync: impl FnOnce(&File, &File) -> io::Result<()>,
) -> io::Result<()> {
    let identity = current_entry(directory, name)?;
    if identity.is_none()
        || read_app_metadata(directory, Path::new(name), owner, bytes.len() as u64)? != bytes
    {
        return Err(io::Error::other("WordPress cache changed before removal"));
    }
    let staging = fs.durable_protected_directory(Path::new(STAGING))?;
    let temporary = tempfile::Builder::new()
        .prefix("wordpress-cache-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(directory_path(&staging))?;
    let backup = File::open(temporary.path())?;
    staging.sync_all()?;
    if current_entry(directory, name)? != identity {
        return Err(io::Error::other("WordPress cache changed before removal"));
    }
    let name = OsStr::new(name);
    rename_noreplace(directory, name, &backup, name)?;
    let committed = (|| {
        if current_entry(&backup, name)? != identity
            || read_app_metadata(&backup, Path::new(name), owner, bytes.len() as u64)? != bytes
        {
            return Err(io::Error::other("WordPress cache changed during removal"));
        }
        sync(directory, &backup)
    })();
    if let Err(error) = committed {
        if let Err(restore) = rename_noreplace(&backup, name, directory, name) {
            // A new tenant entry may occupy the destination. Keep the moved
            // file in protected storage instead of replacing that entry.
            let _ = temporary.keep();
            return Err(io::Error::other(format!(
                "WordPress cache rollback failed: {restore}"
            )));
        }
        directory.sync_all()?;
        backup.sync_all()?;
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn failed_wordpress_cache_removal_sync_restores_the_live_inode() {
    let temp = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(temp.path()).unwrap();
    fs::create_dir(temp.path().join("home")).unwrap();
    let content = temp.path().join("wp-content");
    fs::create_dir(&content).unwrap();
    let directory = File::open(&content).unwrap();
    let owner = owner_of(&directory.metadata().unwrap());
    let name = "object-cache.php";
    let bytes = "<?php // verified cache";
    publish_wordpress_file(&fs, &directory, owner, name, bytes, 0o600).unwrap();
    let identity = current_entry(&directory, name).unwrap();
    let error = remove_wordpress_cache_file_with_sync(
        &fs,
        &directory,
        owner,
        name,
        bytes,
        |live, backup| {
            assert!(current_entry(live, name).unwrap().is_none());
            assert!(current_entry(backup, name).unwrap() == identity);
            Err(io::Error::other("injected directory sync error"))
        },
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "injected directory sync error");
    assert!(current_entry(&directory, name).unwrap() == identity);
    assert_eq!(fs::read_to_string(content.join(name)).unwrap(), bytes);
}

pub(crate) fn read_app_metadata(
    directory: &File,
    path: &Path,
    owner: Owner,
    limit: u64,
) -> io::Result<String> {
    // Inspect the pinned inode before opening it for reads. An app may put
    // symlinks, FIFOs, or devices where its version file usually lives.
    let how = OpenHow::new()
        .flags(OFlag::O_PATH | OFlag::O_CLOEXEC)
        .resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_XDEV,
        );
    let file = File::from(openat2(directory, path, how)?);
    let meta = file.metadata()?;
    if !meta.is_file() || owner_of(&meta) != owner || meta.nlink() != 1 || meta.len() > limit {
        return Err(io::Error::other("invalid installed app version file"));
    }
    let mut contents = String::new();
    File::open(directory_path(&file))?
        .take(limit + 1)
        .read_to_string(&mut contents)?;
    if contents.len() as u64 > limit {
        return Err(io::Error::other("installed app version file is too large"));
    }
    Ok(contents)
}

pub(crate) fn read_app_header(directory: &File, name: &OsStr, owner: Owner) -> io::Result<Vec<u8>> {
    let file = open_update_entry(directory, name)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing extension header file"))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || owner_of(&metadata) != owner || metadata.nlink() != 1 {
        return Err(io::Error::other("invalid extension header file"));
    }
    let mut header = Vec::new();
    File::open(directory_path(&file))?
        .take(8192)
        .read_to_end(&mut header)?;
    Ok(header)
}

fn recovery_deadline() -> Instant {
    Instant::now() + std::time::Duration::from_secs(10)
}

// Extractors use a separate UID. Seal the workspace before giving the
// resulting inodes to a tenant, then make the tree durable before publication.
pub(crate) fn prepare_update_tree(
    workspace: &Workspace,
    tree: &File,
    owner: Owner,
    deadline: Instant,
) -> io::Result<()> {
    workspace
        .directory
        .set_permissions(fs::Permissions::from_mode(0o700))?;
    fn prepare(dir: &File, owner: Owner, deadline: Instant, depth: usize) -> io::Result<()> {
        super::check_home_deadline(deadline)?;
        if depth == 128 {
            return Err(io::Error::other(
                "WordPress package directory is too deeply nested",
            ));
        }
        for entry in fs::read_dir(directory_path(dir))? {
            super::check_home_deadline(deadline)?;
            let name = entry?.file_name();
            let file = open_update_entry(dir, &name)?
                .ok_or_else(|| io::Error::other("WordPress package entry disappeared"))?;
            if file.metadata()?.is_dir() {
                prepare(
                    &File::open(directory_path(&file))?,
                    owner,
                    deadline,
                    depth + 1,
                )?;
            } else {
                let file = File::open(directory_path(&file))?;
                if file.metadata()?.nlink() != 1 {
                    return Err(io::Error::other("WordPress package contains a hard link"));
                }
                set_attributes(&file, 0o644, owner)?;
                file.sync_all()?;
            }
        }
        set_attributes(dir, 0o755, owner)?;
        dir.sync_all()
    }
    prepare(tree, owner, deadline, 0)?;
    workspace.payload()?.sync_all()?;
    workspace.directory.sync_all()
}

pub(crate) fn open_update_entry(dir: &File, name: &OsStr) -> io::Result<Option<File>> {
    match openat2(
        dir,
        name,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_NO_XDEV),
    ) {
        Ok(fd) => {
            let file = File::from(fd);
            let kind = file.metadata()?.file_type();
            if !kind.is_file() && !kind.is_dir() {
                return Err(io::Error::other("unexpected WordPress update entry type"));
            }
            Ok(Some(file))
        }
        Err(nix::errno::Errno::ENOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn move_update_entry(
    from: &File,
    to: &File,
    name: &OsStr,
    exchange: bool,
) -> io::Result<()> {
    if exchange {
        rename_with_flags(from, name, to, name, nix::libc::RENAME_EXCHANGE)?;
    } else {
        rename_noreplace(from, name, to, name)?;
    }
    from.sync_all()?;
    to.sync_all()
}

fn sync_tree(dir: &File, deadline: Instant, depth: usize, allow_symlinks: bool) -> io::Result<()> {
    super::check_home_deadline(deadline)?;
    if depth == 128 {
        return Err(io::Error::other(
            "staged application directory is too deeply nested",
        ));
    }
    for entry in fs::read_dir(directory_path(dir))? {
        super::check_home_deadline(deadline)?;
        let name = entry?.file_name();
        let file = File::from(openat2(
            dir,
            name.as_os_str(),
            OpenHow::new()
                .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
                .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_NO_XDEV),
        )?);
        let kind = file.metadata()?.file_type();
        if kind.is_dir() {
            sync_tree(&file, deadline, depth + 1, allow_symlinks)?;
        } else if kind.is_file() {
            File::open(directory_path(&file))?.sync_all()?;
        } else if !allow_symlinks || !kind.is_symlink() {
            return Err(io::Error::other("unsupported staged application file type"));
        }
    }
    // The directory also makes symlink entries durable without following them.
    File::open(directory_path(dir))?.sync_all()
}

fn find_directory(dir: &File, identity: Identity, deadline: Instant) -> io::Result<Option<File>> {
    fn search(
        dir: &File,
        identity: Identity,
        deadline: Instant,
        depth: usize,
    ) -> io::Result<Option<File>> {
        super::check_home_deadline(deadline)?;
        if Identity::of(&dir.metadata()?) == identity {
            return Ok(Some(dir.try_clone()?));
        }
        if depth == 128 {
            return Ok(None);
        }
        for entry in fs::read_dir(directory_path(dir))? {
            super::check_home_deadline(deadline)?;
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let child = match open_same_mount(dir, &entry.file_name()) {
                Ok(fd) => File::from(fd),
                Err(
                    nix::errno::Errno::ENOENT
                    | nix::errno::Errno::ENOTDIR
                    | nix::errno::Errno::ELOOP
                    | nix::errno::Errno::EXDEV,
                ) => continue,
                Err(error) => return Err(error.into()),
            };
            if let Some(found) = search(&child, identity, deadline, depth + 1)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }
    search(dir, identity, deadline, 0)
}

fn is_placeholder(directory: &File, owner: Owner) -> io::Result<bool> {
    if owner_of(&directory.metadata()?) != owner {
        return Ok(false);
    }
    let mut entries = fs::read_dir(directory_path(directory))?;
    let Some(first) = entries.next().transpose()? else {
        return Ok(true);
    };
    if first.file_name() != "index.html" || entries.next().is_some() {
        return Ok(false);
    }
    let entry = match openat2(
        directory,
        "index.html",
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(
                ResolveFlag::RESOLVE_BENEATH
                    | ResolveFlag::RESOLVE_NO_SYMLINKS
                    | ResolveFlag::RESOLVE_NO_XDEV,
            ),
    ) {
        Ok(fd) => File::from(fd),
        Err(nix::errno::Errno::ENOENT | nix::errno::Errno::ELOOP) => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if !entry.metadata()?.is_file() {
        return Ok(false);
    }
    let file = File::open(directory_path(&entry))?;
    let mut bytes = Vec::new();
    file.take(PLACEHOLDER.len() as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes == PLACEHOLDER)
}
