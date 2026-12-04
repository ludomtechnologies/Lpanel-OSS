use std::{
    ffi::{CString, OsStr, OsString},
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
};

use lpanel_proto::validate;
use nix::{
    errno::Errno,
    libc,
    sys::stat::{Mode, mkdirat},
};
use serde::{Deserialize, Serialize};

use super::{
    FsRoot, Owner, check_directory, directory_path, open_same_mount, owner_of, set_attributes,
};

const STAGING: &str = "/home/.lpanel-site-staging";
pub(super) const PLACEHOLDER: &[u8] = b"<!doctype html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n<title>New website</title>\n<h1>Your website is ready</h1>\n</html>\n";

#[cfg(test)]
pub(super) type SitePublicationHook = Box<dyn FnOnce() -> io::Result<()> + Send>;

#[cfg(test)]
impl FsRoot {
    pub(crate) fn before_site_publication_sync(
        &self,
        hook: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) {
        *self.site_publication.lock().unwrap() = Some(Box::new(hook));
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SiteDocroot {
    pub(crate) user: String,
    pub(crate) domain: String,
    pub(crate) owner: Owner,
    pub(crate) web_gid: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SitePublication {
    device: u64,
    inode: u64,
}

impl SitePublication {
    fn at(parent: &File, name: &OsStr, owner: Owner) -> io::Result<Option<Self>> {
        let metadata = File::from(open_same_mount(parent, name)?).metadata()?;
        if owner_of(&metadata) != owner {
            return Ok(None);
        }
        Ok(Some(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }))
    }
}

impl SiteDocroot {
    pub(crate) fn validate(&self) -> io::Result<()> {
        if validate::account_name(&self.user).is_err()
            || !validate::normalize_domain(&self.domain).is_ok_and(|domain| domain == self.domain)
            || self.owner.uid < 1000
            || self.owner.gid < 1000
            || self.web_gid == 0
        {
            return Err(io::Error::other(
                "invalid site docroot in transaction journal",
            ));
        }
        Ok(())
    }

    pub(crate) fn exists(&self, fs: &FsRoot) -> io::Result<bool> {
        let web = self.open_web(fs, true)?;
        let site = match open_same_mount(&web, OsStr::new(&self.domain)) {
            Ok(fd) => File::from(fd),
            Err(Errno::ENOENT) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let docroot = File::from(open_same_mount(&site, OsStr::new("public_html"))?);
        for dir in [&site, &docroot] {
            if owner_of(&dir.metadata()?) != self.owner {
                return Err(io::Error::other(
                    "unexpected ownership of existing site directories",
                ));
            }
        }
        Ok(true)
    }

    pub(super) fn open_web(&self, fs: &FsRoot, check_layout: bool) -> io::Result<File> {
        let parent = fs.trusted_directory(Path::new("/home"))?;
        let home = File::from(open_same_mount(&parent, OsStr::new(&self.user))?);
        let web = File::from(open_same_mount(&home, OsStr::new("web"))?);
        let meta = web.metadata()?;
        if owner_of(&home.metadata()?) != self.owner
            || meta.uid() != self.owner.uid
            || check_layout && (meta.gid() != self.web_gid || meta.mode() & 0o7777 != 0o750)
        {
            return Err(io::Error::other(
                "unexpected account home or web directory ownership or permissions",
            ));
        }
        Ok(web)
    }

    pub(crate) fn stage(&self, fs: &FsRoot, journal: &Path) -> io::Result<()> {
        let staging = fs.private_directory(Path::new(STAGING))?;
        let name = staging_name(journal)?;
        mkdirat(&staging, name, Mode::S_IRWXU)?;
        let site = File::from(open_same_mount(&staging, name)?);
        mkdirat(&site, "public_html", Mode::S_IRWXU)?;
        let docroot = File::from(open_same_mount(&site, OsStr::new("public_html"))?);
        let mut index = File::options()
            .write(true)
            .create_new(true)
            .open(directory_path(&docroot).join("index.html"))?;
        index.write_all(PLACEHOLDER)?;
        set_attributes(&index, 0o644, self.owner)?;
        index.sync_all()?;
        // The nginx worker uses the www-data group to traverse the account's web directory.
        set_attributes(&docroot, 0o755, self.owner)?;
        docroot.sync_all()?;
        set_attributes(&site, 0o755, self.owner)?;
        site.sync_all()?;
        staging.sync_all()
    }

    pub(crate) fn publish(&self, fs: &FsRoot, journal: &Path) -> io::Result<()> {
        let staging = open_staging(fs)?;
        let web = self.open_web(fs, true)?;
        rename_noreplace(
            &staging,
            staging_name(journal)?,
            &web,
            OsStr::new(&self.domain),
        )?;
        #[cfg(test)]
        {
            let hook = fs.site_publication.lock().unwrap().take();
            if let Some(hook) = hook {
                hook()?;
            }
        }
        web.sync_all()?;
        staging.sync_all()
    }

    pub(crate) fn publication(&self, fs: &FsRoot, journal: &Path) -> io::Result<SitePublication> {
        SitePublication::at(&open_staging(fs)?, staging_name(journal)?, self.owner)?
            .ok_or_else(|| io::Error::other("unexpected staged docroot owner"))
    }

    pub(crate) fn unpublish(
        &self,
        fs: &FsRoot,
        journal: &Path,
        publication: SitePublication,
    ) -> io::Result<()> {
        let staging = open_staging(fs)?;
        let mut held = OsString::from(staging_name(journal)?);
        held.push(".rollback");
        // The account can change the web directory's mode or group at any time.
        // The recorded publication identity determines what rollback can move.
        let web = match self.open_web(fs, false) {
            Ok(web) => Some(web),
            Err(error) if unavailable_rollback_path(&error) => None,
            Err(error) => return Err(error),
        };
        let domain = OsStr::new(&self.domain);
        let held_path = directory_path(&staging).join(&held);
        if let Some(web) = &web
            && !entry_exists(&held_path)?
        {
            match SitePublication::at(web, domain, self.owner) {
                Ok(Some(id)) if id == publication => {
                    // Keep the tree private until it can be inspected for files
                    // written by the account after publication.
                    match rename_noreplace(web, domain, &staging, &held) {
                        Ok(()) => (),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                        Err(error) => return Err(error),
                    }
                }
                Ok(_) => (),
                Err(error) if unavailable_rollback_path(&error) => (),
                Err(error) => return Err(error),
            }
        }
        match SitePublication::at(&staging, &held, self.owner) {
            Ok(Some(id)) if id == publication => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            result => {
                if let Err(error) = result
                    && !unavailable_rollback_path(&error)
                {
                    return Err(error);
                }
                // A tenant can replace the source between the identity check
                // and rename. Return the entry if the name is still free.
                // Otherwise preserve it outside the rollback slot.
                if !web
                    .as_ref()
                    .is_some_and(|web| rename_noreplace(&staging, &held, web, domain).is_ok())
                {
                    let mut quarantine = OsString::from(staging_name(journal)?);
                    quarantine.push(".quarantine");
                    let mut destination = quarantine.clone();
                    for suffix in 1u64.. {
                        match rename_noreplace(&staging, &held, &staging, &destination) {
                            Ok(()) => break,
                            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                                destination = quarantine.clone();
                                destination.push(format!("-{suffix}"));
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    tracing::warn!(
                        user = %self.user, domain = %self.domain,
                        retained = %Path::new(STAGING).join(destination).display(),
                        "quarantined a displaced site entry during configuration rollback"
                    );
                }
            }
        }
        if let Some(web) = web {
            if web.metadata()?.mode() & 0o7777 != 0o750 {
                web.set_permissions(fs::Permissions::from_mode(0o750))?;
            }
            web.sync_all()?;
        }
        staging.sync_all()
    }

    pub(crate) fn discard(fs: &FsRoot, journal: &Path) -> io::Result<()> {
        let staging = match open_staging(fs) {
            Ok(staging) => staging,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        // Only this transaction's private staging tree can be removed. Once a
        // tree is published, its contents belong to the account.
        let source = directory_path(&staging).join(staging_name(journal)?);
        match fs::remove_dir_all(source) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        staging.sync_all()
    }
}

fn entry_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn unavailable_rollback_path(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EXDEV)
    )
}

pub(super) fn rename_noreplace(
    from: &File,
    name: &OsStr,
    to: &File,
    target: &OsStr,
) -> io::Result<()> {
    rename_with_flags(from, name, to, target, libc::RENAME_NOREPLACE)
}

pub(super) fn rename_with_flags(
    from: &File,
    name: &OsStr,
    to: &File,
    target: &OsStr,
    flags: libc::c_uint,
) -> io::Result<()> {
    let name = CString::new(name.as_encoded_bytes())?;
    let target = CString::new(target.as_encoded_bytes())?;
    // Use the Linux syscall directly for the musl build. The strings and directory FDs
    // remain valid across the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from.as_raw_fd(),
            name.as_ptr(),
            to.as_raw_fd(),
            target.as_ptr(),
            flags,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn open_staging(fs: &FsRoot) -> io::Result<File> {
    let staging = fs.trusted_directory(Path::new(STAGING))?;
    check_directory(&staging, 0o077)?;
    Ok(staging)
}

fn staging_name(journal: &Path) -> io::Result<&OsStr> {
    journal
        .file_name()
        .ok_or_else(|| io::Error::other("site transaction has no journal name"))
}
