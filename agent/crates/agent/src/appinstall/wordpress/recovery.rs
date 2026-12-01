use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

use lpanel_proto::{ResponseError, validate};
use serde::{Deserialize, Serialize};

use super::{Installed, fs_error, update_conflict};
use crate::{
    config_txn::WordPressTree,
    database::valid_operation_lock,
    fs_root::{
        FsRoot, SiteDocroot,
        appinstall::{Identity, Workspace, app_root, open_directory},
    },
    site::agent_owner,
};

const DIRECTORY: &str = "/var/lib/lpanel-agent/wordpress-updates";
const RECORD_LIMIT: u64 = 128 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::appinstall) struct UpdateRecord {
    pub home: String,
    pub domain: String,
    pub path: String,
    pub install: String,
    root: Identity,
    content: Identity,
    pub needs_repair: bool,
    pub(super) publication: Option<Publication>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Publication {
    pub stage: String,
    pub core: bool,
    pub tree: WordPressTree,
}

impl UpdateRecord {
    pub fn new(
        fs: &FsRoot,
        app: &Installed,
        site: &SiteDocroot,
        workspace: &Workspace,
    ) -> Result<Self, ResponseError> {
        let (root, content) = directories(fs, app, site)?;
        Ok(Self {
            home: workspace.id().to_owned(),
            domain: app.domain.clone(),
            path: app.path.clone(),
            install: app.id.clone(),
            root: identity(&root)?,
            content: identity(&content)?,
            needs_repair: false,
            publication: None,
        })
    }

    pub fn directory(
        &self,
        fs: &FsRoot,
        app: &Installed,
        site: &SiteDocroot,
        core: bool,
    ) -> Result<File, ResponseError> {
        let (root, content) = directories(fs, app, site)?;
        if app.id != self.install
            || identity(&root)? != self.root
            || identity(&content)? != self.content
        {
            return Err(update_conflict("WordPress update directories changed"));
        }
        if core {
            Ok(root)
        } else {
            open_directory(&content, Path::new("plugins")).map_err(fs_error)
        }
    }

    pub fn store(&self, fs: &FsRoot, user: &str) -> Result<(), ResponseError> {
        fs.durable_private_directory(Path::new(DIRECTORY))
            .map_err(fs_error)?;
        self.write(fs, &record(user))
    }

    pub fn park(&self, fs: &FsRoot, user: &str) -> Result<(), ResponseError> {
        // A removed install can no longer be reopened. Keep any displaced
        // files with their repair record and release the account's update slot.
        self.write(
            fs,
            &Path::new(DIRECTORY).join(format!("repair-{}.json", self.install)),
        )?;
        fs.remove_file(&record(user)).map_err(fs_error)
    }

    fn write(&self, fs: &FsRoot, path: &Path) -> Result<(), ResponseError> {
        let data = serde_json::to_vec(self).map_err(|error| fs_error(error.into()))?;
        if data.len() as u64 > RECORD_LIMIT {
            return Err(invalid_record());
        }
        fs.write_atomic(path, &data, 0o600, agent_owner())
            .map_err(fs_error)
    }

    pub fn load(fs: &FsRoot, user: &str) -> Result<Option<Self>, ResponseError> {
        let file = match fs.open_trusted_file(&record(user), 0o077) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(fs_error(error)),
        };
        let mut bytes = Vec::new();
        file.take(RECORD_LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(fs_error)?;
        if bytes.len() as u64 > RECORD_LIMIT {
            return Err(invalid_record());
        }
        let record: Self = serde_json::from_slice(&bytes).map_err(|_| invalid_record())?;
        if !valid_operation_lock(&record.home)
            || !valid_operation_lock(&record.install)
            || validate::normalize_domain(&record.domain).as_deref().ok() != Some(&record.domain)
            || validate::appinstall_path(&record.path).is_err()
        {
            return Err(invalid_record());
        }
        if let Some(publication) = &record.publication {
            if !valid_operation_lock(&publication.stage) {
                return Err(invalid_record());
            }
            publication.tree.validate().map_err(fs_error)?;
        }
        Ok(Some(record))
    }
}

impl Publication {
    pub fn staging_tree(&self, workspace: &Workspace) -> Result<File, ResponseError> {
        let payload = workspace.payload().map_err(fs_error)?;
        if self.core {
            open_directory(&payload, Path::new("wordpress")).map_err(fs_error)
        } else {
            Ok(payload)
        }
    }
}

pub(super) fn record(user: &str) -> PathBuf {
    Path::new(DIRECTORY).join(format!("{user}.json"))
}

pub(super) fn pending_accounts(fs: &FsRoot) -> Result<Vec<String>, ResponseError> {
    let names = match fs.protected_names(Path::new(DIRECTORY)) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(fs_error(error)),
    };
    Ok(names
        .into_iter()
        .filter_map(|name| {
            let name = name.to_str()?.strip_suffix(".json")?;
            // Repair records use a filename distinct from any account name.
            validate::account_name(name).ok()?;
            Some(name.to_owned())
        })
        .collect())
}

fn directories(
    fs: &FsRoot,
    app: &Installed,
    site: &SiteDocroot,
) -> Result<(File, File), ResponseError> {
    if site.app_site_identity(fs).map_err(fs_error)? != app.site {
        return Err(update_conflict("WordPress site directory changed"));
    }
    let base = app_root(app.project.as_deref(), app.base.as_deref());
    let root = site.app_directory(fs, &app.path, &base).map_err(fs_error)?;
    let content = open_directory(&root, Path::new("wp-content")).map_err(fs_error)?;
    Ok((root, content))
}

fn identity(file: &File) -> Result<Identity, ResponseError> {
    Ok(Identity::of(&file.metadata().map_err(fs_error)?))
}

fn invalid_record() -> ResponseError {
    fs_error(io::Error::other("invalid WordPress update journal"))
}
