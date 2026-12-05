use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use lpanel_proto::{ResponseError, validate};
use serde::{Deserialize, Serialize};

use super::{Installed, fs_error, update_conflict};
use crate::{
    config_txn::AppTree,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_site: Option<Identity>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub manager_cli: bool,
    pub(super) root: Identity,
    content: Identity,
    pub needs_repair: bool,
    pub(super) publication: Option<Publication>,
    #[serde(default)]
    pub(super) operation_id: Option<u64>,
    #[serde(default)]
    pub(super) committed: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Publication {
    pub stage: String,
    pub core: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub themes: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub configuration: bool,
    #[serde(default)]
    pub active_php: Option<String>,
    pub tree: AppTree,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<CoreUpdate>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CoreUpdate {
    pub maintenance: AppTree,
    pub backup: Option<super::core_database::Backup>,
    pub phase: CorePhase,
    #[serde(default)]
    pub previous_version: Option<String>,
    #[serde(default)]
    pub php_version: Option<String>,
    #[serde(default)]
    pub health_token: Option<String>,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum CorePhase {
    Preparing,
    Updating,
    Verified,
    Restored,
    Settled,
}

impl CorePhase {
    pub(super) fn requires_rollback(self) -> bool {
        matches!(self, Self::Updating | Self::Settled)
    }
}

impl UpdateRecord {
    pub fn new(
        fs: &FsRoot,
        app: &Installed,
        site: &SiteDocroot,
        workspace: &Workspace,
        manager_cli: bool,
        expected_root: Option<Identity>,
    ) -> Result<Self, ResponseError> {
        let root = root_directory(fs, app, site)?;
        let content = open_directory(&root, Path::new("wp-content")).map_err(fs_error)?;
        let root = identity(&root)?;
        if expected_root.is_some_and(|expected| expected != root) {
            return Err(update_conflict("WordPress installation directory changed"));
        }
        Ok(Self {
            home: workspace.id().to_owned(),
            domain: app.domain.clone(),
            path: app.path.clone(),
            install: app.id.clone(),
            external_site: expected_root.map(|_| app.site),
            manager_cli,
            root,
            content: identity(&content)?,
            needs_repair: false,
            publication: None,
            operation_id: None,
            committed: false,
        })
    }

    pub(super) fn still_bound(
        &self,
        fs: &FsRoot,
        app: &Installed,
        site: &SiteDocroot,
    ) -> Result<bool, ResponseError> {
        let identity = match site.app_site_identity(fs) {
            Ok(identity) => identity,
            Err(error) if missing_directory(&error) => return Ok(false),
            Err(error) => return Err(fs_error(error)),
        };
        if identity != app.site {
            return Ok(false);
        }
        let base = app_root(app.project.as_deref(), app.base.as_deref());
        match site.app_directory(fs, &app.path, &base) {
            Ok(directory) => directory
                .metadata()
                .map(|meta| Identity::of(&meta) == self.root)
                .map_err(fs_error),
            Err(error) if missing_directory(&error) => Ok(false),
            Err(error) => Err(fs_error(error)),
        }
    }

    pub fn directory(
        &self,
        fs: &FsRoot,
        app: &Installed,
        site: &SiteDocroot,
        core: bool,
        themes: bool,
    ) -> Result<File, ResponseError> {
        let root = root_directory(fs, app, site)?;
        if app.id != self.install || identity(&root)? != self.root {
            return Err(update_conflict("WordPress installation directory changed"));
        }
        if core {
            Ok(root)
        } else {
            let content = open_directory(&root, Path::new("wp-content")).map_err(fs_error)?;
            if identity(&content)? != self.content {
                return Err(update_conflict("WordPress content directory changed"));
            }
            let directory = open_directory(
                &content,
                Path::new(if themes { "themes" } else { "plugins" }),
            )
            .map_err(fs_error)?;
            if themes && directory.metadata().map_err(fs_error)?.uid() != site.owner.uid {
                return Err(update_conflict(
                    "unexpected WordPress themes directory owner",
                ));
            }
            Ok(directory)
        }
    }

    pub fn store(&self, fs: &FsRoot, user: &str) -> Result<(), ResponseError> {
        fs.durable_private_directory(Path::new(DIRECTORY))
            .map_err(fs_error)?;
        self.write(fs, &record(user))
    }

    pub(super) fn receipt(
        &self,
        fs: &FsRoot,
        user: &str,
        committed: bool,
    ) -> Result<(), ResponseError> {
        let Some(operation_id) = self.operation_id else {
            return Ok(());
        };
        let receipt = Receipt {
            operation_id,
            domain: self.domain.clone(),
            committed,
        };
        let data = serde_json::to_vec(&receipt).map_err(|error| fs_error(error.into()))?;
        fs.write_atomic(receipt_path(user), &data, 0o600, agent_owner())
            .map_err(fs_error)
    }

    pub fn park(&self, fs: &FsRoot, user: &str) -> Result<(), ResponseError> {
        // A removed install can no longer be reopened. Keep any displaced
        // files with their repair record and release the account's update slot.
        let repair_id = if self.external_site.is_some() {
            &self.home
        } else {
            &self.install
        };
        self.write(
            fs,
            &Path::new(DIRECTORY).join(format!("repair-{repair_id}.json")),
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
            if publication.configuration != publication.tree.is_wordpress_config()
                || publication.configuration && (publication.core || publication.themes)
            {
                return Err(invalid_record());
            }
            if let Some(version) = &publication.active_php {
                validate::php_version_name(version)?;
            }
            if let Some(core) = &publication.database {
                if !publication.core || core.phase.requires_rollback() && core.backup.is_none() {
                    return Err(invalid_record());
                }
                core.maintenance.validate().map_err(fs_error)?;
                if let Some(version) = &core.php_version {
                    validate::php_version_name(version)?;
                    if core
                        .health_token
                        .as_deref()
                        .is_none_or(|token| !valid_operation_lock(token))
                    {
                        return Err(invalid_record());
                    }
                }
                if let Some(backup) = &core.backup {
                    backup.validate(user)?;
                }
            }
        }
        Ok(Some(record))
    }
}

fn is_false(value: &bool) -> bool {
    !value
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

fn root_directory(fs: &FsRoot, app: &Installed, site: &SiteDocroot) -> Result<File, ResponseError> {
    if site.app_site_identity(fs).map_err(fs_error)? != app.site {
        return Err(update_conflict("WordPress site directory changed"));
    }
    let base = app_root(app.project.as_deref(), app.base.as_deref());
    site.app_directory(fs, &app.path, &base).map_err(fs_error)
}

fn identity(file: &File) -> Result<Identity, ResponseError> {
    Ok(Identity::of(&file.metadata().map_err(fs_error)?))
}

fn missing_directory(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::PermissionDenied,
    ) || matches!(
        error.raw_os_error(),
        Some(nix::libc::ELOOP) | Some(nix::libc::EXDEV)
    )
}

fn invalid_record() -> ResponseError {
    fs_error(io::Error::other("invalid WordPress update journal"))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    pub operation_id: u64,
    pub domain: String,
    pub committed: bool,
}

fn receipt_path(user: &str) -> PathBuf {
    Path::new(DIRECTORY).join(format!("receipt-{user}.json"))
}

pub(super) fn receipt(fs: &FsRoot, user: &str) -> Result<Option<Receipt>, ResponseError> {
    match fs.open_trusted_file(&receipt_path(user), 0o077) {
        Ok(file) => serde_json::from_reader(file.take(1024))
            .map(Some)
            .map_err(|_| invalid_record()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(fs_error(error)),
    }
}
