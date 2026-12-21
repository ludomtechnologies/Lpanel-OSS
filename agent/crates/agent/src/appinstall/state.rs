use std::{
    io::{self, Read},
    path::{Path, PathBuf},
};

use data_encoding::HEXLOWER;
use lpanel_proto::{ErrorCode, ResponseError, validate};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use tokio::{task::spawn_blocking, time::Instant};

use crate::{
    account::{config_error, ready_account, web_group},
    config_txn::{ConfigGuard, ConfigTxn},
    fs_root::{
        FsRoot, SiteDocroot,
        appinstall::{Identity, app_root},
    },
    operations::Operations,
    site::agent_owner,
    templates,
};

use super::{
    check_deadline, fs_error,
    recipe::{Cron, invalid_recipe, relative_path, validate_argv},
};

pub(super) const DIRECTORY: &str = "/var/lib/lpanel-agent/app-installs";
const MAX_BYTES: u64 = 256 * 1024;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Installed {
    pub id: String,
    pub user: String,
    pub domain: String,
    pub site: Identity,
    pub path: String,
    pub base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub docroot: Option<String>,
    pub cron: Vec<Cron>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_from: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_limits: Option<validate::AppQueueLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_worker: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wordpress: Option<super::wordpress::InstalledWordPress>,
}

pub(super) fn site_key(user: &str, domain: &str) -> String {
    let identity = format!("{user}/{domain}");
    HEXLOWER.encode(digest(&SHA256, identity.as_bytes()).as_ref())
}

pub(super) fn site_dir(user: &str, domain: &str) -> PathBuf {
    Path::new(DIRECTORY).join(site_key(user, domain))
}

impl Installed {
    pub fn wordpress_id(&self) -> Option<&str> {
        self.wordpress
            .as_ref()
            .map(|wordpress| wordpress.installation_id.as_deref().unwrap_or(&self.id))
    }

    pub fn worker_enabled(&self) -> bool {
        self.queue_worker.unwrap_or_else(|| {
            self.cron
                .iter()
                .any(|cron| super::laravel::legacy_queue(&cron.argv))
        })
    }

    pub fn file(&self) -> PathBuf {
        install_file(&self.user, &self.domain, &self.path)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ResponseError> {
        let bytes = serde_json::to_vec(self).map_err(|error| fs_error(error.into()))?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid_recipe());
        }
        Ok(bytes)
    }

    pub fn stage(&self, fs: &FsRoot, txn: &mut ConfigTxn) -> Result<(), ResponseError> {
        let path = self.file();
        fs.durable_private_directory(&site_dir(&self.user, &self.domain))
            .map_err(fs_error)?;
        txn.stage(path, self.encode()?, 0o600, agent_owner())
            .map_err(fs_error)
    }

    pub fn stage_joomla_receipt(&self, txn: &mut ConfigTxn) -> Result<(), ResponseError> {
        txn.stage(
            joomla_receipt(&self.file()),
            self.id.as_bytes(),
            0o600,
            agent_owner(),
        )
        .map_err(fs_error)
    }

    pub fn is_joomla(&self, fs: &FsRoot) -> Result<bool, ResponseError> {
        let path = joomla_receipt(&self.file());
        let file = match fs.open_trusted_file(&path, 0o077) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(fs_error(error)),
        };
        let mut id = Vec::new();
        file.take(self.id.len() as u64 + 1)
            .read_to_end(&mut id)
            .map_err(fs_error)?;
        Ok(id == self.id.as_bytes())
    }
}

fn joomla_receipt(manifest: &Path) -> PathBuf {
    // Earlier agents can still read the JSON manifest after a panel rollback.
    manifest.with_extension("joomla")
}

pub(super) fn install_file(user: &str, domain: &str, path: &str) -> PathBuf {
    let filename = HEXLOWER.encode(digest(&SHA256, path.as_bytes()).as_ref());
    site_dir(user, domain).join(format!("{filename}.json"))
}

pub(crate) fn is_install_manifest(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "json")
        && is_manifest_key(path.file_stem())
        && path.parent().is_some_and(|site| {
            site.parent() == Some(Path::new(DIRECTORY)) && is_manifest_key(site.file_name())
        })
}

fn is_manifest_key(key: Option<&std::ffi::OsStr>) -> bool {
    key.and_then(std::ffi::OsStr::to_str)
        .is_some_and(|key| key.len() == 64 && key.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

pub(crate) fn verify_install_manifest(fs: &FsRoot, path: &Path, expected: &[u8]) -> io::Result<()> {
    let valid = read(fs, path)
        .and_then(|app| app.map(|app| app.encode()).transpose())
        .map_err(|error| io::Error::other(error.message))?;
    if valid.as_deref() != Some(expected) {
        return Err(io::Error::other(
            "installed app manifest does not match the staged contents",
        ));
    }
    Ok(())
}

pub(super) fn read(fs: &FsRoot, path: &Path) -> Result<Option<Installed>, ResponseError> {
    let file = match fs.open_trusted_file(path, 0o077) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(fs_error(error)),
    };
    let mut data = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(fs_error)?;
    let invalid = || ResponseError::new(ErrorCode::Internal, "invalid installed app state");
    if data.len() as u64 > MAX_BYTES {
        return Err(invalid());
    }
    let state: Installed = serde_json::from_slice(&data).map_err(|_| invalid())?;
    validate::account_name(&state.user).map_err(|_| invalid())?;
    validate::appinstall_path(&state.path).map_err(|_| invalid())?;
    if !crate::database::valid_operation_lock(&state.id)
        || validate::normalize_domain(&state.domain).as_deref().ok() != Some(&state.domain)
        || state.file() != path
        || state
            .base
            .as_deref()
            .is_some_and(|base| !relative_path(base) || state.path == "/")
        || state
            .docroot
            .as_deref()
            .is_some_and(|dir| !relative_path(dir) || state.path != "/")
        || state.project.as_ref().is_some_and(|id| {
            !crate::database::valid_operation_lock(id)
                || if state.path == "/" {
                    id != &state.id || state.docroot.is_none()
                } else {
                    state.base.is_none()
                }
        })
        || state.cron.len() > 4
        || state
            .queue_limits
            .is_some_and(|limits| limits.validate().is_err())
        || state.cron.iter().any(|cron| {
            !(1..=60).contains(&cron.every_minutes) || validate_argv(&cron.argv).is_err()
        })
        || state.wordpress.as_ref().is_some_and(|wordpress| {
            !state.cron.is_empty()
                || validate::appinstall_locale(&wordpress.locale).is_err()
                || (wordpress.schedule.is_some() && state.scheduled_from.is_none())
                || wordpress.installation_id.as_ref().is_some_and(|id| {
                    state.path != "/" || !crate::database::valid_operation_lock(id)
                })
                || wordpress
                    .staging_for
                    .as_ref()
                    .is_some_and(|staging| state.path != "/" || !staging.valid_for(&state.domain))
        })
    {
        return Err(invalid());
    }
    Ok(Some(state))
}

pub(crate) fn docroot(fs: &FsRoot, user: &str, domain: &str) -> Result<String, ResponseError> {
    match root_install(fs, user, domain)? {
        Some(state) => Ok(project_docroot(
            user,
            domain,
            state.project.as_deref(),
            state.docroot.as_deref(),
        )),
        None => Ok(templates::docroot(user, domain)),
    }
}

pub(super) fn project_docroot(
    user: &str,
    domain: &str,
    project: Option<&str>,
    subdir: Option<&str>,
) -> String {
    format!(
        "/home/{user}/web/{domain}/{}",
        app_root(project, subdir).display()
    )
}

pub(super) fn root_install(
    fs: &FsRoot,
    user: &str,
    domain: &str,
) -> Result<Option<Installed>, ResponseError> {
    let Some(state) = read(fs, &install_file(user, domain, "/"))? else {
        return Ok(None);
    };
    if state.docroot.is_none() {
        return Ok(None);
    }
    // A different directory or retired account cannot inherit the override.
    let (owner, _) = match ready_account(fs, user) {
        Ok(identity) => identity,
        Err(error) if matches!(error.code, ErrorCode::NotFound | ErrorCode::Conflict) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let site = SiteDocroot {
        user: user.to_owned(),
        domain: domain.to_owned(),
        owner,
        web_gid: web_group(fs)?,
    };
    if site.app_site_identity(fs).ok() == Some(state.site) {
        return Ok(Some(state));
    }
    Ok(None)
}

pub(crate) fn stage_site_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    domain: &str,
    paths: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    if let Some(record) = super::Pending::load(fs, user)?
        && record.site.domain == domain
        && (record.laravel_update.is_some()
            || (!record.committed
                && (record.publication.is_some() || record.update_database.is_some())))
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "quick app publication recovery is pending for this site",
        ));
    }
    super::queue::stage_removal(fs, txn, user, domain)?;
    super::site_copy::stage_site_removal(fs, txn, user, domain, paths)?;
    let dir = site_dir(user, domain);
    for path in records(fs, &dir)? {
        if let Some(mut state) = read(fs, &path)?
            && state.docroot.is_some()
        {
            // site.delete preserves the files. Retain the override so a
            // recreated site with the same tree does not serve private files
            // from above the application's public document root.
            state.cron.clear();
            state.queue_worker = None;
            state.stage(fs, txn)?;
        } else {
            txn.stage_removal(&path).map_err(fs_error)?;
        }
        stage_joomla_removal(fs, txn, &path)?;
        paths.push(path);
    }
    Ok(())
}

pub(crate) fn stage_account_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
) -> Result<(), ResponseError> {
    if super::Pending::load(fs, user)?
        .is_some_and(|record| !record.committed && record.update_database.is_some())
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "quick app database rollback is pending for this account",
        ));
    }
    super::queue::stage_account_workers(fs, txn, user, true, None, |_| false)?;
    for directory in manifest_directories(fs)? {
        for path in records(fs, &directory)? {
            if read(fs, &path)?.is_some_and(|app| app.user == user) {
                txn.stage_removal(&path).map_err(fs_error)?;
                stage_joomla_removal(fs, txn, &path)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn check_backup_home_exchange(fs: &FsRoot, user: &str) -> Result<(), ResponseError> {
    if super::Pending::load(fs, user)?.is_some() {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "a quick app change is pending for this account",
        ));
    }
    // File restore overlays existing directories, preserving the site inode.
    Ok(())
}

fn stage_joomla_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    manifest: &Path,
) -> Result<(), ResponseError> {
    let path = joomla_receipt(manifest);
    match fs.open_trusted_file(&path, 0o077) {
        Ok(_) => txn.stage_removal(path).map_err(fs_error),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(fs_error(error)),
    }
}

pub(super) async fn reap_orphaned_joomla_receipts(
    ops: &Operations,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = ops.fs.clone();
    let receipts = spawn_blocking(move || -> Result<Vec<PathBuf>, ResponseError> {
        let mut receipts = Vec::new();
        for directory in manifest_directories(&fs)? {
            if !is_manifest_key(directory.file_name()) {
                continue;
            }
            let names = match fs.protected_names(&directory) {
                Ok(names) => names,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(fs_error(error)),
            };
            for name in &names {
                let path = Path::new(name);
                if path.extension().is_some_and(|ext| ext == "joomla")
                    && is_manifest_key(path.file_stem())
                    && names
                        .binary_search(&path.with_extension("json").into_os_string())
                        .is_err()
                {
                    receipts.push(directory.join(path));
                }
            }
        }
        Ok(receipts)
    })
    .await
    .map_err(|error| fs_error(error.into()))??;
    if receipts.is_empty() {
        return Ok(());
    }

    // A publication may have been in progress during discovery. Replay any
    // configuration journal and recheck each companion while writers are excluded.
    let fs = &ops.fs;
    let _guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    for receipt in receipts {
        check_deadline(deadline)?;
        match fs.open_trusted_file(&receipt.with_extension("json"), 0o077) {
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
        match fs.open_trusted_file(&receipt, 0o077) {
            Ok(_) => fs.remove_file(&receipt).map_err(fs_error)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
    }
    Ok(())
}

pub(super) fn manifest_directories(fs: &FsRoot) -> Result<Vec<PathBuf>, ResponseError> {
    let root = Path::new(DIRECTORY);
    match fs.protected_names(root) {
        Ok(names) => Ok(names.into_iter().map(|name| root.join(name)).collect()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(fs_error(error)),
    }
}

pub(super) fn records(fs: &FsRoot, directory: &Path) -> Result<Vec<PathBuf>, ResponseError> {
    let names = match fs.protected_names(directory) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(fs_error(error)),
    };
    Ok(names
        .into_iter()
        .filter(|name| {
            name.to_str()
                .and_then(|value| value.strip_suffix(".json"))
                .is_some_and(|value| {
                    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        })
        .map(|name| directory.join(name))
        .collect())
}
