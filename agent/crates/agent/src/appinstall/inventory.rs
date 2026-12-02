use std::{env, fs::File, path::Path};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::{Installed, check_deadline, fs_error, schedule, state};
use crate::{
    fs_root::{
        FsRoot, Owner, SiteDocroot,
        appinstall::{app_root, read_app_metadata},
    },
    operations::Operations,
    site, templates,
};

pub(crate) async fn list(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    let input =
        validate::appinstall_selection(params, &fs.system_path("/etc/passwd"), read_env, false)?;
    let user = &input.site_id.user;
    let domain = &input.site_id.domain;
    let _config = fs
        .lock_configuration_for_read()
        .map_err(schedule::schedule_busy)?;
    let (site, _) = site::read_app_site(fs, user, domain, true)?;
    let identity = site.app_site_identity(fs).map_err(fs_error)?;
    let mut items = Vec::new();
    for record in state::records(fs, &state::site_dir(user, domain))? {
        check_deadline(deadline)?;
        let Some(install) = state::read(fs, &record)?.filter(|app| app.site == identity) else {
            continue;
        };
        let Some(app) = app_name(fs, &install)? else {
            continue;
        };
        items.push((
            install.path.clone(),
            json!({"app": app, "version": version(fs, &site, &install, app), "path": install.path}),
        ));
    }
    items.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(json!(
        items.into_iter().map(|(_, item)| item).collect::<Vec<_>>()
    ))
}

pub(super) fn app_name(
    fs: &FsRoot,
    install: &Installed,
) -> Result<Option<&'static str>, ResponseError> {
    if install.wordpress.is_some() {
        Ok(Some("wordpress"))
    } else if install.docroot.as_deref() == Some("public") {
        Ok(Some("laravel"))
    } else if install.is_joomla(fs)? {
        Ok(Some("joomla"))
    } else {
        Ok(None)
    }
}

pub(super) fn https(fs: &FsRoot, domain: &str) -> Result<bool, ResponseError> {
    templates::has_tls(fs, &templates::certificate_dir(domain)).map_err(fs_error)
}

pub(super) fn missing() -> ResponseError {
    ResponseError::new(ErrorCode::NotFound, "installed application not found")
}

fn version(fs: &FsRoot, site: &SiteDocroot, install: &Installed, app: &str) -> Option<String> {
    let (path, limit) = match app {
        "wordpress" => ("wp-includes/version.php", 16_384),
        "joomla" => ("administrator/manifests/files/joomla.xml", 65_536),
        "laravel" => {
            let root = app_root(install.project.as_deref(), install.base.as_deref());
            let directory = site.app_directory(fs, &install.path, &root).ok()?;
            return laravel_version(&directory, site.owner);
        }
        _ => return None,
    };
    let root = app_root(install.project.as_deref(), install.base.as_deref());
    let directory = site.app_directory(fs, &install.path, &root).ok()?;
    let text = read_app_metadata(&directory, Path::new(path), site.owner, limit).ok()?;
    let version = match app {
        "wordpress" => text
            .lines()
            .find_map(|line| {
                let value = line.trim().strip_prefix("$wp_version")?.trim_start();
                let value = value.strip_prefix('=')?.trim();
                value
                    .strip_suffix(';')?
                    .trim()
                    .strip_prefix('\'')?
                    .strip_suffix('\'')
            })?
            .to_owned(),
        "joomla" => text
            .split_once("<version>")?
            .1
            .split_once("</version>")?
            .0
            .trim()
            .to_owned(),
        _ => return None,
    };
    let version = version.strip_prefix('v').unwrap_or(&version);
    if app == "wordpress" && version.split('.').count() == 2 {
        validate::stable_release_version(&format!("{version}.0")).ok()?;
    } else {
        validate::stable_release_version(version).ok()?;
    }
    Some(version.to_owned())
}

pub(super) fn laravel_version(directory: &File, owner: Owner) -> Option<String> {
    let text = read_app_metadata(
        directory,
        Path::new("vendor/composer/installed.json"),
        owner,
        2_097_152,
    )
    .ok()?;
    let package = serde_json::from_str::<ComposerInventory>(&text)
        .ok()?
        .packages
        .into_iter()
        .find(|package| package.name == "laravel/framework")?;
    let version = package
        .version
        .strip_prefix('v')
        .unwrap_or(&package.version);
    validate::stable_release_version(version).ok()?;
    Some(version.to_owned())
}

#[derive(Deserialize)]
struct ComposerInventory {
    packages: Vec<ComposerPackage>,
}

#[derive(Deserialize)]
struct ComposerPackage {
    name: String,
    version: String,
}
