use std::{env, fs::File, path::Path};

use data_encoding::HEXLOWER;
use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::{dir::Dir, fcntl::OFlag, sys::stat::Mode};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::{Installed, check_deadline, fs_error, schedule, state};
use crate::{
    fs_root::{
        FsRoot, Owner, SiteDocroot,
        appinstall::{Identity, app_root, open_directory, read_app_metadata},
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
        let mut item =
            json!({"app": app, "version": version(fs, &site, &install, app), "path": install.path});
        if let Some(id) = install.wordpress_id() {
            item["installation_id"] = json!(id);
            if let Some(staging) = install
                .wordpress
                .as_ref()
                .and_then(|wp| wp.staging_for.as_ref())
            {
                item["staging_for"] = json!(staging.domain);
            }
        }
        items.push((install.path, item));
    }
    for detected in discovered_wordpress(fs, &site, None, deadline)? {
        let DiscoveredWordPress {
            app, version, id, ..
        } = detected;
        if !items.iter().any(|(path, _)| *path == app.path) {
            items.push((
                app.path.clone(),
                json!({
                    "app": "wordpress", "version": version, "path": app.path,
                    "installation_id": id, "discovered": true,
                }),
            ));
        }
    }
    items.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(json!(
        items.into_iter().map(|(_, item)| item).collect::<Vec<_>>()
    ))
}

pub(super) fn wordpress_by_id(
    fs: &FsRoot,
    site: &SiteDocroot,
    installation_id: &str,
    deadline: Instant,
) -> Result<(Installed, Option<DiscoveredDirectory>), ResponseError> {
    let identity = site.app_site_identity(fs).map_err(fs_error)?;
    for file in state::records(fs, &state::site_dir(&site.user, &site.domain))? {
        check_deadline(deadline)?;
        if let Some(app) = state::read(fs, &file)?
            .filter(|app| app.site == identity && app.wordpress_id() == Some(installation_id))
        {
            return Ok((app, None));
        }
    }
    discovered_wordpress(fs, site, Some(installation_id), deadline)?
        .pop()
        .map(|detected| (detected.app, detected.directory))
        .ok_or_else(missing)
}

pub(super) fn external_wordpress(site: &SiteDocroot, identity: Identity, path: &str) -> Installed {
    let key = format!("{}/{}/{path}", site.user, site.domain);
    Installed {
        id: HEXLOWER.encode(&digest(&SHA256, key.as_bytes()).as_ref()[..16]),
        user: site.user.clone(),
        domain: site.domain.clone(),
        site: identity,
        path: path.to_owned(),
        base: None,
        project: None,
        docroot: None,
        cron: Vec::new(),
        scheduled_from: None,
        queue_limits: None,
        queue_worker: None,
        wordpress: Some(super::wordpress::InstalledWordPress {
            locale: "en_US".into(),
            schedule: None,
            installation_id: None,
            staging_for: None,
        }),
    }
}

pub(super) fn root_wordpress(
    fs: &FsRoot,
    site: &SiteDocroot,
    deadline: Instant,
) -> Result<(Installed, String), ResponseError> {
    let identity = site.app_site_identity(fs).map_err(fs_error)?;
    if let Some(app) = state::read(fs, &state::install_file(&site.user, &site.domain, "/"))?
        .filter(|app| app.site == identity)
    {
        let id = app.wordpress_id().ok_or_else(missing)?.to_owned();
        return Ok((app, id));
    }
    discovered_wordpress(fs, site, None, deadline)?
        .into_iter()
        .find(|detected| detected.app.path == "/")
        .map(|detected| (detected.app, detected.id))
        .ok_or_else(missing)
}

struct DiscoveredWordPress {
    app: Installed,
    version: String,
    id: String,
    directory: Option<DiscoveredDirectory>,
}

pub(super) struct DiscoveredDirectory {
    pub identity: Identity,
    // Keep the inode pinned while the operation reopens its path.
    _directory: File,
}

fn discovered_wordpress(
    fs: &FsRoot,
    site: &SiteDocroot,
    installation_id: Option<&str>,
    deadline: Instant,
) -> Result<Vec<DiscoveredWordPress>, ResponseError> {
    // Managed installations under an overridden docroot already have manifests.
    if state::root_install(fs, &site.user, &site.domain)?.is_some() {
        return Ok(Vec::new());
    }
    let identity = site.app_site_identity(fs).map_err(fs_error)?;
    let root = Path::new("public_html");
    let mut candidates = vec!["/".to_owned()];
    let mut remaining = 4096usize;
    let mut apps = Vec::new();
    while let Some(path) = candidates.pop() {
        check_deadline(deadline)?;
        let Ok(directory) = site.app_directory(fs, &path, root) else {
            continue;
        };
        if let Some(version) = wordpress_version(&directory, site.owner)
            && read_app_metadata(&directory, Path::new("wp-load.php"), site.owner, 65_536).is_ok()
            && open_directory(&directory, Path::new("wp-admin")).is_ok()
            && open_directory(&directory, Path::new("wp-content")).is_ok()
        {
            let app = external_wordpress(site, identity, &path);
            let root = Identity::of(&directory.metadata().map_err(fs_error)?);
            let (device, inode) = root.device_inode();
            let key = format!("wordpress-discovery:{}:{device}:{inode}", app.id);
            let id = HEXLOWER.encode(&digest(&SHA256, key.as_bytes()).as_ref()[..16]);
            if installation_id.is_none_or(|requested| requested == id)
                && !state::read(fs, &state::install_file(&site.user, &site.domain, &path))?
                    .is_some_and(|app| app.site == identity)
            {
                if installation_id.is_some() {
                    apps.push(DiscoveredWordPress {
                        app,
                        version,
                        id,
                        directory: Some(DiscoveredDirectory {
                            identity: root,
                            _directory: directory,
                        }),
                    });
                    break;
                }
                apps.push(DiscoveredWordPress {
                    app,
                    version,
                    id,
                    directory: None,
                });
            }
        }
        if remaining == 0 {
            continue;
        }
        let Ok(mut entries) = Dir::openat(
            &directory,
            ".",
            OFlag::O_RDONLY | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        for entry in entries.iter().take(remaining) {
            check_deadline(deadline)?;
            remaining -= 1;
            let Ok(entry) = entry else { break };
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if matches!(
                name,
                "wp-content" | "wp-includes" | "wp-admin" | "vendor" | "node_modules"
            ) {
                continue;
            }
            if entry
                .file_type()
                .is_some_and(|kind| kind != nix::dir::Type::Directory)
            {
                continue;
            }
            let child = format!("{}/{name}", path.trim_end_matches('/'));
            if validate::appinstall_path(&child).is_ok() {
                candidates.push(child);
            }
        }
    }
    Ok(apps)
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
        "wordpress" => {
            let root = app_root(install.project.as_deref(), install.base.as_deref());
            let directory = site.app_directory(fs, &install.path, &root).ok()?;
            return wordpress_version(&directory, site.owner);
        }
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
    validate::stable_release_version(version).ok()?;
    Some(version.to_owned())
}

pub(super) fn wordpress_version(directory: &File, owner: Owner) -> Option<String> {
    let text = read_app_metadata(
        directory,
        Path::new("wp-includes/version.php"),
        owner,
        16_384,
    )
    .ok()?;
    let version = text.lines().find_map(|line| {
        let value = line.trim().strip_prefix("$wp_version")?.trim_start();
        let value = value.strip_prefix('=')?.trim();
        value
            .strip_suffix(';')?
            .trim()
            .strip_prefix('\'')?
            .strip_suffix('\'')
    })?;
    if version.split('.').count() == 2 {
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
