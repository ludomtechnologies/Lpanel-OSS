use std::{
    collections::HashSet,
    io::{self, Read},
    path::Path,
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::{
    Pending, check_deadline, fs_error, invalid_recipe, laravel, laravel_slice,
    schedule::{laravel_units, lock_account_launches},
    state::{self, Installed},
};
use crate::{
    account::{config_error, ready_account, web_group},
    config_txn::{ConfigError, ConfigGuard, ConfigTxn, queue},
    database::Provider,
    fs_root::{FsRoot, SiteDocroot, appinstall::app_root},
    operations::Operations,
    site,
    templates::vhost_path,
};

pub(super) fn unit(user: &str, domain: &str) -> String {
    format!("lpanel-queue-{}.service", state::site_key(user, domain))
}

pub(super) fn unit_exists(fs: &FsRoot, unit: &str) -> Result<bool, ResponseError> {
    match fs.open_trusted_file(&queue::unit_path(unit), 0o022) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(fs_error(error)),
    }
}

fn check_update_pending(fs: &FsRoot, user: &str, domain: &str) -> Result<(), ResponseError> {
    if Pending::laravel_update_pending(fs, user, domain)? {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "Laravel update recovery is pending",
        ));
    }
    Ok(())
}

pub(super) fn stage_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    domain: &str,
) -> Result<bool, ResponseError> {
    let unit = unit(user, domain);
    if !unit_exists(fs, &unit)? {
        return Ok(false);
    }
    txn.stage_queue_worker(unit, None).map_err(fs_error)?;
    Ok(true)
}

pub(super) fn stage_worker(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    site: &SiteDocroot,
    app: &Installed,
    php: &laravel::Php,
) -> Result<(), ResponseError> {
    let contents = render_worker(fs, site, app, php)?;
    txn.stage_queue_worker(unit(&site.user, &site.domain), Some(contents))
        .map_err(fs_error)
}

fn render_worker(
    fs: &FsRoot,
    site: &SiteDocroot,
    app: &Installed,
    php: &laravel::Php,
) -> Result<String, ResponseError> {
    if site.owner.uid < 1000
        || site.owner.gid < 1000
        || app.path != "/"
        || app.project.is_none()
        || site.app_site_identity(fs).map_err(fs_error)? != app.site
    {
        return Err(invalid_recipe());
    }
    let validate::AppQueueLimits {
        memory_mb,
        cpu_percent,
        tasks_max,
    } = app.queue_limits.ok_or_else(invalid_recipe)?;
    let user = &site.user;
    let domain = &site.domain;
    let version = &php.version;
    let home = format!("/home/{user}");
    let project = state::project_docroot(user, domain, app.project.as_deref(), None);
    let uid = site.owner.uid;
    let gid = site.owner.gid;
    let slice = laravel_slice(uid);
    let stop_seconds = queue::STOP_SECONDS;
    let mysql_unit = Provider::configured().service_unit();
    Ok(format!(
        "[Unit]\nDescription=LUDOM PANEL Laravel queue worker for {domain}\nAfter={mysql_unit}\nStartLimitIntervalSec=0\n\n\
         [Service]\nType=exec\nUser={uid}\nGroup={gid}\nSlice={slice}\n\
         WorkingDirectory={project}\nEnvironment=HOME={home}\nEnvironment=TMPDIR={home}\nEnvironment=PATH=/usr/bin:/bin:/opt/lpanel/tools/bin\n\
         Environment=PHP_INI_SCAN_DIR=/etc/php/{version}/fpm/conf.d\n\
         ExecStart=/usr/bin/php{version} -c /etc/php/{version}/fpm/php.ini artisan queue:work database --max-time=30 --timeout=45 --no-interaction\n\
         Restart=always\nRestartSec=5s\nKillMode=mixed\nTimeoutStopSec={stop_seconds}s\n\
         NoNewPrivileges=yes\nLimitFSIZE=256M\nMemoryMax={memory_mb}M\nCPUQuota={cpu_percent}%\nIOAccounting=yes\nTasksMax={tasks_max}\n"
    ))
}

fn unit_matches(fs: &FsRoot, unit: &str, contents: &str) -> Result<bool, ResponseError> {
    let file = match fs.open_trusted_file(&queue::unit_path(unit), 0o022) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(fs_error(error)),
    };
    let mut current = Vec::new();
    file.take(contents.len() as u64 + 1)
        .read_to_end(&mut current)
        .map_err(fs_error)?;
    Ok(current == contents.as_bytes())
}

fn is_laravel(app: &Installed) -> bool {
    app.path == "/"
        && app.project.is_some()
        && app.cron.iter().any(|cron| laravel::is_schedule(&cron.argv))
}

fn account_manifests(fs: &FsRoot, user: Option<&str>) -> Result<Vec<Installed>, ResponseError> {
    let mut apps = Vec::new();
    for directory in state::manifest_directories(fs)? {
        for path in state::records(fs, &directory)? {
            let app = match state::read(fs, &path) {
                Ok(app) => app,
                Err(error) if user.is_none() => {
                    tracing::warn!(path = %path.display(), error = %error.message, "cannot read Laravel queue configuration");
                    continue;
                }
                Err(error) => return Err(error),
            };
            if let Some(app) = app
                && user.is_none_or(|user| user == app.user)
                && is_laravel(&app)
                && app.worker_enabled()
            {
                apps.push(app);
            }
        }
    }
    Ok(apps)
}

pub(crate) fn stage_account_workers(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    stop: bool,
    php_version: Option<String>,
    has_managed_site: impl Fn(&str) -> bool,
) -> Result<bool, ResponseError> {
    if Pending::load(fs, user)?.is_some_and(|record| record.laravel_update.is_some()) {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "Laravel update recovery is pending",
        ));
    }
    let mut changed = false;
    for app in account_manifests(fs, Some(user))? {
        if stop {
            changed |= stage_removal(fs, txn, user, &app.domain)?;
        } else if has_managed_site(&app.domain)
            && app.queue_limits.is_some()
            && (php_version.is_some() || !unit_exists(fs, &unit(user, &app.domain))?)
        {
            check_update_pending(fs, user, &app.domain)?;
            let (owner, _) = ready_account(fs, user)?;
            let site = SiteDocroot {
                user: user.to_owned(),
                domain: app.domain.clone(),
                owner,
                web_gid: web_group(fs)?,
            };
            let version = match &php_version {
                Some(version) => version.clone(),
                None => site::app_php_version(fs, user, true)?,
            };
            let php = laravel::Php::for_version(fs, version)?;
            stage_worker(fs, txn, &site, &app, &php)?;
            changed = true;
        }
    }
    Ok(changed)
}

pub(crate) fn stage_pruned_workers(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    vhosts: &HashSet<&Path>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if vhosts.is_empty() {
        return Ok(());
    }
    for app in account_manifests(fs, None)? {
        check_deadline(deadline)?;
        if vhosts.contains(vhost_path(&app.domain).as_path()) {
            check_update_pending(fs, &app.user, &app.domain)?;
            stage_removal(fs, txn, &app.user, &app.domain)?;
        }
    }
    Ok(())
}

pub(crate) async fn set_worker(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    set_worker_with_env(ops, params, deadline, |name| std::env::var(name)).await
}

pub(super) async fn set_worker_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Value, ResponseError> {
    let request =
        validate::app_queue_worker_params(params, &ops.fs.system_path("/etc/passwd"), read_env)?;
    let ops = ops.clone();
    tokio::spawn(async move {
        let fs = &ops.fs;
        let user = &request.site_id.user;
        let domain = &request.site_id.domain;
        let _launches = lock_account_launches(fs, user, deadline).await?;
        laravel_units::cancel_legacy_queue(fs, ops.runner.as_ref(), user, domain, deadline).await?;
        let _account = ops.lock_account_database(user, deadline).await?;
        let guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        check_update_pending(fs, user, domain)?;
        let mut app = state::root_install(fs, user, domain)?
            .filter(is_laravel)
            .ok_or_else(|| {
                ResponseError::new(ErrorCode::NotFound, "installed Laravel project not found")
            })?;
        let mut txn = ConfigTxn::new(fs.clone());
        if request.enabled {
            let (site, _) = site::active_app_site(fs, user, domain)?;
            let php = laravel::Php::for_site(fs, user)?;
            site.app_workdir(fs, "/", &app_root(app.project.as_deref(), None))
                .map_err(fs_error)?;
            stage_worker(fs, &mut txn, &site, &app, &php)?;
        } else if !stage_removal(fs, &mut txn, user, domain)? {
            if !app.worker_enabled() {
                return Ok(json!({"enabled": false}));
            }
            // A legacy manifest can request a worker before its unit has
            // been created. Journal the desired change with a verified stop.
            txn.stage_queue_worker(unit(user, domain), None)
                .map_err(fs_error)?;
        }
        app.queue_worker = Some(request.enabled);
        app.stage(fs, &mut txn)?;
        txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        Ok(json!({"enabled": request.enabled}))
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

// Systemd owns worker restarts. The agent starts configured units after
// recovering interrupted transactions, including after a host reboot.
pub(crate) async fn restore_workers(ops: &Operations) {
    let fs = &ops.fs;
    let candidates = loop {
        let deadline = Instant::now() + Duration::from_secs(10);
        match ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery).await {
            Ok(_guard) => break account_manifests(fs, None),
            Err(
                ConfigError::ActivationInProgress
                | ConfigError::TimedOut
                | ConfigError::ServiceRecoveryPending(_),
            ) => {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(error) => break Err(config_error(error)),
        }
    };
    let candidates = match candidates {
        Ok(candidates) => candidates,
        Err(error) => {
            tracing::warn!(error = %error.message, "cannot enumerate Laravel queue workers");
            return;
        }
    };
    for candidate in candidates {
        let user = &candidate.user;
        let domain = &candidate.domain;
        let result = async {
            let deadline = Instant::now() + Duration::from_secs(25);
            let _launches = if candidate.queue_worker.is_none() {
                let lock = lock_account_launches(fs, user, deadline).await?;
                laravel_units::cancel_legacy_queue(fs, ops.runner.as_ref(), user, domain, deadline)
                    .await?;
                Some(lock)
            } else {
                None
            };
            let guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
                .await
                .map_err(config_error)?;
            if Pending::laravel_update_pending(fs, user, domain)? {
                // Update recovery restores the worker after settling its files.
                return Ok(());
            }
            let Ok((site, _)) = site::active_app_site(fs, user, domain) else {
                return Ok(());
            };
            let Some(app) = state::root_install(fs, user, domain)?.filter(|app| {
                is_laravel(app) && app.worker_enabled() && app.queue_limits.is_some()
            }) else {
                return Ok(());
            };
            let unit = unit(user, domain);
            let php = laravel::Php::for_site(fs, user)?;
            let contents = render_worker(fs, &site, &app, &php)?;
            if unit_matches(fs, &unit, &contents)? {
                queue::ensure_started(ops.runner.as_ref(), &unit, deadline)
                    .await
                    .map_err(config_error)?;
            } else {
                let mut txn = ConfigTxn::new(fs.clone());
                txn.stage_queue_worker(unit, Some(contents))
                    .map_err(fs_error)?;
                // An already-running legacy worker gets its full stop timeout.
                let deadline = Instant::now() + queue::LIFECYCLE_TIMEOUT;
                txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                    .map_err(config_error)?;
            }
            Ok::<_, ResponseError>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(user, domain, error = %error.message, "cannot restore Laravel queue worker");
        }
    }
}
