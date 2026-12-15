mod inventory;
mod joomla;
mod laravel;
mod login;
mod pending;
mod queue;
mod recipe;
mod schedule;
mod state;
#[cfg(test)]
mod tests;
pub(crate) mod wordpress;

use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Output,
    sync::Arc,
    time::Duration,
};

use data_encoding::HEXLOWER;
use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, AppInstallParams, AppUpdateRecipe, DbIdentity, stable_release_version},
};
use minijinja::{Value as TemplateValue, context};
use nix::time::{ClockId, clock_gettime};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use serde_json::{Map, Value, json};
use tokio::{
    task::spawn_blocking,
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

use crate::{
    account::config_error,
    command::Command,
    config_txn::{ConfigGuard, ConfigTxn, stop_transient_unit},
    database,
    fs_root::{
        FsRoot, Owner, SiteDocroot,
        appinstall::{AppPublication, Destination, RetainedTrees, StagedApp, Workspace, app_root},
    },
    operations::{Operations, command_failed, timed_out},
    site,
    templates::{self, SiteAttachments, certificate_dir, render_vhost_with_root},
};
pub(crate) use inventory::list;
pub(crate) use joomla::ReleaseChecksums as JoomlaReleaseChecksums;
pub(crate) use login::login;
use pending::{Pending, PendingDatabase};
pub(crate) use queue::{restore_workers, set_worker, stage_account_workers, stage_pruned_workers};
pub(crate) use recipe::relative_path;
use recipe::{ChecksumFormat, Condition, Cron, Recipe, Step, invalid_recipe, render, render_argv};
use schedule::current_minute;
pub(crate) use schedule::lock_account_for_launch;
pub(crate) use schedule::{lock_schedule_account, lock_schedule_account_for_resume, tick};
use state::Installed;
pub(crate) use state::{
    check_backup_home_exchange, docroot, is_install_manifest, stage_account_removal,
    stage_site_removal, verify_install_manifest,
};

const INSTALL_TIMEOUT: Duration = Duration::from_secs(150);
const LARAVEL_INSTALL_TIMEOUT: Duration = Duration::from_secs(420);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(25);
const ARCHIVE_LIMIT: u64 = 128 * 1024 * 1024;
const VENDOR_DOWNLOAD_OWNER: Owner = Owner {
    uid: 65534,
    gid: 65534,
};

pub(crate) fn laravel_slice(uid: u32) -> String {
    format!("lpanel-{uid}.slice")
}

fn check_download_identity(owner: Owner) -> Result<(), ResponseError> {
    if owner.uid == VENDOR_DOWNLOAD_OWNER.uid || owner.gid == VENDOR_DOWNLOAD_OWNER.gid {
        return Err(ResponseError::new(
            ErrorCode::Internal,
            "vendor download identity overlaps the site user",
        ));
    }
    Ok(())
}

pub(crate) async fn run(
    ops: Operations,
    input: AppInstallParams,
    password: Zeroizing<String>,
    progress: impl Fn(usize, &'static str) + Send + Sync + 'static,
) -> Result<Value, ResponseError> {
    let recipe = Recipe::load(&input.app)?;
    let timeout = if input.app == "laravel" {
        LARAVEL_INSTALL_TIMEOUT
    } else {
        INSTALL_TIMEOUT
    };
    install(
        &ops,
        input,
        password,
        recipe,
        progress,
        Instant::now() + timeout,
    )
    .await
}

pub(crate) async fn update(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let target = validate::appinstall_target(params, &ops.fs.system_path("/etc/passwd"), |name| {
        std::env::var(name)
    })?;
    update_target(ops, target, deadline).await
}

pub(crate) async fn retained(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    delete: bool,
) -> Result<Value, ResponseError> {
    let (user, id) =
        validate::appinstall_retained(params, &ops.fs.system_path("/etc/passwd"), delete)?;
    let _account = ops.lock_account_database(user, deadline).await?;
    let owner = crate::account::guard_owner(&ops.fs, user)?;
    let pending = Pending::load(&ops.fs, user)?
        .filter(|record| !record.committed)
        .map(|record| record.id);
    if id.is_some() && id == pending.as_deref() {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "This tree is still needed for rollback.",
        ));
    }
    let fs = ops.fs.clone();
    let user = user.to_owned();
    let id = id.map(str::to_owned);
    spawn_blocking(move || {
        let trees = RetainedTrees::open(&fs, &user).map_err(fs_error)?;
        if let Some(id) = id {
            if let Some(trees) = trees {
                trees.delete(&id, owner, deadline).map_err(fs_error)?;
            }
            return Ok(json!({}));
        }
        let items = trees
            .map(|trees| trees.list(owner, pending.as_deref(), deadline))
            .transpose()
            .map_err(fs_error)?
            .unwrap_or_default();
        Ok(json!(items))
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

pub(crate) async fn status(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Value, ResponseError> {
    let input = validate::appinstall_status(params, &ops.fs.system_path("/etc/passwd"), read_env)?;
    let user = &input.site_id.user;
    let matching_record = || {
        Pending::load(&ops.fs, user).map(|record| {
            record.filter(|record| {
                record.id == input.request_id
                    && record.site.domain == input.site_id.domain
                    && record.path == input.path
            })
        })
    };
    // A WordPress copy is ready once its maintenance markers are clear.
    let ready = |record: &Pending| record.committed && record.wordpress_maintenance_php.is_none();
    if matching_record()?.as_ref().is_some_and(ready) {
        return Ok(json!({"state": "installed"}));
    }
    let _account = ops.lock_account_database(user, deadline).await?;
    if let Some(record) = matching_record()? {
        return Ok(json!({"state": if ready(&record) { "installed" } else { "pending" }}));
    }
    let path = state::install_file(user, &input.site_id.domain, &input.path);
    let committed = state::read(&ops.fs, &path)?.is_some_and(|app| app.id == input.request_id);
    Ok(json!({"state": if committed { "installed" } else { "absent" }}))
}

async fn update_target(
    ops: &Operations,
    target: validate::AppInstallTarget,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let path = state::install_file(&target.site_id.user, &target.site_id.domain, &target.path);
    let missing = || ResponseError::new(ErrorCode::NotFound, "managed app update target not found");
    let app = state::read(&ops.fs, &path)?.ok_or_else(missing)?;
    match target.app {
        None | Some(AppUpdateRecipe::WordPress) if app.wordpress.is_some() => {
            wordpress::update_target(ops, target, deadline).await
        }
        None | Some(AppUpdateRecipe::Joomla) if app.is_joomla(&ops.fs)? => {
            joomla::update_target(ops, target, deadline).await
        }
        None | Some(AppUpdateRecipe::Laravel) if laravel::managed_project(&app) => {
            laravel::update_target(ops, target, deadline).await
        }
        _ => Err(missing()),
    }
}

pub(crate) async fn recover(ops: &Operations) {
    if let Err(error) = pending::recover_all(ops).await {
        tracing::error!(error = %error.message, "cannot discover pending quick app installs");
    }
    if let Err(error) = wordpress::recover_interrupted(ops).await {
        tracing::error!(error = %error.message, "cannot discover pending WordPress updates");
    }
}

pub(crate) async fn retry_pending(ops: &Operations) {
    let mut receipts_scanned = false;
    loop {
        recover(ops).await;
        if !receipts_scanned {
            match state::reap_orphaned_joomla_receipts(ops, Instant::now() + CLEANUP_TIMEOUT).await
            {
                Ok(()) => receipts_scanned = true,
                Err(error) => {
                    tracing::warn!(error = %error.message, "cannot remove orphaned Joomla receipts");
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

pub(crate) fn database_publication_committed(
    fs: &FsRoot,
    user: &str,
    id: &str,
) -> Result<bool, ResponseError> {
    Pending::publication_committed(fs, user, id)
}

pub(crate) fn wordpress_copy_gate_pending(fs: &FsRoot, user: &str) -> Result<bool, ResponseError> {
    Ok(Pending::load(fs, user)?.is_some_and(|record| record.wordpress_maintenance_php.is_some()))
}

pub(crate) fn database_update_pending(
    fs: &FsRoot,
    user: &str,
    db: &DbIdentity<'_>,
) -> Result<bool, ResponseError> {
    if wordpress::core_update_pending(fs, user)? {
        return Ok(true);
    }
    Ok(Pending::load(fs, user)?.is_some_and(|pending| {
        !pending.committed
            && pending
                .update_database
                .as_deref()
                .is_some_and(|name| name == db.name || name == db.db_user)
    }))
}

async fn install(
    ops: &Operations,
    input: AppInstallParams,
    password: Zeroizing<String>,
    recipe: Recipe,
    progress: impl Fn(usize, &'static str) + Send + Sync,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    Box::pin(install_with_env(
        ops,
        input,
        password,
        recipe,
        progress,
        deadline,
        &wordpress::InstallEnvironment::from_env(),
    ))
    .await
}

async fn install_with_env(
    ops: &Operations,
    input: AppInstallParams,
    password: Zeroizing<String>,
    recipe: Recipe,
    progress: impl Fn(usize, &'static str) + Send + Sync,
    deadline: Instant,
    environment: &wordpress::InstallEnvironment,
) -> Result<Value, ResponseError> {
    let db_host = environment.database_host(input.load_balanced)?;
    lpanel_proto::validate::appinstall_password(&input.app, &password)?;
    let user = &input.site_id.user;
    let domain = &input.site_id.domain;
    if input.app == "laravel" {
        laravel::require_git(&ops.fs)?;
    }
    let _account = ops.lock_account_database(user, deadline).await?;
    // A disconnected caller can reconcile after the cutoff, even if this
    // worker was waiting for the account lock when the connection ended.
    if let Some(cutoff) = input.dispatch_deadline_ns {
        let now =
            clock_gettime(ClockId::CLOCK_MONOTONIC).map_err(|error| fs_error(error.into()))?;
        if Duration::new(now.tv_sec() as u64, now.tv_nsec() as u32)
            >= Duration::from_nanos(cutoff.get())
        {
            return Err(timed_out());
        }
    }
    let _database = timeout_at(deadline, ops.database_service.read())
        .await
        .map_err(|_| timed_out())?;
    if let Some(record) = Pending::load(&ops.fs, user)? {
        if record.laravel_update.is_some() {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "Laravel update recovery is pending",
            ));
        }
        record.recover(ops, deadline).await?;
    }
    let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let (site, _) = site::active_app_site(&ops.fs, user, domain)?;
    let _wordpress_update = input
        .wordpress_copy
        .as_ref()
        .map(|_| schedule::lock_wordpress_update(&ops.fs, user).map_err(schedule::schedule_busy))
        .transpose()?;
    let copy = input
        .wordpress_copy
        .as_ref()
        .map(|input| wordpress::copy::prepare(&ops.fs, input, &site, environment, deadline))
        .transpose()?;
    let php = (input.app == "laravel" || copy.is_some())
        .then(|| laravel::Php::for_site(&ops.fs, user))
        .transpose()?;
    let identity = site.app_site_identity(&ops.fs).map_err(fs_error)?;
    let narrow_root = recipe
        .steps
        .iter()
        .any(|step| matches!(step, Step::SetDocroot { .. }));
    if input.path != "/" && narrow_root {
        return Err(ResponseError::new(
            ErrorCode::Validation,
            "this recipe requires the root path",
        ));
    }
    let replacing = copy.as_ref().is_some_and(|copy| copy.live.is_some());
    if !replacing
        && state::read(&ops.fs, &state::install_file(user, domain, &input.path))?
            .is_some_and(|installed| installed.site == identity)
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "application already recorded at this path",
        ));
    }
    let id = match &input.request_id {
        Some(id) => id.clone(),
        None => database::new_operation_lock()?,
    };
    let (project, base) = if narrow_root {
        site.app_destination(&ops.fs, "/", Path::new("public_html"))
            .map_err(fs_error)?;
        (Some(id.clone()), None)
    } else if input.path == "/" {
        (None, None)
    } else {
        state::root_install(&ops.fs, user, domain)?
            .map(|state| (state.project, state.docroot))
            .unwrap_or_default()
    };
    let root = app_root(project.as_deref(), base.as_deref());
    let target = if replacing {
        site.open_app_destination(&ops.fs, &input.path, &root)
            .and_then(|target| target.for_update(site.owner))
    } else {
        site.app_destination(&ops.fs, &input.path, &root)
    }
    .map_err(fs_error)?;
    if let Some(live) = copy.as_ref().and_then(|copy| copy.live) {
        target.check_update_source(live).map_err(fs_error)?;
    }
    let has_tls = templates::has_tls(&ops.fs, &certificate_dir(domain)).map_err(fs_error)?;
    let scheme = if has_tls { "https" } else { "http" };
    // Downloads and recipe commands work on a private tree. Release the
    // global configuration lock until the site is ready to publish.
    drop(guard);
    let queue_connection = if input.queue_worker {
        "database"
    } else {
        "sync"
    };
    let public = context! {
        app => input.app,
        version => input.version.as_str(),
        path => input.path,
        domain => domain,
        site_user => user,
        db_name => input.db_name,
        db_user => input.db_name,
        db_host => db_host,
        admin_user => input.admin_user,
        admin_email => input.admin_email,
        locale => input.locale,
        url => format!("{scheme}://{domain}{}", input.path),
        queue_connection => queue_connection,
    };
    let live_schedule = copy
        .as_ref()
        .and_then(wordpress::copy::Prepared::live_schedule);
    let mut manifest = Installed {
        id: id.clone(),
        user: user.clone(),
        domain: domain.clone(),
        site: identity,
        path: input.path.clone(),
        base: base.clone(),
        project: project.clone(),
        docroot: None,
        cron: Vec::new(),
        scheduled_from: live_schedule.map(|(_, from)| from),
        queue_limits: input.queue_limits,
        queue_worker: None,
        wordpress: (input.app == "wordpress").then_some(wordpress::InstalledWordPress {
            locale: copy
                .as_ref()
                .map_or_else(|| input.locale.clone(), |copy| copy.locale().to_owned()),
            schedule: live_schedule.map(|(schedule, _)| schedule),
            installation_id: copy
                .as_ref()
                .and_then(|copy| copy.live_installation_id.clone()),
            staging_for: copy.as_ref().and_then(|copy| copy.staging_for()),
        }),
    };
    for step in &recipe.steps {
        match step {
            Step::SetDocroot { path } => manifest.docroot = Some(path.clone()),
            Step::Cron {
                every_minutes,
                argv,
            } => manifest.cron.push(Cron {
                every_minutes: *every_minutes,
                argv: render_argv(argv, &public)?,
            }),
            Step::QueueWorker => manifest.queue_worker = Some(input.queue_worker),
            _ => (),
        }
    }
    // Reserve the maximum serialized width of the eventual start minute.
    if !manifest.cron.is_empty() {
        manifest.scheduled_from = Some(u64::MAX);
    }
    manifest.encode()?;
    let db_password = Zeroizing::new(database::new_operation_lock()?);
    let pending = Pending {
        id: id.clone(),
        site: site.clone(),
        base: base.clone(),
        project: project.clone(),
        path: input.path.clone(),
        database: None,
        update_database: None,
        publication: None,
        laravel_update: None,
        wordpress_maintenance_php: None,
        scope: None,
        committed: false,
        transactional: true,
    };
    pending.store(&ops.fs)?;
    let workspace = match Workspace::create(&ops.fs, &id, site.owner) {
        Ok(workspace) => workspace,
        Err(error) => {
            let error = fs_error(error);
            progress(0, "rollback");
            pending
                .finish(ops, None)
                .await
                .map_err(|cleanup| rollback_error(&error, cleanup))?;
            progress(0, "rollback_complete");
            return Err(error);
        }
    };
    let mut install = Install {
        ops,
        site,
        workspace: Arc::new(workspace),
        target: Arc::new(target),
        app: &input.app,
        admin_password: password,
        db_name: &input.db_name,
        db_password,
        max_user_connections: input.max_user_connections,
        php,
        resolved_version: None,
        pending,
        archive: None,
        deadline,
        state: manifest,
    };
    let ready = async {
        if let Some(copy) = &copy {
            progress(1, "copy");
            copy.apply(&mut install).await?;
        }
        for (index, step) in recipe
            .steps
            .into_iter()
            .enumerate()
            .filter(|_| copy.is_none())
        {
            if matches!(step, Step::QueueWorker) && !input.queue_worker {
                continue;
            }
            check_deadline(deadline)?;
            if let Step::Run {
                when: Some(when), ..
            } = &step
            {
                let enabled = match when {
                    Condition::OpenLiteSpeed => environment.open_lite_speed,
                    Condition::LoadBalanced => input.load_balanced,
                };
                if !enabled {
                    continue;
                }
            }
            if matches!(step, Step::WordPressLiteSpeed) && !environment.open_lite_speed {
                continue;
            }
            progress(index + 1, step.kind());
            install.step(step, &public).await?;
        }
        if install.state.wordpress.is_some() {
            if let Some(extensions) = &input.wordpress_extensions {
                for slug in &extensions.plugins {
                    if slug != "litespeed-cache" || !environment.open_lite_speed {
                        wordpress::stage_extension(&mut install, "plugin", slug).await?;
                    }
                }
                if let Some(theme) = &extensions.theme {
                    wordpress::stage_extension(&mut install, "theme", theme).await?;
                }
                for slug in &extensions.plugins {
                    if slug != "litespeed-cache" || !environment.open_lite_speed {
                        wordpress::activate_extension(&mut install, "plugin", slug).await?;
                    }
                }
                if let Some(theme) = &extensions.theme {
                    wordpress::activate_extension(&mut install, "theme", theme).await?;
                }
            }
            install
                .workspace
                .check_private_file("wp-config.php", install.site.owner)
                .map_err(fs_error)?;
        }
        let workspace = install.workspace.clone();
        let copied = copy.is_some();
        spawn_blocking(move || {
            if copied {
                workspace.sync_update_payload(deadline)
            } else {
                workspace.sync_payload(deadline)
            }
        })
        .await
        .map_err(|error| fs_error(error.into()))?
        .map_err(fs_error)?;
        ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)
    }
    .await;
    let (result, guard) = match ready {
        Ok(guard) => {
            progress(0, "publish");
            let result = install.publish(&guard, copy.as_ref()).await;
            (result, Some(guard))
        }
        Err(error) => (Err(error), None),
    };
    if result.is_err() {
        progress(0, "rollback");
    }
    let settled = async {
        let _guard = match guard {
            Some(guard) => guard,
            None if install.pending.wordpress_maintenance_php.is_some() => ConfigGuard::acquire(
                &ops.fs,
                ops.runner.as_ref(),
                Instant::now() + CLEANUP_TIMEOUT,
                &ops.recovery,
            )
            .await
            .map_err(config_error)?,
            None => return Ok(None),
        };
        let file_error = install
            .pending
            .settle_publication(&ops.fs, Some((&install.workspace, &install.target)))?;
        install.pending.settle_wordpress_gate(ops).await?;
        Ok(file_error)
    }
    .await;

    let database_created = install.pending.database.is_some();
    let maintenance_pending = install.pending.wordpress_maintenance_php.is_some();
    let cleanup = match settled {
        Ok(file_error) => install.pending.finish(ops, file_error).await,
        Err(error) => Err(error),
    };
    match (result, cleanup) {
        (Err(error), Err(cleanup)) => return Err(rollback_error(&error, cleanup)),
        (Err(error), Ok(false)) => {
            progress(0, "rollback_complete");
            return Err(error);
        }
        (Ok(()), Ok(false)) => {
            return Err(ResponseError::new(
                ErrorCode::Internal,
                "quick app commit record is missing",
            ));
        }
        (Ok(()), Err(error)) => {
            if maintenance_pending {
                return Err(error);
            }
            tracing::warn!(user, domain, error = %error.message, "committed quick app staging cleanup is pending");
        }
        _ => (),
    }
    Ok(json!({
        "app": input.app,
        "version": install.resolved_version.unwrap_or(input.version),
        "path": input.path,
        "database": database_created.then_some(&input.db_name),
    }))
}

struct Install<'a> {
    ops: &'a Operations,
    site: SiteDocroot,
    workspace: Arc<Workspace>,
    target: Arc<Destination>,
    app: &'a str,
    admin_password: Zeroizing<String>,
    db_name: &'a str,
    db_password: Zeroizing<String>,
    max_user_connections: u16,
    php: Option<laravel::Php>,
    resolved_version: Option<String>,
    pending: Pending,
    archive: Option<&'static str>,
    deadline: Instant,
    state: Installed,
}

impl Install<'_> {
    fn secret(
        &self,
        public: &TemplateValue,
        template: &str,
    ) -> Result<Zeroizing<String>, ResponseError> {
        let db_password = if self.pending.database.is_some() {
            TemplateValue::from(self.db_password.as_str())
        } else {
            TemplateValue::UNDEFINED
        };
        let vars = context! {
            admin_password => self.admin_password.as_str(),
            db_password => db_password,
            ..public.clone()
        };
        Ok(Zeroizing::new(render(template, &vars)?))
    }

    async fn step(&mut self, step: Step, public: &TemplateValue) -> Result<(), ResponseError> {
        match step {
            Step::ComposerProject => {
                let php = self.php.as_ref().ok_or_else(invalid_recipe)?;
                let launcher = self
                    .workspace
                    .write_launcher(
                        include_bytes!("../recipes/laravel-composer.php"),
                        self.site.owner.gid,
                    )
                    .map_err(fs_error)?;
                let argv = php
                    .scope_command()
                    .chain([
                        launcher.into_os_string(),
                        render("{{ version }}", public)?.into(),
                        php.version.as_str().into(),
                    ])
                    .collect();
                let output = self.run_step(argv, None, 300, 512).await?;
                let text = String::from_utf8_lossy(&output.stdout);
                let version = text
                    .lines()
                    .find_map(|line| line.strip_prefix("LPANEL_LARAVEL_VERSION="))
                    .map(|version| version.strip_prefix('v').unwrap_or(version))
                    .filter(|version| stable_release_version(version).is_ok())
                    .ok_or_else(|| {
                        ResponseError::new(
                            ErrorCode::CommandFailed,
                            "Composer did not report the Laravel project version",
                        )
                    })?;
                self.resolved_version = Some(version.to_owned());
            }
            Step::Download {
                url,
                checksum_url,
                checksum_format,
            } => {
                self.download(
                    &render(&url, public)?,
                    &render(&checksum_url, public)?,
                    checksum_format,
                )
                .await?;
            }
            Step::WordPressDownload => {
                let url = wordpress::archive_url(
                    &render("{{ version }}", public)?,
                    &render("{{ locale }}", public)?,
                )?;
                self.download(&url, &format!("{url}.sha1"), ChecksumFormat::WordPressSha1)
                    .await?;
            }
            Step::WordPressLiteSpeed => {
                check_download_identity(self.site.owner)?;
                wordpress::install_litespeed(
                    self.ops,
                    self.deadline,
                    &self.workspace,
                    self.site.owner,
                )
                .await?;
            }
            Step::Extract { strip_components } => {
                let archive = self.archive.take().ok_or_else(invalid_recipe)?;
                let path = self.workspace.path(archive).map_err(fs_error)?;
                let format = format!("--strip-components={strip_components}");
                let argv = vec![
                    "/usr/bin/tar".into(),
                    "--extract".into(),
                    "--file".into(),
                    path.into_os_string(),
                    "--no-same-owner".into(),
                    "--no-same-permissions".into(),
                    format.into(),
                ];
                self.run_step(argv, None, 90, 256).await?;
                fs::remove_file(self.workspace.root_path(archive)).map_err(fs_error)?;
            }
            Step::CreateDatabase => {
                self.pending.database = Some(PendingDatabase {
                    name: self.db_name.to_owned(),
                    legacy_password: None,
                });
                self.pending.store(&self.ops.fs)?;
                database::app_database(
                    self.ops,
                    &DbIdentity {
                        name: self.db_name,
                        db_user: self.db_name,
                    },
                    &self.pending.id,
                    database::AppDatabaseAction::Create {
                        password: &self.db_password,
                        limit: self.max_user_connections,
                    },
                    self.deadline,
                )
                .await?;
            }
            Step::Run {
                argv,
                stdin,
                timeout_seconds,
                memory_mb,
                ..
            } => {
                let argv = render_argv(&argv, public)?;
                let argv = match &self.php {
                    Some(php) if argv[0] == "/usr/bin/php" => php
                        .scope_command()
                        .chain(argv.into_iter().skip(1).map(Into::into))
                        .collect(),
                    _ => argv.into_iter().map(Into::into).collect(),
                };
                let input = stdin
                    .map(|input| self.secret(public, &input))
                    .transpose()?
                    .map(|value| Zeroizing::new(value.as_bytes().to_vec()));
                self.run_step(argv, input, timeout_seconds, memory_mb)
                    .await?;
            }
            Step::WriteFile {
                path,
                contents,
                private,
            } => {
                let contents = if private {
                    self.secret(public, &contents)?
                } else {
                    Zeroizing::new(render(&contents, public)?)
                };
                let mode = if private { 0o600 } else { 0o644 };
                self.workspace
                    .write_file(&path, contents.as_bytes(), mode, self.site.owner)
                    .map_err(fs_error)?;
            }
            Step::SetDocroot { .. } | Step::Cron { .. } | Step::QueueWorker => (),
            Step::Cleanup { path } => {
                self.run_step(
                    ["/usr/bin/rm", "-rf", "--one-file-system", "--", &path]
                        .map(OsString::from)
                        .into(),
                    None,
                    30,
                    64,
                )
                .await?;
            }
        }
        Ok(())
    }

    async fn download(
        &mut self,
        url: &str,
        checksum_url: &str,
        format: ChecksumFormat,
    ) -> Result<(), ResponseError> {
        self.archive = Some(
            Download {
                ops: self.ops,
                workspace: &self.workspace,
                pending: &mut self.pending,
                deadline: self.deadline,
            }
            .verified(url, checksum_url, format)
            .await?,
        );
        Ok(())
    }

    async fn run_step(
        &mut self,
        argv: Vec<OsString>,
        input: Option<Zeroizing<Vec<u8>>>,
        seconds: u64,
        memory: u32,
    ) -> Result<Output, ResponseError> {
        let workdir = self.workspace.path("payload").map_err(fs_error)?;
        let home = self.workspace.path("home").map_err(fs_error)?;
        let command = ScopedCommand {
            workdir: &workdir,
            home: &home,
            owner: self.site.owner,
            argv,
            input,
            input_file: None,
            output: None,
            seconds,
            memory,
            cleanup_timeout: CLEANUP_TIMEOUT,
        };
        self.run_scoped(command).await
    }

    async fn run_scoped(&mut self, command: ScopedCommand<'_>) -> Result<Output, ResponseError> {
        self.pending
            .run_scoped(self.ops, command, self.deadline)
            .await
    }

    async fn publish(
        &mut self,
        guard: &ConfigGuard,
        copy: Option<&wordpress::copy::Prepared<'_>>,
    ) -> Result<(), ResponseError> {
        let fs = &self.ops.fs;
        let (site, names) = site::active_app_site(fs, &self.site.user, &self.site.domain)?;
        if let Some(php) = &self.php
            && laravel::Php::for_site(fs, &site.user)? != *php
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "site PHP-FPM version changed during application setup",
            ));
        }
        if copy.is_some() && !inventory::https(fs, &site.domain)? {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "WordPress copy destination lost HTTPS during setup",
            ));
        }
        if site.owner != self.site.owner
            || site.app_site_identity(fs).map_err(fs_error)? != self.state.site
            || (self.pending.path != "/"
                && state::docroot(fs, &site.user, &site.domain)?
                    != state::project_docroot(
                        &site.user,
                        &site.domain,
                        self.state.project.as_deref(),
                        self.state.base.as_deref(),
                    ))
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "site document root changed during installation",
            ));
        }
        if let Some(docroot) = &self.state.docroot {
            site.app_destination(fs, "/", Path::new("public_html"))
                .map_err(fs_error)?;
            self.workspace
                .check_docroot(docroot, self.site.owner)
                .map_err(fs_error)?;
        }
        let mut txn = ConfigTxn::new(fs.clone());
        let docroot = match &self.state.docroot {
            Some(subdirectory) => state::project_docroot(
                &site.user,
                &site.domain,
                self.state.project.as_deref(),
                Some(subdirectory),
            ),
            None => state::docroot(fs, &self.site.user, &self.site.domain)?,
        };
        if !self.state.cron.is_empty() {
            self.state.scheduled_from = Some(current_minute()?.saturating_add(1));
        }
        self.state.stage(fs, &mut txn)?;
        if self.state.worker_enabled() {
            queue::stage_worker(
                fs,
                &mut txn,
                &site,
                &self.state,
                self.php.as_ref().ok_or_else(invalid_recipe)?,
            )?;
        }
        if self.app == "joomla" {
            self.state.stage_joomla_receipt(&mut txn)?;
        }
        if let Some(copy) = copy {
            copy.stage_publication_gate(
                self,
                guard,
                &mut txn,
                &site,
                names.attachments(),
                &docroot,
            )
            .await?;
        } else {
            stage_app_vhost(fs, &mut txn, &site, names.attachments(), &docroot)?;
        }

        let publication = self.workspace.publication(&self.target).map_err(fs_error)?;
        self.pending.publication = Some(publication.clone());
        self.pending.store(fs)?;
        // A narrowed project is a sibling of public_html so old nginx
        // workers cannot serve its private files during the exchange.
        txn.stage_app(StagedApp {
            record: AppPublication {
                id: self.pending.id.clone(),
                site,
                identity: self.state.site,
                path: self.pending.path.clone(),
                project: self.state.project.clone(),
                base: self.state.base.clone(),
                docroot: self.state.docroot.clone(),
                files: publication,
            },
            workspace: self.workspace.clone(),
            target: self.target.clone(),
        });
        txn.apply_locked(
            guard,
            self.ops.runner.as_ref(),
            self.deadline,
            &self.ops.recovery,
        )
        .await
        .map_err(config_error)
    }
}

fn stage_app_vhost(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    site: &SiteDocroot,
    attachments: SiteAttachments<'_>,
    docroot: &str,
) -> Result<(), ResponseError> {
    let has_tls = templates::has_tls(fs, &certificate_dir(&site.domain)).map_err(fs_error)?;
    let mut vhost = render_vhost_with_root(
        fs,
        &site.user,
        &site.domain,
        attachments,
        false,
        has_tls,
        docroot,
    )?;
    let traffic_id = site::traffic_identity(fs, &site.user, &site.domain)?;
    crate::traffic::preserve_logging(&mut vhost.contents, &site.domain, traffic_id.as_deref())?;
    txn.stage(&vhost.path, vhost.contents, 0o644, site::agent_owner())
        .map_err(fs_error)?;
    txn.require_active_services();
    site::test_nginx(txn);
    site::add_nginx_apply(txn, &vhost.path, "reload")
}

struct Download<'a> {
    ops: &'a Operations,
    workspace: &'a Workspace,
    pending: &'a mut Pending,
    deadline: Instant,
}

impl Download<'_> {
    async fn verified(
        &mut self,
        url: &str,
        checksum_url: &str,
        checksum_format: ChecksumFormat,
    ) -> Result<&'static str, ResponseError> {
        let name = download_name(url)?;
        download_name(checksum_url)?;
        let archive = [
            "package.tar.gz",
            "package.tar.bz2",
            "package.tar.xz",
            "package.tar",
            "package.zip",
        ]
        .into_iter()
        .find(|extension| name.ends_with(extension.trim_start_matches("package")))
        .ok_or_else(invalid_recipe)?;
        let (algorithm, checksum_limit, checksum_name) = match checksum_format {
            ChecksumFormat::Text => (&SHA256, 8192, "checksum"),
            ChecksumFormat::GithubRelease => (&SHA256, 128 * 1024, "SHA-256"),
            ChecksumFormat::WordPressSha1 => (&SHA1_FOR_LEGACY_USE_ONLY, 8192, "checksum"),
        };
        let cacheable = matches!(checksum_format, ChecksumFormat::GithubRelease);
        let owner = self.pending.site.owner;
        let downloader = match checksum_format {
            ChecksumFormat::GithubRelease | ChecksumFormat::WordPressSha1 => {
                // Both inputs to verification must be isolated from the site UID.
                check_download_identity(owner)?;
                VENDOR_DOWNLOAD_OWNER
            }
            ChecksumFormat::Text => owner,
        };
        let cached = if cacheable {
            self.ops
                .joomla_checksums
                .lock()
                .await
                .get(url, Instant::now())
        } else {
            None
        };
        let checksum = if cached.is_none() {
            Some(
                self.fetch(checksum_url, "checksum", checksum_limit, downloader)
                    .await?,
            )
        } else {
            None
        };
        let mut file = self
            .fetch(url, "download", ARCHIVE_LIMIT, downloader)
            .await?;
        let mut verified = self.workspace.staging_file(archive).map_err(fs_error)?;
        let checksum_path = self.workspace.root_path("checksum");
        let download_path = self.workspace.root_path("download");
        let name = name.to_owned();
        let archive_url = url.to_owned();
        let deadline = self.deadline;
        let remember = spawn_blocking(move || -> Result<Option<String>, ResponseError> {
            let (expected, fetched) = if let Some(mut checksum) = checksum {
                checksum.rewind().map_err(fs_error)?;
                let mut metadata = String::new();
                checksum
                    .take(checksum_limit + 1)
                    .read_to_string(&mut metadata)
                    .map_err(fs_error)?;
                if metadata.len() as u64 > checksum_limit {
                    return Err(invalid_recipe());
                }
                let digest = match checksum_format {
                    ChecksumFormat::Text | ChecksumFormat::WordPressSha1 => {
                        checksum_for(&metadata, &name, algorithm.output_len() * 2)
                            .map(str::to_owned)
                    }
                    ChecksumFormat::GithubRelease => {
                        github_asset_checksum(&metadata, &name, &archive_url)
                    }
                };
                (digest, true)
            } else {
                (cached, false)
            };
            let expected = expected.ok_or_else(|| {
                ResponseError::new(
                    ErrorCode::CommandFailed,
                    format!("vendor archive {checksum_name} is invalid"),
                )
            })?;
            file.rewind().map_err(fs_error)?;
            let mut digest = Context::new(algorithm);
            let mut buffer = [0; 32 * 1024];
            let mut size = 0;
            loop {
                check_deadline(deadline)?;
                let count = file.read(&mut buffer).map_err(fs_error)?;
                if count == 0 {
                    break;
                }
                size += count as u64;
                if size > ARCHIVE_LIMIT {
                    return Err(fs_error(io::Error::other(
                        "application archive exceeds size limit",
                    )));
                }
                digest.update(&buffer[..count]);
                verified.write_all(&buffer[..count]).map_err(fs_error)?;
            }
            if size == 0
                || !HEXLOWER
                    .encode(digest.finish().as_ref())
                    .eq_ignore_ascii_case(&expected)
            {
                return Err(ResponseError::new(
                    ErrorCode::CommandFailed,
                    format!("application archive {checksum_name} mismatch"),
                ));
            }
            // Extraction opens the verified copy. The downloader was never
            // given a writable descriptor for this inode.
            nix::unistd::fchown(&verified, None, Some(nix::unistd::Gid::from_raw(owner.gid)))
                .map_err(|error| fs_error(error.into()))?;
            verified
                .set_permissions(fs::Permissions::from_mode(0o440))
                .map_err(fs_error)?;
            fs::remove_file(download_path).map_err(fs_error)?;
            if fetched {
                fs::remove_file(checksum_path).map_err(fs_error)?;
            }
            Ok((fetched && cacheable).then_some(expected))
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        if let Some(digest) = remember {
            self.ops
                .joomla_checksums
                .lock()
                .await
                .remember(url.to_owned(), digest, Instant::now());
        }
        Ok(archive)
    }

    async fn fetch(
        &mut self,
        url: &str,
        name: &str,
        limit: u64,
        downloader: Owner,
    ) -> Result<File, ResponseError> {
        let file = self.workspace.staging_file(name).map_err(fs_error)?;
        let command = fetch_command(
            url,
            file.try_clone().map_err(fs_error)?,
            limit,
            downloader,
            true,
        );
        self.pending
            .run_scoped(self.ops, command, self.deadline)
            .await?;
        Ok(file)
    }
}

fn fetch_command(
    url: &str,
    output: File,
    limit: u64,
    owner: Owner,
    redirects: bool,
) -> ScopedCommand<'static> {
    let size = limit.to_string();
    let mut argv = vec![
        "/usr/bin/curl",
        "--disable",
        "--fail",
        "--silent",
        "--show-error",
    ];
    if redirects {
        argv.extend(["--location", "--max-redirs", "5", "--proto-redir", "=https"]);
    }
    argv.extend([
        "--proto",
        "=https",
        "--connect-timeout",
        "10",
        "--max-time",
        "20",
        "--max-filesize",
        &size,
        "--",
        url,
    ]);
    // curl inherits the root-owned output descriptor.
    ScopedCommand {
        workdir: Path::new("/"),
        home: Path::new("/nonexistent"),
        owner,
        argv: argv.into_iter().map(OsString::from).collect(),
        input: None,
        input_file: None,
        output: Some((output, limit)),
        seconds: 20,
        memory: 64,
        cleanup_timeout: CLEANUP_TIMEOUT,
    }
}

pub(crate) struct ScopedCommand<'a> {
    pub(crate) workdir: &'a Path,
    pub(crate) home: &'a Path,
    pub(crate) owner: Owner,
    pub(crate) argv: Vec<OsString>,
    pub(crate) input: Option<Zeroizing<Vec<u8>>>,
    pub(crate) input_file: Option<File>,
    pub(crate) output: Option<(File, u64)>,
    pub(crate) seconds: u64,
    pub(crate) memory: u32,
    pub(crate) cleanup_timeout: Duration,
}

impl ScopedCommand<'_> {
    async fn run(
        self,
        ops: &Operations,
        deadline: Instant,
        unit: &str,
        unsettled: &mut bool,
    ) -> Result<Output, ResponseError> {
        let output = self
            .run_to_completion(ops, deadline, unit, unsettled, false)
            .await?;
        if !output.status.success() {
            return Err(command_failed("application command", &output));
        }
        Ok(output)
    }

    pub(crate) async fn run_to_completion(
        self,
        ops: &Operations,
        deadline: Instant,
        unit: &str,
        unsettled: &mut bool,
        keep_timeout_output: bool,
    ) -> Result<Output, ResponseError> {
        check_deadline(deadline)?;
        let user = format!("--reuid={}", self.owner.uid);
        let group = format!("--regid={}", self.owner.gid);
        if self.owner.uid < 1000 || self.owner.gid < 1000 {
            return Err(ResponseError::new(
                ErrorCode::Internal,
                "invalid application execution identity",
            ));
        }
        let file_limit = self
            .output
            .as_ref()
            .map_or(268_435_456, |(_, limit)| *limit);
        let args = [
            "--scope".to_owned(),
            "--slice=system.slice".to_owned(),
            "--quiet".to_owned(),
            "--collect".to_owned(),
            "--no-ask-password".to_owned(),
            format!("--unit={unit}"),
            "--description=LUDOM PANEL hosting command".to_owned(),
            format!("--property=MemoryMax={}M", self.memory),
            format!("--property=RuntimeMaxSec={}s", self.seconds),
            "--property=TasksMax=64".to_owned(),
            "--property=TimeoutStopSec=5s".to_owned(),
            "--".to_owned(),
            "/usr/bin/setpriv".to_owned(),
            user,
            group,
            "--clear-groups".to_owned(),
            "--no-new-privs".to_owned(),
            "--".to_owned(),
            "/usr/bin/prlimit".to_owned(),
            format!("--fsize={file_limit}:{file_limit}"),
            "--".to_owned(),
            "/usr/bin/env".to_owned(),
        ];
        let program = "/usr/bin/systemd-run";
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(self.seconds + 5));
        let mut command = Command::new(program, timeout)
            .clear_environment()
            .args(args)
            .args([
                env_arg("--chdir=", self.workdir),
                env_arg("HOME=", self.home),
                env_arg("TMPDIR=", self.home),
                "PATH=/usr/bin:/bin:/opt/lpanel/tools/bin".into(),
                "WP_CLI_CONFIG_PATH=/dev/null".into(),
            ])
            .args(self.argv);
        if let Some(input) = self.input {
            command = command.input(input);
        }
        if let Some(file) = self.input_file {
            command = command.with_input_file(file);
        }
        if let Some((file, _)) = self.output {
            command = command.with_output_file(file);
        }
        if keep_timeout_output {
            command = command.keep_timeout_output();
        }
        let result = ops.runner.run(&command).await;
        // The direct child can exit with descendants still in its scope.
        if let Err(error) = stop_transient_unit(
            ops.runner.as_ref(),
            unit,
            Instant::now() + self.cleanup_timeout,
        )
        .await
        {
            *unsettled = true;
            tracing::error!(%unit, %error, "cannot verify application scope shutdown");
            return Err(ResponseError::new(
                ErrorCode::Internal,
                "cannot verify application scope shutdown",
            ));
        }
        result.map_err(|error| crate::operations::command_error(program, error))
    }
}

fn env_arg(prefix: &str, path: &Path) -> OsString {
    let mut value = OsString::from(prefix);
    value.push(path);
    value
}

fn download_name(url: &str) -> Result<&str, ResponseError> {
    let valid = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split_once('/'))
        .filter(|(host, path)| {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
                && recipe::relative_path(path)
        });
    valid
        .and_then(|(_, path)| path.rsplit('/').next())
        .ok_or_else(invalid_recipe)
}

fn valid_sha256(checksum: &str) -> bool {
    checksum.len() == 64 && checksum.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn checksum_for<'a>(contents: &'a str, archive: &str, hex_len: usize) -> Option<&'a str> {
    let valid = |checksum: &str| {
        checksum.len() == hex_len && checksum.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    if valid(contents.trim()) {
        return Some(contents.trim());
    }
    let mut matches = contents.lines().filter_map(|line| {
        let (checksum, name) = line.trim().split_once(char::is_whitespace)?;
        (valid(checksum) && name.trim().trim_start_matches('*') == archive).then_some(checksum)
    });
    let checksum = matches.next()?;
    matches.next().is_none().then_some(checksum)
}

fn github_asset_checksum(contents: &str, name: &str, url: &str) -> Option<String> {
    let release: Value = serde_json::from_str(contents).ok()?;
    if release["draft"].as_bool()? || release["prerelease"].as_bool()? {
        return None;
    }
    let mut assets = release["assets"]
        .as_array()?
        .iter()
        .filter(|asset| asset["name"].as_str() == Some(name));
    let asset = assets.next()?;
    if assets.next().is_some() || asset["browser_download_url"].as_str()? != url {
        return None;
    }
    let digest = if asset["digest"].is_null() {
        // Older Joomla releases publish the SHA-256 only in the release notes.
        release_notes_checksum(release["body"].as_str()?, url)?
    } else {
        asset["digest"].as_str()?.strip_prefix("sha256:")?
    };
    valid_sha256(digest).then(|| digest.to_owned())
}

fn release_notes_checksum<'a>(notes: &'a str, url: &str) -> Option<&'a str> {
    let link_suffix = format!("]({url})");
    let mut rows = notes.lines().filter_map(|line| {
        let (link, checksum) = line.trim().strip_prefix('|')?.split_once('|')?;
        (link.trim().starts_with('[') && link.trim().ends_with(&link_suffix)).then_some(checksum)
    });
    let checksum = rows.next()?.trim().strip_suffix('|')?.trim();
    if rows.next().is_some() {
        return None;
    }
    checksum.strip_prefix('`')?.strip_suffix('`')
}

fn check_deadline(deadline: Instant) -> Result<(), ResponseError> {
    if Instant::now() >= deadline {
        Err(timed_out())
    } else {
        Ok(())
    }
}

fn rollback_error(original: &ResponseError, error: ResponseError) -> ResponseError {
    ResponseError::new(
        ErrorCode::Internal,
        format!(
            "{}; rollback incomplete: {}",
            original.message, error.message
        ),
    )
}

fn fs_error(error: io::Error) -> ResponseError {
    let code = match error.kind() {
        io::ErrorKind::AlreadyExists => ErrorCode::Conflict,
        io::ErrorKind::NotFound => ErrorCode::NotFound,
        _ => ErrorCode::Internal,
    };
    ResponseError::new(code, format!("app install filesystem: {error}"))
}
