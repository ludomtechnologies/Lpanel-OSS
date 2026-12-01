mod laravel;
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
    validate::{AppInstallParams, DbIdentity, stable_release_version},
};
use minijinja::{Value as TemplateValue, context};
use ring::digest::{Algorithm, Context, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use serde_json::{Value, json};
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
        appinstall::{AppPublication, Destination, StagedApp, Workspace, app_root},
    },
    operations::{Operations, command_failed, timed_out},
    site,
    templates::{self, certificate_dir, render_vhost_with_root},
};
use pending::{Pending, PendingDatabase};
pub(crate) use queue::{restore_workers, set_worker, stage_account_workers};
pub(crate) use recipe::relative_path;
use recipe::{Condition, Cron, Recipe, Step, invalid_recipe, render, render_argv};
use schedule::current_minute;
pub(crate) use schedule::{lock_schedule_account, lock_schedule_account_for_resume, tick};
use state::Installed;
pub(crate) use state::{
    docroot, is_install_manifest, stage_account_removal, stage_site_removal,
    verify_install_manifest,
};

const INSTALL_TIMEOUT: Duration = Duration::from_secs(150);
const LARAVEL_INSTALL_TIMEOUT: Duration = Duration::from_secs(420);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(25);
const ARCHIVE_LIMIT: u64 = 128 * 1024 * 1024;
const VENDOR_DOWNLOAD_OWNER: Owner = Owner {
    uid: 65534,
    gid: 65534,
};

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

pub(crate) async fn recover(ops: &Operations) {
    if let Err(error) = pending::recover_all(ops).await {
        tracing::error!(error = %error.message, "cannot discover pending quick app installs");
    }
    if let Err(error) = wordpress::recover_interrupted(ops).await {
        tracing::error!(error = %error.message, "cannot discover pending WordPress updates");
    }
}

pub(crate) async fn retry_pending(ops: &Operations) {
    loop {
        recover(ops).await;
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

async fn install(
    ops: &Operations,
    input: AppInstallParams,
    password: Zeroizing<String>,
    recipe: Recipe,
    progress: impl Fn(usize, &'static str) + Send + Sync,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    install_with_env(
        ops,
        input,
        password,
        recipe,
        progress,
        deadline,
        &wordpress::InstallEnvironment::from_env(),
    )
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
    let user = &input.site_id.user;
    let domain = &input.site_id.domain;
    if input.app == "laravel" {
        laravel::require_git(&ops.fs)?;
    }
    let _account = ops.lock_account_database(user, deadline).await?;
    let _database = timeout_at(deadline, ops.database_service.read())
        .await
        .map_err(|_| timed_out())?;
    if let Some(record) = Pending::load(&ops.fs, user)? {
        record.recover(ops, deadline).await?;
    }
    let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let (site, _) = site::active_app_site(&ops.fs, user, domain)?;
    let php = (input.app == "laravel")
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
    if state::read(&ops.fs, &state::install_file(user, domain, &input.path))?
        .is_some_and(|installed| installed.site == identity)
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "application already recorded at this path",
        ));
    }
    let id = database::new_operation_lock()?;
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
    let target = site
        .app_destination(&ops.fs, &input.path, &root)
        .map_err(fs_error)?;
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
        scheduled_from: None,
        queue_limits: input.queue_limits,
        queue_worker: None,
        wordpress: (input.app == "wordpress").then_some(wordpress::InstalledWordPress {
            locale: input.locale.clone(),
            schedule: None,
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
    manifest.scheduled_from = (!manifest.cron.is_empty()).then_some(u64::MAX);
    manifest.encode()?;
    let db_password = Zeroizing::new(database::new_operation_lock()?);
    let pending = Pending {
        id: id.clone(),
        site: site.clone(),
        base: base.clone(),
        project: project.clone(),
        path: input.path.clone(),
        database: None,
        publication: None,
        scope: None,
        committed: false,
        transactional: true,
    };
    pending.store(&ops.fs)?;
    let workspace = match Workspace::create(&ops.fs, &id, site.owner) {
        Ok(workspace) => workspace,
        Err(error) => {
            let error = fs_error(error);
            pending
                .finish(ops, None)
                .await
                .map_err(|cleanup| rollback_error(&error, cleanup))?;
            return Err(error);
        }
    };
    let mut install = Install {
        ops,
        site,
        workspace: Arc::new(workspace),
        target: Arc::new(target),
        admin_password: password,
        db_name: &input.db_name,
        db_password,
        php,
        resolved_version: None,
        pending,
        archive: None,
        deadline,
        state: manifest,
    };
    let ready = async {
        for (index, step) in recipe.steps.into_iter().enumerate() {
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
            install
                .workspace
                .check_private_file("wp-config.php", install.site.owner)
                .map_err(fs_error)?;
        }
        let workspace = install.workspace.clone();
        spawn_blocking(move || workspace.sync_payload(deadline))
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
            let result = install.publish(&guard).await;
            (result, Some(guard))
        }
        Err(error) => (Err(error), None),
    };
    if result.is_err() {
        progress(0, "rollback");
    }
    let settled = match guard {
        Some(_guard) => install
            .pending
            .settle_publication(&ops.fs, Some((&install.workspace, &install.target))),
        None => Ok(None),
    };

    let database_created = install.pending.database.is_some();
    let cleanup = match settled {
        Ok(file_error) => install.pending.finish(ops, file_error).await,
        Err(error) => Err(error),
    };
    match (result, cleanup) {
        (Err(error), Err(cleanup)) => return Err(rollback_error(&error, cleanup)),
        (Err(error), Ok(false)) => return Err(error),
        (Ok(()), Ok(false)) => {
            return Err(ResponseError::new(
                ErrorCode::Internal,
                "quick app commit record is missing",
            ));
        }
        (Ok(()), Err(error)) => {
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
    admin_password: Zeroizing<String>,
    db_name: &'a str,
    db_password: Zeroizing<String>,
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
            Step::Download { url, checksum_url } => {
                self.download(
                    &render(&url, public)?,
                    &render(&checksum_url, public)?,
                    &SHA256,
                    self.site.owner,
                )
                .await?;
            }
            Step::WordPressDownload => {
                wordpress::check_download_identity(self.site.owner)?;
                let url = wordpress::archive_url(
                    &render("{{ version }}", public)?,
                    &render("{{ locale }}", public)?,
                )?;
                // The checksum fetch must also be isolated from the site UID.
                self.download(
                    &url,
                    &format!("{url}.sha1"),
                    &SHA1_FOR_LEGACY_USE_ONLY,
                    VENDOR_DOWNLOAD_OWNER,
                )
                .await?;
            }
            Step::WordPressLiteSpeed => {
                wordpress::check_download_identity(self.site.owner)?;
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
                    database::AppDatabaseAction::Create(&self.db_password),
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
        algorithm: &'static Algorithm,
        downloader: Owner,
    ) -> Result<(), ResponseError> {
        let name = download_name(url)?;
        download_name(checksum_url)?;
        let archive = [
            "package.tar.gz",
            "package.tar.bz2",
            "package.tar.xz",
            "package.tar",
        ]
        .into_iter()
        .find(|extension| name.ends_with(extension.trim_start_matches("package")))
        .ok_or_else(invalid_recipe)?;
        let mut checksum = self
            .fetch(checksum_url, "checksum", 8192, downloader)
            .await?;
        let mut file = self
            .fetch(url, "download", ARCHIVE_LIMIT, downloader)
            .await?;
        let mut verified = self.workspace.staging_file(archive).map_err(fs_error)?;
        let checksum_path = self.workspace.root_path("checksum");
        let download_path = self.workspace.root_path("download");
        let name = name.to_owned();
        let deadline = self.deadline;
        let owner = self.site.owner;
        spawn_blocking(move || -> Result<(), ResponseError> {
            checksum.rewind().map_err(fs_error)?;
            let mut expected = String::new();
            checksum
                .take(8193)
                .read_to_string(&mut expected)
                .map_err(fs_error)?;
            if expected.len() > 8192 {
                return Err(invalid_recipe());
            }
            let expected =
                checksum_for(&expected, &name, algorithm.output_len() * 2).ok_or_else(|| {
                    ResponseError::new(
                        ErrorCode::CommandFailed,
                        "vendor archive checksum is invalid",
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
                    .eq_ignore_ascii_case(expected)
            {
                return Err(ResponseError::new(
                    ErrorCode::CommandFailed,
                    "application archive checksum mismatch",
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
            fs::remove_file(checksum_path).map_err(fs_error)
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        self.archive = Some(archive);
        Ok(())
    }

    async fn fetch(
        &mut self,
        url: &str,
        name: &str,
        limit: u64,
        owner: Owner,
    ) -> Result<File, ResponseError> {
        let file = self.workspace.staging_file(name).map_err(fs_error)?;
        let output = file.try_clone().map_err(fs_error)?;
        self.run_scoped(fetch_command(url, output, limit, owner, true))
            .await?;
        Ok(file)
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
            output: None,
            seconds,
            memory,
            cleanup_timeout: CLEANUP_TIMEOUT,
        };
        self.run_scoped(command).await
    }

    async fn run_scoped(&mut self, command: ScopedCommand<'_>) -> Result<Output, ResponseError> {
        let id = database::new_operation_lock()?;
        self.pending.scope = Some(id.clone());
        self.pending.store(&self.ops.fs)?;
        let mut unsettled = false;
        let result = command
            .run(self.ops, self.deadline, &Pending::unit(&id), &mut unsettled)
            .await;
        if !unsettled {
            self.pending.scope = None;
            self.pending.store(&self.ops.fs)?;
        }
        result
    }

    async fn publish(&mut self, guard: &ConfigGuard) -> Result<(), ResponseError> {
        let fs = &self.ops.fs;
        let (site, names) = site::active_app_site(fs, &self.site.user, &self.site.domain)?;
        if let Some(php) = &self.php
            && laravel::Php::for_site(fs, &site.user)? != *php
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "site PHP-FPM version changed during Laravel installation",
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
        let has_tls =
            templates::has_tls(fs, &certificate_dir(&self.site.domain)).map_err(fs_error)?;
        let vhost = render_vhost_with_root(
            &self.site.user,
            &self.site.domain,
            &names[1..],
            false,
            has_tls,
            &docroot,
        )?;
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
        txn.stage(&vhost.path, vhost.contents, 0o644, site::agent_owner())
            .map_err(fs_error)?;
        txn.require_active_services();
        site::test_nginx(&mut txn);
        site::add_nginx_apply(&mut txn, &vhost.path, "reload")?;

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
        output: Some((output, limit)),
        seconds: 20,
        memory: 64,
        cleanup_timeout: CLEANUP_TIMEOUT,
    }
}

struct ScopedCommand<'a> {
    workdir: &'a Path,
    home: &'a Path,
    owner: Owner,
    argv: Vec<OsString>,
    input: Option<Zeroizing<Vec<u8>>>,
    output: Option<(File, u64)>,
    seconds: u64,
    memory: u32,
    cleanup_timeout: Duration,
}

impl ScopedCommand<'_> {
    async fn run(
        self,
        ops: &Operations,
        deadline: Instant,
        unit: &str,
        unsettled: &mut bool,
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
            "--quiet".to_owned(),
            "--collect".to_owned(),
            "--no-ask-password".to_owned(),
            format!("--unit={unit}"),
            "--description=Lpanel quick app command".to_owned(),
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
        if let Some((file, _)) = self.output {
            command = command.with_output_file(file);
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
        let output = result.map_err(|error| crate::operations::command_error(program, error))?;
        if !output.status.success() {
            return Err(command_failed("application command", &output));
        }
        Ok(output)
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
