use std::{
    ffi::OsString,
    fs::{self as std_fs, File},
    io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{task::spawn_blocking, time::Instant};

use super::{
    CLEANUP_TIMEOUT, Installed, Pending, ScopedCommand, check_deadline, env_arg, fs_error,
    inventory, queue, rollback_error, schedule, state, wordpress,
};
use crate::{
    account::config_error,
    config_txn::{AppTree, ConfigError, ConfigTxn, queue as queue_control},
    database,
    fs_root::{
        FsRoot, SiteDocroot,
        appinstall::{Identity, Workspace, app_root, open_directory, read_app_metadata},
    },
    operations::{Operations, ServiceState},
    site,
};

const COMPOSER: &[u8] = include_bytes!("../../recipes/laravel-composer.php");
const BOOT: &[u8] = include_bytes!("../../recipes/laravel-boot.php");
const BOOT_LAUNCHER: &str = "laravel-boot.php";
const UPDATE_TIMEOUT: Duration = Duration::from_secs(450);

pub(super) fn managed_project(app: &Installed) -> bool {
    app.path == "/" && app.project.is_some() && app.docroot.as_deref() == Some("public")
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Publication {
    pub(super) project: String,
    pub(super) site: Identity,
    pub(super) files: Option<AppTree>,
    // Older pending records can carry two individual cache manifests.
    #[serde(default)]
    pub(super) manifests: Option<AppTree>,
    #[serde(default)]
    pub(super) restart_queue: bool,
    #[serde(default)]
    pub(super) maintenance_php: Option<String>,
}

impl Publication {
    pub fn valid(&self) -> bool {
        database::valid_operation_lock(&self.project)
            && self
                .files
                .as_ref()
                .is_none_or(AppTree::is_laravel_dependencies)
            && self
                .manifests
                .as_ref()
                .is_none_or(AppTree::is_laravel_manifests)
            && self
                .maintenance_php
                .as_ref()
                .is_none_or(|version| validate::php_version_name(version).is_ok())
    }

    pub async fn settle(
        &self,
        ops: &Operations,
        pending: &mut Pending,
    ) -> Result<(), ResponseError> {
        let fs = &ops.fs;
        let manifest = state::root_install(fs, &pending.site.user, &pending.site.domain)?;
        let Some(app) = manifest
            .filter(|app| app.site == self.site && app.project.as_deref() == Some(&self.project))
        else {
            // A managed deletion or replacement superseded the old journal.
            return Ok(());
        };
        let unit = queue::unit(&app.user, &app.domain);
        let runner = ops.runner.as_ref();
        let restore_worker = self.restart_queue && queue::unit_exists(fs, &unit)?;
        if !pending.committed && (self.files.is_some() || self.manifests.is_some()) {
            if restore_worker {
                // A start attempt may have reached systemd even if verification failed.
                queue_control::stop_units(
                    runner,
                    &[&unit],
                    Instant::now() + queue_control::LIFECYCLE_TIMEOUT,
                )
                .await
                .map_err(config_error)?;
            }
            let workspace = Workspace::open(fs, &pending.id)
                .map_err(fs_error)?
                .ok_or_else(|| update_error("Laravel update backup is missing"))?;
            let staged = workspace.payload().map_err(fs_error)?;
            {
                let _config = publication_lock(fs, Instant::now() + CLEANUP_TIMEOUT).await?;
                let live = self.directory(fs, &pending.site)?;
                let manifests = self.manifests.as_ref().map(|tree| {
                    tree.rollback(
                        &project_directory(&staged, "bootstrap/cache")?,
                        &project_directory(&live, "bootstrap/cache")?,
                    )
                    .map_err(fs_error)
                });
                let files = self
                    .files
                    .as_ref()
                    .map(|tree| tree.rollback(&staged, &live).map_err(fs_error));
                manifests.transpose()?;
                files.transpose()?;
                if let Some(update) = &mut pending.laravel_update {
                    update.files = None;
                    update.manifests = None;
                }
                pending.store(fs)?;
            }
        }
        if (!pending.committed || self.maintenance_php.is_none()) && restore_worker {
            schedule::active_site(fs, &app)?;
            queue_control::ensure_started(runner, &unit, Instant::now() + CLEANUP_TIMEOUT)
                .await
                .map_err(config_error)?;
        }
        if let Some(version) = &self.maintenance_php {
            let php = Php::for_version(fs, version.clone())?;
            let workdir = schedule::workdir(fs, &pending.site, &app)?;
            maintenance(
                ops,
                pending,
                &php,
                &workdir,
                false,
                Instant::now() + CLEANUP_TIMEOUT,
            )
            .await?;
        }
        Ok(())
    }

    fn directory(&self, fs: &FsRoot, site: &SiteDocroot) -> Result<File, ResponseError> {
        if site.app_site_identity(fs).map_err(fs_error)? != self.site {
            return Err(update_conflict("Laravel site directory changed"));
        }
        site.app_directory(fs, "/", &app_root(Some(&self.project), None))
            .map_err(fs_error)
    }
}

pub(super) async fn update_target(
    ops: &Operations,
    target: validate::AppInstallTarget,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    update_target_with_commit(ops, target, deadline, Pending::store).await
}

pub(super) async fn update_target_with_commit(
    ops: &Operations,
    target: validate::AppInstallTarget,
    deadline: Instant,
    commit: impl FnOnce(&Pending, &FsRoot) -> Result<(), ResponseError> + Send + 'static,
) -> Result<Value, ResponseError> {
    check_deadline(deadline)?;
    let ops = ops.clone();
    tokio::spawn(async move {
        update_install(&ops, target, Instant::now() + UPDATE_TIMEOUT, commit).await
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

async fn update_install(
    ops: &Operations,
    target: validate::AppInstallTarget,
    deadline: Instant,
    commit: impl FnOnce(&Pending, &FsRoot) -> Result<(), ResponseError>,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    let user = &target.site_id.user;
    let domain = &target.site_id.domain;
    let (admission, journal_slot) = loop {
        let journal_slot = ops.lock_account_database(user, deadline).await?;
        let admission =
            schedule::lock_account_for_launch(fs, user).map_err(schedule::schedule_busy)?;
        let Some(record) = Pending::load(fs, user)? else {
            break (admission, journal_slot);
        };
        if record.laravel_update.is_none() {
            return Err(update_conflict("Another quick app operation is recovering"));
        }
        drop(journal_slot);
        drop(admission);
        record.recover_laravel(ops).await?;
    };
    let _site = schedule::lock_site_job(fs, user, domain).map_err(schedule::schedule_busy)?;
    wordpress::check_update_recovery(fs, user, domain)?;
    let app = state::read(fs, &state::install_file(user, domain, &target.path))?
        .filter(managed_project)
        .ok_or_else(inventory::missing)?;
    let site = schedule::active_site(fs, &app)?;
    let project = app.project.as_deref().ok_or_else(inventory::missing)?;
    let root = app_root(Some(project), None);
    let live = site.app_directory(fs, "/", &root).map_err(fs_error)?;
    let workdir = site.app_workdir(fs, "/", &root).map_err(fs_error)?;
    let current = inventory::laravel_version(&live, site.owner).ok_or_else(|| {
        update_conflict("Cannot identify the installed Laravel framework version")
    })?;
    let metadata = |dir: &File, name| {
        read_app_metadata(dir, Path::new(name), site.owner, 2_097_152).map_err(fs_error)
    };
    let manifest = metadata(&live, "composer.json")?;
    let lock = metadata(&live, "composer.lock")?;
    let php = Php::for_site(fs, user)?;
    require_git(fs)?;
    match read_app_metadata(
        &live,
        Path::new("storage/framework/down"),
        site.owner,
        2_097_152,
    ) {
        Ok(_) => return Err(update_conflict("Laravel is already in maintenance mode")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(_) => {
            return Err(update_conflict(
                "Laravel update requires a standard file maintenance directory",
            ));
        }
    }

    let mut pending = Pending {
        id: database::new_operation_lock()?,
        site: site.clone(),
        path: "/".into(),
        project: None,
        base: None,
        database: None,
        update_database: None,
        publication: None,
        laravel_update: Some(Publication {
            project: project.to_owned(),
            site: app.site,
            files: None,
            manifests: None,
            restart_queue: false,
            maintenance_php: Some(php.version.clone()),
        }),
        site_copy_databases: None,
        wordpress_maintenance_php: None,
        scope: None,
        committed: false,
        transactional: true,
    };
    // Allocate the shared pending-record slot before releasing the account gates.
    // From here, the site lock and the durable record exclude competing work.
    pending.store(fs)?;
    drop(journal_slot);
    drop(admission);

    let result = async {
        maintenance(ops, &mut pending, &php, &workdir, true, deadline).await?;
        verify_maintenance(&live, site.owner)?;
        let unit = queue::unit(user, domain);
        let runner = ops.runner.as_ref();
        let restart_queue = if queue::unit_exists(fs, &unit)? {
            let restart = match queue_control::state(runner, &unit, deadline)
                .await
                .map_err(config_error)?
            {
                ServiceState::Active => true,
                ServiceState::Inactive | ServiceState::Failed => false,
                ServiceState::Settling => {
                    return Err(config_error(ConfigError::ServiceUnsettled(unit)));
                }
            };
            pending
                .laravel_update
                .as_mut()
                .ok_or_else(inventory::missing)?
                .restart_queue = restart;
            pending.store(fs)?;
            queue_control::stop_units(runner, &[&unit], deadline)
                .await
                .map_err(config_error)?;
            restart
        } else {
            false
        };

        // The site lock prevents new launches. A standalone run from before
        // acquisition must also be idle before publishing any dependencies.
        if !schedule::laravel_units::idle_for_update(ops, user, domain, deadline).await? {
            return Err(update_conflict("Laravel scheduled work is still running"));
        }
        let workspace = Workspace::create(fs, &pending.id, site.owner).map_err(fs_error)?;
        let payload = workspace.path("payload").map_err(fs_error)?;
        let home = workspace.path("home").map_err(fs_error)?;
        workspace
            .write_protected(BOOT_LAUNCHER, BOOT, site.owner.gid)
            .map_err(fs_error)?;
        let boot_launcher = workspace.path(BOOT_LAUNCHER).map_err(fs_error)?;
        let command = |workdir, argv, seconds| ScopedCommand {
            slice: crate::account_slice::name(&site.user),
            workdir,
            home: &home,
            owner: site.owner,
            argv,
            input: None,
            input_file: None,
            output: None,
            seconds,
            memory: 512,
            cleanup_timeout: CLEANUP_TIMEOUT,
        };
        let mut copy = vec![
            "/usr/bin/cp".into(),
            "--archive".into(),
            "--no-preserve=ownership".into(),
            "--one-file-system".into(),
            "--parents".into(),
            "--".into(),
        ];
        // Artisan and bootstrap/app.php need their staged __DIR__ so scripts
        // and probes load the new autoloader and write to the staged cache.
        copy.extend(
            [
                "composer.json",
                "composer.lock",
                "vendor",
                "bootstrap/cache",
                "artisan",
                "bootstrap/app.php",
            ]
            .map(Into::into),
        );
        copy.push(payload.as_os_str().into());
        pending
            .run_scoped(ops, command(&workdir, copy, 35), deadline)
            .await
            .map_err(|_| update_error("Could not copy Laravel update inputs"))?;

        let probe_args = |mode: &str, value: &std::ffi::OsStr| {
            php.scope_command()
                .chain([
                    "-d".into(),
                    "opcache.enable_cli=0".into(),
                    boot_launcher.as_os_str().into(),
                    mode.into(),
                    value.into(),
                ])
                .collect()
        };
        pending
            .run_scoped(
                ops,
                command(&payload, probe_args("--stage", workdir.as_os_str()), 15),
                deadline,
            )
            .await
            .map_err(|_| update_error("Could not stage Laravel runtime paths"))?;

        let staged = workspace.payload().map_err(fs_error)?;
        if metadata(&staged, "composer.json")? != manifest
            || metadata(&staged, "composer.lock")? != lock
        {
            return Err(update_conflict("Composer files changed during staging"));
        }
        let launcher = workspace
            .write_launcher(COMPOSER, site.owner.gid)
            .map_err(fs_error)?;
        let args = php
            .scope_command()
            .chain([
                launcher.into_os_string(),
                "--update".into(),
                php.version.as_str().into(),
                current.as_str().into(),
            ])
            .collect();
        let output = pending
            .run_scoped(ops, command(&payload, args, 300), deadline)
            .await
            .map_err(|error| {
                if matches!(error.code, ErrorCode::CommandFailed) {
                    update_error("Could not prepare Laravel dependencies with Composer")
                } else {
                    error
                }
            })?;
        if output.stdout.ends_with(b"LPANEL_LARAVEL_UNCHANGED\n") {
            return Ok((false, current));
        }
        let next = inventory::laravel_version(&staged, site.owner)
            .filter(|next| {
                output
                    .stdout
                    .ends_with(format!("LPANEL_LARAVEL_UPDATED={next}\n").as_bytes())
            })
            .ok_or_else(|| update_error("Composer did not verify the updated Laravel framework"))?;
        let boot = |workdir, mode| command(workdir, probe_args(mode, domain.as_str().as_ref()), 20);
        verify_boot(
            pending
                .run_scoped(ops, boot(&payload, "--prepare"), deadline)
                .await,
        )?;
        spawn_blocking(move || workspace.sync_payload(deadline))
            .await
            .map_err(|error| fs_error(error.into()))?
            .map_err(fs_error)?;

        {
            let _config = publication_lock(fs, deadline).await?;
            if schedule::active_site(fs, &app)?.owner != site.owner
                || state::read(fs, &app.file())?.as_ref() != Some(&app)
                || Php::for_site(fs, user)? != php
                || metadata(&live, "composer.json")? != manifest
                || metadata(&live, "composer.lock")? != lock
            {
                return Err(update_conflict("Laravel project changed during update"));
            }
            let update = pending
                .laravel_update
                .as_mut()
                .ok_or_else(inventory::missing)?;
            let destination = update.directory(fs, &site)?;
            verify_maintenance(&destination, site.owner)?;
            let files =
                ConfigTxn::prepare_laravel_app_tree(&staged, &destination).map_err(fs_error)?;
            update.files = Some(files.clone());
            pending.store(fs)?;
            files.publish(&staged, &destination).map_err(fs_error)?;
        }

        verify_boot(
            pending
                .run_scoped(ops, boot(&workdir, "--verify"), deadline)
                .await,
        )?;
        if restart_queue {
            queue_control::ensure_started(runner, &unit, deadline)
                .await
                .map_err(config_error)?;
        }
        {
            let _config = publication_lock(fs, deadline).await?;
            let update = pending
                .laravel_update
                .as_ref()
                .ok_or_else(inventory::missing)?;
            let destination = update.directory(fs, &site)?;
            update
                .files
                .as_ref()
                .ok_or_else(inventory::missing)?
                .verify(&staged, &destination)
                .map_err(fs_error)?;
            pending.committed = true;
            if let Err(error) = commit(&pending, fs) {
                pending.committed = false;
                // A write can fail after rename. Restore the rollback decision
                // before reversing the exchange or starting the old worker.
                pending
                    .store(fs)
                    .map_err(|journal| rollback_error(&error, journal))?;
                return Err(error);
            }
        }
        Ok((true, next))
    }
    .await;

    let cleanup = pending.finish(ops, None).await;
    match (result, cleanup) {
        (Err(error), Err(cleanup)) => Err(rollback_error(&error, cleanup)),
        (Err(error), Ok(_)) | (Ok((false, _)), Err(error)) => Err(error),
        (Ok((true, _)), Err(error)) => Err(ResponseError::new(
            error.code,
            format!(
                "Laravel update committed; recovery is pending: {}",
                error.message
            ),
        )),
        (Ok((updated, version)), Ok(_)) => {
            Ok(json!({"app": "laravel", "path": "/", "updated": updated, "version": version}))
        }
    }
}

fn project_directory(project: &File, path: &str) -> Result<File, ResponseError> {
    open_directory(project, Path::new(path)).map_err(fs_error)
}

fn verify_maintenance(project: &File, owner: crate::fs_root::Owner) -> Result<(), ResponseError> {
    let read = |name| read_app_metadata(project, Path::new(name), owner, 2_097_152).ok();
    let ready = read("storage/framework/down")
        .and_then(|record| serde_json::from_str::<Value>(&record).ok())
        .is_some_and(|record| {
            record["status"] == 503
                && record["template"]
                    .as_str()
                    .is_some_and(|template| !template.is_empty())
                && record["except"].as_array().is_some_and(Vec::is_empty)
                && record["secret"].is_null()
        });
    if !ready || read("storage/framework/maintenance.php").is_none_or(|script| script.is_empty()) {
        return Err(update_conflict(
            "Laravel update requires pre-rendered file maintenance mode without excluded routes",
        ));
    }
    Ok(())
}

async fn publication_lock(
    fs: &FsRoot,
    deadline: Instant,
) -> Result<nix::fcntl::Flock<File>, ResponseError> {
    loop {
        check_deadline(deadline)?;
        match fs.lock_configuration() {
            Ok(lock) if fs.journals().map_err(fs_error)?.is_empty() => return Ok(lock),
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
            Err(error) => return Err(fs_error(error)),
        }
        tokio::time::sleep_until(deadline.min(Instant::now() + Duration::from_millis(25))).await;
    }
}

async fn maintenance(
    ops: &Operations,
    pending: &mut Pending,
    php: &Php,
    workdir: &Path,
    down: bool,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let mut argv: Vec<_> = php
        .scope_command()
        .chain([
            "artisan".into(),
            if down { "down" } else { "up" }.into(),
            "--no-interaction".into(),
        ])
        .collect();
    if down {
        // Laravel's front controller serves this response before loading vendor.
        argv.push("--render=errors::503".into());
    }
    pending
        .run_scoped(
            ops,
            ScopedCommand {
                slice: crate::account_slice::name(&pending.site.user),
                workdir,
                home: Path::new("/nonexistent"),
                owner: pending.site.owner,
                argv,
                input: None,
                input_file: None,
                output: None,
                seconds: 20,
                memory: 512,
                cleanup_timeout: CLEANUP_TIMEOUT,
            },
            deadline,
        )
        .await
        .map_err(|error| {
            if matches!(error.code, ErrorCode::CommandFailed) {
                update_error(if down {
                    "Could not put Laravel in maintenance mode"
                } else {
                    "Could not leave Laravel maintenance mode"
                })
            } else {
                error
            }
        })?;
    Ok(())
}

fn verify_boot(result: Result<std::process::Output, ResponseError>) -> Result<(), ResponseError> {
    match result {
        Ok(output) if output.stdout.ends_with(b"LPANEL_LARAVEL_BOOTED\n") => Ok(()),
        Ok(_) => Err(update_error(
            "Updated Laravel application did not confirm it could boot",
        )),
        Err(error) if matches!(error.code, ErrorCode::CommandFailed) => {
            Err(update_error("Updated Laravel application could not boot"))
        }
        Err(error) => Err(error),
    }
}

fn update_conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

fn update_error(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::CommandFailed, message)
}

pub(super) const SCHEDULE_ARGV: [&str; 4] = [
    "/usr/bin/php",
    "artisan",
    "schedule:run",
    "--no-interaction",
];
pub(super) fn is_schedule(argv: &[String]) -> bool {
    argv.iter().map(String::as_str).eq(SCHEDULE_ARGV)
}

pub(super) fn legacy_queue(argv: &[String]) -> bool {
    argv.iter()
        .take(3)
        .map(String::as_str)
        .eq(["/usr/bin/php", "artisan", "queue:work"])
}

pub(super) fn require_git(fs: &FsRoot) -> Result<(), ResponseError> {
    if executable(fs, Path::new("/usr/bin/git")) {
        return Ok(());
    }
    Err(ResponseError::new(
        ErrorCode::Conflict,
        "Laravel requires /usr/bin/git. Install the distro's git package before retrying.",
    ))
}

fn executable(fs: &FsRoot, path: &Path) -> bool {
    fs.open_trusted_file(path, 0o022)
        .and_then(|file| file.metadata())
        .is_ok_and(|metadata| metadata.permissions().mode() & 0o001 != 0)
}

#[derive(PartialEq, Eq)]
pub(super) struct Php {
    pub version: String,
    program: String,
    ini: PathBuf,
    scan: OsString,
}

impl Php {
    pub fn for_site(fs: &FsRoot, user: &str) -> Result<Self, ResponseError> {
        let version = site::active_app_php_version(fs, user)?;
        Self::for_version(fs, version)
    }

    pub fn for_version(fs: &FsRoot, version: String) -> Result<Self, ResponseError> {
        let program = format!("/usr/bin/php{version}");
        let ini = format!("/etc/php/{version}/fpm/php.ini");
        let scan = format!("/etc/php/{version}/fpm/conf.d");
        if !executable(fs, Path::new(&program))
            || fs.open_trusted_file(Path::new(&ini), 0o022).is_err()
            || fs.trusted_directory(Path::new(&scan)).is_err()
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                format!(
                    "The application requires PHP {version} CLI and the site's FPM configuration"
                ),
            ));
        }
        // Pass the FPM INI and module directory explicitly so Composer checks
        // the site's platform even when the default CLI has different modules.
        let config = std_fs::canonicalize(fs.system_path("/etc/php"))
            .map_err(fs_error)?
            .join(&version)
            .join("fpm");
        Ok(Self {
            version,
            program,
            ini: config.join("php.ini"),
            scan: env_arg("PHP_INI_SCAN_DIR=", &config.join("conf.d")),
        })
    }

    pub fn command(&self) -> [OsString; 3] {
        [
            self.program.as_str().into(),
            "-c".into(),
            self.ini.clone().into_os_string(),
        ]
    }

    pub fn scope_command(&self) -> impl Iterator<Item = OsString> {
        ["/usr/bin/env".into(), self.scan.clone()]
            .into_iter()
            .chain(self.command())
    }

    pub(super) fn recipe_command(&self, argv: Vec<OsString>) -> Vec<OsString> {
        let Some(program) = argv.first().and_then(|arg| arg.to_str()) else {
            return argv;
        };
        if matches!(
            program,
            "/opt/lpanel/tools/bin/wp" | "/opt/lpanel/tools/bin/composer"
        ) {
            return self.scope_command().chain(argv).collect();
        }
        if program
            .strip_prefix("/usr/bin/php")
            .is_some_and(|suffix| suffix.is_empty() || validate::php_version_name(suffix).is_ok())
        {
            return self
                .scope_command()
                .chain(argv.into_iter().skip(1))
                .collect();
        }
        argv
    }

    pub fn systemd_env(&self) -> OsString {
        let mut arg = OsString::from("--setenv=");
        arg.push(&self.scan);
        arg
    }
}
