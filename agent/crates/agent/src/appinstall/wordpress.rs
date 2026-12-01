mod packages;
mod recovery;

use std::{
    env,
    ffi::OsString,
    fs::File,
    io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Output,
    sync::Arc,
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, AppInstallSchedule, AppInstallTarget, WordPressSchedule},
};
use nix::fcntl::Flock;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::{
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

use super::{
    Pending, ScopedCommand, VENDOR_DOWNLOAD_OWNER, check_deadline, fs_error,
    schedule::{self, schedule_busy},
    state::Installed,
};
use crate::{
    account::config_error,
    config_txn::{ConfigGuard, ConfigTxn, stop_transient_unit},
    database,
    fs_root::{
        FsRoot, Owner, SiteDocroot,
        appinstall::{Workspace, move_update_entry, open_directory, open_update_entry},
    },
    operations::{Operations, timed_out},
};
use packages::{PluginOffer, Vendor};
use recovery::Publication;
pub(super) use recovery::UpdateRecord;

const WP: &str = "/opt/lpanel/tools/bin/wp";
const UPDATE_TIMEOUT: Duration = Duration::from_secs(120);
const SCOPE_START_TIMEOUT: Duration = Duration::from_secs(5);
const SCOPE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(60);
const CLEAR_CORE_LOCK: &str = r#"
delete_option('core_updater.lock');
if (get_option('core_updater.lock', false) !== false) {
    WP_CLI::error('could not clear WordPress core updater lock');
}
"#;

#[derive(Default)]
pub(super) struct InstallEnvironment {
    pub open_lite_speed: bool,
    pub private_ip: Option<Ipv4Addr>,
}

impl InstallEnvironment {
    pub fn from_env() -> Self {
        Self {
            open_lite_speed: env::var("LPANEL_WEB_STACK").as_deref() == Ok("ols"),
            private_ip: env::var("LPANEL_PRIVATE_IPS").ok().and_then(|addresses| {
                addresses
                    .split_whitespace()
                    .find_map(validate::appinstall_private_ip)
            }),
        }
    }

    pub fn database_host(&self, load_balanced: bool) -> Result<String, ResponseError> {
        if load_balanced {
            return self.private_ip.map(|ip| ip.to_string()).ok_or_else(|| {
                ResponseError::new(
                    ErrorCode::Validation,
                    "load-balanced WordPress requires a configured private panel IP",
                )
            });
        }
        Ok("localhost".into())
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct InstalledWordPress {
    pub locale: String,
    pub schedule: Option<WordPressSchedule>,
}

pub(super) fn interval(schedule: WordPressSchedule) -> u64 {
    match schedule {
        WordPressSchedule::Daily => 24 * 60,
        WordPressSchedule::Weekly => 7 * 24 * 60,
    }
}

pub(super) fn check_download_identity(owner: Owner) -> Result<(), ResponseError> {
    if owner.uid == VENDOR_DOWNLOAD_OWNER.uid || owner.gid == VENDOR_DOWNLOAD_OWNER.gid {
        return Err(ResponseError::new(
            ErrorCode::Internal,
            "WordPress download identity overlaps the site user",
        ));
    }
    Ok(())
}

pub(super) async fn install_litespeed(
    ops: &Operations,
    deadline: Instant,
    workspace: &Workspace,
    owner: Owner,
) -> Result<(), ResponseError> {
    let mut vendor = Vendor::new(ops, deadline)?;
    vendor.litespeed(owner).await?;
    let stage = vendor.workspace.payload().map_err(fs_error)?;
    let plugins = open_directory(
        &workspace.payload().map_err(fs_error)?,
        Path::new("wp-content/plugins"),
    )
    .map_err(fs_error)?;
    move_update_entry(&stage, &plugins, "litespeed-cache".as_ref(), false).map_err(fs_error)
}

fn wp<const N: usize>(args: [&str; N]) -> Vec<OsString> {
    [WP].into_iter()
        .chain(args)
        .chain(["--path=."])
        .map(OsString::from)
        .collect()
}

pub(super) fn archive_url(version: &str, locale: &str) -> Result<String, ResponseError> {
    if locale == "en_US" {
        return Ok(format!("https://wordpress.org/wordpress-{version}.tar.gz"));
    }
    let language = include_str!("../../recipes/wordpress-locales.txt")
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(code, host)| (code == locale).then_some(host))
        .ok_or_else(|| ResponseError::new(ErrorCode::Validation, "unsupported WordPress locale"))?;
    if language.contains('_') {
        // Some variants have a translation-team site name that is not a
        // download hostname. WordPress publishes their archives on its CDN.
        return Ok(format!(
            "https://downloads.wordpress.org/release/{locale}/wordpress-{version}.tar.gz"
        ));
    }
    Ok(format!(
        "https://{language}.wordpress.org/wordpress-{version}-{locale}.tar.gz"
    ))
}

pub(super) async fn update_target(
    ops: &Operations,
    target: AppInstallTarget,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let ops = ops.clone();
    tokio::spawn(async move {
        let user = &target.site_id.user;
        let domain = &target.site_id.domain;
        let fs = &ops.fs;
        let account = schedule::lock_account_for_launch(fs, user).map_err(schedule_busy)?;
        let _site = schedule::lock_site_job(fs, user, domain).map_err(schedule_busy)?;
        let _update = schedule::lock_wordpress_update(fs, user).map_err(schedule_busy)?;
        let config = fs.lock_configuration_for_read().map_err(schedule_busy)?;
        let app = installed(fs, user, domain, &target.path)?;
        let site = schedule::active_site(fs, &app)?;
        drop(config);
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let unit = schedule::site_unit(user, domain);
        if !schedule::scope_idle(&ops, &unit).await {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "site app command is busy",
            ));
        }
        run_update(&ops, &site, &app, &unit, account, None).await?;
        Ok(json!({"updated": true}))
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

pub(crate) async fn set_schedule(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let target =
        validate::appinstall_schedule(params, &ops.fs.system_path("/etc/passwd"), |name| {
            env::var(name)
        })?;
    set_target_schedule(ops, target, deadline).await
}

pub(super) async fn set_target_schedule(
    ops: &Operations,
    target: AppInstallSchedule,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let ops = ops.clone();
    tokio::spawn(async move {
        let fs = &ops.fs;
        let user = &target.site_id.user;
        let domain = &target.site_id.domain;
        let guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        let mut app = installed(fs, user, domain, &target.path)?;
        schedule::active_site(fs, &app)?;
        let wordpress = app.wordpress.as_mut().ok_or_else(not_installed)?;
        if wordpress.schedule != target.schedule {
            wordpress.schedule = target.schedule;
            let now = schedule::current_minute()?;
            app.scheduled_from = target.schedule.map(|selected| now + interval(selected));
            let mut txn = ConfigTxn::new(fs.clone());
            app.stage(fs, &mut txn)?;
            txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                .await
                .map_err(config_error)?;
        }
        Ok(json!({"schedule": target.schedule, "first_run_minute": app.scheduled_from}))
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

fn installed(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    path: &str,
) -> Result<Installed, ResponseError> {
    super::state::read(fs, &super::state::install_file(user, domain, path))?
        .filter(|app| app.wordpress.is_some())
        .ok_or_else(not_installed)
}

fn not_installed() -> ResponseError {
    ResponseError::new(ErrorCode::NotFound, "WordPress installation not found")
}

pub(super) fn check_update_recovery(
    fs: &FsRoot,
    user: &str,
    domain: &str,
) -> Result<(), ResponseError> {
    if UpdateRecord::load(fs, user)?.is_some_and(|record| record.domain == domain) {
        return Err(update_conflict("WordPress update recovery is pending"));
    }
    Ok(())
}

pub(super) async fn run_update(
    ops: &Operations,
    site: &SiteDocroot,
    app: &Installed,
    unit: &str,
    account: Flock<File>,
    config: Option<Flock<File>>,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    check_download_identity(site.owner)?;
    if UpdateRecord::load(fs, &app.user)?.is_some() {
        return Err(update_conflict("WordPress update recovery is pending"));
    }
    if Pending::load(fs, &app.user)?.is_some_and(|record| {
        record.site.domain == app.domain && !record.committed && record.update_database.is_some()
    }) {
        return Err(update_conflict("Joomla update recovery is pending"));
    }
    let workspace =
        Workspace::create(fs, &database::new_operation_lock()?, site.owner).map_err(fs_error)?;
    let prepare = || {
        let workdir = schedule::workdir(fs, site, app)?;
        let home = workspace.path("home").map_err(fs_error)?;
        let record = UpdateRecord::new(fs, app, site, &workspace)?;
        record.store(fs, &app.user)?;
        Ok((workdir, home, record))
    };
    let (workdir, home, record) = match prepare() {
        Ok(prepared) => prepared,
        Err(error) => {
            if matches!(UpdateRecord::load(fs, &app.user), Ok(None)) {
                discard(workspace.into());
            }
            return Err(error);
        }
    };
    let mut update = Update {
        ops,
        site,
        app,
        unit,
        workdir,
        home,
        deadline: Instant::now() + UPDATE_TIMEOUT,
        launch: Some(account),
        config,
        unsettled: false,
        record,
    };
    let result = update.apply().await;
    let cleanup = update.finish().await;
    if let Err(error) = &cleanup {
        tracing::warn!(user = %app.user, error = %error.message, "WordPress update cleanup is pending");
    }
    result.and(cleanup)
}

struct Update<'a> {
    ops: &'a Operations,
    site: &'a SiteDocroot,
    app: &'a Installed,
    unit: &'a str,
    workdir: PathBuf,
    home: PathBuf,
    deadline: Instant,
    launch: Option<Flock<File>>,
    config: Option<Flock<File>>,
    unsettled: bool,
    record: UpdateRecord,
}

impl Update<'_> {
    async fn apply(&mut self) -> Result<(), ResponseError> {
        let locale = self
            .app
            .wordpress
            .as_ref()
            .ok_or_else(not_installed)?
            .locale
            .clone();
        let current = self
            .run_wp(wp(["core", "version", "--skip-plugins", "--skip-themes"]))
            .await?;
        let current = std::str::from_utf8(&current.stdout)
            .map_err(|error| fs_error(io::Error::other(error)))?
            .trim();
        let mut vendor = Vendor::new(self.ops, self.deadline)?;
        if let Some(entries) = vendor.core(self, current, &locale).await? {
            self.apply_package(&mut vendor, entries, None).await?;
        }
        drop(vendor);

        let offer = self
            .run_wp(wp([
                "plugin",
                "list",
                "--update=available",
                "--format=json",
                "--fields=name,file,update_version,update_package",
                "--skip-themes",
            ]))
            .await?;
        let plugins: Vec<PluginOffer> = serde_json::from_slice(&offer.stdout).map_err(|_| {
            ResponseError::new(
                ErrorCode::CommandFailed,
                "invalid WordPress plugin update list",
            )
        })?;
        let owner = self.site.owner;
        let mut rejected = None;
        let mut seen = std::collections::HashSet::new();
        for plugin in plugins {
            check_deadline(self.deadline)?;
            if !seen.insert(plugin.name.clone()) {
                continue;
            }
            let mut vendor = Vendor::new(self.ops, self.deadline)?;
            let result = if plugin.file.is_some() {
                vendor.plugin(Some(self), owner, &plugin).await
            } else {
                Err(ResponseError::new(
                    ErrorCode::CommandFailed,
                    "WordPress plugin update is missing its installed file",
                ))
            };
            match result {
                Ok(()) => {
                    self.apply_package(&mut vendor, vec![plugin.name.clone()], Some(&plugin))
                        .await?;
                }
                Err(error) if matches!(error.code, ErrorCode::CommandFailed) => {
                    rejected.get_or_insert(error);
                }
                Err(error) => return Err(error),
            }
        }
        rejected.map_or(Ok(()), Err)
    }

    async fn apply_package(
        &mut self,
        vendor: &mut Vendor<'_>,
        entries: Vec<String>,
        plugin: Option<&PluginOffer>,
    ) -> Result<(), ResponseError> {
        let fs = &self.ops.fs;
        let user = &self.app.user;
        let launch = self.take_launch(self.deadline).await?;
        let core = plugin.is_none();
        let live = self.record.directory(fs, self.app, self.site, core)?;
        let payload = vendor.workspace.payload().map_err(fs_error)?;
        let staged = if let Some(plugin) = plugin {
            let plugin_file = plugin
                .file
                .as_deref()
                .and_then(|file| file.split_once('/'))
                .ok_or_else(|| update_conflict("WordPress plugin main file is missing"))?
                .1;
            for parent in [&live, &payload] {
                let plugin_dir =
                    open_directory(parent, Path::new(&plugin.name)).map_err(fs_error)?;
                if !open_update_entry(&plugin_dir, plugin_file.as_ref())
                    .map_err(fs_error)?
                    .is_some_and(|file| file.metadata().is_ok_and(|meta| meta.is_file()))
                {
                    return Err(update_conflict("WordPress plugin main file changed"));
                }
            }
            payload
        } else {
            open_directory(&payload, Path::new("wordpress")).map_err(fs_error)?
        };
        let tree =
            ConfigTxn::prepare_wordpress_tree(&staged, &live, entries, !core).map_err(fs_error)?;
        let publication = Publication {
            stage: vendor.workspace.id().to_owned(),
            core,
            tree,
        };
        self.record.publication = Some(publication);
        // Keep both trees if storing a journal fails after its rename.
        vendor.retain = true;
        self.record.store(fs, user)?;
        let publication = self
            .record
            .publication
            .as_ref()
            .ok_or_else(missing_publication)?;
        let tree = publication.tree.clone();
        let source = staged.try_clone().map_err(fs_error)?;
        let (launch, published) = spawn_blocking(move || (launch, tree.publish(&source, &live)))
            .await
            .map_err(|error| fs_error(error.into()))?;
        published.map_err(fs_error)?;
        publication
            .tree
            .verify(
                &staged,
                &self.record.directory(fs, self.app, self.site, core)?,
            )
            .map_err(fs_error)?;

        let _launch = if core {
            self.launch = Some(launch);
            self.run_wp(wp(["core", "update-db", "--skip-plugins", "--skip-themes"]))
                .await?;
            self.take_launch(self.deadline).await?
        } else {
            launch
        };
        let publication = self
            .record
            .publication
            .as_ref()
            .ok_or_else(missing_publication)?;
        publication
            .tree
            .verify(
                &staged,
                &self.record.directory(fs, self.app, self.site, core)?,
            )
            .map_err(fs_error)?;
        let committed = self.record.publication.take();
        if let Err(error) = self.record.store(fs, user) {
            self.record.publication = committed;
            self.record.store(fs, user)?;
            return Err(error);
        }
        vendor.retain = false;
        Ok(())
    }

    async fn run_wp(&mut self, argv: Vec<OsString>) -> Result<Output, ResponseError> {
        let launch = self.take_launch(self.deadline).await?;
        let command = wp_command(&self.workdir, &self.home, self.site.owner, argv);
        run_phase(
            command,
            self.ops,
            self.unit,
            &self.app.user,
            self.deadline,
            LaunchLocks {
                account: launch,
                config: self.config.take(),
            },
            &mut self.unsettled,
        )
        .await
    }

    async fn run_scoped(
        &mut self,
        command: ScopedCommand<'static>,
    ) -> Result<Output, ResponseError> {
        let launch = self.take_launch(self.deadline).await?;
        run_phase(
            command,
            self.ops,
            self.unit,
            &self.app.user,
            self.deadline,
            LaunchLocks {
                account: launch,
                config: None,
            },
            &mut self.unsettled,
        )
        .await
    }

    async fn take_launch(&mut self, deadline: Instant) -> Result<Flock<File>, ResponseError> {
        let launch = match self.launch.take() {
            Some(launch) => launch,
            None => {
                schedule::lock_account_for_next_phase(&self.ops.fs, &self.app.user, deadline)
                    .await?
            }
        };
        if UpdateRecord::load(&self.ops.fs, &self.app.user)?
            .is_none_or(|record| record.home != self.record.home || record.needs_repair)
        {
            return Err(update_conflict(
                "WordPress update was interrupted by an account operation",
            ));
        }
        Ok(launch)
    }

    async fn finish(&mut self) -> Result<(), ResponseError> {
        drop(self.config.take());
        let deadline = Instant::now() + RECOVERY_TIMEOUT;
        let launch = match self.launch.take() {
            Some(launch) => launch,
            None => {
                schedule::lock_account_for_next_phase(&self.ops.fs, &self.app.user, deadline)
                    .await?
            }
        };
        let fs = &self.ops.fs;
        let user = &self.app.user;
        let Some(record) = UpdateRecord::load(fs, user)? else {
            return Ok(());
        };
        if record.needs_repair {
            // A lifecycle operation already took ownership. Let it finish
            // before the background worker attempts any repair.
            return Err(update_conflict(
                "WordPress update was interrupted by an account operation",
            ));
        }
        if self.unsettled {
            return Err(update_conflict("WordPress scope must stop before recovery"));
        }
        if record.publication.is_some() {
            recover_update(self.ops, user, record, launch, deadline).await
        } else {
            let home = Workspace::open(fs, &record.home).map_err(fs_error)?;
            fs.remove_file(&recovery::record(user)).map_err(fs_error)?;
            if let Some(home) = home {
                discard(home.into());
            }
            Ok(())
        }
    }
}

fn missing_publication() -> ResponseError {
    update_conflict("WordPress update journal is missing its publication")
}

fn wp_command<'a>(
    workdir: &'a Path,
    home: &'a Path,
    owner: Owner,
    argv: Vec<OsString>,
) -> ScopedCommand<'a> {
    ScopedCommand {
        workdir,
        home,
        owner,
        argv,
        input: None,
        input_file: None,
        output: None,
        seconds: 90,
        memory: 256,
        cleanup_timeout: SCOPE_CLEANUP_TIMEOUT,
    }
}

struct LaunchLocks {
    account: Flock<File>,
    config: Option<Flock<File>>,
}

async fn run_phase(
    command: ScopedCommand<'_>,
    ops: &Operations,
    unit: &str,
    user: &str,
    deadline: Instant,
    locks: LaunchLocks,
    unsettled: &mut bool,
) -> Result<Output, ResponseError> {
    // If a lifecycle operation is already waiting, do not start another scope.
    drop(schedule::lock_launch_intent(&ops.fs, user).map_err(schedule_busy)?);
    let LaunchLocks { account, config } = locks;
    let outcome = {
        let run = command.run(ops, deadline, unit, unsettled);
        tokio::pin!(run);
        let start_by = deadline.min(Instant::now() + SCOPE_START_TIMEOUT);
        tokio::select! {
            result = &mut run => Some(result),
            started = timeout_at(start_by, schedule::wait_for_scope(ops, unit)) => {
                if started.is_ok() {
                    // systemd owns the scope. Suspension can stop it independently
                    // of the launcher, which still owns the update slot.
                    drop(account);
                    drop(config);
                    Some(run.await)
                } else {
                    None
                }
            }
        }
    };
    if let Some(outcome) = outcome {
        return outcome;
    }
    *unsettled = true;
    stop_transient_unit(
        ops.runner.as_ref(),
        unit,
        Instant::now() + SCOPE_CLEANUP_TIMEOUT,
    )
    .await
    .map_err(config_error)?;
    *unsettled = false;
    Err(timed_out())
}

pub(super) async fn interrupt(
    ops: &Operations,
    user: &str,
    domain: Option<&str>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let Some(mut record) = UpdateRecord::load(fs, user)? else {
        return Ok(());
    };
    if domain.is_some_and(|domain| domain != record.domain) {
        return Ok(());
    }
    let unit = schedule::site_unit(user, &record.domain);
    stop_transient_unit(ops.runner.as_ref(), &unit, deadline)
        .await
        .map_err(config_error)?;
    if !record.needs_repair {
        record.needs_repair = true;
        record.store(fs, user)?;
    }
    Ok(())
}

async fn recover_update(
    ops: &Operations,
    user: &str,
    mut record: UpdateRecord,
    launch: Flock<File>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let unit = schedule::site_unit(user, &record.domain);
    if !record.needs_repair {
        record.needs_repair = true;
        record.store(fs, user)?;
    }
    let home = Workspace::open(fs, &record.home).map_err(fs_error)?;
    let app = super::state::read(
        fs,
        &super::state::install_file(user, &record.domain, &record.path),
    )?
    .filter(|app| app.id == record.install && app.wordpress.is_some());
    let Some(app) = app else {
        if record.publication.is_some() {
            record.park(fs, user)?;
        } else {
            fs.remove_file(&recovery::record(user)).map_err(fs_error)?;
        }
        drop(launch);
        if let Some(home) = home {
            discard(home.into());
        }
        return Ok(());
    };
    let (owner, suspended) = crate::account::ready_account(fs, user)?;
    let site = if suspended {
        SiteDocroot {
            user: user.to_owned(),
            domain: app.domain.clone(),
            owner,
            web_gid: crate::account::web_group(fs)?,
        }
    } else {
        schedule::active_site(fs, &app)?
    };
    let (launch, stage) = if let Some(publication) = &record.publication {
        let workspace = Workspace::open(fs, &publication.stage)
            .map_err(fs_error)?
            .ok_or_else(missing_publication)?;
        let live = record.directory(fs, &app, &site, publication.core)?;
        let staged = publication.staging_tree(&workspace)?;
        let tree = publication.tree.clone();
        let (launch, restored) = spawn_blocking(move || (launch, tree.rollback(&staged, &live)))
            .await
            .map_err(|error| fs_error(error.into()))?;
        restored.map_err(fs_error)?;
        (launch, Some(workspace))
    } else {
        (launch, None)
    };
    let _launch = if record
        .publication
        .as_ref()
        .is_some_and(|publication| publication.core)
    {
        if suspended {
            // File rollback is safe while suspended. The database lock
            // cleanup waits until the site may run PHP again.
            return Ok(());
        }
        let home_path = home
            .as_ref()
            .ok_or_else(missing_publication)?
            .path("home")
            .map_err(fs_error)?;
        let workdir = schedule::workdir(fs, &site, &app)?;
        let command = wp_command(
            &workdir,
            &home_path,
            site.owner,
            wp(["eval", CLEAR_CORE_LOCK, "--skip-plugins", "--skip-themes"]),
        );
        // A lifecycle operation can set this flag again while clearing the
        // database lock. That cancellation must keep the repair journal.
        record.needs_repair = false;
        record.store(fs, user)?;
        let mut unsettled = false;
        let result = run_phase(
            command,
            ops,
            &unit,
            user,
            deadline,
            LaunchLocks {
                account: launch,
                config: None,
            },
            &mut unsettled,
        )
        .await;
        let launch = schedule::lock_account_for_next_phase(fs, user, deadline).await?;
        if UpdateRecord::load(fs, user)?.is_none_or(|current| current.needs_repair) {
            return Ok(());
        }
        if let Err(error) = result {
            record.needs_repair = true;
            record.store(fs, user)?;
            return Err(error);
        }
        launch
    } else {
        launch
    };
    fs.remove_file(&recovery::record(user)).map_err(fs_error)?;
    // The staging inodes are no longer needed once the repair is durable.
    // Release lifecycle operations before deleting trees from disk.
    drop(_launch);
    if let Some(stage) = stage {
        discard(stage.into());
    }
    if let Some(home) = home {
        discard(home.into());
    }
    Ok(())
}

pub(super) async fn recover_interrupted(ops: &Operations) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    for user in recovery::pending_accounts(fs)? {
        let result = async {
            let _update = match schedule::lock_wordpress_update(fs, &user) {
                Ok(lock) => lock,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(fs_error(error)),
            };
            let Some(record) = UpdateRecord::load(fs, &user)? else {
                return Ok(());
            };
            let _site =
                schedule::lock_site_job(fs, &user, &record.domain).map_err(schedule_busy)?;
            let deadline = Instant::now() + RECOVERY_TIMEOUT;
            let unit = schedule::site_unit(&user, &record.domain);
            // Wait for shutdown outside the lifecycle lock so recovery
            // cannot hold up an administrator's suspension or deletion.
            if !schedule::scope_idle(ops, &unit).await {
                stop_transient_unit(ops.runner.as_ref(), &unit, deadline)
                    .await
                    .map_err(config_error)?;
            }
            let launch = schedule::lock_account_for_launch(fs, &user).map_err(schedule_busy)?;
            // A lifecycle operation may have marked the record during the stop.
            let Some(record) = UpdateRecord::load(fs, &user)? else {
                return Ok(());
            };
            recover_update(ops, &user, record, launch, deadline).await
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%user, error = %error.message, "WordPress recovery is pending");
        }
    }
    Ok(())
}

fn discard(workspace: Arc<Workspace>) {
    spawn_blocking(move || {
        if let Err(error) = workspace.discard(Instant::now() + Duration::from_secs(5), None) {
            tracing::warn!(%error, "could not discard WordPress staging files");
        }
    });
}

fn update_conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}
