pub(super) mod copy;
mod core_database;
pub(super) mod fpm_gate;
mod health;
pub(crate) mod manager;
mod object_cache;
mod packages;
mod recovery;

use std::{
    env,
    ffi::OsString,
    fs::{File, Permissions},
    io::{self, Write},
    net::Ipv4Addr,
    os::unix::fs::PermissionsExt,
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
use tokio::{task::spawn_blocking, time::Instant};

use super::{
    Pending, ScopedCommand, check_deadline, check_download_identity, fs_error, inventory,
    schedule::{self, LaunchLocks, run_scope, schedule_busy},
    state::Installed,
};
use crate::{
    account::config_error,
    config_txn::{ConfigGuard, ConfigTxn, stop_transient_unit},
    database,
    fs_root::{
        FsRoot, Owner, SiteDocroot,
        appinstall::{Identity, Workspace, move_update_entry, open_directory, open_update_entry},
    },
    operations::{Operations, timed_out},
};
use packages::{PluginOffer, Vendor};
pub(super) use recovery::UpdateRecord;
use recovery::{CorePhase, CoreUpdate, Publication};

const WP: &str = "/opt/lpanel/tools/bin/wp";
const UPDATE_TIMEOUT: Duration = Duration::from_secs(120);
const SCOPE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(60);
const MIGRATE_DATABASE: &str = r#"
global $wpdb, $wp_db_version;
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
$wpdb->show_errors();
$wpdb->suppress_errors(false);
$failed = false;
// wpdb resets last_error for each query, even if core suppresses the output.
$check = static function ($query) use ($wpdb, &$failed) {
    $failed = $failed || $wpdb->last_error !== '';
    return $query;
};
add_filter('query', $check, PHP_INT_MAX);
wp_upgrade();
$version = (int) __get_option('db_version');
if ($failed || $wpdb->last_error !== '' || $version <= 0 || $version !== (int) $wp_db_version) {
    WP_CLI::error('The WordPress database upgrade returned SQL errors or is incomplete.');
}
echo "LPANEL_MIGRATION_VERIFIED\n";
"#;
const MAINTENANCE: &str = ".maintenance";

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
    // A push gets a new publication receipt while keeping the live policy key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_for: Option<copy::StagingSite>,
}

pub(super) fn interval(schedule: WordPressSchedule) -> u64 {
    match schedule {
        WordPressSchedule::Daily => 24 * 60,
        WordPressSchedule::Weekly => 7 * 24 * 60,
    }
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

pub(super) async fn stage_extension(
    install: &mut super::Install<'_>,
    kind: &str,
    slug: &str,
) -> Result<(), ResponseError> {
    let mut vendor = Vendor::new(install.ops, install.deadline)?;
    let owner = install.site.owner;
    let directory = if kind == "plugin" {
        let offer = vendor.plugin_info(slug).await?;
        vendor.plugin(None, owner, &offer).await?;
        "wp-content/plugins"
    } else {
        vendor.theme(None, owner, slug, None).await?;
        "wp-content/themes"
    };
    let stage = vendor.workspace.payload().map_err(fs_error)?;
    let destination = open_directory(
        &install.workspace.payload().map_err(fs_error)?,
        Path::new(directory),
    )
    .map_err(fs_error)?;
    let bundled = open_update_entry(&destination, slug.as_ref()).map_err(fs_error)?;
    if let Some(entry) = &bundled
        && !entry.metadata().map_err(fs_error)?.is_dir()
    {
        return Err(update_conflict("The WordPress extension path is occupied."));
    }
    move_update_entry(&stage, &destination, slug.as_ref(), bundled.is_some()).map_err(fs_error)
}

pub(super) async fn activate_extension(
    install: &mut super::Install<'_>,
    kind: &str,
    slug: &str,
) -> Result<(), ResponseError> {
    install
        .run_step(wp([kind, "activate", slug]), None, 60, 256)
        .await?;
    Ok(())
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

pub(crate) fn core_update_pending(fs: &FsRoot, user: &str) -> Result<bool, ResponseError> {
    Ok(UpdateRecord::load(fs, user)?
        .and_then(|record| record.publication)
        .is_some_and(|publication| publication.core))
}

pub(crate) fn check_rebuild(fs: &FsRoot) -> Result<(), ResponseError> {
    for user in recovery::pending_accounts(fs)? {
        if core_update_pending(fs, &user)? {
            return Err(update_conflict(
                "A WordPress core update or recovery is pending.",
            ));
        }
    }
    for user in super::pending::accounts(fs)? {
        if super::wordpress_copy_gate_pending(fs, &user)? {
            return Err(update_conflict("A WordPress copy or recovery is pending."));
        }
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
    run_wordpress(
        ops,
        site,
        app,
        unit,
        LaunchLocks { account, config },
        Work::ExistingUpdate,
    )
    .await
}

enum Work {
    ExistingUpdate,
    Manage {
        change: validate::WordPressAction,
        expected_root: Option<Identity>,
        operation_id: Option<u64>,
    },
}

async fn run_wordpress(
    ops: &Operations,
    site: &SiteDocroot,
    app: &Installed,
    unit: &str,
    locks: LaunchLocks,
    work: Work,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    check_download_identity(site.owner)?;
    if UpdateRecord::load(fs, &app.user)?.is_some() {
        return Err(update_conflict("WordPress update recovery is pending"));
    }
    let pending = Pending::load(fs, &app.user)?;
    if pending
        .as_ref()
        .is_some_and(|record| record.wordpress_maintenance_php.is_some())
    {
        return Err(update_conflict("WordPress copy recovery is pending"));
    }
    if pending.is_some_and(|record| {
        record.site.domain == app.domain && !record.committed && record.update_database.is_some()
    }) {
        return Err(update_conflict("Joomla update recovery is pending"));
    }
    let workspace =
        Workspace::create(fs, &database::new_operation_lock()?, site.owner).map_err(fs_error)?;
    let prepare = || {
        let home = workspace.path("home").map_err(fs_error)?;
        let expected_root = match work {
            Work::Manage { expected_root, .. } => expected_root,
            Work::ExistingUpdate => None,
        };
        let manager_cli = matches!(work, Work::Manage { .. });
        let mut record = UpdateRecord::new(fs, app, site, &workspace, manager_cli, expected_root)?;
        if let Work::Manage { operation_id, .. } = work {
            record.operation_id = operation_id;
        }
        let workdir = schedule::workdir(fs, site, app)?;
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
        launch: Some(locks.account),
        config: locks.config,
        maintenance_config: None,
        unsettled: false,
        record,
        workspace,
    };
    let managed = matches!(work, Work::Manage { .. });
    let result = match work {
        Work::ExistingUpdate => update.apply().await,
        Work::Manage {
            change,
            expected_root,
            ..
        } => update.manage(change, expected_root.is_some()).await,
    };
    let cleanup = update.finish(result.is_ok()).await;
    if let Err(error) = &cleanup {
        tracing::warn!(user = %app.user, error = %error.message, "WordPress update cleanup is pending");
    }
    match cleanup {
        Ok(true) if managed => Ok(()),
        Ok(_) => result,
        Err(_) if update.record.operation_id.is_some() => {
            Err(update_conflict("WordPress update recovery is pending."))
        }
        Err(error) => result.and(Err(error)),
    }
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
    maintenance_config: Option<ConfigGuard>,
    unsettled: bool,
    record: UpdateRecord,
    workspace: Workspace,
}

enum Package<'a> {
    Core {
        current: &'a str,
        version: &'a str,
        locale: &'a str,
    },
    Plugin(&'a PluginOffer),
    Theme {
        replace: bool,
    },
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
        self.update_core(&locale, false).await?;

        let plugins = self.plugin_offers().await?;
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
                    self.apply_package(
                        &mut vendor,
                        vec![plugin.name.clone()],
                        Package::Plugin(&plugin),
                    )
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

    async fn update_core(&mut self, locale: &str, minor_only: bool) -> Result<(), ResponseError> {
        let multisite = self
            .run_wp(wp([
                "eval",
                "echo is_multisite() ? 'yes' : 'no';",
                "--skip-plugins",
                "--skip-themes",
            ]))
            .await?;
        if multisite.stdout != b"no" {
            return Err(update_conflict(
                "WordPress Multisite core updates are unsupported.",
            ));
        }
        let current = self
            .run_wp(wp(["core", "version", "--skip-plugins", "--skip-themes"]))
            .await?;
        let current = std::str::from_utf8(&current.stdout)
            .map_err(|error| fs_error(io::Error::other(error)))?
            .trim();
        let mut vendor = Vendor::new(self.ops, self.deadline)?;
        if let Some((entries, version)) = vendor.core(self, current, locale, minor_only).await? {
            self.apply_package(
                &mut vendor,
                entries,
                Package::Core {
                    current,
                    version: &version,
                    locale,
                },
            )
            .await?;
        }
        Ok(())
    }

    async fn plugin_offers(&mut self) -> Result<Vec<PluginOffer>, ResponseError> {
        let offer = self
            .run_wp(wp([
                "plugin",
                "list",
                "--update=available,unavailable",
                "--format=json",
                "--fields=name,file,update_version,update_package",
                "--skip-themes",
            ]))
            .await?;
        serde_json::from_slice(&offer.stdout).map_err(|_| {
            ResponseError::new(
                ErrorCode::CommandFailed,
                "invalid WordPress plugin update list",
            )
        })
    }

    async fn apply_package(
        &mut self,
        vendor: &mut Vendor<'_>,
        entries: Vec<String>,
        package: Package<'_>,
    ) -> Result<(), ResponseError> {
        let fs = &self.ops.fs;
        let user = &self.app.user;
        let core = matches!(package, Package::Core { .. });
        let php_version = if core {
            if InstallEnvironment::from_env().open_lite_speed {
                return Err(update_conflict(
                    "Core updates require a local PHP-FPM site.",
                ));
            }
            Some(crate::site::active_app_php_version(fs, user)?)
        } else {
            None
        };
        let workspace = Workspace::open(fs, &self.record.home)
            .map_err(fs_error)?
            .ok_or_else(missing_publication)?;

        let launch = self.take_launch(self.deadline).await?;
        let themes = matches!(package, Package::Theme { .. });
        let replace = match package {
            Package::Core { .. } => false,
            Package::Plugin(plugin) => plugin.file.is_some(),
            Package::Theme { replace } => replace,
        };
        let live = self
            .record
            .directory(fs, self.app, self.site, core, themes)?;
        let payload = vendor.workspace.payload().map_err(fs_error)?;
        let staged = if let Package::Plugin(plugin) = package
            && let Some(file) = plugin.file.as_deref()
        {
            let plugin_file = file
                .split_once('/')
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
        } else if core {
            open_directory(&payload, Path::new("wordpress")).map_err(fs_error)?
        } else {
            payload
        };
        let core_versions = match package {
            Package::Core {
                current,
                version,
                locale,
            } => Some((current, version, locale)),
            _ => None,
        };
        self.launch = Some(launch);
        let active_extension = !core
            && replace
            && self
                .extension_preflight(&staged, &entries[0], &package)
                .await?;
        let active_php = if active_extension && !InstallEnvironment::from_env().open_lite_speed {
            Some(crate::site::active_app_php_version(fs, user)?)
        } else {
            None
        };
        let launch = self.take_launch(self.deadline).await?;
        let tree = ConfigTxn::prepare_app_tree(&staged, &live, entries.clone(), replace)
            .map_err(fs_error)?;
        if !core && !replace && !tree.adds_only() {
            return Err(update_conflict("WordPress extension is already installed"));
        }
        let health_token = core.then(database::new_operation_lock).transpose()?;
        let publication = Publication {
            stage: vendor.workspace.id().to_owned(),
            core,
            themes,
            configuration: false,
            active_php: active_php.clone(),
            tree,
            database: if let Some(token) = &health_token {
                let marker = self.workspace.staging_file(MAINTENANCE).map_err(fs_error)?;
                (&marker)
                    .write_all(health::maintenance(token).as_bytes())
                    .map_err(fs_error)?;
                marker
                    .set_permissions(Permissions::from_mode(0o644))
                    .map_err(fs_error)?;
                marker.sync_all().map_err(fs_error)?;
                self.workspace.sync_staging().map_err(fs_error)?;
                let staging = File::open(self.workspace.root_path(".")).map_err(fs_error)?;
                let maintenance = ConfigTxn::prepare_app_tree(
                    &staging,
                    &live,
                    vec![MAINTENANCE.to_owned()],
                    false,
                )
                .map_err(fs_error)?;
                if !maintenance.adds_only() {
                    return Err(update_conflict("WordPress is already in maintenance mode"));
                }
                Some(CoreUpdate {
                    maintenance,
                    backup: None,
                    phase: CorePhase::Preparing,
                    previous_version: core_versions.map(|(current, _, _)| current.to_owned()),
                    php_version: php_version.clone(),
                    health_token: health_token.clone(),
                })
            } else {
                None
            },
        };
        self.record.committed = false;
        self.record.publication = Some(publication);
        {
            // An already-running panel database operation must finish first.
            // New operations see the durable core journal before using the DB.
            let _database = if core {
                Some(self.ops.lock_account_database(user, self.deadline).await?)
            } else {
                None
            };
            self.record.store(fs, user)?;
        }
        vendor.retain = true;
        let launch = if let Some(php_version) = &php_version {
            let maintenance_stage = File::open(self.workspace.root_path(".")).map_err(fs_error)?;
            self.core_publication()?
                .maintenance
                .publish(&maintenance_stage, &live)
                .map_err(fs_error)?;
            self.maintenance_config = Some(
                ConfigGuard::acquire(
                    fs,
                    self.ops.runner.as_ref(),
                    self.deadline,
                    &self.ops.recovery,
                )
                .await
                .map_err(config_error)?,
            );
            if crate::site::active_app_php_version(fs, user)? != *php_version {
                return Err(update_conflict("The account PHP-FPM version changed."));
            }
            let config = self
                .maintenance_config
                .as_ref()
                .ok_or_else(missing_publication)?;
            fpm_gate::arm(
                fs,
                php_version,
                user,
                health_token.as_deref().ok_or_else(missing_publication)?,
            )?;
            fpm_gate::install_and_drain(self.ops, php_version, user, self.deadline, config).await?;
            health::verify_gate(self.ops, self.app, self.deadline).await?;
            self.launch = Some(launch);
            // Recheck database identity and layout only after in-flight PHP drains.
            let backup = self.prepare_core_database(&workspace).await?;
            self.backup_core_database(&workspace, &backup).await?;
            let launch = self.take_launch(self.deadline).await?;
            let live = self
                .record
                .directory(fs, self.app, self.site, true, false)?;
            let core = self
                .record
                .publication
                .as_mut()
                .and_then(|publication| publication.database.as_mut())
                .ok_or_else(missing_publication)?;
            if inventory::wordpress_version(&live, self.site.owner).as_deref()
                != core.previous_version.as_deref()
            {
                return Err(update_conflict(
                    "WordPress core changed before the snapshot.",
                ));
            }
            // Capture original file identities after admission is closed and
            // old workers have exited. Exchange retains those exact inodes.
            let tree =
                ConfigTxn::prepare_app_tree(&staged, &live, entries, false).map_err(fs_error)?;
            core.backup = Some(backup);
            core.maintenance
                .verify(&maintenance_stage, &live)
                .map_err(fs_error)?;
            // The new files can be loaded by a concurrent web request as
            // soon as the exchange begins. Arm database rollback first.
            self.record
                .publication
                .as_mut()
                .ok_or_else(missing_publication)?
                .tree = tree;
            self.core_phase(CorePhase::Updating)?;
            launch
        } else {
            launch
        };
        let publication = self
            .record
            .publication
            .as_ref()
            .ok_or_else(missing_publication)?;
        let tree = publication.tree.clone();
        let live = self
            .record
            .directory(fs, self.app, self.site, core, themes)?;
        let source = staged.try_clone().map_err(fs_error)?;
        let (launch, published) = spawn_blocking(move || (launch, tree.publish(&source, &live)))
            .await
            .map_err(|error| fs_error(error.into()))?;
        published.map_err(fs_error)?;
        publication
            .tree
            .verify(
                &staged,
                &self
                    .record
                    .directory(fs, self.app, self.site, core, themes)?,
            )
            .map_err(fs_error)?;

        let _launch = if let Some((_, version, locale)) = core_versions {
            self.launch = Some(launch);
            let guard = self
                .core_publication()?
                .backup
                .as_ref()
                .ok_or_else(missing_publication)?
                .migration_guard();
            let output = self
                .run_wp(wp([
                    "eval",
                    MIGRATE_DATABASE,
                    "--skip-plugins",
                    "--skip-themes",
                    &guard,
                ]))
                .await?;
            if output.stdout != b"LPANEL_MIGRATION_VERIFIED\n" || !output.stderr.is_empty() {
                return Err(update_conflict(
                    "The WordPress database upgrade reported errors.",
                ));
            }
            self.run_wp(wp([
                "core",
                "verify-checksums",
                &format!("--version={version}"),
                &format!("--locale={locale}"),
                "--skip-plugins",
                "--skip-themes",
            ]))
            .await?;
            let launch = self.take_launch(self.deadline).await?;
            // Replace the PHP opcode cache before probing the new front page.
            fpm_gate::drain(
                self.ops,
                &self.site.user,
                php_version.as_deref().ok_or_else(missing_publication)?,
                self.deadline,
            )
            .await?;
            health::check(
                self.ops,
                self.app,
                version,
                health_token.as_deref(),
                self.deadline,
            )
            .await?;
            launch
        } else {
            if active_extension {
                if let Some(php) = &active_php {
                    fpm_gate::drain(self.ops, &self.site.user, php, self.deadline).await?;
                }
                health::check(self.ops, self.app, "", None, self.deadline).await?;
            }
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
                &self
                    .record
                    .directory(fs, self.app, self.site, core, themes)?,
            )
            .map_err(fs_error)?;
        if core {
            let live = self
                .record
                .directory(fs, self.app, self.site, true, false)?;
            let maintenance_stage = File::open(self.workspace.root_path(".")).map_err(fs_error)?;
            self.core_publication()?
                .maintenance
                .verify(&maintenance_stage, &live)
                .map_err(fs_error)?;
            self.core_phase(CorePhase::Verified)?;
            self.core_publication()?
                .maintenance
                .rollback(&maintenance_stage, &live)
                .map_err(fs_error)?;
            fpm_gate::release(
                fs,
                php_version.as_deref().ok_or_else(missing_publication)?,
                user,
            )?;
        }
        self.record.committed = true;
        let committed = self.record.publication.take();
        if let Err(error) = self.record.store(fs, user) {
            self.record.publication = committed;
            return Err(error);
        }
        vendor.retain = false;
        Ok(())
    }

    fn core_publication(&self) -> Result<&CoreUpdate, ResponseError> {
        self.record
            .publication
            .as_ref()
            .and_then(|publication| publication.database.as_ref())
            .ok_or_else(missing_publication)
    }

    fn core_phase(&mut self, phase: CorePhase) -> Result<(), ResponseError> {
        self.record
            .publication
            .as_mut()
            .and_then(|publication| publication.database.as_mut())
            .ok_or_else(missing_publication)?
            .phase = phase;
        self.record.store(&self.ops.fs, &self.app.user)
    }

    async fn run_wp(&mut self, argv: Vec<OsString>) -> Result<Output, ResponseError> {
        let launch = self.take_launch(self.deadline).await?;
        let live = self
            .record
            .directory(&self.ops.fs, self.app, self.site, true, false)?;
        if let Some(core) = self
            .record
            .publication
            .as_ref()
            .and_then(|publication| publication.database.as_ref())
            && core.phase == CorePhase::Updating
        {
            let staged = File::open(self.workspace.root_path(".")).map_err(fs_error)?;
            core.maintenance.verify(&staged, &live).map_err(fs_error)?;
        }
        let argv = manager::bound_argv(argv, self.record.root);
        let argv = if self.record.manager_cli {
            manager::site_argv(&self.ops.fs, self.app, argv)?
        } else {
            super::laravel::Php::for_site(&self.ops.fs, &self.app.user)?.recipe_command(argv)
        };
        let command = wp_command(
            &self.site.user,
            &self.workdir,
            &self.home,
            self.site.owner,
            argv,
        );
        run_scope(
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

    async fn run_scoped(&mut self, command: ScopedCommand<'_>) -> Result<Output, ResponseError> {
        let launch = self.take_launch(self.deadline).await?;
        run_scope(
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
            None if self.maintenance_config.is_some() => {
                // A lifecycle writer may need the configuration lock after
                // stopping a scope. Yield it by aborting the update.
                schedule::lock_account_for_launch(&self.ops.fs, &self.app.user)
                    .map_err(schedule_busy)?
            }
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

    async fn finish(&mut self, succeeded: bool) -> Result<bool, ResponseError> {
        drop(self.config.take());
        drop(self.maintenance_config.take());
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
            return Ok(false);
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
            let committed = record.committed || succeeded;
            record.receipt(fs, user, committed)?;
            core_database::remove_dump(fs, user, &record.home)?;
            fs.remove_file(&recovery::record(user)).map_err(fs_error)?;
            if let Some(home) = home {
                discard(home.into());
            }
            Ok(committed)
        }
    }
}

fn missing_publication() -> ResponseError {
    update_conflict("WordPress update journal is missing its publication")
}

pub(super) fn wp_command<'a>(
    user: &str,
    workdir: &'a Path,
    home: &'a Path,
    owner: Owner,
    argv: Vec<OsString>,
) -> ScopedCommand<'a> {
    ScopedCommand {
        slice: crate::account_slice::name(user),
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

fn recovery_target(
    fs: &FsRoot,
    user: &str,
    record: &UpdateRecord,
) -> Result<Option<(Installed, SiteDocroot, bool)>, ResponseError> {
    let (owner, suspended) = match crate::account::ready_account(fs, user) {
        Ok(account) => account,
        Err(error) if matches!(error.code, ErrorCode::NotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    let site = SiteDocroot {
        user: user.to_owned(),
        domain: record.domain.clone(),
        owner,
        web_gid: crate::account::web_group(fs)?,
    };
    let app = match record.external_site {
        Some(identity) => Some(inventory::external_wordpress(&site, identity, &record.path)),
        None => super::state::read(
            fs,
            &super::state::install_file(user, &record.domain, &record.path),
        )?,
    };
    let Some(app) = app.filter(|app| app.id == record.install && app.wordpress.is_some()) else {
        return Ok(None);
    };
    if !record.still_bound(fs, &app, &site)? {
        return Ok(None);
    }
    if !suspended {
        match crate::site::active_app_site(fs, user, &record.domain) {
            Ok(_) => (),
            Err(error) if matches!(error.code, ErrorCode::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    Ok(Some((app, site, suspended)))
}

async fn recover_update(
    ops: &Operations,
    user: &str,
    mut record: UpdateRecord,
    launch: Flock<File>,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    let fs = &ops.fs;
    let unit = schedule::site_unit(user, &record.domain);
    if !record.needs_repair {
        record.needs_repair = true;
        record.store(fs, user)?;
    }
    let committed = record.committed
        || record
            .publication
            .as_ref()
            .and_then(|publication| publication.database.as_ref())
            .is_some_and(|core| core.phase == CorePhase::Verified);
    let home = Workspace::open(fs, &record.home).map_err(fs_error)?;
    let target = recovery_target(fs, user, &record)?;
    let Some((app, site, suspended)) = target else {
        if let Some(php) = record
            .publication
            .as_ref()
            .and_then(|p| p.database.as_ref())
            .and_then(|core| core.php_version.as_deref())
        {
            fpm_gate::release(fs, php, user)?;
        }
        record.receipt(fs, user, record.committed)?;
        if record.publication.is_some() {
            record.park(fs, user)?;
        } else {
            fs.remove_file(&recovery::record(user)).map_err(fs_error)?;
        }
        core_database::remove_dump(fs, user, &record.home)?;
        drop(launch);
        if record.publication.is_none()
            && let Some(home) = home
        {
            discard(home.into());
        }
        return Ok(record.committed);
    };
    let _config = if record
        .publication
        .as_ref()
        .is_some_and(|p| p.database.is_some())
    {
        Some(
            ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
                .await
                .map_err(config_error)?,
        )
    } else {
        None
    };
    let stage = if let Some(publication) = &record.publication {
        let workspace = Workspace::open(fs, &publication.stage)
            .map_err(fs_error)?
            .ok_or_else(missing_publication)?;
        let live = record.directory(
            fs,
            &app,
            &site,
            publication.core || publication.configuration,
            publication.themes,
        )?;
        let staged = publication.staging_tree(&workspace)?;
        let mut file_restore = Ok(());
        if publication
            .database
            .as_ref()
            .is_none_or(|core| core.phase.requires_rollback())
        {
            let tree = publication.tree.clone();
            file_restore = spawn_blocking(move || tree.rollback(&staged, &live))
                .await
                .map_err(|error| fs_error(error.into()))?
                .map_err(fs_error);
        }
        if let Some(core) = &publication.database {
            let home = home.as_ref().ok_or_else(missing_publication)?;
            if core.phase.requires_rollback() {
                let backup = core.backup.as_ref().ok_or_else(missing_publication)?;
                // Hold the account lock to keep lifecycle changes from
                // interrupting the restore between import and verification.
                let mut unsettled = false;
                backup
                    .restore(
                        user,
                        home,
                        site.owner,
                        ops.mysql_provider,
                        core_database::open_dump(fs, user, &record.home, home)?,
                    )?
                    .run(ops, deadline, &unit, &mut unsettled)
                    .await?;
                let output = backup
                    .verify(user, home, site.owner, ops.mysql_provider)?
                    .run(ops, deadline, &unit, &mut unsettled)
                    .await?;
                backup.verify_restore(&output.stdout)?;
                file_restore?;
                if let Some(version) = &core.previous_version {
                    let live = record.directory(fs, &app, &site, true, false)?;
                    if inventory::wordpress_version(&live, site.owner).as_ref() != Some(version) {
                        return Err(update_conflict(
                            "The previous WordPress version could not be verified.",
                        ));
                    }
                    if !suspended {
                        let php = crate::site::active_app_php_version(fs, user)?;
                        fpm_gate::drain(ops, user, &php, deadline).await?;
                        health::check(ops, &app, version, core.health_token.as_deref(), deadline)
                            .await?;
                    }
                }
                record
                    .publication
                    .as_mut()
                    .and_then(|publication| publication.database.as_mut())
                    .ok_or_else(missing_publication)?
                    .phase = CorePhase::Restored;
                record.store(fs, user)?;
            }
            let maintenance = record
                .publication
                .as_ref()
                .and_then(|publication| publication.database.as_ref())
                .ok_or_else(missing_publication)?;
            let maintenance_stage = File::open(home.root_path(".")).map_err(fs_error)?;
            let live = record.directory(fs, &app, &site, true, false)?;
            maintenance
                .maintenance
                .rollback(&maintenance_stage, &live)
                .map_err(fs_error)?;
            if let Some(version) = &maintenance.php_version {
                fpm_gate::release(fs, version, user)?;
            }
        } else if publication.core {
            file_restore?;
            // An older journal has no database backup. Keep its evidence for
            // repair after restoring the displaced files.
            record.park(fs, user)?;
            return Ok(false);
        } else {
            file_restore?;
            if let Some(php) = &publication.active_php
                && !suspended
            {
                fpm_gate::drain(ops, user, php, deadline).await?;
                health::check(ops, &app, "", None, deadline).await?;
            }
        }
        Some(workspace)
    } else {
        None
    };
    record.receipt(fs, user, committed)?;
    core_database::remove_dump(fs, user, &record.home)?;
    fs.remove_file(&recovery::record(user)).map_err(fs_error)?;
    // The staging inodes are no longer needed once the repair is durable.
    // Release lifecycle operations before deleting trees from disk.
    drop(launch);
    if let Some(stage) = stage {
        discard(stage.into());
    }
    if let Some(home) = home {
        discard(home.into());
    }
    Ok(committed)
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
            recover_update(ops, &user, record, launch, deadline)
                .await
                .map(|_| ())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%user, error = %error.message, "WordPress recovery is pending");
        }
    }
    core_database::sweep(fs, std::time::SystemTime::now())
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
