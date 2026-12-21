use std::{env, ffi::OsString, fs::File, io, path::Path};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, AppInstallSite, WordPressAction, WordPressExtension},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::{
    LaunchLocks, Package, Update, WP, Work, check_update_recovery, fs_error, inventory,
    packages::Vendor, run_wordpress, schedule, schedule_busy, update_conflict, wp, wp_command,
};
use crate::{
    fs_root::{
        FsRoot,
        appinstall::{
            Identity, Workspace, app_root, open_directory, read_app_header, read_app_metadata,
        },
    },
    operations::Operations,
    site, tools,
};

pub(super) const CONTENT_LAYOUT: &str = r#"
if (WP_CONTENT_DIR !== ABSPATH . 'wp-content' ||
    WP_PLUGIN_DIR !== WP_CONTENT_DIR . '/plugins' ||
    get_theme_root() !== WP_CONTENT_DIR . '/themes') {
    WP_CLI::error('Custom content directories are not supported by the panel updater.');
}
"#;

const NATIVE_UPDATE_STATUS: &str = r#"
if ((defined('AUTOMATIC_UPDATER_DISABLED') && AUTOMATIC_UPDATER_DISABLED)
    || (defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS)) {
    echo '"off"';
    return;
}
if (defined('WP_AUTO_UPDATE_CORE') && WP_AUTO_UPDATE_CORE !== false) {
    echo '"on"';
    return;
}
$core = !defined('WP_AUTO_UPDATE_CORE') && (
    get_site_option('auto_update_core_minor', 'enabled') === 'enabled'
    || get_site_option('auto_update_core_major', 'disabled') === 'enabled'
    || get_site_option('auto_update_core_dev', 'disabled') === 'enabled'
);
$extensions = get_site_option('auto_update_plugins', []) || get_site_option('auto_update_themes', []);
echo wp_json_encode($core || $extensions ? 'on' : 'off');
"#;

const CACHE_LIVE: &[u8] = b"lpanel-cache-live\n";
const CACHE_PROBE_LOAD: &str = r#"--exec=WP_CLI::add_wp_hook('enable_loading_object_cache_dropin', static function () {
    $candidate = stream_get_contents(STDIN, 32769);
    if (!$candidate || strlen($candidate) > 32768
        || WP_CONTENT_DIR !== ABSPATH . 'wp-content'
        || file_exists(WP_CONTENT_DIR . '/object-cache.php')) {
        WP_CLI::error('Could not load the private object-cache candidate.');
    }
    eval('?>' . $candidate);
    if (function_exists('wp_cache_init')) {
        wp_using_ext_object_cache(true);
    }
    return false;
});"#;

fn cache_probe(namespace: &str) -> String {
    // The namespace contains only the fixed prefix and generated hex digits.
    format!(
        r#"if (wp_using_ext_object_cache()
            && ($GLOBALS['wp_object_cache'] ?? null) instanceof Lpanel_Redis_Object_Cache
            && $GLOBALS['wp_object_cache']->lpanel_is_live('{namespace}')) {{
            echo "lpanel-cache-live\n";
        }}"#
    )
}

fn cache_probe_result(stdout: &[u8]) -> Result<(), ResponseError> {
    if stdout == CACHE_LIVE {
        Ok(())
    } else {
        Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "WordPress did not verify the private Redis cache.",
        ))
    }
}

#[derive(Deserialize, Serialize)]
struct Extension {
    name: String,
    status: String,
    version: String,
    update_version: String,
    auto_update: AutoUpdateStatus,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum AutoUpdateStatus {
    On,
    Off,
}

#[derive(Deserialize)]
struct ThemeOffer {
    name: String,
    update_version: String,
    update_package: String,
}

impl Extension {
    fn supported(&self) -> bool {
        validate::wordpress_slug(&self.name)
            && matches!(
                self.status.as_str(),
                "active" | "active-network" | "inactive" | "parent"
            )
            && self.version.len() <= 128
            && self.update_version.len() <= 128
    }
}

fn extension_command(kind: WordPressExtension) -> &'static str {
    match kind {
        WordPressExtension::Plugin => "plugin",
        WordPressExtension::Theme => "theme",
    }
}

fn list_args(kind: WordPressExtension) -> Vec<OsString> {
    wp([
        extension_command(kind),
        "list",
        "--format=json",
        "--fields=name,status,version,update_version,auto_update",
        "--skip-update-check",
        "--skip-plugins",
        "--skip-themes",
    ])
}

fn parse<T: serde::de::DeserializeOwned>(stdout: &[u8]) -> Result<T, ResponseError> {
    serde_json::from_slice(stdout).map_err(|_| {
        ResponseError::new(
            ErrorCode::CommandFailed,
            "WordPress returned invalid management data.",
        )
    })
}

pub(crate) async fn inspect(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    let target = validate::wordpress_target(params, &fs.system_path("/etc/passwd"), read_env)?;
    let user = &target.site_id.user;
    let domain = &target.site_id.domain;
    let _account = schedule::lock_account_for_launch(fs, user).map_err(schedule_busy)?;
    let _site = schedule::lock_site_job(fs, user, domain).map_err(schedule_busy)?;
    let config = fs.lock_configuration_for_read().map_err(schedule_busy)?;
    let (site, _) = site::active_app_site(fs, user, domain)?;
    let (app, discovered) =
        inventory::wordpress_by_id(fs, &site, &target.installation_id, deadline)?;
    let workdir = schedule::workdir(fs, &site, &app)?;
    let base = app_root(app.project.as_deref(), app.base.as_deref());
    let directory = site.app_directory(fs, &app.path, &base).map_err(fs_error)?;
    let root = Identity::of(&directory.metadata().map_err(fs_error)?);
    let (mut object_cache, cache_namespace) =
        super::object_cache::status(fs, user, &directory, site.owner);
    if let Some(discovered) = &discovered
        && discovered.identity != root
    {
        return Err(update_conflict("WordPress installation directory changed"));
    }
    if !tools::wordpress_ready(fs) {
        return Ok(
            json!({"ready": false, "native_updates": null, "plugins": [], "themes": [], "object_cache": object_cache}),
        );
    }
    drop(config);
    check_update_recovery(fs, user, domain)?;
    let unit = schedule::site_unit(user, domain);
    if !schedule::scope_idle(ops, &unit).await {
        return Err(update_conflict("site app command is busy"));
    }
    let run = |argv: Vec<OsString>| {
        let unit = &unit;
        let workdir = &workdir;
        let app = &app;
        async move {
            let argv = site_argv(fs, app, bound_argv(argv, root))?;
            let mut command =
                wp_command(user, workdir, Path::new("/nonexistent"), site.owner, argv);
            command.seconds = 12;
            command
                .run(ops, deadline, unit, &mut false)
                .await
                .map(|output| output.stdout)
        }
    };
    let plugins = parse_extensions(&run(list_args(WordPressExtension::Plugin)).await?)?;
    let themes = parse_extensions(&run(list_args(WordPressExtension::Theme)).await?)?;
    let code = match &cache_namespace {
        Some(namespace) => format!("{}\n{NATIVE_UPDATE_STATUS}", cache_probe(namespace)),
        None => NATIVE_UPDATE_STATUS.to_owned(),
    };
    let status = run(wp(["eval", &code, "--skip-plugins", "--skip-themes"])).await?;
    let native_status = if let Some(status) = status.strip_prefix(CACHE_LIVE)
        && cache_namespace.is_some()
    {
        object_cache = "enabled";
        status
    } else {
        &status
    };
    let native_updates: String = parse(native_status)?;
    Ok(
        json!({"ready": true, "native_updates": native_updates, "plugins": plugins, "themes": themes, "object_cache": object_cache}),
    )
}

fn parse_extensions(stdout: &[u8]) -> Result<Vec<Extension>, ResponseError> {
    let mut extensions: Vec<Extension> = parse(stdout)?;
    extensions.retain(Extension::supported);
    extensions.truncate(500);
    Ok(extensions)
}

fn site_url(domain: &str, path: &str) -> OsString {
    format!("--url=https://{domain}{path}").into()
}

pub(super) fn site_argv(
    fs: &FsRoot,
    app: &super::Installed,
    argv: Vec<OsString>,
) -> Result<Vec<OsString>, ResponseError> {
    let php = super::super::laravel::Php::for_site(fs, &app.user)?;
    Ok(php
        .scope_command()
        .chain(argv)
        .chain([site_url(&app.domain, &app.path)])
        .collect())
}

pub(in crate::appinstall) fn bound_argv(mut argv: Vec<OsString>, root: Identity) -> Vec<OsString> {
    let (device, inode) = root.device_inode();
    let device = device as i64;
    let inode = inode as i64;
    argv.push(format!(
        "--exec=$lpanel_cwd = stat('.'); if (!$lpanel_cwd || $lpanel_cwd['dev'] !== {device} || $lpanel_cwd['ino'] !== {inode}) {{ WP_CLI::error('WordPress installation directory changed.'); }}"
    ).into());
    argv
}

pub(crate) async fn manage(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let request = validate::wordpress_manage(params, &ops.fs.system_path("/etc/passwd"), read_env)?;
    run(
        ops,
        request.site_id,
        request.installation_id,
        request.change,
        request.operation_id,
        deadline,
    )
    .await
}

pub(crate) fn status(
    ops: &Operations,
    params: &Map<String, Value>,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let job = validate::wordpress_job(params, &ops.fs.system_path("/etc/passwd"), read_env)?;
    let fs = &ops.fs;
    let user = &job.site_id.user;
    let domain = &job.site_id.domain;
    // Reconciliation can reach the agent while the launch is still probing
    // its scope, before it has written an update journal.
    let _launch = match schedule::lock_wordpress_update(fs, user) {
        Ok(lock) => lock,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            return Ok(json!({"state": "pending"}));
        }
        Err(error) => return Err(fs_error(error)),
    };
    let state = if super::UpdateRecord::load(fs, user)?.is_some_and(|record| {
        record.domain == *domain && record.operation_id == Some(job.operation_id)
    }) {
        "pending"
    } else {
        match super::recovery::receipt(fs, user)? {
            Some(receipt)
                if receipt.domain == *domain && receipt.operation_id == job.operation_id =>
            {
                if receipt.committed {
                    "committed"
                } else {
                    "rolled_back"
                }
            }
            _ => "unknown",
        }
    };
    Ok(json!({"state": state}))
}

async fn run(
    ops: &Operations,
    target: AppInstallSite,
    installation_id: String,
    change: WordPressAction,
    operation_id: Option<u64>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let ops = ops.clone();
    // Account and site locks, scope shutdown, and recovery outlive an RPC waiter.
    tokio::spawn(async move {
        let fs = &ops.fs;
        let user = &target.user;
        let domain = &target.domain;
        let account = schedule::lock_account_for_launch(fs, user).map_err(schedule_busy)?;
        let _site = schedule::lock_site_job(fs, user, domain).map_err(schedule_busy)?;
        let _update = schedule::lock_wordpress_update(fs, user).map_err(schedule_busy)?;
        let config = fs.lock_configuration_for_read().map_err(schedule_busy)?;
        let (site, _) = site::active_app_site(fs, user, domain)?;
        let (app, discovered) = inventory::wordpress_by_id(fs, &site, &installation_id, deadline)?;
        let expected_root = discovered.as_ref().map(|directory| directory.identity);
        drop(config);
        if matches!(change, WordPressAction::Prepare {}) {
            drop(account);
            tools::ensure_wordpress(&ops, deadline).await?;
            return Ok(json!({"changed": true}));
        }
        if matches!(
            change,
            WordPressAction::ObjectCacheEnable {}
                | WordPressAction::ObjectCacheDisable {}
                | WordPressAction::ObjectCacheFlush {}
        ) {
            check_update_recovery(fs, user, domain)?;
            if crate::appinstall::wordpress_copy_gate_pending(fs, user)? {
                return Err(update_conflict("WordPress copy recovery is pending."));
            }
            let base = app_root(app.project.as_deref(), app.base.as_deref());
            let directory = site.app_directory(fs, &app.path, &base).map_err(fs_error)?;
            let root = Identity::of(&directory.metadata().map_err(fs_error)?);
            if expected_root.is_some_and(|expected| expected != root) {
                return Err(update_conflict("WordPress installation directory changed."));
            }
            if matches!(change, WordPressAction::ObjectCacheDisable {}) {
                super::check_deadline(deadline)?;
                super::object_cache::configure(fs, user, &directory, site.owner, &change)?;
            } else {
                let unit = schedule::site_unit(user, domain);
                if !schedule::scope_idle(&ops, &unit).await {
                    return Err(update_conflict("site app command is busy"));
                }
                let workdir = schedule::workdir(fs, &site, &app)?;
                let command = |code: &str, candidate: Option<&str>| {
                    let mut argv = bound_argv(wp(["eval", code, "--skip-plugins", "--skip-themes"]), root);
                    if candidate.is_some() {
                        argv.push(CACHE_PROBE_LOAD.into());
                    }
                    let argv = site_argv(
                        fs,
                        &app,
                        argv,
                    )?;
                    let mut command =
                        wp_command(user, &workdir, Path::new("/nonexistent"), site.owner, argv);
                    command.seconds = 15;
                    command.input = candidate.map(|bytes| zeroize::Zeroizing::new(bytes.as_bytes().to_vec()));
                    Ok::<_, ResponseError>(command)
                };
                if matches!(change, WordPressAction::ObjectCacheFlush {}) {
                    super::object_cache::configure(fs, user, &directory, site.owner, &change)?;
                    command("if (!($GLOBALS['wp_object_cache'] instanceof Lpanel_Redis_Object_Cache) || !wp_cache_flush()) { WP_CLI::error('The private Redis cache could not be reached.'); }", None)?
                        .run(&ops, deadline, &unit, &mut false)
                        .await?;
                } else {
                    command("if (WP_CONTENT_DIR !== ABSPATH . 'wp-content' || !class_exists('Redis', false) || version_compare(get_bloginfo('version'), '6.1', '<')) { WP_CLI::error('The object cache requires WordPress 6.1 or later, the default content directory and the PHP Redis extension.'); }", None)?
                        .run(&ops, deadline, &unit, &mut false)
                        .await?;
                    super::check_deadline(deadline)?;
                    super::object_cache::enable(fs, user, &directory, site.owner, async |namespace, candidate| {
                        let code = cache_probe(namespace);
                        let output = command(&code, candidate)?.run(&ops, deadline, &unit, &mut false).await?;
                        super::check_deadline(deadline)?;
                        cache_probe_result(&output.stdout)
                    })
                    .await?;
                }
            }
            return Ok(json!({"changed": true}));
        }
        let unit = schedule::site_unit(user, domain);
        if !schedule::scope_idle(&ops, &unit).await {
            return Err(update_conflict("site app command is busy"));
        }
        super::check_deadline(deadline)?;
        run_wordpress(
            &ops,
            &site,
            &app,
            &unit,
            LaunchLocks {
                account,
                config: None,
            },
            Work::Manage {
                change,
                expected_root,
                operation_id,
            },
        )
        .await?;
        Ok(json!({"changed": true}))
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

impl Update<'_> {
    async fn disable_native_updates(&mut self) -> Result<(), ResponseError> {
        use super::Publication;
        use crate::{config_txn::ConfigTxn, database};

        let fs = &self.ops.fs;
        let user = &self.app.user;
        let owner = self.site.owner;
        let live = self
            .record
            .directory(fs, self.app, self.site, true, false)?;
        let name = "wp-config.php";
        let original = zeroize::Zeroizing::new(
            read_app_metadata(&live, Path::new(name), owner, 256 * 1024).map_err(fs_error)?,
        );
        let stage =
            Workspace::create(fs, &database::new_operation_lock()?, owner).map_err(fs_error)?;
        let result = async {
            stage
                .write_file(name, original.as_bytes(), 0o600, owner)
                .map_err(fs_error)?;
            let path = stage.path("payload/wp-config.php").map_err(fs_error)?;
            let arg = super::super::env_arg("--config-file=", &path);
            let mut argv = wp([
                "config",
                "set",
                "AUTOMATIC_UPDATER_DISABLED",
                "true",
                "--raw",
                "--type=constant",
                "--exec=umask(0077);",
            ]);
            argv.push(arg);
            self.run_wp(argv).await?;
            let php = super::super::laravel::Php::for_site(fs, user)?;
            let argv = php
                .scope_command()
                .chain(["-l".into(), path.into_os_string()])
                .collect();
            let command = wp_command(user, &self.workdir, &self.home, owner, argv);
            command
                .run(self.ops, self.deadline, self.unit, &mut self.unsettled)
                .await?;

            let launch = self.take_launch(self.deadline).await?;
            let candidate = stage.payload().map_err(fs_error)?;
            stage.seal().map_err(fs_error)?;
            stage.check_private_file(name, owner).map_err(fs_error)?;
            stage.sync_update_payload(self.deadline).map_err(fs_error)?;
            let live = self
                .record
                .directory(fs, self.app, self.site, true, false)?;
            let tree = ConfigTxn::prepare_wordpress_config(&candidate, &live).map_err(fs_error)?;
            if read_app_metadata(&live, Path::new(name), owner, 256 * 1024).map_err(fs_error)?
                != *original
            {
                return Err(update_conflict(
                    "WordPress configuration changed during the update.",
                ));
            }
            self.record.publication = Some(Publication {
                stage: stage.id().to_owned(),
                core: false,
                themes: false,
                configuration: true,
                active_php: None,
                tree: tree.clone(),
                database: None,
            });
            self.record.store(fs, user)?;
            tree.publish(&candidate, &live).map_err(fs_error)?;
            tree.verify(&candidate, &live).map_err(fs_error)?;
            self.launch = Some(launch);
            let status = self
                .run_wp(wp([
                    "eval",
                    NATIVE_UPDATE_STATUS,
                    "--skip-plugins",
                    "--skip-themes",
                ]))
                .await?;
            if status.stdout != b"\"off\"" {
                return Err(update_conflict(
                    "WordPress did not confirm native updates were disabled.",
                ));
            }
            let _launch = self.take_launch(self.deadline).await?;
            tree.verify(
                &candidate,
                &self
                    .record
                    .directory(fs, self.app, self.site, true, false)?,
            )
            .map_err(fs_error)?;
            self.record.committed = true;
            self.record.publication = None;
            self.record.store(fs, user)?;
            Ok(())
        }
        .await;
        if result.is_ok()
            || super::UpdateRecord::load(fs, user).is_ok_and(|record| {
                record
                    .and_then(|record| record.publication)
                    .is_none_or(|publication| publication.stage != stage.id())
            })
        {
            super::discard(stage.into());
        }
        result
    }

    async fn manager_wp(&mut self, argv: Vec<OsString>) -> Result<Vec<u8>, ResponseError> {
        Ok(self.run_wp(argv).await?.stdout)
    }

    pub(super) async fn manage(
        &mut self,
        change: WordPressAction,
        external: bool,
    ) -> Result<(), ResponseError> {
        match change {
            WordPressAction::Prepare {}
            | WordPressAction::ObjectCacheEnable {}
            | WordPressAction::ObjectCacheDisable {}
            | WordPressAction::ObjectCacheFlush {} => {
                unreachable!("tool setup happens before starting a site operation")
            }
            WordPressAction::UpdateCore { minor_only } => {
                let locale = if external {
                    let output = self
                        .manager_wp(wp([
                            "eval",
                            "echo get_locale();",
                            "--skip-plugins",
                            "--skip-themes",
                        ]))
                        .await?;
                    let locale = std::str::from_utf8(&output).unwrap_or("").trim();
                    validate::appinstall_locale(locale)?;
                    locale.to_owned()
                } else {
                    self.app
                        .wordpress
                        .as_ref()
                        .ok_or_else(super::not_installed)?
                        .locale
                        .clone()
                };
                self.update_core(&locale, minor_only).await?;
            }
            WordPressAction::DisableNativeUpdates {} => self.disable_native_updates().await?,
            WordPressAction::Install { kind, slug } => self.package(kind, &slug, false).await?,
            WordPressAction::Update { kind, slug } => self.package(kind, &slug, true).await?,
            WordPressAction::Activate { kind, slug } => {
                self.manager_wp(wp([extension_command(kind), "activate", &slug]))
                    .await?;
            }
            WordPressAction::Deactivate { slug } => {
                self.manager_wp(wp(["plugin", "deactivate", &slug])).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn extension_preflight(
        &mut self,
        staged: &File,
        slug: &str,
        package: &Package<'_>,
    ) -> Result<bool, ResponseError> {
        let (kind, main_file) = match package {
            Package::Plugin(plugin) => (
                WordPressExtension::Plugin,
                plugin
                    .file
                    .as_deref()
                    .and_then(|file| file.split_once('/'))
                    .map(|(_, basename)| basename)
                    .ok_or_else(no_update)?,
            ),
            Package::Theme { .. } => (WordPressExtension::Theme, "style.css"),
            Package::Core { .. } => return Err(no_update()),
        };
        let directory = open_directory(staged, Path::new(slug)).map_err(fs_error)?;
        let headers =
            read_app_header(&directory, main_file.as_ref(), self.site.owner).map_err(fs_error)?;
        #[derive(Deserialize)]
        struct Platform {
            php: String,
            wordpress: String,
            multisite: bool,
        }
        let platform: Platform = parse(&self.manager_wp(wp([
            "eval",
            "echo wp_json_encode(['php' => PHP_VERSION, 'wordpress' => $GLOBALS['wp_version'], 'multisite' => is_multisite()]);",
            "--skip-plugins", "--skip-themes",
        ])).await?)?;
        if platform.multisite {
            return Err(update_conflict(
                "Extension updates require a single-site WordPress installation.",
            ));
        }
        check_requirements(
            &String::from_utf8_lossy(&headers),
            &platform.php,
            &platform.wordpress,
        )?;
        if matches!(kind, WordPressExtension::Plugin) {
            match read_app_header(&directory, "readme.txt".as_ref(), self.site.owner) {
                Ok(readme) => check_requirements(
                    &String::from_utf8_lossy(&readme),
                    &platform.php,
                    &platform.wordpress,
                )?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(fs_error(error)),
            }
        }
        let extensions = parse_extensions(&self.manager_wp(list_args(kind)).await?)?;
        let extension = extensions
            .into_iter()
            .find(|item| item.name == slug)
            .ok_or_else(no_update)?;
        Ok(matches!(
            extension.status.as_str(),
            "active" | "active-network" | "parent"
        ))
    }

    async fn package(
        &mut self,
        kind: WordPressExtension,
        slug: &str,
        replace: bool,
    ) -> Result<(), ResponseError> {
        self.manager_wp(wp([
            "eval",
            CONTENT_LAYOUT,
            "--skip-plugins",
            "--skip-themes",
        ]))
        .await?;
        let mut vendor = Vendor::new(self.ops, self.deadline)?;
        let owner = self.site.owner;
        match kind {
            WordPressExtension::Plugin => {
                let offer = if replace {
                    let mut offers = self
                        .plugin_offers()
                        .await?
                        .into_iter()
                        .filter(|item| item.name == slug);
                    offers
                        .next()
                        .filter(|offer| offer.file.is_some() && offers.next().is_none())
                        .ok_or_else(no_update)?
                } else {
                    vendor.plugin_info(slug).await?
                };
                vendor.plugin(Some(self), owner, &offer).await?;
                self.apply_package(&mut vendor, vec![slug.to_owned()], Package::Plugin(&offer))
                    .await
            }
            WordPressExtension::Theme => {
                let offered = if replace {
                    let offers: Vec<ThemeOffer> = parse(
                        &self
                            .manager_wp(wp([
                                "theme",
                                "list",
                                "--update=available,unavailable",
                                "--format=json",
                                "--fields=name,update_version,update_package",
                                "--skip-plugins",
                                "--skip-themes",
                            ]))
                            .await?,
                    )?;
                    Some(
                        offers
                            .into_iter()
                            .find(|item| item.name == slug)
                            .ok_or_else(no_update)?,
                    )
                } else {
                    None
                };
                let owner = self.site.owner;
                vendor
                    .theme(
                        Some(self),
                        owner,
                        slug,
                        offered.as_ref().map(|item| {
                            (item.update_version.as_str(), item.update_package.as_str())
                        }),
                    )
                    .await?;
                self.apply_package(
                    &mut vendor,
                    vec![slug.to_owned()],
                    Package::Theme { replace },
                )
                .await
            }
        }
    }
}

fn check_requirements(headers: &str, php: &str, wordpress: &str) -> Result<(), ResponseError> {
    for (header, platform, installed) in [
        ("Requires PHP", "PHP", php),
        ("Requires at least", "WordPress", wordpress),
    ] {
        let minimum = headers.lines().find_map(|line| {
            let (key, value) = line
                .trim_start_matches([' ', '\t', '/', '*', '#', '@'])
                .split_once(':')?;
            key.trim_end()
                .eq_ignore_ascii_case(header)
                .then(|| value.trim().trim_end_matches("*/").trim())
        });
        if let Some(minimum) = minimum.filter(|value| !value.is_empty()) {
            let minimum_version = super::packages::release_version(minimum).ok_or_else(|| {
                update_conflict("The WordPress package has an invalid version requirement.")
            })?;
            let installed_version =
                super::packages::release_version(installed.split('-').next().unwrap_or(installed))
                    .ok_or_else(|| {
                        update_conflict("The site's WordPress or PHP version is unsupported.")
                    })?;
            if installed_version < minimum_version {
                return Err(update_conflict(&format!(
                    "The extension requires {platform} {minimum}. This site runs {installed}."
                )));
            }
        }
    }
    Ok(())
}

fn no_update() -> ResponseError {
    update_conflict("No verifiable WordPress.org update is available for this extension.")
}

pub(in crate::appinstall) fn login_command(
    domain: &str,
    path: &str,
    script: &str,
) -> Vec<OsString> {
    // Keep the bootstrap in WP-CLI; the grant digest still travels on stdin.
    [
        WP.into(),
        "--path=.".into(),
        site_url(domain, path),
        "eval".into(),
        script.into(),
    ]
    .into()
}
