use std::{
    ffi::OsString,
    fs::File,
    io::{self, BufReader, Read, Seek},
    process::Output,
    time::Duration,
};

use lpanel_proto::{
    ResponseError,
    validate::{self, WordPressCopy, WordPressCopyMode, WordPressSchedule},
};
use serde::{Deserialize, Serialize};
use tokio::{task::spawn_blocking, time::Instant};
use zeroize::Zeroizing;

use super::{
    InstallEnvironment, core_database, fpm_gate, health, inventory, manager, schedule,
    update_conflict, wp, wp_command,
};
use crate::{
    account::config_error,
    appinstall::{Install, Installed, Step, check_deadline, env_arg, fs_error, state},
    config_txn::{ConfigError, ConfigGuard, ConfigTxn, nginx_workers},
    database,
    fs_root::{
        FsRoot, Owner, SiteDocroot,
        appinstall::{Identity, Workspace, app_root, read_app_metadata},
        directory_path,
    },
    site, templates,
};

const DUMP_LIMIT: u64 = 256 * 1024 * 1024;
const SOURCE_OPTIONS: &str = "wordpress-copy-source.cnf";
const DESTINATION_OPTIONS: &str = "wordpress-copy-destination.cnf";
const CUTOVER_CHECK_TIMEOUT: Duration = Duration::from_secs(3);
mod config;

pub(in crate::appinstall) fn nginx_marker(id: &str) -> std::path::PathBuf {
    std::path::Path::new("/etc/nginx/lpanel").join(format!("wordpress-copy-{id}.maintenance"))
}
pub(in crate::appinstall) const STAGING_PLUGIN: &[u8] = br#"<?php
if (defined('DOING_CRON') && DOING_CRON) {
    http_response_code(403);
    exit;
}
add_filter('pre_wp_mail', '__return_false', PHP_INT_MAX);
"#;

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::appinstall) struct StagingSite {
    pub domain: String,
    pub identity: Identity,
}

impl StagingSite {
    pub fn valid_for(&self, domain: &str) -> bool {
        validate::normalize_domain(&self.domain).as_deref().ok() == Some(self.domain.as_str())
            && domain
                .strip_suffix(&self.domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }
}

struct Root {
    site: SiteDocroot,
    app: Installed,
    directory: File,
}

impl Root {
    fn open(
        fs: &FsRoot,
        site: SiteDocroot,
        app: Installed,
        deadline: Instant,
    ) -> Result<Self, ResponseError> {
        if app.path != "/" || app.project.is_some() || app.docroot.is_some() {
            return Err(update_conflict(
                "WordPress copies require an installation at the site root.",
            ));
        }
        for file in state::records(fs, &state::site_dir(&site.user, &site.domain))? {
            check_deadline(deadline)?;
            if state::read(fs, &file)?
                .is_some_and(|other| other.site == app.site && other.path != "/")
            {
                return Err(update_conflict(
                    "WordPress copies require a site without other managed apps in subfolders.",
                ));
            }
        }
        let directory = site
            .app_directory(fs, "/", &app_root(None, None))
            .map_err(fs_error)?;
        Ok(Self {
            site,
            app,
            directory,
        })
    }

    fn identity(&self) -> Result<Identity, ResponseError> {
        self.directory
            .metadata()
            .map(|metadata| Identity::of(&metadata))
            .map_err(fs_error)
    }

    async fn command(
        &self,
        install: &mut Install<'_>,
        argv: Vec<OsString>,
    ) -> Result<Output, ResponseError> {
        let fs = &install.ops.fs;
        let site = schedule::active_site(fs, &self.app)?;
        let workdir = schedule::workdir(fs, &site, &self.app)?;
        let home = install.workspace.path("home").map_err(fs_error)?;
        let argv = manager::site_argv(fs, &self.app, manager::bound_argv(argv, self.identity()?))?;
        install
            .run_scoped(wp_command(
                &self.site.user,
                &workdir,
                &home,
                self.site.owner,
                argv,
            ))
            .await
    }

    async fn database(
        &self,
        install: &mut Install<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, ResponseError> {
        let output = self
            .command(
                install,
                wp([
                    "eval",
                    core_database::PREFLIGHT,
                    "--skip-plugins",
                    "--skip-themes",
                ]),
            )
            .await?;
        Ok(Zeroizing::new(output.stdout))
    }

    async fn check_configuration(&self, install: &mut Install<'_>) -> Result<(), ResponseError> {
        let unsupported = || {
            update_conflict(
                "WordPress copy requires a standard wp-config.php and standard content paths without cache drop-ins.",
            )
        };
        let contents = Zeroizing::new(
            read_app_metadata(
                &self.directory,
                std::path::Path::new("wp-config.php"),
                self.site.owner,
                64 * 1024,
            )
            .map_err(|_| unsupported())?,
        );
        let staging = self
            .app
            .wordpress
            .as_ref()
            .is_some_and(|wp| wp.staging_for.is_some());
        if !config::supported(&contents, staging) {
            return Err(unsupported());
        }
        let output = self
            .command(
                install,
                wp([
                    "eval",
                    &format!("{}{}", manager::CONTENT_LAYOUT, config::CHECK_LAYOUT),
                    "--skip-plugins",
                    "--skip-themes",
                ]),
            )
            .await?;
        if output.stdout != b"LPANEL_COPY_LAYOUT_OK\n" {
            return Err(unsupported());
        }
        Ok(())
    }
}

pub(in crate::appinstall) struct Prepared<'a> {
    input: &'a WordPressCopy,
    source: Root,
    pub live: Option<Identity>,
    pub live_installation_id: Option<String>,
    live_root: Option<Root>,
}

pub(in crate::appinstall) fn prepare<'a>(
    fs: &FsRoot,
    input: &'a WordPressCopy,
    destination: &SiteDocroot,
    environment: &InstallEnvironment,
    deadline: Instant,
) -> Result<Prepared<'a>, ResponseError> {
    if environment.open_lite_speed || !inventory::https(fs, &destination.domain)? {
        return Err(update_conflict(
            "WordPress copies require local PHP-FPM and HTTPS on the destination.",
        ));
    }
    if super::UpdateRecord::load(fs, &destination.user)?.is_some() {
        return Err(update_conflict("WordPress update recovery is pending."));
    }
    let (source, _) = site::active_app_site(fs, &destination.user, &input.source_domain)?;
    require_unprotected_source(fs, &source)?;
    let (app, discovered) =
        inventory::wordpress_by_id(fs, &source, &input.installation_id, deadline)?;
    let source = Root::open(fs, source, app, deadline)?;
    let staging = |app: &Installed| {
        app.wordpress
            .as_ref()
            .is_some_and(|wp| wp.staging_for.is_some())
    };
    if input.mode == WordPressCopyMode::Staging && staging(&source.app) {
        return Err(update_conflict(
            "A staging site cannot be the source of another staging copy.",
        ));
    }
    if let Some(discovered) = discovered
        && discovered.identity != source.identity()?
    {
        return Err(update_conflict("The WordPress copy source changed."));
    }
    let (live_root, live_installation_id) = if input.mode == WordPressCopyMode::Push {
        let expected = StagingSite {
            domain: destination.domain.clone(),
            identity: destination.app_site_identity(fs).map_err(fs_error)?,
        };
        if source
            .app
            .wordpress
            .as_ref()
            .and_then(|wp| wp.staging_for.as_ref())
            != Some(&expected)
        {
            return Err(update_conflict("This copy is not linked to the live site."));
        }
        let (app, id) = inventory::root_wordpress(fs, destination, deadline)?;
        if staging(&app) {
            return Err(update_conflict(
                "Push to live cannot replace another staging site.",
            ));
        }
        (
            Some(Root::open(fs, destination.clone(), app, deadline)?),
            Some(id),
        )
    } else {
        (None, None)
    };
    let live = live_root.as_ref().map(Root::identity).transpose()?;
    Ok(Prepared {
        input,
        source,
        live,
        live_installation_id,
        live_root,
    })
}

fn require_unprotected_source(fs: &FsRoot, source: &SiteDocroot) -> Result<(), ResponseError> {
    if !site::hosting_tools::read(fs, &source.user, &source.domain)?
        .protection
        .is_empty()
    {
        return Err(update_conflict(
            "WordPress cannot copy a source site with protected directories.",
        ));
    }
    Ok(())
}

const FINISH: &str = r#"
global $wpdb;
if ($wpdb->delete($wpdb->options, ['option_name' => 'lpanel_admin_login']) === false
    || $wpdb->delete($wpdb->usermeta, ['meta_key' => 'session_tokens']) === false) {
    WP_CLI::error('Could not clear copied login sessions.');
}
"#;

const CHECK_PRODUCTION_REFERENCES: &str = r#"
global $wpdb;
$counts = [];
foreach ([
    'options' => ['option_name', 'option_value'],
    'posts' => ['post_title', 'post_content', 'post_excerpt', 'post_content_filtered', 'to_ping', 'pinged', 'guid'],
    'postmeta' => ['meta_key', 'meta_value'],
] as $table => $columns) {
    $where = implode(' OR ', array_map(static fn($column) => "$column REGEXP %s", $columns));
    $query = $wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->$table} WHERE $where",
        array_fill(0, count($columns), $pattern));
    $count = $wpdb->get_var($query);
    if ($wpdb->last_error || $count === null) {
        WP_CLI::error('Could not check for production host references.');
    }
    $counts[] = (int) $count;
}
echo wp_json_encode($counts);
"#;

fn url_rewrites(host: &str, destination: &str) -> [(String, String); 2] {
    url_rewrites_for_scheme(host, destination, "https")
}

pub(in crate::appinstall) fn url_rewrites_for_scheme(
    host: &str,
    destination: &str,
    scheme: &str,
) -> [(String, String); 2] {
    let host = encoded_host_pattern(host);
    let boundary = r#"(?=$|[/?#\s"'<>()\[\]{},;&]|\\/|%2f|%3f|%23|%22|%27|%26|%20)"#;
    // Accept mixed raw/escaped and percent-encoded separators, matching only
    // the authority. Captures preserve JSON slash escaping in raw URLs.
    [
        (
            format!(
                r"(?:(?<![\w+.-])https?:|(?<![\w+.:/-]))(\\?/)(\\?/){host}(?::[0-9]+)?{boundary}"
            ),
            format!("{scheme}:${{1}}${{2}}{destination}"),
        ),
        (
            format!(
                r"(?:(?:(?<![\w+.-])https?:|(?<![\w+.:/-]))(?:%2f(?:%2f|/)|/%2f)|(?<![\w+.-])https?%3a(?:/|%2f){{2}}){host}(?:(?::|%3a)[0-9]+)?{boundary}"
            ),
            format!("{scheme}%3A%2F%2F{destination}"),
        ),
    ]
}

fn encoded_host_pattern(host: &str) -> String {
    host.bytes()
        .map(|byte| match byte {
            b'.' => r"(?:\.|%2e)".to_owned(),
            b'a'..=b'z' => format!(
                "(?:{}|%{byte:02x}|%{:02x})",
                char::from(byte),
                byte.to_ascii_uppercase()
            ),
            _ => format!("(?:{}|%{byte:02x})", char::from(byte)),
        })
        .collect()
}

async fn arm_gate(
    install: &mut Install<'_>,
    guard: &ConfigGuard,
) -> Result<(String, String), ResponseError> {
    check_deadline(install.deadline)?;
    let php = site::active_app_php_version(&install.ops.fs, &install.site.user)?;
    if install.php.version != php {
        return Err(update_conflict(
            "The PHP-FPM version changed during the WordPress copy.",
        ));
    }
    let token = format!("copy-{}", database::new_operation_lock()?);
    install.pending.wordpress_maintenance_php = Some(php.clone());
    install.pending.store(&install.ops.fs)?;
    fpm_gate::arm(&install.ops.fs, &php, &install.site.user, &token)?;
    fpm_gate::install_and_drain(
        install.ops,
        &php,
        &install.site.user,
        install.deadline,
        guard,
    )
    .await?;
    Ok((php, token))
}

impl Prepared<'_> {
    pub fn locale(&self) -> &str {
        self.source
            .app
            .wordpress
            .as_ref()
            .map_or("en_US", |app| app.locale.as_str())
    }

    pub fn staging_for(&self) -> Option<StagingSite> {
        (self.input.mode == WordPressCopyMode::Staging).then(|| StagingSite {
            domain: self.source.site.domain.clone(),
            identity: self.source.app.site,
        })
    }

    pub fn live_schedule(&self) -> Option<(WordPressSchedule, u64)> {
        let app = &self.live_root.as_ref()?.app;
        Some((app.wordpress.as_ref()?.schedule?, app.scheduled_from?))
    }

    pub async fn apply(&self, install: &mut Install<'_>) -> Result<(), ResponseError> {
        let workspace = install.workspace.clone();
        let home = workspace.path("home").map_err(fs_error)?;
        {
            let guard = ConfigGuard::acquire(
                &install.ops.fs,
                install.ops.runner.as_ref(),
                install.deadline,
                &install.ops.recovery,
            )
            .await
            .map_err(config_error)?;
            require_unprotected_source(&install.ops.fs, &self.source.site)?;
            arm_gate(install, &guard).await?;
        }
        self.verify_snapshot_gate(install).await?;
        let before = self.snapshot_tree(install, false).await?;
        self.source.check_configuration(install).await?;
        let (source, home_url, site_url, blog_public, version) =
            self.inspect_snapshot(install).await?;
        self.snapshot_tree(install, true).await?;
        let dump = self
            .export_database(install, &workspace, &source, &home)
            .await?;
        if before != self.snapshot_tree(install, false).await? {
            return Err(update_conflict(
                "The source files changed during the WordPress snapshot.",
            ));
        }
        self.verify_snapshot_gate(install).await?;
        {
            let _guard = ConfigGuard::acquire(
                &install.ops.fs,
                install.ops.runner.as_ref(),
                install.deadline,
                &install.ops.recovery,
            )
            .await
            .map_err(config_error)?;
            require_unprotected_source(&install.ops.fs, &self.source.site)?;
            install.pending.release_wordpress_gate(&install.ops.fs)?;
        }
        let dump = verify_dump(&workspace, dump, install.deadline).await?;
        install
            .step(Step::CreateDatabase, &minijinja::Value::UNDEFINED)
            .await?;
        self.import_database(install, &workspace, dump, &home)
            .await?;
        self.configure_copy(
            install,
            &workspace,
            &source.backup.prefix,
            (&home_url, &site_url),
            blog_public,
        )
        .await?;
        install.resolved_version = Some(version);
        Ok(())
    }

    async fn verify_snapshot_gate(&self, install: &Install<'_>) -> Result<(), ResponseError> {
        health::verify_gate_at(
            install.ops,
            &self.source.site.domain,
            "/index.php",
            install.deadline,
        )
        .await
    }

    async fn inspect_snapshot(
        &self,
        install: &mut Install<'_>,
    ) -> Result<
        (
            core_database::Login,
            String,
            String,
            Option<&'static str>,
            String,
        ),
        ResponseError,
    > {
        let source_credentials = self.source.database(install).await?;
        let source = local_database(&source_credentials, &install.site.user)?;
        if source.backup.name == install.db_name {
            return Err(update_conflict("The copy requires a new database."));
        }
        let (home_url, site_url) = self.urls(install).await?;
        let blog_public = if let Some(live) = &self.live_root {
            live.check_configuration(install).await?;
            let live_credentials = live.database(install).await?;
            let backup = local_database(&live_credentials, &install.site.user)?.backup;
            if backup.name == source.backup.name
                || backup.name == install.db_name
                || !self.input.backup_databases.contains(&backup.name)
            {
                return Err(update_conflict(
                    "The backup did not include the live site's separate database.",
                ));
            }
            let output = live
                .command(
                    install,
                    wp([
                        "option",
                        "get",
                        "blog_public",
                        "--skip-plugins",
                        "--skip-themes",
                    ]),
                )
                .await?;
            Some(match output.stdout.trim_ascii() {
                b"1" => "1",
                b"0" => "0",
                _ => return Err(update_conflict("Could not read live search visibility.")),
            })
        } else if self.input.mode == WordPressCopyMode::Staging {
            Some("0")
        } else {
            None
        };
        let version = inventory::wordpress_version(&self.source.directory, install.site.owner)
            .ok_or_else(|| update_conflict("Could not identify the WordPress version to copy."))?;
        Ok((source, home_url, site_url, blog_public, version))
    }

    async fn snapshot_tree(
        &self,
        install: &mut Install<'_>,
        copy: bool,
    ) -> Result<Vec<u8>, ResponseError> {
        let workspace = &install.workspace;
        let home = workspace.path("home").map_err(fs_error)?;
        let payload = workspace.path("payload").map_err(fs_error)?;
        let worker = std::env::current_exe().map_err(fs_error)?;
        let mut command = wp_command(
            &install.site.user,
            &payload,
            &home,
            install.site.owner,
            vec![
                worker.into_os_string(),
                "backup-worker".into(),
                if copy {
                    "copy-wordpress"
                } else {
                    "fingerprint-wordpress"
                }
                .into(),
            ],
        );
        command.input_file = Some(self.source.directory.try_clone().map_err(fs_error)?);
        if copy {
            command.output = Some((workspace.payload().map_err(fs_error)?, DUMP_LIMIT));
        }
        let output = install.run_scoped(command).await?.stdout;
        if !copy && output.len() != ring::digest::SHA256_OUTPUT_LEN {
            return Err(update_conflict(
                "Could not verify the WordPress file snapshot.",
            ));
        }
        Ok(output)
    }

    async fn configure_copy(
        &self,
        install: &mut Install<'_>,
        workspace: &Workspace,
        prefix: &str,
        (home_url, site_url): (&str, &str),
        blog_public: Option<&str>,
    ) -> Result<(), ResponseError> {
        let db_name = install.db_name;
        let password = Zeroizing::new(format!("{}\n", install.db_password.as_str()).into_bytes());
        let config = wp([
            "config",
            "create",
            "--exec=umask(0077);",
            &format!("--dbname={db_name}"),
            &format!("--dbuser={db_name}"),
            "--dbhost=localhost",
            "--dbcharset=utf8mb4",
            &format!("--dbprefix={prefix}"),
            "--skip-check",
            "--prompt=dbpass",
        ]);
        self.staged_wp(install, config, Some(password)).await?;
        self.staged_wp(
            install,
            wp([
                "config",
                "set",
                "FS_METHOD",
                "direct",
                "--type=constant",
                "--exec=umask(0077);",
            ]),
            None,
        )
        .await?;
        self.staged_wp(
            install,
            wp([
                "config",
                "set",
                "AUTOMATIC_UPDATER_DISABLED",
                "true",
                "--raw",
                "--type=constant",
                "--exec=umask(0077);",
            ]),
            None,
        )
        .await?;

        if self.input.mode == WordPressCopyMode::Staging {
            self.configure_staging(install, workspace).await?;
        }
        let destination_url = format!("https://{}", install.site.domain);
        for (origin, replacement) in url_rewrites(&self.source.site.domain, &install.site.domain) {
            let mut command = wp([
                "search-replace",
                &origin,
                &replacement,
                "--regex",
                "--regex-flags=i",
                "--all-tables-with-prefix",
                "--precise",
                "--quiet",
                "--skip-plugins",
                "--skip-themes",
            ]);
            if self.input.mode == WordPressCopyMode::Clone {
                command.push("--skip-columns=guid".into());
            }
            self.staged_wp(install, command, None).await?;
        }
        for (option, old) in [("home", home_url), ("siteurl", site_url)] {
            let new = if old.ends_with('/') {
                format!("{destination_url}/")
            } else {
                destination_url.clone()
            };
            let value = self
                .staged_wp(
                    install,
                    wp(["option", "get", option, "--skip-plugins", "--skip-themes"]),
                    None,
                )
                .await?;
            if value.stdout.trim_ascii() != new.as_bytes() {
                return Err(update_conflict(
                    "The copied WordPress URL could not be verified.",
                ));
            }
        }
        if let Some(public) = blog_public {
            self.staged_wp(
                install,
                wp([
                    "option",
                    "update",
                    "blog_public",
                    public,
                    "--skip-plugins",
                    "--skip-themes",
                ]),
                None,
            )
            .await?;
        }
        self.staged_wp(
            install,
            wp(["eval", FINISH, "--skip-plugins", "--skip-themes"]),
            None,
        )
        .await?;
        if self.input.mode == WordPressCopyMode::Staging {
            self.verify_production_references(install).await?;
        }
        self.staged_wp(install, wp(["core", "is-installed"]), None)
            .await?;
        Ok(())
    }

    async fn verify_production_references(
        &self,
        install: &mut Install<'_>,
    ) -> Result<(), ResponseError> {
        let host = encoded_host_pattern(&self.source.site.domain);
        let pattern =
            format!(r"(?i)(?:(?<=%2f)|(?<![\w.@-])(?<!%2e)){host}(?![\w-]|\.[a-z0-9]|%2e)");
        let script = format!(
            "$pattern = '{}';\n{CHECK_PRODUCTION_REFERENCES}",
            pattern.replace('\\', r"\\").replace('\'', r"\'")
        );
        let result = self
            .staged_wp(
                install,
                wp(["eval", &script, "--skip-plugins", "--skip-themes"]),
                None,
            )
            .await?;
        let [options, posts, postmeta] = serde_json::from_slice::<[u64; 3]>(&result.stdout)
            .map_err(|_| update_conflict("Could not check for production host references."))?;
        if options != 0 || posts != 0 || postmeta != 0 {
            return Err(update_conflict(&format!(
                "Staging still references {} in {options} options, {posts} posts and {postmeta} post metadata rows.",
                self.source.site.domain
            )));
        }
        Ok(())
    }

    pub async fn stage_publication_gate(
        &self,
        install: &mut Install<'_>,
        guard: &ConfigGuard,
        txn: &mut ConfigTxn,
        site: &SiteDocroot,
        attachments: templates::SiteAttachments<'_>,
        docroot: &str,
    ) -> Result<(), ResponseError> {
        require_unprotected_source(&install.ops.fs, &self.source.site)?;
        let (php, token) = arm_gate(install, guard).await?;
        let ops = install.ops.clone();
        let deadline = install.deadline;
        let backend = self.live_root.as_ref().unwrap_or(&self.source);
        health::verify_gate_at(
            &ops,
            &backend.site.domain,
            "/index.php",
            deadline.min(Instant::now() + CUTOVER_CHECK_TIMEOUT),
        )
        .await?;

        let marker = nginx_marker(&install.pending.id);
        let worker_log = nginx_workers::marker(&install.pending.id);
        check_deadline(deadline)?;
        ops.fs
            .write_atomic(&marker, b"maintenance\n", 0o644, site::agent_owner())
            .map_err(fs_error)?;
        let mut vhost = templates::render_wordpress_cutover_vhost(
            &ops.fs,
            site,
            attachments,
            docroot,
            &marker,
            (&worker_log, &install.pending.id),
        )?;
        let traffic_id = site::traffic_identity(&ops.fs, &site.user, &site.domain)?;
        crate::traffic::preserve_logging(
            &ops.fs,
            &mut vhost.contents,
            &site.domain,
            traffic_id.as_deref(),
        )?;
        txn.stage(&worker_log, Vec::new(), 0o600, site::agent_owner())
            .map_err(fs_error)?;
        if let Some(live) = &self.live_root
            && live.app.id != install.pending.id
            && database::valid_operation_lock(&live.app.id)
        {
            let previous_log = nginx_workers::marker(&live.app.id);
            if ops.fs.path_exists(&previous_log).map_err(fs_error)? {
                txn.stage_removal(previous_log).map_err(fs_error)?;
            }
        }
        txn.stage(&vhost.path, vhost.contents, 0o644, site::agent_owner())
            .map_err(fs_error)?;
        txn.require_active_services();
        site::test_nginx(txn);
        site::add_nginx_apply(txn, &vhost.path, "reload")?;
        let gate_ops = ops.clone();
        let domain = site.domain.clone();
        let gate_domain = domain.clone();
        let generation = install.pending.id.clone();
        let verify_gate = async move {
            health::verify_cutover_gate(
                &gate_ops,
                &gate_domain,
                &generation,
                deadline.min(Instant::now() + CUTOVER_CHECK_TIMEOUT),
            )
            .await
            .map_err(copy_verification)
        };

        let database = install.db_name.to_owned();
        let user = site.user.clone();
        let version = install.resolved_version.clone().ok_or_else(|| {
            update_conflict("The copied WordPress version could not be verified.")
        })?;
        let verify_site = async move {
            fpm_gate::drain(&ops, &user, &php, deadline)
                .await
                .map_err(copy_verification)?;
            health::verify_copy(
                &ops,
                &domain,
                &token,
                &database,
                &version,
                deadline.min(Instant::now() + CUTOVER_CHECK_TIMEOUT),
            )
            .await
            .map_err(copy_verification)
        };
        txn.gate_app_publication(verify_gate, verify_site);
        Ok(())
    }

    async fn configure_staging(
        &self,
        install: &mut Install<'_>,
        workspace: &Workspace,
    ) -> Result<(), ResponseError> {
        for (name, value) in [
            ("WP_ENVIRONMENT_TYPE", "'staging'"),
            ("DISABLE_WP_CRON", "true"),
        ] {
            self.staged_wp(
                install,
                wp([
                    "config",
                    "set",
                    name,
                    value,
                    "--raw",
                    "--type=constant",
                    "--exec=umask(0077);",
                ]),
                None,
            )
            .await?;
        }
        install
            .run_step(
                ["/usr/bin/mkdir", "-p", "--", "wp-content/mu-plugins"]
                    .map(OsString::from)
                    .into(),
                None,
                10,
                32,
            )
            .await?;
        workspace
            .write_file(
                "wp-content/mu-plugins/lpanel-staging.php",
                STAGING_PLUGIN,
                0o644,
                install.site.owner,
            )
            .map_err(fs_error)
    }

    async fn urls(&self, install: &mut Install<'_>) -> Result<(String, String), ResponseError> {
        let read = |option| wp(["option", "get", option, "--skip-plugins", "--skip-themes"]);
        let home = self.source.command(install, read("home")).await?;
        let site = self.source.command(install, read("siteurl")).await?;
        let parse = |bytes: Vec<u8>| {
            let value = String::from_utf8(bytes).map_err(|_| unsupported_url())?;
            let url = value.trim();
            let host = &self.source.site.domain;
            let authority = url.strip_prefix("//").or_else(|| {
                let (scheme, rest) = url.split_once("://")?;
                ["http", "https"]
                    .iter()
                    .any(|expected| scheme.eq_ignore_ascii_case(expected))
                    .then_some(rest)
            });
            if authority.is_some_and(|rest| {
                rest.strip_suffix('/')
                    .unwrap_or(rest)
                    .eq_ignore_ascii_case(host)
            }) {
                return Ok(url.to_owned());
            }
            Err(unsupported_url())
        };
        Ok((parse(home.stdout)?, parse(site.stdout)?))
    }

    async fn staged_wp(
        &self,
        install: &mut Install<'_>,
        argv: Vec<OsString>,
        input: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Output, ResponseError> {
        let argv = install
            .php
            .scope_command()
            .chain(argv)
            .chain([format!("--url=https://{}/", install.site.domain).into()])
            .collect();
        install.run_step(argv, input, 90, 256).await
    }

    async fn export_database(
        &self,
        install: &mut Install<'_>,
        workspace: &Workspace,
        source: &core_database::Login,
        home: &std::path::Path,
    ) -> Result<File, ResponseError> {
        let owner = install.site.owner;
        credentials(
            workspace,
            SOURCE_OPTIONS,
            &source.backup.user,
            &source.password,
            owner,
        )?;
        let source_options = workspace.path(SOURCE_OPTIONS).map_err(fs_error)?;
        let dump = workspace
            .staging_file("wordpress-copy.sql")
            .map_err(fs_error)?;
        let (program, flags) = install.ops.mysql_provider.dump_client();
        let mut argv = vec![program.into(), env_arg("--defaults-file=", &source_options)];
        argv.extend(flags.iter().copied().map(OsString::from));
        argv.extend([
            "--single-transaction".into(),
            "--skip-lock-tables".into(),
            "--no-tablespaces".into(),
            "--skip-triggers".into(),
            "--hex-blob".into(),
            "--".into(),
            source.backup.name.clone().into(),
        ]);
        let mut export = wp_command(&install.site.user, home, home, owner, argv);
        export.output = Some((dump.try_clone().map_err(fs_error)?, DUMP_LIMIT));
        install.run_scoped(export).await?;
        Ok(dump)
    }

    async fn import_database(
        &self,
        install: &mut Install<'_>,
        workspace: &Workspace,
        dump: File,
        home: &std::path::Path,
    ) -> Result<(), ResponseError> {
        let owner = install.site.owner;
        credentials(
            workspace,
            DESTINATION_OPTIONS,
            install.db_name,
            &install.db_password,
            owner,
        )?;
        let destination_options = workspace.path(DESTINATION_OPTIONS).map_err(fs_error)?;
        let (program, flags) = install.ops.mysql_provider.client();
        let mut argv = vec![
            program.into(),
            env_arg("--defaults-file=", &destination_options),
        ];
        argv.extend(flags.iter().copied().map(OsString::from));
        argv.extend([
            "--binary-mode".into(),
            "--local-infile=0".into(),
            "--skip-reconnect".into(),
            "--".into(),
            install.db_name.into(),
        ]);
        let mut import = wp_command(&install.site.user, home, home, owner, argv);
        import.input_file = Some(dump);
        install.run_scoped(import).await?;
        Ok(())
    }
}

fn copy_verification(error: ResponseError) -> ConfigError {
    ConfigError::WordPressCopyVerification(error.message)
}

async fn verify_dump(
    workspace: &Workspace,
    mut dump: File,
    deadline: Instant,
) -> Result<File, ResponseError> {
    let mut verified = workspace
        .staging_file("wordpress-copy-verified.sql")
        .map_err(fs_error)?;
    spawn_blocking(move || {
        dump.rewind().map_err(fs_error)?;
        // Import exactly the reviewed bytes. The export scope only had a
        // writable descriptor for the original inode.
        let source = crate::backup::DeadlineReader(dump, deadline);
        let size = io::copy(&mut source.take(DUMP_LIMIT + 1), &mut verified).map_err(fs_error)?;
        if !(1..=DUMP_LIMIT).contains(&size) {
            return Err(update_conflict(
                "The WordPress database copy is empty or exceeds the size limit.",
            ));
        }
        let read = || File::open(directory_path(&verified)).map_err(fs_error);
        crate::backup::verify_database_dump(BufReader::new(crate::backup::DeadlineReader(
            read()?,
            deadline,
        )))
        .map_err(|error| {
            update_conflict(&format!(
                "WordPress database copy could not be verified: {error}."
            ))
        })?;
        read()
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

fn unsupported_url() -> ResponseError {
    update_conflict("The WordPress home and site URLs must match the source domain.")
}

fn local_database(bytes: &[u8], user: &str) -> Result<core_database::Login, ResponseError> {
    let login: core_database::Login = serde_json::from_slice(bytes).map_err(|_| {
        update_conflict("WordPress copies require a dedicated local single-site database.")
    })?;
    login.backup.validate(user)?;
    validate::db_password(&login.password)?;
    if login.backup.host != "localhost" {
        return Err(update_conflict(
            "WordPress copies require a local database.",
        ));
    }
    Ok(login)
}

pub(in crate::appinstall) fn credentials(
    workspace: &Workspace,
    file: &str,
    user: &str,
    password: &str,
    owner: Owner,
) -> Result<(), ResponseError> {
    let options = Zeroizing::new(format!(
        "[client]\nprotocol=socket\nuser={user}\npassword=\"{password}\"\n"
    ));
    workspace
        .write_protected(file, options.as_bytes(), owner.gid)
        .map_err(fs_error)
}
