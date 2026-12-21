use std::{
    collections::VecDeque,
    ffi::OsString,
    fs::File,
    io::{self, Read, Seek},
    path::Path,
    process::Output,
    sync::Arc,
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    task::spawn_blocking,
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

use super::{
    CLEANUP_TIMEOUT, Download, Pending, ScopedCommand, check_deadline, env_arg, fs_error,
    recipe::ChecksumFormat, rollback_error, schedule, state, wordpress,
};
use crate::{
    account::config_error,
    config_txn::{ConfigGuard, ConfigTxn},
    database,
    fs_root::appinstall::{AppPublication, Destination, StagedApp, Workspace, app_root},
    operations::{Operations, timed_out},
    site,
};

const UPDATE_TIMEOUT: Duration = Duration::from_secs(240);
const DUMP_LIMIT: u64 = 256 * 1024 * 1024;
const DUMP: &str = "database.sql";
const DB_OPTIONS: &str = "database.cnf";
const CLI_ADAPTER: &str = "joomla-update.php";
const RELEASES: &str = "https://api.github.com/repos/joomla/joomla-cms/releases/tags";
const PACKAGES: &str = "https://github.com/joomla/joomla-cms/releases/download";
const CHECKSUM_CACHE_TTL: Duration = Duration::from_secs(3600);
const CHECKSUM_CACHE_CAPACITY: usize = 32;

#[derive(Default)]
pub(crate) struct ReleaseChecksums {
    entries: VecDeque<ReleaseChecksum>,
}

struct ReleaseChecksum {
    url: String,
    digest: String,
    expires: Instant,
}

impl ReleaseChecksums {
    pub(super) fn get(&self, url: &str, now: Instant) -> Option<String> {
        self.entries
            .iter()
            .find(|entry| entry.url == url && entry.expires > now)
            .map(|entry| entry.digest.clone())
    }

    pub(super) fn remember(&mut self, url: String, digest: String, now: Instant) {
        self.entries
            .retain(|entry| entry.url != url && entry.expires > now);
        if self.entries.len() == CHECKSUM_CACHE_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back(ReleaseChecksum {
            url,
            digest,
            expires: now + CHECKSUM_CACHE_TTL,
        });
    }
}

pub(super) async fn update_target(
    ops: &Operations,
    input: validate::AppInstallTarget,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    check_deadline(deadline)?;
    let ops = ops.clone();
    tokio::spawn(async move { update_install(&ops, input, Instant::now() + UPDATE_TIMEOUT).await })
        .await
        .map_err(|_| ResponseError::new(ErrorCode::Internal, "Joomla update interrupted"))?
}

async fn update_install(
    ops: &Operations,
    input: validate::AppInstallTarget,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    let user = &input.site_id.user;
    let domain = &input.site_id.domain;
    let _account = ops.lock_account_database(user, deadline).await?;
    // A WordPress install beneath this root could otherwise change while Joomla
    // copies and replaces the tree. Recovery holds this same site lock.
    let _site = schedule::lock_site_job(fs, user, domain).map_err(schedule::schedule_busy)?;
    wordpress::check_update_recovery(fs, user, domain)?;
    let _database = timeout_at(deadline, ops.database_service.read())
        .await
        .map_err(|_| timed_out())?;
    if let Some(record) = Pending::load(fs, user)? {
        if record.laravel_update.is_some() {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "Laravel update recovery is pending",
            ));
        }
        record.recover(ops, deadline).await?;
    }
    let guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let (site, _) = site::active_app_site(fs, user, domain)?;
    let php = super::laravel::Php::for_site(fs, user)?;
    let identity = site.app_site_identity(fs).map_err(fs_error)?;
    let not_found = || ResponseError::new(ErrorCode::NotFound, "Joomla install was not found");
    let mut installed = state::read(fs, &state::install_file(user, domain, &input.path))?
        .filter(|app| app.site == identity && app.docroot.is_none())
        .ok_or_else(not_found)?;
    if !installed.is_joomla(fs)? {
        return Err(not_found());
    }

    let root = app_root(installed.project.as_deref(), installed.base.as_deref());
    check_docroot(ops, &installed)?;
    let target = Arc::new(
        site.open_app_destination(fs, &input.path, &root)
            .and_then(|target| target.for_update(site.owner))
            .map_err(fs_error)?,
    );
    let mut pending = Pending {
        id: database::new_operation_lock()?,
        site,
        path: input.path,
        base: installed.base.clone(),
        project: installed.project.clone(),
        database: None,
        update_database: None,
        publication: None,
        laravel_update: None,
        site_copy_databases: None,
        wordpress_maintenance_php: None,
        scope: None,
        committed: false,
        transactional: true,
    };
    pending.store(fs)?;
    drop(guard);

    let result = async {
        let workspace =
            Arc::new(Workspace::create(fs, &pending.id, pending.site.owner).map_err(fs_error)?);
        let mut staged = Update {
            ops,
            pending: &mut pending,
            workspace: &workspace,
            php,
            deadline,
        };
        let Some(version) = staged.prepare(&target).await? else {
            return Ok(None);
        };

        let sync_workspace = workspace.clone();
        spawn_blocking(move || sync_workspace.sync_update_payload(deadline))
            .await
            .map_err(|error| fs_error(error.into()))?
            .map_err(fs_error)?;
        let guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        let result = staged.publish(&guard, &mut installed, target).await;
        // Decide the outcome under the same lock as the manifest transaction.
        staged.pending.settle_publication(fs, None)?;
        result.map(|()| Some(version))
    }
    .await;

    let committed = pending.committed;
    let path = pending.path.clone();
    let cleanup = pending.finish(ops, None).await;
    match (result, cleanup) {
        (Err(error), Err(cleanup)) => Err(rollback_error(&error, cleanup)),
        (Err(error), _) => Err(error),
        (Ok(Some(_)), _) if !committed => {
            Err(update_error("Joomla update commit record is missing"))
        }
        (Ok(version), cleanup) => {
            if let Err(error) = cleanup {
                if !committed {
                    return Err(error);
                }
                tracing::warn!(user, domain, error = %error.message, "committed Joomla update cleanup is pending");
            }
            Ok(
                json!({"app": "joomla", "path": path, "updated": version.is_some(), "version": version}),
            )
        }
    }
}

fn check_docroot(ops: &Operations, installed: &state::Installed) -> Result<(), ResponseError> {
    if state::docroot(&ops.fs, &installed.user, &installed.domain)?
        != state::project_docroot(
            &installed.user,
            &installed.domain,
            installed.project.as_deref(),
            installed.base.as_deref(),
        )
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "site document root changed",
        ));
    }
    Ok(())
}

struct Update<'a> {
    php: super::laravel::Php,
    ops: &'a Operations,
    pending: &'a mut Pending,
    workspace: &'a Arc<Workspace>,
    deadline: Instant,
}

impl Update<'_> {
    async fn prepare(&mut self, target: &Destination) -> Result<Option<String>, ResponseError> {
        let source = target.source_path().map_err(fs_error)?.join(".");
        self.run(
            vec![
                "/usr/bin/cp".into(),
                "--archive".into(),
                "--no-preserve=ownership".into(),
                "--one-file-system".into(),
                "--".into(),
                source.into_os_string(),
                ".".into(),
            ],
            35,
            None,
        )
        .await?;
        let workspace = self.workspace.clone();
        let deadline = self.deadline;
        spawn_blocking(move || workspace.sync_update_payload(deadline))
            .await
            .map_err(|error| fs_error(error.into()))?
            .map_err(fs_error)?;

        let config = self.run(
            php_eval(
                r#"require "configuration.php";
                $c = new JConfig;
                if ($c->host !== "localhost" || $c->dbtype !== "mysqli" || $c->db !== $c->user) exit(1);
                echo json_encode(["database" => $c->db, "password" => $c->password], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);"#,
            ),
            10,
            None,
        ).await?;
        let config = Zeroizing::new(config.stdout);
        #[derive(Deserialize)]
        struct Login<'a> {
            database: &'a str,
            password: &'a str,
        }
        let login: Login<'_> = serde_json::from_slice(&config)
            .map_err(|_| update_error("cannot read Joomla database login"))?;
        validate::db_identifier(&self.pending.site.user, login.database)?;
        validate::db_password(login.password)?;
        self.backup_database(login.database, login.password).await?;

        let adapter = include_bytes!("../../recipes/joomla-update.php");
        self.workspace
            .write_protected(CLI_ADAPTER, adapter, self.pending.site.owner.gid)
            .map_err(fs_error)?;
        let argv = self.cli_argv()?;
        let discovery = self.run(argv.clone(), 30, None).await?;
        let version = std::str::from_utf8(&discovery.stdout)
            .ok()
            .and_then(|output| {
                output
                    .lines()
                    .find_map(|line| line.strip_prefix("LPANEL_JOOMLA_TARGET="))
            })
            .ok_or_else(|| update_error("Joomla CLI did not report an update target"))?;
        if version == "none" {
            // Only Joomla's update feed cache has changed. No upgrade ran.
            self.pending.update_database = None;
            self.pending.store(&self.ops.fs)?;
            return Ok(None);
        }
        validate::stable_release_version(version)?;
        Download {
            ops: self.ops,
            workspace: self.workspace,
            pending: self.pending,
            deadline: self.deadline,
        }
        .verified(
            &format!("{PACKAGES}/{version}/Joomla_{version}-Stable-Update_Package.zip"),
            &format!("{RELEASES}/{version}"),
            ChecksumFormat::GithubRelease,
        )
        .await?;
        self.workspace
            .write_protected(
                "joomla-target",
                version.as_bytes(),
                self.pending.site.owner.gid,
            )
            .map_err(fs_error)?;

        let output = self.run(argv, 100, None).await?;
        if !String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line == "LPANEL_JOOMLA_UPDATE_COMPLETE")
        {
            return Err(update_error("Joomla CLI did not complete the update"));
        }
        let mut verify = php_eval(
            r#"clearstatcache();
            $xml = simplexml_load_file("administrator/manifests/files/joomla.xml", "SimpleXMLElement", LIBXML_NONET);
            if (!$xml || (string) $xml->version !== $argv[1] || @lstat("installation") !== false) exit(1);
            require "configuration.php";
            $config = new JConfig;
            if ($config->host !== "localhost" || $config->dbtype !== "mysqli"
                || $config->db !== $argv[2] || $config->user !== $argv[2]) exit(1);
            mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
            new mysqli("localhost", $config->user, $config->password, $config->db);"#,
        );
        verify.extend(["--".into(), version.into(), login.database.into()]);
        self.run(verify, 10, None).await?;
        Ok(Some(version.to_owned()))
    }

    fn cli_argv(&self) -> Result<Vec<OsString>, ResponseError> {
        let adapter = self.workspace.path(CLI_ADAPTER).map_err(fs_error)?;
        Ok(vec![
            "/usr/bin/php".into(),
            "-d".into(),
            "zend.exception_ignore_args=1".into(),
            "-d".into(),
            env_arg("auto_prepend_file=", &adapter),
            "cli/joomla.php".into(),
            "core:update".into(),
            "--no-interaction".into(),
            "--no-ansi".into(),
        ])
    }

    async fn backup_database(&mut self, name: &str, password: &str) -> Result<(), ResponseError> {
        let options = Zeroizing::new(format!(
            "[client]\nuser={name}\npassword=\"{password}\"\nprotocol=socket\nsocket={}\n",
            database::SOCKET,
        ));
        self.workspace
            .write_protected(DB_OPTIONS, options.as_bytes(), self.pending.site.owner.gid)
            .map_err(fs_error)?;
        let options_path = self.workspace.path(DB_OPTIONS).map_err(fs_error)?;
        let mut output = self
            .workspace
            .staging_file("database-dump")
            .map_err(fs_error)?;
        let (program, flags) = self.ops.mysql_provider.dump_client();
        let mut argv = vec![program.into(), env_arg("--defaults-file=", &options_path)];
        argv.extend(flags.iter().copied().map(OsString::from));
        argv.extend([
            "--single-transaction".into(),
            "--skip-lock-tables".into(),
            "--no-tablespaces".into(),
            "--routines".into(),
            "--events".into(),
            "--hex-blob".into(),
            "--add-drop-database".into(),
            "--databases".into(),
            name.into(),
        ]);
        self.run(
            argv,
            40,
            Some((output.try_clone().map_err(fs_error)?, DUMP_LIMIT)),
        )
        .await?;

        // The export process had a writable descriptor. Recover only from a
        // second inode that was never writable by the tenant.
        let mut dump = self.workspace.staging_file(DUMP).map_err(fs_error)?;
        spawn_blocking(move || -> io::Result<()> {
            output.rewind()?;
            let copied = io::copy(&mut output.take(DUMP_LIMIT + 1), &mut dump)?;
            if copied == 0 || copied > DUMP_LIMIT {
                return Err(io::Error::other("invalid Joomla database dump size"));
            }
            dump.sync_all()
        })
        .await
        .map_err(|error| fs_error(error.into()))?
        .map_err(fs_error)?;
        self.workspace.sync_staging().map_err(fs_error)?;
        check_deadline(self.deadline)?;
        self.pending.update_database = Some(name.to_owned());
        self.pending.store(&self.ops.fs)
    }

    async fn run(
        &mut self,
        argv: Vec<OsString>,
        seconds: u64,
        output: Option<(File, u64)>,
    ) -> Result<Output, ResponseError> {
        let workdir = self.workspace.path("payload").map_err(fs_error)?;
        let home = self.workspace.path("home").map_err(fs_error)?;
        self.pending
            .run_scoped(
                self.ops,
                ScopedCommand {
                    slice: crate::account_slice::name(&self.pending.site.user),
                    workdir: &workdir,
                    home: &home,
                    owner: self.pending.site.owner,
                    argv: self.php.recipe_command(argv),
                    input: None,
                    input_file: None,
                    output,
                    seconds,
                    memory: 512,
                    cleanup_timeout: CLEANUP_TIMEOUT,
                },
                self.deadline,
            )
            .await
    }

    async fn publish(
        &mut self,
        guard: &ConfigGuard,
        installed: &mut state::Installed,
        target: Arc<Destination>,
    ) -> Result<(), ResponseError> {
        let fs = &self.ops.fs;
        let (site, names) = site::active_app_site(fs, &installed.user, &installed.domain)?;
        if super::laravel::Php::for_site(fs, &site.user)? != self.php
            || site.owner != self.pending.site.owner
            || site.web_gid != self.pending.site.web_gid
            || site.app_site_identity(fs).map_err(fs_error)? != installed.site
            || state::read(fs, &installed.file())?.as_ref() != Some(installed)
            || !installed.is_joomla(fs)?
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "Joomla install changed during update",
            ));
        }
        check_docroot(self.ops, installed)?;
        let mut txn = ConfigTxn::new(fs.clone());
        let docroot = state::docroot(fs, &installed.user, &installed.domain)?;
        super::stage_app_vhost(fs, &mut txn, &site, names.attachments(), &docroot)?;
        installed.id.clone_from(&self.pending.id);
        installed.stage(fs, &mut txn)?;
        installed.stage_joomla_receipt(&mut txn)?;
        let files = self.workspace.publication(&target).map_err(fs_error)?;
        self.pending.publication = Some(files.clone());
        self.pending.store(fs)?;
        txn.stage_app(StagedApp {
            record: AppPublication {
                id: installed.id.clone(),
                site,
                identity: installed.site,
                path: installed.path.clone(),
                project: installed.project.clone(),
                base: installed.base.clone(),
                docroot: None,
                files,
            },
            workspace: self.workspace.clone(),
            target,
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

pub(super) async fn restore_database(
    ops: &Operations,
    pending: &mut Pending,
) -> Result<(), ResponseError> {
    let workspace = Workspace::open(&ops.fs, &pending.id)
        .map_err(fs_error)?
        .ok_or_else(|| update_error("Joomla database backup workspace is missing"))?;
    let dump = File::open(workspace.root_path(DUMP)).map_err(fs_error)?;
    if dump.metadata().map_err(fs_error)?.len() == 0 {
        return Err(update_error("Joomla database backup is empty"));
    }
    let options = workspace.path(DB_OPTIONS).map_err(fs_error)?;
    let (program, flags) = ops.mysql_provider.client();
    let mut argv = vec![program.into(), env_arg("--defaults-file=", &options)];
    argv.extend(flags.iter().copied().map(OsString::from));
    argv.extend(["--binary-mode".into(), "--skip-reconnect".into()]);
    pending
        .run_recovery_scope(
            ops,
            ScopedCommand {
                slice: crate::account_slice::name(&pending.site.user),
                workdir: Path::new("/"),
                home: Path::new("/nonexistent"),
                owner: pending.site.owner,
                argv,
                input: None,
                input_file: Some(dump),
                output: None,
                seconds: 90,
                memory: 512,
                cleanup_timeout: CLEANUP_TIMEOUT,
            },
            Instant::now() + Duration::from_secs(95),
        )
        .await?;
    Ok(())
}

fn php_eval(script: &str) -> Vec<OsString> {
    [
        "/usr/bin/php",
        "-d",
        "zend.exception_ignore_args=1",
        "-r",
        script,
    ]
    .map(OsString::from)
    .into()
}

fn update_error(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::CommandFailed, message)
}
