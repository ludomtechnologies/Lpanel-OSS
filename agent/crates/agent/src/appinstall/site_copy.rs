use std::{
    fs::File,
    io::{self, BufReader, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use lpanel_proto::validate::{
    BackupDatabase, DatabaseEngine,
    site_copy::{self, Mode, Parts, SiteCopy},
};
use serde::{Deserialize, Serialize};

use crate::fs_root::{
    appinstall::{Identity, app_root},
    directory_path,
};

use super::*;
use config::{Application, Format, Prepared, Rewrite};
use pending::CopyDatabase;

pub(crate) mod config;

const FILE_LIMIT: u64 = 1024 * 1024 * 1024;
const DATABASE_LIMIT: u64 = 256 * 1024 * 1024;
const DATABASE_MARGIN: u64 = 1024 * 1024;

fn conflict(message: impl Into<String>) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

pub(super) fn maintenance_marker(id: &str) -> PathBuf {
    Path::new("/etc/nginx/lpanel").join(format!("site-copy-{id}.maintenance"))
}

pub(super) fn probe_script(id: &str) -> PathBuf {
    Path::new("/etc/nginx/lpanel").join(format!("site-copy-{id}-probe.php"))
}

pub(crate) fn receipt_path(user: &str, domain: &str) -> PathBuf {
    state::site_dir(user, domain).join("site-copy")
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    id: String,
    site: Identity,
    live: Option<wordpress::copy::StagingSite>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    push_parts: Option<Vec<Parts>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inherited_protection_revision: Option<u64>,
}

pub(super) fn stage_site_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    domain: &str,
    paths: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    let own = receipt_path(user, domain);
    let mut remove = vec![state::site_dir(user, domain).join("site-copy-backup")];
    for directory in state::manifest_directories(fs)? {
        let path = directory.join("site-copy");
        let Some(receipt) = receipt_at(fs, &path)? else {
            continue;
        };
        if path == own || receipt.live.is_some_and(|live| live.domain == domain) {
            remove.push(path);
        }
    }
    for path in remove {
        match fs.open_trusted_file(&path, 0o077) {
            Ok(_) => {
                txn.stage_removal(&path).map_err(fs_error)?;
                paths.push(path);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
    }
    Ok(())
}

fn receipt_at(fs: &FsRoot, path: &Path) -> Result<Option<Receipt>, ResponseError> {
    let file = match fs.open_trusted_file(path, 0o077) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(fs_error(error)),
    };
    serde_json::from_reader(file.take(1024))
        .map(Some)
        .map_err(|error| fs_error(error.into()))
}

fn read_receipt(fs: &FsRoot, site: &SiteDocroot) -> Result<Option<Receipt>, ResponseError> {
    let Some(receipt) = receipt_at(fs, &receipt_path(&site.user, &site.domain))? else {
        return Ok(None);
    };
    let current = site.app_site_identity(fs).map_err(fs_error)?;
    Ok((receipt.site == current).then_some(receipt))
}

pub(crate) fn inherited_protection_revision(
    fs: &FsRoot,
    user: &str,
    domain: &str,
) -> Result<Option<u64>, ResponseError> {
    Ok(receipt_at(fs, &receipt_path(user, domain))?
        .and_then(|receipt| receipt.inherited_protection_revision))
}

pub(super) fn published(fs: &FsRoot, site: &SiteDocroot, id: &str) -> Result<bool, ResponseError> {
    Ok(read_receipt(fs, site)?.is_some_and(|receipt| receipt.id == id))
}

fn backup_confirmation_path(site: &SiteDocroot) -> PathBuf {
    state::site_dir(&site.user, &site.domain).join("site-copy-backup")
}

fn backup_confirmation(
    fs: &FsRoot,
    site: &SiteDocroot,
    id: &str,
) -> Result<Option<Value>, ResponseError> {
    let file = match fs.open_trusted_file(&backup_confirmation_path(site), 0o077) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(fs_error(error)),
    };
    let mut result: Value =
        serde_json::from_reader(file.take(1024 * 1024)).map_err(|error| fs_error(error.into()))?;
    Ok((result["id"] == id).then(|| result["archive"].take()))
}

fn outcome(fs: &FsRoot, site: &SiteDocroot, id: &str, state: &str) -> Result<Value, ResponseError> {
    let mut result = json!({"state": state});
    if let Some(archive) = backup_confirmation(fs, site, id)? {
        result["backup"] = archive;
    }
    if state == "installed"
        && let Some(receipt) = read_receipt(fs, site)?.filter(|receipt| receipt.id == id)
    {
        if let Some(parts) = receipt.push_parts {
            result["push_parts"] = json!(parts);
        }
        if receipt.inherited_protection_revision.is_some() {
            result["site_tools"] = json!(site::hosting_tools::read(fs, &site.user, &site.domain)?);
        }
    }
    Ok(result)
}

pub(crate) async fn status(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let input = site_copy::status(params, &ops.fs.system_path("/etc/passwd"), |name| {
        std::env::var(name)
    })?;
    let user = &input.site_id.user;
    let _account = ops.lock_account_database(user, deadline).await?;
    if let Some(record) = Pending::load(&ops.fs, user)?
        && record.id == input.request_id
        && record.site.domain == input.site_id.domain
        && record.site_copy_databases.is_some()
    {
        let open = !ops
            .fs
            .path_exists(&maintenance_marker(&record.id))
            .map_err(fs_error)?;
        return outcome(
            &ops.fs,
            &record.site,
            &record.id,
            if record.committed && open {
                "installed"
            } else {
                "pending"
            },
        );
    }
    let (site, _) = site::read_app_site(&ops.fs, user, &input.site_id.domain, true)?;
    let ready = published(&ops.fs, &site, &input.request_id)?;
    outcome(
        &ops.fs,
        &site,
        &input.request_id,
        if ready { "installed" } else { "absent" },
    )
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_with_env(ops, params, deadline, |name| std::env::var(name)).await
}

pub(super) async fn dispatch_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Value, ResponseError> {
    let input = site_copy::validate(params, &ops.fs.system_path("/etc/passwd"), &read_env)?;
    let backup = input
        .backup
        .as_ref()
        .map(|backup| {
            let mut params = backup.clone();
            let (owner, _) = crate::account::ready_account(&ops.fs, &input.user)?;
            params.insert("account_uid".into(), json!(owner.uid));
            lpanel_proto::validate::backup_create_with_env(
                &params,
                &ops.fs.system_path("/etc/passwd"),
                &read_env,
            )
        })
        .transpose()?;
    let ops = ops.clone();
    tokio::spawn(async move { run(&ops, input, backup, deadline).await })
        .await
        .map_err(|error| fs_error(error.into()))?
}

struct Root {
    site: SiteDocroot,
    identity: Identity,
    directory: File,
    manifest: Option<Installed>,
}

pub(crate) fn backup_root(fs: &FsRoot, user: &str, domain: &str) -> Result<File, ResponseError> {
    Root::open(fs, user, domain).map(|root| root.directory)
}

impl Root {
    fn open(fs: &FsRoot, user: &str, domain: &str) -> Result<Self, ResponseError> {
        let (site, _) = site::active_app_site(fs, user, domain)?;
        let identity = site.app_site_identity(fs).map_err(fs_error)?;
        let manifest = state::read(fs, &state::install_file(user, domain, "/"))?
            .filter(|app| app.site == identity);
        let root = app_root(
            manifest.as_ref().and_then(|app| app.project.as_deref()),
            None,
        );
        let directory = site.app_directory(fs, "/", &root).map_err(fs_error)?;
        Ok(Self {
            site,
            identity,
            directory,
            manifest,
        })
    }

    fn check(&self, fs: &FsRoot) -> Result<(), ResponseError> {
        let current = Self::open(fs, &self.site.user, &self.site.domain)?;
        if current.identity != self.identity
            || current.site.owner != self.site.owner
            || current.manifest != self.manifest
            || Identity::of(&current.directory.metadata().map_err(fs_error)?)
                != Identity::of(&self.directory.metadata().map_err(fs_error)?)
        {
            return Err(conflict("A site root changed during the copy."));
        }
        Ok(())
    }

    fn docroot(&self) -> Option<&str> {
        self.manifest
            .as_ref()
            .and_then(|app| app.docroot.as_deref())
    }

    fn project(&self) -> Option<&str> {
        self.manifest
            .as_ref()
            .and_then(|app| app.project.as_deref())
    }

    fn staging(&self, fs: &FsRoot) -> Result<bool, ResponseError> {
        Ok(
            read_receipt(fs, &self.site)?.is_some_and(|receipt| receipt.live.is_some())
                || self
                    .manifest
                    .as_ref()
                    .and_then(|app| app.wordpress.as_ref())
                    .is_some_and(|wordpress| wordpress.staging_for.is_some()),
        )
    }

    fn live_identity(&self) -> wordpress::copy::StagingSite {
        wordpress::copy::StagingSite {
            domain: self.site.domain.clone(),
            identity: self.identity,
        }
    }
}

async fn run(
    ops: &Operations,
    input: SiteCopy,
    backup: Option<lpanel_proto::validate::BackupCreate>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    let _account = ops.lock_account_database(&input.user, deadline).await?;
    site::check_dispatch_deadline(Some(input.dispatch_deadline_ns.get()))?;
    if let Some(record) = Pending::load(fs, &input.user)? {
        if record.laravel_update.is_some() {
            return Err(conflict("Laravel update recovery is pending."));
        }
        record.recover(ops, deadline).await?;
    }
    let guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let source = Root::open(fs, &input.user, &input.source)?;
    let destination = Root::open(fs, &input.user, &input.destination)?;
    if published(fs, &destination.site, &input.request_id)? {
        return outcome(fs, &destination.site, &input.request_id, "installed");
    }
    let _source_job =
        schedule::lock_site_job(fs, &input.user, &input.source).map_err(schedule::schedule_busy)?;
    let _destination_job = schedule::lock_site_job(fs, &input.user, &input.destination)
        .map_err(schedule::schedule_busy)?;
    let _wordpress_job =
        schedule::lock_wordpress_update(fs, &input.user).map_err(schedule::schedule_busy)?;
    if wordpress::core_update_pending(fs, &input.user)? {
        return Err(conflict("WordPress update recovery is pending."));
    }
    let push = input.mode == Mode::Push;
    if push && wordpress::InstallEnvironment::from_env().open_lite_speed {
        return Err(conflict("Pushing a site requires local PHP-FPM."));
    }
    if destination.staging(fs)?
        || (!push && source.staging(fs)?)
        || (push
            && read_receipt(fs, &source.site)?.and_then(|receipt| receipt.live)
                != Some(destination.live_identity()))
    {
        return Err(conflict("Choose a live site or its linked staging copy."));
    }
    if push
        && read_receipt(fs, &source.site)?
            .and_then(|receipt| receipt.push_parts)
            .is_some_and(|parts| !parts.contains(&input.parts))
    {
        return Err(conflict(
            "This staging copy does not support the selected push mode.",
        ));
    }
    if push
        && destination
            .manifest
            .as_ref()
            .is_some_and(Installed::worker_enabled)
    {
        return Err(conflict(
            "Disable the live site's Laravel queue worker before pushing.",
        ));
    }
    let tree = if input.parts == Parts::Database {
        &destination
    } else {
        &source
    };
    if push && tree.docroot() != destination.docroot() {
        return Err(conflict(
            "Staging and live use different document root layouts.",
        ));
    }
    if !push {
        destination
            .site
            .app_destination(fs, "/", Path::new("public_html"))
            .map_err(fs_error)?;
        if destination.manifest.is_some()
            || !state::records(fs, &state::site_dir(&input.user, &input.destination))?.is_empty()
        {
            return Err(conflict("Choose an empty destination site."));
        }
    }
    check_protection(fs, &input)?;
    let project = if push {
        destination.project()
    } else {
        tree.docroot().map(|_| input.request_id.as_str())
    }
    .map(str::to_owned);
    let path = app_root(project.as_deref(), None);
    let target = if push {
        destination
            .site
            .open_app_destination(fs, "/", &path)
            .and_then(|target| target.for_update(destination.site.owner))
    } else {
        destination.site.app_destination(fs, "/", &path)
    }
    .map_err(fs_error)?;
    let target = Arc::new(if input.parts == Parts::Database {
        target.retain_copy_directory(destination.directory.try_clone().map_err(fs_error)?)
    } else {
        target
    });

    let mut pending = Pending {
        id: input.request_id.clone(),
        site: destination.site.clone(),
        project,
        base: None,
        path: "/".into(),
        database: None,
        update_database: None,
        publication: None,
        laravel_update: None,
        site_copy_databases: Some(Vec::new()),
        wordpress_maintenance_php: None,
        scope: None,
        committed: false,
        transactional: true,
    };
    pending.store(fs)?;
    // Keep the live maintenance vhost under the configuration lock throughout
    // a push. Clones prepare their private payload before taking the lock again.
    let guard = push.then_some(guard);
    let mut result = async {
        let workspace =
            Arc::new(Workspace::create(fs, &pending.id, destination.site.owner).map_err(fs_error)?);
        // Directory protection requires HTTPS on staging, including when the
        // certificate is issued after creating the copy.
        let destination_scheme = if input.mode == Mode::Staging
            || templates::has_tls(fs, &certificate_dir(&input.destination)).map_err(fs_error)?
        {
            "https"
        } else {
            "http"
        };
        let mut copy = Copy {
            ops,
            input: &input,
            source: &source,
            destination: &destination,
            workspace,
            pending: &mut pending,
            deadline,
            destination_scheme,
            probe_token: database::new_operation_lock()?,
            probe_proof: database::new_operation_lock()?,
        };
        let expected = if let Some(backup) = backup {
            if backup.account_uid != destination.site.owner.uid
                || backup.user != input.user
                || backup.snapshot_site.as_deref() != Some(&input.destination)
                || backup.base_archive.is_some()
            {
                return Err(conflict(
                    "The automatic backup does not match the live site.",
                ));
            }
            copy.arm_maintenance(guard.as_ref().ok_or_else(invalid_recipe)?)
                .await?;
            let archive = crate::backup::capture_site_copy(ops, backup, deadline).await?;
            copy.save_backup_confirmation(&archive)?;
            if input.parts != Parts::Files
                && input.databases.iter().any(|mapping| {
                    !archive["databases"].as_array().is_some_and(|databases| {
                        databases.iter().any(|item| {
                            item["name"].as_str() == mapping.live.as_deref()
                                && item["db_user"].as_str() == mapping.live_user.as_deref()
                                && item["engine"] == json!(mapping.engine)
                                && item["restore_unsupported_reason"].is_null()
                        })
                    })
                })
            {
                return Err(conflict(
                    "The backup did not include every linked live database.",
                ));
            }
            Some(
                archive["site_fingerprint"]
                    .as_str()
                    .ok_or_else(|| {
                        conflict("The automatic backup did not verify the live site files.")
                    })?
                    .to_owned(),
            )
        } else {
            None
        };
        let _database = timeout_at(deadline, ops.database_service.read())
            .await
            .map_err(|_| timed_out())?;
        let (fingerprint, apps) = copy.stage(tree).await?;
        copy.publish(
            tree,
            target,
            apps,
            &fingerprint,
            expected.as_deref(),
            guard.as_ref(),
        )
        .await
    }
    .await;

    // ConfigTxn owns file rollback after staging. Pending owns databases and
    // survives a restart or a lost response until that outcome is known.
    if result.is_ok() && !pending.committed {
        result = Err(conflict(
            "The site copy publication could not be confirmed.",
        ));
    }
    if result.is_err() {
        pending
            .recover_site_copy(ops, Instant::now() + CLEANUP_TIMEOUT, guard.as_ref())
            .await?;
    } else if let Err(error) = pending.finish(ops, None).await {
        tracing::warn!(user = input.user, error = %error.message, "site copy cleanup pending");
    }
    drop(guard);
    result?;
    outcome(fs, &destination.site, &input.request_id, "installed")
}

fn check_protection(fs: &FsRoot, input: &SiteCopy) -> Result<(), ResponseError> {
    if input.mode == Mode::Staging || input.mode == Mode::Push {
        let host = if input.mode == Mode::Push {
            &input.source
        } else {
            &input.destination
        };
        let rules = site::hosting_tools::read(fs, &input.user, host)?;
        if !rules.protection.iter().any(|entry| entry.path == "/") {
            return Err(conflict(
                "Enable directory protection for the staging site root before copying.",
            ));
        }
    }
    Ok(())
}

fn clone_protection(
    fs: &FsRoot,
    input: &SiteCopy,
) -> Result<Option<site::hosting_tools::Rules>, ResponseError> {
    if input.mode != Mode::Clone {
        return Ok(None);
    }
    let source = site::hosting_tools::read(fs, &input.user, &input.source)?;
    let mut target = site::hosting_tools::read(fs, &input.user, &input.destination)?;
    let count = target.protection.len();
    for rule in source.protection {
        if !target
            .protection
            .iter()
            .any(|existing| existing.path == rule.path)
        {
            target.protection.push(rule);
        }
    }
    if target.protection.len() == count {
        return Ok(None);
    }
    target.revision = target.revision.checked_add(1).ok_or_else(invalid_recipe)?;
    target.credential_generation = Some(database::new_operation_lock()?);
    target.validate()?;
    Ok(Some(target))
}

struct Copy<'a> {
    ops: &'a Operations,
    input: &'a SiteCopy,
    source: &'a Root,
    destination: &'a Root,
    workspace: Arc<Workspace>,
    pending: &'a mut Pending,
    deadline: Instant,
    destination_scheme: &'static str,
    probe_token: String,
    probe_proof: String,
}

impl Copy<'_> {
    async fn stage(&mut self, tree: &Root) -> Result<(String, Vec<Application>), ResponseError> {
        let fingerprint = self.fingerprint(tree).await?;
        let mut remaining = self.remaining_disk().await?;
        self.copy_files(tree, remaining).await?;
        remaining = self.remaining_disk().await?;
        if self.fingerprint(tree).await? != fingerprint {
            return Err(conflict(
                "Site files changed while the snapshot was being copied.",
            ));
        }
        let db_password = Zeroizing::new(database::new_operation_lock()?);
        let apps = self.rewrite_config(tree, &db_password).await?;
        if let Some(sqlite) = apps.iter().find(|app| {
            app.format == Format::Laravel
                && app.database.is_none()
                && (!app.path.as_os_str().is_empty() || tree.docroot() != Some("public"))
        }) {
            return Err(conflict(format!(
                "Laravel SQLite requires a project outside the public document root. Check {:?}.",
                sqlite.path.join(".env"),
            )));
        }
        let wordpress = apps.iter().any(|app| app.format == Format::WordPress);
        self.sync_tree(self.workspace.payload().map_err(fs_error)?, apps.is_empty())
            .await?;
        for db in &self.input.databases {
            if let Some(name) = &db.destination {
                let measured = database::site_copy_database_bytes(
                    self.ops,
                    &self.input.user,
                    &db.source,
                    db.engine,
                    self.deadline,
                )
                .await?;
                let reserve = measured
                    .saturating_add(measured.div_ceil(4))
                    .saturating_add(DATABASE_MARGIN);
                if reserve >= remaining {
                    return Err(disk_limit());
                }
                let limit = remaining.min(DATABASE_LIMIT);
                self.copy_database(db, name, &db_password, limit).await?;
                remaining = self.remaining_disk().await?;
                if remaining < measured.div_ceil(4).saturating_add(DATABASE_MARGIN) {
                    return Err(disk_limit());
                }
            }
        }
        if wordpress {
            crate::tools::ensure_wordpress(self.ops, self.deadline).await?;
            self.workspace
                .write_protected(
                    "site-copy-wp-guard.php",
                    config::WP_GUARD.as_bytes(),
                    self.destination.site.owner.gid,
                )
                .map_err(fs_error)?;
        }
        for app in &apps {
            self.verify_configuration(app).await?;
        }
        for app in apps.iter().filter(|app| app.format == Format::WordPress) {
            self.rewrite_wordpress(app).await?;
        }
        if !apps.is_empty() {
            self.sync_tree(self.workspace.payload().map_err(fs_error)?, false)
                .await?;
        }
        self.remaining_disk().await?;
        self.workspace.sync_staging().map_err(fs_error)?;
        Ok((fingerprint, apps))
    }

    async fn remaining_disk(&self) -> Result<u64, ResponseError> {
        remaining_disk(
            self.ops,
            &self.input.user,
            self.destination.site.owner,
            self.input.disk_bytes.get(),
            &self.workspace,
            self.deadline,
        )
        .await
    }

    async fn sync_tree(&mut self, tree: File, static_only: bool) -> Result<(), ResponseError> {
        let home = self.workspace.path("home").map_err(fs_error)?;
        let mut command = wordpress::wp_command(
            &self.input.user,
            &home,
            &home,
            self.destination.site.owner,
            vec![
                std::env::current_exe().map_err(fs_error)?.into_os_string(),
                "backup-worker".into(),
                "sync-site-copy".into(),
                if static_only { "static" } else { "application" }.into(),
            ],
        );
        command.input_file = Some(tree);
        self.pending
            .run_scoped(self.ops, command, self.deadline)
            .await
            .map_err(|error| {
                if matches!(error.code, ErrorCode::CommandFailed) {
                    conflict("Could not verify the site copy. Check for nested applications, unsupported files or links outside the site.")
                } else {
                    error
                }
            })?;
        Ok(())
    }

    async fn rewrite_config(
        &mut self,
        tree: &Root,
        password: &str,
    ) -> Result<Vec<Application>, ResponseError> {
        let request = Zeroizing::new(
            serde_json::to_vec(&Rewrite {
                request_id: &self.input.request_id,
                mode: self.input.mode,
                parts: self.input.parts,
                databases: &self.input.databases,
                destination: &self.input.destination,
                origin: &tree.site.domain,
                scheme: self.destination_scheme,
                password,
            })
            .map_err(|error| fs_error(error.into()))?,
        );
        let owner = self.destination.site.owner;
        self.workspace
            .write_protected("site-copy-input", &request, owner.gid)
            .map_err(fs_error)?;
        let home = self.workspace.path("home").map_err(fs_error)?;
        let payload = self.workspace.path("payload").map_err(fs_error)?;
        let mut command = wordpress::wp_command(
            &self.input.user,
            &payload,
            &home,
            owner,
            vec![
                std::env::current_exe().map_err(fs_error)?.into_os_string(),
                "backup-worker".into(),
                "rewrite-site-config".into(),
            ],
        );
        command.input_file = Some(self.destination.directory.try_clone().map_err(fs_error)?);
        let result = self
            .pending
            .run_scoped(self.ops, command, self.deadline)
            .await;
        self.workspace
            .remove_copy_input("site-copy-input")
            .map_err(fs_error)?;
        let output = result.map_err(|error| if matches!(error.code, ErrorCode::CommandFailed) {
            conflict("Could not safely prepare the site's configuration. Use a supported local database configuration and select its database, or choose files only for a static site.")
        } else { error })?;
        let prepared: Prepared =
            serde_json::from_slice(&output.stdout).map_err(|_| invalid_recipe())?;
        if let Some(message) = prepared.error {
            return Err(conflict(message));
        }
        Ok(prepared.apps)
    }

    async fn copy_files(&mut self, tree: &Root, remaining: u64) -> Result<(), ResponseError> {
        let limit = copy_budget(&self.workspace.payload().map_err(fs_error)?)?.min(remaining);
        let bytes = self.copy_worker(tree, limit).await?;
        let bytes = u64::from_le_bytes(bytes.try_into().map_err(|_| invalid_recipe())?);
        if bytes > limit {
            return Err(disk_limit());
        }
        Ok(())
    }

    async fn fingerprint(&self, tree: &Root) -> Result<String, ResponseError> {
        crate::backup::site_copy_fingerprint(
            self.ops,
            tree.directory.try_clone().map_err(fs_error)?,
            tree.site.owner,
            false,
            self.deadline,
        )
        .await
    }

    async fn copy_worker(&mut self, tree: &Root, limit: u64) -> Result<Vec<u8>, ResponseError> {
        let home = self.workspace.path("home").map_err(fs_error)?;
        let workdir = self.workspace.path("payload").map_err(fs_error)?;
        let argv = vec![
            std::env::current_exe().map_err(fs_error)?.into_os_string(),
            "backup-worker".into(),
            "copy-site".into(),
            limit.to_string().into(),
        ];
        let mut command = wordpress::wp_command(
            &self.input.user,
            &workdir,
            &home,
            self.destination.site.owner,
            argv,
        );
        command.input_file = Some(tree.directory.try_clone().map_err(fs_error)?);
        let output = self.pending.run_scoped(self.ops, command, self.deadline).await
            .map_err(|error| if matches!(error.code, ErrorCode::CommandFailed) {
                conflict("Could not snapshot the site. Check disk quota, file ownership and file types.")
            } else { error })?;
        Ok(output.stdout)
    }

    async fn copy_database(
        &mut self,
        db: &site_copy::Database,
        name: &str,
        password: &str,
        limit: u64,
    ) -> Result<(), ResponseError> {
        let deadline = self.deadline;
        let source = BackupDatabase {
            id: 1,
            name: db.source.clone(),
            db_user: db.source_user.clone(),
            engine: db.engine,
        };
        let mut dump = self
            .workspace
            .staging_file("site-copy.sql")
            .map_err(fs_error)?;
        if db.engine == DatabaseEngine::Postgresql {
            crate::postgresql::dump(
                self.ops,
                &self.input.user,
                &source,
                dump.try_clone().map_err(fs_error)?,
                limit,
                deadline,
            )
            .await?;
            let size = dump.metadata().map_err(fs_error)?.len();
            if !(1..=limit).contains(&size) {
                return Err(conflict(
                    "The database dump is empty or exceeds the copy limit.",
                ));
            }
            self.record_database(name, db.engine)?;
            let identity = DbIdentity {
                name,
                db_user: name,
            };
            crate::postgresql::create_site_copy_database(
                self.ops,
                &self.input.user,
                &identity,
                &self.input.request_id,
                password,
                self.input.max_user_connections,
                deadline,
            )
            .await?;
            let target = BackupDatabase {
                name: name.to_owned(),
                db_user: name.to_owned(),
                ..source
            };
            crate::postgresql::restore(
                self.ops,
                &self.input.user,
                &target,
                password,
                self.destination.site.owner,
                File::open(directory_path(&dump)).map_err(fs_error)?,
                deadline,
            )
            .await?;
            self.workspace
                .remove_copy_input("site-copy.sql")
                .map_err(fs_error)?;
            return Ok(());
        }
        crate::backup::dump_for_site_copy(
            self.ops,
            &source,
            dump.try_clone().map_err(fs_error)?,
            limit,
            deadline,
        )
        .await?;
        let read = move || -> Result<File, ResponseError> {
            let len = dump.metadata().map_err(fs_error)?.len();
            if !(1..=limit).contains(&len) {
                return Err(conflict(
                    "The database dump is empty or exceeds the copy limit.",
                ));
            }
            dump.rewind().map_err(fs_error)?;
            crate::backup::verify_database_dump(BufReader::new(crate::backup::DeadlineReader(
                dump.try_clone().map_err(fs_error)?,
                deadline,
            )))
            .map_err(|_| conflict("The database contains SQL unsupported by site copy."))?;
            File::open(directory_path(&dump)).map_err(fs_error)
        };
        let dump = spawn_blocking(read)
            .await
            .map_err(|error| fs_error(error.into()))??;
        self.record_database(name, db.engine)?;
        database::site_copy_database(
            self.ops,
            &self.input.user,
            name,
            &self.input.request_id,
            Some((password, self.input.max_user_connections)),
            deadline,
        )
        .await?;
        let owner = self.destination.site.owner;
        let home = self.workspace.path("home").map_err(fs_error)?;
        let options = self.workspace.path("site-copy.cnf").map_err(fs_error)?;
        wordpress::copy::credentials(&self.workspace, "site-copy.cnf", name, password, owner)?;
        let (program, flags) = self.ops.mysql_provider.client();
        let mut argv = vec![program.into(), env_arg("--defaults-file=", &options)];
        argv.extend(flags.iter().copied().map(OsString::from));
        argv.extend([
            "--binary-mode".into(),
            "--local-infile=0".into(),
            "--skip-reconnect".into(),
            "--".into(),
            name.into(),
        ]);
        let mut import = wordpress::wp_command(&self.input.user, &home, &home, owner, argv);
        import.input_file = Some(dump);
        self.pending.run_scoped(self.ops, import, deadline).await?;
        self.workspace
            .remove_copy_input("site-copy.cnf")
            .map_err(fs_error)?;
        self.workspace
            .remove_copy_input("site-copy.sql")
            .map_err(fs_error)?;
        Ok(())
    }

    fn record_database(&mut self, name: &str, engine: DatabaseEngine) -> Result<(), ResponseError> {
        self.pending
            .site_copy_databases
            .as_mut()
            .ok_or_else(invalid_recipe)?
            .push(CopyDatabase {
                name: name.to_owned(),
                engine,
            });
        self.pending.store(&self.ops.fs)
    }

    async fn verify_configuration(&mut self, app: &Application) -> Result<(), ResponseError> {
        self.run_application_worker(app, &[]).await
    }

    async fn run_application_worker(
        &mut self,
        app: &Application,
        wp_args: &[&str],
    ) -> Result<(), ResponseError> {
        let php = laravel::Php::for_site(&self.ops.fs, &self.input.user)?;
        let home = self.workspace.path("home").map_err(fs_error)?;
        let payload = self.workspace.path("payload").map_err(fs_error)?;
        let workdir = payload.join(&app.path);
        let runtime = php.scope_command().collect::<Vec<_>>();
        let mut argv = vec![
            std::env::current_exe().map_err(fs_error)?.into_os_string(),
            "backup-worker".into(),
            "verify-site-application".into(),
            app.format.filename().into(),
            app.database.as_deref().unwrap_or("").into(),
            app.host.as_deref().unwrap_or("").into(),
            home.clone().into_os_string(),
            self.workspace
                .path("site-copy-wp-guard.php")
                .map_err(fs_error)?
                .into_os_string(),
        ];
        argv.extend(runtime);
        argv.extend(wp_args.iter().map(OsString::from));
        let command = wordpress::wp_command(
            &self.input.user,
            &workdir,
            &home,
            self.destination.site.owner,
            argv,
        );
        let output = self
            .pending
            .run_scoped(self.ops, command, self.deadline)
            .await
            .map_err(|error| {
                if matches!(error.code, ErrorCode::CommandFailed) {
                    conflict(format!(
                        "Could not verify or update the copied application at {:?}.",
                        app.path.join(app.format.filename())
                    ))
                } else {
                    error
                }
            })?;
        if wp_args.is_empty() && output.stdout != b"verified" {
            return Err(conflict(format!(
                "Could not verify the effective database in {:?}.",
                app.path.join(app.format.filename())
            )));
        }
        Ok(())
    }

    async fn rewrite_wordpress(&mut self, app: &Application) -> Result<(), ResponseError> {
        for (pattern, replacement) in wordpress::copy::url_rewrites_for_scheme(
            &self.input.source,
            &self.input.destination,
            self.destination_scheme,
        ) {
            self.run_application_worker(
                app,
                &[
                    "search-replace",
                    &pattern,
                    &replacement,
                    "--regex",
                    "--regex-flags=i",
                    "--all-tables-with-prefix",
                    "--precise",
                    "--quiet",
                    "--skip-plugins",
                    "--skip-themes",
                    "--skip-packages",
                ],
            )
            .await?;
        }
        Ok(())
    }

    async fn arm_maintenance(&self, guard: &ConfigGuard) -> Result<(), ResponseError> {
        use crate::config_txn::nginx_workers;

        let fs = &self.ops.fs;
        self.destination.check(fs)?;
        let (site, names) = site::active_app_site(fs, &self.input.user, &self.input.destination)?;
        let marker = maintenance_marker(&self.pending.id);
        let log = nginx_workers::site_copy_log(&self.pending.id);
        let docroot = state::project_docroot(
            &site.user,
            &site.domain,
            self.destination.project(),
            self.destination.docroot(),
        );
        let mut vhost = templates::render_site_copy_vhost(
            fs,
            &site,
            names.attachments(),
            &docroot,
            templates::SiteCopyGate {
                marker: &marker,
                log: &log,
                token: &self.probe_token,
                script: &probe_script(&self.pending.id),
                application: self.input.parts != Parts::Files,
                rules: None,
            },
        )?;
        let traffic_id = site::traffic_identity(fs, &site.user, &site.domain)?;
        crate::traffic::preserve_logging(
            fs,
            &mut vhost.contents,
            &site.domain,
            traffic_id.as_deref(),
        )?;
        let mut txn = ConfigTxn::new(fs.clone());
        txn.stage(&vhost.path, vhost.contents, 0o600, site::agent_owner())
            .map_err(fs_error)?;
        txn.stage(&log, Vec::new(), 0o600, site::agent_owner())
            .map_err(fs_error)?;
        fs.write_atomic(&marker, b"maintenance\n", 0o644, site::agent_owner())
            .map_err(fs_error)?;
        txn.require_active_services();
        site::test_nginx(&mut txn);
        site::add_nginx_apply(&mut txn, &vhost.path, "reload")?;
        txn.apply_locked(
            guard,
            self.ops.runner.as_ref(),
            self.deadline,
            &self.ops.recovery,
        )
        .await
        .map_err(config_error)?;
        nginx_workers::wait_for_site_copy_gate(fs, self.ops.runner.as_ref(), &log, self.deadline)
            .await
            .map_err(config_error)?;
        if self.input.parts != Parts::Files {
            self.ensure_php_status(guard).await?;
            self.wait_php_idle().await?;
        }
        Ok(())
    }

    async fn ensure_php_status(&self, guard: &ConfigGuard) -> Result<(), ResponseError> {
        const STATUS: &str = "pm.status_path = /.well-known/lpanel-site-copy-status";
        let fs = &self.ops.fs;
        let user = &self.input.user;
        let php = site::active_app_php_version(fs, user)?;
        let dedicated = site::dedicated_php_pool(fs, user)?;
        let pool = dedicated
            .clone()
            .unwrap_or_else(|| templates::pool_path(user, &php));
        let mut contents = String::new();
        fs.open_trusted_file(&pool, 0o022)
            .map_err(fs_error)?
            .take(64 * 1024)
            .read_to_string(&mut contents)
            .map_err(fs_error)?;
        if contents.lines().any(|line| line.trim() == STATUS) {
            return Ok(());
        }
        if !contents.starts_with("; managed-by: lpanel\n")
            || contents
                .lines()
                .any(|line| line.trim_start().starts_with("pm.status_path"))
        {
            return Err(conflict(
                "The account PHP-FPM pool has an incompatible status configuration.",
            ));
        }
        let mut txn = ConfigTxn::new(fs.clone());
        txn.stage(
            &pool,
            format!("{contents}\n{STATUS}\n"),
            0o644,
            site::agent_owner(),
        )
        .map_err(fs_error)?;
        txn.require_active_services();
        if dedicated.is_some() {
            site::account_php::stage_unit(fs, &mut txn, user, &php, true)?;
        } else {
            txn.test(site::php_test(&php));
            txn.apply_php_pool(site::php_command("reload", &php), &pool, [])
                .map_err(fs_error)?;
        }
        txn.apply_locked(
            guard,
            self.ops.runner.as_ref(),
            self.deadline,
            &self.ops.recovery,
        )
        .await
        .map_err(config_error)
    }

    async fn wait_php_idle(&self) -> Result<(), ResponseError> {
        let deadline = self.deadline.min(Instant::now() + Duration::from_secs(10));
        loop {
            if let Ok(bytes) = probe_request(
                self.ops,
                &self.input.destination,
                "status",
                0,
                &self.probe_token,
                deadline,
            )
            .await
                && let Ok(status) = serde_json::from_slice::<Value>(&bytes)
                && status["active processes"] == 1
                && status["listen queue"] == 0
            {
                return Ok(());
            }
            if !crate::config_txn::wait_for_service(deadline).await {
                return Err(conflict(
                    "Live PHP-FPM requests did not drain before backup.",
                ));
            }
        }
    }

    fn probe_contents(&self, apps: &[Application]) -> Result<String, ResponseError> {
        let root = state::project_docroot(
            &self.input.user,
            &self.input.destination,
            self.destination.project(),
            None,
        );
        let plan = data_encoding::BASE64
            .encode(&serde_json::to_vec(apps).map_err(|error| fs_error(error.into()))?);
        let script = config::RUNTIME.to_owned()
            + &format!(
                r#"
ob_start();
try {{
    $apps = json_decode(base64_decode('{plan}'), true, 16, JSON_THROW_ON_ERROR);
    $index = $_SERVER['HTTP_X_LPANEL_COPY_APP'] ?? '';
    if (!ctype_digit($index) || !isset($apps[(int) $index])) {{
        throw new RuntimeException('Unknown application');
    }}
    $app = $apps[(int) $index];
    $root = '{root}/' . $app['path'];
    if ($app['format'] === 'wordpress') {{
        require $root . '/wp-load.php';
    }}
    lpanel_copy_database(
        ['wordpress' => 'wp-config.php', 'laravel' => '.env', 'joomla' => 'configuration.php'][$app['format']],
        $root, $app['database'] ?? '', $app['host'] ?? '', true
    );
    ob_end_clean();
    http_response_code(200);
    echo '{proof}';
}} catch (Throwable $error) {{
    ob_end_clean();
    http_response_code(500);
}}
"#,
                proof = self.probe_proof
            );
        Ok(script)
    }

    fn save_backup_confirmation(&self, archive: &Value) -> Result<(), ResponseError> {
        let fs = &self.ops.fs;
        let path = backup_confirmation_path(&self.destination.site);
        fs.durable_private_directory(&state::site_dir(&self.input.user, &self.input.destination))
            .map_err(fs_error)?;
        fs.write_atomic(
            path,
            &serde_json::to_vec(&json!({"id": self.pending.id, "archive": archive}))
                .map_err(|error| fs_error(error.into()))?,
            0o600,
            site::agent_owner(),
        )
        .map_err(fs_error)
    }

    async fn publish(
        &mut self,
        tree: &Root,
        target: Arc<Destination>,
        apps: Vec<Application>,
        fingerprint: &str,
        backup_fingerprint: Option<&str>,
        guard: Option<&ConfigGuard>,
    ) -> Result<(), ResponseError> {
        if self.fingerprint(tree).await? != fingerprint {
            return Err(conflict("The copied tree changed before publication."));
        }
        if self.input.mode == Mode::Push && apps.is_empty() {
            self.sync_tree(
                self.destination.directory.try_clone().map_err(fs_error)?,
                true,
            )
            .await?;
        }
        let fs = &self.ops.fs;
        let acquired;
        let guard = if let Some(guard) = guard {
            guard
        } else {
            acquired = ConfigGuard::acquire(
                fs,
                self.ops.runner.as_ref(),
                self.deadline,
                &self.ops.recovery,
            )
            .await
            .map_err(config_error)?;
            &acquired
        };
        self.source.check(fs)?;
        self.destination.check(fs)?;
        check_protection(fs, self.input)?;
        let (site, names) = site::active_app_site(fs, &self.input.user, &self.input.destination)?;
        let mut txn = ConfigTxn::new(fs.clone());
        let new_project = self.input.mode != Mode::Push && self.pending.project.is_some();
        let new_docroot = if new_project {
            tree.docroot().map(str::to_owned)
        } else {
            None
        };
        if let Some(docroot) = &new_docroot {
            self.workspace
                .check_docroot(docroot, site.owner)
                .map_err(fs_error)?;
            Installed {
                id: self.pending.id.clone(),
                user: site.user.clone(),
                domain: site.domain.clone(),
                site: self.destination.identity,
                path: "/".into(),
                base: None,
                project: self.pending.project.clone(),
                docroot: Some(docroot.clone()),
                cron: Vec::new(),
                scheduled_from: None,
                queue_limits: None,
                queue_worker: None,
                wordpress: None,
            }
            .stage(fs, &mut txn)?;
        }
        let docroot = state::project_docroot(
            &site.user,
            &site.domain,
            self.pending.project.as_deref(),
            tree.docroot(),
        );
        let push = self.input.mode == Mode::Push;
        let clone_rules = clone_protection(fs, self.input)?;
        if let Some(rules) = &clone_rules {
            site::hosting_tools::stage_rules(fs, &mut txn, &site.user, &site.domain, rules, true)?;
        }
        if !push {
            self.remaining_disk().await?;
        }
        let gated = push || clone_rules.is_some() || self.input.mode == Mode::Staging;
        if gated {
            use crate::config_txn::{ConfigError, nginx_workers};

            let marker = maintenance_marker(&self.pending.id);
            let worker_log = nginx_workers::site_copy_log(&self.pending.id);
            let mut vhost = templates::render_site_copy_vhost(
                fs,
                &site,
                names.attachments(),
                &docroot,
                templates::SiteCopyGate {
                    marker: &marker,
                    log: &worker_log,
                    token: &self.probe_token,
                    script: &probe_script(&self.pending.id),
                    application: push && !apps.is_empty(),
                    rules: clone_rules.as_ref(),
                },
            )?;
            let traffic_id = site::traffic_identity(fs, &site.user, &site.domain)?;
            crate::traffic::preserve_logging(
                fs,
                &mut vhost.contents,
                &site.domain,
                traffic_id.as_deref(),
            )?;
            txn.stage(&vhost.path, vhost.contents, 0o600, site::agent_owner())
                .map_err(fs_error)?;
            if !push {
                txn.stage(&worker_log, Vec::new(), 0o600, site::agent_owner())
                    .map_err(fs_error)?;
                fs.write_atomic(&marker, b"maintenance\n", 0o644, site::agent_owner())
                    .map_err(fs_error)?;
            }
            if let Some(previous) = read_receipt(fs, &site)?
                && database::valid_operation_lock(&previous.id)
            {
                let log = nginx_workers::site_copy_log(&previous.id);
                if fs.path_exists(&log).map_err(fs_error)? {
                    txn.stage_removal(log).map_err(fs_error)?;
                }
            }
            txn.require_active_services();
            site::test_nginx(&mut txn);
            site::add_nginx_apply(&mut txn, &vhost.path, "reload")?;
            let probe = if push && !apps.is_empty() {
                Some((probe_script(&self.pending.id), self.probe_contents(&apps)?))
            } else {
                None
            };
            let probe_token = self.probe_token.clone();
            let probe_proof = self.probe_proof.clone();
            let probe_apps = apps.len();
            let probe_domain = self.input.destination.clone();
            let ops = self.ops.clone();

            let deadline = self.deadline;
            let verify = ops.clone();
            let expected = backup_fingerprint.map(str::to_owned);
            let before_exchange = expected.clone();
            let displaced = self.destination.directory.try_clone().map_err(fs_error)?;
            let live = displaced.try_clone().map_err(fs_error)?;
            let replaces_files = self.input.parts != Parts::Database;
            let quota_user = self.input.user.clone();
            let limit = self.input.disk_bytes.get();
            let workspace = self.workspace.clone();
            let owner = site.owner;
            txn.gate_app_publication(
                async move {
                    nginx_workers::wait_for_site_copy_gate(
                        &ops.fs,
                        ops.runner.as_ref(),
                        &worker_log,
                        deadline,
                    )
                    .await?;
                    if let Some(expected) = before_exchange {
                        verify_live_files(&ops, live, owner, &expected, deadline).await?;
                    }
                    Ok(())
                },
                async move {
                    // Recheck the combined allocation with live requests
                    // blocked and the restored databases at their final size.
                    remaining_disk(&verify, &quota_user, owner, limit, &workspace, deadline)
                        .await
                        .map_err(|error| ConfigError::SiteCopyVerification(error.message))?;
                    if replaces_files && let Some(expected) = expected {
                        verify_live_files(&verify, displaced, owner, &expected, deadline).await?;
                    }
                    if let Some((path, script)) = probe {
                        verify
                            .fs
                            .write_atomic(
                                &path,
                                script.as_bytes(),
                                0o640,
                                Owner {
                                    uid: site::agent_owner().uid,
                                    gid: owner.gid,
                                },
                            )
                            .map_err(|source| ConfigError::File {
                                action: "prepare site copy health probe",
                                path,
                                source,
                            })?;
                        for index in 0..probe_apps {
                            let output = probe_request(
                                &verify,
                                &probe_domain,
                                "health",
                                index,
                                &probe_token,
                                deadline,
                            )
                            .await
                            .map_err(|error| ConfigError::SiteCopyVerification(error.message))?;
                            if output != probe_proof.as_bytes() {
                                return Err(ConfigError::SiteCopyVerification(
                                    "The published application did not confirm its database."
                                        .into(),
                                ));
                            }
                        }
                    }
                    Ok(())
                },
            );
        } else {
            stage_app_vhost(fs, &mut txn, &site, names.attachments(), &docroot)?;
        }
        fs.durable_private_directory(&state::site_dir(&site.user, &site.domain))
            .map_err(fs_error)?;
        let receipt = Receipt {
            id: self.pending.id.clone(),
            site: self.destination.identity,
            live: (self.input.mode == Mode::Staging).then(|| self.source.live_identity()),
            inherited_protection_revision: clone_rules.as_ref().map(|rules| rules.revision),
            push_parts: (self.input.mode == Mode::Staging).then(|| {
                if apps.is_empty() {
                    vec![Parts::Files]
                } else if apps.len() == 1
                    && apps[0].path.as_os_str().is_empty()
                    && apps[0].database.is_some()
                {
                    vec![Parts::Both, Parts::Database]
                } else {
                    vec![Parts::Both]
                }
            }),
        };
        txn.stage(
            receipt_path(&site.user, &site.domain),
            serde_json::to_vec(&receipt).map_err(|error| fs_error(error.into()))?,
            0o600,
            site::agent_owner(),
        )
        .map_err(fs_error)?;
        let mut publication = self.workspace.publication(&target).map_err(fs_error)?;
        if self.input.parts == Parts::Database {
            let format = apps.first().ok_or_else(invalid_recipe)?.format;
            let payload = self
                .workspace
                .protect_copy_config(format.filename())
                .map_err(fs_error)?;
            let tree = ConfigTxn::prepare_site_copy_config(
                &payload,
                &self.destination.directory,
                format.filename(),
            )
            .map_err(fs_error)?;
            publication = publication.with_copy_config(tree);
        }
        self.pending.publication = Some(publication.clone());
        self.pending.store(fs)?;
        txn.stage_app(StagedApp {
            record: AppPublication {
                id: self.pending.id.clone(),
                site,
                identity: self.destination.identity,
                path: "/".into(),
                project: self.pending.project.clone(),
                base: None,
                docroot: new_docroot,
                files: publication,
            },
            workspace: self.workspace.clone(),
            target,
        });
        let result = txn
            .apply_locked(
                guard,
                self.ops.runner.as_ref(),
                self.deadline,
                &self.ops.recovery,
            )
            .await
            .map_err(config_error);
        self.pending.settle_publication(fs, None)?;
        result
    }
}

async fn probe_request(
    ops: &Operations,
    domain: &str,
    endpoint: &str,
    index: usize,
    token: &str,
    deadline: Instant,
) -> Result<Vec<u8>, ResponseError> {
    let tls = templates::has_tls(&ops.fs, &certificate_dir(domain)).map_err(fs_error)?;
    let (scheme, port) = if tls { ("https", 443) } else { ("http", 80) };
    let command = Command::new("/usr/bin/curl", Duration::from_secs(5))
        .clear_environment()
        .args([
            "--disable",
            "--silent",
            "--show-error",
            "--fail",
            "--http1.1",
            "--noproxy",
            "*",
            "--insecure",
            "--max-filesize",
            "8192",
            "--resolve",
            &format!("{domain}:{port}:127.0.0.1"),
            "--config",
            "-",
            &format!("{scheme}://{domain}/.well-known/lpanel-site-copy-{endpoint}"),
        ])
        .input(Zeroizing::new(
            format!(
                "header = \"X-Lpanel-Health: {token}\"\nheader = \"X-Lpanel-Copy-App: {index}\"\n"
            )
            .into_bytes(),
        ));
    crate::config_txn::run_before_deadline(
        ops.runner.as_ref(),
        &command,
        "site copy loopback health",
        deadline,
    )
    .await
    .map(|output| output.stdout)
    .map_err(|_| conflict("The live site's local PHP check failed."))
}

async fn verify_live_files(
    ops: &Operations,
    directory: File,
    owner: Owner,
    expected: &str,
    deadline: Instant,
) -> Result<(), crate::config_txn::ConfigError> {
    use crate::config_txn::ConfigError;

    let current = crate::backup::site_copy_fingerprint(ops, directory, owner, false, deadline)
        .await
        .map_err(|error| ConfigError::SiteCopyVerification(error.message))?;
    if current != expected {
        return Err(ConfigError::SiteCopyVerification(
            "Live site files changed before cutover completed. Retry the push.".into(),
        ));
    }
    Ok(())
}

async fn remaining_disk(
    ops: &Operations,
    user: &str,
    owner: Owner,
    limit: u64,
    workspace: &Workspace,
    deadline: Instant,
) -> Result<u64, ResponseError> {
    let home = ops
        .fs
        .open_account_home(user, owner, false)
        .map_err(fs_error)?
        .ok_or_else(disk_limit)?;
    if home.metadata().map_err(fs_error)?.dev()
        != workspace.filesystem_device().map_err(fs_error)?
    {
        return Err(conflict(
            "Site copy requires staging on the account quota filesystem.",
        ));
    }
    let quota = crate::account::quota::read_enforced(&home, owner.uid);
    #[cfg(test)]
    let quota = match &ops.database_session {
        Some(session) => match session.lock().await.site_copy_file_bytes {
            Some(bytes) => Ok(nix::libc::dqblk {
                dqb_valid: nix::libc::QIF_SPACE | nix::libc::QIF_BLIMITS,
                dqb_bhardlimit: limit.div_ceil(1024),
                dqb_curspace: bytes,
                dqb_bsoftlimit: 0,
                dqb_ihardlimit: 0,
                dqb_isoftlimit: 0,
                dqb_curinodes: 0,
                dqb_btime: 0,
                dqb_itime: 0,
            }),
            None => Err(io::Error::other("test filesystem quota unavailable")),
        },
        None => quota,
    };
    let quota =
        quota.map_err(|_| conflict("Site copy requires an available account filesystem quota."))?;
    let valid = nix::libc::QIF_SPACE | nix::libc::QIF_BLIMITS;
    if quota.dqb_valid & valid != valid || quota.dqb_bhardlimit == 0 {
        return Err(conflict(
            "Site copy requires an available account filesystem quota.",
        ));
    }
    let database = database::site_copy_quota_bytes(ops, user, deadline).await?;
    limit
        .min(quota.dqb_bhardlimit.saturating_mul(1024))
        .checked_sub(quota.dqb_curspace.saturating_add(database))
        .ok_or_else(disk_limit)
}

fn copy_budget(directory: &File) -> Result<u64, ResponseError> {
    let space = rustix::fs::fstatvfs(directory).map_err(|error| fs_error(error.into()))?;
    Ok(FILE_LIMIT.min(space.f_bavail.saturating_mul(space.f_frsize)))
}

fn disk_limit() -> ResponseError {
    conflict("The site copy exceeds the available disk quota.")
}
