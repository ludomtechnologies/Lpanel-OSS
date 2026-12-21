use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, DatabaseEngine, DbIdentity},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::{
    task::{JoinSet, spawn_blocking},
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

use crate::{
    account::config_error,
    config_txn::{ConfigGuard, nginx_workers, stop_transient_unit},
    database,
    fs_root::{
        FsRoot, SiteDocroot,
        appinstall::{Destination, Publication, RetainedTrees, Workspace, app_root},
    },
    operations::{Operations, timed_out},
    site::agent_owner,
};

use super::{CLEANUP_TIMEOUT, ScopedCommand, fs_error, schedule, state};

const DIRECTORY: &str = "/var/lib/lpanel-agent/app-install-pending";
const MAX_BYTES: u64 = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    pub id: String,
    pub site: SiteDocroot,
    pub path: String,
    pub base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub database: Option<PendingDatabase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_database: Option<String>,
    pub publication: Option<Publication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub laravel_update: Option<super::laravel::Publication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wordpress_maintenance_php: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_copy_databases: Option<Vec<CopyDatabase>>,
    pub scope: Option<String>,
    pub committed: bool,
    #[serde(default)]
    pub transactional: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CopyDatabase {
    pub name: String,
    pub engine: DatabaseEngine,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PendingDatabase {
    pub name: String,
    #[serde(
        rename = "password",
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_legacy_password",
        deserialize_with = "deserialize_legacy_password"
    )]
    pub legacy_password: Option<Zeroizing<String>>,
}

fn serialize_legacy_password<S: Serializer>(
    password: &Option<Zeroizing<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    password
        .as_deref()
        .map(String::as_str)
        .serialize(serializer)
}

fn deserialize_legacy_password<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    String::deserialize(deserializer).map(|password| Some(Zeroizing::new(password)))
}

impl Pending {
    pub fn store(&self, fs: &FsRoot) -> Result<(), ResponseError> {
        fs.durable_private_directory(Path::new(DIRECTORY))
            .map_err(fs_error)?;
        let bytes =
            Zeroizing::new(serde_json::to_vec(self).map_err(|error| fs_error(error.into()))?);
        fs.write_atomic(
            Self::record_path(&self.site.user),
            &bytes,
            0o600,
            agent_owner(),
        )
        .map_err(fs_error)
    }

    pub fn load(fs: &FsRoot, user: &str) -> Result<Option<Self>, ResponseError> {
        let file = match fs.open_trusted_file(&Self::record_path(user), 0o077) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(fs_error(error)),
        };
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(fs_error)?;
        let invalid =
            || ResponseError::new(ErrorCode::Internal, "invalid quick app recovery record");
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid());
        }
        let record: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        record.site.validate().map_err(|_| invalid())?;
        validate::appinstall_path(&record.path).map_err(|_| invalid())?;
        if record
            .base
            .as_deref()
            .is_some_and(|base| !super::recipe::relative_path(base) || record.path == "/")
            || record.site.user != user
            || !database::valid_operation_lock(&record.id)
            || record.project.as_ref().is_some_and(|project| {
                !database::valid_operation_lock(project)
                    || if record.path == "/" {
                        project != &record.id && record.site_copy_databases.is_none()
                    } else {
                        record.base.is_none()
                    }
            })
            || record
                .scope
                .as_deref()
                .is_some_and(|id| !database::valid_operation_lock(id))
            || record.database.as_ref().is_some_and(|db| {
                validate::db_identifier(user, &db.name).is_err()
                    || db
                        .legacy_password
                        .as_ref()
                        .is_some_and(|password| !database::valid_operation_lock(password))
            })
            || record.site_copy_databases.as_ref().is_some_and(|names| {
                !record.transactional
                    || record.path != "/"
                    || record.database.is_some()
                    || record.update_database.is_some()
                    || record.laravel_update.is_some()
                    || names.len() > 8
                    || names
                        .iter()
                        .any(|name| validate::db_identifier(user, &name.name).is_err())
            })
            || record.update_database.as_ref().is_some_and(|db| {
                record.database.is_some()
                    || !record.transactional
                    || validate::db_identifier(user, db).is_err()
            })
            || record.laravel_update.as_ref().is_some_and(|update| {
                !update.valid()
                    || record.path != "/"
                    || record.project.is_some()
                    || record.database.is_some()
                    || record.update_database.is_some()
                    || record.publication.is_some()
            })
            || record
                .wordpress_maintenance_php
                .as_ref()
                .is_some_and(|version| {
                    validate::php_version_name(version).is_err()
                        || record.path != "/"
                        || record.project.is_some()
                        || !record.transactional
                        || record.laravel_update.is_some()
                })
        {
            return Err(invalid());
        }
        Ok(Some(record))
    }

    pub fn unit(id: &str) -> String {
        format!("lpanel-appinstall-{id}.scope")
    }

    pub async fn interrupt_scope(
        ops: &Operations,
        user: &str,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        if let Some(id) = Self::load(&ops.fs, user)?.and_then(|record| record.scope) {
            stop_transient_unit(ops.runner.as_ref(), &Self::unit(&id), deadline)
                .await
                .map_err(config_error)?;
        }
        Ok(())
    }

    pub async fn run_scoped(
        &mut self,
        ops: &Operations,
        command: ScopedCommand<'_>,
        deadline: Instant,
    ) -> Result<std::process::Output, ResponseError> {
        let account = schedule::lock_account_for_launch(&ops.fs, &self.site.user)
            .map_err(schedule::schedule_busy)?;
        crate::site::active_app_site(&ops.fs, &self.site.user, &self.site.domain)?;
        self.run_scope(
            ops,
            command,
            deadline,
            Some(schedule::LaunchLocks {
                account,
                config: None,
            }),
        )
        .await
    }

    pub async fn run_recovery_scope(
        &mut self,
        ops: &Operations,
        command: ScopedCommand<'_>,
        deadline: Instant,
    ) -> Result<std::process::Output, ResponseError> {
        // Lifecycle operations wait for the database lock before expiring the
        // account. Recovery can restore the database while they hold the launch lock.
        self.run_scope(ops, command, deadline, None).await
    }

    async fn run_scope(
        &mut self,
        ops: &Operations,
        command: ScopedCommand<'_>,
        deadline: Instant,
        locks: Option<schedule::LaunchLocks>,
    ) -> Result<std::process::Output, ResponseError> {
        let id = database::new_operation_lock()?;
        self.scope = Some(id.clone());
        self.store(&ops.fs)?;
        let mut unsettled = false;
        let unit = Self::unit(&id);
        let result = match locks {
            Some(locks) => {
                schedule::run_scope(
                    command,
                    ops,
                    &unit,
                    &self.site.user,
                    deadline,
                    locks,
                    &mut unsettled,
                )
                .await
            }
            None => command.run(ops, deadline, &unit, &mut unsettled).await,
        };
        if !unsettled {
            self.scope = None;
            self.store(&ops.fs)?;
        }
        result
    }

    fn record_path(user: &str) -> PathBuf {
        Path::new(DIRECTORY).join(format!("{user}.json"))
    }

    pub fn laravel_update_pending(
        fs: &FsRoot,
        user: &str,
        domain: &str,
    ) -> Result<bool, ResponseError> {
        Ok(Self::load(fs, user)?
            .is_some_and(|record| record.site.domain == domain && record.laravel_update.is_some()))
    }

    pub fn publication_committed(fs: &FsRoot, user: &str, id: &str) -> Result<bool, ResponseError> {
        let committed =
            Self::load(fs, user)?.is_some_and(|record| record.committed && record.id == id);
        if committed {
            fs.private_directory(Path::new(DIRECTORY))
                .and_then(|directory| directory.sync_all())
                .map_err(fs_error)?;
        }
        Ok(committed)
    }

    // The config guard keeps the manifest stable while deciding the outcome.
    // A file error returned after that decision still permits database rollback.
    pub fn settle_publication(
        &mut self,
        fs: &FsRoot,
        live: Option<(&Workspace, &Destination)>,
    ) -> Result<Option<ResponseError>, ResponseError> {
        let Some(mut publication) = self.publication.clone().filter(|_| !self.committed) else {
            return Ok(None);
        };
        if !fs.journals().map_err(fs_error)?.is_empty() {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "configuration recovery is pending",
            ));
        }
        let state_path = state::install_file(&self.site.user, &self.site.domain, &self.path);
        let published = if self.site_copy_databases.is_some() {
            super::site_copy::published(fs, &self.site, &self.id)?
        } else {
            state::read(fs, &state_path)?.is_some_and(|state| state.id == self.id)
        };
        if published {
            // site.delete can remove the manifest once the guard is released.
            self.committed = true;
        } else if !self.transactional {
            let files = (|| {
                let recovered;
                let workspace = if let Some((workspace, _)) = live {
                    workspace
                } else {
                    recovered = Workspace::open(fs, &self.id)?.ok_or_else(|| {
                        io::Error::other("application staging directory is missing during recovery")
                    })?;
                    &recovered
                };
                if workspace.prepare_rollback(&mut publication)? {
                    self.publication = Some(publication.clone());
                    self.store(fs)
                        .map_err(|error| io::Error::other(error.message))?;
                }
                if let Some((workspace, target)) = live {
                    return workspace.unpublish(target, &publication, &self.site.user);
                }
                let root = app_root(self.project.as_deref(), self.base.as_deref());
                workspace.recover_publication(fs, &self.site, &self.path, &root, &publication)
            })();
            if let Err(error) = files {
                // The manifest proves rollback is required. Keep the file
                // recovery record and still compensate the owned database.
                return Ok(Some(fs_error(error)));
            }
        }
        // A committed replacement still owes cleanup of its rollback tree.
        if !self.committed || !publication.replaces_installed() {
            self.publication = None;
        }
        self.store(fs)?;
        Ok(None)
    }

    // The configuration guard settles the journal before the marker can be removed.
    pub fn release_wordpress_gate(&mut self, fs: &FsRoot) -> Result<(), ResponseError> {
        if let Some(version) = &self.wordpress_maintenance_php {
            super::wordpress::fpm_gate::release(fs, version, &self.site.user)?;
            match fs.remove_file(&super::wordpress::copy::nginx_marker(&self.id)) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(fs_error(error)),
            }
            let version = self.wordpress_maintenance_php.take();
            if let Err(error) = self.store(fs) {
                self.wordpress_maintenance_php = version;
                return Err(error);
            }
        }
        Ok(())
    }

    pub async fn settle_wordpress_gate(&mut self, ops: &Operations) -> Result<(), ResponseError> {
        if let Some(version) = &self.wordpress_maintenance_php {
            if !ops.fs.journals().map_err(fs_error)?.is_empty() {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "configuration recovery is pending",
                ));
            }
            // A committed cutover drained FPM and verified the new code already.
            if !self.committed {
                let deadline = Instant::now() + CLEANUP_TIMEOUT;
                if ops
                    .fs
                    .path_exists(&super::wordpress::copy::nginx_marker(&self.id))
                    .map_err(fs_error)?
                {
                    nginx_workers::wait_retired(&ops.fs, ops.runner.as_ref(), &self.id, deadline)
                        .await
                        .map_err(config_error)?;
                }
                super::wordpress::fpm_gate::drain(ops, &self.site.user, version, deadline).await?;
            }
            self.release_wordpress_gate(&ops.fs)?;
        }
        Ok(())
    }

    pub fn release_site_copy_gate(&self, fs: &FsRoot) -> Result<(), ResponseError> {
        if self.site_copy_databases.is_some() {
            for path in [
                super::site_copy::probe_script(&self.id),
                super::site_copy::maintenance_marker(&self.id),
            ] {
                match fs.remove_file(&path) {
                    Ok(()) => (),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    Err(error) => return Err(fs_error(error)),
                }
            }
        }
        Ok(())
    }

    // The caller holds the account database lock. Install and Joomla callers
    // release the configuration guard before database compensation.
    pub async fn finish(
        mut self,
        ops: &Operations,
        file_error: Option<ResponseError>,
    ) -> Result<bool, ResponseError> {
        let fs = &ops.fs;
        if self.wordpress_maintenance_php.is_some()
            || (self.publication.is_some() && !self.committed && file_error.is_none())
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "quick app publication recovery is pending",
            ));
        }
        if let Some(id) = &self.scope {
            stop_transient_unit(
                ops.runner.as_ref(),
                &Self::unit(id),
                Instant::now() + CLEANUP_TIMEOUT,
            )
            .await
            .map_err(config_error)?;
            self.scope = None;
            if self.laravel_update.is_none() {
                self.store(fs)?;
            }
        }
        let laravel = self.laravel_update.is_some();
        if let Some(update) = self.laravel_update.clone() {
            // Keep Laravel's PHP recovery future off the install stack.
            Box::pin(update.settle(ops, &mut self)).await?;
            if let Some(update) = &mut self.laravel_update {
                update.maintenance_php = None;
                update.restart_queue = false;
            }
            self.store(fs)?;
        }
        if self.update_database.is_some() {
            if !self.committed {
                super::joomla::restore_database(ops, &mut self).await?;
            }
            // Durable before deleting the dump so recovery can retry cleanup.
            self.update_database = None;
            self.store(fs)?;
        }
        let database = if let Some(db) = &self.database {
            database::app_database(
                ops,
                &DbIdentity {
                    name: &db.name,
                    db_user: &db.name,
                },
                &self.id,
                database::AppDatabaseAction::Finish {
                    committed: self.committed,
                    legacy: db.legacy_password.is_some(),
                },
                Instant::now() + CLEANUP_TIMEOUT,
            )
            .await
        } else {
            Ok(())
        };
        if let Some(error) = file_error {
            return Err(error);
        }
        database?;
        if let Some(names) = &self.site_copy_databases
            && !self.committed
        {
            for db in names {
                let deadline = Instant::now() + CLEANUP_TIMEOUT;
                match db.engine {
                    DatabaseEngine::Mariadb => {
                        database::site_copy_database(
                            ops,
                            &self.site.user,
                            &db.name,
                            &self.id,
                            None,
                            deadline,
                        )
                        .await?
                    }
                    DatabaseEngine::Postgresql => {
                        crate::postgresql::rollback_site_copy_database(
                            ops,
                            &self.site.user,
                            &DbIdentity {
                                name: &db.name,
                                db_user: &db.name,
                            },
                            &self.id,
                            deadline,
                        )
                        .await?
                    }
                }
            }
        }
        self.release_site_copy_gate(fs)?;
        let replaced = self.committed
            && self
                .publication
                .as_ref()
                .is_some_and(Publication::replaces_installed);
        let cleanup_fs = fs.clone();
        let record_path = Self::record_path(&self.site.user);
        let id = self.id;
        let site = self.site;
        let committed = self.committed;
        let site_copy = self.site_copy_databases.is_some();
        spawn_blocking(move || {
            let deadline = Instant::now() + CLEANUP_TIMEOUT;
            // A tenant process can still write through a descriptor opened
            // before a site push. Keep the displaced tree as retained app files.
            if replaced
                && !site_copy
                && let Some(retained) = RetainedTrees::open(&cleanup_fs, &site.user)?
            {
                retained.delete(&id, site.owner, deadline)?;
            }
            if let Some(workspace) = Workspace::open(&cleanup_fs, &id)? {
                let preserve = (committed && !laravel && !replaced && !site_copy)
                    .then_some(site.user.as_str());
                workspace.discard(deadline, preserve)?;
            }
            Ok::<_, io::Error>(())
        })
        .await
        .map_err(|error| fs_error(error.into()))?
        .map_err(fs_error)?;
        fs.remove_file(&record_path).map_err(fs_error)?;
        Ok(committed)
    }

    pub async fn recover_laravel(self, ops: &Operations) -> Result<(), ResponseError> {
        let _site = super::schedule::lock_site_job(&ops.fs, &self.site.user, &self.site.domain)
            .map_err(super::schedule::schedule_busy)?;
        let Some(current) = Self::load(&ops.fs, &self.site.user)?
            .filter(|record| record.id == self.id && record.laravel_update.is_some())
        else {
            return Ok(());
        };
        if current.committed && !Self::publication_committed(&ops.fs, &self.site.user, &self.id)? {
            return Err(fs_error(io::Error::other(
                "Laravel update commit decision changed",
            )));
        }
        current.finish(ops, None).await?;
        Ok(())
    }

    pub async fn recover_site_copy(
        mut self,
        ops: &Operations,
        deadline: Instant,
        guard: Option<&ConfigGuard>,
    ) -> Result<(), ResponseError> {
        let _guard = if guard.is_none() {
            Some(
                ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                    .map_err(config_error)?,
            )
        } else {
            None
        };
        if !ops.fs.journals().map_err(fs_error)?.is_empty() {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "configuration recovery is pending",
            ));
        }
        let error = self.settle_publication(&ops.fs, None)?;
        self.finish(ops, error).await?;
        Ok(())
    }

    pub async fn recover(
        mut self,
        ops: &Operations,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        if self.site_copy_databases.is_some() {
            return self.recover_site_copy(ops, deadline, None).await;
        }
        let file_error = if (self.publication.is_some() && !self.committed)
            || self.wordpress_maintenance_php.is_some()
        {
            let _guard =
                ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                    .map_err(config_error)?;
            let error = self.settle_publication(&ops.fs, None)?;
            self.settle_wordpress_gate(ops).await?;
            error
        } else {
            None
        };
        self.finish(ops, file_error).await?;
        Ok(())
    }
}

pub(super) fn accounts(fs: &FsRoot) -> Result<Vec<String>, ResponseError> {
    let users = match fs.protected_names(Path::new(DIRECTORY)) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(fs_error(error)),
    };
    Ok(users
        .iter()
        .filter_map(|name| name.to_str()?.strip_suffix(".json"))
        .filter(|user| validate::account_name(user).is_ok())
        .map(str::to_owned)
        .collect())
}

pub(super) async fn recover_all(ops: &Operations) -> Result<(), ResponseError> {
    let mut users = accounts(&ops.fs)?.into_iter();
    let mut retries = JoinSet::new();
    loop {
        while retries.len() < 8 {
            let Some(user) = users.next() else { break };
            let ops = ops.clone();
            retries.spawn(async move {
                if let Err(error) = recover_account(&ops, &user).await {
                    tracing::warn!(user, error = %error.message, "quick app recovery pending");
                }
            });
        }
        match retries.join_next().await {
            Some(Ok(())) => (),
            Some(Err(error)) => tracing::warn!(%error, "quick app recovery task failed"),
            None => return Ok(()),
        }
    }
}

async fn recover_account(ops: &Operations, user: &str) -> Result<(), ResponseError> {
    // Do not queue behind active installations or delay ordinary requests.
    let deadline = Instant::now() + Duration::from_millis(100);
    let _account = ops.lock_account_database(user, deadline).await?;
    if let Some(record) = Pending::load(&ops.fs, user)?
        && record.laravel_update.is_some()
    {
        drop(_account);
        return record.recover_laravel(ops).await;
    }
    let _database = timeout_at(deadline, ops.database_service.read())
        .await
        .map_err(|_| timed_out())?;
    if let Some(record) = Pending::load(&ops.fs, user)? {
        record
            .recover(ops, Instant::now() + Duration::from_secs(10))
            .await?;
    }
    Ok(())
}
