use std::{
    collections::HashMap,
    ffi::OsString,
    future::Future,
    io,
    path::Path,
    pin::Pin,
    process::Output,
    sync::{Arc, Mutex as StdMutex, Weak},
    time::Duration,
};

use data_encoding::HEXLOWER;
use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::unistd::{getegid, geteuid};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Map, Value, json};
use tokio::{
    sync::{Mutex, OwnedMutexGuard, RwLock},
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

use crate::{
    account::{self, Action},
    acme::{AcmeError, AcmeIssuer, InstantAcme},
    appinstall, backup,
    command::{Command, CommandRunner},
    config_txn::{ConfigError, RecoveryHealth, ServiceRecoveryError},
    database, dns, firewall,
    fs_root::{FsRoot, JOURNAL_DIR, Owner, RESTART_GUARD_EXTENSION},
    guard, hosted_runtime, license, mail, monitoring, php_versions, phpmyadmin, pki, postgresql,
    rebuild, site,
    system_info::{self, PHP_ROOT},
    tools,
};

#[cfg(test)]
mod tests;

const UPDATER: &str = "/usr/local/sbin/lpanel-update";
const UPDATE_UNIT: &str = "lpanel-update-manual";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const RESTART_TIMEOUT: Duration = Duration::from_secs(600);
const JOB_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct Operations {
    pub(crate) mysql_provider: database::Provider,
    pub(crate) fs: FsRoot,
    pub(crate) runner: Arc<dyn CommandRunner>,
    pub(crate) recovery: RecoveryHealth,
    pub(crate) metrics: monitoring::Latest,
    pub(crate) acme: Result<Arc<dyn AcmeIssuer>, Arc<AcmeError>>,
    pub(crate) issuance_reservations: Arc<site::ssl::IssuanceReservations>,
    pub(crate) cron_status: Arc<crate::cron::Status>,
    pub(crate) rebuild_sessions: Arc<rebuild::Sessions>,
    pub(crate) database_service: Arc<RwLock<()>>,
    pub(crate) backup_storage: Arc<Mutex<()>>,
    pub(crate) license_refresh: Arc<Mutex<()>>,
    pub(crate) firewall: Arc<Mutex<firewall::Firewall>>,
    firewall_boot_issue: Option<ServiceRecoveryError>,
    pub(crate) joomla_checksums: Arc<Mutex<appinstall::JoomlaReleaseChecksums>>,
    pub(crate) runtime_inventory: Arc<Mutex<Option<hosted_runtime::CachedInventory>>>,
    pub(crate) guard: Arc<guard::Scanner>,
    pub(crate) guard_slots: Arc<tokio::sync::Semaphore>,
    account_database_locks: Arc<StdMutex<HashMap<String, Weak<Mutex<()>>>>>,
    #[cfg(test)]
    pub(crate) database_session: Option<Arc<Mutex<database::tests::FakeSession>>>,
    #[cfg(test)]
    pub(crate) account_home_ownership: Option<(Owner, u32)>,
    #[cfg(test)]
    pub(crate) account_quota: Option<account::SetQuota>,
}

type Op = for<'a> fn(
    &'a Operations,
    &'a Map<String, Value>,
    Instant,
) -> Pin<Box<dyn Future<Output = Result<Value, ResponseError>> + Send + 'a>>;

pub(crate) const OPERATIONS: &[(&str, Op)] = &[
    ("system.ping", |_, params, _| {
        Box::pin(async move {
            validate::ping_params(params)?;
            Ok(json!({"pong": true}))
        })
    }),
    ("system.info", |ops, params, deadline| {
        Box::pin(ops.system_info(params, deadline))
    }),
    ("monitoring.sample", |ops, params, _| {
        Box::pin(async move {
            validate::monitoring_sample_params(params)?;
            Ok(json!(&*ops.metrics.read().await))
        })
    }),
    ("system.rebuild", |ops, params, deadline| {
        Box::pin(rebuild::dispatch(ops, params, deadline))
    }),
    ("system.rebuild_begin", |ops, params, deadline| {
        Box::pin(ops.rebuild_sessions.begin(params, deadline))
    }),
    ("system.rebuild_append", |ops, params, deadline| {
        Box::pin(ops.rebuild_sessions.append(params, deadline))
    }),
    ("service.status", |ops, params, deadline| {
        Box::pin(ops.service_status(params, deadline))
    }),
    ("service.restart", |ops, params, deadline| {
        Box::pin(ops.service_restart(params, deadline))
    }),
    ("update.check", |ops, params, deadline| {
        Box::pin(ops.update_check(params, deadline))
    }),
    ("update.apply", |ops, params, deadline| {
        Box::pin(ops.update_apply(params, deadline))
    }),
    ("license.store_token", |ops, params, deadline| {
        Box::pin(license::store_token(ops, params, deadline))
    }),
    ("runtime.manage", |ops, params, deadline| {
        Box::pin(hosted_runtime::dispatch(ops, params, deadline, |key| {
            std::env::var(key)
        }))
    }),
    ("appinstall.set_queue_worker", |ops, params, deadline| {
        Box::pin(appinstall::set_worker(ops, params, deadline))
    }),
    ("firewall.status", |ops, params, deadline| {
        Box::pin(firewall::dispatch(
            ops,
            firewall::Action::Status,
            params,
            deadline,
        ))
    }),
    ("firewall.stage", |ops, params, deadline| {
        Box::pin(firewall::dispatch(
            ops,
            firewall::Action::Stage,
            params,
            deadline,
        ))
    }),
    ("firewall.confirm", |ops, params, deadline| {
        Box::pin(firewall::dispatch(
            ops,
            firewall::Action::Confirm,
            params,
            deadline,
        ))
    }),
    ("firewall.cancel", |ops, params, deadline| {
        Box::pin(firewall::dispatch(
            ops,
            firewall::Action::Cancel,
            params,
            deadline,
        ))
    }),
    ("firewall.unban", |ops, params, deadline| {
        Box::pin(firewall::dispatch(
            ops,
            firewall::Action::Unban,
            params,
            deadline,
        ))
    }),
    ("tools.ensure", |ops, params, deadline| {
        Box::pin(tools::ensure(ops, params, deadline))
    }),
    ("appinstall.status", |ops, params, deadline| {
        Box::pin(appinstall::status(ops, params, deadline, |name| {
            std::env::var(name)
        }))
    }),
    ("appinstall.update", |ops, params, deadline| {
        Box::pin(appinstall::update(ops, params, deadline))
    }),
    ("appinstall.list", |ops, params, deadline| {
        Box::pin(appinstall::list(ops, params, deadline, |name| {
            std::env::var(name)
        }))
    }),
    ("appinstall.login", |ops, params, deadline| {
        Box::pin(appinstall::login(ops, params, deadline, |name| {
            std::env::var(name)
        }))
    }),
    ("appinstall.set_schedule", |ops, params, deadline| {
        Box::pin(crate::appinstall::wordpress::set_schedule(
            ops, params, deadline,
        ))
    }),
    ("tools.phpmyadmin.install", |ops, params, deadline| {
        Box::pin(phpmyadmin::install(ops, params, deadline))
    }),
    ("tools.phpmyadmin.status", |ops, params, deadline| {
        Box::pin(phpmyadmin::status(ops, params, deadline))
    }),
    ("php.list", |ops, params, deadline| {
        Box::pin(php_versions::list(ops, params, deadline))
    }),
    ("php.enable_source", |ops, params, deadline| {
        Box::pin(php_versions::manage(
            ops,
            php_versions::Action::EnableSource,
            params,
            deadline,
        ))
    }),
    ("php.install", |ops, params, deadline| {
        Box::pin(php_versions::manage(
            ops,
            php_versions::Action::Install,
            params,
            deadline,
        ))
    }),
    ("php.remove", |ops, params, deadline| {
        Box::pin(php_versions::manage(
            ops,
            php_versions::Action::Remove,
            params,
            deadline,
        ))
    }),
    ("php.set_default", |ops, params, deadline| {
        Box::pin(php_versions::manage(
            ops,
            php_versions::Action::SetDefault,
            params,
            deadline,
        ))
    }),
    ("pki.ca_pin", |ops, params, deadline| {
        Box::pin(async move {
            validate::ca_pin_params(params)?;
            ops.run_pki(deadline, pki::ca_pin).await
        })
    }),
    ("pki.sign_node_csr", |ops, params, deadline| {
        Box::pin(async move {
            let (name, csr_pem) = validate::sign_node_csr_params(params)?;
            let common_name = format!("lpanel-node-{name}");
            let csr_pem = csr_pem.to_owned();
            ops.run_pki(deadline, move |fs| {
                pki::sign_node_csr(fs, &common_name, &csr_pem)
            })
            .await
        })
    }),
    ("backup.identity", |ops, params, deadline| {
        Box::pin(backup::dispatch(
            ops,
            backup::Action::Identity,
            params,
            deadline,
        ))
    }),
    ("backup.create", |ops, params, deadline| {
        Box::pin(backup::dispatch(
            ops,
            backup::Action::Create,
            params,
            deadline,
        ))
    }),
    ("backup.restore", |ops, params, deadline| {
        Box::pin(backup::dispatch(
            ops,
            backup::Action::Restore,
            params,
            deadline,
        ))
    }),
    ("backup.delete", |ops, params, deadline| {
        Box::pin(backup::dispatch(
            ops,
            backup::Action::Delete,
            params,
            deadline,
        ))
    }),
    ("backup.database_restore_status", |ops, params, deadline| {
        Box::pin(backup::dispatch(
            ops,
            backup::Action::DatabaseRestoreStatus,
            params,
            deadline,
        ))
    }),
    ("account.create", |ops, params, deadline| {
        Box::pin(account::dispatch(ops, Action::Create, params, deadline))
    }),
    ("account.cron_jobs", |ops, params, deadline| {
        Box::pin(crate::cron::dispatch(ops, params, false, deadline))
    }),
    ("account.set_cron_jobs", |ops, params, deadline| {
        Box::pin(crate::cron::dispatch(ops, params, true, deadline))
    }),
    ("account.suspend", |ops, params, deadline| {
        Box::pin(account::dispatch(ops, Action::Suspend, params, deadline))
    }),
    ("account.unsuspend", |ops, params, deadline| {
        Box::pin(account::dispatch(ops, Action::Unsuspend, params, deadline))
    }),
    ("account.delete", |ops, params, deadline| {
        Box::pin(account::dispatch(ops, Action::Delete, params, deadline))
    }),
    ("guard.scan", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::Scan,
            params,
            deadline,
        ))
    }),
    ("guard.list", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::List,
            params,
            deadline,
        ))
    }),
    ("guard.quarantine", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::Quarantine,
            params,
            deadline,
        ))
    }),
    ("guard.restore", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::Restore,
            params,
            deadline,
        ))
    }),
    ("guard.recover", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::Recover,
            params,
            deadline,
        ))
    }),
    ("guard.delete", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::Delete,
            params,
            deadline,
        ))
    }),
    ("guard.allow", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::Allow,
            params,
            deadline,
        ))
    }),
    ("guard.unallow", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::Unallow,
            params,
            deadline,
        ))
    }),
    ("guard.prune", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::Prune,
            params,
            deadline,
        ))
    }),
    ("site.create", |ops, params, deadline| {
        Box::pin(site::dispatch(ops, site::Action::Create, params, deadline))
    }),
    ("site.tools", |ops, params, deadline| {
        Box::pin(site::hosting_tools::dispatch(
            ops,
            params,
            site::hosting_tools::Action::Get,
            deadline,
        ))
    }),
    ("site.prepare_tools", |ops, params, deadline| {
        Box::pin(site::hosting_tools::dispatch(
            ops,
            params,
            site::hosting_tools::Action::Prepare,
            deadline,
        ))
    }),
    ("site.set_tools", |ops, params, deadline| {
        Box::pin(site::hosting_tools::dispatch(
            ops,
            params,
            site::hosting_tools::Action::Apply,
            deadline,
        ))
    }),
    ("site.delete", |ops, params, deadline| {
        Box::pin(site::dispatch(ops, site::Action::Delete, params, deadline))
    }),
    ("mail.apply", |ops, params, deadline| {
        Box::pin(mail::apply(ops, params, deadline, false))
    }),
    ("mail.reconcile", |ops, params, deadline| {
        Box::pin(mail::apply(ops, params, deadline, true))
    }),
    ("mail.usage", |ops, params, deadline| {
        Box::pin(mail::usage(ops, params, deadline, |key| std::env::var(key)))
    }),
    ("site.inspect", |ops, params, deadline| {
        Box::pin(site::dispatch(ops, site::Action::Inspect, params, deadline))
    }),
    ("site.php_pool", |ops, params, deadline| {
        Box::pin(site::dispatch(ops, site::Action::PhpPool, params, deadline))
    }),
    ("site.set_php", |ops, params, deadline| {
        Box::pin(site::dispatch(ops, site::Action::SetPhp, params, deadline))
    }),
    ("site.set_aliases", |ops, params, deadline| {
        Box::pin(site::ssl::set_aliases(ops, params, deadline))
    }),
    ("ssl.issue", |ops, params, deadline| {
        Box::pin(site::ssl::dispatch(ops, params, deadline))
    }),
    ("ssl.prepare_issue", |ops, params, deadline| {
        Box::pin(site::ssl::prepare_issue(ops, params, deadline))
    }),
    ("ssl.recover_issue", |ops, params, deadline| {
        Box::pin(site::ssl::recover_issue(ops, params, deadline))
    }),
    ("ssl.renew_due", |ops, params, deadline| {
        Box::pin(site::ssl::renew_due(ops, params, deadline))
    }),
    ("dns.validate", |_, params, _| {
        Box::pin(async move { dns::validate(params) })
    }),
    ("postgresql.status", |ops, params, _| {
        Box::pin(async move { postgresql::component::status(ops, params) })
    }),
    ("postgresql.enable", |ops, params, deadline| {
        Box::pin(postgresql::component::enable(ops, params, deadline))
    }),
    ("postgresql.create", |ops, params, deadline| {
        Box::pin(postgresql::dispatch(
            ops,
            postgresql::Action::Create,
            params,
            deadline,
        ))
    }),
    ("postgresql.delete", |ops, params, deadline| {
        Box::pin(postgresql::dispatch(
            ops,
            postgresql::Action::Delete,
            params,
            deadline,
        ))
    }),
    ("postgresql.reconcile", |ops, params, deadline| {
        Box::pin(postgresql::dispatch(
            ops,
            postgresql::Action::Reconcile,
            params,
            deadline,
        ))
    }),
    ("postgresql.set_password", |ops, params, deadline| {
        Box::pin(postgresql::dispatch(
            ops,
            postgresql::Action::SetPassword,
            params,
            deadline,
        ))
    }),
    ("db.create", |ops, params, deadline| {
        Box::pin(database::dispatch(
            ops,
            database::Action::Create,
            params,
            deadline,
        ))
    }),
    ("db.delete", |ops, params, deadline| {
        Box::pin(database::dispatch(
            ops,
            database::Action::Delete,
            params,
            deadline,
        ))
    }),
    ("db.set_password", |ops, params, deadline| {
        Box::pin(database::dispatch(
            ops,
            database::Action::SetPassword,
            params,
            deadline,
        ))
    }),
    ("db.temp_user_create", |ops, params, deadline| {
        Box::pin(database::dispatch(
            ops,
            database::Action::TempUserCreate,
            params,
            deadline,
        ))
    }),
    (
        "postgresql.validate_connection_limits",
        |ops, params, deadline| {
            Box::pin(postgresql::validate_connection_limits(
                ops, params, deadline,
            ))
        },
    ),
    ("db.set_connection_limit", |ops, params, deadline| {
        Box::pin(database::dispatch(
            ops,
            database::Action::SetConnectionLimit,
            params,
            deadline,
        ))
    }),
    ("db.list", |ops, params, deadline| {
        Box::pin(database::dispatch(
            ops,
            database::Action::List,
            params,
            deadline,
        ))
    }),
    ("db.reconcile", |ops, params, deadline| {
        Box::pin(database::dispatch(
            ops,
            database::Action::Reconcile,
            params,
            deadline,
        ))
    }),
    ("db.quota_refresh", |ops, params, deadline| {
        Box::pin(database::refresh_quota(ops, params, deadline))
    }),
];

impl Operations {
    pub(crate) fn new(
        fs: FsRoot,
        runner: Arc<dyn CommandRunner>,
        recovery: RecoveryHealth,
    ) -> Self {
        let acme = InstantAcme::from_env(fs.clone())
            .map(|issuer| Arc::new(issuer) as Arc<dyn AcmeIssuer>)
            .map_err(Arc::new);
        Self {
            firewall_boot_issue: firewall::boot_restore_issue(&fs),
            mysql_provider: database::Provider::configured(),
            fs,
            runner,
            recovery,
            metrics: Arc::default(),
            acme,
            issuance_reservations: Arc::default(),
            cron_status: Arc::default(),
            rebuild_sessions: Arc::default(),
            database_service: Arc::default(),
            backup_storage: Arc::default(),
            license_refresh: Arc::default(),
            firewall: Arc::default(),
            joomla_checksums: Arc::default(),
            runtime_inventory: Arc::default(),
            guard: Arc::default(),
            guard_slots: Arc::new(tokio::sync::Semaphore::new(8)),
            account_database_locks: Arc::default(),
            #[cfg(test)]
            database_session: None,
            #[cfg(test)]
            account_home_ownership: None,
            #[cfg(test)]
            account_quota: None,
        }
    }

    pub(crate) async fn lock_account_database(
        &self,
        user: &str,
        deadline: Instant,
    ) -> Result<OwnedMutexGuard<()>, ResponseError> {
        let lock = self.account_database_lock(user)?;
        timeout_at(deadline, lock.lock_owned())
            .await
            .map_err(|_| timed_out())
    }

    pub(crate) fn try_lock_account_database(
        &self,
        user: &str,
    ) -> Result<Option<OwnedMutexGuard<()>>, ResponseError> {
        Ok(self.account_database_lock(user)?.try_lock_owned().ok())
    }

    fn account_database_lock(&self, user: &str) -> Result<Arc<Mutex<()>>, ResponseError> {
        let mut locks = self
            .account_database_locks
            .lock()
            .map_err(|_| ResponseError::new(ErrorCode::Internal, "database locks unavailable"))?;
        if let Some(lock) = locks.get(user).and_then(Weak::upgrade) {
            return Ok(lock);
        }
        locks.retain(|_, lock| lock.strong_count() > 0);
        let lock = Arc::new(Mutex::new(()));
        locks.insert(user.to_owned(), Arc::downgrade(&lock));
        Ok(lock)
    }

    async fn run_pki(
        &self,
        deadline: Instant,
        op: impl FnOnce(&FsRoot) -> Result<Value, ResponseError> + Send + 'static,
    ) -> Result<Value, ResponseError> {
        let fs = self.fs.clone();
        timeout_at(
            deadline,
            spawn_blocking(move || {
                if Instant::now() >= deadline {
                    return Err(timed_out());
                }
                op(&fs)
            }),
        )
        .await
        .map_err(|_| timed_out())?
        .map_err(|error| ResponseError::new(ErrorCode::Internal, error.to_string()))?
    }

    async fn system_info(
        &self,
        params: &Map<String, Value>,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        validate::system_info_params(params)?;
        let fs = self.fs.clone();
        let mut info = timeout_at(
            deadline,
            spawn_blocking(move || {
                let mut info = system_info::collect(&fs);
                if mail::hosting_enabled() {
                    info["mail_storage"] = mail::storage_health(&fs);
                }
                info
            }),
        )
        .await
        .map_err(|_| timed_out())?
        .map_err(|error| ResponseError::new(ErrorCode::Internal, error.to_string()))?;
        let mut errors = self.recovery.report().await.service_errors;
        errors.extend(self.firewall_boot_issue.clone());
        let status = if errors.is_empty() { "ok" } else { "degraded" };
        info["health"] = json!({"status": status, "recovery_errors": errors});
        Ok(info)
    }

    async fn service_status(
        &self,
        params: &Map<String, Value>,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        let service = validate::service_params(params, &self.fs.system_path(PHP_ROOT))?;
        let unit = service_unit(service, self.mysql_provider);
        let (status, exited) = self.read_unit_status(&unit, deadline).await?;
        let status = if service == "postfix" && status == "active" && exited {
            // Older Postfix packages use an active/exited wrapper for all instances.
            self.read_unit_status("postfix@-.service", deadline)
                .await?
                .0
        } else {
            status
        };
        Ok(json!({"service": service, "status": status}))
    }

    async fn read_unit_status(
        &self,
        unit: &str,
        deadline: Instant,
    ) -> Result<(String, bool), ResponseError> {
        let output = self
            .run(
                SYSTEMCTL,
                [
                    "show",
                    "--property=LoadState",
                    "--property=ActiveState",
                    "--property=SubState",
                    "--",
                    unit,
                ],
                deadline,
            )
            .await?;
        let properties = String::from_utf8_lossy(&output.stdout);
        let property = |key| properties.lines().find_map(|line| line.strip_prefix(key));
        if property("LoadState=") == Some("not-found") {
            return Err(ResponseError::new(ErrorCode::NotFound, "service not found"));
        }
        if output.status.success()
            && property("LoadState=").is_some_and(|state| !state.is_empty())
            && let Some(status) = property("ActiveState=").filter(|state| !state.is_empty())
        {
            return Ok((status.to_owned(), property("SubState=") == Some("exited")));
        }
        Err(command_failed("systemctl show", &output))
    }

    async fn service_restart(
        &self,
        params: &Map<String, Value>,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        let service = validate::service_params(params, &self.fs.system_path(PHP_ROOT))?;
        // Wait for MySQL work before taking the shared configuration lock.
        let database_lock = if service == "mariadb" {
            Some(
                timeout_at(deadline, self.database_service.clone().write_owned())
                    .await
                    .map_err(|_| timed_out())?,
            )
        } else {
            None
        };
        // A manual restart must never load a config being staged or rolled back.
        let lock = timeout_at(deadline, self.fs.queue_configuration())
            .await
            .map_err(|_| timed_out())?;
        let unit = service_unit(service, self.mysql_provider);
        let fs = self.fs.clone();
        let runner = self.runner.clone();
        let recovery = self.recovery.clone();
        // Dropping the RPC waiter leaves the worker and its config lock alive.
        // The durable guard also covers interruption of the agent process.
        let worker = tokio::spawn(async move {
            let _lock = lock;
            let _database_lock = database_lock;
            recovery
                .finish_startup_recovery(&fs, runner.as_ref())
                .await
                .map_err(|error| ResponseError::new(ErrorCode::Conflict, error.to_string()))?;
            restart_with_guard(fs, runner.as_ref(), &recovery, &unit, deadline).await
        });
        timeout_at(deadline, worker)
            .await
            .map_err(|_| timed_out())?
            .map_err(io::Error::other)
            .map_err(restart_guard_error)??;
        Ok(json!({"service": service, "restarted": true}))
    }

    async fn update_check(
        &self,
        params: &Map<String, Value>,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        validate::update_check_params(params)?;
        let output = self.run(UPDATER, ["--check"], deadline).await?;
        let code = output
            .status
            .code()
            .ok_or_else(|| command_failed("lpanel-update --check", &output))?;
        Ok(json!({"exit_code": code}))
    }

    async fn update_apply(
        &self,
        params: &Map<String, Value>,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        validate::update_apply_params(params)?;
        let mut random = [0; 16];
        SystemRandom::new().fill(&mut random).map_err(|_| {
            ResponseError::new(ErrorCode::Internal, "cannot generate update attempt ID")
        })?;
        let attempt_id = HEXLOWER.encode(&random);
        let attempt_arg = format!("--attempt-id={attempt_id}");
        // The service runs independently of the agent and API that it restarts.
        let unit_arg = format!("--unit={UPDATE_UNIT}");
        let output = self
            .run(
                "/usr/bin/systemd-run",
                [
                    &unit_arg,
                    "--collect",
                    "--property=Type=notify",
                    "--property=NotifyAccess=all",
                    "--property=TimeoutStartSec=15s",
                    UPDATER,
                    "--yes",
                    "--notify-ready",
                    &attempt_arg,
                ],
                deadline,
            )
            .await?;
        if !output.status.success() {
            return Err(command_failed("systemd-run", &output));
        }
        Ok(json!({
            "started": true, "unit": format!("{UPDATE_UNIT}.service"), "attempt_id": attempt_id
        }))
    }

    pub(crate) async fn run(
        &self,
        program: &str,
        args: impl IntoIterator<Item = impl Into<OsString>>,
        deadline: Instant,
    ) -> Result<Output, ResponseError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out());
        }
        let command = Command::new(program, remaining).args(args);
        timeout_at(deadline, self.runner.run(&command))
            .await
            .map_err(|_| timed_out())?
            .map_err(|error| command_error(program, error))
    }
}

async fn restart_with_guard(
    fs: FsRoot,
    runner: &dyn CommandRunner,
    recovery: &RecoveryHealth,
    unit: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let guard = Path::new(JOURNAL_DIR).join(format!("{unit}.{RESTART_GUARD_EXTENSION}"));
    let prepare_fs = fs.clone();
    let prepare_guard = guard.clone();
    let _activation_lock = spawn_blocking(move || {
        let lock = prepare_fs
            .lock_configuration()
            .map_err(|error| match error.kind() {
                io::ErrorKind::WouldBlock => ResponseError::new(
                    ErrorCode::Conflict,
                    "panel activation holds the configuration lock",
                ),
                _ => restart_guard_error(error),
            })?;
        prepare_fs.sync_journals().map_err(restart_guard_error)?;
        if !prepare_fs
            .journals()
            .map_err(restart_guard_error)?
            .is_empty()
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "configuration recovery is pending",
            ));
        }
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        prepare_fs
            .write_atomic(
                prepare_guard,
                b"Service restart pending\n",
                0o600,
                Owner {
                    uid: geteuid().as_raw(),
                    gid: getegid().as_raw(),
                },
            )
            .map_err(restart_guard_error)?;
        Ok::<_, ResponseError>(lock)
    })
    .await
    .map_err(io::Error::other)
    .map_err(restart_guard_error)??;

    let result = if let Err(error) =
        crate::config_txn::ensure_php_stop_policy(&fs, runner, unit, deadline).await
    {
        Err(account::config_error(error))
    } else if Instant::now() >= deadline {
        Err(timed_out())
    } else {
        let command = Command::new(SYSTEMCTL, RESTART_TIMEOUT).args(["restart", "--", unit]);
        match runner.run(&command).await {
            Ok(output) if output.status.success() => Ok(()),
            Ok(output)
                if output.status.code().is_some()
                    && restart_has_settled(runner, unit, true).await =>
            {
                Err(command_failed("systemctl restart", &output))
            }
            _ => {
                tracing::error!(%unit, guard = %guard.display(), "service restart outcome is uncertain; configuration writes are blocked");
                recovery
                    .record_issue(
                        "configuration recovery",
                        ConfigError::RestartPending(guard).to_string(),
                    )
                    .await;
                return Err(ResponseError::new(
                    ErrorCode::CommandFailed,
                    "service restart outcome is uncertain; configuration writes are blocked",
                ));
            }
        }
    };
    let remove_guard = guard.clone();
    if let Err(error) = spawn_blocking(move || fs.remove_file(&remove_guard))
        .await
        .map_err(io::Error::other)
        .and_then(|result| result)
    {
        recovery
            .record_issue(
                "configuration recovery",
                ConfigError::RestartPending(guard).to_string(),
            )
            .await;
        return Err(restart_guard_error(error));
    }
    result
}

pub(crate) async fn restart_has_settled(
    runner: &dyn CommandRunner,
    unit: &str,
    allow_failed: bool,
) -> bool {
    match settled_service_state(runner, unit, false).await {
        Some(ServiceState::Active | ServiceState::Inactive) => true,
        Some(ServiceState::Failed) => allow_failed,
        Some(ServiceState::Settling) | None => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceState {
    Active,
    Inactive,
    Failed,
    Settling,
}

pub(crate) fn systemd_job_pending(job: &str, active_state: &str) -> bool {
    !job.is_empty()
        || matches!(
            active_state,
            "activating" | "deactivating" | "reloading" | "refreshing"
        )
}

pub(crate) async fn settled_service_state(
    runner: &dyn CommandRunner,
    unit: &str,
    require_main_notify: bool,
) -> Option<ServiceState> {
    service_state(runner, unit, require_main_notify, false).await
}

pub(crate) async fn transient_service_state(
    runner: &dyn CommandRunner,
    unit: &str,
) -> Option<ServiceState> {
    service_state(runner, unit, false, true).await
}

async fn service_state(
    runner: &dyn CommandRunner,
    unit: &str,
    require_main_notify: bool,
    transient: bool,
) -> Option<ServiceState> {
    // systemctl may exit normally with a failure before the unit settles.
    let mut command = Command::new(SYSTEMCTL, JOB_PROBE_TIMEOUT).args([
        "show",
        "--all",
        "--property=Job",
        "--property=ActiveState",
    ]);
    if require_main_notify {
        command = command.args(["--property=Type", "--property=NotifyAccess"]);
    }
    if transient {
        command = command.args(["--property=LoadState"]);
    }
    command = command.args(["--", unit]);
    let output = runner.run(&command).await.ok()?;
    let properties = std::str::from_utf8(&output.stdout).ok()?;
    let job = properties
        .lines()
        .find_map(|line| line.strip_prefix("Job="))?;
    let active_state = properties
        .lines()
        .find_map(|line| line.strip_prefix("ActiveState="))?;
    let collected = transient
        && active_state == "inactive"
        && job.is_empty()
        && properties.lines().any(|line| line == "LoadState=not-found");
    if !output.status.success() && !collected {
        return None;
    }
    if systemd_job_pending(job, active_state) {
        return Some(ServiceState::Settling);
    }
    if require_main_notify
        && (!properties.lines().any(|line| line == "Type=notify")
            || !properties.lines().any(|line| line == "NotifyAccess=main"))
    {
        return None;
    }
    match active_state {
        "active" => Some(ServiceState::Active),
        "inactive" => Some(ServiceState::Inactive),
        "failed" => Some(ServiceState::Failed),
        _ => None,
    }
}

pub(crate) fn timed_out() -> ResponseError {
    ResponseError::new(ErrorCode::Internal, "request timed out")
}

fn service_unit(service: &str, mysql_provider: database::Provider) -> String {
    if service == "mariadb" {
        // Keep the existing service ID for callers and monitoring history.
        mysql_provider.service_unit().into()
    } else {
        format!("{service}.service")
    }
}

fn restart_guard_error(error: io::Error) -> ResponseError {
    tracing::error!(%error, "cannot manage service restart guard");
    ResponseError::new(ErrorCode::Internal, "cannot manage service restart guard")
}

pub(crate) fn command_error(program: &str, error: io::Error) -> ResponseError {
    if error.kind() == io::ErrorKind::TimedOut {
        return timed_out();
    }
    tracing::warn!(program, %error, "agent command could not run to completion");
    ResponseError::new(ErrorCode::CommandFailed, format!("{program}: {error}"))
}

pub(crate) fn command_failed(operation: &str, output: &Output) -> ResponseError {
    ResponseError::new(
        ErrorCode::CommandFailed,
        format!("{operation} failed with {}", output.status),
    )
}
