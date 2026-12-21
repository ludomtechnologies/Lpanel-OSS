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
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::{
    sync::{Mutex, OwnedMutexGuard, RwLock},
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

#[cfg(test)]
use crate::fs_root::Owner;

use crate::{
    account::{self, Action},
    acme::{AcmeError, AcmeIssuer, InstantAcme},
    appinstall, backup,
    command::{Command, CommandRunner},
    config_txn::{ConfigError, RecoveryHealth, ServiceRecoveryError, verify_php_stop_policy},
    database, dns, firewall,
    fs_root::FsRoot,
    guard, hosted_runtime, license, mail, monitoring, php_versions, phpmyadmin, pki, postgresql,
    rebuild, site, ssh,
    system_info::{self, PHP_ROOT},
    tools,
};

#[cfg(test)]
mod tests;

const UPDATER: &str = "/usr/local/sbin/lpanel-update";
const UPDATE_UNIT: &str = "lpanel-update-manual";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const SERVICE_CONTROL_TIMEOUT: Duration = Duration::from_secs(600);
const JOB_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const POSTFIX_UNIT: &str = "postfix.service";
const POSTFIX_INSTANCE: &str = "postfix@-.service";
const CLAMAV_UNIT: &str = "clamav-daemon.service";
const CLAMAV_SOCKET: &str = "clamav-daemon.socket";

#[derive(Clone, Copy)]
enum ServiceAction {
    Start,
    Stop,
    Restart,
}

impl ServiceAction {
    fn verb(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct ServiceOperation {
    operation_id: i64,
    #[serde(flatten)]
    outcome: ServiceOutcome,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ServiceOutcome {
    Running,
    Succeeded,
    Failed { error: ResponseError },
    TimedOut,
}

type AccountLocks = StdMutex<HashMap<String, Weak<Mutex<()>>>>;

#[derive(Clone)]
pub(crate) struct Operations {
    pub(crate) mysql_provider: database::Provider,
    pub(crate) fs: FsRoot,
    pub(crate) runner: Arc<dyn CommandRunner>,
    pub(crate) recovery: RecoveryHealth,
    pub(crate) page_cache_nginx: Arc<tokio::sync::OnceCell<()>>,
    pub(crate) metrics: monitoring::Latest,
    pub(crate) acme: Result<Arc<dyn AcmeIssuer>, Arc<AcmeError>>,
    pub(crate) issuance_reservations: Arc<site::ssl::IssuanceReservations>,
    pub(crate) cron_status: Arc<crate::cron::Status>,
    pub(crate) rebuild_sessions: Arc<rebuild::Sessions>,
    pub(crate) database_service: Arc<RwLock<()>>,
    pub(crate) remote_mysql: Arc<Mutex<()>>,
    pub(crate) backup_storage: Arc<Mutex<()>>,
    pub(crate) app_store_lock: Arc<Mutex<()>>,
    #[cfg(test)]
    pub(crate) app_store_test_quota: bool,
    pub(crate) license_refresh: Arc<Mutex<()>>,
    pub(crate) firewall: Arc<Mutex<firewall::Firewall>>,
    pub(crate) submission_ready: Arc<tokio::sync::RwLock<Option<Instant>>>,
    firewall_boot_issue: Option<ServiceRecoveryError>,
    pub(crate) joomla_checksums: Arc<Mutex<appinstall::JoomlaReleaseChecksums>>,
    pub(crate) package_logs: Arc<crate::package_log::PackageLogs>,
    pub(crate) dns_setup_progress: Arc<Mutex<Option<&'static str>>>,
    pub(crate) runtime_install_progress: Arc<Mutex<Option<&'static str>>>,
    pub(crate) runtime_install_lock: Arc<Mutex<()>>,
    pub(crate) runtime_builds: Arc<hosted_runtime::BuildJobs>,
    pub(crate) runtime_inventory: Arc<Mutex<Option<hosted_runtime::CachedInventory>>>,
    pub(crate) guard: Arc<guard::Scanner>,
    pub(crate) guard_slots: Arc<tokio::sync::Semaphore>,
    pub(crate) resource_usage_admission: Arc<crate::resource_usage::ReportAdmission>,
    service_operations: Arc<Mutex<HashMap<String, ServiceOperation>>>,
    pub(crate) disk_usage: Arc<crate::files::usage::Cache>,
    pub(crate) guard_alert_slot: Arc<tokio::sync::Semaphore>,
    account_database_locks: Arc<AccountLocks>,
    account_suspension_locks: Arc<AccountLocks>,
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
    ("app_store.manage", |ops, params, deadline| {
        Box::pin(crate::app_store::dispatch(ops, params, deadline))
    }),
    ("waf.status", |ops, params, deadline| {
        Box::pin(crate::modsecurity::status(ops, params, deadline))
    }),
    ("waf.enable", |ops, params, deadline| {
        Box::pin(crate::modsecurity::enable(ops, params, deadline))
    }),
    ("site.waf", |ops, params, deadline| {
        Box::pin(site::waf::inspect(ops, params, deadline, false, |key| {
            std::env::var(key)
        }))
    }),
    ("site.waf_audit", |ops, params, deadline| {
        Box::pin(site::waf::inspect(ops, params, deadline, true, |key| {
            std::env::var(key)
        }))
    }),
    ("site.set_waf", |ops, params, deadline| {
        Box::pin(site::waf::set(ops, params, deadline, |key| {
            std::env::var(key)
        }))
    }),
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
    ("traffic.report", |ops, params, deadline| {
        Box::pin(crate::traffic::report(ops, params, deadline))
    }),
    ("site.error_logs", |ops, params, deadline| {
        Box::pin(site::error_logs::read(ops, params, deadline, |key| {
            std::env::var(key)
        }))
    }),
    ("account.disk_usage", |ops, params, deadline| {
        Box::pin(crate::files::usage::measure(ops, params, deadline))
    }),
    ("system.login_events", |ops, params, deadline| {
        Box::pin(crate::login_events::read(ops, params, deadline))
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
    ("service.list", |ops, params, deadline| {
        Box::pin(ops.service_list(params, deadline))
    }),
    ("service.validate", |ops, params, _| {
        Box::pin(async move {
            validate::service_control_params(params, &ops.fs.system_path(PHP_ROOT))?;
            Ok(json!({}))
        })
    }),
    ("service.operation", |ops, params, _| {
        Box::pin(ops.service_operation(params))
    }),
    ("service.start", |ops, params, _| {
        Box::pin(ops.service_control(ServiceAction::Start, params))
    }),
    ("service.stop", |ops, params, _| {
        Box::pin(ops.service_control(ServiceAction::Stop, params))
    }),
    ("service.restart", |ops, params, _| {
        Box::pin(ops.service_control(ServiceAction::Restart, params))
    }),
    ("account.resource_usage", |ops, params, deadline| {
        Box::pin(crate::resource_usage::report(ops, params, deadline))
    }),
    ("update.check", |ops, params, deadline| {
        Box::pin(ops.update_check(params, deadline))
    }),
    ("update.apply", |ops, params, deadline| {
        Box::pin(ops.update_apply(params, deadline))
    }),
    ("license.replace_key", |ops, params, deadline| {
        Box::pin(license::replace_key(ops, params, deadline))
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
    ("ftp.manage", |ops, params, deadline| {
        Box::pin(crate::ftp::dispatch(ops, params, deadline, false))
    }),
    ("webmail.status", |ops, params, deadline| {
        Box::pin(crate::webmail::status(ops, params, deadline))
    }),
    ("webmail.configure", |ops, params, deadline| {
        Box::pin(crate::webmail::configure(ops, params, deadline))
    }),
    ("ftp.configure", |ops, params, deadline| {
        Box::pin(crate::ftp::dispatch(ops, params, deadline, true))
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
    ("appinstall.retained_list", |ops, params, deadline| {
        Box::pin(appinstall::retained(ops, params, deadline, false))
    }),
    ("appinstall.retained_delete", |ops, params, deadline| {
        Box::pin(appinstall::retained(ops, params, deadline, true))
    }),
    ("appinstall.login", |ops, params, deadline| {
        Box::pin(appinstall::login(ops, params, deadline, |name| {
            std::env::var(name)
        }))
    }),
    ("wordpress.inspect", |ops, params, deadline| {
        Box::pin(appinstall::wordpress::manager::inspect(
            ops,
            params,
            deadline,
            |name| std::env::var(name),
        ))
    }),
    ("wordpress.status", |ops, params, _| {
        Box::pin(async move {
            appinstall::wordpress::manager::status(ops, params, |name| std::env::var(name))
        })
    }),
    ("wordpress.manage", |ops, params, deadline| {
        Box::pin(appinstall::wordpress::manager::manage(
            ops,
            params,
            deadline,
            |name| std::env::var(name),
        ))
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
    ("ssh.status", |ops, params, deadline| {
        Box::pin(ssh::component::status(ops, params, deadline))
    }),
    ("ssh.enable", |ops, params, deadline| {
        Box::pin(ssh::component::enable(ops, params, deadline))
    }),
    ("php.list", |ops, params, deadline| {
        Box::pin(php_versions::list(ops, params, deadline))
    }),
    ("package.output", |ops, params, _| {
        Box::pin(async move {
            let id = validate::package_log_params(params)?;
            Ok(ops.package_logs.snapshot(id))
        })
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
    ("backup.cpanel_inspect", |ops, params, deadline| {
        Box::pin(backup::cpanel::inspect(ops, params, deadline))
    }),
    ("backup.cpanel_certificate", |ops, params, deadline| {
        Box::pin(backup::cpanel::import_certificate(ops, params, deadline))
    }),
    ("backup.cpanel_mail_hashes", |ops, params, deadline| {
        Box::pin(backup::cpanel::mail_hashes(ops, params, deadline))
    }),
    ("backup.cpanel_mail_apply", |ops, params, deadline| {
        Box::pin(crate::mail::apply_cpanel(ops, params, deadline))
    }),
    ("backup.cpanel_access", |ops, params, deadline| {
        Box::pin(backup::cpanel::site_access(ops, params, deadline))
    }),
    ("backup.cpanel_files", |ops, params, deadline| {
        Box::pin(backup::cpanel::import_files(ops, params, deadline))
    }),
    ("backup.cpanel_database", |ops, params, deadline| {
        Box::pin(backup::cpanel::import_database(ops, params, deadline))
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
    ("account.sync_quota", |ops, params, deadline| {
        Box::pin(crate::account_quota::dispatch(ops, params, deadline))
    }),
    ("account.sync_quota_batch", |ops, params, deadline| {
        Box::pin(crate::account_quota::dispatch_batch(ops, params, deadline))
    }),
    ("account.finalize_bandwidth", |ops, params, deadline| {
        Box::pin(crate::account_quota::finalize_bandwidth(
            ops, params, deadline,
        ))
    }),
    ("account.status", |ops, params, deadline| {
        Box::pin(account::status(ops, params, deadline))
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
    ("guard.upload_pending", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::UploadPending,
            params,
            deadline,
        ))
    }),
    ("guard.upload_scan", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::UploadScan,
            params,
            deadline,
        ))
    }),
    ("guard.upload_alert_pending", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::UploadAlertPending,
            params,
            deadline,
        ))
    }),
    ("guard.audit", |ops, params, deadline| {
        Box::pin(guard::dispatch(
            ops,
            validate::GuardAction::Audit,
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
    ("site.copy", |ops, params, deadline| {
        Box::pin(appinstall::site_copy::dispatch(ops, params, deadline))
    }),
    ("site.copy_status", |ops, params, deadline| {
        Box::pin(appinstall::site_copy::status(ops, params, deadline))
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
    ("site.image_settings", |ops, params, deadline| {
        Box::pin(site::images::dispatch(
            ops,
            params,
            site::images::Action::Status,
            deadline,
        ))
    }),
    ("site.optimize_images", |ops, params, deadline| {
        Box::pin(site::images::dispatch(
            ops,
            params,
            site::images::Action::Optimize,
            deadline,
        ))
    }),
    ("site.configure_webp", |ops, params, deadline| {
        Box::pin(site::images::dispatch(
            ops,
            params,
            site::images::Action::Webp,
            deadline,
        ))
    }),
    ("site.configure_page_cache", |ops, params, deadline| {
        Box::pin(site::page_cache::dispatch(ops, params, false, deadline))
    }),
    ("site.purge_page_cache", |ops, params, deadline| {
        Box::pin(site::page_cache::dispatch(ops, params, true, deadline))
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
    ("mail.dkim", |ops, params, deadline| {
        Box::pin(mail::dkim::dispatch(ops, params, deadline))
    }),
    ("mail.configure_spam", |ops, params, deadline| {
        Box::pin(mail::configure_spam(ops, params, deadline))
    }),
    ("mail.spam_status", |ops, params, deadline| {
        Box::pin(mail::spam_status(ops, params, deadline))
    }),
    ("mail.usage", |ops, params, deadline| {
        Box::pin(mail::usage(ops, params, deadline, |key| std::env::var(key)))
    }),
    ("mail.tracking", |ops, params, deadline| {
        Box::pin(mail::tracking::read(ops, params, deadline))
    }),
    ("mail.relay", |ops, params, deadline| {
        Box::pin(mail::relay::dispatch(ops, params, deadline))
    }),
    ("mail.submission", |ops, params, _| {
        Box::pin(async move {
            validate::system_info_params(params)?;
            let host = ops
                .submission_ready
                .read()
                .await
                .filter(|last| last.elapsed() < Duration::from_secs(30))
                .and_then(|_| mail::submission_health(&ops.fs).ok().flatten());
            Ok(json!({"host": host}))
        })
    }),
    ("mail.queue", |ops, params, deadline| {
        Box::pin(mail::queue::dispatch(ops, params, deadline))
    }),
    ("site.inspect", |ops, params, deadline| {
        Box::pin(site::dispatch(ops, site::Action::Inspect, params, deadline))
    }),
    ("files.drain", |ops, params, deadline| {
        Box::pin(crate::files::drain(ops, params, deadline))
    }),
    ("site.webdav", |ops, params, deadline| {
        Box::pin(site::dispatch(ops, site::Action::Webdav, params, deadline))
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
    ("dns.enable", |ops, params, deadline| {
        Box::pin(crate::php_versions::dns_package::enable(
            ops, params, deadline,
        ))
    }),
    ("dns.disable", |ops, params, deadline| {
        Box::pin(crate::php_versions::dns_package::disable(
            ops, params, deadline,
        ))
    }),
    ("dns.status", |ops, params, deadline| {
        Box::pin(crate::php_versions::dns_package::status(
            ops, params, deadline,
        ))
    }),
    ("dns.setup_progress", |ops, params, _| {
        Box::pin(async move {
            lpanel_proto::validate::dns::component_empty_params(params)?;
            Ok(json!({"phase": *ops.dns_setup_progress.lock().await}))
        })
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
    ("dns.export", |ops, params, deadline| {
        Box::pin(dns::replica::export(ops, params, deadline))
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
    ("db.remote_status", |ops, params, deadline| {
        Box::pin(database::remote::dispatch(
            ops,
            database::remote::Action::Status,
            params,
            deadline,
        ))
    }),
    ("db.remote_enable", |ops, params, deadline| {
        Box::pin(database::remote::dispatch(
            ops,
            database::remote::Action::Enable,
            params,
            deadline,
        ))
    }),
    ("db.remote_get", |ops, params, deadline| {
        Box::pin(database::remote::dispatch(
            ops,
            database::remote::Action::Get,
            params,
            deadline,
        ))
    }),
    ("db.remote_set", |ops, params, deadline| {
        Box::pin(database::remote::dispatch(
            ops,
            database::remote::Action::Set,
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
            submission_ready: Arc::default(),
            firewall_boot_issue: firewall::boot_restore_issue(&fs),
            mysql_provider: database::Provider::configured(),
            fs,
            runner,
            recovery,
            page_cache_nginx: Arc::default(),
            metrics: Arc::default(),
            acme,
            issuance_reservations: Arc::default(),
            cron_status: Arc::default(),
            rebuild_sessions: Arc::default(),
            database_service: Arc::default(),
            app_store_lock: Arc::new(Mutex::new(())),
            #[cfg(test)]
            app_store_test_quota: false,
            remote_mysql: Arc::default(),
            backup_storage: Arc::default(),
            license_refresh: Arc::default(),
            firewall: Arc::default(),
            joomla_checksums: Arc::default(),
            package_logs: Arc::default(),
            dns_setup_progress: Arc::default(),
            runtime_install_progress: Arc::default(),
            runtime_install_lock: Arc::default(),
            runtime_builds: Arc::default(),
            runtime_inventory: Arc::default(),
            guard: Arc::default(),
            guard_slots: Arc::new(tokio::sync::Semaphore::new(8)),
            resource_usage_admission: Arc::default(),
            service_operations: Arc::default(),
            disk_usage: Arc::default(),
            guard_alert_slot: Arc::new(tokio::sync::Semaphore::new(1)),
            account_database_locks: Arc::default(),
            account_suspension_locks: Arc::default(),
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

    pub(crate) async fn lock_account_suspension(
        &self,
        user: &str,
        deadline: Instant,
    ) -> Result<OwnedMutexGuard<()>, ResponseError> {
        let lock = Self::account_lock(&self.account_suspension_locks, user, "suspension")?;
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
        Self::account_lock(&self.account_database_locks, user, "database")
    }

    fn account_lock(
        locks: &AccountLocks,
        user: &str,
        kind: &str,
    ) -> Result<Arc<Mutex<()>>, ResponseError> {
        let mut locks = locks.lock().map_err(|_| {
            ResponseError::new(ErrorCode::Internal, format!("{kind} locks unavailable"))
        })?;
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
        let (mut info, admission, submission, waf_issues, hosted_logs) = timeout_at(
            deadline,
            spawn_blocking(move || {
                let mut info = system_info::collect(&fs);
                if mail::hosting_enabled() {
                    info["mail_storage"] = mail::storage_health(&fs);
                }
                (
                    info,
                    mail::admission_configuration(&fs),
                    mail::submission_health(&fs),
                    crate::modsecurity::health(&fs),
                    fs.hosted_log_directory(),
                )
            }),
        )
        .await
        .map_err(|_| timed_out())?
        .map_err(|error| ResponseError::new(ErrorCode::Internal, error.to_string()))?;
        let mut errors = self.recovery.report().await.service_errors;
        errors.extend(self.firewall_boot_issue.clone());
        errors.extend(firewall::ftps_firewall_issue(&self.fs));
        errors.extend(ssh::component::health(&self.fs));
        errors.extend(waf_issues);
        if let Err(error) = hosted_logs
            && error.kind() != io::ErrorKind::NotFound
        {
            errors.push(ServiceRecoveryError {
                service: "Hosted nginx logs".into(),
                message: format!("Account quota and site traffic collection cannot open the log directory: {error}"),
            });
        }
        let admission_issue = match admission {
            Ok(Some(generation)) => crate::config_txn::verify_admission_socket(
                &self.fs, &generation, deadline,
            )
            .await
            .err()
            .map(|_| "Mail admission is enabled but its Postfix socket is not answering. Mail may be deferred."),
            Ok(None) => None,
            Err(_) => Some("Could not read the managed Postfix configuration for mail admission."),
        };
        if let Some(message) = admission_issue {
            errors.push(ServiceRecoveryError {
                service: "Mail admission".into(),
                message: message.into(),
            });
        }
        let submission_issue = match submission {
            Ok(Some(_)) => {
                mail::submission::verify_published(&self.fs, self.runner.as_ref(), None, deadline)
                    .await
                    .err()
                    .map(|_| {
                        "The TLS submission listeners or local SMTP policy are unavailable.".into()
                    })
            }
            Ok(None) => None,
            Err(error) => {
                if !mail::submission_configured(&self.fs).unwrap_or(false)
                    && let Ok(listeners) =
                        mail::submission::listeners(self.runner.as_ref(), deadline).await
                    && let Some(port) = listeners.foreign()
                {
                    Some(format!(
                        "SMTP submission could not be published because {port} belongs to another process."
                    ))
                } else {
                    Some(error.message)
                }
            }
        };
        if let Some(message) = submission_issue {
            errors.push(ServiceRecoveryError {
                service: "SMTP submission".into(),
                message,
            });
        }
        let status = if errors.is_empty() { "ok" } else { "degraded" };
        info["health"] = json!({"status": status, "recovery_errors": errors});
        if let Ok(config) = mail::relay::config(&self.fs)
            && let Ok(relay) = mail::relay::parse_config(&config, false)
        {
            info["unmanaged_relayhost"] = json!(relay.unmanaged_relayhost);
        }
        Ok(info)
    }

    async fn service_status(
        &self,
        params: &Map<String, Value>,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        let service = validate::service_params(params, &self.fs.system_path(PHP_ROOT))?;
        let status = self.status_for_service(service, deadline).await?;
        Ok(json!({"service": service, "status": status}))
    }

    async fn service_list(
        &self,
        params: &Map<String, Value>,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        validate::service_list_params(params)?;
        let versions = validate::installed_php_versions(&self.fs.system_path(PHP_ROOT))
            .map_err(|error| command_error("list PHP-FPM versions", error))?;
        let services = validate::MANAGED_SERVICES
            .iter()
            .map(|(name, critical)| ((*name).to_owned(), *critical))
            .chain(
                versions
                    .into_iter()
                    .map(|version| (format!("php{version}-fpm"), true)),
            );
        let mut result = Vec::new();
        for (service, critical) in services {
            let budget = deadline.min(Instant::now() + Duration::from_secs(2));
            let status = match self.status_for_service(&service, budget).await {
                Ok(status) => Some(status),
                Err(error) if matches!(error.code, ErrorCode::NotFound) => continue,
                Err(_) => None,
            };
            result.push(json!({"service": service, "status": status, "critical": critical}));
        }
        Ok(json!({"services": result}))
    }

    async fn status_for_service(
        &self,
        service: &str,
        deadline: Instant,
    ) -> Result<String, ResponseError> {
        if service == "postfix" {
            // Debian's umbrella unit can be active even when the daemon fails.
            match self.read_unit_status(POSTFIX_INSTANCE, deadline).await {
                Err(error) if matches!(error.code, ErrorCode::NotFound) => {}
                result => return result,
            }
        }
        let unit = service_unit(service, self.mysql_provider);
        let mut status = self.read_unit_status(&unit, deadline).await?;
        if let Some(version) = unit
            .strip_prefix("php")
            .and_then(|unit| unit.strip_suffix("-fpm.service"))
        {
            for dedicated in site::account_php::version_units(&self.fs, version)? {
                let other = match self.read_unit_status(&dedicated, deadline).await {
                    Ok(status) => status,
                    Err(error) if matches!(error.code, ErrorCode::NotFound) => "failed".to_owned(),
                    Err(error) => return Err(error),
                };
                if status != other {
                    status = "failed".to_owned();
                }
            }
        }
        Ok(status)
    }

    async fn read_unit_status(
        &self,
        unit: &str,
        deadline: Instant,
    ) -> Result<String, ResponseError> {
        let output = self
            .run(
                SYSTEMCTL,
                [
                    "show",
                    "--property=LoadState",
                    "--property=ActiveState",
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
            return Ok(status.to_owned());
        }
        Err(command_failed("systemctl show", &output))
    }

    async fn service_control(
        &self,
        action: ServiceAction,
        params: &Map<String, Value>,
    ) -> Result<Value, ResponseError> {
        let (service, operation_id) =
            validate::service_job_params(params, &self.fs.system_path(PHP_ROOT))?;
        let mut operations = self.service_operations.lock().await;
        if let Some(operation) = operations.get(service)
            && matches!(operation.outcome, ServiceOutcome::Running)
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                format!("Service operation {} is running", operation.operation_id),
            ));
        }
        // Reserve this service until its worker records an outcome.
        let operation = ServiceOperation {
            operation_id,
            outcome: ServiceOutcome::Running,
        };
        let reply = json!(operation);
        operations.insert(service.to_owned(), operation);
        let service = service.to_owned();
        let ops = self.clone();
        let deadline = Instant::now() + SERVICE_CONTROL_TIMEOUT;
        tokio::spawn(async move {
            let outcome = match timeout_at(
                deadline,
                ops.control_service_unit(&service, action, deadline),
            )
            .await
            {
                Ok(Ok(())) => ServiceOutcome::Succeeded,
                Ok(Err(error)) => ServiceOutcome::Failed { error },
                Err(_) => ServiceOutcome::TimedOut,
            };
            if let Some(operation) = ops.service_operations.lock().await.get_mut(&service) {
                operation.outcome = outcome;
            }
        });
        Ok(reply)
    }

    async fn service_operation(&self, params: &Map<String, Value>) -> Result<Value, ResponseError> {
        let (service, operation_id) = validate::service_operation_params(params)?;
        let operations = self.service_operations.lock().await;
        operations
            .get(service)
            .filter(|operation| operation.operation_id == operation_id)
            .map(|operation| json!(operation))
            .ok_or_else(|| ResponseError::new(ErrorCode::NotFound, "service operation not found"))
    }

    async fn control_service_unit(
        &self,
        service: &str,
        action: ServiceAction,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        // MariaDB mutations share this service's lock. Waiting consumes only
        // the operation's own deadline.
        let _database_lock = if service == "mariadb" {
            Some(self.database_service.write().await)
        } else {
            None
        };
        let unit = service_unit(service, self.mysql_provider);
        let prepare_by = deadline.min(Instant::now() + JOB_PROBE_TIMEOUT);
        if !matches!(action, ServiceAction::Start) {
            verify_php_stop_policy(self.runner.as_ref(), &unit, prepare_by)
                .await
                .map_err(|error| match error {
                    ConfigError::PhpStopPolicy(_) => {
                        ResponseError::new(ErrorCode::Conflict, error.to_string())
                    }
                    _ => account::config_error(error),
                })?;
        }
        let stop_clamav = unit == CLAMAV_UNIT && matches!(action, ServiceAction::Stop);
        let mut args = vec!["--no-block", "--job-mode=fail", action.verb(), "--"];
        if stop_clamav && clamav_socket_installed(self.runner.as_ref(), prepare_by).await? {
            args.push(CLAMAV_SOCKET);
        }

        // Serialize submission against configuration writes, then let other
        // transactions proceed while systemd settles the job.
        let config_lock = timeout_at(prepare_by, self.fs.lock_local_configuration())
            .await
            .map_err(|_| timed_out())?;
        self.recovery
            .finish_startup_recovery(&self.fs, self.runner.as_ref())
            .await
            .map_err(|error| ResponseError::new(ErrorCode::Conflict, error.to_string()))?;
        let fs = self.fs.clone();
        let inspection_lock = spawn_blocking(move || fs.lock_configuration_for_read())
            .await
            .map_err(io::Error::other)
            .and_then(|result| result)
            .map_err(|error| match error.kind() {
                io::ErrorKind::WouldBlock => ResponseError::new(
                    ErrorCode::Conflict,
                    "a configuration transaction or recovery is pending",
                ),
                _ => command_error("check configuration state", error),
            })?;

        let version = unit
            .strip_prefix("php")
            .and_then(|unit| unit.strip_suffix("-fpm.service"))
            .map(str::to_owned);
        let mut units = vec![unit];
        if let Some(version) = &version {
            units.extend(site::account_php::version_units(&self.fs, version)?);
            if matches!(action, ServiceAction::Stop) {
                let marker = site::account_php::stop_marker(version);
                self.fs
                    .durable_private_directory(Path::new("/var/lib/lpanel-agent"))
                    .and_then(|_| {
                        self.fs
                            .write_atomic(&marker, b"stopped\n", 0o600, site::agent_owner())
                    })
                    .map_err(|error| command_error("record PHP-FPM stop", error))?;
            }
        }
        args.extend(units.iter().map(String::as_str));
        let submitted = self.run(SYSTEMCTL, args, prepare_by).await?;
        if !submitted.status.success() {
            return Err(command_failed(
                &format!("systemctl {}", action.verb()),
                &submitted,
            ));
        }
        if let Some(version) = &version
            && matches!(action, ServiceAction::Start | ServiceAction::Restart)
        {
            self.fs
                .remove_file(&site::account_php::stop_marker(version))
                .or_else(|error| {
                    if error.kind() == io::ErrorKind::NotFound {
                        Ok(())
                    } else {
                        Err(error)
                    }
                })
                .map_err(|error| command_error("clear PHP-FPM stop state", error))?;
        }
        drop(inspection_lock);
        drop(config_lock);
        let mut failures = Vec::new();
        for unit in &units {
            match service_reached_state(self.runner.as_ref(), unit, action, stop_clamav, deadline)
                .await
            {
                Some(true) => (),
                Some(false) if stop_clamav => {
                    failures.push("ClamAV and its activation socket did not both stop".to_owned())
                }
                Some(false) => failures.push(format!(
                    "{unit} did not reach the requested state after {}",
                    action.verb()
                )),
                None => failures.push(format!("could not verify the state of {unit}")),
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(ResponseError::new(
                ErrorCode::CommandFailed,
                failures.join(", "),
            ))
        }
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

async fn clamav_socket_installed(
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    // Check existence separately so stop can cancel a socket activation in progress.
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timed_out());
    }
    let command = Command::new(SYSTEMCTL, remaining.min(JOB_PROBE_TIMEOUT)).args([
        "show",
        "--property=LoadState",
        "--",
        CLAMAV_SOCKET,
    ]);
    let output = timeout_at(deadline, runner.run(&command))
        .await
        .map_err(|_| timed_out())?
        .map_err(|error| command_error("inspect ClamAV activation socket", error))?;
    match output.stdout.as_slice() {
        b"LoadState=not-found\n" if output.status.code().is_some() => Ok(false),
        b"LoadState=loaded\n" | b"LoadState=masked\n" if output.status.success() => Ok(true),
        _ => Err(command_failed("inspect ClamAV activation socket", &output)),
    }
}

async fn service_reached_state(
    runner: &dyn CommandRunner,
    unit: &str,
    action: ServiceAction,
    stop_clamav: bool,
    deadline: Instant,
) -> Option<bool> {
    let status = verify_control_unit(runner, unit, action, deadline).await?;
    let related_unit = if status.postfix_wrapper {
        // Older packages use a oneshot wrapper. Its job can succeed even if
        // the default instance fails, or before the instance finishes stopping.
        POSTFIX_INSTANCE
    } else if stop_clamav {
        CLAMAV_SOCKET
    } else {
        return Some(status.reached);
    };
    let related = verify_control_unit(runner, related_unit, action, deadline).await?;
    Some(status.reached && related.reached)
}

struct ControlUnitStatus {
    reached: bool,
    postfix_wrapper: bool,
}

async fn verify_control_unit(
    runner: &dyn CommandRunner,
    unit: &str,
    action: ServiceAction,
    deadline: Instant,
) -> Option<ControlUnitStatus> {
    loop {
        let command = Command::new(
            SYSTEMCTL,
            deadline
                .saturating_duration_since(Instant::now())
                .min(JOB_PROBE_TIMEOUT),
        )
        .args([
            "show",
            "--all",
            "--property=LoadState",
            "--property=Type",
            "--property=ActiveState",
            "--property=SubState",
            "--property=Job",
            "--",
            unit,
        ]);
        let output = runner.run(&command).await.ok()?;
        let properties = std::str::from_utf8(&output.stdout).ok()?;
        let property = |key| properties.lines().find_map(|line| line.strip_prefix(key));
        let state = property("ActiveState=")?;
        let job = property("Job=")?;
        let load = property("LoadState=").filter(|load| !load.is_empty())?;
        let stop_socket = unit == CLAMAV_SOCKET && matches!(action, ServiceAction::Stop);
        if load == "not-found"
            && state == "inactive"
            && job.is_empty()
            && output.status.code().is_some()
        {
            return Some(ControlUnitStatus {
                reached: stop_socket,
                postfix_wrapper: false,
            });
        }
        if !output.status.success() {
            return None;
        }
        if systemd_job_pending(job, state) {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        }
        if !matches!(state, "active" | "inactive" | "failed") {
            return None;
        }
        let substate = property("SubState=").filter(|substate| !substate.is_empty())?;
        let postfix_wrapper =
            unit == POSTFIX_UNIT && property("Type=").filter(|kind| !kind.is_empty())? == "oneshot";
        let reached = match action {
            ServiceAction::Stop => state == "inactive" && substate == "dead",
            _ if postfix_wrapper => state == "active" && substate == "exited",
            _ => state == "active" && substate == "running",
        };
        return Some(ControlUnitStatus {
            reached: reached && (load == "loaded" || stop_socket && load == "masked"),
            postfix_wrapper,
        });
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
