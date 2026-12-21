use std::{
    fs::File,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::unistd::{getegid, geteuid};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::{task::spawn_blocking, time::Instant};

use crate::{
    command::Command,
    config_txn::{ConfigError, ConfigGuard, ConfigTxn},
    database as mariadb,
    fs_root::{FsRoot, Owner},
    operations::{Operations, command_error, command_failed, timed_out},
    site::{self, ssl, stage_suspension},
    system_info::PHP_ROOT,
    templates::{POOL_MARKER, SITES_DIR, pool_path, vhost_owned_by},
};

mod database;
mod deletion;
mod identity;
mod login;
pub(crate) mod quota;
mod rebuild;
#[cfg(test)]
mod tests;

pub(crate) use deletion::{AccountDeletion, drain_workers};
pub(crate) use login::{ExpiryWrite, LoginExpiry};
pub(crate) use rebuild::verify_rebuild_accounts;

// The installed Account portal worker uses this stable host UID for SMTP.
pub(crate) const ACCOUNT_PORTAL_WORKER_UID: u32 = 10001;

pub(crate) fn account_portal_installed(fs: &FsRoot) -> bool {
    fs.trusted_directory(Path::new("/etc/lpanel-account"))
        .is_ok()
}

pub(crate) fn account_portal_worker_has_subuid_conflict(fs: &FsRoot) -> io::Result<bool> {
    Ok(database::subordinate_ranges(fs, "/etc/subuid")?
        .iter()
        .any(|range| range.contains(&ACCOUNT_PORTAL_WORKER_UID)))
}

const STATE_DIR: &str = "/var/lib/lpanel-agent/accounts";
const NOLOGIN: &str = "/usr/sbin/nologin";
const ACCOUNT_COMMENT: &str = "Lpanel hosting account";
const CONFIG_TIMEOUT: Duration = Duration::from_secs(10);
const MIN_REVOCATION_TIME: Duration = Duration::from_secs(10);
const HOME_CLEANUP_BATCH: usize = 4096;
pub(crate) type SetQuota = fn(&File, u32, u64, Option<u64>) -> io::Result<bool>;

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Create,
    Suspend,
    Unsuspend,
    Delete,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    disk_mb: Option<u32>,
    state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_owner: Option<Owner>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    database_cleanup_lock: Option<String>,
    #[serde(default, skip_serializing_if = "mariadb::CleanupProgress::is_pending")]
    database_cleanup_progress: mariadb::CleanupProgress,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedExpiry {
    day: Option<i64>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum State {
    Creating,
    Ready {
        owner: Owner,
        suspended: bool,
        quota_enforced: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pre_suspend_expiry: Option<SavedExpiry>,
    },
    Deleting {
        owner: Owner,
        quota_enforced: bool,
        #[serde(default)]
        provisioning_home: bool,
        #[serde(default)]
        cleanup_pending: bool,
    },
}

pub(crate) async fn dispatch(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let set_quota: SetQuota = quota::set_limits;
    #[cfg(test)]
    let set_quota = ops.account_quota.unwrap_or(set_quota);
    dispatch_with_quota(ops, action, params, deadline, set_quota).await
}

async fn dispatch_with_quota(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
    set_quota: SetQuota,
) -> Result<Value, ResponseError> {
    let passwd = ops.fs.system_path("/etc/passwd");
    let (user, create, force) = match action {
        Action::Create => {
            let create = validate::account_create_params(params, &passwd)?;
            if ops.mysql_provider == mariadb::Provider::Percona {
                validate::percona_account_name(create.user)?;
            }
            (
                create.user,
                Some((create.disk_mb, create.inode_limit, create.resource_limits)),
                false,
            )
        }
        Action::Suspend | Action::Unsuspend => (
            validate::account_state_params(params, &passwd)?,
            None,
            false,
        ),
        Action::Delete => {
            let (user, force) = validate::account_delete_params(params, &passwd)?;
            (user, None, force)
        }
    };
    let suspension = if matches!(action, Action::Suspend | Action::Unsuspend) {
        Some(ops.lock_account_suspension(user, deadline).await?)
    } else {
        None
    };
    let user = user.to_owned();
    let ops = ops.clone();
    // Finish an in-flight command and any compensation even if the connection closes.
    tokio::spawn(async move {
        let _suspension = suspension;
        let path = Path::new(STATE_DIR).join(format!("{user}.json"));
        // Revocation progress is written only after config deletion commits.
        // A staged record without progress still needs config recovery.
        if matches!(action, Action::Create)
            && read_account(&ops.fs, &path)?
                .is_some_and(|record| !record.database_cleanup_progress.is_pending())
        {
            return Err(conflict("account deletion is pending"));
        }
        let _schedules = match action {
            Action::Suspend | Action::Delete => {
                Some(crate::appinstall::lock_schedule_account(&ops, &user, None, deadline).await?)
            }
            Action::Unsuspend => Some(
                crate::appinstall::lock_schedule_account_for_resume(&ops, &user, deadline).await?,
            ),
            Action::Create => None,
        };
        // Take the account lock first so a database wait cannot hold the
        // configuration guard. It also serializes login unlock with deletion.
        let _database = ops.lock_account_database(&user, deadline).await?;
        if matches!(action, Action::Unsuspend) {
            mariadb::remote::settle_suspension(&ops, &user, deadline).await?;
        }
        if matches!(action, Action::Delete) {
            let cleanup_lock = {
                // Settle Unix deletion first. A resumed deletion must reach local
                // SQL revocation even if another account's remote journal is pending.
                let guard =
                    ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
                        .await
                        .map_err(config_error)?;
                let mut account = require_account(read_account(&ops.fs, &path)?)?;
                if account.database_cleanup_lock.is_some()
                    || matches!(
                        account.state,
                        State::Deleting {
                            cleanup_pending: true,
                            ..
                        }
                    )
                {
                    Some(
                        AccountOperation {
                            ops: &ops,
                            user: &user,
                            path: &path,
                            guard: &guard,
                            deadline,
                            set_quota,
                        }
                        .prepare_database_cleanup(&mut account)?,
                    )
                } else {
                    None
                }
            };
            if let Some(lock) = cleanup_lock {
                return finish_deletion(&ops, &user, &path, &lock, deadline).await;
            }
            let lock = mariadb::remote::with_removal(
                &ops,
                &user,
                mariadb::remote::Removal::AccountDelete,
                deadline,
                async |removal| {
                    let guard =
                        ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
                            .await
                            .map_err(config_error)?;
                    let account = require_account(read_account(&ops.fs, &path)?)?;
                    AccountOperation {
                        ops: &ops,
                        user: &user,
                        path: &path,
                        guard: &guard,
                        deadline,
                        set_quota,
                    }
                    .prepare_delete(account, force, removal)
                    .await
                },
            )
            .await?;
            return finish_deletion(&ops, &user, &path, &lock, deadline).await;
        }
        let run = async |removal| {
            let mut guard =
                ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                    .map_err(config_error)?;
            ops.fs
                .private_directory(Path::new(STATE_DIR))
                .map_err(fs_error)?;
            let mut account = read_account(&ops.fs, &path)?;
            if matches!(action, Action::Create)
                && account.as_ref().is_none_or(|record| {
                    matches!(record.state, State::Creating)
                        && record.database_cleanup_lock.is_none()
                })
            {
                drop(guard);
                mariadb::check_namespace_available(&ops, &user, deadline).await?;
                guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                    .map_err(config_error)?;
                // Config recovery may have updated this record while the
                // guard was released.
                account = read_account(&ops.fs, &path)?;
            }
            let operation = AccountOperation {
                ops: &ops,
                user: &user,
                path: &path,
                guard: &guard,
                deadline,
                set_quota,
            };
            match action {
                Action::Create => {
                    let (disk_mb, inode_limit, limits) = create.ok_or_else(|| {
                        ResponseError::new(
                            ErrorCode::Internal,
                            "missing account creation parameters",
                        )
                    })?;
                    operation
                        .create(account, disk_mb, inode_limit, limits)
                        .await
                }
                Action::Suspend | Action::Unsuspend => {
                    let suspended = matches!(action, Action::Suspend);
                    let result = operation
                        .set_suspended(require_account(account)?, suspended, removal)
                        .await?;
                    drop(guard);
                    if !suspended {
                        // The account commit is independent of tenant service readiness.
                        let ops = ops.clone();
                        let user = user.clone();
                        tokio::spawn(async move {
                            crate::hosted_runtime::restore(&ops, Some(&user)).await
                        });
                    }
                    Ok(result)
                }
                Action::Delete => unreachable!("delete handled before account update"),
            }
        };
        if matches!(action, Action::Suspend) {
            mariadb::remote::with_removal(
                &ops,
                &user,
                mariadb::remote::Removal::Suspension,
                deadline,
                run,
            )
            .await
        } else {
            run(None).await
        }
    })
    .await
    .map_err(|error| fs_error(io::Error::other(error)))?
}

struct AccountOperation<'a> {
    ops: &'a Operations,
    user: &'a str,
    path: &'a Path,
    guard: &'a ConfigGuard,
    deadline: Instant,
    set_quota: SetQuota,
}

impl AccountOperation<'_> {
    async fn create(
        &self,
        account: Option<Account>,
        disk_mb: Option<u32>,
        inode_limit: Option<u32>,
        limits: validate::AccountResourceLimits,
    ) -> Result<Value, ResponseError> {
        let fs = &self.ops.fs;
        let user = self.user;
        let home = format!("/home/{user}");
        let mut entry = passwd_entry(fs, user)?;
        let mut account = if let Some(account) = account {
            if account.database_cleanup_lock.is_some() {
                return Err(conflict("account deletion is pending"));
            }
            if account.disk_mb != disk_mb {
                return Err(conflict("account already has a different disk_mb"));
            }
            match account.state {
                State::Ready {
                    owner,
                    quota_enforced,
                    ..
                } => {
                    verify_owner(owned_entry(entry, &home)?, owner)?;
                    identity::verify(fs, user, owner)?;
                    site::account_php::reconcile(
                        self.ops,
                        self.guard,
                        user,
                        site::account_php::Reconcile::Plan(limits),
                        self.deadline,
                    )
                    .await?;
                    return Ok(created(user, disk_mb, quota_enforced));
                }
                State::Deleting { .. } => return Err(conflict("account deletion is pending")),
                State::Creating => {
                    if crate::account_quota::create_inode_limit(fs, user)? != inode_limit {
                        return Err(conflict("account already has a different inode_limit"));
                    }
                    account
                }
            }
        } else {
            if identity::any_records(fs, user)?
                || fs.path_exists(Path::new(&home)).map_err(fs_error)?
            {
                return Err(conflict("username or account home already exists"));
            }
            crate::guard::forget_account(fs, user).map_err(fs_error)?;
            crate::account_quota::save_create_inode_limit(fs, user, inode_limit)?;
            Account {
                disk_mb,
                state: State::Creating,
                pending_owner: None,
                database_cleanup_lock: None,
                database_cleanup_progress: mariadb::CleanupProgress::Pending,
            }
        };

        if let Some(current) = owned_entry(entry.clone(), &home)? {
            if let Some(expected) = account.pending_owner {
                verify_owner(Some(current), expected)?;
            }
            if local_entry(fs, "/etc/shadow", user)?.is_none()
                || local_entry(fs, "/etc/group", user)?.is_none()
            {
                identity::verify_partial_owner(fs, user, current)?;
                account.pending_owner = Some(current);
                self.write_record(&account)?;
                identity::remove_partial(fs, user, current, self.deadline).await?;
                entry = passwd_entry(fs, user)?;
            } else {
                identity::verify(fs, user, current)?;
            }
        } else if identity::any_records(fs, user)? {
            let owner = account.pending_owner.ok_or_else(|| {
                conflict("partial account has no reserved identity; operator repair required")
            })?;
            identity::verify_partial_owner(fs, user, owner)?;
            identity::remove_partial(fs, user, owner, self.deadline).await?;
            entry = passwd_entry(fs, user)?;
        }
        let web_gid = web_group(fs)?;
        let owner = match owned_entry(entry, &home)? {
            Some(owner) => owner,
            None => {
                let owner = match account.pending_owner {
                    Some(owner) => owner,
                    None => {
                        let owner = identity::allocate(fs, self.deadline)?;
                        account.pending_owner = Some(owner);
                        self.write_record(&account)?;
                        owner
                    }
                };
                identity::check_subordinate_ids(fs, owner)?;
                database::check_removal(fs, user, Some(owner.uid))?;
                let uid = owner.uid.to_string();
                let gid_min = format!("GID_MIN={}", owner.gid);
                let gid_max = format!("GID_MAX={}", owner.gid);
                self.shadow(
                    "/usr/sbin/useradd",
                    [
                        "--uid",
                        &uid,
                        "--key",
                        &gid_min,
                        "--key",
                        &gid_max,
                        "--key",
                        "SUB_UID_COUNT=0",
                        "--key",
                        "SUB_GID_COUNT=0",
                        "--no-create-home",
                        "--user-group",
                        "--home-dir",
                        &home,
                        "--shell",
                        NOLOGIN,
                        "--comment",
                        ACCOUNT_COMMENT,
                        "--",
                        user,
                    ],
                    self.deadline,
                )
                .await?;
                owned_entry(passwd_entry(fs, user)?, &home)?.ok_or_else(|| {
                    ResponseError::new(
                        ErrorCode::Internal,
                        "useradd did not create a local account",
                    )
                })?
            }
        };
        if let Some(expected) = account.pending_owner {
            verify_owner(Some(owner), expected)?;
        }
        identity::verify(fs, user, owner)?;
        identity::check_subordinate_ids(fs, owner)?;
        identity::reserve(fs, owner, self.deadline)?;
        check_deadline(self.deadline)?;
        let fs = fs.clone();
        let user = user.to_owned();
        let deadline = self.deadline;
        let set_quota = self.set_quota;
        #[cfg(test)]
        let (home_owner, web_gid) = self.ops.account_home_ownership.unwrap_or((owner, web_gid));
        #[cfg(not(test))]
        let home_owner = owner;
        let quota_enforced = spawn_blocking(move || {
            check_deadline(deadline)?;
            let home = fs
                .create_account_home(&user, home_owner, web_gid)
                .map_err(fs_error)?;
            check_deadline(deadline)?;
            set_quota(
                &home,
                owner.uid,
                u64::from(disk_mb.unwrap_or(0)) * 1024,
                inode_limit.map(u64::from),
            )
            .map(|enforced| enforced && disk_mb.is_some())
            .map_err(quota_error)
        })
        .await
        .map_err(|error| fs_error(io::Error::other(error)))??;
        account.state = State::Ready {
            owner,
            suspended: false,
            quota_enforced,
            pre_suspend_expiry: None,
        };
        account.pending_owner = None;
        let mut txn = ConfigTxn::new(self.ops.fs.clone());
        crate::account_slice::stage(&self.ops.fs, &mut txn, self.user, limits)?;
        if txn.is_empty() {
            self.write_record(&account)?;
        } else {
            self.stage_record(&mut txn, &account)?;
            self.apply(txn).await?;
        }
        Ok(created(self.user, disk_mb, quota_enforced))
    }

    async fn set_suspended(
        &self,
        mut account: Account,
        suspended: bool,
        removal: Option<mariadb::remote::ParentRemoval>,
    ) -> Result<Value, ResponseError> {
        let State::Ready {
            owner,
            quota_enforced,
            suspended: was_suspended,
            pre_suspend_expiry,
        } = account.state
        else {
            return Err(conflict("account creation or deletion is pending"));
        };
        let fs = &self.ops.fs;
        verify_owner(self.local_owner()?, owner)?;
        let mut txn = ConfigTxn::new(fs.clone());
        let config_changed = stage_suspension(fs, &mut txn, self.user, suspended, self.deadline)?;
        let state_changed = suspended != was_suspended;
        let expiry = if suspended || was_suspended {
            Some(LoginExpiry::transition(
                fs,
                self.user,
                owner,
                suspended,
                pre_suspend_expiry,
            )?)
        } else {
            None
        }
        .filter(|expiry| suspended || state_changed || expiry.needs_write());
        let update_expiry = expiry.is_some();
        if let Some(expiry) = expiry {
            if state_changed {
                account.state = State::Ready {
                    owner,
                    suspended,
                    quota_enforced,
                    pre_suspend_expiry: suspended.then(|| expiry.saved()),
                };
                self.stage_record(&mut txn, &account)?;
            }
            txn.set_login_expiry(expiry);
        }
        let ftp_changed = state_changed && crate::ftp::stage_suspension(fs, &mut txn, self.user)?;
        if suspended {
            crate::ssh::drain(fs, self.ops.runner.as_ref(), self.user, self.deadline).await?;
        }
        let revoke = removal.is_some();
        if let Some(removal) = removal {
            removal.attach(self.ops.clone(), &mut txn, self.deadline);
        }
        if update_expiry || config_changed || ftp_changed || revoke {
            self.apply(txn).await?;
        }
        self.ops.recovery.clear_suspension_error(self.user).await;
        Ok(json!({"user": self.user, "suspended": suspended}))
    }

    async fn prepare_delete(
        &self,
        mut account: Account,
        force: bool,
        removal: Option<mariadb::remote::ParentRemoval>,
    ) -> Result<String, ResponseError> {
        let fs = &self.ops.fs;
        if let State::Deleting {
            cleanup_pending: true,
            ..
        } = account.state
        {
            // The guard has resolved or refused any outstanding rollback.
            return self.prepare_database_cleanup(&mut account);
        }
        // The account lock and config guard have resolved any earlier deletion.
        // A preflight conflict can release the panel's pending flag only while
        // the account is still ready and has no cleanup to resume.
        let ready = matches!(account.state, State::Ready { .. }) && !account.deletion_pending();
        let classify_refusal = |mut error: ResponseError| {
            if ready && matches!(error.code, ErrorCode::Conflict) {
                error.code = ErrorCode::AccountDeleteRefused;
            }
            error
        };
        crate::mail::require_empty(fs, self.user, None).map_err(classify_refusal)?;
        // Refuse even a bind mount on the same device before changing anything.
        fs.check_account_mounts(self.user)
            .map_err(mount_error)
            .map_err(classify_refusal)?;
        let current_owner = self.local_owner().map_err(classify_refusal)?;
        let (owner, quota_enforced, provisioning_home) = match account.state {
            State::Ready {
                owner,
                quota_enforced,
                ..
            } => {
                verify_owner(current_owner, owner).map_err(classify_refusal)?;
                (owner, quota_enforced, false)
            }
            State::Deleting {
                owner,
                quota_enforced,
                provisioning_home,
                ..
            } => (owner, quota_enforced, provisioning_home),
            State::Creating => {
                let owner = account.pending_owner.or(current_owner);
                let Some(owner) = owner else {
                    if identity::any_records(fs, self.user)?
                        || fs
                            .path_exists(Path::new(&format!("/home/{}", self.user)))
                            .map_err(fs_error)?
                    {
                        return Err(conflict(
                            "partial account has no reserved identity; operator repair required",
                        ));
                    }
                    return self.prepare_database_cleanup(&mut account);
                };
                (owner, false, true)
            }
        };
        if current_owner.is_some() {
            verify_owner(current_owner, owner)?;
        }
        identity::verify_partial_owner(fs, self.user, owner).map_err(classify_refusal)?;
        identity::require_local_subids(fs).map_err(classify_refusal)?;
        let home_exists = fs
            .has_account_home(self.user, owner, provisioning_home)
            .map_err(fs_error)?;
        let site_paths = hosted_sites(fs, self.user)?;
        if !force && !site_paths.is_empty() {
            return Err(classify_refusal(conflict("account still has hosted sites")));
        }
        let mut txn = ConfigTxn::new(fs.clone());
        crate::appinstall::stage_account_removal(fs, &mut txn, self.user)?;
        crate::account_slice::stage_removal(fs, &mut txn, self.user)?;
        crate::cron::stage_removal(fs, &mut txn, self.user)?;
        crate::ftp::stage_removal(fs, &mut txn, self.user, None)?;
        let mut dependencies = site_paths.clone();
        crate::site::hosting_tools::stage_account_removal(
            fs,
            &mut txn,
            self.user,
            &mut dependencies,
        )?;
        crate::hosted_runtime::stage_account_removal(fs, &mut txn, self.user, &mut dependencies)?;
        crate::site::account_php::stage_account_removal(fs, &mut txn, self.user)
            .map_err(classify_refusal)?;
        if !site_paths.is_empty() {
            for site in &site_paths {
                txn.stage_removal(site).map_err(fs_error)?;
            }
            ssl::stage_account_removal(
                fs,
                &mut txn,
                &site_paths,
                &mut dependencies,
                self.deadline,
            )?;
        }
        if let Some(reservation) = crate::account_quota::stage_ip_removal(fs, &mut txn, self.user)?
        {
            dependencies.push(reservation);
        }
        if !dependencies.is_empty() {
            prepare_nginx(&mut txn, &dependencies)?;
        }
        remove_pools(fs, self.user, &mut txn).map_err(classify_refusal)?;
        identity::reserve(fs, owner, self.deadline)?;
        account.state = State::Deleting {
            owner,
            quota_enforced,
            provisioning_home,
            cleanup_pending: true,
        };
        let lock = mariadb::new_operation_lock()?;
        account.database_cleanup_lock = Some(lock.clone());
        self.stage_record(&mut txn, &account)?;
        // On supported hosts both login and cron enforce the shadow account
        // expiry through PAM. Partial accounts may never have acquired a login.
        if current_owner.is_some() && local_entry(fs, login::SHADOW, self.user)?.is_some() {
            txn.set_login_expiry(LoginExpiry::transition(fs, self.user, owner, true, None)?);
        }
        txn.set_account_deletion(AccountDeletion::new(
            self.user,
            owner,
            provisioning_home,
            !provisioning_home && home_exists,
        ));
        crate::ssh::drain(fs, self.ops.runner.as_ref(), self.user, self.deadline).await?;
        if let Some(removal) = removal {
            removal.attach(self.ops.clone(), &mut txn, self.deadline);
        }
        self.apply(txn).await?;
        Ok(lock)
    }

    fn prepare_database_cleanup(&self, account: &mut Account) -> Result<String, ResponseError> {
        // The Unix account deletion has committed. Keep its record until the
        // MariaDB cleanup succeeds, so a retry can finish and the name cannot
        // be provisioned again while any drops are in flight.
        let lock = match &account.database_cleanup_lock {
            Some(lock) => lock.clone(),
            None => {
                let lock = mariadb::new_operation_lock()?;
                account.database_cleanup_lock = Some(lock.clone());
                self.write_record(account)?;
                lock
            }
        };
        self.ops
            .fs
            .private_directory(Path::new(STATE_DIR))
            .and_then(|directory| directory.sync_all())
            .map_err(fs_error)?;
        Ok(lock)
    }

    fn local_owner(&self) -> Result<Option<Owner>, ResponseError> {
        owned_entry(
            passwd_entry(&self.ops.fs, self.user)?,
            &format!("/home/{}", self.user),
        )
    }

    async fn shadow(
        &self,
        program: &str,
        args: impl IntoIterator<Item = &str>,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        check_deadline(deadline)?;
        let command = shadow_command(
            &self.ops.fs,
            program,
            args,
            deadline.saturating_duration_since(Instant::now()),
        )
        .map_err(fs_error)?;
        let output = self
            .ops
            .runner
            .run(&command)
            .await
            .map_err(|error| command_error(program, error))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_failed(program, &output))
        }
    }

    async fn apply(&self, txn: ConfigTxn) -> Result<(), ResponseError> {
        txn.apply_locked(
            self.guard,
            self.ops.runner.as_ref(),
            self.deadline,
            &self.ops.recovery,
        )
        .await
        .map_err(config_error)
    }

    fn write_record(&self, record: &Account) -> Result<(), ResponseError> {
        check_deadline(self.deadline)?;
        self.ops
            .fs
            .write_atomic(self.path, &encode(record)?, 0o600, agent_owner())
            .map_err(fs_error)
    }

    fn stage_record(&self, txn: &mut ConfigTxn, record: &Account) -> Result<(), ResponseError> {
        txn.stage(self.path, encode(record)?, 0o600, agent_owner())
            .map_err(fs_error)
    }
}

async fn finish_deletion(
    ops: &Operations,
    user: &str,
    path: &Path,
    lock: &str,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    use mariadb::CleanupProgress;

    // The caller holds the account lock through cleanup and record removal.
    let Some(mut account) = read_account(&ops.fs, path)?
        .filter(|record| record.database_cleanup_lock.as_deref() == Some(lock))
    else {
        return Ok(json!({"user": user, "deleted": true}));
    };
    let write_progress = |account: &mut Account, progress| {
        account.database_cleanup_progress = progress;
        ops.fs
            .write_atomic(path, &encode(account)?, 0o600, agent_owner())
            .map_err(fs_error)
    };
    let account_cleanup = async {
        if matches!(
            account.database_cleanup_progress,
            CleanupProgress::Pending | CleanupProgress::RevokedThrough(_)
        ) {
            let after = match &account.database_cleanup_progress {
                CleanupProgress::RevokedThrough(name) => Some(name.clone()),
                _ => None,
            };
            // A just-committed Unix deletion can use the entire RPC deadline.
            // Give SQL revocation time to run even after the caller times out.
            let revoke_deadline = deadline.max(Instant::now() + MIN_REVOCATION_TIME);
            mariadb::revoke_account_logins(ops, user, lock, after, revoke_deadline, |name| {
                write_progress(&mut account, CleanupProgress::RevokedThrough(name))
            })
            .await?;
            write_progress(&mut account, CleanupProgress::Revoked)?;
        }
        mariadb::remote::remove_account_grants(
            ops,
            user,
            deadline.max(Instant::now() + MIN_REVOCATION_TIME),
        )
        .await?;
        let home = finish_home_cleanup(ops.fs.clone(), user.to_owned(), account.state, deadline);
        let sql = async {
            match account.database_cleanup_progress {
                CleanupProgress::GrantsVerified => return Ok(()),
                CleanupProgress::Complete => {
                    // Older agents could record completion despite residual grants.
                    mariadb::check_namespace_available(ops, user, deadline).await?;
                }
                _ => mariadb::cleanup_account(ops, user, lock, deadline).await?,
            }
            write_progress(&mut account, CleanupProgress::GrantsVerified)
        };
        let (sql, home) = tokio::join!(sql, home);
        sql?;
        home
    };
    let postgres = crate::postgresql::cleanup_account(
        ops,
        user,
        deadline.max(Instant::now() + MIN_REVOCATION_TIME),
    );
    let (account_cleanup, postgres) = tokio::join!(account_cleanup, postgres);
    account_cleanup?;
    postgres?;
    crate::guard::forget_account(&ops.fs, user).map_err(fs_error)?;
    if let State::Deleting { owner, .. } = account.state {
        crate::account_quota::forget(&ops.fs, user, owner.uid).map_err(fs_error)?;
    }
    ops.fs.remove_file(path).map_err(fs_error)?;
    Ok(json!({"user": user, "deleted": true}))
}

async fn finish_home_cleanup(
    fs: FsRoot,
    user: String,
    state: State,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let State::Deleting {
        owner,
        provisioning_home,
        ..
    } = state
    else {
        return Ok(());
    };
    spawn_blocking(move || {
        check_deadline(deadline)?;
        identity::require_local_subids(&fs)?;
        database::check_removal(&fs, &user, Some(owner.uid))?;
        let complete = fs
            .remove_quarantined_home(
                &user,
                owner,
                provisioning_home,
                deadline,
                HOME_CLEANUP_BATCH,
            )
            .map_err(mount_error)?;
        if !complete {
            return Err(conflict(
                "account deleted; retry account.delete to finish home cleanup",
            ));
        }
        Ok(())
    })
    .await
    .map_err(|error| fs_error(io::Error::other(error)))?
}

impl Account {
    fn deletion_pending(&self) -> bool {
        self.database_cleanup_lock.is_some() || matches!(self.state, State::Deleting { .. })
    }
}

fn read_account(fs: &FsRoot, path: &Path) -> Result<Option<Account>, ResponseError> {
    decode_account(fs.open_trusted_file(path, 0o7077))
}

pub(crate) fn guard_owner(fs: &FsRoot, user: &str) -> Result<Owner, ResponseError> {
    let path = Path::new(STATE_DIR).join(format!("{user}.json"));
    let account = require_account(read_account(fs, &path)?)?;
    match account.state {
        State::Ready { owner, .. } if !account.deletion_pending() => Ok(owner),
        _ => Err(account_not_found()),
    }
}

pub(crate) fn remote_deletion_committed(fs: &FsRoot, user: &str) -> Result<bool, ResponseError> {
    let path = Path::new(STATE_DIR).join(format!("{user}.json"));
    Ok(read_account(fs, &path)?.is_none_or(|account| account.deletion_pending()))
}

pub(crate) fn remote_login_allowed(fs: &FsRoot, user: &str) -> Result<bool, ResponseError> {
    let path = Path::new(STATE_DIR).join(format!("{user}.json"));
    Ok(read_account(fs, &path)?.is_some_and(|account| {
        !account.deletion_pending()
            && matches!(
                account.state,
                State::Ready {
                    suspended: false,
                    ..
                }
            )
    }))
}

fn decode_account(file: io::Result<File>) -> Result<Option<Account>, ResponseError> {
    match file {
        Ok(file) => serde_json::from_reader(BufReader::new(file))
            .map(Some)
            .map_err(|error| fs_error(error.into())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(fs_error(error)),
    }
}

fn require_account(account: Option<Account>) -> Result<Account, ResponseError> {
    account.ok_or_else(account_not_found)
}

fn account_not_found() -> ResponseError {
    ResponseError::new(ErrorCode::NotFound, "managed hosting account not found")
}

pub(crate) async fn measure_database_quota_files(
    fs: &FsRoot,
    user: &str,
    owner: Owner,
    deadline: Instant,
) -> Option<u64> {
    let fs = fs.clone();
    let user = user.to_owned();
    let measure = tokio::task::spawn_blocking(move || {
        let home = fs.open_account_home(&user, owner, false).ok()??;
        quota::used_bytes(&home, owner.uid).ok()
    });
    tokio::time::timeout_at(
        deadline.min(Instant::now() + Duration::from_secs(1)),
        measure,
    )
    .await
    .ok()?
    .ok()?
}

pub(crate) fn check_database_access(
    fs: &FsRoot,
    user: &str,
    delete: bool,
) -> Result<(), ResponseError> {
    let path = Path::new(STATE_DIR).join(format!("{user}.json"));
    let account = read_account(fs, &path)?;
    if delete && account.is_none() {
        // Preserve idempotent db.delete for accounts without a local record.
        return Ok(());
    }
    let account = require_account(account)?;
    if account.deletion_pending() {
        return Err(conflict("account deletion is pending"));
    }
    if delete || matches!(account.state, State::Ready { .. }) {
        return Ok(());
    }
    Err(conflict("hosting account is not ready"))
}

pub(crate) fn site_owner(fs: &FsRoot, user: &str) -> Result<(Owner, u32), ResponseError> {
    let owner = ready_account_owner(fs, user, false)?;
    Ok((owner, web_group(fs)?))
}

fn ready_account_owner(fs: &FsRoot, user: &str, suspended: bool) -> Result<Owner, ResponseError> {
    let (owner, current_suspension) = ready_account(fs, user)?;
    if current_suspension != suspended {
        return Err(conflict("hosting account suspension state does not match"));
    }
    Ok(owner)
}

pub(crate) fn quota_uid(fs: &FsRoot, user: &str) -> Result<Option<u32>, ResponseError> {
    Ok(recorded_owner(fs, user)?.map(|owner| owner.uid))
}

pub(crate) fn recorded_owner(fs: &FsRoot, user: &str) -> Result<Option<Owner>, ResponseError> {
    let path = Path::new(STATE_DIR).join(format!("{user}.json"));
    Ok(
        read_account(fs, &path)?.and_then(|account| match account.state {
            State::Ready { owner, .. } => Some(owner),
            _ => None,
        }),
    )
}

pub(crate) async fn status(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let user = validate::account_state_params(params, &ops.fs.system_path("/etc/passwd"))?;
    // A transition can still be waiting for a schedule or database lock.
    let _suspension = ops.lock_account_suspension(user, deadline).await?;
    let _guard = ConfigGuard::acquire_settled(&ops.fs, deadline)
        .await
        .map_err(config_error)?;
    let (_, suspended) = ready_account(&ops.fs, user)?;
    Ok(json!({"suspended": suspended}))
}

pub(crate) fn ready_account(fs: &FsRoot, user: &str) -> Result<(Owner, bool), ResponseError> {
    let path = Path::new(STATE_DIR).join(format!("{user}.json"));
    let (owner, suspended) = ready_record(read_account(fs, &path)?)?;
    verify_owner(
        owned_entry(passwd_entry(fs, user)?, &format!("/home/{user}"))?,
        owner,
    )?;
    identity::verify(fs, user, owner)?;
    Ok((owner, suspended))
}

pub(crate) fn mail_allocation(fs: &FsRoot, user: &str) -> Result<(u32, u64), ResponseError> {
    let path = Path::new(STATE_DIR).join(format!("{user}.json"));
    let account = require_account(read_account(fs, &path)?)?;
    let disk_mb = account.disk_mb;
    let (owner, _) = ready_record(Some(account))?;
    Ok((owner.uid, u64::from(disk_mb.unwrap_or(0))))
}

fn ready_record(account: Option<Account>) -> Result<(Owner, bool), ResponseError> {
    match require_account(account)?.state {
        State::Ready {
            owner, suspended, ..
        } => Ok((owner, suspended)),
        _ => Err(conflict("hosting account is not ready")),
    }
}

pub(crate) fn account_record_names(fs: &FsRoot) -> Result<Vec<String>, ResponseError> {
    let names = match fs.protected_names(Path::new(STATE_DIR)) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(fs_error(error)),
    };
    Ok(names
        .iter()
        .filter_map(|name| name.to_str()?.strip_suffix(".json"))
        .filter(|user| validate::account_name(user).is_ok())
        .map(str::to_owned)
        .collect())
}

pub(crate) fn prepare_suspension_recovery(
    fs: &FsRoot,
    user: &str,
    deadline: Instant,
) -> Result<Option<ConfigTxn>, ResponseError> {
    let path = Path::new(STATE_DIR).join(format!("{user}.json"));
    if !matches!(
        read_account(fs, &path)?.map(|account| account.state),
        Some(State::Ready {
            suspended: true,
            ..
        })
    ) {
        return Ok(None);
    }
    // The account record already contains the suspension decision and saved
    // login expiry. Reconcile only the hosted configuration.
    let mut txn = ConfigTxn::new(fs.clone());
    Ok(stage_suspension(fs, &mut txn, user, true, deadline)?.then_some(txn))
}

fn encode(record: &Account) -> Result<Vec<u8>, ResponseError> {
    serde_json::to_vec(record).map_err(|error| fs_error(error.into()))
}

fn agent_owner() -> Owner {
    Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    }
}

fn created(user: &str, disk_mb: Option<u32>, quota_enforced: bool) -> Value {
    json!({"user": user, "home": format!("/home/{user}"), "disk_mb": disk_mb, "quota_enforced": quota_enforced})
}

fn passwd_entry(fs: &FsRoot, user: &str) -> Result<Option<Vec<u8>>, ResponseError> {
    local_entry(fs, "/etc/passwd", user)
}

pub(crate) fn postgresql_system_owner(fs: &FsRoot) -> Result<Option<Owner>, ResponseError> {
    let user = "postgres";
    if read_account(fs, &Path::new(STATE_DIR).join("postgres.json"))?.is_some() {
        return Err(conflict(
            "PostgreSQL requires its system account name to be available",
        ));
    }
    let passwd = passwd_entry(fs, user)?;
    let group = local_entry(fs, "/etc/group", user)?;
    match (passwd, group) {
        (None, None) => Ok(None),
        (Some(passwd), group) => {
            let fields: Vec<_> = passwd.split(|&byte| byte == b':').collect();
            if let [_, _, uid, gid, _, _, _] = fields.as_slice()
                && let (Some(uid @ 1..=999), Some(gid @ 1..=999)) =
                    (numeric_field(uid), numeric_field(gid))
            {
                let owner = Owner { uid, gid };
                identity::verify_group(group.as_deref(), owner)?;
                return Ok(Some(owner));
            }
            Err(conflict(
                "PostgreSQL requires a dedicated system account and group",
            ))
        }
        (None, Some(_)) => Err(conflict("The PostgreSQL system group is already occupied")),
    }
}

fn shadow_command(
    fs: &FsRoot,
    program: &str,
    args: impl IntoIterator<Item = impl Into<std::ffi::OsString>>,
    timeout: Duration,
) -> io::Result<Command> {
    let mut command = Command::new(program, timeout).wait_for_exit_on_failure();
    if let Some(prefix) = fs.shadow_prefix()? {
        command = command.args(["--prefix".into(), prefix.into_os_string()]);
    }
    Ok(command.args(args))
}

fn open_local_db(fs: &FsRoot, path: &str) -> io::Result<File> {
    let forbidden_mode = match path {
        "/etc/shadow" | "/etc/gshadow" => 0o037,
        _ => 0o022,
    };
    fs.open_trusted_file(Path::new(path), forbidden_mode)
}

fn local_entry(fs: &FsRoot, path: &str, name: &str) -> Result<Option<Vec<u8>>, ResponseError> {
    let file = open_local_db(fs, path).map_err(fs_error)?;
    let mut entry = None;
    for line in BufReader::new(file).split(b'\n') {
        let line = line.map_err(fs_error)?;
        if line.split(|&byte| byte == b':').next() == Some(name.as_bytes())
            && entry.replace(line).is_some()
        {
            return Err(conflict(&format!(
                "duplicate local account entry in {path}"
            )));
        }
    }
    Ok(entry)
}

fn owned_entry(entry: Option<Vec<u8>>, home: &str) -> Result<Option<Owner>, ResponseError> {
    let Some(entry) = entry else {
        return Ok(None);
    };
    let fields: Vec<_> = entry.split(|&byte| byte == b':').collect();
    if let [_, _, uid, gid, comment, dir, shell] = fields.as_slice()
        && *comment == ACCOUNT_COMMENT.as_bytes()
        && *dir == home.as_bytes()
        && *shell == NOLOGIN.as_bytes()
        && let (Some(uid @ 1000..), Some(gid @ 1000..)) = (numeric_field(uid), numeric_field(gid))
    {
        return Ok(Some(Owner { uid, gid }));
    }
    Err(conflict(
        "local login does not match the managed hosting account",
    ))
}

fn verify_owner(current: Option<Owner>, expected: Owner) -> Result<(), ResponseError> {
    if current == Some(expected) {
        Ok(())
    } else {
        Err(conflict(
            "managed account UID or GID has changed or the login is missing",
        ))
    }
}

pub(crate) fn web_group(fs: &FsRoot) -> Result<u32, ResponseError> {
    let entry = local_entry(fs, "/etc/group", "www-data")?;
    entry
        .as_deref()
        .and_then(|line| line.split(|&byte| byte == b':').nth(2))
        .and_then(numeric_field)
        .filter(|&gid| gid != 0)
        .ok_or_else(|| ResponseError::new(ErrorCode::Internal, "missing or invalid www-data group"))
}

fn numeric_field(field: &[u8]) -> Option<u32> {
    std::str::from_utf8(field).ok()?.parse().ok()
}

pub(crate) fn hosted_sites(fs: &FsRoot, user: &str) -> Result<Vec<PathBuf>, ResponseError> {
    let directory = Path::new(SITES_DIR);
    let names = match fs.protected_names(directory) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(fs_error(error)),
    };
    let mut sites = Vec::new();
    for name in names {
        let path = directory.join(name);
        if !matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("conf" | "off")
        ) {
            continue;
        }
        let mut contents = BufReader::new(fs.open_trusted_file(&path, 0o022).map_err(fs_error)?);
        if vhost_owned_by(contents.fill_buf().map_err(fs_error)?, user) {
            sites.push(path);
        }
    }
    Ok(sites)
}

fn prepare_nginx(txn: &mut ConfigTxn, paths: &[PathBuf]) -> Result<(), ResponseError> {
    site::test_nginx(txn);
    txn.reload_for(site::nginx_command("reload"), paths)
        .map_err(fs_error)
}

fn remove_pools(fs: &FsRoot, user: &str, txn: &mut ConfigTxn) -> Result<(), ResponseError> {
    let versions = validate::installed_php_versions(&fs.system_path(PHP_ROOT)).map_err(fs_error)?;
    for version in versions {
        let pool = pool_path(user, &version);
        let saved = pool.with_extension("off");
        match fs.open_trusted_file(&saved, 0o022) {
            Ok(file) => {
                if !BufReader::new(file)
                    .fill_buf()
                    .map_err(fs_error)?
                    .starts_with(POOL_MARKER)
                {
                    return Err(conflict("saved PHP-FPM pool is unmanaged"));
                }
                txn.stage_removal(saved).map_err(fs_error)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
        match fs.path_exists(&pool) {
            Ok(true) => (),
            Ok(false) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(fs_error(error)),
        }
        txn.stage_removal(&pool).map_err(fs_error)?;
        txn.test(Command::new(format!("/usr/sbin/php-fpm{version}"), CONFIG_TIMEOUT).args(["-t"]));
        // Confirm that the removed pool no longer accepts connections
        // before draining the deleted account's workers.
        txn.restart_php_pool(crate::site::php_command("restart", &version), &pool)
            .map_err(fs_error)?;
    }
    Ok(())
}

fn check_deadline(deadline: Instant) -> Result<(), ResponseError> {
    if Instant::now() >= deadline {
        Err(timed_out())
    } else {
        Ok(())
    }
}

fn fs_error(error: io::Error) -> ResponseError {
    tracing::warn!(%error, "account filesystem operation failed");
    ResponseError::new(
        ErrorCode::Internal,
        format!("account filesystem operation failed: {error}"),
    )
}

fn mount_error(error: io::Error) -> ResponseError {
    match error.kind() {
        io::ErrorKind::ResourceBusy => conflict(&error.to_string()),
        io::ErrorKind::TimedOut => timed_out(),
        _ => fs_error(error),
    }
}

fn quota_error(error: io::Error) -> ResponseError {
    ResponseError::new(
        ErrorCode::CommandFailed,
        format!("could not set account disk quota: {error}"),
    )
}

pub(crate) fn config_error(error: ConfigError) -> ResponseError {
    let code = match error {
        ConfigError::ActivationInProgress
        | ConfigError::NginxInactive
        | ConfigError::RestartPending(_)
        | ConfigError::PhpPackageChangePending(_)
        | ConfigError::ServiceRecoveryPending(_)
        | ConfigError::PhpUninstalledRunning(_)
        | ConfigError::SiteCopyVerification(_) => ErrorCode::Conflict,
        ConfigError::File { ref source, .. }
            if matches!(
                source.kind(),
                io::ErrorKind::ResourceBusy | io::ErrorKind::AlreadyExists
            ) =>
        {
            ErrorCode::Conflict
        }
        ConfigError::NginxValidation(_)
        | ConfigError::WebmailHttpsUnavailable
        | ConfigError::WebmailSignInUnavailable
        | ConfigError::WebmailImapUnavailable
        | ConfigError::CommandExit {
            phase: "config test",
            ..
        } => ErrorCode::ConfigTestFailed,
        ConfigError::Command { .. } | ConfigError::CommandExit { .. } => ErrorCode::CommandFailed,
        _ => ErrorCode::Internal,
    };
    ResponseError::new(code, error.to_string())
}

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}
