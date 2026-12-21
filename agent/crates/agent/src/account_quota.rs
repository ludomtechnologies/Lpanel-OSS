use std::{
    collections::BTreeMap,
    env,
    io::{self, Read},
    net::IpAddr,
    path::{Path, PathBuf},
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, AccountQuota},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::{
    account::{self, config_error, quota},
    config_txn::{ConfigError, ConfigGuard, ConfigTxn},
    fs_root::{FsRoot, Owner},
    operations::{Operations, timed_out},
    site::{self, agent_owner},
    templates::SITES_DIR,
};

mod drain;
mod traffic;

pub(crate) const FINALIZE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(40);

const STATE_DIR: &str = "/var/lib/lpanel-agent/account-quotas";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VhostQuota {
    pub uid: u32,
    pub dedicated_ip: Option<IpAddr>,
}

fn policy_path(user: &str) -> PathBuf {
    Path::new(STATE_DIR).join(format!("{user}.json"))
}

fn create_inode_path(user: &str) -> PathBuf {
    Path::new(STATE_DIR).join(format!("{user}.inode"))
}

pub(crate) fn create_inode_limit(fs: &FsRoot, user: &str) -> Result<Option<u32>, ResponseError> {
    read_json(fs, &create_inode_path(user))
}

pub(crate) fn save_create_inode_limit(
    fs: &FsRoot,
    user: &str,
    limit: Option<u32>,
) -> Result<(), ResponseError> {
    let path = create_inode_path(user);
    if let Some(limit) = limit {
        fs.durable_private_directory(Path::new(STATE_DIR))
            .map_err(fs_error)?;
        fs.write_atomic(&path, limit.to_string().as_bytes(), 0o600, agent_owner())
            .map_err(fs_error)
    } else {
        match fs.remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(fs_error(error)),
        }
    }
}

pub(crate) fn is_policy_path(path: &Path) -> bool {
    path.parent() == Some(Path::new(STATE_DIR))
        && path.extension().is_some_and(|ext| ext == "json")
        && path
            .file_stem()
            .and_then(|name| name.to_str())
            .is_some_and(|user| validate::account_name(user).is_ok())
}

pub(crate) fn log_path(uid: u32) -> PathBuf {
    Path::new("/var/log/nginx/domains").join(format!(".lpanel-quota-{uid}.log"))
}

pub(crate) fn block_path(uid: u32) -> PathBuf {
    Path::new(SITES_DIR).join(format!(".lpanel-bandwidth-{uid}"))
}

pub(crate) fn throttle_path(uid: u32) -> PathBuf {
    Path::new(SITES_DIR).join(format!(".lpanel-bandwidth-rate-{uid}"))
}

pub(crate) fn is_bandwidth_marker(path: &Path) -> bool {
    path.parent() == Some(Path::new(SITES_DIR))
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.strip_prefix(".lpanel-bandwidth-rate-")
                    .or_else(|| name.strip_prefix(".lpanel-bandwidth-"))
                    .is_some_and(|uid| {
                        uid.parse::<u32>()
                            .is_ok_and(|uid_num| uid_num.to_string() == uid)
                    })
            })
}

fn stage_marker(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    path: &Path,
    threshold_reached: bool,
    pending: bool,
) -> Result<bool, ResponseError> {
    let exists = match fs.open_trusted_file(path, 0o022) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(fs_error(error)),
    };
    let enabled = threshold_reached || (exists && pending);
    if enabled != exists {
        if enabled {
            txn.stage(path, b"", 0o644, agent_owner())
                .map_err(fs_error)?;
        } else {
            txn.stage_removal(path).map_err(fs_error)?;
        }
    }
    Ok(enabled)
}

fn reservation_path(user: &str) -> PathBuf {
    Path::new(SITES_DIR).join(format!("_dedicated-{user}.conf"))
}

pub(crate) fn nginx_address(address: IpAddr) -> String {
    match address {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

fn reserved_nginx(address: IpAddr) -> String {
    let address = nginx_address(address);
    format!(
        "# Lpanel dedicated IP reservation\n\
         server {{\n    listen {address}:80 default_server;\n    return 421;\n}}\n\
         server {{\n    listen {address}:443 ssl http2 default_server;\n    ssl_reject_handshake on;\n    return 421;\n}}\n"
    )
}

fn reservation_exists(fs: &FsRoot, path: &Path) -> Result<bool, ResponseError> {
    match fs.open_trusted_file(path, 0o022) {
        Ok(file) => {
            let mut previous = String::new();
            file.take(1024)
                .read_to_string(&mut previous)
                .map_err(fs_error)?;
            if !previous.starts_with("# Lpanel dedicated IP reservation\n") {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "unmanaged dedicated IP reservation",
                ));
            }
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(fs_error(error)),
    }
}

pub(crate) fn stage_ip_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
) -> Result<Option<PathBuf>, ResponseError> {
    let path = reservation_path(user);
    if reservation_exists(fs, &path)? {
        txn.stage_removal(&path).map_err(fs_error)?;
        return Ok(Some(path));
    }
    Ok(None)
}

pub(crate) fn forget(fs: &FsRoot, user: &str, uid: u32) -> io::Result<()> {
    let log = log_path(uid);
    for path in [
        policy_path(user),
        create_inode_path(user),
        traffic::ledger_path(uid),
        block_path(uid),
        throttle_path(uid),
        log.with_extension("log.1"),
        log,
    ] {
        match fs.remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn vhost_quota(fs: &FsRoot, user: &str) -> Result<Option<VhostQuota>, ResponseError> {
    let Some(uid) = account::quota_uid(fs, user)? else {
        return Ok(None);
    };
    vhost_quota_for_uid(fs, user, uid).map(Some)
}

pub(crate) fn vhost_quota_for_uid(
    fs: &FsRoot,
    user: &str,
    uid: u32,
) -> Result<VhostQuota, ResponseError> {
    Ok(read_json::<VhostQuota>(fs, &policy_path(user))?
        .filter(|policy| policy.uid == uid)
        .unwrap_or(VhostQuota {
            uid,
            dedicated_ip: None,
        }))
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_with_usage(ops, params, deadline, read_usage).await
}

pub(crate) async fn finalize_bandwidth(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let user =
        validate::account_state_params(params, &ops.fs.system_path("/etc/passwd"))?.to_owned();
    let ops = ops.clone();
    tokio::spawn(async move {
        let (guard, owner) = bandwidth_account(&ops.fs, &user, deadline).await?;
        let guard = if traffic::has_logs(&ops.fs, owner.uid)? {
            // Site deletion has already verified the reload for the removed vhosts.
            // Other accounts must be able to apply configuration while workers drain.
            drop(guard);
            drain::wait(&ops.fs, &log_path(owner.uid), deadline).await?;
            let (guard, current) = bandwidth_account(&ops.fs, &user, deadline).await?;
            if current != owner {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "account identity changed",
                ));
            }
            guard
        } else {
            guard
        };
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let reading = traffic::final_reading(&ops.fs, owner.uid, deadline);
            if Instant::now() >= deadline {
                return Err(drain::retry());
            }
            reading
        })
        .await
        .map_err(|_| ResponseError::new(ErrorCode::Internal, "account quota worker failed"))?
    })
    .await
    .map_err(|_| ResponseError::new(ErrorCode::Internal, "account quota request failed"))?
}

async fn bandwidth_account(
    fs: &FsRoot,
    user: &str,
    deadline: Instant,
) -> Result<(ConfigGuard, Owner), ResponseError> {
    let guard = ConfigGuard::acquire_settled(fs, deadline)
        .await
        .map_err(|error| match error {
            ConfigError::TimedOut
            | ConfigError::ActivationInProgress
            | ConfigError::ServiceRecoveryPending(_) => drain::retry(),
            other => config_error(other),
        })?;
    let (owner, _) = account::ready_account(fs, user)?;
    if !account::hosted_sites(fs, user)?.is_empty() {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "remove the account's hosted sites before finalizing bandwidth",
        ));
    }
    Ok((guard, owner))
}

type UsageReader = fn(&FsRoot, &AccountQuota, Owner, Instant) -> Result<Value, ResponseError>;
type QuotaResults = BTreeMap<String, Result<Value, ResponseError>>;

pub(crate) async fn dispatch_with_usage(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_usage: UsageReader,
) -> Result<Value, ResponseError> {
    let mut params = params.clone();
    let cutoff = validate::take_dispatch_deadline(&mut params)?;
    let input = validate::account_quota_params(&params, &ops.fs.system_path("/etc/passwd"))?;
    let user = input.user.clone();
    sync(ops, vec![input], cutoff, deadline, read_usage)
        .await?
        .remove(&user)
        .ok_or_else(|| ResponseError::new(ErrorCode::Internal, "missing quota result"))?
}

pub(crate) async fn dispatch_batch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_batch_with_usage(ops, params, deadline, read_usage).await
}

pub(crate) async fn dispatch_batch_with_usage(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_usage: UsageReader,
) -> Result<Value, ResponseError> {
    let mut params = params.clone();
    let cutoff = validate::take_dispatch_deadline(&mut params)?;
    let inputs = validate::account_quota_batch_params(&params, &ops.fs.system_path("/etc/passwd"))?;
    let results = sync(ops, inputs, cutoff, deadline, read_usage).await?;
    serde_json::to_value(results).map_err(|error| fs_error(error.into()))
}

async fn sync(
    ops: &Operations,
    inputs: Vec<AccountQuota>,
    cutoff: Option<u64>,
    deadline: Instant,
    read_usage: UsageReader,
) -> Result<QuotaResults, ResponseError> {
    let ops = ops.clone();
    tokio::spawn(async move {
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        site::check_dispatch_deadline(cutoff)?;
        let mut results = BTreeMap::new();
        let mut prepared = Vec::new();
        let mut ip_txn = ConfigTxn::new(ops.fs.clone());
        let mut live = Vec::new();
        for input in inputs {
            let owner = match account::ready_account(&ops.fs, &input.user) {
                Ok((owner, _)) => owner,
                Err(error) => {
                    results.insert(input.user, Err(error));
                    continue;
                }
            };
            let fs = ops.fs.clone();
            let (input, ip) = tokio::task::spawn_blocking(move || {
                let ip = prepare_ip(&fs, &input, owner, deadline);
                (input, ip)
            })
            .await
            .map_err(|_| ResponseError::new(ErrorCode::Internal, "quota preparation failed"))?;
            let ip = ip.and_then(|(files, paths)| {
                let changed = !files.is_empty();
                ip_txn.append_quota_files(files).map_err(fs_error)?;
                live.extend(paths);
                Ok(changed)
            });
            prepared.push((input, owner, ip));
        }
        let ip_result = async {
            if !live.is_empty() {
                ip_txn.require_active_nginx();
                site::test_nginx(&mut ip_txn);
                ip_txn
                    .reload_for(site::nginx_command("reload"), live)
                    .map_err(fs_error)?;
            }
            if !ip_txn.is_empty() {
                ip_txn
                    .apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                    .map_err(config_error)?;
            }
            Ok::<(), ResponseError>(())
        }
        .await;
        let mut limit_requests = Vec::new();
        for (input, owner, ip) in prepared {
            let fs = ops.fs.clone();
            let (input, disk, bandwidth) = tokio::task::spawn_blocking(move || {
                let disk = read_usage(&fs, &input, owner, deadline);
                let bandwidth = prepare_bandwidth(&fs, &input, owner, deadline);
                (input, disk, bandwidth)
            })
            .await
            .map_err(|_| ResponseError::new(ErrorCode::Internal, "account quota worker failed"))?;
            let mut errors = Map::new();
            let mut reading = match disk {
                Ok(reading) => reading,
                Err(error) => {
                    errors.insert("disk".to_owned(), json!(error.message));
                    json!({"file_bytes": null, "inodes": null, "filesystem_enforced": false})
                }
            };
            if let Some(error) = reading
                .as_object_mut()
                .and_then(|reading| reading.remove("disk_error"))
            {
                errors.insert("disk".to_owned(), error);
            }
            reading["dedicated_ip"] = Value::Null;
            match ip.and_then(|changed| if changed { ip_result.clone() } else { Ok(()) }) {
                Ok(()) => reading["dedicated_ip"] = json!(input.dedicated_ip),
                Err(error) => {
                    errors.insert("dedicated_ip".to_owned(), json!(error.message));
                }
            }
            let bandwidth = async {
                let (txn, usage, blocked) = bandwidth?;
                if !txn.is_empty() {
                    txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                        .await
                        .map_err(config_error)?;
                }
                Ok::<_, ResponseError>((usage, blocked))
            }
            .await;
            match bandwidth {
                Ok((usage, blocked)) => {
                    reading["bandwidth_bytes"] = json!(usage.bytes);
                    reading["bandwidth_month"] = json!(usage.month);
                    reading["bandwidth_blocked"] = json!(blocked);
                    reading["bandwidth_pending"] = json!(usage.pending);
                }
                Err(error) => {
                    errors.insert("bandwidth".to_owned(), json!(error.message));
                    reading["bandwidth_bytes"] = json!(0);
                    reading["bandwidth_month"] = json!("1970-01");
                    reading["bandwidth_blocked"] = json!(false);
                    reading["bandwidth_pending"] = json!(true);
                }
            }
            reading["resource_errors"] = Value::Object(errors);
            limit_requests.push((input.user.clone(), input.resource_limits));
            results.insert(input.user, Ok(reading));
        }
        for (user, limits) in limit_requests {
            if let Err(error) = site::account_php::reconcile(
                &ops,
                &guard,
                &user,
                site::account_php::Reconcile::Plan(limits),
                deadline,
            )
            .await
                && let Some(Ok(reading)) = results.get_mut(&user)
            {
                reading["resource_errors"]["limits"] = json!(error.message);
            }
        }
        Ok(results)
    })
    .await
    .map_err(|_| ResponseError::new(ErrorCode::Internal, "account quota request failed"))?
}

fn prepare_ip(
    fs: &FsRoot,
    input: &AccountQuota,
    owner: Owner,
    deadline: Instant,
) -> Result<(ConfigTxn, Vec<PathBuf>), ResponseError> {
    if input.defer_dedicated_ip {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "Dedicated IP assignment is awaiting its reservation",
        ));
    }
    let policy = VhostQuota {
        uid: owner.uid,
        dedicated_ip: input.dedicated_ip,
    };
    let path = policy_path(&input.user);
    let current = read_json::<VhostQuota>(fs, &path)?;
    let mut txn = ConfigTxn::new(fs.clone());
    let mut live = Vec::new();
    if current != Some(policy) {
        if let Some(ip) = policy.dedicated_ip {
            reserve_ip(fs, &input.user, ip, deadline)?;
        }
        fs.durable_private_directory(Path::new(STATE_DIR))
            .map_err(fs_error)?;
        txn.stage(
            &path,
            serde_json::to_vec(&policy).map_err(|error| fs_error(error.into()))?,
            0o600,
            agent_owner(),
        )
        .map_err(fs_error)?;
        live = site::stage_quota(fs, &mut txn, &input.user, policy, deadline)?;
        if let Some(ip) = policy.dedicated_ip {
            let reservation = reservation_path(&input.user);
            reservation_exists(fs, &reservation)?;
            txn.stage(&reservation, reserved_nginx(ip), 0o644, agent_owner())
                .map_err(fs_error)?;
            live.push(reservation);
        } else if let Some(path) = stage_ip_removal(fs, &mut txn, &input.user)? {
            live.push(path);
        }
    }
    Ok((txn, live))
}

fn prepare_bandwidth(
    fs: &FsRoot,
    input: &AccountQuota,
    owner: Owner,
    deadline: Instant,
) -> Result<(ConfigTxn, traffic::Reading, bool), ResponseError> {
    let mut txn = ConfigTxn::new(fs.clone());
    let reading = traffic::collect(fs, owner.uid, deadline)?;
    let blocked = stage_marker(
        fs,
        &mut txn,
        &block_path(owner.uid),
        reading.bytes >= input.bandwidth_bytes,
        reading.pending,
    )?;
    stage_marker(
        fs,
        &mut txn,
        &throttle_path(owner.uid),
        u128::from(reading.bytes) * 10 > u128::from(input.bandwidth_bytes) * 9,
        reading.pending,
    )?;
    Ok((txn, reading, blocked))
}

fn contains_address(pool: &str, address: IpAddr) -> bool {
    pool.split_whitespace()
        .any(|value| value.parse() == Ok(address))
}

fn reserve_ip(
    fs: &FsRoot,
    user: &str,
    address: IpAddr,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let contains = |key| contains_address(&env::var(key).unwrap_or_default(), address);
    if !contains("LPANEL_DEDICATED_IPS")
        || contains("LPANEL_PUBLIC_IP")
        || contains("LPANEL_PRIVATE_IPS")
    {
        return Err(ResponseError::new(
            ErrorCode::Validation,
            "address is outside the dedicated IP pool",
        ));
    }
    let names = match fs.protected_names(Path::new(STATE_DIR)) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(fs_error(error)),
    };
    for name in names {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let Some(other) = name.to_str().and_then(|name| name.strip_suffix(".json")) else {
            continue;
        };
        if other == user || validate::account_name(other).is_err() {
            continue;
        }
        let Some(policy) = read_json::<VhostQuota>(fs, &policy_path(other))? else {
            continue;
        };
        if policy.dedicated_ip == Some(address)
            && account::quota_uid(fs, other)? == Some(policy.uid)
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "dedicated IP is already in use",
            ));
        }
    }
    Ok(())
}

fn read_usage(
    fs: &FsRoot,
    input: &AccountQuota,
    owner: Owner,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    let home = fs
        .open_account_home(&input.user, owner, false)
        .map_err(fs_error)?;
    let home =
        home.ok_or_else(|| ResponseError::new(ErrorCode::Conflict, "account home is unavailable"))?;
    let (enforced, disk_error) = match quota::set_selected_limits(
        &home,
        owner.uid,
        input.disk_mb.map(|disk| u64::from(disk) * 1024),
        Some(u64::from(input.inode_limit.unwrap_or(0))),
    ) {
        Ok(true) => (true, None),
        Ok(false) if input.disk_mb.is_none() && input.inode_limit.is_none() => (false, None),
        Ok(false) => (
            false,
            Some("Filesystem quotas are unsupported on the account home".to_owned()),
        ),
        Err(error) => (
            false,
            Some(format!("Could not apply filesystem quotas: {error}")),
        ),
    };
    let usage = quota::read(&home, owner.uid).ok();
    let mut reading = json!({
        "file_bytes": usage.filter(|value| value.dqb_valid & nix::libc::QIF_SPACE != 0).map(|value| value.dqb_curspace),
        "inodes": usage.filter(|value| value.dqb_valid & nix::libc::QIF_INODES != 0).map(|value| value.dqb_curinodes),
        "filesystem_enforced": enforced && input.disk_mb.is_some(),
    });
    if let Some(error) = disk_error {
        reading["disk_error"] = json!(error);
    }
    Ok(reading)
}

fn read_json<T: DeserializeOwned>(fs: &FsRoot, path: &Path) -> Result<Option<T>, ResponseError> {
    match fs.open_trusted_file(path, 0o077) {
        Ok(file) => serde_json::from_reader(file.take(64 * 1024))
            .map(Some)
            .map_err(|error| fs_error(error.into())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(fs_error(error)),
    }
}

fn fs_error(error: io::Error) -> ResponseError {
    ResponseError::new(
        ErrorCode::Internal,
        format!("account quota storage: {error}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedicated_pool_matches_equivalent_ipv6_spellings() {
        let address = "2001:db8::123".parse().unwrap();
        assert!(contains_address(
            "invalid 2001:0DB8:0:0:0:0:0:0123",
            address
        ));
        assert!(!contains_address("2001:db8::124", address));
    }

    #[test]
    fn dedicated_address_rejects_default_http_hosts_and_tls_handshakes() {
        let config = reserved_nginx("192.0.2.123".parse().unwrap());
        assert!(config.contains("listen 192.0.2.123:80 default_server;"));
        assert!(config.contains("listen 192.0.2.123:443 ssl http2 default_server;"));
        assert!(config.contains("ssl_reject_handshake on;"));
        assert_eq!(config.matches("return 421;").count(), 2);
    }
}
