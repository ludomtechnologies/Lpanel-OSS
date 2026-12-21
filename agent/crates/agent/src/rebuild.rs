use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    env,
    ffi::OsString,
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, RebuildInput, RebuildSite, RebuildState},
};
use nix::time::{ClockId, clock_gettime};
use serde_json::{Map, Value, json};
use tokio::{
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

use crate::{
    account::{config_error, verify_rebuild_accounts},
    account_quota::{VhostQuota, vhost_quota_for_uid},
    config_txn::{ConfigError, ConfigGuard, ConfigTxn},
    fs_root::FsRoot,
    operations::{Operations, timed_out},
    site::{
        agent_owner, append_create_marker, hosted_names_overlap, hosting_tools, nginx_command,
        page_cache, php_binary_exists, php_command, php_test, read_create_request, server_names,
        test_nginx,
    },
    system_info::PHP_ROOT,
    templates::{
        MANAGED_MARKER, POOL_MARKER, SITES_DIR, SiteAttachments, VhostRules, pool_directory,
        pool_path, render_php_pool, render_vhost_with_saved_state, vhost_owned_by, vhost_path,
    },
};

mod nginx;
mod session;
#[cfg(test)]
mod tests;
#[cfg(test)]
use crate::templates::SiteTemplates;

pub(crate) use session::Sessions;

const MAX_PLAN_WORKERS: usize = 4;
const ITEMS_PER_PLAN_WORKER: usize = 1_024;

pub(crate) fn run_plan_workers<T: Send>(
    items: usize,
    run: impl Fn(usize, usize) -> Result<T, ResponseError> + Sync,
) -> Result<Vec<T>, ResponseError> {
    let workers = thread::available_parallelism()
        .map_or(1, |count| count.get())
        .min(MAX_PLAN_WORKERS)
        .min(items.div_ceil(ITEMS_PER_PLAN_WORKER))
        .max(1);
    if workers == 1 {
        return Ok(vec![run(0, 1)?]);
    }

    // These workers only read state. Join them before the caller releases the
    // configuration locks, even if a worker rejects the plan.
    let runtime = tokio::runtime::Handle::try_current().ok();
    let runtime = runtime.as_ref();
    let run = &run;
    thread::scope(|scope| {
        let handles = (1..workers)
            .map(|index| {
                thread::Builder::new().spawn_scoped(scope, move || {
                    let _runtime = runtime.map(tokio::runtime::Handle::enter);
                    run(index, workers)
                })
            })
            .collect::<io::Result<Vec<_>>>()
            .map_err(fs_error)?;
        let mut results = vec![run(0, workers)];
        results.extend(handles.into_iter().map(|handle| {
            handle.join().unwrap_or_else(|_| {
                Err(fs_error(io::Error::other(
                    "configuration plan worker failed",
                )))
            })
        }));
        results.into_iter().collect()
    })
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_with_env(ops, params, deadline, |key| env::var(key)).await
}

pub(crate) async fn dispatch_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + Sync + 'static,
) -> Result<Value, ResponseError> {
    let mut params = params.clone();
    let deadline = match validate::take_dispatch_deadline(&mut params)? {
        Some(cutoff) => {
            // A client can release its lock before the agent starts the RPC.
            // Cap the whole apply, including the wait for the config lock.
            let start = Instant::now();
            let now =
                clock_gettime(ClockId::CLOCK_MONOTONIC).map_err(|error| fs_error(error.into()))?;
            let now = Duration::new(now.tv_sec() as u64, now.tv_nsec() as u32);
            let remaining = Duration::from_nanos(cutoff)
                .checked_sub(now)
                .ok_or_else(timed_out)?;
            start + remaining.min(deadline.saturating_duration_since(start))
        }
        None => deadline,
    };
    let cache_only = match params.remove("page_cache_only") {
        None | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) => true,
        Some(_) => {
            return Err(ResponseError::new(
                ErrorCode::Validation,
                "expected page_cache_only boolean",
            ));
        }
    };
    let (dry_run, input) = validate::rebuild_input_params(&params)?;
    if dry_run && cache_only {
        return Err(ResponseError::new(
            ErrorCode::Validation,
            "page cache reconciliation requires apply",
        ));
    }
    let (state, session_id) = match input {
        RebuildInput::Inline(state) => (Arc::new(state), None),
        RebuildInput::Session(id) => (ops.rebuild_sessions.complete(id, deadline).await?, Some(id)),
    };
    if !dry_run {
        return apply(
            ops.clone(),
            state,
            session_id.map(str::to_owned),
            cache_only,
            deadline,
            read_env,
        )
        .await;
    }
    let fs = ops.fs.clone();
    let lock = timeout_at(deadline, fs.lock_local_configuration())
        .await
        .map_err(|_| timed_out())?;
    let result = timeout_at(
        deadline,
        spawn_blocking(move || {
            let _lock = lock;
            let _activation_lock = fs.lock_configuration_for_read().map_err(|error| {
                if error.kind() == io::ErrorKind::WouldBlock {
                    return ResponseError::new(ErrorCode::Conflict, error.to_string());
                }
                fs_error(error)
            })?;
            Ok::<_, ResponseError>(plan(&fs, &state, deadline, read_env)?.response())
        }),
    )
    .await
    .map_err(|_| timed_out())?
    .map_err(|error| fs_error(error.into()))?;
    let result = report_site_rules_health(ops, result).await?;
    // A replacement or expiry while the planner was working invalidates its result.
    if let Some(id) = session_id {
        ops.rebuild_sessions.complete(id, deadline).await?;
    }
    Ok(result)
}

async fn apply(
    ops: Operations,
    state: Arc<RebuildState>,
    session_id: Option<String>,
    cache_only: bool,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + Sync + 'static,
) -> Result<Value, ResponseError> {
    // Keep both configuration locks through rollback, even if the RPC times out.
    tokio::spawn(async move {
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        let session = match session_id {
            Some(id) => Some(ops.rebuild_sessions.pin(&id, deadline).await?),
            None => None,
        };
        let deadline = session
            .as_ref()
            .map_or(deadline, |(_, expires)| deadline.min(*expires));
        if state
            .sites
            .iter()
            .any(|site| site.page_cache_mb.unwrap_or(0) > 0)
        {
            page_cache::require_supported_nginx(&ops, deadline).await?;
        }
        let fs = ops.fs.clone();
        let reservations = ops.issuance_reservations.clone();
        let planned = spawn_blocking(move || {
            if cache_only {
                let txn =
                    page_cache::prepare_reconciliation(&fs, &state.sites, deadline, read_env)?;
                return Ok((json!({"applied": true}), txn));
            }
            let plan = plan(&fs, &state, deadline, read_env)?;
            let changed_sites =
                plan.create
                    .values()
                    .chain(plan.change.values())
                    .filter_map(|file| match file {
                        DesiredFile::Vhost { site, .. } => Some(site),
                        DesiredFile::Pool { .. } | DesiredFile::PhpMyAdminPool => None,
                    });
            reservations.check_available(changed_sites.flat_map(|site| {
                std::iter::once(site.domain.as_str()).chain(site.aliases.iter().map(String::as_str))
            }))?;
            let result = plan.response();
            Ok::<_, ResponseError>((result, plan.prepare(&fs, deadline)?))
        })
        .await
        .map_err(|error| fs_error(error.into()))?;
        let (result, prepared) = report_site_rules_health(&ops, planned).await?;
        if let Some(txn) = prepared {
            if !cache_only {
                crate::appinstall::wordpress::check_rebuild(&ops.fs)?;
            }
            txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                .await
                .map_err(|error| match error {
                    ConfigError::PhpDestinationDisabled(_) => {
                        ResponseError::new(ErrorCode::Conflict, error.to_string())
                    }
                    _ => config_error(error),
                })?;
        } else {
            check_deadline(deadline)?;
        }
        Ok(result)
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

async fn report_site_rules_health<T>(
    ops: &Operations,
    result: Result<T, ResponseError>,
) -> Result<T, ResponseError> {
    if let Err(error) = &result {
        if error.message.starts_with("site tools for ") {
            ops.recovery
                .record_issue("site tools rebuild", error.message.clone())
                .await;
        }
    } else {
        ops.recovery.clear_issue("site tools rebuild").await;
    }
    result
}

#[derive(Default)]
struct Desired<'a> {
    files: BTreeMap<PathBuf, DesiredFile>,
    names: HashSet<String>,
    pool_users: HashSet<&'a str>,
    dedicated_live: BTreeMap<String, String>,
    rules: Vec<Arc<HostedSite>>,
    caches: Vec<Arc<HostedSite>>,
}

enum DesiredFile {
    Vhost {
        site: Arc<HostedSite>,
        suspended: bool,
        create_request: Option<String>,
        traffic_id: Option<String>,
    },
    Pool {
        user: String,
        php: String,
        preserve_logs: bool,
        dedicated: bool,
    },
    PhpMyAdminPool,
}

struct HostedSite {
    user: String,
    domain: String,
    aliases: Vec<String>,
    pointers: Vec<String>,
    rules: Option<hosting_tools::Rules>,
    waf: Option<validate::waf::Policy>,
    preserve_logs: bool,
    page_cache: Option<page_cache::Policy>,
    webp: bool,
    waf_enabled: bool,
    quota: VhostQuota,
}

struct VhostInput<'a> {
    site: &'a RebuildSite,
    suspended: bool,
    quota: VhostQuota,
}

struct InspectedSite {
    site: Arc<HostedSite>,
    path: PathBuf,
    traffic_id: Option<String>,
    stage_rules: bool,
    suspended: bool,
}

impl DesiredFile {
    fn render(&self, fs: &FsRoot) -> Result<String, ResponseError> {
        let config = match self {
            Self::Vhost {
                site,
                suspended,
                create_request,
                traffic_id,
            } => {
                let mut config = render_vhost_with_saved_state(
                    fs,
                    &site.user,
                    &site.domain,
                    SiteAttachments {
                        aliases: &site.aliases,
                        pointers: &site.pointers,
                    },
                    *suspended,
                    VhostRules {
                        tools: site.rules.as_ref(),
                        waf: site.waf.as_ref(),
                        waf_enabled: site.waf_enabled,
                        page_cache: site.page_cache.as_ref(),
                        webp: Some(site.webp),
                    },
                    Some(site.quota),
                )?;
                if site.preserve_logs {
                    crate::traffic::preserve_logging(
                        fs,
                        &mut config.contents,
                        &site.domain,
                        traffic_id.as_deref(),
                    )?;
                }
                append_create_marker(&mut config.contents, create_request.as_deref());
                config
            }
            Self::Pool {
                user,
                php,
                preserve_logs,
                dedicated,
            } => {
                let mut config = render_php_pool(user, php)?;
                if *preserve_logs {
                    let path = if *dedicated {
                        crate::site::account_php::pool_path(user, php)
                    } else {
                        config.path.clone()
                    };
                    crate::site::error_logs::preserve_pool_logging(
                        fs,
                        &mut config.contents,
                        user,
                        path,
                    );
                }
                if *dedicated {
                    return crate::site::account_php::config(&config.contents);
                }
                config
            }
            Self::PhpMyAdminPool => return Ok(crate::phpmyadmin::POOL.to_owned()),
        };
        Ok(config.contents)
    }

    fn vhost_owner(&self) -> Option<&str> {
        match self {
            Self::Vhost { site, .. } => Some(&site.user),
            Self::Pool { .. } | Self::PhpMyAdminPool => None,
        }
    }
}

impl Desired<'_> {
    fn add(&mut self, path: PathBuf, file: DesiredFile) -> Result<(), ResponseError> {
        if self.files.insert(path, file).is_some() {
            return Err(ResponseError::new(
                ErrorCode::Validation,
                "duplicate configuration path",
            ));
        }
        Ok(())
    }
}

fn index_desired<'a>(
    fs: &FsRoot,
    state: &'a RebuildState,
    vhost_names: &[OsString],
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Sync,
) -> Result<Desired<'a>, ResponseError> {
    let owners = verify_rebuild_accounts(fs, &state.accounts, deadline)?;
    let mut accounts: HashMap<_, _> = state
        .accounts
        .iter()
        .zip(owners)
        .map(|(account, owner)| (account.user.as_str(), (account.suspended, owner.uid, None)))
        .collect();

    let mut desired = Desired::default();
    // The configuration locks also cover WAF enablement and account quotas.
    let waf_enabled = !state.sites.is_empty() && crate::modsecurity::enabled(fs)?;
    let php_root = fs.system_path(PHP_ROOT);
    // A fresh rebuild has no existing error log configuration to preserve.
    // Check once instead of looking for old files for every site and pool.
    let preserve_logs = fs.system_path(SITES_DIR).is_dir()
        || fs
            .system_path(crate::site::error_logs::STORAGE_ROOT)
            .is_dir();
    let mut checked_php = HashSet::new();
    let mut vhosts = Vec::with_capacity(state.sites.len());
    let dedicated_pools = crate::site::account_php::configured_users(fs)?;
    let slice_units: HashSet<_> = config_names(fs, Path::new("/etc/systemd/system"))?
        .into_iter()
        .filter_map(|name| crate::account_slice::user(name.to_str()?).map(str::to_owned))
        .collect();
    // The configuration lock keeps these inventories stable during planning.
    // Empty installations can skip per-site probes for previous vhosts and rules.
    let has_rules_state =
        !vhost_names.is_empty() || (!state.sites.is_empty() && hosting_tools::has_saved_state(fs)?);
    for site in &state.sites {
        check_deadline(deadline)?;
        let (suspended, uid, account_pool) =
            accounts.get_mut(site.user.as_str()).ok_or_else(|| {
                ResponseError::new(
                    ErrorCode::Validation,
                    "site refers to an account missing from desired state",
                )
            })?;
        if checked_php.insert(site.php.as_str()) {
            validate::php_version_at(&site.php, &php_root)?;
        }
        let quota = match *account_pool {
            None => {
                let dedicated = dedicated_pools.contains(&site.user)
                    || (slice_units.contains(&site.user)
                        && crate::site::account_php::rebuild_uses_dedicated_pool(fs, &site.user)?);
                let mut pool = if dedicated {
                    crate::site::account_php::pool_path(&site.user, &site.php)
                } else {
                    pool_path(&site.user, &site.php)
                };
                if *suspended {
                    pool.set_extension("off");
                } else if dedicated {
                    desired
                        .dedicated_live
                        .insert(site.user.clone(), site.php.clone());
                }
                desired.add(
                    pool,
                    DesiredFile::Pool {
                        user: site.user.clone(),
                        php: site.php.clone(),
                        preserve_logs,
                        dedicated,
                    },
                )?;
                desired.pool_users.insert(&site.user);
                let quota = vhost_quota_for_uid(fs, &site.user, *uid)?;
                *account_pool = Some((site.php.as_str(), quota));
                quota
            }
            Some((php, quota)) if php == site.php => quota,
            Some(_) => {
                return Err(ResponseError::new(
                    ErrorCode::Validation,
                    "sites on one account must use the same PHP version",
                ));
            }
        };
        vhosts.push(VhostInput {
            site,
            suspended: *suspended,
            quota,
        });
    }

    let inspected = run_plan_workers(vhosts.len(), |index, workers| {
        let domains = validate::DomainValidator::new(&read_env);
        let size = vhosts.len().div_ceil(workers);
        let start = index * size;
        vhosts[start..(start + size).min(vhosts.len())]
            .iter()
            .map(|input| {
                check_deadline(deadline)?;
                let site = input.site;
                let (domain, aliases) = domains.site_names(&site.domain, &site.aliases)?;
                let pointers = site
                    .pointers
                    .iter()
                    .map(|name| domains.validate(name))
                    .collect::<Result<Vec<_>, _>>()?;
                let path = vhost_path(&domain);
                let saved = path.with_extension("off");
                // Keep all candidates from the locked directory inventory.
                // The readers still verify the configuration trust and owner.
                let existing = [path.as_path(), saved.as_path()]
                    .into_iter()
                    .filter(|path| {
                        path.file_name().is_some_and(|name| {
                            vhost_names
                                .binary_search_by(|entry| entry.as_os_str().cmp(name))
                                .is_ok()
                        })
                    });
                let traffic_id = existing_traffic_id(fs, &site.user, &domain, existing.clone())?;
                let (rules, stage_rules) = if has_rules_state
                    || site.site_tools.is_some()
                    || !site.protected_paths.is_empty()
                {
                    hosting_tools::rebuild_rules(
                        fs,
                        &site.user,
                        &domain,
                        site.site_tools.as_ref(),
                        &site.protected_paths,
                        existing.clone(),
                    )?
                } else {
                    (None, false)
                };
                let page_cache = match site.page_cache_mb {
                    Some(size) if size != 0 => page_cache::configured(
                        page_cache::read(fs, &site.user, &domain)?,
                        size,
                        site.page_cache_wordpress,
                    )?,
                    _ => None,
                };
                let webp = existing.count() != 0
                    && crate::site::images::webp_enabled(fs, &site.user, &domain)?;
                Ok(InspectedSite {
                    site: Arc::new(HostedSite {
                        user: site.user.clone(),
                        rules,
                        domain,
                        aliases,
                        pointers,
                        waf: site.waf.clone(),
                        preserve_logs,
                        waf_enabled,
                        quota: input.quota,
                        page_cache,
                        webp,
                    }),
                    path,
                    traffic_id,
                    stage_rules,
                    suspended: input.suspended,
                })
            })
            .collect::<Result<Vec<_>, _>>()
    })?;
    for InspectedSite {
        site: hosted,
        path: mut normal,
        traffic_id,
        stage_rules,
        suspended,
    } in inspected.into_iter().flatten()
    {
        check_deadline(deadline)?;
        for name in std::iter::once(&hosted.domain)
            .chain(&hosted.aliases)
            .chain(&hosted.pointers)
        {
            if !desired.names.insert(name.clone()) {
                return Err(ResponseError::new(
                    ErrorCode::Validation,
                    format!("duplicate site name or alias: {name}"),
                ));
            }
        }
        if stage_rules {
            desired.rules.push(hosted.clone());
        }
        if hosted.page_cache.is_some() {
            desired.caches.push(hosted.clone());
        }
        if suspended {
            desired.add(
                normal.clone(),
                DesiredFile::Vhost {
                    site: hosted.clone(),
                    suspended: true,
                    create_request: None,
                    traffic_id: None,
                },
            )?;
            normal.set_extension("off");
        }
        desired.add(
            normal,
            DesiredFile::Vhost {
                site: hosted,
                suspended: false,
                create_request: None,
                traffic_id,
            },
        )?;
    }
    Ok(desired)
}

fn existing_traffic_id<'a>(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    paths: impl IntoIterator<Item = &'a Path>,
) -> Result<Option<String>, ResponseError> {
    let mut existing = None;
    // Rebuild can move the normal vhost between the live and saved paths.
    for path in paths {
        let file = match fs.open_trusted_file(path, 0o022) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound || untrusted_config(&error) => {
                continue;
            }
            Err(error) => return Err(fs_error(error)),
        };
        let mut file = BufReader::new(file);
        let header = file.fill_buf().map_err(fs_error)?;
        if !header.starts_with(MANAGED_MARKER) || !vhost_owned_by(header, user) {
            continue;
        }
        // The suspension marker occupies the same line as the traffic marker.
        let Some(id) = crate::traffic::logging_id(header).map(str::to_owned) else {
            continue;
        };
        let mut config = String::new();
        file.read_to_string(&mut config).map_err(fs_error)?;
        if server_names(&config).first().map(String::as_str) != Some(domain) {
            continue;
        }
        if existing.as_ref().is_some_and(|previous| previous != &id) {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                format!("conflicting traffic log identifiers for {domain}"),
            ));
        }
        existing = Some(id);
    }
    Ok(existing)
}

#[derive(Default)]
struct Plan {
    create: BTreeMap<PathBuf, DesiredFile>,
    change: BTreeMap<PathBuf, DesiredFile>,
    delete: Vec<PathBuf>,
    unmanaged: Vec<String>,
    unmanaged_saved_vhosts: HashSet<PathBuf>,
    retained_vhosts: Vec<PathBuf>,
    retained_live_pools: BTreeMap<String, (PathBuf, DesiredFile)>,
    dedicated_live: BTreeMap<String, String>,
    rules: Vec<Arc<HostedSite>>,
    caches: Vec<Arc<HostedSite>>,
}

#[derive(Clone, Copy)]
enum ConfigKind {
    Vhost,
    Pool,
    DedicatedPool,
}

fn plan(
    fs: &FsRoot,
    state: &RebuildState,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Sync,
) -> Result<Plan, ResponseError> {
    let vhost_dir = Path::new(SITES_DIR);
    let vhost_names = config_names(fs, vhost_dir)?;
    let mut desired = index_desired(fs, state, &vhost_names, deadline, read_env)?;
    let mut plan = Plan {
        dedicated_live: std::mem::take(&mut desired.dedicated_live),
        ..Plan::default()
    };
    plan.compare_directory(
        fs,
        vhost_dir,
        vhost_names,
        ConfigKind::Vhost,
        &mut desired,
        deadline,
    )?;
    for version in config_names(fs, Path::new(PHP_ROOT))? {
        check_deadline(deadline)?;
        if let Some(version) = version
            .to_str()
            .filter(|name| validate::php_version_name(name).is_ok())
        {
            // Removed versions can leave stale pool files behind.
            let directory = pool_directory(version);
            plan.compare_directory(
                fs,
                &directory,
                config_names(fs, &directory)?,
                ConfigKind::Pool,
                &mut desired,
                deadline,
            )?;
            let directory = crate::site::account_php::directory(version);
            plan.compare_directory(
                fs,
                &directory,
                config_names(fs, &directory)?,
                ConfigKind::DedicatedPool,
                &mut desired,
                deadline,
            )?;
        }
    }
    if let Some(path) = crate::phpmyadmin::managed_pool_update(fs)? {
        plan.change.insert(path, DesiredFile::PhpMyAdminPool);
    }
    plan.create = desired.files;
    plan.rules = desired.rules;
    plan.caches = desired.caches;
    plan.validate_new_configs(fs, deadline)?;
    if (!desired.names.is_empty() && !plan.unmanaged_saved_vhosts.is_empty())
        || plan
            .delete
            .iter()
            .any(|path| path.parent() == Some(Path::new(SITES_DIR)))
    {
        let rendered_vhosts = plan
            .create
            .iter()
            .chain(&plan.change)
            .filter(|(_, file)| file.vhost_owner().is_some())
            .map(|(path, file)| (path.as_path(), file))
            .collect();
        nginx::check_includes(
            fs,
            &plan.retained_vhosts,
            &rendered_vhosts,
            &plan.delete,
            &plan.unmanaged_saved_vhosts,
            &desired.names,
            deadline,
        )?;
    }
    check_deadline(deadline)?;
    Ok(plan)
}

impl Plan {
    fn validate_new_configs(&self, fs: &FsRoot, deadline: Instant) -> Result<(), ResponseError> {
        // New pools without saved logging state share a template for each PHP
        // version and service mode. Apply renders and validates every pool.
        let mut pools = HashSet::new();
        let files: Vec<_> = self
            .create
            .values()
            .filter(|file| match file {
                DesiredFile::Pool {
                    php,
                    dedicated,
                    preserve_logs: false,
                    ..
                } => pools.insert((php.as_str(), *dedicated)),
                _ => true,
            })
            .collect();
        run_plan_workers(files.len(), |index, workers| {
            // Paths sort by service. Interleave them so each worker gets both
            // vhosts and the smaller PHP pools.
            for file in files.iter().skip(index).step_by(workers) {
                check_deadline(deadline)?;
                file.render(fs)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    fn response(&self) -> Value {
        json!({
            "create": self.create.keys().collect::<Vec<_>>(),
            "change": self.change.keys().collect::<Vec<_>>(),
            "delete": self.delete,
            "unmanaged": self.unmanaged,
        })
    }

    fn prepare(self, fs: &FsRoot, deadline: Instant) -> Result<Option<ConfigTxn>, ResponseError> {
        let mut txn = ConfigTxn::for_rebuild(fs.clone());
        for site in &self.caches {
            check_deadline(deadline)?;
            if let Some(policy) = &site.page_cache {
                page_cache::stage_storage(fs, &mut txn, &site.user, &site.domain, policy.size_mb)?;
            }
        }
        if self.create.is_empty()
            && self.change.is_empty()
            && self.delete.is_empty()
            && self.rules.is_empty()
            && self.dedicated_live.is_empty()
        {
            return Ok((!txn.is_empty()).then_some(txn));
        }
        let pruned_vhosts = self
            .delete
            .iter()
            .map(PathBuf::as_path)
            .filter(|path| is_live_vhost(path))
            .collect();
        crate::appinstall::stage_pruned_workers(fs, &mut txn, &pruned_vhosts, deadline)?;
        let mut nginx = Vec::new();
        let mut nginx_paths = HashSet::new();
        for site in &self.rules {
            check_deadline(deadline)?;
            if let Some(rules) = &site.rules {
                nginx.extend(hosting_tools::stage_rules(
                    fs,
                    &mut txn,
                    &site.user,
                    &site.domain,
                    rules,
                    true,
                )?);
                nginx_paths.insert(vhost_path(&site.domain));
            }
        }
        crate::hosted_runtime::stage_pruned(fs, &mut txn, &pruned_vhosts, &mut nginx)?;
        let mut php = BTreeMap::<String, (Vec<PathBuf>, bool)>::new();
        let mut live_removals = HashSet::new();
        for path in &self.delete {
            check_deadline(deadline)?;
            if let Some((version, user)) = live_pool(path)
                && php_binary_exists(fs, version)?
            {
                live_removals.insert(user.to_owned());
            }
        }
        // A correctly rendered destination still needs to take over the
        // listener if deleting a live pool from another installed version.
        let retained_destinations = self
            .retained_live_pools
            .into_iter()
            .filter(|(user, _)| live_removals.contains(user))
            .map(|(_, (path, file))| (path, Some(file), false));
        let configs = self
            .create
            .into_iter()
            .map(|(path, file)| (path, Some(file), true))
            .chain(
                self.change
                    .into_iter()
                    .map(|(path, file)| (path, Some(file), false)),
            )
            .chain(retained_destinations)
            .chain(self.delete.into_iter().map(|path| (path, None, false)));
        let mut dedicated_changed = BTreeSet::new();
        for (path, file, creating) in configs {
            check_deadline(deadline)?;
            let removing = file.is_none();
            if !removing
                && let Some((version, user)) = live_pool(&path)
                && (creating || live_removals.contains(user))
            {
                txn.require_php_destination(version);
            }
            match file {
                Some(file) => txn.stage_rendered(
                    &path,
                    move |fs| {
                        file.render(fs)
                            .map(String::into_bytes)
                            .map_err(|error| io::Error::other(error.message))
                    },
                    0o644,
                    agent_owner(),
                ),
                None => txn.stage_removal(&path),
            }
            .map_err(fs_error)?;
            if path.parent() == Some(Path::new(SITES_DIR)) {
                if is_live_vhost(&path) {
                    nginx_paths.insert(path);
                }
            } else if let Some((version, user)) = crate::site::account_php::pool_identity(&path) {
                dedicated_changed.insert((user.to_owned(), version.to_owned()));
            } else if path.extension().is_some_and(|ext| ext == "conf") {
                let version = path
                    .ancestors()
                    .nth(3)
                    .and_then(Path::file_name)
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| fs_error(io::Error::other("invalid rebuild pool path")))?;
                if !php_binary_exists(fs, version)? {
                    if removing && live_pool(&path).is_some() {
                        txn.check_uninstalled_php_version(version);
                        continue;
                    }
                    return Err(ResponseError::new(
                        ErrorCode::Conflict,
                        format!("cannot validate PHP-FPM pool {}", path.display()),
                    ));
                }
                let (paths, has_removals) = php.entry(version.to_owned()).or_default();
                paths.push(path);
                *has_removals |= removing;
            }
        }
        for (user, version) in &self.dedicated_live {
            if !crate::site::account_php::unit_matches(fs, user, version)? {
                dedicated_changed.insert((user.clone(), version.clone()));
            }
        }
        for (user, version) in dedicated_changed {
            let live = self.dedicated_live.get(&user) == Some(&version);
            crate::site::account_php::stage_unit(fs, &mut txn, &user, &version, live)?;
        }
        for (version, (mut paths, has_removals)) in php {
            if has_removals {
                paths.extend(txn.stage_php_probe(&version).map_err(fs_error)?);
            }
            txn.test(php_test(&version));
            txn.reload_for(php_command("restart", &version), paths)
                .map_err(fs_error)?;
        }
        nginx.extend(nginx_paths);
        if !nginx.is_empty() {
            txn.reload_for(nginx_command("reload"), nginx)
                .map_err(fs_error)?;
            if crate::modsecurity::enabled(fs)? {
                crate::modsecurity::require_audit_storage(&mut txn);
            }
            test_nginx(&mut txn);
        }
        Ok((!txn.is_empty()).then_some(txn))
    }

    fn compare_directory(
        &mut self,
        fs: &FsRoot,
        directory: &Path,
        names: Vec<OsString>,
        kind: ConfigKind,
        desired: &mut Desired<'_>,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        let marker = match kind {
            ConfigKind::Vhost => MANAGED_MARKER,
            ConfigKind::Pool | ConfigKind::DedicatedPool => POOL_MARKER,
        };
        for name in names {
            check_deadline(deadline)?;
            let path = directory.join(&name);
            let extension = path.extension().and_then(|ext| ext.to_str());
            if !matches!(extension, Some("conf" | "off"))
                || (matches!(kind, ConfigKind::Pool)
                    && !name.as_encoded_bytes().starts_with(b"lp-"))
                || (matches!(kind, ConfigKind::DedicatedPool)
                    && crate::site::account_php::pool_identity(&path).is_none())
            {
                continue;
            }
            let mut file = match fs.open_trusted_file(&path, 0o022) {
                Ok(file) => Some(BufReader::new(file)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) if untrusted_config(&error) => None,
                Err(error) => return Err(fs_error(error)),
            };
            let candidate = desired.files.remove(&path);
            if let Some(file) = &mut file
                && path.to_str().is_some()
            {
                let header = file.fill_buf().map_err(fs_error)?;
                // Legacy ownership is sufficient only at an expected path for that account.
                let same_owner = candidate
                    .as_ref()
                    .and_then(DesiredFile::vhost_owner)
                    .is_some_and(|user| vhost_owned_by(header, user));
                if header.starts_with(marker) || same_owner {
                    match candidate {
                        Some(mut candidate) => {
                            if same_owner
                                && let DesiredFile::Vhost {
                                    suspended: false,
                                    create_request,
                                    ..
                                } = &mut candidate
                            {
                                *create_request =
                                    read_create_request(file.get_ref()).map_err(fs_error)?;
                            }
                            let rendered = candidate.render(fs)?;
                            let contents = rendered.as_bytes();
                            let mut existing = Vec::new();
                            file.take(contents.len() as u64 + 1)
                                .read_to_end(&mut existing)
                                .map_err(fs_error)?;
                            if existing != contents {
                                self.change.insert(path, candidate);
                            } else if matches!(kind, ConfigKind::Vhost) && extension == Some("conf")
                            {
                                self.retained_vhosts.push(path);
                            } else if let Some((_, user)) = live_pool(&path) {
                                self.retained_live_pools
                                    .insert(user.to_owned(), (path, candidate));
                            }
                        }
                        None => self.delete.push(path),
                    }
                    continue;
                }
            }

            let live_account_pool = matches!(kind, ConfigKind::Pool)
                && name
                    .to_str()
                    .and_then(|name| name.strip_prefix("lp-"))
                    .and_then(|name| name.strip_suffix(".conf"))
                    .is_some_and(|user| desired.pool_users.contains(user));
            if candidate.is_some() || live_account_pool {
                return Err(unmanaged_conflict(&path));
            }
            if matches!(kind, ConfigKind::Vhost) {
                if extension == Some("conf") {
                    self.retained_vhosts.push(path.clone());
                    if !desired.names.is_empty() {
                        let target = if file.is_some() {
                            path.clone()
                        } else {
                            fs.resolved_config_path(&path)
                                .map_err(|error| nginx::include_error(&path, error))?
                        };
                        nginx::check_server_names(fs, &path, &target, &desired.names, deadline)?;
                    }
                } else {
                    self.unmanaged_saved_vhosts.insert(path.clone());
                }
            }
            self.unmanaged.push(path.display().to_string());
        }
        Ok(())
    }
}

fn is_live_vhost(path: &Path) -> bool {
    path.parent() == Some(Path::new(SITES_DIR))
        && path
            .extension()
            .is_some_and(|extension| extension == "conf")
}

fn live_pool(path: &Path) -> Option<(&str, &str)> {
    let version = path.ancestors().nth(3)?.file_name()?.to_str()?;
    let user = path
        .file_name()?
        .to_str()?
        .strip_prefix("lp-")?
        .strip_suffix(".conf")?;
    (validate::php_version_name(version).is_ok()
        && validate::account_name(user).is_ok()
        && path == pool_path(user, version))
    .then_some((version, user))
}

fn config_names(fs: &FsRoot, directory: &Path) -> Result<Vec<OsString>, ResponseError> {
    match fs.protected_names(directory) {
        Ok(names) => Ok(names),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(fs_error(error)),
    }
}

fn untrusted_config(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput
    ) || matches!(
        error.raw_os_error(),
        Some(nix::libc::ELOOP | nix::libc::ENXIO)
    )
}

fn unmanaged_conflict(path: &Path) -> ResponseError {
    ResponseError::new(
        ErrorCode::Conflict,
        format!(
            "desired configuration conflicts with unmanaged file {}",
            path.display()
        ),
    )
}

fn check_deadline(deadline: Instant) -> Result<(), ResponseError> {
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    Ok(())
}

fn fs_error(error: io::Error) -> ResponseError {
    ResponseError::new(
        ErrorCode::Internal,
        format!("cannot plan configuration rebuild: {error}"),
    )
}
