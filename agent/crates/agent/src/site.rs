use std::{
    collections::{HashMap, HashSet},
    env,
    fs::File,
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::time::{ClockId, clock_gettime};
use nix::unistd::{getegid, geteuid};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::{
    account::{config_error, ready_account, site_owner},
    command::{Command, CommandRunner},
    config_txn::{ConfigGuard, ConfigTxn},
    fs_root::{FsRoot, Owner, SiteDocroot},
    operations::{Operations, timed_out},
    system_info::PHP_ROOT,
    templates::{
        MANAGED_MARKER, POINTERS_MARKER, POOL_MARKER, SITES_DIR, SUSPENDED_MARKER, SiteAttachments,
        SiteTemplates, pool_path, render_php_pool, render_vhost, vhost_owned_by, vhost_path,
    },
};

#[cfg(test)]
mod tests;

pub(crate) mod error_logs;
pub(crate) mod hosting_tools;
pub(crate) mod images;
pub(crate) mod page_cache;
pub(crate) mod ssl;
pub(crate) mod waf;

const CONFIG_TIMEOUT: Duration = Duration::from_secs(10);
const CREATE_MARKER: &str = "# lpanel-create-request: ";

pub(crate) fn stage_quota(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    policy: crate::account_quota::VhostQuota,
    deadline: Instant,
) -> Result<Vec<PathBuf>, ResponseError> {
    let vhosts = hosted_vhosts(fs, deadline, Some(user))?;
    let mut live = Vec::new();
    for vhost in vhosts
        .iter()
        .filter(|vhost| vhost.owner.as_deref() == Some(user))
    {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let domain = vhost
            .names
            .first()
            .ok_or_else(|| conflict("managed site has no server name"))?;
        managed_vhost(&vhosts, user, domain)?;
        if vhost
            .names
            .iter()
            .any(|name| validate::normalize_domain(name).as_ref().ok() != Some(name))
        {
            return Err(conflict("managed site has invalid server names"));
        }
        let mut rendered = crate::templates::render_vhost_for_quota(
            fs,
            user,
            domain,
            vhost.attachments(),
            vhost.suspended,
            policy,
        )?;
        crate::traffic::preserve_logging(
            fs,
            &mut rendered.contents,
            domain,
            vhost.traffic_id.as_deref(),
        )?;
        append_create_marker(&mut rendered.contents, vhost.create_request.as_deref());
        let mut previous = Vec::new();
        fs.open_trusted_file(&vhost.path, 0o022)
            .and_then(|file| {
                file.take(rendered.contents.len() as u64 + 1)
                    .read_to_end(&mut previous)
            })
            .map_err(fs_error)?;
        if previous != rendered.contents.as_bytes() {
            if vhost.path == rendered.path {
                txn.stage(&vhost.path, rendered.contents, 0o644, agent_owner())
                    .map_err(fs_error)?;
                live.push(vhost.path.clone());
            } else {
                txn.stage_saved_vhost_with_live_dependencies(
                    &vhost.path,
                    rendered.contents,
                    0o644,
                    agent_owner(),
                )
                .map_err(fs_error)?;
            }
        }
    }
    Ok(live)
}

pub(crate) fn stage_suspension(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    suspended: bool,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    let vhosts = hosted_vhosts(fs, deadline, Some(user))?;
    let by_path: HashMap<_, _> = vhosts
        .iter()
        .map(|vhost| (vhost.path.as_path(), vhost))
        .collect();
    let mut changes = Vec::new();
    let shared_logging = vhosts
        .iter()
        .any(|vhost| vhost.owner.as_deref() == Some(user) && vhost.traffic_id.is_some());
    let mut prepare_logs = false;
    for vhost in &vhosts {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        if vhost.owner.as_deref() != Some(user) {
            continue;
        }
        let enabled = vhost.path.with_extension("conf");
        let disabled = vhost.path.with_extension("off");
        let active = by_path.get(enabled.as_path()).copied();
        let saved = by_path.get(disabled.as_path()).copied();
        let (normal, page) = vhost_pair(active, saved)?;
        if normal.path != vhost.path
            || (page.is_some() && suspended)
            || (saved.is_none() && !suspended)
        {
            continue;
        }
        if suspended {
            let domain = normal
                .names
                .first()
                .ok_or_else(|| conflict("managed site has no server name"))?;
            if vhost_path(domain) != enabled
                || normal
                    .names
                    .iter()
                    .any(|name| validate::normalize_domain(name).as_ref().ok() != Some(name))
            {
                return Err(conflict("managed site has invalid server names"));
            }
            let rendered = render_vhost(fs, user, domain, normal.attachments(), true)?;
            if saved.is_none() {
                stage_copy(fs, txn, &enabled, &disabled)?;
            }
            txn.stage(&enabled, rendered.contents, 0o644, agent_owner())
                .map_err(fs_error)?;
            changes.push(enabled);
            if saved.is_none() {
                changes.push(disabled);
            }
        } else {
            if let Some(id) = &normal.traffic_id
                && !normal.error_logging
            {
                let domain = normal
                    .names
                    .first()
                    .ok_or_else(|| conflict("managed site has no server name"))?;
                let mut contents = String::new();
                fs.open_trusted_file(&disabled, 0o022)
                    .and_then(|mut file| file.read_to_string(&mut contents))
                    .map_err(fs_error)?;
                error_logs::configure(&mut contents, domain, id);
                txn.stage(&enabled, contents, 0o644, agent_owner())
                    .map_err(fs_error)?;
                prepare_logs = true;
            } else if !shared_logging
                || !error_logs::stage_pool_log_fallback(fs, txn, &disabled, &enabled)?
            {
                stage_copy(fs, txn, &disabled, &enabled)?;
            }
            txn.stage_removal(&disabled).map_err(fs_error)?;
            changes.extend([enabled, disabled]);
        }
    }
    if prepare_logs {
        txn.test(error_logs::storage_command());
    }
    let mut pool_changed = false;
    if !suspended {
        // Restore the pool before applying the normal vhosts.
        pool_changed = stage_pool_suspension(fs, txn, user, false, !changes.is_empty())?;
    }
    if !changes.is_empty() {
        if !suspended && crate::modsecurity::enabled(fs)? {
            crate::modsecurity::require_audit_storage(txn);
        }
        test_nginx(txn);
        // Replace workers holding open connections to the old vhosts.
        txn.reload_for(nginx_command("restart"), &changes)
            .map_err(fs_error)?;
    }
    if suspended {
        pool_changed = stage_pool_suspension(fs, txn, user, true, false)?;
    }
    let workers_changed =
        crate::appinstall::stage_account_workers(fs, txn, user, suspended, None, |domain| {
            managed_vhost(&vhosts, user, domain).is_ok()
        })?;
    let runtime_changed =
        suspended && crate::hosted_runtime::stage_account_suspension(fs, txn, user)?;
    Ok(!changes.is_empty() || pool_changed || workers_changed || runtime_changed)
}

fn stage_copy(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    source: &Path,
    target: &Path,
) -> Result<(), ResponseError> {
    let mut file = fs.open_trusted_file(source, 0o022).map_err(fs_error)?;
    let metadata = file.metadata().map_err(fs_error)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(fs_error)?;
    txn.stage(
        target,
        bytes,
        metadata.mode() & 0o7777,
        Owner {
            uid: metadata.uid(),
            gid: metadata.gid(),
        },
    )
    .map_err(fs_error)
}

fn stage_pool_suspension(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    suspended: bool,
    restoring_vhosts: bool,
) -> Result<bool, ResponseError> {
    let Some(pool) = account_pool(fs, user)? else {
        return Ok(false);
    };
    if pool.disabled() == suspended && !restoring_vhosts {
        return Ok(false);
    }
    let installed = php_binary_exists(fs, &pool.version)?;
    if !installed && !suspended {
        return Err(conflict(
            "the account PHP-FPM pool has no installed validator",
        ));
    }
    let live = if pool.dedicated {
        account_php::pool_path(user, &pool.version)
    } else {
        pool_path(user, &pool.version)
    };
    let saved = live.with_extension("off");
    stage_copy(fs, txn, &pool.path, if suspended { &saved } else { &live })?;
    let moving = pool.disabled() != suspended;
    if moving {
        txn.stage_removal(&pool.path).map_err(fs_error)?;
    }
    if pool.dedicated {
        account_php::stage_unit(fs, txn, user, &pool.version, !suspended)?;
        return Ok(true);
    }
    if !installed {
        txn.check_uninstalled_php_pool(user, pool.version);
        return Ok(true);
    }
    // PHP-FPM requires at least one pool in its live configuration.
    let probe = txn.stage_php_probe(&pool.version).map_err(fs_error)?;
    txn.test(php_test(&pool.version));
    txn.apply_php_pool(
        php_command(if suspended { "restart" } else { "start" }, &pool.version),
        &live,
        moving
            .then_some(saved.as_path())
            .into_iter()
            .chain(probe.as_deref()),
    )
    .map_err(fs_error)?;
    Ok(true)
}

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Create,
    Delete,
    Inspect,
    PhpPool,
    SetPhp,
    Webdav,
}

#[derive(Clone, Copy, PartialEq)]
enum PoolChanges {
    Preserve,
    Reload,
    Restart,
}

pub(crate) async fn dispatch(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_with_env(ops, action, params, deadline, |key| env::var(key)).await
}

pub(crate) async fn dispatch_with_env(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + 'static,
) -> Result<Value, ResponseError> {
    let mut params = params.clone();
    let dispatch_deadline = match action {
        Action::Inspect | Action::PhpPool => None,
        _ => validate::take_dispatch_deadline(&mut params)?,
    };
    let preserve_php_pool = match action {
        Action::Create | Action::Delete => validate::take_preserve_php_pool(&mut params)?,
        _ => false,
    };
    let graceful_php = match action {
        Action::Create | Action::Delete | Action::SetPhp => {
            validate::take_graceful_php(&mut params)?
        }
        _ => false,
    };
    let pool_changes = if preserve_php_pool {
        PoolChanges::Preserve
    } else if graceful_php {
        PoolChanges::Reload
    } else {
        PoolChanges::Restart
    };
    let fs = ops.fs.clone();
    let runner = ops.runner.clone();
    let recovery = ops.recovery.clone();
    let reservations = ops.issuance_reservations.clone();
    let ops = ops.clone();
    // Keep discovery, validation and mutation serialized with account ops and
    // activation. Losing the RPC waiter must leave rollback running.
    tokio::spawn(async move {
        let _schedules = if matches!(action, Action::Delete) {
            let (user, domain) =
                validate::site_delete_params(&params, &fs.system_path("/etc/passwd"))?;
            let domain = validate::normalize_domain(domain)?;
            Some(
                crate::appinstall::lock_schedule_account(&ops, user, Some(&domain), deadline)
                    .await?,
            )
        } else {
            None
        };
        let guard = ConfigGuard::acquire(&fs, runner.as_ref(), deadline, &recovery)
            .await
            .map_err(config_error)?;
        // Inspect takes the same guard. Once a cutoff passes it can see the
        // settled result of all earlier attempts, including delayed requests.
        check_dispatch_deadline(dispatch_deadline)?;
        let discovery_fs = fs.clone();
        let (txn, result) = tokio::task::spawn_blocking(move || {
            let passwd = fs.system_path("/etc/passwd");
            match action {
                Action::Create => {
                    let params = validate::site_create_params(&params, &passwd)?;
                    let templates = SiteTemplates::with_system_domains(
                        &fs,
                        params.user,
                        params.domain,
                        &params.aliases,
                        params.php,
                        read_env,
                    )?;
                    reservations.check_available(templates.names())?;
                    prepare_create(&fs, &templates, &params, pool_changes, deadline)
                }
                Action::Delete => {
                    let (user, domain) = validate::site_delete_params(&params, &passwd)?;
                    let domain = validate::normalize_domain(domain)?;
                    prepare_delete(&fs, user, &domain, pool_changes, deadline)
                        .map(|(txn, result)| (Some(txn), result))
                }
                Action::Inspect => {
                    let (user, domain) = validate::site_delete_params(&params, &passwd)?;
                    let domain = validate::normalize_domain(domain)?;
                    reservations.check_available([domain.as_str()])?;
                    inspect(&fs, user, &domain, deadline).map(|result| (None, result))
                }
                Action::PhpPool => {
                    let user = validate::account_state_params(&params, &passwd)?;
                    let (_, suspended) = ready_account(&fs, user)?;
                    if suspended {
                        return Err(conflict("reactivate the account before creating a site"));
                    }
                    let pool = account_pool(&fs, user)?;
                    if pool.as_ref().is_some_and(Pool::disabled) {
                        return Err(conflict("the account's PHP-FPM pool is disabled"));
                    }
                    Ok((None, json!({"php": pool.map(|pool| pool.version)})))
                }
                Action::SetPhp => {
                    let (user, domain, php) =
                        validate::site_set_php_params(&params, &passwd, &fs.system_path(PHP_ROOT))?;
                    let txn = prepare_php_switch(&fs, user, &domain, php, graceful_php, deadline)?;
                    Ok((txn, json!({"php": php})))
                }
                Action::Webdav => {
                    let (user, domain) = validate::site_delete_params(&params, &passwd)?;
                    let domain = validate::normalize_domain(domain)?;
                    let txn = prepare_webdav(&fs, user, &domain)?;
                    Ok((txn, json!({"enabled": true})))
                }
            }
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        if matches!(action, Action::PhpPool) {
            return active_php_version(
                &discovery_fs,
                runner.as_ref(),
                result["php"].as_str(),
                deadline,
            )
            .await;
        }
        if let Some(txn) = txn {
            txn.apply_locked(&guard, runner.as_ref(), deadline, &recovery)
                .await
                .map_err(config_error)?;
        }
        Ok(result)
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

fn prepare_webdav(
    fs: &FsRoot,
    user: &str,
    domain: &str,
) -> Result<Option<ConfigTxn>, ResponseError> {
    let (_, vhost) = active_app_site(fs, user, domain)?;
    if !crate::templates::has_tls(fs, &crate::templates::certificate_dir(domain))
        .map_err(fs_error)?
    {
        return Err(conflict(
            "enable HTTPS for this site before adding a WebDAV account",
        ));
    }
    prepare_aliases(fs, user, domain, vhost.attachments(), &vhost, None)
}

async fn active_php_version(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    existing_pool: Option<&str>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let versions = if let Some(version) = existing_pool {
        vec![version.to_owned()]
    } else {
        let versions = crate::php_versions::installed(fs)?;
        match crate::php_versions::configured_default(fs)? {
            Some(version) if versions.contains(&version) => vec![version],
            _ => versions.into_iter().rev().collect(),
        }
    };
    if let Some(version) = first_active_php(fs, runner, versions, deadline).await? {
        return Ok(json!({"php": version}));
    }
    Err(conflict(if existing_pool.is_some() {
        "the account's PHP-FPM service is unavailable"
    } else {
        "no supported PHP-FPM service is active"
    }))
}

pub(crate) async fn first_active_php(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    versions: impl IntoIterator<Item = String>,
    deadline: Instant,
) -> Result<Option<String>, ResponseError> {
    for version in versions {
        if !php_binary_exists(fs, &version)? {
            continue;
        }
        let command = php_command("is-active", &version);
        let output = tokio::time::timeout_at(deadline, runner.run(&command))
            .await
            .map_err(|_| timed_out())?
            .map_err(fs_error)?;
        if output.status.success() && output.stdout == b"active\n" {
            return Ok(Some(version));
        }
    }
    Ok(None)
}

pub(crate) fn check_dispatch_deadline(cutoff: Option<u64>) -> Result<(), ResponseError> {
    if let Some(cutoff) = cutoff {
        let now =
            clock_gettime(ClockId::CLOCK_MONOTONIC).map_err(|error| fs_error(error.into()))?;
        if Duration::new(now.tv_sec() as u64, now.tv_nsec() as u32) >= Duration::from_nanos(cutoff)
        {
            return Err(ResponseError::new(
                ErrorCode::Validation,
                "site request dispatch deadline has passed",
            ));
        }
    }
    Ok(())
}

fn inspect(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let vhosts = hosted_vhosts(fs, deadline, Some(user))?;
    let (vhost, _) = match managed_vhost(&vhosts, user, domain) {
        Err(error) if matches!(error.code, ErrorCode::NotFound) => {
            return Ok(json!({"site": null}));
        }
        result => result?,
    };
    let (_, suspended) = ready_account(fs, user)?;
    if suspended != (vhost.path.extension().and_then(|ext| ext.to_str()) == Some("off")) {
        return Err(conflict(
            "vhost does not match the account suspension state",
        ));
    }
    let pool = account_pool(fs, user)?
        .filter(|pool| pool.disabled() == suspended)
        .ok_or_else(|| conflict("PHP-FPM pool does not match the account suspension state"))?;
    let attachments = vhost.attachments();
    let mut observed = json!({"aliases": attachments.aliases,
        "php": pool.version,
        "request_id": vhost.create_request,
    });
    if !attachments.pointers.is_empty() {
        observed["pointers"] = json!(attachments.pointers);
    }
    if let Some(policy) = page_cache::read(fs, user, domain)? {
        observed["page_cache_mb"] = json!(policy.size_mb);
    }
    if let Some(expiry) = ssl::reported_expiry(fs, domain)? {
        observed["expires_at"] = json!(expiry);
    }
    Ok(json!({"site": observed}))
}

fn prepare_create(
    fs: &FsRoot,
    templates: &SiteTemplates<'_>,
    params: &validate::SiteCreateParams<'_>,
    pool_changes: PoolChanges,
    deadline: Instant,
) -> Result<(Option<ConfigTxn>, Value), ResponseError> {
    let (user, php, request_id) = (params.user, params.php, params.request_id);
    let requested = unique_names(templates.names())?;
    let domain = templates.domain();
    let existing_vhosts = hosted_vhosts(fs, deadline, None)?;
    if let Some(request_id) = request_id
        && let Ok((existing, _)) = managed_vhost(&existing_vhosts, user, domain)
        && existing.create_request.as_deref() == Some(request_id)
        && existing
            .names
            .iter()
            .map(String::as_str)
            .eq(templates.names())
    {
        // The marker is published in the same verified transaction as the
        // vhost. Acquiring the guard above first recovers any interrupted write.
        let (_, suspended) = ready_account(fs, user)?;
        if account_pool(fs, user)?
            .is_some_and(|pool| pool.version == php && pool.disabled() == suspended)
            && params.initial_tools.as_ref().is_none_or(|expected| {
                hosting_tools::read(fs, user, domain).is_ok_and(|rules| &rules == expected)
            })
        {
            return Ok((
                None,
                json!({"docroot": crate::appinstall::docroot(fs, user, domain)?}),
            ));
        }
    }
    let (owner, web_gid) = site_owner(fs, user)?;
    let root = crate::appinstall::docroot(fs, user, domain)?;
    let mut vhost = templates.render_active_vhost(&root, params.initial_tools.as_ref())?;
    crate::traffic::enable_logging(&mut vhost.contents, domain, &crate::traffic::new_id()?)
        .map_err(fs_error)?;
    append_create_marker(&mut vhost.contents, request_id);
    let disabled = vhost.path.with_extension("off");
    for existing in &existing_vhosts {
        if existing.path == vhost.path
            || existing.path == disabled
            || existing.overlaps(
                requested.iter().copied(),
                crate::app_store::is_vhost(&existing.path),
            )
        {
            return Err(conflict("domain or alias is already used by a hosted site"));
        }
    }

    let pool = account_pool(fs, user)?;
    if pool_changes == PoolChanges::Preserve && pool.as_ref().is_none_or(Pool::disabled) {
        return Err(php_pool_required());
    }
    if pool.as_ref().is_some_and(|pool| pool.version != php) {
        return Err(conflict(
            "the account already has a pool for a different PHP version",
        ));
    }
    let docroot_stage = SiteDocroot {
        user: user.to_owned(),
        domain: domain.to_owned(),
        owner,
        web_gid,
    };
    let mut txn = ConfigTxn::new(fs.clone());
    txn.require_active_services();
    if !docroot_stage.exists(fs).map_err(fs_error)? {
        txn.set_site_docroot(docroot_stage);
    }
    let agent = agent_owner();
    txn.stage(&vhost.path, vhost.contents, 0o644, agent)
        .map_err(fs_error)?;
    let mut paths = vec![vhost.path];
    for sibling in existing_vhosts.iter().filter(|site| {
        site.owner.as_deref() == Some(user)
            && site
                .path
                .extension()
                .is_some_and(|extension| extension == "conf")
            && !site.error_logging
            && !site.suspended
    }) {
        if error_logs::stage_pool_log_fallback(fs, &mut txn, &sibling.path, &sibling.path)? {
            paths.push(sibling.path.clone());
        }
    }
    txn.test(error_logs::storage_command());
    test_nginx(&mut txn);
    if pool.is_some() {
        txn.check_existing_php_pool(user);
    } else {
        let mut pool = templates.render_pool()?;
        error_logs::configure_pool(&mut pool.contents, user, owner.uid);
        if account_php::enabled(fs, user)? {
            account_php::stage_pool(fs, &mut txn, user, php, &pool.contents, false)?;
        } else {
            txn.stage(&pool.path, pool.contents, 0o644, agent)
                .map_err(fs_error)?;
            add_php_apply(&mut txn, &pool.path, php, pool_changes)?;
        }
    }
    if let Some(rules) = &params.initial_tools {
        paths.extend(hosting_tools::stage_rules(
            fs, &mut txn, user, domain, rules, true,
        )?);
    }
    txn.reload_for(nginx_command("reload"), paths)
        .map_err(fs_error)?;
    Ok((Some(txn), json!({"docroot": root})))
}

fn prepare_delete(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    pool_changes: PoolChanges,
    deadline: Instant,
) -> Result<(ConfigTxn, Value), ResponseError> {
    if crate::appinstall::wordpress_copy_gate_pending(fs, user)? {
        return Err(conflict("A WordPress copy or recovery is pending."));
    }
    let vhosts = hosted_vhosts(fs, deadline, Some(user))?;
    let (vhost, suspended) = managed_vhost(&vhosts, user, domain)?;
    crate::mail::require_empty(fs, user, Some(domain))?;
    let pool = if pool_changes == PoolChanges::Preserve {
        None
    } else {
        account_pool(fs, user)?
    };
    let shared_pool = vhosts.iter().any(|other| {
        other.owner.as_deref() == Some(user)
            && other.path != vhost.path
            && suspended.is_none_or(|page| other.path != page.path)
    });
    let mut txn = ConfigTxn::new(fs.clone());
    txn.stage_removal(&vhost.path).map_err(fs_error)?;
    test_nginx(&mut txn);
    let mut paths = vec![vhost.path.clone()];
    if let Some(page) = suspended {
        txn.stage_removal(&page.path).map_err(fs_error)?;
        paths.push(page.path.clone());
    }
    ssl::stage_removal(fs, &mut txn, domain, &mut paths)?;
    hosting_tools::stage_site_removal(fs, &mut txn, user, domain, &mut paths)?;
    crate::appinstall::stage_site_removal(fs, &mut txn, user, domain, &mut paths)?;
    crate::hosted_runtime::stage_site_removal(fs, &mut txn, user, domain, &mut paths)?;
    crate::ftp::stage_removal(fs, &mut txn, user, Some(domain))?;
    txn.reload_for(nginx_command("reload"), paths)
        .map_err(fs_error)?;
    if let Some(pool) = pool.filter(|_| !shared_pool) {
        txn.stage_removal(&pool.path).map_err(fs_error)?;
        if pool.dedicated {
            account_php::stage_unit(fs, &mut txn, user, &pool.version, false)?;
        } else if !pool.disabled() {
            // Package removal can leave the pool file behind without a validator.
            if php_binary_exists(fs, &pool.version)? {
                add_php_apply(&mut txn, &pool.path, &pool.version, pool_changes)?;
            } else {
                txn.check_uninstalled_php_pool(user, pool.version);
            }
        }
    }
    Ok((txn, json!({"deleted": true})))
}

fn prepare_php_switch(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    php: &str,
    graceful_php: bool,
    deadline: Instant,
) -> Result<Option<ConfigTxn>, ResponseError> {
    let (owner, suspended) = ready_account(fs, user)?;
    let vhosts = hosted_vhosts(fs, deadline, Some(user))?;
    managed_vhost(&vhosts, user, domain)?;
    let old = account_pool(fs, user)?
        .ok_or_else(|| ResponseError::new(ErrorCode::NotFound, "managed PHP-FPM pool not found"))?;
    if old.disabled() != suspended {
        return Err(conflict(
            "PHP-FPM pool does not match the account suspension state",
        ));
    }
    if !php_binary_exists(fs, php)? {
        return Err(ResponseError::new(
            ErrorCode::Validation,
            "php: FPM version is not installed",
        ));
    }
    if old.version == php {
        return Ok(None);
    }
    if crate::appinstall::wordpress::core_update_pending(fs, user)? {
        return Err(conflict("A WordPress core update or recovery is pending."));
    }
    if crate::appinstall::wordpress_copy_gate_pending(fs, user)? {
        return Err(conflict("A WordPress copy or recovery is pending."));
    }
    let mut new = render_php_pool(user, php)?;
    let mut old_config = String::new();
    fs.open_trusted_file(&old.path, 0o022)
        .and_then(|file| file.take(64 * 1024).read_to_string(&mut old_config))
        .map_err(fs_error)?;
    if error_logs::pool_enabled(&old_config, owner.uid) {
        error_logs::configure_pool(&mut new.contents, user, owner.uid);
    }
    let mut txn = ConfigTxn::new(fs.clone());
    if graceful_php {
        txn.require_active_services();
    }
    if old.dedicated {
        if !suspended {
            crate::appinstall::stage_account_workers(
                fs,
                &mut txn,
                user,
                false,
                Some(php.to_owned()),
                |domain| {
                    managed_vhost(&vhosts, user, domain)
                        .is_ok_and(|(normal, _)| normal.path == vhost_path(domain))
                },
            )?;
        }
        account_php::stage_pool(fs, &mut txn, user, php, &new.contents, suspended)?;
        txn.stage_removal(&old.path).map_err(fs_error)?;
        account_php::stage_unit(fs, &mut txn, user, &old.version, false)?;
        return Ok(Some(txn));
    }
    if suspended {
        txn.stage(
            new.path.with_extension("off"),
            new.contents,
            0o644,
            agent_owner(),
        )
        .map_err(fs_error)?;
        txn.stage_removal(&old.path).map_err(fs_error)?;
        return Ok(Some(txn));
    }
    crate::appinstall::stage_account_workers(
        fs,
        &mut txn,
        user,
        false,
        Some(php.to_owned()),
        |domain| {
            managed_vhost(&vhosts, user, domain)
                .is_ok_and(|(normal, _)| normal.path == vhost_path(domain))
        },
    )?;
    if !php_binary_exists(fs, &old.version)? {
        txn.check_uninstalled_php_pool(user, old.version);
        let probe = txn.stage_php_probe(php).map_err(fs_error)?;
        txn.stage(&new.path, new.contents, 0o644, agent_owner())
            .map_err(fs_error)?;
        txn.stage_removal(&old.path).map_err(fs_error)?;
        txn.test_php_switch(php_test(php));
        apply_php_pool(&mut txn, &new.path, php, "reload", probe.as_deref())?;
        return Ok(Some(txn));
    }
    let old_probe = txn.stage_php_probe(&old.version).map_err(fs_error)?;
    let new_probe = txn.stage_php_probe(php).map_err(fs_error)?;
    txn.stage(&new.path, new.contents, 0o644, agent_owner())
        .map_err(fs_error)?;
    txn.stage_removal(&old.path).map_err(fs_error)?;
    txn.test_php_switch(php_test(php));
    txn.test(php_test(&old.version));
    apply_php_pool(
        &mut txn,
        &old.path,
        &old.version,
        "reload",
        old_probe.as_deref(),
    )?;
    apply_php_pool(&mut txn, &new.path, php, "reload", new_probe.as_deref())?;
    Ok(Some(txn))
}

fn alias_target<'a>(
    fs: &FsRoot,
    vhosts: &'a [Vhost],
    user: &str,
    domain: &str,
    aliases: &[String],
    pointers: Option<&[String]>,
) -> Result<(Owner, bool, &'a Vhost, Option<&'a Vhost>), ResponseError> {
    let (owner, account_suspended) = ready_account(fs, user)?;
    let (site, suspended) = managed_vhost(vhosts, user, domain)?;
    let attachments = SiteAttachments {
        aliases,
        pointers: pointers.unwrap_or(site.attachments().pointers),
    };
    unique_names(std::iter::once(domain).chain(attachments.names().map(String::as_str)))?;
    if account_suspended && site.path == vhost_path(domain) {
        return Err(conflict(
            "normal vhost is still live for a suspended account",
        ));
    }
    if vhosts.iter().any(|other| {
        other.path != site.path
            && suspended.is_none_or(|page| other.path != page.path)
            && (other.overlaps(attachments.names().map(String::as_str), false)
                || ((crate::app_store::is_vhost(&other.path)
                    || other.owner.as_deref().is_some_and(|owner| owner != user))
                    && other.names.iter().any(|name| {
                        attachments
                            .names()
                            .filter(|name| !site.names.contains(name))
                            .any(|requested| {
                                is_subdomain(name, requested) || is_subdomain(requested, name)
                            })
                    })))
    }) {
        return Err(conflict("domain or alias is already used by a hosted site"));
    }
    Ok((owner, account_suspended, site, suspended))
}

fn prepare_aliases(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    attachments: SiteAttachments<'_>,
    site: &Vhost,
    suspended: Option<&Vhost>,
) -> Result<Option<ConfigTxn>, ResponseError> {
    let mut rendered = render_vhost(fs, user, domain, attachments, false)?;
    crate::traffic::preserve_logging(
        fs,
        &mut rendered.contents,
        domain,
        site.traffic_id.as_deref(),
    )?;
    append_create_marker(&mut rendered.contents, site.create_request.as_deref());
    let page_config = suspended
        .map(|_| render_vhost(fs, user, domain, attachments, true))
        .transpose()?;
    let unchanged = |path: &Path, contents: &str| -> Result<bool, ResponseError> {
        let mut existing = Vec::new();
        fs.open_trusted_file(path, 0o022)
            .and_then(|file| {
                file.take(contents.len() as u64 + 1)
                    .read_to_end(&mut existing)
            })
            .map_err(fs_error)?;
        Ok(existing == contents.as_bytes())
    };
    if unchanged(&site.path, &rendered.contents)?
        && match suspended.zip(page_config.as_ref()) {
            Some((page, config)) => unchanged(&page.path, &config.contents)?,
            None => true,
        }
    {
        return Ok(None);
    }
    let mut txn = ConfigTxn::new(fs.clone());
    // Suspension retains the normal vhost under .off for later reactivation.
    txn.stage(&site.path, rendered.contents, 0o644, agent_owner())
        .map_err(fs_error)?;
    if let Some((page, rendered)) = suspended.zip(page_config) {
        txn.stage(&page.path, rendered.contents, 0o644, agent_owner())
            .map_err(fs_error)?;
        txn.nginx_alias_update();
        test_nginx(&mut txn);
        txn.reload_for(nginx_command("reload"), [&site.path, &page.path])
            .map_err(fs_error)?;
    } else if site.path == rendered.path {
        txn.nginx_alias_update();
        test_nginx(&mut txn);
        add_nginx_apply(&mut txn, &site.path, "reload")?;
    }
    Ok(Some(txn))
}

fn unique_names<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<HashSet<&'a str>, ResponseError> {
    let mut requested = HashSet::new();
    for name in names {
        if !requested.insert(name) {
            return Err(ResponseError::new(
                ErrorCode::Validation,
                "duplicate site name or alias",
            ));
        }
    }
    Ok(requested)
}

pub(crate) fn require_site_owner(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let vhosts = hosted_vhosts(fs, deadline, Some(user))?;
    managed_vhost(&vhosts, user, domain)?;
    Ok(())
}

pub(crate) struct TrafficConfig {
    pub(crate) user: String,
    pub(crate) path: PathBuf,
    pub(crate) domain: String,
    pub(crate) id: Option<String>,
    pub(crate) error_logging: bool,
}

pub(crate) fn traffic_configurations(
    fs: &FsRoot,
    deadline: Instant,
) -> Result<Vec<TrafficConfig>, ResponseError> {
    Ok(hosted_vhosts(fs, deadline, None)?
        .into_iter()
        .filter_map(|vhost| {
            if !vhost.managed || vhost.suspended {
                return None;
            }
            let user = vhost.owner?;
            let domain = vhost.names.into_iter().next()?;
            let path = vhost_path(&domain);
            (validate::normalize_domain(&domain).as_deref().ok() == Some(&domain)
                && vhost.path.with_extension("conf") == path)
                .then_some(TrafficConfig {
                    user,
                    path: vhost.path,
                    domain,
                    id: vhost.traffic_id,
                    error_logging: vhost.error_logging,
                })
        })
        .collect())
}

pub(crate) fn traffic_identity(
    fs: &FsRoot,
    user: &str,
    domain: &str,
) -> Result<Option<String>, ResponseError> {
    let live = vhost_path(domain);
    let mut vhosts = Vec::new();
    for path in [live.with_extension("off"), live] {
        match fs.open_trusted_file(&path, 0o022) {
            Ok(file) => vhosts.push(read_vhost(file, path, Some(user))?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
    }
    let (normal, _) = managed_vhost(&vhosts, user, domain)?;
    Ok(normal.traffic_id.clone())
}

/// Return the active document root and pin the managed vhost generation.
pub(crate) fn git_docroot(
    fs: &FsRoot,
    user: &str,
    domain: &str,
) -> Result<(String, File), ResponseError> {
    let path = vhost_path(domain);
    match fs.open_trusted_file(&path.with_extension("off"), 0o022) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(fs_error(error)),
        Ok(_) => return Err(conflict("site has no matching active document root")),
    }
    let file = fs.open_trusted_file(&path, 0o022).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            ResponseError::new(ErrorCode::NotFound, "hosted site not found")
        } else {
            fs_error(error)
        }
    })?;
    let vhost = read_vhost(file.try_clone().map_err(fs_error)?, path, Some(user))?;
    let docroot = crate::appinstall::docroot(fs, user, domain)?;
    if !vhost.managed
        || vhost.suspended
        || vhost.owner.as_deref() != Some(user)
        || vhost.names.first().map(String::as_str) != Some(domain)
        || vhost.docroot.as_deref() != Some(&docroot)
    {
        return Err(conflict("site has no matching active document root"));
    }
    let relative = docroot
        .strip_prefix(&format!("/home/{user}/web/{domain}/"))
        .ok_or_else(|| conflict("active document root is outside the managed site"))?;
    Ok((relative.to_owned(), file))
}

fn managed_vhost<'a>(
    vhosts: &'a [Vhost],
    user: &str,
    domain: &str,
) -> Result<(&'a Vhost, Option<&'a Vhost>), ResponseError> {
    let enabled = vhost_path(domain);
    let disabled = enabled.with_extension("off");
    let active = vhosts.iter().find(|vhost| vhost.path == enabled);
    let saved = vhosts.iter().find(|vhost| vhost.path == disabled);
    let (vhost, page) = vhost_pair(active, saved)?;
    if !vhost.managed
        || vhost.owner.as_deref() != Some(user)
        || vhost.names.first().map(String::as_str) != Some(domain)
    {
        return Err(conflict(
            "vhost does not uniquely match the managed site and account",
        ));
    }
    Ok((vhost, page))
}

fn vhost_pair<'a>(
    active: Option<&'a Vhost>,
    saved: Option<&'a Vhost>,
) -> Result<(&'a Vhost, Option<&'a Vhost>), ResponseError> {
    match (active, saved) {
        (Some(normal), None) | (None, Some(normal)) if !normal.suspended => Ok((normal, None)),
        (Some(page), Some(normal))
            if page.suspended
                && page.managed
                && !normal.suspended
                && page.owner == normal.owner
                && page.names == normal.names
                && page.aliases_end == normal.aliases_end =>
        {
            Ok((normal, Some(page)))
        }
        (None, None) => Err(ResponseError::new(
            ErrorCode::NotFound,
            "hosted site not found",
        )),
        _ => Err(conflict(
            "hosted site has inconsistent normal and suspended configurations",
        )),
    }
}

fn is_subdomain(name: &str, domain: &str) -> bool {
    name.strip_suffix(domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn name_hierarchy_overlaps(left: &str, right: &str) -> bool {
    let left = wildcard_suffix(left).unwrap_or(left);
    let right = wildcard_suffix(right).unwrap_or(right);
    left == right || is_subdomain(left, right) || is_subdomain(right, left)
}

fn covers(pattern: &str, name: &str) -> bool {
    pattern == name
        || pattern
            .strip_prefix('.')
            .is_some_and(|domain| name == domain || is_subdomain(name, domain))
        || pattern
            .strip_prefix("*.")
            .is_some_and(|domain| is_subdomain(name, domain))
        || pattern.strip_suffix(".*").is_some_and(|prefix| {
            name.strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('.'))
        })
}

pub(crate) fn hosted_names_overlap(left: &str, right: &str) -> bool {
    // Compare the covered names in both directions, including overlapping wildcard suffixes.
    covers(left, right)
        || covers(right, left)
        || wildcard_suffix(left)
            .zip(wildcard_suffix(right))
            .is_some_and(|(left, right)| {
                left == right || is_subdomain(left, right) || is_subdomain(right, left)
            })
}

fn wildcard_suffix(name: &str) -> Option<&str> {
    name.strip_prefix("*.").or_else(|| name.strip_prefix('.'))
}

pub(crate) struct Vhost {
    path: PathBuf,
    managed: bool,
    suspended: bool,
    owner: Option<String>,
    names: Vec<String>,
    docroot: Option<String>,
    aliases_end: usize,
    create_request: Option<String>,
    traffic_id: Option<String>,
    error_logging: bool,
}

impl Vhost {
    pub(crate) fn attachments(&self) -> SiteAttachments<'_> {
        SiteAttachments {
            aliases: self.names.get(1..self.aliases_end).unwrap_or_default(),
            pointers: &self.names[self.aliases_end..],
        }
    }

    fn overlaps<'a>(
        &self,
        requested: impl Iterator<Item = &'a str> + Clone,
        include_hierarchy: bool,
    ) -> bool {
        self.names.iter().any(|name| {
            requested.clone().any(|requested| {
                hosted_names_overlap(name, requested)
                    || (include_hierarchy && name_hierarchy_overlaps(name, requested))
            })
        })
    }
}

pub(crate) fn require_active_ftp_site(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    let path = vhost_path(domain);
    let unavailable = || ResponseError::new(ErrorCode::NotFound, "Hosted site is unavailable.");
    let file = match fs.open_trusted_file(&path, 0o022) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(unavailable()),
        Err(error) => return Err(fs_error(error)),
    };
    let vhost = read_vhost(file, path, Some(user))?;
    if vhost.managed
        && !vhost.suspended
        && vhost.owner.as_deref() == Some(user)
        && vhost.names.first().map(String::as_str) == Some(domain)
    {
        Ok(())
    } else {
        Err(unavailable())
    }
}

pub(crate) fn check_app_store_domain(
    fs: &FsRoot,
    own: &Path,
    domain: &str,
    include_hierarchy: bool,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if hosted_vhosts(fs, deadline, None)?
        .iter()
        .any(|host| host.path != own && host.overlaps(std::iter::once(domain), include_hierarchy))
    {
        return Err(conflict(
            "Domain is already in use by a hosted site or app.",
        ));
    }
    Ok(())
}

fn hosted_vhosts(
    fs: &FsRoot,
    deadline: Instant,
    owner: Option<&str>,
) -> Result<Vec<Vhost>, ResponseError> {
    let mut vhosts = Vec::new();
    for path in hosted_vhost_paths(fs)? {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let file = fs.open_trusted_file(&path, 0o022).map_err(fs_error)?;
        vhosts.push(read_vhost(file, path, owner)?);
    }
    Ok(vhosts)
}

const WEBMAIL_INCLUDE: &str = "    include /etc/nginx/lpanel/webmail/*.inc;\n";

pub(crate) fn stage_webmail_redirects(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    domain: &str,
    deadline: Instant,
) -> Result<Vec<PathBuf>, ResponseError> {
    let mut live = Vec::new();
    for path in hosted_vhost_paths(fs)? {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let mut contents = String::new();
        fs.open_trusted_file(&path, 0o022)
            .and_then(|mut file| file.read_to_string(&mut contents))
            .map_err(fs_error)?;
        if server_names(&contents)
            .iter()
            .any(|name| hosted_names_overlap(name, domain))
        {
            return Err(conflict(
                "The webmail hostname overlaps an existing hosted site.",
            ));
        }
        let legacy_owner = contents
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("# lpanel-account: "));
        if !(contents.as_bytes().starts_with(MANAGED_MARKER)
            || legacy_owner.is_some_and(|user| validate::account_name(user).is_ok()))
            || contents.contains(WEBMAIL_INCLUDE)
        {
            continue;
        }
        let at = contents
            .find("\n    server_name ")
            .and_then(|offset| {
                contents[offset + 1..]
                    .find('\n')
                    .map(|length| offset + length + 2)
            })
            .ok_or_else(|| {
                conflict("Cannot add the webmail redirect to a managed virtual host.")
            })?;
        contents.insert_str(at, WEBMAIL_INCLUDE);
        if path.extension().is_some_and(|ext| ext == "off") {
            txn.stage_saved_vhost_with_live_dependencies(&path, contents, 0o644, agent_owner())
                .map_err(fs_error)?;
        } else {
            txn.stage(&path, contents, 0o644, agent_owner())
                .map_err(fs_error)?;
            live.push(path);
        }
    }
    Ok(live)
}

fn hosted_vhost_paths(fs: &FsRoot) -> Result<impl Iterator<Item = PathBuf>, ResponseError> {
    let directory = Path::new(SITES_DIR);
    let files = match fs.protected_names(directory) {
        Ok(files) => files,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(fs_error(error)),
    };
    Ok(files
        .into_iter()
        .map(|name| directory.join(name))
        .filter(|path| {
            matches!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("conf" | "off")
            )
        }))
}

fn read_vhost(file: File, path: PathBuf, owner: Option<&str>) -> Result<Vhost, ResponseError> {
    let mut reader = BufReader::new(file);
    if let Some(user) = owner
        && !vhost_owned_by(reader.fill_buf().map_err(fs_error)?, user)
    {
        // Keep the path so an unrelated file occupying the other half of
        // a live/saved pair can never be overwritten.
        return Ok(Vhost {
            path,
            managed: false,
            suspended: false,
            owner: None,
            names: Vec::new(),
            docroot: None,
            aliases_end: 0,
            create_request: None,
            traffic_id: None,
            error_logging: false,
        });
    }
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).map_err(fs_error)?;
    let contents = match String::from_utf8(bytes) {
        Ok(contents) => contents,
        // Name collision checks still cover ASCII names declared in files
        // with non-UTF-8 comments.
        Err(error) if owner.is_none() => String::from_utf8_lossy(error.as_bytes()).into_owned(),
        Err(error) => {
            return Err(fs_error(io::Error::new(
                io::ErrorKind::InvalidData,
                error.utf8_error(),
            )));
        }
    };
    Ok(parse_vhost(path, &contents))
}

fn create_request_marker(contents: &str) -> Option<&str> {
    contents
        .lines()
        .next_back()?
        .strip_prefix(CREATE_MARKER)
        .filter(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

pub(crate) fn read_create_request(file: &File) -> io::Result<Option<String>> {
    // Include the newline before the marker to confirm it starts its own line.
    let mut tail = [0; 1 + CREATE_MARKER.len() + 32 + 1];
    let Some(offset) = file.metadata()?.len().checked_sub(tail.len() as u64) else {
        return Ok(None);
    };
    file.read_exact_at(&mut tail, offset)?;
    Ok(std::str::from_utf8(&tail)
        .ok()
        .and_then(|contents| contents.strip_prefix('\n'))
        .and_then(create_request_marker)
        .map(str::to_owned))
}

pub(crate) fn append_create_marker(contents: &mut String, request_id: Option<&str>) {
    if let Some(request_id) = request_id {
        contents.push_str(CREATE_MARKER);
        contents.push_str(request_id);
        contents.push('\n');
    }
}

fn parse_vhost(path: PathBuf, contents: &str) -> Vhost {
    let managed = contents.as_bytes().starts_with(MANAGED_MARKER);
    let mut lines = contents.lines();
    if managed {
        lines.next();
    }
    let owner = lines
        .next()
        .and_then(|line| line.strip_prefix("# lpanel-account: "))
        .map(str::to_owned);
    // The hosted-site template emits the server root at four-space indentation.
    // Location roots (including ACME) have their own indentation.
    let mut roots = contents.lines().filter_map(|line| {
        line.strip_prefix("    root ")
            .and_then(|root| root.strip_suffix(';'))
    });
    let docroot = roots.next().filter(|_| roots.next().is_none());
    let names = server_names(contents);
    let aliases_end = contents
        .split_once(POINTERS_MARKER)
        .map_or(names.len(), |(primary, _)| server_names(primary).len());
    let traffic_id = crate::traffic::logging_id(contents.as_bytes()).map(str::to_owned);
    if traffic_id.is_some() {
        lines.nth(1);
    }
    Vhost {
        path,
        managed,
        suspended: lines.next() == Some(SUSPENDED_MARKER),
        owner,
        docroot: docroot.map(str::to_owned),
        names,
        aliases_end,
        create_request: create_request_marker(contents).map(str::to_owned),
        error_logging: traffic_id
            .as_deref()
            .is_some_and(|id| error_logs::configured(contents, id)),
        traffic_id,
    }
}

pub(crate) fn server_names(contents: &str) -> Vec<String> {
    let directives = contents
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    directives
        .split(['{', '}', ';'])
        .flat_map(|directive| {
            let mut tokens = directive.split_whitespace();
            (tokens.next() == Some("server_name"))
                .then_some(tokens)
                .into_iter()
                .flatten()
        })
        .map(|name| name.trim_matches(['\'', '"']).to_ascii_lowercase())
        .collect()
}

pub(crate) struct Pool {
    path: PathBuf,
    version: String,
    pub(crate) dedicated: bool,
}

impl Pool {
    fn disabled(&self) -> bool {
        self.path
            .extension()
            .is_some_and(|extension| extension == "off")
    }
}

pub(crate) fn account_pool(fs: &FsRoot, user: &str) -> Result<Option<Pool>, ResponseError> {
    find_account_pool(fs, user, true)
}

fn find_account_pool(
    fs: &FsRoot,
    user: &str,
    include_shared: bool,
) -> Result<Option<Pool>, ResponseError> {
    let mut pool = None;
    let versions = match fs.protected_names(Path::new(PHP_ROOT)) {
        Ok(versions) => versions,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(fs_error(error)),
    };
    for version in versions {
        let Ok(version) = version.into_string() else {
            continue;
        };
        if validate::php_version_name(&version).is_err() {
            continue;
        }
        let live = pool_path(user, &version);
        let dedicated = account_php::pool_path(user, &version);
        for (path, dedicated) in [
            (live.with_extension("off"), false),
            (live, false),
            (dedicated.with_extension("off"), true),
            (dedicated, true),
        ] {
            if !dedicated && !include_shared {
                continue;
            }
            let file = match fs.open_trusted_file(&path, 0o022) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(fs_error(error)),
            };
            if !has_pool_marker(file).map_err(fs_error)? || pool.is_some() {
                return Err(conflict("PHP-FPM pool is unmanaged or ambiguous"));
            }
            pool = Some(Pool {
                path,
                version: version.clone(),
                dedicated,
            });
        }
    }
    Ok(pool)
}

fn has_pool_marker(file: File) -> io::Result<bool> {
    Ok(BufReader::new(file).fill_buf()?.starts_with(POOL_MARKER))
}

pub(crate) fn test_nginx(txn: &mut ConfigTxn) {
    txn.test(Command::new("/usr/sbin/nginx", CONFIG_TIMEOUT).args(["-t"]));
}

pub(crate) fn add_nginx_apply(
    txn: &mut ConfigTxn,
    path: &Path,
    operation: &str,
) -> Result<(), ResponseError> {
    txn.reload_for(nginx_command(operation), [path])
        .map_err(fs_error)
}

pub(crate) fn nginx_command(operation: &str) -> Command {
    Command::new("/usr/bin/systemctl", CONFIG_TIMEOUT).args([operation, "nginx.service"])
}

fn php_pool_required() -> ResponseError {
    conflict(
        "an administrator must provision the account's PHP-FPM pool before you can create a site",
    )
}

fn add_php_apply(
    txn: &mut ConfigTxn,
    pool: &Path,
    php: &str,
    pool_changes: PoolChanges,
) -> Result<(), ResponseError> {
    txn.test(php_test(php));
    if pool_changes == PoolChanges::Reload {
        let probe = txn.stage_php_probe(php).map_err(fs_error)?;
        apply_php_pool(txn, pool, php, "reload", probe.as_deref())
    } else {
        apply_php_pool(txn, pool, php, "restart", None)
    }
}

pub(crate) fn php_test(php: &str) -> Command {
    Command::new(format!("/usr/sbin/php-fpm{php}"), CONFIG_TIMEOUT).args(["-t"])
}

pub(crate) fn php_binary_exists(fs: &FsRoot, php: &str) -> Result<bool, ResponseError> {
    fs.system_path("/usr/sbin")
        .join(format!("php-fpm{php}"))
        .try_exists()
        .map_err(fs_error)
}

fn apply_php_pool(
    txn: &mut ConfigTxn,
    pool: &Path,
    php: &str,
    operation: &str,
    probe: Option<&Path>,
) -> Result<(), ResponseError> {
    txn.apply_php_pool(php_command(operation, php), pool, probe)
        .map_err(fs_error)
}

pub(crate) fn php_command(operation: &str, php: &str) -> Command {
    let unit = format!("php{php}-fpm.service");
    let timeout = match operation {
        "start" | "stop" | "restart" | "reload" => crate::config_txn::PHP_SERVICE_TIMEOUT,
        _ => CONFIG_TIMEOUT,
    };
    Command::new("/usr/bin/systemctl", timeout).args([operation, "--", &unit])
}

pub(crate) fn agent_owner() -> Owner {
    Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    }
}

fn fs_error(error: io::Error) -> ResponseError {
    tracing::warn!(%error, "site filesystem operation failed");
    ResponseError::new(
        ErrorCode::Internal,
        format!("site filesystem operation failed: {error}"),
    )
}

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

pub(crate) fn active_app_site(
    fs: &FsRoot,
    user: &str,
    domain: &str,
) -> Result<(SiteDocroot, Vhost), ResponseError> {
    read_app_site(fs, user, domain, false)
}

pub(crate) fn read_app_site(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    allow_suspended: bool,
) -> Result<(SiteDocroot, Vhost), ResponseError> {
    let (owner, suspended) = crate::account::ready_account(fs, user)?;
    if suspended && !allow_suspended {
        return Err(conflict("hosting account suspension state does not match"));
    }
    let web_gid = crate::account::web_group(fs)?;
    let path = vhost_path(domain);
    let file = fs.open_trusted_file(&path, 0o022).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            ResponseError::new(ErrorCode::NotFound, "managed site was not found")
        } else {
            fs_error(error)
        }
    })?;
    let vhost = read_vhost(file, path, Some(user))?;
    if !vhost.managed
        || vhost.owner.as_deref() != Some(user)
        || vhost.suspended != suspended
        || vhost.names.first().map(String::as_str) != Some(domain)
    {
        return Err(ResponseError::new(
            ErrorCode::NotFound,
            "managed site was not found",
        ));
    }
    for name in &vhost.names {
        if validate::normalize_domain(name).as_deref().ok() != Some(name) {
            return Err(conflict("managed site has noncanonical server names"));
        }
    }
    Ok((
        SiteDocroot {
            user: user.to_owned(),
            domain: domain.to_owned(),
            owner,
            web_gid,
        },
        vhost,
    ))
}

pub(crate) fn active_app_php_version(fs: &FsRoot, user: &str) -> Result<String, ResponseError> {
    app_php_version(fs, user, false)
}

pub(crate) fn dedicated_php_pool(
    fs: &FsRoot,
    user: &str,
) -> Result<Option<PathBuf>, ResponseError> {
    Ok(account_pool(fs, user)?
        .filter(|pool| pool.dedicated)
        .map(|pool| pool.path))
}

pub(crate) fn app_php_version(
    fs: &FsRoot,
    user: &str,
    include_disabled: bool,
) -> Result<String, ResponseError> {
    let pool = account_pool(fs, user)?
        .filter(|pool| include_disabled || !pool.disabled())
        .ok_or_else(|| conflict("the site has no active managed PHP-FPM pool"))?;
    if !php_binary_exists(fs, &pool.version)? {
        return Err(conflict("the site PHP-FPM version is not installed"));
    }
    Ok(pool.version)
}
pub(crate) mod account_php;
