use std::{
    collections::{HashMap, HashSet},
    env,
    fs::File,
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::unistd::{getegid, geteuid};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::{
    account::{config_error, ready_account, site_owner},
    command::Command,
    config_txn::{ConfigGuard, ConfigTxn},
    fs_root::{FsRoot, Owner, SiteDocroot},
    operations::{Operations, timed_out},
    system_info::PHP_ROOT,
    templates::{
        MANAGED_MARKER, POOL_MARKER, SITES_DIR, SUSPENDED_MARKER, SiteTemplates, docroot,
        pool_path, render_php_pool, render_vhost, vhost_owned_by, vhost_path,
    },
};

#[cfg(test)]
mod tests;

pub(crate) mod ssl;

const CONFIG_TIMEOUT: Duration = Duration::from_secs(10);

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
            let (domain, aliases) = normal
                .names
                .split_first()
                .ok_or_else(|| conflict("managed site has no server name"))?;
            if vhost_path(domain) != enabled
                || normal
                    .names
                    .iter()
                    .any(|name| validate::normalize_domain(name).as_ref().ok() != Some(name))
            {
                return Err(conflict("managed site has invalid server names"));
            }
            let rendered = render_vhost(fs, user, domain, aliases, true)?;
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
            stage_copy(fs, txn, &disabled, &enabled)?;
            txn.stage_removal(&disabled).map_err(fs_error)?;
            changes.extend([enabled, disabled]);
        }
    }
    let mut pool_changed = false;
    if !suspended {
        // Restore the pool before applying the normal vhosts.
        pool_changed = stage_pool_suspension(fs, txn, user, false, !changes.is_empty())?;
    }
    if !changes.is_empty() {
        test_nginx(txn);
        // Replace workers holding open connections to the old vhosts.
        txn.reload_for(nginx_command("restart"), &changes)
            .map_err(fs_error)?;
    }
    if suspended {
        pool_changed = stage_pool_suspension(fs, txn, user, true, false)?;
    }
    let workers_changed = crate::appinstall::stage_account_workers(fs, txn, user, suspended, None)?;
    Ok(!changes.is_empty() || pool_changed || workers_changed)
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
    let live = pool_path(user, &pool.version);
    let saved = live.with_extension("off");
    stage_copy(fs, txn, &pool.path, if suspended { &saved } else { &live })?;
    let moving = pool.disabled() != suspended;
    if moving {
        txn.stage_removal(&pool.path).map_err(fs_error)?;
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
    SetPhp,
}

pub(crate) async fn dispatch(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_with_env(ops, action, params, deadline, |key| env::var(key)).await
}

async fn dispatch_with_env(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + 'static,
) -> Result<Value, ResponseError> {
    let params = params.clone();
    let fs = ops.fs.clone();
    let runner = ops.runner.clone();
    let recovery = ops.recovery.clone();
    let reservations = ops.issuance_reservations.clone();
    // Keep discovery, validation and mutation serialized with account ops and
    // activation. Losing the RPC waiter must leave rollback running.
    tokio::spawn(async move {
        let _schedules = if matches!(action, Action::Delete) {
            let (user, domain) =
                validate::site_delete_params(&params, &fs.system_path("/etc/passwd"))?;
            let domain = validate::normalize_domain(domain)?;
            Some(
                crate::appinstall::lock_schedule_account(
                    &fs,
                    runner.as_ref(),
                    user,
                    Some(&domain),
                    deadline,
                )
                .await?,
            )
        } else {
            None
        };
        let guard = ConfigGuard::acquire(&fs, runner.as_ref(), deadline, &recovery)
            .await
            .map_err(config_error)?;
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
                    prepare_create(&fs, &templates, params.user, params.php, deadline)
                        .map(|(txn, result)| (Some(txn), result))
                }
                Action::Delete => {
                    let (user, domain) = validate::site_delete_params(&params, &passwd)?;
                    let domain = validate::normalize_domain(domain)?;
                    prepare_delete(&fs, user, &domain, deadline)
                        .map(|(txn, result)| (Some(txn), result))
                }
                Action::SetPhp => {
                    let (user, domain, php) =
                        validate::site_set_php_params(&params, &passwd, &fs.system_path(PHP_ROOT))?;
                    let txn = prepare_php_switch(&fs, user, &domain, php, deadline)?;
                    Ok((txn, json!({"php": php})))
                }
            }
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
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

fn prepare_create(
    fs: &FsRoot,
    templates: &SiteTemplates<'_>,
    user: &str,
    php: &str,
    deadline: Instant,
) -> Result<(ConfigTxn, Value), ResponseError> {
    let requested = unique_names(templates.names())?;
    let domain = templates.domain();
    let (owner, web_gid) = site_owner(fs, user)?;
    let vhost = templates.render_vhost(false)?;
    let disabled = vhost.path.with_extension("off");
    for existing in hosted_vhosts(fs, deadline, None)? {
        if existing.path == vhost.path
            || existing.path == disabled
            || existing.overlaps(requested.iter().copied())
        {
            return Err(conflict("domain or alias is already used by a hosted site"));
        }
    }

    let pool = account_pool(fs, user)?;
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
    test_nginx(&mut txn);
    if pool.is_some() {
        txn.check_existing_php_pool(user);
    } else {
        let pool = templates.render_pool()?;
        txn.stage(&pool.path, pool.contents, 0o644, agent)
            .map_err(fs_error)?;
        add_php_apply(&mut txn, &pool.path, php)?;
    }
    add_nginx_apply(&mut txn, &vhost.path, "reload")?;
    Ok((txn, json!({"docroot": docroot(user, domain)})))
}

fn prepare_delete(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    deadline: Instant,
) -> Result<(ConfigTxn, Value), ResponseError> {
    let vhosts = hosted_vhosts(fs, deadline, Some(user))?;
    let (vhost, suspended) = managed_vhost(&vhosts, user, domain)?;
    let pool = account_pool(fs, user)?;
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
    crate::appinstall::stage_site_removal(fs, &mut txn, user, domain, &mut paths)?;
    txn.reload_for(nginx_command("reload"), paths)
        .map_err(fs_error)?;
    if let Some(pool) = pool.filter(|_| !shared_pool) {
        txn.stage_removal(&pool.path).map_err(fs_error)?;
        if !pool.disabled() {
            // Package removal can leave the pool file behind without a validator.
            if php_binary_exists(fs, &pool.version)? {
                add_php_apply(&mut txn, &pool.path, &pool.version)?;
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
    deadline: Instant,
) -> Result<Option<ConfigTxn>, ResponseError> {
    let (_, suspended) = ready_account(fs, user)?;
    managed_vhost(&hosted_vhosts(fs, deadline, Some(user))?, user, domain)?;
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
    let new = render_php_pool(user, php)?;
    let mut txn = ConfigTxn::new(fs.clone());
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
    if !php_binary_exists(fs, &old.version)? {
        return Err(conflict(
            "the source PHP-FPM pool has no installed validator",
        ));
    }
    crate::appinstall::stage_account_workers(fs, &mut txn, user, false, Some(php.to_owned()))?;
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
) -> Result<(Owner, bool, &'a Vhost, Option<&'a Vhost>), ResponseError> {
    unique_names(std::iter::once(domain).chain(aliases.iter().map(String::as_str)))?;
    let (owner, account_suspended) = ready_account(fs, user)?;
    let (site, suspended) = managed_vhost(vhosts, user, domain)?;
    if account_suspended && site.path == vhost_path(domain) {
        return Err(conflict(
            "normal vhost is still live for a suspended account",
        ));
    }
    if vhosts.iter().any(|other| {
        other.path != site.path
            && suspended.is_none_or(|page| other.path != page.path)
            && other.overlaps(aliases.iter().map(String::as_str))
    }) {
        return Err(conflict("domain or alias is already used by a hosted site"));
    }
    Ok((owner, account_suspended, site, suspended))
}

fn prepare_aliases(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    aliases: &[String],
    site: &Vhost,
    suspended: Option<&Vhost>,
) -> Result<ConfigTxn, ResponseError> {
    let rendered = render_vhost(fs, user, domain, aliases, false)?;
    let mut txn = ConfigTxn::new(fs.clone());
    // Suspension retains the normal vhost under .off for later reactivation.
    txn.stage(&site.path, rendered.contents, 0o644, agent_owner())
        .map_err(fs_error)?;
    if let Some(page) = suspended {
        let rendered = render_vhost(fs, user, domain, aliases, true)?;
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
    Ok(txn)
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
                && page.names == normal.names =>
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

struct Vhost {
    path: PathBuf,
    managed: bool,
    suspended: bool,
    owner: Option<String>,
    names: Vec<String>,
}

impl Vhost {
    fn overlaps<'a>(&self, requested: impl Iterator<Item = &'a str> + Clone) -> bool {
        self.names.iter().any(|name| {
            requested
                .clone()
                .any(|requested| hosted_names_overlap(name, requested))
        })
    }
}

fn hosted_vhosts(
    fs: &FsRoot,
    deadline: Instant,
    owner: Option<&str>,
) -> Result<Vec<Vhost>, ResponseError> {
    let directory = Path::new(SITES_DIR);
    let mut vhosts = Vec::new();
    let files = match fs.protected_names(directory) {
        Ok(files) => files,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(vhosts),
        Err(error) => return Err(fs_error(error)),
    };
    for name in files {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let path = directory.join(name);
        if !matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("conf" | "off")
        ) {
            continue;
        }
        let file = fs.open_trusted_file(&path, 0o022).map_err(fs_error)?;
        vhosts.push(read_vhost(file, path, owner)?);
    }
    Ok(vhosts)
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
    let managed = contents.as_bytes().starts_with(MANAGED_MARKER);
    let mut lines = contents.lines();
    if managed {
        lines.next();
    }
    let owner = lines
        .next()
        .and_then(|line| line.strip_prefix("# lpanel-account: "))
        .map(str::to_owned);
    Ok(Vhost {
        path,
        managed,
        suspended: lines.next() == Some(SUSPENDED_MARKER),
        owner,
        names: server_names(&contents),
    })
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

struct Pool {
    path: PathBuf,
    version: String,
}

impl Pool {
    fn disabled(&self) -> bool {
        self.path
            .extension()
            .is_some_and(|extension| extension == "off")
    }
}

fn account_pool(fs: &FsRoot, user: &str) -> Result<Option<Pool>, ResponseError> {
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
        for path in [live.with_extension("off"), live] {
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

fn add_php_apply(txn: &mut ConfigTxn, pool: &Path, php: &str) -> Result<(), ResponseError> {
    txn.test(php_test(php));
    apply_php_pool(txn, pool, php, "restart", None)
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
    Command::new("/usr/bin/systemctl", CONFIG_TIMEOUT).args([operation, "--", &unit])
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
) -> Result<(SiteDocroot, Vec<String>), ResponseError> {
    let (owner, web_gid) = site_owner(fs, user)?;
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
        || vhost.suspended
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
        vhost.names,
    ))
}

pub(crate) fn active_app_php_version(fs: &FsRoot, user: &str) -> Result<String, ResponseError> {
    app_php_version(fs, user, false)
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
