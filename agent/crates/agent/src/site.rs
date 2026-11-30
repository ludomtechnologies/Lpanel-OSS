use std::{
    collections::HashSet,
    env,
    fs::File,
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::unistd::{getegid, geteuid};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::{
    account::{config_error, site_owner},
    command::Command,
    config_txn::{ConfigGuard, ConfigTxn},
    fs_root::{FsRoot, Owner, SiteDocroot},
    operations::{Operations, timed_out},
    system_info::PHP_ROOT,
    templates::{
        MANAGED_MARKER, POOL_MARKER, SITES_DIR, SiteTemplates, docroot, pool_path, render_php_pool,
        render_vhost, vhost_path,
    },
};

#[cfg(test)]
mod tests;

const CONFIG_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Create,
    Delete,
    SetPhp,
    SetAliases,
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
    // Keep discovery, validation and mutation serialized with account ops and
    // activation. Losing the RPC waiter must leave rollback running.
    tokio::spawn(async move {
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
                Action::SetAliases => {
                    let (user, domain, aliases) =
                        validate::site_set_aliases_params(&params, &passwd, read_env)?;
                    let txn = prepare_aliases(&fs, user, &domain, &aliases, deadline)?;
                    Ok((Some(txn), json!({"aliases": aliases})))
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
    for existing in hosted_vhosts(fs, deadline)? {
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
    let vhosts = hosted_vhosts(fs, deadline)?;
    let vhost = managed_vhost(&vhosts, user, domain)?;
    let pool = account_pool(fs, user)?;
    let shared_pool = vhosts
        .iter()
        .any(|other| other.path != vhost.path && other.owner.as_deref() == Some(user));
    let mut txn = ConfigTxn::new(fs.clone());
    txn.stage_removal(&vhost.path).map_err(fs_error)?;
    test_nginx(&mut txn);
    add_nginx_apply(&mut txn, &vhost.path, "reload")?;
    if let Some(pool) = pool.filter(|_| !shared_pool) {
        txn.stage_removal(&pool.path).map_err(fs_error)?;
        // Package removal can leave the pool file behind without a validator.
        if php_binary_exists(fs, &pool.version)? {
            add_php_apply(&mut txn, &pool.path, &pool.version)?;
        } else {
            txn.check_uninstalled_php_pool(user, pool.version);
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
    managed_vhost(&hosted_vhosts(fs, deadline)?, user, domain)?;
    let old = account_pool(fs, user)?
        .ok_or_else(|| ResponseError::new(ErrorCode::NotFound, "managed PHP-FPM pool not found"))?;
    if !php_binary_exists(fs, php)? {
        return Err(ResponseError::new(
            ErrorCode::Validation,
            "php: FPM version is not installed",
        ));
    }
    if old.version == php {
        return Ok(None);
    }
    if !php_binary_exists(fs, &old.version)? {
        return Err(conflict(
            "the source PHP-FPM pool has no installed validator",
        ));
    }
    let new = render_php_pool(user, php)?;
    let mut txn = ConfigTxn::new(fs.clone());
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

fn prepare_aliases(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    aliases: &[String],
    deadline: Instant,
) -> Result<ConfigTxn, ResponseError> {
    unique_names(std::iter::once(domain).chain(aliases.iter().map(String::as_str)))?;
    let vhosts = hosted_vhosts(fs, deadline)?;
    let site = managed_vhost(&vhosts, user, domain)?;
    if vhosts
        .iter()
        .any(|other| other.path != site.path && other.overlaps(aliases.iter().map(String::as_str)))
    {
        return Err(conflict("domain or alias is already used by a hosted site"));
    }

    let rendered = render_vhost(fs, user, domain, aliases, false)?;
    let mut txn = ConfigTxn::new(fs.clone());
    // Suspension retains the normal vhost under .off for later reactivation.
    txn.stage(&site.path, rendered.contents, 0o644, agent_owner())
        .map_err(fs_error)?;
    if site.path == rendered.path {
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
) -> Result<&'a Vhost, ResponseError> {
    let enabled = vhost_path(domain);
    let disabled = enabled.with_extension("off");
    let mut matches = vhosts
        .iter()
        .filter(|vhost| vhost.path == enabled || vhost.path == disabled);
    let vhost = matches
        .next()
        .ok_or_else(|| ResponseError::new(ErrorCode::NotFound, "hosted site not found"))?;
    if matches.next().is_some()
        || !vhost.managed
        || vhost.owner.as_deref() != Some(user)
        || vhost.names.first().map(String::as_str) != Some(domain)
    {
        return Err(conflict(
            "vhost does not uniquely match the managed site and account",
        ));
    }
    Ok(vhost)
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

fn hosted_names_overlap(left: &str, right: &str) -> bool {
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

fn hosted_vhosts(fs: &FsRoot, deadline: Instant) -> Result<Vec<Vhost>, ResponseError> {
    let directory = Path::new(SITES_DIR);
    let mut vhosts = Vec::new();
    for name in fs.protected_names(directory).map_err(fs_error)? {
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
        let mut contents = String::new();
        BufReader::new(file)
            .read_to_string(&mut contents)
            .map_err(fs_error)?;
        let header = contents.as_bytes().strip_prefix(MANAGED_MARKER);
        let owner = header
            .and_then(|header| std::str::from_utf8(header).ok())
            .unwrap_or(&contents)
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("# lpanel-account: "))
            .map(str::to_owned);
        let directives = contents
            .lines()
            .map(|line| line.split('#').next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n");
        let names = directives
            .split(['{', '}', ';'])
            .flat_map(|directive| {
                let mut tokens = directive.split_whitespace();
                (tokens.next() == Some("server_name"))
                    .then_some(tokens)
                    .into_iter()
                    .flatten()
            })
            .map(|name| name.trim_matches(['\'', '"']).to_ascii_lowercase())
            .collect();
        vhosts.push(Vhost {
            path,
            managed: header.is_some(),
            owner,
            names,
        });
    }
    Ok(vhosts)
}

struct Pool {
    path: PathBuf,
    version: String,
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
        let path = pool_path(user, &version);
        let file = match fs.open_trusted_file(&path, 0o022) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(fs_error(error)),
        };
        if !has_pool_marker(file).map_err(fs_error)? || pool.is_some() {
            return Err(conflict("PHP-FPM pool is unmanaged or ambiguous"));
        }
        pool = Some(Pool { path, version });
    }
    Ok(pool)
}

fn has_pool_marker(file: File) -> io::Result<bool> {
    Ok(BufReader::new(file).fill_buf()?.starts_with(POOL_MARKER))
}

fn test_nginx(txn: &mut ConfigTxn) {
    txn.test(Command::new("/usr/sbin/nginx", CONFIG_TIMEOUT).args(["-t"]));
}

fn add_nginx_apply(txn: &mut ConfigTxn, path: &Path, operation: &str) -> Result<(), ResponseError> {
    txn.reload_for(
        Command::new("/usr/bin/systemctl", CONFIG_TIMEOUT).args([operation, "nginx.service"]),
        [path],
    )
    .map_err(fs_error)
}

fn add_php_apply(txn: &mut ConfigTxn, pool: &Path, php: &str) -> Result<(), ResponseError> {
    txn.test(php_test(php));
    apply_php_pool(txn, pool, php, "restart", None)
}

fn php_test(php: &str) -> Command {
    Command::new(format!("/usr/sbin/php-fpm{php}"), CONFIG_TIMEOUT).args(["-t"])
}

fn php_binary_exists(fs: &FsRoot, php: &str) -> Result<bool, ResponseError> {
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
    let unit = format!("php{php}-fpm.service");
    txn.apply_php_pool(
        Command::new("/usr/bin/systemctl", CONFIG_TIMEOUT).args([operation, "--", &unit]),
        pool,
        probe,
    )
    .map_err(fs_error)
}

fn agent_owner() -> Owner {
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
