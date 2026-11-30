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
        MANAGED_MARKER, POOL_MARKER, SITES_DIR, SiteTemplates, docroot, pool_path, vhost_path,
    },
};

#[cfg(test)]
mod tests;

const CONFIG_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Create,
    Delete,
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
                }
                Action::Delete => {
                    let (user, domain) = validate::site_delete_params(&params, &passwd)?;
                    let domain = validate::normalize_domain(domain)?;
                    prepare_delete(&fs, user, &domain, deadline)
                }
            }
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        txn.apply_locked(&guard, runner.as_ref(), deadline, &recovery)
            .await
            .map_err(config_error)?;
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
    let mut requested = HashSet::new();
    for name in templates.names() {
        if !requested.insert(name) {
            return Err(ResponseError::new(
                ErrorCode::Validation,
                "duplicate site name or alias",
            ));
        }
    }
    let domain = templates.domain();
    let (owner, web_gid) = site_owner(fs, user)?;
    let vhost = templates.render_vhost(false)?;
    let disabled = vhost.path.with_extension("off");
    for existing in hosted_vhosts(fs, deadline)? {
        if existing.path == vhost.path
            || existing.path == disabled
            || existing.names.iter().any(|name| {
                requested
                    .iter()
                    .any(|requested| hosted_names_overlap(name, requested))
            })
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
    let agent = Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    };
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
    let enabled = vhost_path(domain);
    let disabled = enabled.with_extension("off");
    let vhosts = hosted_vhosts(fs, deadline)?;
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
    let pool = account_pool(fs, user)?;
    let shared_pool = vhosts
        .iter()
        .any(|other| other.path != vhost.path && other.owner.as_deref() == Some(user));
    let mut txn = ConfigTxn::new(fs.clone());
    txn.stage_removal(&vhost.path).map_err(fs_error)?;
    test_nginx(&mut txn);
    add_nginx_apply(&mut txn, &vhost.path, "restart")?;
    if let Some(pool) = pool.filter(|_| !shared_pool) {
        txn.stage_removal(&pool.path).map_err(fs_error)?;
        // Package removal can leave the pool file behind without a validator.
        if fs
            .system_path("/usr/sbin")
            .join(format!("php-fpm{}", pool.version))
            .try_exists()
            .map_err(fs_error)?
        {
            add_php_apply(&mut txn, &pool.path, &pool.version)?;
        } else {
            txn.check_uninstalled_php_pool(user, pool.version);
        }
    }
    Ok((txn, json!({"deleted": true})))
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
    txn.test(Command::new(format!("/usr/sbin/php-fpm{php}"), CONFIG_TIMEOUT).args(["-t"]));
    let unit = format!("php{php}-fpm.service");
    txn.restart_php_pool(
        Command::new("/usr/bin/systemctl", CONFIG_TIMEOUT).args(["restart", "--", &unit]),
        pool,
    )
    .map_err(fs_error)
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
