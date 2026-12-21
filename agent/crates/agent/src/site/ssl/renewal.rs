use std::{collections::BTreeMap, env, ffi::OsStr, io, io::Read, path::Path};

use lpanel_proto::{ResponseError, validate};
use serde_json::{Map, Value, json};
use time::{Duration, OffsetDateTime};
use tokio::time::Instant;

use super::{
    ACME_ISSUANCE_TIMEOUT, Order, Site, conflict, format_expiry, fs_error, installed_expiry,
    lock_config, vhost_uses_certificate,
};
use crate::{
    REQUEST_TIMEOUT,
    fs_root::FsRoot,
    operations::{Operations, timed_out},
    site::{agent_owner, hosted_vhost_paths, parse_vhost, vhost_path},
    templates::{certificate_dir, has_tls},
};

const RENEWAL_WINDOW: Duration = Duration::days(30);
// Leave time for rollback and the reply before the CLI's six-hour timeout.
const BATCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5 * 3600 + 55 * 60);
const SITE_BUDGET: std::time::Duration = REQUEST_TIMEOUT
    .saturating_add(ACME_ISSUANCE_TIMEOUT)
    .saturating_add(REQUEST_TIMEOUT);
const CURSOR_DIR: &str = "/var/lib/lpanel-agent/ssl-renewal";
const CURSOR_FILE: &str = "next-domain";
const MAX_DOMAIN_BYTES: usize = 253;

pub(crate) async fn renew_due(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    renew_due_with_env(ops, params, deadline, |key| env::var(key)).await
}

pub(in crate::site) async fn renew_due_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Clone + Send + 'static,
) -> Result<Value, ResponseError> {
    validate::ssl_renew_due_params(params)?;
    let ops = ops.clone();
    let batch_deadline = Instant::now() + BATCH_TIMEOUT;
    tokio::spawn(async move {
        let _batch = ops
            .issuance_reservations
            .renewal_batch
            .try_lock()
            .map_err(|_| conflict("a scheduled certificate renewal is already running"))?;
        let cutoff = OffsetDateTime::now_utc() + RENEWAL_WINDOW;
        let (
            Discovery {
                mut due,
                installed,
                errors,
            },
            cursor,
        ) = {
            let _guard = lock_config(&ops, deadline).await?;
            let fs = ops.fs.clone();
            tokio::task::spawn_blocking(move || {
                let cursor = load_cursor(&fs).map_err(fs_error)?;
                Ok::<_, ResponseError>((discover(&fs, cutoff, deadline)?, cursor))
            })
            .await
            .map_err(|error| fs_error(error.into()))??
        };
        // Use a lower bound so a site leaving the due set cannot reset the rotation.
        let prioritized = cursor.map_or_else(BTreeMap::new, |domain| due.split_off(&domain));
        let mut pending = prioritized.into_iter().chain(due).peekable();
        let mut results = BTreeMap::new();
        // Keep the per-order deadlines intact through installation and rollback.
        while let Some((domain, user)) = pending
            .next_if(|_| batch_deadline.saturating_duration_since(Instant::now()) >= SITE_BUDGET)
        {
            let result = match renew_site(&ops, &user, &domain, cutoff, read_env.clone()).await {
                Ok(Some(expires_at)) => json!({
                    "domain": domain, "status": "renewed", "expires_at": expires_at,
                }),
                Ok(None) => continue,
                Err(error) => json!({
                    "domain": domain, "status": "failed", "error": error,
                }),
            };
            results.insert(domain, result);
        }
        if let Some((domain, _)) = pending.peek() {
            let fs = ops.fs.clone();
            let next_domain = domain.clone();
            tokio::task::spawn_blocking(move || store_cursor(&fs, &next_domain))
                .await
                .map_err(|error| fs_error(error.into()))?
                .map_err(fs_error)?;
            for (domain, _) in pending {
                let result = json!({
                    "domain": domain, "status": "failed", "error": timed_out(),
                });
                results.insert(domain, result);
            }
        }
        let mut reply = json!({"results": results.into_values().collect::<Vec<_>>()});
        if !installed.is_empty() {
            reply["installed"] = json!(installed);
        }
        if !errors.is_empty() {
            reply["discovery_errors"] = json!(errors);
        }
        Ok(reply)
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

fn load_cursor(fs: &FsRoot) -> io::Result<Option<String>> {
    let file = fs
        .trusted_directory(Path::new(CURSOR_DIR))
        .and_then(|directory| {
            FsRoot::open_trusted_file_at(&directory, OsStr::new(CURSOR_FILE), 0o077)
        });
    let file = match file {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut domain = String::new();
    file.take((MAX_DOMAIN_BYTES + 1) as u64)
        .read_to_string(&mut domain)?;
    if domain.len() > MAX_DOMAIN_BYTES
        || validate::normalize_domain(&domain).as_ref().ok() != Some(&domain)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid certificate renewal cursor",
        ));
    }
    Ok(Some(domain))
}

fn store_cursor(fs: &FsRoot, domain: &str) -> io::Result<()> {
    let directory = Path::new(CURSOR_DIR);
    fs.durable_private_directory(directory)?;
    fs.write_atomic(
        directory.join(CURSOR_FILE),
        domain.as_bytes(),
        0o600,
        agent_owner(),
    )
}

#[derive(Default)]
struct Discovery {
    due: BTreeMap<String, String>,
    installed: BTreeMap<String, Value>,
    errors: Vec<Value>,
}

fn discover(
    fs: &FsRoot,
    cutoff: OffsetDateTime,
    deadline: Instant,
) -> Result<Discovery, ResponseError> {
    let mut discovery = Discovery::default();
    for path in hosted_vhost_paths(fs)? {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let mut contents = String::new();
        if let Err(error) = fs
            .open_trusted_file(&path, 0o022)
            .and_then(|mut file| file.read_to_string(&mut contents))
        {
            tracing::warn!(path = %path.display(), %error, "skipping vhost during certificate renewal discovery");
            discovery
                .errors
                .push(json!({"path": path.display().to_string(), "error": fs_error(error)}));
            continue;
        }
        let vhost = parse_vhost(path, &contents);
        let (Some(user), Some(domain)) = (vhost.owner, vhost.names.first()) else {
            continue;
        };
        if !vhost.managed
            || vhost.suspended
            || validate::account_name(&user).is_err()
            || validate::normalize_domain(domain).as_ref().ok() != Some(domain)
            || vhost.path.with_extension("conf") != vhost_path(domain)
        {
            continue;
        }
        let expiry = installed_expiry(fs, domain);
        if let Ok(Some(expiry)) = &expiry {
            // A previous batch can commit after its caller disconnects. Report
            // the installed certificate even when it is no longer due.
            let directory = certificate_dir(domain);
            if vhost.path == vhost_path(domain) && vhost_uses_certificate(&contents, &directory) {
                match has_tls(fs, &directory)
                    .map_err(fs_error)
                    .and_then(|present| present.then(|| format_expiry(*expiry)).transpose())
                {
                    Ok(Some(expires_at)) => {
                        discovery.installed.insert(
                            domain.clone(),
                            json!({"user": user, "expires_at": expires_at}),
                        );
                    }
                    Ok(None) => (),
                    Err(error) => discovery
                        .errors
                        .push(json!({"domain": domain, "error": error})),
                }
            }
        }
        // Include read errors so the batch can report them per domain.
        if !matches!(expiry, Ok(None)) && !matches!(expiry, Ok(Some(expiry)) if expiry > cutoff) {
            discovery.due.insert(domain.clone(), user);
        }
    }
    Ok(discovery)
}

async fn renew_site(
    ops: &Operations,
    user: &str,
    domain: &str,
    cutoff: OffsetDateTime,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + 'static,
) -> Result<Option<String>, ResponseError> {
    let slot = ops.issuance_reservations.acquire_slot()?;
    let order = {
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        let guard = lock_config(ops, deadline).await?;
        let fs = ops.fs.clone();
        let user = user.to_owned();
        let domain = domain.to_owned();
        let site = tokio::task::spawn_blocking(move || {
            // Another request may have renewed or removed the certificate since discovery.
            if !is_due(&fs, &domain, cutoff)? {
                return Ok(None);
            }
            let site = Site::load(&fs, &user, &domain)?;
            site.validate_names(read_env)?;
            Ok::<_, ResponseError>(Some(site))
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        let Some(site) = site else { return Ok(None) };
        Order::prepare(ops, &guard, site, None, slot, deadline).await?
    };
    order.install(ops, None).await.map(Some)
}

fn is_due(fs: &FsRoot, domain: &str, cutoff: OffsetDateTime) -> Result<bool, ResponseError> {
    let marker = super::certificate_dir(domain).join(super::CUSTOM_CERTIFICATE);
    match fs.open_trusted_file(&marker, 0o077) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(installed_expiry(fs, domain)?.is_some_and(|expiry| expiry <= cutoff))
        }
        Err(error) => Err(fs_error(error)),
    }
}
