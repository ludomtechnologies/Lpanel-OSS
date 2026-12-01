use std::{collections::BTreeMap, env, io, io::Read};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde_json::{Map, Value, json};
use time::{Duration, OffsetDateTime};
use tokio::time::Instant;
use x509_parser::pem::parse_x509_pem;

use super::{Order, Site, fs_error, lock_config, vhost_path};
use crate::{
    REQUEST_TIMEOUT,
    fs_root::FsRoot,
    operations::{Operations, timed_out},
    site::{hosted_vhost_paths, parse_vhost},
    templates::{TLS_CERT_FILE, certificate_dir},
};

const RENEWAL_WINDOW: Duration = Duration::days(30);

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
    tokio::spawn(async move {
        let cutoff = OffsetDateTime::now_utc() + RENEWAL_WINDOW;
        let (candidates, discovery_errors) = {
            let _guard = lock_config(&ops, deadline).await?;
            let fs = ops.fs.clone();
            tokio::task::spawn_blocking(move || candidates(&fs, cutoff, deadline))
                .await
                .map_err(|error| fs_error(error.into()))??
        };
        let mut results = Vec::new();
        for (domain, user) in candidates {
            match renew_site(&ops, &user, &domain, cutoff, read_env.clone()).await {
                Ok(Some(expires_at)) => results.push(json!({
                    "domain": domain, "status": "renewed", "expires_at": expires_at,
                })),
                Ok(None) => (),
                Err(error) => results.push(json!({
                    "domain": domain, "status": "failed", "error": error,
                })),
            }
        }
        let mut reply = json!({"results": results});
        if !discovery_errors.is_empty() {
            reply["discovery_errors"] = json!(discovery_errors);
        }
        Ok(reply)
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

type Candidates = (BTreeMap<String, String>, Vec<Value>);

fn candidates(
    fs: &FsRoot,
    cutoff: OffsetDateTime,
    deadline: Instant,
) -> Result<Candidates, ResponseError> {
    let mut candidates = BTreeMap::new();
    let mut errors = Vec::new();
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
            errors.push(json!({"path": path.display().to_string(), "error": fs_error(error)}));
            continue;
        }
        let vhost = parse_vhost(path, &contents);
        let (Some(user), Some(domain)) = (vhost.owner, vhost.names.first()) else {
            continue;
        };
        if vhost.managed
            && !vhost.suspended
            && validate::account_name(&user).is_ok()
            && validate::normalize_domain(domain).as_ref().ok() == Some(domain)
            && vhost.path.with_extension("conf") == vhost_path(domain)
            // Include read errors so the batch can report them per domain.
            && !matches!(is_due(fs, domain, cutoff), Ok(false))
        {
            candidates.insert(domain.clone(), user);
        }
    }
    Ok((candidates, errors))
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
    order.install(ops).await.map(Some)
}

fn is_due(fs: &FsRoot, domain: &str, cutoff: OffsetDateTime) -> Result<bool, ResponseError> {
    let path = certificate_dir(domain).join(TLS_CERT_FILE);
    let file = match fs.open_trusted_file(&path, 0o022) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(fs_error(error)),
    };
    // The leaf is the first PEM block in the installed fullchain.
    let mut bytes = Vec::new();
    file.take(64 * 1024)
        .read_to_end(&mut bytes)
        .map_err(fs_error)?;
    let invalid = || {
        ResponseError::new(
            ErrorCode::Internal,
            "cannot read installed certificate expiry",
        )
    };
    let (_, pem) = parse_x509_pem(&bytes).map_err(|_| invalid())?;
    if pem.label != "CERTIFICATE" {
        return Err(invalid());
    }
    let leaf = pem.parse_x509().map_err(|_| invalid())?;
    Ok(leaf.validity().not_after.to_datetime() <= cutoff)
}
