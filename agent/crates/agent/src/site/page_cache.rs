use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    io::{self, BufRead, BufReader, Read},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use data_encoding::HEXLOWER;
use lpanel_proto::{
    ResponseError,
    validate::{self, hosting_tools, page_cache},
};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use super::{
    add_nginx_apply, agent_owner, append_create_marker, check_dispatch_deadline, config_error,
    conflict, fs_error, nginx_command, read_app_site, read_vhost, test_nginx, vhost_pair, waf,
};
use crate::{
    command::Command,
    config_txn::{ConfigGuard, ConfigTxn, run_before_deadline},
    fs_root::FsRoot,
    operations::Operations,
    templates::{self, SUSPENDED_MARKER, VhostRules, vhost_owned_by, vhost_path},
};

mod storage;
pub(crate) use storage::Change as QuotaChange;
#[cfg(test)]
pub(crate) use storage::FakeQuotas;
pub(crate) use storage::ROOT as QUOTA_ROOT;

const CLEANUP_INTERVAL: Duration = Duration::from_secs(300);
const MARKER: &str = "# lpanel-page-cache-quota: ";
const MAX_PURGED_PATHS: usize = 128;
const MAX_MARKER_BYTES: u64 = 160 * 1024;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub size_mb: u32,
    #[serde(default)]
    pub wordpress: bool,
    generation: String,
    paths: BTreeMap<String, String>,
}

impl Policy {
    pub(crate) fn new(size_mb: u32, wordpress: bool) -> Result<Self, ResponseError> {
        Ok(Self {
            size_mb,
            wordpress,
            generation: generation()?,
            paths: BTreeMap::new(),
        })
    }

    pub(crate) fn marker(&self) -> Result<String, ResponseError> {
        let json = serde_json::to_string(self).map_err(|error| fs_error(error.into()))?;
        Ok(format!("{MARKER}{json}"))
    }

    fn purge(&mut self, path: Option<String>) -> Result<(), ResponseError> {
        if let Some(path) = path {
            if self.paths.len() >= MAX_PURGED_PATHS && !self.paths.contains_key(&path) {
                return Err(conflict(
                    "Purge the entire page cache before purging another URL.",
                ));
            }
            self.paths.insert(path, generation()?);
        } else {
            *self = Self::new(self.size_mb, self.wordpress)?;
        }
        Ok(())
    }
}

fn generation() -> Result<String, ResponseError> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| fs_error(io::Error::other("cannot generate a page cache key")))?;
    Ok(HEXLOWER.encode(&bytes))
}

fn valid_generation(value: &str) -> bool {
    value.len() == 32 && HEXLOWER.decode(value.as_bytes()).is_ok()
}

pub(crate) fn read(fs: &FsRoot, user: &str, domain: &str) -> Result<Option<Policy>, ResponseError> {
    let live = vhost_path(domain);
    for path in [&live, &live.with_extension("off")] {
        let file = match fs.open_trusted_file(path, 0o022) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(fs_error(error)),
        };
        let mut reader = BufReader::new(file);
        if !vhost_owned_by(reader.fill_buf().map_err(fs_error)?, user) {
            return Ok(None);
        }
        let mut line = String::new();
        for _ in 0..2 {
            line.clear();
            reader
                .by_ref()
                .take(1024)
                .read_line(&mut line)
                .map_err(fs_error)?;
        }
        let mut line = waf::read_policy_line(&mut reader, MAX_MARKER_BYTES).map_err(fs_error)?;
        if line.starts_with(waf::POLICY_MARKER) {
            line.clear();
            reader
                .take(MAX_MARKER_BYTES)
                .read_line(&mut line)
                .map_err(fs_error)?;
        }
        if let Some(value) = line.strip_prefix(MARKER) {
            let policy: Policy =
                serde_json::from_str(value).map_err(|error| fs_error(error.into()))?;
            page_cache::size(policy.size_mb)?;
            if policy.size_mb == 0
                || !valid_generation(&policy.generation)
                || policy.paths.len() > MAX_PURGED_PATHS
                || policy.paths.iter().any(|(path, value)| {
                    page_cache::path(path).is_err() || !valid_generation(value)
                })
            {
                return Err(fs_error(io::Error::other(
                    "invalid managed page cache policy",
                )));
            }
            return Ok(Some(policy));
        }
        if path != &live || line.trim_end() != SUSPENDED_MARKER {
            return Ok(None);
        }
    }
    Ok(None)
}

pub(crate) fn configured(
    current: Option<Policy>,
    size_mb: u32,
    wordpress: bool,
) -> Result<Option<Policy>, ResponseError> {
    page_cache::size(size_mb)?;
    match current {
        Some(policy) if policy.size_mb == size_mb && policy.wordpress == wordpress => {
            Ok(Some(policy))
        }
        _ if size_mb == 0 => Ok(None),
        _ => Policy::new(size_mb, wordpress).map(Some),
    }
}

pub(crate) fn cache_id(user: &str, domain: &str) -> String {
    let hash = digest(&SHA256, format!("{user}/{domain}").as_bytes());
    HEXLOWER.encode(&hash.as_ref()[..12])
}

pub(super) fn fill_error_page(user: &str, domain: &str) -> String {
    let id = cache_id(user, domain);
    format!("error_page 400 403 404 408 429 500 502 503 504 =204 @lpc_{id}_fill_done;")
}

pub(crate) fn nginx_policy(user: &str, domain: &str, policy: &Policy) -> Value {
    let id = cache_id(user, domain);
    let path = storage::site_dir(&id);
    // Regular expressions avoid nginx's fixed-size map hash buckets for long URLs.
    let paths: Vec<_> = policy
        .paths
        .iter()
        .map(|(path, generation)| {
            let mut pattern = String::from("~^");
            for character in path.chars() {
                if ".+*()".contains(character) {
                    pattern.push('\\');
                }
                pattern.push(character);
            }
            pattern.push('$');
            json!({"pattern": pattern, "generation": generation})
        })
        .collect();
    json!({
        "key": format!("lpc_{id}"),
        "directory": path.join("cache"),
        "fill_socket": path.join("fill/socket"),
        "fill_error_page": fill_error_page(user, domain),
        "wordpress": policy.wordpress,
        "max_path": page_cache::MAX_PATH,
        "zone_mb": policy.size_mb.div_ceil(32),
        "target_kb": policy.size_mb * 768,
        "generation": policy.generation,
        "paths": paths,
    })
}

pub(crate) fn stage_storage(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    domain: &str,
    size_mb: u32,
) -> Result<bool, ResponseError> {
    let change = storage::prepare(fs, user, domain, size_mb).map_err(|error| {
        tracing::warn!(%error, %domain, "page cache storage could not be prepared");
        conflict("Page cache requires a dedicated XFS volume with enforced project quotas at /var/cache/lpanel-page-cache.")
    })?;
    if let Some(change) = change {
        txn.stage_page_cache_quota(change);
        return Ok(true);
    }
    Ok(false)
}

pub(crate) async fn maintain(ops: Arc<Operations>) {
    let mut ticks = interval_at(Instant::now() + CLEANUP_INTERVAL, CLEANUP_INTERVAL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let deadline = Instant::now() + Duration::from_secs(3);
        let Ok(guard) = ConfigGuard::acquire_settled(&ops.fs, deadline).await else {
            continue;
        };
        let fs = ops.fs.clone();
        match tokio::task::spawn_blocking(move || {
            let _guard = guard;
            storage::clean_unused(&fs, deadline)
        })
        .await
        {
            Ok(Ok(())) => (),
            Ok(Err(error)) => tracing::debug!(%error, "page cache cleanup deferred"),
            Err(error) => tracing::warn!(%error, "page cache cleanup worker failed"),
        }
    }
}

fn supported_nginx(output: &[u8]) -> bool {
    std::str::from_utf8(output)
        .ok()
        .and_then(|output| output.trim().strip_prefix("nginx version: nginx/"))
        .and_then(|version| {
            let mut parts = version.split('.');
            Some((
                parts.next()?.parse::<u32>().ok()?,
                parts.next()?.parse::<u32>().ok()?,
            ))
        })
        .is_some_and(|version| version >= (1, 24))
}

pub(crate) async fn require_supported_nginx(
    ops: &Operations,
    deadline: Instant,
) -> Result<(), ResponseError> {
    #[cfg(test)]
    if ops.fs.page_cache_quotas.is_some() {
        return Ok(());
    }
    ops.page_cache_nginx
        .get_or_try_init(|| async {
            let command = Command::new("/usr/sbin/nginx", Duration::from_secs(5)).args(["-v"]);
            let output = run_before_deadline(
                ops.runner.as_ref(),
                &command,
                "read nginx version",
                deadline,
            )
            .await
            .map_err(config_error)?;
            if !supported_nginx(&output.stderr) {
                return Err(conflict("Page caching requires nginx 1.24 or later."));
            }
            Ok::<_, ResponseError>(())
        })
        .await?;
    Ok(())
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    purge: bool,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_with_env(ops, params, purge, deadline, |key| env::var(key)).await
}

pub(super) async fn dispatch_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    purge: bool,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let mut params = params.clone();
    let cutoff = validate::take_dispatch_deadline(&mut params)?;
    let (mut selector, desired, path) = if purge {
        let input: page_cache::Purge = hosting_tools::params(&params)?;
        if let Some(path) = &input.path {
            page_cache::path(path)?;
        }
        (input.selector(), None, input.path)
    } else {
        let input: page_cache::Configure = hosting_tools::params(&params)?;
        page_cache::size(input.size_mb)?;
        (
            input.selector(),
            Some((input.size_mb, input.wordpress)),
            None,
        )
    };
    selector.validate(&ops.fs.system_path("/etc/passwd"), read_env)?;
    let ops = ops.clone();
    tokio::spawn(async move {
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        check_dispatch_deadline(cutoff)?;
        let fs = ops.fs.clone();
        let txn = tokio::task::spawn_blocking(move || {
            let mut txn = ConfigTxn::new(fs.clone());
            if let Some(path) = stage_site(&fs, &mut txn, selector, desired, path)? {
                txn.require_active_services();
                txn.site_tools_update();
                test_nginx(&mut txn);
                add_nginx_apply(&mut txn, &path, "reload")?;
            }
            Ok::<_, ResponseError>((!txn.is_empty()).then_some(txn))
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        if desired.is_some_and(|(size, _)| size != 0) {
            require_supported_nginx(&ops, deadline).await?;
        }
        if let Some(txn) = txn {
            txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                .await
                .map_err(config_error)?;
        }
        Ok(match desired {
            Some((size_mb, _)) => json!({"size_mb": size_mb}),
            None => json!({"purged": true}),
        })
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

pub(crate) fn prepare_reconciliation(
    fs: &FsRoot,
    sites: &[validate::RebuildSite],
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Option<ConfigTxn>, ResponseError> {
    let mut txn = ConfigTxn::for_rebuild(fs.clone());
    let mut live = Vec::new();
    let mut domains = BTreeSet::new();
    for site in sites {
        crate::config_txn::check_deadline(deadline).map_err(config_error)?;
        let size = site
            .page_cache_mb
            .ok_or_else(|| conflict("Missing desired page cache size."))?;
        page_cache::size(size)?;
        let mut selector = hosting_tools::SiteSelector {
            user: site.user.clone(),
            domain: site.domain.clone(),
        };
        selector.validate(&fs.system_path("/etc/passwd"), &read_env)?;
        if !domains.insert(selector.domain.clone()) {
            return Err(conflict("Repeated site in page cache reconciliation."));
        }
        let path = stage_site(
            fs,
            &mut txn,
            selector,
            Some((size, site.page_cache_wordpress)),
            None,
        )
        .map_err(|error| {
            ResponseError::new(
                error.code,
                format!("Page cache for {}: {}", site.domain, error.message),
            )
        })?;
        live.extend(path);
    }
    if !live.is_empty() {
        txn.require_active_services();
        test_nginx(&mut txn);
        txn.reload_for(nginx_command("reload"), &live)
            .map_err(fs_error)?;
    }
    Ok((!txn.is_empty()).then_some(txn))
}

fn stage_site(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    selector: hosting_tools::SiteSelector,
    desired: Option<(u32, bool)>,
    path: Option<String>,
) -> Result<Option<PathBuf>, ResponseError> {
    let hosting_tools::SiteSelector { user, domain } = selector;
    if crate::appinstall::wordpress_copy_gate_pending(fs, &user)? {
        return Err(conflict("A WordPress copy or recovery is pending."));
    }
    let (_, mut vhost) = read_app_site(fs, &user, &domain, desired.is_some())?;
    let suspended = vhost.suspended;
    if suspended {
        let saved = vhost.path.with_extension("off");
        let file = fs.open_trusted_file(&saved, 0o022).map_err(fs_error)?;
        let saved = read_vhost(file, saved, Some(&user))?;
        vhost_pair(Some(&vhost), Some(&saved))?;
        if !saved.managed {
            return Err(conflict("The suspended site has no matching saved vhost."));
        }
        vhost = saved;
    }
    let current = read(fs, &user, &domain)?;
    let next = if let Some((size, wordpress)) = desired {
        if size == 0 && current.is_none() {
            return Ok(None);
        }
        let quota_changed = size != 0 && stage_storage(fs, txn, &user, &domain, size)?;
        if !quota_changed
            && current
                .as_ref()
                .is_some_and(|policy| policy.size_mb == size && policy.wordpress == wordpress)
        {
            return Ok(None);
        }
        if quota_changed {
            Some(Policy::new(size, wordpress)?)
        } else {
            configured(current, size, wordpress)?
        }
    } else {
        let mut policy = current.ok_or_else(|| conflict("Enable the page cache first."))?;
        policy.purge(path)?;
        Some(policy)
    };
    let rules = super::hosting_tools::read(fs, &user, &domain)?;
    let waf = super::waf::read_policy(fs, &user, &domain)?;
    let mut rendered = templates::render_vhost_with_saved_policy(
        fs,
        &user,
        &domain,
        vhost.attachments(),
        false,
        VhostRules {
            tools: Some(&rules),
            waf: waf.as_ref(),
            page_cache: next.as_ref(),
            ..Default::default()
        },
    )?;
    crate::traffic::preserve_logging(
        fs,
        &mut rendered.contents,
        &domain,
        vhost.traffic_id.as_deref(),
    )?;
    append_create_marker(&mut rendered.contents, vhost.create_request.as_deref());
    txn.stage(&vhost.path, rendered.contents, 0o644, agent_owner())
        .map_err(fs_error)?;
    Ok((!suspended).then_some(vhost.path))
}

#[cfg(test)]
#[test]
fn nginx_must_combine_repeated_upstream_headers() {
    assert!(!supported_nginx(b"nginx version: nginx/1.22.1\n"));
    assert!(supported_nginx(b"nginx version: nginx/1.24.0 (Ubuntu)\n"));
    assert!(supported_nginx(b"nginx version: nginx/1.26.3\n"));
    assert!(!supported_nginx(b"invalid"));
}
