use std::{
    collections::HashSet,
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    path::Path,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, SystemTime},
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use maxminddb::Reader;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Map, Value, json};
use time::{Date, OffsetDateTime};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    task::spawn_blocking,
    time::{Instant, MissedTickBehavior, interval, timeout_at},
};

use crate::{
    account::config_error,
    config_txn::{ConfigGuard, ConfigTxn},
    fs_root::FsRoot,
    operations::{Operations, timed_out},
    site::{self, TrafficConfig, agent_owner},
    templates::{POINTERS_MARKER, access_log_path, traffic_log_path},
};

mod stats;
mod store;
use store::State;

pub(crate) const MARKER: &str = "# lpanel-traffic-id: ";
const STORE: &str = "/var/lib/lpanel-agent/traffic";
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_GEOIP_BYTES: u64 = 128 * 1024 * 1024;
static REPORT_ADMISSION: LazyLock<ReportAdmission> = LazyLock::new(ReportAdmission::new);

struct ReportAdmission {
    slots: Semaphore,
    clients: Mutex<HashSet<i64>>,
}

impl ReportAdmission {
    fn new() -> Self {
        Self {
            slots: Semaphore::new(4),
            clients: Mutex::new(HashSet::new()),
        }
    }

    fn try_acquire(&self, client_id: Option<i64>) -> Result<ReportPermit<'_>, ResponseError> {
        let busy = || internal("Traffic reports are busy.");
        let mut clients = self.clients.lock().map_err(|_| busy())?;
        if client_id.is_some_and(|id| clients.contains(&id)) {
            return Err(busy());
        }
        let slot = self.slots.try_acquire().map_err(|_| busy())?;
        if let Some(id) = client_id {
            clients.insert(id);
        }
        Ok(ReportPermit {
            admission: self,
            client_id,
            _slot: slot,
        })
    }
}

struct ReportPermit<'a> {
    admission: &'a ReportAdmission,
    client_id: Option<i64>,
    _slot: SemaphorePermit<'a>,
}

impl Drop for ReportPermit<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.client_id
            && let Ok(mut clients) = self.admission.clients.lock()
        {
            clients.remove(&id);
        }
    }
}

pub(crate) fn new_id() -> Result<String, ResponseError> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| internal("Could not generate a traffic log identifier."))?;
    Ok(data_encoding::HEXLOWER.encode(&bytes))
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn logging_id(config: &[u8]) -> Option<&str> {
    std::str::from_utf8(config.split(|&byte| byte == b'\n').nth(2)?)
        .ok()?
        .strip_prefix(MARKER)
        .filter(|id| valid_id(id))
}

pub(crate) fn enable_logging(config: &mut String, domain: &str, id: &str) -> io::Result<()> {
    enable_access_logging(config, domain, id)?;
    site::error_logs::configure(config, domain, id);
    Ok(())
}

fn enable_access_logging(config: &mut String, domain: &str, id: &str) -> io::Result<()> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected hosted access log configuration",
        )
    };
    let old_log = format!("    access_log {};", access_log_path(domain));
    let (primary, pointers) = config
        .split_once(POINTERS_MARKER)
        .map_or((config.as_str(), None), |(main, pointers)| {
            (main, Some(pointers))
        });
    let log_prefix = old_log.trim_end_matches(';');
    let mut primary_logs = primary.lines().filter_map(|line| {
        if line == old_log {
            return Some((line.to_owned(), None));
        }
        let format = line
            .strip_prefix(log_prefix)?
            .strip_prefix(" lpc_")?
            .strip_suffix(';')?;
        (format.len() == 24 && format.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| (line.to_owned(), Some(format.to_owned())))
    });
    let (primary_log, cache_key) = primary_logs.next().ok_or_else(invalid)?;
    if !valid_id(id)
        || primary_logs.next().is_some()
        || pointers.is_some_and(|block| block.matches(&old_log).count() != 1)
    {
        return Err(invalid());
    }
    let mut lines = config.split_inclusive('\n');
    let header_end = lines.next().ok_or_else(invalid)?.len()
        + lines
            .next()
            .filter(|line| line.starts_with("# lpanel-account: "))
            .ok_or_else(invalid)?
            .len();
    let name = format!("lpanel_traffic_{id}");
    let log = format!("    access_log {} {name};", traffic_log_path(domain, id));
    *config = config.replace(&primary_log, &log);
    if primary_log != old_log {
        *config = config.replace(&old_log, &log);
    }
    // Keep the generation in each record so even a misplaced log cannot be
    // attributed to a different hosted site.
    let mut fields = r#"{"ip":"$remote_addr","at":"$time_iso8601","method":"$request_method","uri":"$request_uri","status":"$status","bytes":"$body_bytes_sent","referer":"$http_referer","agent":"$http_user_agent","content_type":"$sent_http_content_type"}"#.to_owned();
    if let Some(key) = cache_key {
        fields = fields
            .replace("$status", &format!("$lpc_{key}_log_status"))
            .replace(
                "$sent_http_content_type",
                &format!("$lpc_{key}_log_content_type"),
            );
    }
    let format = format!("{MARKER}{id}\nlog_format {name} escape=json '{id} {fields}';\n");
    config.insert_str(header_end, &format);
    Ok(())
}

pub(crate) fn preserve_logging(
    fs: &FsRoot,
    config: &mut String,
    domain: &str,
    id: Option<&str>,
) -> Result<(), ResponseError> {
    if let Some(id) = id {
        enable_access_logging(config, domain, id)
            .map_err(|_| internal("Could not render the hosted traffic log."))?;
    }
    site::error_logs::preserve_vhost_logging(fs, config, domain, id)
        .map_err(|_| internal("Could not preserve the hosted error log."))?;
    Ok(())
}

pub(crate) async fn run(ops: Arc<Operations>) {
    let mut ticks = interval(Duration::from_secs(300));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut progress = Progress::default();
    loop {
        ticks.tick().await;
        let fs = ops.fs.clone();
        let inventory = spawn_blocking(move || {
            let _guard = fs
                .lock_configuration_for_read()
                .map_err(|_| internal("Could not read committed hosted configurations."))?;
            site::traffic_configurations(&fs, Instant::now() + Duration::from_secs(30))
        })
        .await;
        let configs = match inventory {
            Ok(Ok(configs)) => configs,
            Ok(Err(error)) => {
                tracing::debug!(reason = %error.message, "traffic collection deferred");
                continue;
            }
            Err(error) => {
                tracing::warn!(%error, "traffic inventory worker failed");
                continue;
            }
        };
        if configs
            .iter()
            .any(|config| live(&config.path) && !config.error_logging)
            && let Err(error) = migrate(&ops).await
        {
            tracing::warn!(reason = %error.message, "could not enable hosted traffic logging");
        }
        if let Err(error) = site::error_logs::migrate_pools(&ops, &configs).await {
            tracing::warn!(reason = %error.message, "could not enable PHP pool diagnostics");
        }
        let fs = ops.fs.clone();
        progress = match spawn_blocking(move || {
            collect(&fs, configs, OffsetDateTime::now_utc(), progress)
        })
        .await
        {
            Ok(progress) => progress,
            Err(error) => {
                tracing::warn!(%error, "traffic collection worker failed");
                Progress::default()
            }
        };
    }
}

fn live(path: &Path) -> bool {
    path.extension() == Some(OsStr::new("conf"))
}

async fn migrate(ops: &Operations) -> Result<(), ResponseError> {
    let deadline = Instant::now() + Duration::from_secs(25);
    let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let fs = ops.fs.clone();
    let reservations = ops.issuance_reservations.clone();
    let txn = spawn_blocking(move || -> Result<_, ResponseError> {
        let mut txn = ConfigTxn::new(fs.clone());
        let mut paths = Vec::new();
        let mut users = HashSet::new();
        let configs = site::traffic_configurations(&fs, deadline)?;
        for TrafficConfig {
            path,
            domain,
            id,
            error_logging,
            user,
        } in &configs
        {
            if !live(path)
                || *error_logging
                || reservations
                    .check_available(std::iter::once(domain.as_str()))
                    .is_err()
            {
                continue;
            }
            let rendered = (|| {
                let mut config = String::new();
                fs.open_trusted_file(path, 0o022)?
                    .take(MAX_CONFIG_BYTES + 1)
                    .read_to_string(&mut config)?;
                if config.len() as u64 > MAX_CONFIG_BYTES {
                    return Err(io::Error::other(
                        "hosted configuration exceeds traffic migration limit",
                    ));
                }
                Ok(config)
            })();
            let config = rendered.and_then(|mut config| {
                if let Some(id) = id {
                    site::error_logs::configure(&mut config, domain, id);
                    if !site::error_logs::configured(&config, id) {
                        return Err(io::Error::other(
                            "unexpected hosted error log configuration",
                        ));
                    }
                } else {
                    let id = new_id().map_err(|error| io::Error::other(error.message))?;
                    enable_logging(&mut config, domain, &id)?;
                }
                Ok(config)
            });
            match config {
                Ok(config) => txn
                    .stage(path, config, 0o644, agent_owner())
                    .map_err(|_| internal("Could not stage hosted traffic logging."))?,
                Err(error) => {
                    tracing::warn!(%domain, %error, "could not prepare hosted traffic logging");
                    continue;
                }
            }
            paths.push(path.clone());
            users.insert(user);
            if paths.len() == 100 {
                break;
            }
        }
        if paths.is_empty() {
            return Ok(None);
        }
        for config in &configs {
            if users.contains(&config.user)
                && live(&config.path)
                && !config.error_logging
                && !paths.contains(&config.path)
                && site::error_logs::stage_pool_log_fallback(
                    &fs,
                    &mut txn,
                    &config.path,
                    &config.path,
                )?
            {
                paths.push(config.path.clone());
            }
        }
        txn.test(site::error_logs::storage_command());
        site::test_nginx(&mut txn);
        txn.reload_for(site::nginx_command("reload"), paths)
            .map_err(|_| internal("Could not stage nginx reload for traffic logging."))?;
        Ok(Some(txn))
    })
    .await
    .map_err(|_| internal("Traffic logging migration was interrupted."))??;
    if let Some(txn) = txn {
        txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
    }
    Ok(())
}

fn geoip(fs: &FsRoot) -> Option<Reader<Vec<u8>>> {
    let path = std::env::var_os("LPANEL_TRAFFIC_GEOIP_DB")?;
    if path.is_empty() {
        return None;
    }
    let load = || -> io::Result<_> {
        let mut bytes = Vec::new();
        fs.open_trusted_file(Path::new(&path), 0o022)?
            .take(MAX_GEOIP_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_GEOIP_BYTES {
            return Err(io::Error::other("GeoIP database exceeds the size limit"));
        }
        Reader::from_source(bytes).map_err(io::Error::other)
    };
    match load() {
        Ok(db) => Some(db),
        Err(error) => {
            tracing::warn!(%error, "traffic GeoIP database is unavailable");
            None
        }
    }
}

#[derive(Default)]
struct Progress {
    day: Option<Date>,
    completed: HashSet<String>,
}

fn collect(
    fs: &FsRoot,
    configs: Vec<TrafficConfig>,
    now: OffsetDateTime,
    mut progress: Progress,
) -> Progress {
    let active: HashSet<&str> = configs
        .iter()
        .filter_map(|config| config.id.as_deref())
        .collect();
    let new_day = progress.day != Some(now.date());
    if new_day {
        progress.day = Some(now.date());
        progress.completed.clear();
    } else {
        progress.completed.retain(|id| active.contains(id.as_str()));
        if active.len() == progress.completed.len() {
            return progress;
        }
    }
    if active.is_empty() && fs.trusted_directory(Path::new(STORE)).is_err() {
        return progress;
    }
    let store = match fs.durable_private_directory(Path::new(STORE)) {
        Ok(store) => store,
        Err(error) => {
            tracing::warn!(%error, "traffic statistics store is unavailable");
            return progress;
        }
    };
    let mut geo = None;
    let mut seen = HashSet::new();
    for TrafficConfig { domain, id, .. } in &configs {
        let Some(id) = id
            .as_deref()
            .filter(|id| !progress.completed.contains(*id) && seen.insert(*id))
        else {
            continue;
        };
        match store::collect_site(fs, &store, id, domain, OffsetDateTime::now_utc, &mut geo) {
            Ok(true) => {
                progress.completed.insert(id.to_owned());
            }
            Ok(false) => (),
            Err(error) => tracing::warn!(%domain, %error, "could not collect site traffic"),
        }
    }
    if new_day && let Err(error) = prune(fs, &store, &active, SystemTime::from(now)) {
        tracing::warn!(%error, "could not prune retired traffic statistics");
    }
    progress
}

fn prune(fs: &FsRoot, store: &File, active: &HashSet<&str>, now: SystemTime) -> io::Result<()> {
    for name in fs.protected_names(Path::new(STORE))? {
        let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|id| valid_id(id))
        else {
            continue;
        };
        if !active.contains(id) {
            let file = FsRoot::open_trusted_file_at(store, &name, 0o077)?;
            if now
                .duration_since(file.metadata()?.modified()?)
                .unwrap_or_default()
                > Duration::from_secs(30 * 86400)
            {
                fs.remove_file(&Path::new(STORE).join(name))?;
            }
        }
    }
    Ok(())
}

pub(crate) async fn report(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let (user, domain, month, client_id) =
        validate::traffic_report_params(params, |key| std::env::var(key))?;
    let fs = ops.fs.clone();
    let user = user.to_owned();
    let month = month.to_owned();
    let permit = REPORT_ADMISSION.try_acquire(client_id)?;
    let read = spawn_blocking(move || {
        let _permit = permit;
        validate::username_at(&user, &fs.system_path("/etc/passwd"))?;
        let id = {
            let _guard = fs
                .lock_configuration_for_read()
                .map_err(|_| internal("Could not read the committed hosted site."))?;
            site::traffic_identity(&fs, &user, &domain).map_err(|error| {
                if matches!(error.code, ErrorCode::Conflict) {
                    ResponseError::new(ErrorCode::NotFound, "Hosted site not found.")
                } else {
                    error
                }
            })?
        };
        let state = match id {
            Some(id) => State::load(&fs, &id)
                .map_err(|_| internal("Traffic statistics could not be read."))?,
            None => None,
        };
        Ok(json!(stats::report(&month, state.as_ref())))
    });
    timeout_at(deadline, read)
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| internal("Traffic report was interrupted."))?
}

fn internal(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Internal, message)
}

#[cfg(test)]
mod tests;
