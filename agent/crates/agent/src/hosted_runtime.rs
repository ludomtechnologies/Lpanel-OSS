use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read},
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    time::Duration,
};

use data_encoding::HEXLOWER;
use lpanel_proto::{ErrorCode, ResponseError, validate::hosted_runtime as protocol};
use nix::{
    fcntl::{OFlag, OpenHow, ResolveFlag, openat2},
    unistd::{fchdir, geteuid},
};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    task::JoinSet,
    time::{Instant, sleep, timeout_at},
};

use crate::{
    account::config_error,
    command::Command,
    config_txn::{ConfigError, ConfigGuard, ConfigTxn, queue},
    fs_root::FsRoot,
    operations::{Operations, ServiceState, command_error, timed_out},
    site::{self, agent_owner},
    templates::vhost_path,
};
use protocol::{
    AppAction, HostedLimits, HostedTarget, ListeningMode, RuntimeAction, RuntimeKind, StartCommand,
};

mod build;
mod install;
pub(crate) mod network;
mod port;
pub use build::launch_project;
pub(crate) use build::{Jobs as BuildJobs, valid_unit as valid_build_unit};

const STATE: &str = "/var/lib/lpanel-agent/hosted-runtime";
const RUNTIMES: &str = "/opt/lpanel/runtimes";
const REDIS: &str = "/usr/bin/redis-server";
const MAX_APPS: usize = 8;
const MAX_RECORD: u64 = 512 * 1024;
const PROBE_REQUEST: &[u8] = b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
const PROBE_ATTEMPT: Duration = Duration::from_millis(250);
const APP_STATUS_TIMEOUT: Duration = Duration::from_millis(750);
const STATUS_READ_TIMEOUT: Duration = Duration::from_secs(3);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const INVENTORY_TIMEOUT: Duration = Duration::from_secs(5);
const INVENTORY_TTL: Duration = Duration::from_secs(60);
const INVENTORY_ERROR_TTL: Duration = Duration::from_secs(5);
const LIVE_DIR: &str = "/run/lpanel-hosted";
const LAUNCHER: &str = "/opt/lpanel/current/bin/lpanel-agent";
const PROXY_ROOT: &str = "/etc/nginx/lpanel/app-routes";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct App {
    id: String,
    user: String,
    domain: String,
    enabled: bool,
    #[serde(default = "published_by_default", skip_serializing_if = "is_published")]
    published: bool,
    executable: PathBuf,
    spec: StoredAppSpec,
}

fn is_published(value: &bool) -> bool {
    *value
}

fn published_by_default() -> bool {
    true
}

// Keep the on-disk format for apps created with an existing working directory.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredAppSpec {
    kind: RuntimeKind,
    version: String,
    path: String,
    root: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    limits: HostedLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(default, skip_serializing_if = "is_interpreter_start")]
    start_command: StartCommand,
}

fn is_interpreter_start(command: &StartCommand) -> bool {
    *command == StartCommand::Runtime
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cache {
    user: String,
    password: String,
    limits: HostedLimits,
}

#[derive(Clone, Serialize)]
struct Runtime {
    kind: RuntimeKind,
    version: String,
    #[serde(skip)]
    executable: PathBuf,
    managed: bool,
}

#[derive(Clone, Serialize)]
struct Inventory {
    runtimes: Vec<Runtime>,
    redis_available: bool,
    image_tools_available: bool,
    redis_version: Option<String>,
    port_network_available: bool,
    node_lts: [u16; 3],
}

pub(crate) struct CachedInventory {
    expires: Instant,
    result: Result<Inventory, ResponseError>,
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let (action, target) = protocol::params(params, &ops.fs.system_path("/etc/passwd"), read_env)?;
    let Some(target) = target else {
        if matches!(action, RuntimeAction::Inventory) {
            return Ok(json!(inventory(ops, deadline).await?));
        }
        if matches!(action, RuntimeAction::InstallProgress) {
            return Ok(json!({"phase": *ops.runtime_install_progress.lock().await}));
        }
        let ops = ops.clone();
        return crate::package_log::detach(
            async move { install::change(&ops, action, deadline).await },
        )
        .await
        .map_err(internal)?;
    };
    let ops = ops.clone();
    tokio::spawn(async move { manage(&ops, action, target, deadline).await })
        .await
        .map_err(internal)?
}

async fn manage(
    ops: &Operations,
    action: RuntimeAction,
    target: HostedTarget,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    let deadline = if matches!(action, RuntimeAction::List | RuntimeAction::CacheStatus) {
        deadline.min(Instant::now() + STATUS_READ_TIMEOUT)
    } else {
        deadline
    };
    let guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let HostedTarget {
        user,
        domain,
        cutoff,
    } = target;
    site::check_dispatch_deadline(cutoff)?;
    let allow_suspended = matches!(
        action,
        RuntimeAction::List
            | RuntimeAction::Logs { .. }
            | RuntimeAction::BuildStatus { .. }
            | RuntimeAction::BuildCancel { .. }
            | RuntimeAction::CacheStatus
            | RuntimeAction::CacheDisable
            | RuntimeAction::Control {
                operation: AppAction::Stop | AppAction::Delete,
                ..
            }
    );
    let (site, _) = site::read_app_site(fs, &user, &domain, allow_suspended)?;
    let mut txn = ConfigTxn::new(fs.clone());
    let account_apps = || apps(fs, Some(&user));
    let find_app = |id: &str| -> Result<App, ResponseError> {
        let app: App = read_record(fs, &app_path(&user, id))?.ok_or_else(app_missing)?;
        if app.user != user || app.domain != domain || app.id != id {
            return Err(app_missing());
        }
        Ok(app)
    };
    let result = match action {
        RuntimeAction::List => {
            let mut apps = account_apps()?;
            apps.retain(|app| app.domain == domain);
            drop(guard);
            return app_statuses(ops, apps, deadline).await;
        }
        RuntimeAction::Detect { name } => {
            drop(guard);
            return build::project(ops, "detect", &user, &format!("apps/{name}"), deadline).await;
        }
        RuntimeAction::BuildStart {
            id,
            job,
            operation,
            limits,
            minutes,
        } => {
            let app = find_app(&id)?;
            return build::start(
                ops,
                &app,
                site.owner,
                job,
                operation,
                (limits, minutes),
                deadline,
            )
            .await;
        }
        RuntimeAction::BuildStatus { ref id, ref job }
        | RuntimeAction::BuildCancel { ref id, ref job } => {
            let app = find_app(id)?;
            drop(guard);
            return build::status(
                ops,
                &app,
                job,
                matches!(action, RuntimeAction::BuildCancel { .. }),
                deadline,
            )
            .await;
        }
        RuntimeAction::Create { name, app: spec } => {
            if spec.listening_mode == ListeningMode::Port {
                network::require(fs)?;
            }
            let root = format!("apps/{name}");
            let executable = inventory(ops, deadline)
                .await?
                .runtimes
                .into_iter()
                .find(|runtime| runtime.kind == spec.kind && runtime.version == spec.version)
                .and_then(|runtime| {
                    let path = runtime.executable;
                    trusted_executable(fs, &path, &path)
                })
                .ok_or_else(|| validation("selected runtime is not installed"))?;
            let account_apps = account_apps()?;
            if account_apps
                .iter()
                .any(|other| other.domain == domain && other.spec.path == spec.path)
            {
                return Err(conflict("an app already uses this site path"));
            }
            if account_apps.len() >= MAX_APPS {
                return Err(conflict("hosting account app limit reached"));
            }
            if spec.starter {
                build::project(ops, "starter", &user, &root, deadline).await?;
            }
            check_root(fs, &user, site.owner, &root).map_err(|_| {
                validation("app directory must exist inside the account home without symlinks")
            })?;
            fs.durable_private_directory(Path::new(STATE))
                .map_err(internal)?;
            let id = random_hex::<16>()?;
            let port = (spec.listening_mode == ListeningMode::Port).then(|| port::allocate(&id));
            let app = App {
                id,
                user,
                domain,
                enabled: spec.start,
                published: spec.start,
                executable,
                spec: StoredAppSpec {
                    kind: spec.kind,
                    version: spec.version,
                    path: spec.path,
                    root,
                    args: spec.args,
                    env: spec.env,
                    limits: spec.limits,
                    port,
                    start_command: spec.start_command,
                },
            };
            app.stage(fs, &mut txn, false, site.web_gid)?;
            if app.published {
                app.stage_proxy(fs, &mut txn, true)?;
            }
            app.view(if app.enabled { "running" } else { "stopped" })
        }
        RuntimeAction::Control { id, operation } => {
            let mut app = find_app(&id)?;
            let remove = matches!(operation, AppAction::Delete);
            if matches!(operation, AppAction::Start)
                && app.enabled
                && queue::state(ops.runner.as_ref(), &app.unit("service"), deadline)
                    .await
                    .map_err(config_error)?
                    == ServiceState::Active
                && answers_http(fs, &app.id, deadline).await
            {
                return Ok(app.view("running"));
            }
            app.enabled = matches!(operation, AppAction::Start | AppAction::Restart);
            if app.enabled {
                if app.spec.port.is_some() {
                    network::require(fs)?;
                }
                check_root(fs, &user, site.owner, &app.spec.root).map_err(|_| {
                    validation("app directory must exist inside the account home without symlinks")
                })?;
            }
            let publish = app.enabled && !app.published;
            if publish {
                app.published = true;
                app.stage_proxy(fs, &mut txn, true)?;
            }
            app.stage(fs, &mut txn, remove, site.web_gid)?;
            if remove {
                build::stage_stop(&mut txn, &app)?;
                if app.published {
                    app.stage_proxy(fs, &mut txn, false)?;
                }
            }
            app.view(if app.enabled { "running" } else { "stopped" })
        }
        RuntimeAction::Details { id } => {
            return Ok(find_app(&id)?.view("stopped"));
        }
        RuntimeAction::Logs { id } => {
            let app = find_app(&id)?;
            let unit = format!("_SYSTEMD_UNIT={}", app.unit("service"));
            let output = ops
                .run(
                    "/usr/bin/journalctl",
                    ["--no-pager", "--output=cat", "--lines=100", "--", &unit],
                    deadline,
                )
                .await?;
            if !output.status.success() {
                return Err(internal("cannot read app logs"));
            }
            return Ok(json!({"text": String::from_utf8_lossy(&output.stdout)}));
        }
        RuntimeAction::CacheStatus => {
            return Ok(cache(fs, &user)?.map_or(Value::Null, |cache| cache.view()));
        }
        RuntimeAction::CacheEnable { limits } => {
            if let Some(cache) = cache(fs, &user)? {
                return Ok(cache.view());
            }
            if !redis_available(fs) {
                return Err(conflict("Redis server is not installed"));
            }
            fs.durable_private_directory(Path::new(STATE))
                .map_err(internal)?;
            let cache = Cache {
                user,
                password: random_hex::<32>()?,
                limits,
            };
            stage_json(&mut txn, cache_path(&cache.user), &cache)?;
            cache.stage(&mut txn, true)?;
            cache.view()
        }
        RuntimeAction::CacheDisable => {
            let Some(cache) = cache(fs, &user)? else {
                return Ok(Value::Null);
            };
            cache.stage(&mut txn, false)?;
            txn.stage_removal(cache_path(&user)).map_err(internal)?;
            Value::Null
        }
        RuntimeAction::Inventory
        | RuntimeAction::InstallProgress
        | RuntimeAction::NodeInstall { .. }
        | RuntimeAction::NodeRemove { .. }
        | RuntimeAction::NetworkInstall
        | RuntimeAction::RedisInstall
        | RuntimeAction::ImageInstall => {
            return Err(validation(
                "runtime administration takes no site parameters",
            ));
        }
    };
    txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    Ok(result)
}

async fn app_statuses(
    ops: &Operations,
    apps: Vec<App>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let report = ops.recovery.report().await;
    let mut probes = JoinSet::new();
    for app in apps {
        let unit = app.unit("service");
        let recovery_failed = app.enabled
            && report
                .service_errors
                .iter()
                .any(|error| error.service == unit);
        let fs = ops.fs.clone();
        let runner = ops.runner.clone();
        let deadline = deadline.min(Instant::now() + APP_STATUS_TIMEOUT);
        probes.spawn(async move {
            let status = match queue::state(runner.as_ref(), &unit, deadline).await? {
                ServiceState::Active if answers_http(&fs, &app.id, deadline).await => "running",
                ServiceState::Active | ServiceState::Settling => "starting",
                ServiceState::Failed => "failed",
                ServiceState::Inactive if recovery_failed => "failed",
                ServiceState::Inactive => "stopped",
            };
            let view = app.view(status);
            Ok::<_, ConfigError>((app.id, view))
        });
    }
    let mut result = BTreeMap::new();
    while let Some(probe) = probes.join_next().await {
        let (id, view) = probe.map_err(internal)?.map_err(config_error)?;
        result.insert(id, view);
    }
    Ok(json!(result.into_values().collect::<Vec<_>>()))
}

fn validation(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Validation, message)
}

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

fn internal(error: impl std::fmt::Display) -> ResponseError {
    ResponseError::new(ErrorCode::Internal, format!("hosted runtime: {error}"))
}

fn app_missing() -> ResponseError {
    ResponseError::new(ErrorCode::NotFound, "hosted app not found")
}

fn random_hex<const N: usize>() -> Result<String, ResponseError> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| internal("cannot generate random value"))?;
    Ok(HEXLOWER.encode(&bytes))
}

fn short_hash(parts: &[&str]) -> String {
    let mut hash = ring::digest::Context::new(&SHA256);
    for part in parts {
        hash.update(part.as_bytes());
        hash.update(b"\0");
    }
    HEXLOWER.encode(&hash.finish().as_ref()[..16])
}

fn app_path(user: &str, id: &str) -> PathBuf {
    Path::new(STATE).join(format!("{user}-app-{id}.json"))
}

fn cache_path(user: &str) -> PathBuf {
    Path::new(STATE).join(format!("{user}-redis.json"))
}

fn read_record<T: DeserializeOwned>(fs: &FsRoot, path: &Path) -> Result<Option<T>, ResponseError> {
    match fs.open_trusted_file(path, 0o077) {
        Ok(file) => serde_json::from_reader(file.take(MAX_RECORD))
            .map(Some)
            .map_err(internal),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(internal(error)),
    }
}

fn stage_json(
    txn: &mut ConfigTxn,
    path: PathBuf,
    data: &impl Serialize,
) -> Result<(), ResponseError> {
    let bytes = serde_json::to_vec(data).map_err(internal)?;
    txn.stage(path, bytes, 0o600, agent_owner())
        .map_err(internal)
}

fn state_names(fs: &FsRoot) -> Result<Vec<std::ffi::OsString>, ResponseError> {
    match fs.protected_names(Path::new(STATE)) {
        Ok(names) => Ok(names),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(internal(error)),
    }
}

fn apps(fs: &FsRoot, user: Option<&str>) -> Result<Vec<App>, ResponseError> {
    let mut apps = Vec::new();
    for filename in state_names(fs)? {
        let Some((owner, id)) = filename
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .and_then(|stem| stem.split_once("-app-"))
        else {
            continue;
        };
        if !protocol::valid_id(id) || user.is_some_and(|user| user != owner) {
            continue;
        }
        if let Some(app) = read_record::<App>(fs, &app_path(owner, id))? {
            if app.user != owner || app.id != id {
                return Err(internal("app record identity does not match"));
            }
            apps.push(app);
        }
    }
    Ok(apps)
}

fn cache(fs: &FsRoot, user: &str) -> Result<Option<Cache>, ResponseError> {
    let cache = read_record::<Cache>(fs, &cache_path(user))?;
    if cache.as_ref().is_some_and(|cache| cache.user != user) {
        return Err(internal("cache record identity does not match"));
    }
    Ok(cache)
}

pub(crate) fn wordpress_cache(
    fs: &FsRoot,
    user: &str,
) -> Result<Option<(String, String)>, ResponseError> {
    Ok(cache(fs, user)?.map(|cache| (cache.socket(), cache.password)))
}

pub(crate) fn usage_units(fs: &FsRoot, user: &str) -> Result<Vec<(String, String)>, ResponseError> {
    let mut units = apps(fs, Some(user))?
        .into_iter()
        .map(|app| {
            (
                app.unit("service"),
                format!("{}{}", app.domain, app.spec.path),
            )
        })
        .collect::<Vec<_>>();
    units.sort_unstable_by(|first, second| first.1.cmp(&second.1));
    if cache(fs, user)?.is_some() {
        units.push((Cache::unit_for(user), "Redis cache".to_owned()));
    }
    Ok(units)
}

pub(crate) fn valid_unit(unit: &str) -> bool {
    if let Some(stem) = unit.strip_prefix("lpanel-hosted-") {
        stem.rsplit_once('.').is_some_and(|(id, suffix)| {
            (protocol::valid_id(id) && matches!(suffix, "service" | "socket" | "slice"))
                || (suffix == "service"
                    && id.strip_suffix("-network").is_some_and(protocol::valid_id))
        })
    } else if let Some((user, id)) = unit
        .strip_prefix("lpanel-acct-")
        .and_then(|name| name.strip_suffix(".slice"))
        .and_then(|name| name.rsplit_once('-'))
    {
        lpanel_proto::validate::account_name(user).is_ok() && protocol::valid_id(id)
    } else {
        unit.strip_prefix("lpanel-cache-")
            .and_then(|stem| stem.strip_suffix(".service"))
            .is_some_and(|user| lpanel_proto::validate::account_name(user).is_ok())
    }
}

pub(crate) fn service_id(unit: &str) -> Option<&str> {
    unit.strip_prefix("lpanel-hosted-")?
        .strip_suffix(".service")
        .filter(|id| protocol::valid_id(id))
}

fn socket_name(id: &str) -> String {
    format!("{id}.sock")
}

async fn answers_http(fs: &FsRoot, id: &str, deadline: Instant) -> bool {
    // systemd listens before the interpreter takes over. Require a complete
    // response head from the app, and bound untrusted reads and wait time.
    let deadline = deadline.min(Instant::now() + PROBE_ATTEMPT);
    let received = timeout_at(deadline, async {
        let mut socket =
            UnixStream::connect(fs.system_path(LIVE_DIR).join(socket_name(id))).await?;
        socket.write_all(PROBE_REQUEST).await?;
        let mut response = BufReader::new(socket.take(8192));
        let mut line = Vec::new();
        response.read_until(b'\n', &mut line).await?;
        let status = line.strip_suffix(b"\r\n").and_then(|line| {
            let mut fields = line.splitn(3, |byte| *byte == b' ');
            let version = fields.next()?;
            let code = fields.next()?;
            if !matches!(version, b"HTTP/1.0" | b"HTTP/1.1") {
                return None;
            }
            match code {
                [b'2'..=b'4', b'0'..=b'9', b'0'..=b'9'] => Some(()),
                _ => None,
            }
        });
        if status.is_none() {
            return Ok(false);
        }
        loop {
            line.clear();
            response.read_until(b'\n', &mut line).await?;
            if line == b"\r\n" {
                return Ok::<_, io::Error>(true);
            }
            if !line.ends_with(b"\r\n") || !line.contains(&b':') {
                return Ok(false);
            }
        }
    })
    .await;
    matches!(received, Ok(Ok(true)))
}

pub(crate) async fn wait_for_http(fs: &FsRoot, id: &str, deadline: Instant) -> bool {
    let deadline = deadline.min(Instant::now() + STARTUP_TIMEOUT);
    while Instant::now() < deadline {
        if answers_http(fs, id, deadline).await {
            return true;
        }
        tokio::time::sleep_until(deadline.min(Instant::now() + Duration::from_millis(100))).await;
    }
    false
}

pub(crate) fn proxy_include(user: &str, domain: &str) -> String {
    format!("include {}/*.app;", proxy_dir(user, domain).display())
}

fn proxy_dir(user: &str, domain: &str) -> PathBuf {
    Path::new(PROXY_ROOT).join(short_hash(&[user, domain]))
}

impl App {
    fn unit(&self, suffix: &str) -> String {
        format!("lpanel-hosted-{}.{suffix}", self.id)
    }

    fn slice(&self) -> String {
        format!("lpanel-acct-{}-{}.slice", self.user, self.id)
    }

    fn compatible_slice(&self, fs: &FsRoot) -> Result<String, ResponseError> {
        if self.spec.port.is_none() {
            return Ok(crate::account_slice::name(&self.user));
        }
        if site::account_php::enabled(fs, &self.user)? {
            Ok(self.slice())
        } else {
            Ok(self.unit("slice"))
        }
    }

    fn socket(&self) -> String {
        format!("{LIVE_DIR}/{}", socket_name(&self.id))
    }

    fn proxy_path(&self) -> PathBuf {
        proxy_dir(&self.user, &self.domain).join(format!("{}.app", self.id))
    }

    fn view(&self, status: &str) -> Value {
        json!({"id": self.id, "kind": self.spec.kind, "version": self.spec.version, "path": self.spec.path,
            "root": self.spec.root, "status": status,
            "listening_mode": self.spec.port.map_or(ListeningMode::Socket, |_| ListeningMode::Port)})
    }

    fn stage(
        &self,
        fs: &FsRoot,
        txn: &mut ConfigTxn,
        remove: bool,
        web_gid: u32,
    ) -> Result<(), ResponseError> {
        let path = app_path(&self.user, &self.id);
        if remove {
            txn.stage_removal(path).map_err(internal)?;
        } else {
            stage_json(txn, path, self)?;
        }
        let slice = self.compatible_slice(fs)?;
        self.stage_units(fs, txn, !remove && self.enabled, web_gid, &slice)
    }

    fn stage_units(
        &self,
        fs: &FsRoot,
        txn: &mut ConfigTxn,
        start: bool,
        web_gid: u32,
        slice: &str,
    ) -> Result<(), ResponseError> {
        txn.stage_managed_unit(
            self.unit("socket"),
            start.then(|| self.socket_unit(web_gid)),
        )
        .map_err(internal)?;
        if self.spec.port.is_some() {
            for old in [self.unit("slice"), self.slice()] {
                if old != slice
                    && crate::account_slice::installed(fs, &old)
                        .map_err(internal)?
                        .is_some()
                {
                    txn.stage_managed_unit(old, None).map_err(internal)?;
                }
            }
            txn.stage_managed_unit(
                slice.to_owned(),
                start.then(|| format!("[Slice]\n{}", resource_limits(self.spec.limits))),
            )
            .map_err(internal)?;
            txn.stage_managed_unit(
                self.network_service(),
                start.then(|| self.network_unit(slice)),
            )
            .map_err(internal)?;
        }
        txn.stage_managed_unit(
            self.unit("service"),
            start.then(|| self.service_unit(slice)),
        )
        .map_err(internal)
    }

    fn socket_unit(&self, web_gid: u32) -> String {
        let socket = self.socket();
        format!(
            "[Socket]\nListenStream={socket}\nSocketUser=root\nSocketGroup={web_gid}\nSocketMode=0660\nDirectoryMode=0755\nRemoveOnStop=yes\n"
        )
    }

    fn service_unit(&self, slice: &str) -> String {
        let socket_unit = self.unit("socket");
        let user = &self.user;
        let spec = limits(self.spec.limits);
        let isolation = self.spec.port.map(port::restrictions).unwrap_or_default();
        let dependencies = if self.spec.port.is_some() {
            let network = self.network_service();
            format!("BindsTo={network}\nAfter={network}\nJoinsNamespaceOf={network}\n")
        } else {
            String::new()
        };
        let path = app_path(user, &self.id);
        format!(
            "[Unit]\nRequires={socket_unit}\nAfter={socket_unit}\n{dependencies}\
            [Service]\nType=exec\nSlice={slice}\nUser={user}\nSockets={socket_unit}\n\
            LoadCredential=app.json:{}\nExecStartPre={LAUNCHER} check-hosted-app\nExecStart={LAUNCHER} run-hosted-app\n\
            ReadWritePaths=/home/{user}\n{spec}{isolation}",
            path.display()
        )
    }

    fn network_service(&self) -> String {
        format!("lpanel-hosted-{}-network.service", self.id)
    }

    fn network_unit(&self, slice: &str) -> String {
        let service = self.unit("service");
        let user = &self.user;
        format!(
            "[Unit]\nDescription=Hosted app network and account SMTP relay\nPartOf={service}\nWants=network-online.target\nAfter=network-online.target\n\
            [Service]\nType=notify\nNotifyAccess=main\nSlice={slice}\nPrivateNetwork=yes\n\
            ExecStart={LAUNCHER} run-hosted-network {user}\n\
            NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nUMask=0077\n\
            TemporaryFileSystem=/run/lpanel-egress:mode=0700\nDevicePolicy=closed\nDeviceAllow=/dev/net/tun rw\n\
            CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_CHOWN CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID\n\
            TimeoutStartSec=8s\nTimeoutStopSec=8s\nLimitCORE=0\nLimitNOFILE=4096\n"
        )
    }

    fn proxy(&self) -> String {
        let path = &self.spec.path;
        let socket = self.socket();
        let block = |location: &str| {
            format!(
                r#"location {location} {{
    proxy_pass http://unix:{socket};
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_ignore_headers X-Accel-Redirect X-Accel-Limit-Rate;
}}
"#
            )
        };
        if path == "/" {
            block("~ ^/")
        } else {
            block(&format!("= {path}")) + &block(&format!("^~ {path}/"))
        }
    }

    fn stage_proxy(
        &self,
        fs: &FsRoot,
        txn: &mut ConfigTxn,
        create: bool,
    ) -> Result<(), ResponseError> {
        let path = self.proxy_path();
        let mut changes = vec![path.clone()];
        if create {
            // Keep the vhost include scoped to this site's files during rebuilds.
            fs.durable_private_directory(&proxy_dir(&self.user, &self.domain))
                .map_err(internal)?;
            txn.stage(path, self.proxy(), 0o644, agent_owner())
                .map_err(internal)?;
            // Vhosts from releases before the app manager need the include once.
            let vhost = vhost_path(&self.domain);
            let mut contents = String::new();
            fs.open_trusted_file(&vhost, 0o022)
                .and_then(|mut file| file.read_to_string(&mut contents))
                .map_err(internal)?;
            let include = proxy_include(&self.user, &self.domain);
            if !contents.lines().any(|line| line.trim() == include) {
                let offset = contents
                    .find("\n    location / {")
                    .ok_or_else(|| conflict("managed vhost needs a configuration rebuild"))?;
                contents.insert_str(offset, &format!("\n    {include}\n"));
                txn.stage(&vhost, contents, 0o644, agent_owner())
                    .map_err(internal)?;
                changes.push(vhost);
            }
        } else {
            txn.stage_removal(path).map_err(internal)?;
        }
        txn.require_active_nginx();
        site::test_nginx(txn);
        txn.reload_for(site::nginx_command("reload"), changes)
            .map_err(internal)
    }
}

fn limits(limits: HostedLimits) -> String {
    format!(
        "NoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\nPrivateDevices=yes\n\
        UMask=0077\n{}\
        LimitCORE=0\nLimitNOFILE=4096\nTimeoutStartSec=10s\nTimeoutStopSec=8s\n\
        Restart=on-failure\nRestartSec=2s\nLogRateLimitIntervalSec=30s\nLogRateLimitBurst=100\n",
        resource_limits(limits)
    )
}

fn resource_limits(limits: HostedLimits) -> String {
    format!(
        "MemoryMax={}M\nMemorySwapMax=0\nCPUQuota={}%\nIOAccounting=yes\nTasksMax={}\n",
        limits.memory_mb, limits.cpu_percent, limits.tasks_max
    )
}

impl Cache {
    fn unit(&self) -> String {
        Self::unit_for(&self.user)
    }

    fn unit_for(user: &str) -> String {
        format!("lpanel-cache-{user}.service")
    }

    fn runtime_dir(&self) -> String {
        format!("lpanel-cache-{}", self.user)
    }

    fn socket(&self) -> String {
        format!("/run/{}/redis.sock", self.runtime_dir())
    }

    fn memory_mb(&self) -> u32 {
        (self.limits.memory_mb / 2).min(256)
    }

    fn config_path(&self) -> PathBuf {
        Path::new(STATE).join(format!("{}-redis.conf", self.user))
    }

    fn config(&self) -> String {
        let secret_hash = HEXLOWER.encode(digest(&SHA256, self.password.as_bytes()).as_ref());
        format!(
            "port 0\nunixsocket {}\nunixsocketperm 700\n\
            daemonize no\nsupervised systemd\nsave \"\"\nappendonly no\n\
            maxmemory {}mb\nmaxmemory-policy allkeys-lru\nmaxclients 128\n\
            user default off\nuser cache on #{secret_hash} ~* &* +@all -@admin -@dangerous\n",
            self.socket(),
            self.memory_mb()
        )
    }

    fn service_unit(&self) -> String {
        let config = self.config_path();
        let slice = crate::account_slice::name(&self.user);
        format!(
            "[Service]\nType=notify\nSlice={slice}\nUser={}\nRuntimeDirectory={}\nRuntimeDirectoryMode=0700\n\
            ProtectHome=yes\nRestrictAddressFamilies=AF_UNIX\nLoadCredential=redis.conf:{}\n\
            ExecStart={REDIS} %d/redis.conf\n{}",
            self.user,
            self.runtime_dir(),
            config.display(),
            limits(self.limits)
        )
    }

    fn stage(&self, txn: &mut ConfigTxn, start: bool) -> Result<(), ResponseError> {
        txn.stage_managed_unit(self.unit(), start.then(|| self.service_unit()))
            .map_err(internal)?;
        if start {
            txn.stage(self.config_path(), self.config(), 0o600, agent_owner())
                .map_err(internal)
        } else {
            txn.stage_removal(self.config_path()).map_err(internal)
        }
    }

    fn view(&self) -> Value {
        json!({"socket": self.socket(), "username": "cache", "password": self.password, "memory_mb": self.memory_mb()})
    }
}

fn trusted_executable(fs: &FsRoot, candidate: &Path, allowed: &Path) -> Option<PathBuf> {
    let path = fs.resolved_config_path(candidate).ok()?;
    if !path.starts_with(allowed) {
        return None;
    }
    let metadata = fs.open_trusted_file(&path, 0o022).ok()?.metadata().ok()?;
    (metadata.mode() & 0o111 != 0).then_some(path)
}

pub(crate) fn redis_available(fs: &FsRoot) -> bool {
    trusted_executable(fs, Path::new(REDIS), Path::new("/usr/bin")).is_some()
}

async fn inventory(ops: &Operations, deadline: Instant) -> Result<Inventory, ResponseError> {
    let mut cache = timeout_at(deadline, ops.runtime_inventory.lock())
        .await
        .map_err(|_| timed_out())?;
    let snapshot = match cache.as_mut() {
        Some(snapshot) if Instant::now() < snapshot.expires => snapshot,
        _ => {
            let deadline = deadline.min(Instant::now() + INVENTORY_TIMEOUT);
            let host = crate::php_versions::PhpHost::from(ops);
            let (runtimes, redis) = tokio::join!(
                scan_runtimes(ops, deadline),
                crate::php_versions::redis_package::version(&host, deadline)
            );
            let result = runtimes.map(|runtimes| Inventory {
                runtimes,
                redis_available: redis_available(&ops.fs),
                image_tools_available: crate::php_versions::image_package::available(&ops.fs),
                redis_version: redis.ok().flatten(),
                port_network_available: network::available(&ops.fs),
                node_lts: protocol::NODE_LTS,
            });
            // Throttle failed probes as well so requests cannot cause a retry storm.
            let ttl = if result.is_ok() {
                INVENTORY_TTL
            } else {
                INVENTORY_ERROR_TTL
            };
            cache.insert(CachedInventory {
                expires: Instant::now() + ttl,
                result,
            })
        }
    };
    snapshot.result.clone()
}

async fn scan_runtimes(ops: &Operations, deadline: Instant) -> Result<Vec<Runtime>, ResponseError> {
    let mut runtimes = Vec::new();
    for (kind, name, binary) in [
        (RuntimeKind::Node, "node", "node"),
        (RuntimeKind::Python, "python", "python3"),
    ] {
        let directory = Path::new(RUNTIMES).join(name);
        let versions = match ops.fs.protected_names(&directory) {
            Ok(versions) => versions,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(internal(error)),
        };
        for version in versions {
            let Some(version) = version
                .to_str()
                .filter(|version| protocol::runtime_version(version))
            else {
                continue;
            };
            let root = directory.join(version);
            if let Some(executable) =
                trusted_executable(&ops.fs, &root.join("bin").join(binary), &root)
            {
                runtimes.push(Runtime {
                    kind,
                    version: version.to_owned(),
                    executable,
                    managed: kind == RuntimeKind::Node && install::managed(&ops.fs, version),
                });
            }
        }
        let bin = Path::new("/usr/bin");
        let Some(executable) = trusted_executable(&ops.fs, &bin.join(binary), bin) else {
            continue;
        };
        let program = "/usr/sbin/runuser";
        let command = Command::new(program, deadline.saturating_duration_since(Instant::now()))
            .clear_environment()
            .args([
                "-u".as_ref(),
                "nobody".as_ref(),
                "--".as_ref(),
                executable.as_os_str(),
                "--version".as_ref(),
            ]);
        let output = timeout_at(deadline, ops.runner.run(&command))
            .await
            .map_err(|_| timed_out())?
            .map_err(|error| command_error(program, error))?;
        if output.status.success() {
            let version = String::from_utf8_lossy(&output.stdout);
            let version = version.trim();
            let version = version
                .strip_prefix("Python ")
                .or_else(|| version.strip_prefix('v'))
                .unwrap_or(version);
            if protocol::runtime_version(version)
                && !runtimes
                    .iter()
                    .any(|item| item.kind == kind && item.version == version)
            {
                runtimes.push(Runtime {
                    kind,
                    version: version.to_owned(),
                    executable,
                    managed: false,
                });
            }
        }
    }
    Ok(runtimes)
}

fn open_root(home: &fs::File, relative: &str) -> io::Result<fs::File> {
    if relative != "."
        && (relative.len() > 200
            || relative.split('/').any(|part| {
                part.is_empty()
                    || part.len() > 64
                    || matches!(part, "." | "..")
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            }))
    {
        return Err(io::Error::other("invalid app root"));
    }
    Ok(openat2(
        home,
        relative,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
            .resolve(
                ResolveFlag::RESOLVE_BENEATH
                    | ResolveFlag::RESOLVE_NO_SYMLINKS
                    | ResolveFlag::RESOLVE_NO_XDEV,
            ),
    )?
    .into())
}

fn check_root(
    fs: &FsRoot,
    user: &str,
    owner: crate::fs_root::Owner,
    relative: &str,
) -> io::Result<()> {
    let home = fs
        .open_account_home(user, owner, false)?
        .ok_or_else(|| io::Error::other("missing account home"))?;
    open_root(&home, relative).map(drop)
}

/// The systemd unit invokes this after dropping privileges. Resolve the home and
/// app root again on every launch, then exec into the interpreter with the same PID and socket FD.
fn launch_home(user: &str) -> io::Result<fs::File> {
    if geteuid().is_root() {
        return Err(io::Error::other("hosted apps require an unprivileged user"));
    }
    lpanel_proto::validate::account_name(user).map_err(|error| io::Error::other(error.message))?;
    let home: fs::File = openat2(
        nix::fcntl::AT_FDCWD,
        format!("/home/{user}").as_str(),
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS),
    )?
    .into();
    if home.metadata()?.uid() != geteuid().as_raw() {
        return Err(io::Error::other("app home ownership changed"));
    }
    Ok(home)
}

pub async fn launch(check: bool) -> io::Result<()> {
    let credentials = env::var_os("CREDENTIALS_DIRECTORY")
        .ok_or_else(|| io::Error::other("missing systemd credentials"))?;
    let app: App = serde_json::from_reader(
        fs::File::open(Path::new(&credentials).join("app.json"))?.take(MAX_RECORD),
    )?;
    let home = launch_home(&app.user)?;
    let cwd = open_root(&home, &app.spec.root)?;
    fchdir(&cwd)?;
    if check {
        return if app.executable.metadata()?.is_file() {
            Ok(())
        } else {
            Err(io::Error::other("invalid runtime executable"))
        };
    }
    let mut command = build::app_command(&app)?;
    if let Some(port) = app.spec.port {
        command
            .env("HOST", "127.0.0.1")
            .env("PORT", port.to_string());
        port::serve(command, port).await
    } else {
        Err(command.exec())
    }
}

pub(crate) fn stage_account_slice_migration(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    limited: bool,
) -> Result<(), ResponseError> {
    for app in apps(fs, Some(user))? {
        let (source, destination) = if limited {
            (app.unit("slice"), app.slice())
        } else {
            (app.slice(), app.unit("slice"))
        };
        if app.enabled
            && app.spec.port.is_some()
            && crate::account_slice::installed(fs, &source)
                .map_err(internal)?
                .is_some()
        {
            let (site, _) = site::active_app_site(fs, user, &app.domain)?;
            app.stage_units(fs, txn, true, site.web_gid, &destination)?;
        }
    }
    Ok(())
}

pub(crate) fn stage_account_suspension(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
) -> Result<bool, ResponseError> {
    let mut changed = false;
    for app in apps(fs, Some(user))? {
        build::stage_stop(txn, &app)?;
        changed = true;
        if app.enabled {
            app.stage_units(fs, txn, false, 0, &app.compatible_slice(fs)?)?;
        }
    }
    if let Some(cache) = cache(fs, user)? {
        cache.stage(txn, false)?;
        changed = true;
    }
    Ok(changed)
}

pub(crate) fn stage_site_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    domain: &str,
    nginx: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    for app in apps(fs, Some(user))?
        .iter()
        .filter(|app| app.domain == domain)
    {
        remove_app(fs, txn, app, nginx)?;
    }
    Ok(())
}

pub(crate) fn stage_account_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    nginx: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    for app in apps(fs, Some(user))? {
        remove_app(fs, txn, &app, nginx)?;
    }
    if let Some(cache) = cache(fs, user)? {
        cache.stage(txn, false)?;
        txn.stage_removal(cache_path(user)).map_err(internal)?;
    }
    Ok(())
}

pub(crate) fn stage_pruned(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    pruned: &std::collections::HashSet<&Path>,
    nginx: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    if !pruned.is_empty() {
        for app in apps(fs, None)? {
            if pruned.contains(vhost_path(&app.domain).as_path()) {
                remove_app(fs, txn, &app, nginx)?;
            }
        }
    }
    Ok(())
}

fn remove_app(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    app: &App,
    nginx: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    if app.published {
        let path = app.proxy_path();
        txn.stage_removal(&path).map_err(internal)?;
        nginx.push(path);
        txn.require_active_nginx();
    }
    build::stage_stop(txn, app)?;
    app.stage(fs, txn, true, 0)
}

pub(crate) async fn restore(ops: &Operations, account: Option<&str>) {
    let fs = &ops.fs;
    let names = match async {
        let _guard = restore_guard(ops).await?;
        state_names(fs)
    }
    .await
    {
        Ok(names) => names,
        Err(error) => {
            tracing::warn!(message = %error.message, "cannot enumerate hosted runtime services");
            return;
        }
    };
    for filename in names {
        let Some(stem) = filename
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
        else {
            continue;
        };
        let (user, id, unit) = if let Some(user) = stem.strip_suffix("-redis") {
            (user, None, Cache::unit_for(user))
        } else if let Some((user, id)) = stem.split_once("-app-")
            && protocol::valid_id(id)
        {
            (user, Some(id), format!("lpanel-hosted-{id}.service"))
        } else {
            continue;
        };
        if lpanel_proto::validate::account_name(user).is_err()
            || account.is_some_and(|account| account != user)
        {
            continue;
        }
        if let Err(error) = restore_record(ops, user, id, &unit).await {
            tracing::warn!(%unit, message = %error.message, "cannot restore hosted runtime service");
        }
    }
}

async fn restore_guard(ops: &Operations) -> Result<ConfigGuard, ResponseError> {
    loop {
        let deadline = Instant::now() + Duration::from_secs(20);
        match ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery).await {
            Err(
                ConfigError::ActivationInProgress
                | ConfigError::ServiceRecoveryPending(_)
                | ConfigError::TimedOut,
            ) => {
                sleep(Duration::from_secs(2)).await;
            }
            result => return result.map_err(config_error),
        }
    }
}

async fn restore_record(
    ops: &Operations,
    user: &str,
    id: Option<&str>,
    unit: &str,
) -> Result<(), ResponseError> {
    let guard = restore_guard(ops).await?;
    let fs = &ops.fs;
    let runner = ops.runner.as_ref();
    let deadline = Instant::now() + queue::LIFECYCLE_TIMEOUT;
    let result: Result<(), ResponseError> = async {
        // Suspension, deletion and explicit app stops can race reconciliation.
        // Recheck the durable desired state while holding the configuration lock.
        if !crate::account::ready_account(fs, user).is_ok_and(|(_, suspended)| !suspended) {
            return Ok(());
        }
        let mut txn = ConfigTxn::new(fs.clone());
        if let Some(id) = id {
            let Some(app) = read_record::<App>(fs, &app_path(user, id))? else {
                return Ok(());
            };
            if app.user != user || app.id != id {
                return Err(internal("app record identity does not match"));
            }
            if !app.enabled {
                return Ok(());
            }
            let (site, _) = site::active_app_site(fs, user, &app.domain)?;
            let service = queue::state(runner, unit, deadline)
                .await
                .map_err(config_error)?;
            let socket = queue::state(runner, &app.unit("socket"), deadline)
                .await
                .map_err(config_error)?;
            let slice = app.compatible_slice(fs)?;
            let mut network_current = true;
            if app.spec.port.is_some() {
                network::require(fs)?;
                let network = app.network_service();
                network_current = queue::state(runner, &network, deadline)
                    .await
                    .map_err(config_error)?
                    == ServiceState::Active;
                if network_current {
                    // Reconcile already running helpers from releases that used
                    // a common SMTP source. Restart the app with its helper so
                    // it joins the replacement network namespace.
                    let mut installed = String::new();
                    network_current = fs
                        .open_trusted_file(&queue::unit_path(&network), 0o022)
                        .and_then(|file| file.take(MAX_RECORD).read_to_string(&mut installed))
                        .is_ok()
                        && installed == app.network_unit(&slice);
                }
            }
            let current = crate::account_slice::installed(fs, unit).map_err(internal)?;
            if service == ServiceState::Active
                && socket == ServiceState::Active
                && network_current
                && current.as_deref() == Some(&app.service_unit(&slice))
            {
                return Ok(());
            }
            app.stage_units(fs, &mut txn, true, site.web_gid, &slice)?;
        } else {
            let Some(cache) = cache(fs, user)? else {
                return Ok(());
            };
            let current = crate::account_slice::installed(fs, unit).map_err(internal)?;
            if queue::state(runner, unit, deadline)
                .await
                .map_err(config_error)?
                == ServiceState::Active
                && current.as_deref() == Some(&cache.service_unit())
            {
                return Ok(());
            }
            cache.stage(&mut txn, true)?;
        }
        txn.apply_locked(&guard, runner, deadline, &ops.recovery)
            .await
            .map_err(config_error)
    }
    .await;
    match &result {
        Ok(()) => ops.recovery.clear_issue(unit).await,
        Err(error) => ops.recovery.record_issue(unit, error.message.clone()).await,
    }
    result
}

#[cfg(test)]
mod tests;
