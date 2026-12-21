use std::{
    env::{self, VarError},
    fs::{File, Permissions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Output,
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{
        app_store::{self, App, Request},
        domain_with_env,
    },
};
use nix::{
    errno::Errno,
    fcntl::{OFlag, openat},
    sys::stat::{Mode, mkdirat},
    unistd::{Gid, Uid, fchown},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use tokio::{
    sync::OwnedMutexGuard,
    time::{Instant, sleep, timeout_at},
};

use crate::{
    acme::StagedCertificate,
    command::Command,
    config_txn::{ConfigGuard, ConfigTxn, stop_transient_unit},
    fs_root::{FsRoot, Owner, directory_path},
    operations::{Operations, ServiceState, timed_out, transient_service_state},
    php_versions::app_store_package,
    site::{agent_owner, nginx_command, test_nginx},
    templates::SITES_DIR,
};

mod catalog;
mod runtime;
mod storage;
mod volume_backup;

pub(crate) use runtime::run;

const STATE: &str = "/var/lib/lpanel-agent/app-store";
const HOMES: &str = "/var/lib/lpanel-app-store";
const RUNTIME: &str = "/run/lpanel-app-store";
const AUTH: &str = "/etc/nginx/lpanel/app-store-auth";
const ACME_TIMEOUT: Duration = Duration::from_secs(180);

type ReadEnv = fn(&str) -> Result<String, VarError>;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Deployment {
    domain: String,
    image: String,
    blue: bool,
    running: bool,
    expires_at: i64,
    setup_password: Option<String>,
    volume_mib: u32,
}

fn user(app: App) -> String {
    format!("lpanel-store-{}", app.name())
}

fn home(app: App) -> PathBuf {
    Path::new(HOMES).join(app.name())
}

fn ingress(app: App) -> PathBuf {
    Path::new(HOMES).join(format!("{}-ingress", app.name()))
}

fn guest_ingress(app: App) -> PathBuf {
    home(app).join("ingress")
}

fn socket(app: App, blue: bool) -> PathBuf {
    ingress(app).join(if blue { "a.sock" } else { "b.sock" })
}

fn vhost(app: App) -> PathBuf {
    Path::new(SITES_DIR).join(format!("app-store-{}.conf", app.name()))
}

pub(crate) fn is_vhost(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("app-store-")?.strip_suffix(".conf"))
        .is_some_and(|name| App::ALL.into_iter().any(|app| app.name() == name))
}

fn manifest(app: App) -> PathBuf {
    Path::new(STATE).join(format!("{}.json", app.name()))
}

fn cleanup_path(app: App) -> PathBuf {
    Path::new(STATE).join(format!("{}.retired", app.name()))
}

fn log_marker(app: App) -> PathBuf {
    Path::new(STATE).join(format!("{}.attempted", app.name()))
}

fn record_install_log(ops: &Operations, app: App, text: &str) -> Result<(), ResponseError> {
    let text = &text.as_bytes()[..text.len().min(2048)];
    ops.fs
        .write_atomic(log_marker(app), text, 0o600, agent_owner())
        .map_err(fs_error)
}

fn certificate(app: App, name: &str) -> PathBuf {
    Path::new(STATE).join(app.name()).join(name)
}

fn credentials(app: App) -> PathBuf {
    Path::new(AUTH).join(app.name())
}

fn setup_password() -> Result<String, ResponseError> {
    let mut entropy = [0; 24];
    SystemRandom::new()
        .fill(&mut entropy)
        .map_err(|_| failure("Could not generate app setup credentials."))?;
    Ok(data_encoding::BASE64URL_NOPAD.encode(&entropy))
}

use volume_backup::{backup_path, import_volume, save_backup};

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

fn failure(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::CommandFailed, message)
}

fn fs_error(error: io::Error) -> ResponseError {
    tracing::warn!(%error, "app store filesystem operation failed");
    ResponseError::new(ErrorCode::Internal, "Could not access app store state.")
}

fn missing() -> ResponseError {
    ResponseError::new(ErrorCode::NotFound, "App is not installed.")
}

fn path_exists(fs: &FsRoot, path: &Path) -> Result<bool, ResponseError> {
    match fs.path_exists(path) {
        Ok(exists) => Ok(exists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(fs_error(error)),
    }
}

fn deployment(
    fs: &FsRoot,
    app: App,
    read_env: ReadEnv,
) -> Result<Option<Deployment>, ResponseError> {
    let file = match fs.open_trusted_file(&manifest(app), 0o077) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(fs_error(error)),
    };
    let state: Deployment = serde_json::from_reader(file.take(2048))
        .map_err(|_| failure("Invalid app store deployment record."))?;
    if domain_with_env(&state.domain, read_env)? != state.domain {
        return Err(conflict("Invalid app store deployment domain."));
    }
    app_store::volume_limit(state.volume_mib)?;
    app_store::image(&state.image, catalog::entry(app).repository)?;
    Ok(Some(state))
}

async fn output(
    ops: &Operations,
    mut cmd: Command,
    deadline: Instant,
    message: &str,
) -> Result<Output, ResponseError> {
    cmd.timeout = cmd
        .timeout
        .min(deadline.saturating_duration_since(Instant::now()));
    if cmd.timeout.is_zero() {
        return Err(timed_out());
    }
    ops.runner.run(&cmd).await.map_err(|_| failure(message))
}

async fn command(
    ops: &Operations,
    cmd: Command,
    deadline: Instant,
    message: &str,
) -> Result<Output, ResponseError> {
    let result = output(ops, cmd, deadline, message).await?;
    if result.status.success() {
        Ok(result)
    } else {
        Err(failure(message))
    }
}

fn tool_gates(app: App) -> PathBuf {
    Path::new(STATE).join("tools").join(app.name())
}

async fn settle_tool(ops: &Operations, app: App, deadline: Instant) -> Result<(), ResponseError> {
    let paths = tool_gates(app);
    // Revoke every pending launch before checking PID 1. A killed systemd-run
    // client may have sent a start request which systemd has yet to process.
    for name in ops
        .fs
        .private_names_recovering_atomic_writes(&paths)
        .map_err(fs_error)?
    {
        ops.fs.remove_file(&paths.join(name)).map_err(fs_error)?;
    }
    for kind in runtime::Tool::ALL {
        settle_unit(ops, &kind.unit(app), deadline).await?;
    }
    Ok(())
}

async fn settle_unit(ops: &Operations, unit: &str, deadline: Instant) -> Result<(), ResponseError> {
    let runner = ops.runner.as_ref();
    let state = timeout_at(deadline, transient_service_state(runner, unit))
        .await
        .map_err(|_| timed_out())?;
    if !matches!(state, Some(ServiceState::Inactive | ServiceState::Failed)) {
        stop_transient_unit(runner, unit, deadline)
            .await
            .map_err(crate::account::config_error)?;
    }
    // Wait for systemd to collect its transient unit before reusing the name.
    // A failed unit can also leave a populated cgroup.
    let events = Path::new("/sys/fs/cgroup/system.slice")
        .join(unit)
        .join("cgroup.events");
    loop {
        match ops.fs.open_trusted_file(&events, 0o022) {
            Ok(file) => {
                let mut contents = String::new();
                file.take(1024)
                    .read_to_string(&mut contents)
                    .map_err(fs_error)?;
                if !contents.lines().any(|line| line == "populated 0") {
                    return Err(failure("The previous app store tool is still running."));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
        let state = output(
            ops,
            systemctl(&["show", "--property=LoadState", "--", unit]),
            deadline,
            "Could not verify the previous app store tool.",
        )
        .await?;
        if state.stdout == b"LoadState=not-found\n" {
            return Ok(());
        }
        if state.stdout != b"LoadState=loaded\n" {
            return Err(failure("Could not verify the previous app store tool."));
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn tool_output(
    ops: &Operations,
    app: App,
    cmd: Command,
    deadline: Instant,
    message: &str,
) -> Result<Output, ResponseError> {
    run_tool(
        ops,
        app,
        runtime::Tool::General,
        cmd,
        deadline,
        message,
        None,
    )
    .await
}

async fn run_tool(
    ops: &Operations,
    app: App,
    kind: runtime::Tool,
    cmd: Command,
    deadline: Instant,
    message: &str,
    file_limit: Option<u64>,
) -> Result<Output, ResponseError> {
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    let paths = tool_gates(app);
    let dir = ops.fs.durable_private_directory(&paths).map_err(fs_error)?;
    let gate = tempfile::Builder::new()
        .rand_bytes(16)
        .tempfile_in(directory_path(&dir))
        .map_err(fs_error)?;
    let gate_path = std::fs::read_link(directory_path(&dir))
        .map_err(fs_error)?
        .join(
            gate.path()
                .file_name()
                .ok_or_else(|| failure("Invalid tool gate."))?,
        );
    let result = output(
        ops,
        runtime::tool(app, kind, &gate_path, cmd, file_limit),
        deadline,
        message,
    )
    .await;
    // The caller still holds the lock even if the job's deadline has expired.
    drop(gate);
    settle_unit(
        ops,
        &kind.unit(app),
        Instant::now() + Duration::from_secs(25),
    )
    .await?;
    result
}

async fn tool(
    ops: &Operations,
    app: App,
    cmd: Command,
    deadline: Instant,
    message: &str,
) -> Result<Output, ResponseError> {
    let result = tool_output(ops, app, cmd, deadline, message).await?;
    if result.status.success() {
        Ok(result)
    } else {
        Err(failure(message))
    }
}

fn systemctl(args: &[&str]) -> Command {
    Command::new("/usr/bin/systemctl", Duration::from_secs(45))
        .clear_environment()
        .args(args.iter().copied())
        .wait_for_exit_on_failure()
}

async fn unit_status(
    ops: &Operations,
    app: App,
    deadline: Instant,
) -> Result<(String, String), ResponseError> {
    let message = "Could not read the app service state.";
    let output = output(
        ops,
        systemctl(&[
            "show",
            "--property=LoadState,ActiveState,Description",
            "--",
            &runtime::unit(app),
        ]),
        deadline,
        message,
    )
    .await?;
    let text = String::from_utf8_lossy(&output.stdout);
    let value = |key| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap_or_default()
            .to_owned()
    };
    let state = value("ActiveState=");
    if value("LoadState=") == "not-found" && state == "inactive" {
        return Ok((state, String::new()));
    }
    if !output.status.success() || state.is_empty() {
        return Err(failure(message));
    }
    Ok((state, value("Description=")))
}

async fn stop(ops: &Operations, app: App, deadline: Instant) -> Result<(), ResponseError> {
    let unit = runtime::unit(app);
    let (state, _) = unit_status(ops, app, deadline).await?;
    if !matches!(state.as_str(), "inactive" | "failed") {
        command(
            ops,
            systemctl(&["stop", "--", &unit]),
            deadline,
            "Could not stop the app service.",
        )
        .await?;
    }
    let (state, _) = unit_status(ops, app, deadline).await?;
    if !matches!(state.as_str(), "inactive" | "failed") {
        return Err(failure("The app service did not stop."));
    }
    if state == "failed" {
        command(
            ops,
            systemctl(&["reset-failed", "--", &unit]),
            deadline,
            "Could not reset the app service.",
        )
        .await?;
    }
    Ok(())
}

fn account(fs: &FsRoot, app: App) -> Result<Option<Owner>, ResponseError> {
    let file = fs
        .open_trusted_file(Path::new("/etc/passwd"), 0o022)
        .map_err(fs_error)?;
    let mut passwd = String::new();
    file.take(1024 * 1024)
        .read_to_string(&mut passwd)
        .map_err(fs_error)?;
    let username = user(app);
    let home = home(app);
    let mut rows = passwd
        .lines()
        .filter_map(|line| line.strip_prefix(&username)?.strip_prefix(':'));
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    let fields: Vec<_> = row.split(':').collect();
    match fields.as_slice() {
        [
            "x",
            uid,
            gid,
            "Lpanel app store",
            directory,
            "/usr/sbin/nologin",
        ] if home.to_str() == Some(*directory) && rows.next().is_none() => {
            let uid = uid.parse::<u32>().ok().filter(|id| (1..1000).contains(id));
            let gid = gid.parse::<u32>().ok().filter(|id| (1..1000).contains(id));
            if let Some((uid, gid)) = uid.zip(gid) {
                return Ok(Some(Owner { uid, gid }));
            }
        }
        _ => (),
    }
    Err(conflict(
        "The dedicated app store account is already in use.",
    ))
}

fn directory(fs: &FsRoot, path: &Path, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
    let parent = fs.trusted_directory(
        path.parent()
            .ok_or_else(|| io::Error::other("missing parent"))?,
    )?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing directory name"))?;
    let created = match mkdirat(&parent, name, Mode::from_bits_truncate(0o700)) {
        Ok(()) => true,
        Err(Errno::EEXIST) => false,
        Err(error) => return Err(error.into()),
    };
    let child = File::from(openat(
        &parent,
        name,
        OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = child.metadata()?;
    // A crash can leave the initial mode on either side of fchown.
    if created
        || (metadata.mode() & 0o7777 == 0o700
            && (metadata.uid() == agent_owner().uid
                || (metadata.uid() == uid && metadata.gid() == gid)))
    {
        fchown(&child, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))?;
        child.set_permissions(Permissions::from_mode(mode))?;
        child.sync_all()?;
        parent.sync_all()?;
    } else if metadata.uid() != uid || metadata.gid() != gid || metadata.mode() & 0o7777 != mode {
        return Err(io::Error::other(
            "unexpected app directory ownership or permissions",
        ));
    }
    Ok(())
}

async fn prepare_user(
    ops: &Operations,
    app: App,
    deadline: Instant,
    create: bool,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    if account(fs, app)?.is_none() && create {
        let home = home(app);
        command(
            ops,
            Command::new("/usr/sbin/useradd", Duration::from_secs(15))
                .clear_environment()
                .args([
                    "--system",
                    "--add-subids-for-system",
                    "--user-group",
                    "--no-create-home",
                    "--comment",
                    "Lpanel app store",
                    "--shell",
                    "/usr/sbin/nologin",
                    "--groups",
                    app_store_package::GROUP,
                    "--home-dir",
                    home.to_str().ok_or_else(|| failure("Invalid app home."))?,
                    &user(app),
                ]),
            deadline,
            "Could not create the dedicated app store account.",
        )
        .await?;
    }
    let owner =
        account(fs, app)?.ok_or_else(|| failure("The dedicated app store account is missing."))?;
    for path in [HOMES, RUNTIME] {
        fs.ensure_public_directory(Path::new(path))
            .map_err(fs_error)?;
    }
    let web_gid = crate::account::web_group(fs)?;
    directory(fs, &home(app), owner.uid, owner.gid, 0o700).map_err(fs_error)?;
    // A tenant-writable ancestor is never used for a privileged filesystem operation.
    // systemd's unprivileged launcher creates the guest ingress directory beneath the home.
    directory(
        fs,
        &Path::new(RUNTIME).join(app.name()),
        owner.uid,
        owner.gid,
        0o700,
    )
    .map_err(fs_error)?;
    directory(fs, &ingress(app), owner.uid, web_gid, 0o2750).map_err(fs_error)?;
    Ok(())
}

async fn align(
    ops: &Operations,
    app: App,
    target: Option<&Deployment>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let Some(target) = target.filter(|deployment| deployment.running) else {
        return stop(ops, app, deadline).await;
    };
    if is_running(ops, app, target, deadline).await? {
        return Ok(());
    }
    stop(ops, app, deadline).await?;
    prepare_user(ops, app, deadline, false).await?;
    storage::provision(ops, app, target.blue, target.volume_mib, false)?;
    command(
        ops,
        runtime::start(app, target),
        deadline,
        "App did not start or become ready. See its logs.",
    )
    .await?;
    if !is_running(ops, app, target, deadline).await? {
        return Err(failure("The app service did not stay reachable."));
    }
    Ok(())
}

async fn is_running(
    ops: &Operations,
    app: App,
    target: &Deployment,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    let (state, description) = unit_status(ops, app, deadline).await?;
    Ok(target.running
        && state == "active"
        && description == runtime::description(app, target)
        && command(
            ops,
            runtime::probe(app, target, None),
            deadline,
            "The app did not respond through its serving socket.",
        )
        .await
        .is_ok())
}

fn initialized(app: App, reply: &[u8]) -> bool {
    if app == App::UptimeKuma {
        return reply == b"initialized\n";
    }
    let Some(body) = reply.strip_suffix(b"\n200") else {
        return false;
    };
    let Ok(body) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    match app {
        App::Ghost => matches!(body["setup"].as_array().map(Vec::as_slice),
            Some([setup]) if setup["status"].as_bool() == Some(true)),
        App::N8n => {
            body["data"]["previewMode"].as_bool() == Some(false)
                && body["data"]["userManagement"]["showSetupOnFirstLoad"].as_bool() == Some(false)
        }
        App::UptimeKuma => false,
    }
}

async fn require_initialized(
    ops: &Operations,
    app: App,
    target: &Deployment,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let message = match app {
        App::Ghost => {
            "Could not verify app setup. Finish creating the Ghost owner account in Ghost Admin."
        }
        App::N8n => {
            "Could not verify app setup. Finish creating the n8n owner account and exit preview mode."
        }
        App::UptimeKuma => {
            "Could not verify app setup. Finish creating the Uptime Kuma administrator account."
        }
    };
    let result = match app {
        App::Ghost | App::N8n => {
            let path = match app {
                App::Ghost => "/ghost/api/admin/authentication/setup/",
                _ => "/rest/settings",
            };
            command(
                ops,
                runtime::probe(app, target, Some(path)),
                deadline,
                message,
            )
            .await
        }
        App::UptimeKuma => tool(ops, app, runtime::kuma_setup_probe(), deadline, message).await,
    }?;
    if initialized(app, &result.stdout) {
        Ok(())
    } else {
        Err(conflict(message))
    }
}

fn render_vhost(app: App, deployment: &Deployment) -> String {
    let mut upstream = if deployment.running {
        include_str!("app_store/proxy.conf")
            .trim_end()
            .replace("@SOCKET@", &socket(app, deployment.blue).to_string_lossy())
    } else {
        "        return 503;".to_owned()
    };
    if deployment.running && deployment.setup_password.is_some() {
        upstream = format!(
            "        auth_basic \"App setup\";\n        auth_basic_user_file {};\n        proxy_set_header Authorization \"\";\n{upstream}",
            credentials(app).display(),
        );
    }
    include_str!("app_store/nginx.conf")
        .replace(
            "@CERT@",
            &certificate(app, "fullchain.pem").to_string_lossy(),
        )
        .replace("@KEY@", &certificate(app, "privkey.pem").to_string_lossy())
        .replace("@UPSTREAM@", &upstream)
        .replace("@DOMAIN@", &deployment.domain)
}

async fn issue(
    ops: &Operations,
    domain: &str,
    deadline: Instant,
) -> Result<StagedCertificate, ResponseError> {
    let issuer = ops
        .acme
        .as_ref()
        .map_err(|_| failure("Certificate issuance is unavailable."))?;
    let domains = [domain.to_owned()];
    issuer.issue(&domains, deadline.min(Instant::now() + ACME_TIMEOUT)).await
        .map_err(|error| {
            tracing::warn!(%error, %domain, "app store certificate issuance failed");
            failure("Could not issue SSL certificate. Check public DNS and HTTP access for this domain.")
        })
}

async fn guard(ops: &Operations, deadline: Instant) -> Result<ConfigGuard, ResponseError> {
    ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(crate::account::config_error)
}

async fn publish(
    ops: &Operations,
    app: App,
    target: Option<&Deployment>,
    tls: Option<StagedCertificate>,
    deadline: Instant,
    read_env: ReadEnv,
) -> Result<(), ResponseError> {
    let config = guard(ops, deadline).await?;
    let mut txn = ConfigTxn::new(ops.fs.clone());
    let vhost = vhost(app);
    let chain_path = certificate(app, "fullchain.pem");
    let key_path = certificate(app, "privkey.pem");
    let auth_file = credentials(app);
    if let Some(target) = target {
        let existing = deployment(&ops.fs, app, read_env)?;
        crate::site::check_app_store_domain(
            &ops.fs,
            &vhost,
            &target.domain,
            existing.is_none(),
            deadline,
        )?;
        if path_exists(&ops.fs, &vhost)? && existing.is_none() {
            return Err(conflict("The app store vhost path is already in use."));
        }
        let (chain, key) = if let Some(tls) = tls {
            ops.fs
                .durable_private_directory(&Path::new(STATE).join(app.name()))
                .map_err(fs_error)?;
            let mut chain = Vec::new();
            let mut key = zeroize::Zeroizing::new(Vec::new());
            tls.open_fullchain()
                .and_then(|mut file| file.read_to_end(&mut chain))
                .map_err(fs_error)?;
            tls.open_private_key()
                .and_then(|mut file| file.read_to_end(&mut key))
                .map_err(fs_error)?;
            (chain, key)
        } else {
            (
                publication_file(&ops.fs, &chain_path)?,
                zeroize::Zeroizing::new(publication_file(&ops.fs, &key_path)?),
            )
        };
        txn.stage(&chain_path, chain, 0o644, agent_owner())
            .map_err(fs_error)?;
        txn.stage(&key_path, key.to_vec(), 0o600, agent_owner())
            .map_err(fs_error)?;
        if let Some(password) = &target.setup_password {
            let content = if path_exists(&ops.fs, &auth_file)? {
                publication_file(&ops.fs, &auth_file)?
            } else {
                ops.fs
                    .ensure_public_directory(Path::new(AUTH))
                    .map_err(fs_error)?;
                let hash = sha_crypt::sha512_simple(password, &sha_crypt::Sha512Params::default())
                    .map_err(|_| failure("Could not protect app setup credentials."))?;
                format!("setup:{hash}\n").into_bytes()
            };
            txn.stage(
                &auth_file,
                content,
                0o640,
                Owner {
                    uid: agent_owner().uid,
                    gid: crate::account::web_group(&ops.fs)?,
                },
            )
            .map_err(fs_error)?;
        } else {
            txn.stage_removal(&auth_file).map_err(fs_error)?;
        }
        txn.stage(&vhost, render_vhost(app, target), 0o644, agent_owner())
            .map_err(fs_error)?;
        let state =
            serde_json::to_vec(target).map_err(|_| failure("Could not save deployment state."))?;
        txn.stage(manifest(app), state, 0o600, agent_owner())
            .map_err(fs_error)?;
    } else {
        txn.stage(cleanup_path(app), b"1\n", 0o600, agent_owner())
            .map_err(fs_error)?;
        for path in [
            manifest(app),
            vhost.clone(),
            chain_path.clone(),
            key_path.clone(),
            auth_file.clone(),
        ] {
            txn.stage_removal(path).map_err(fs_error)?;
        }
    }
    txn.require_active_nginx();
    test_nginx(&mut txn);
    txn.reload_for(
        nginx_command("reload"),
        [&vhost, &chain_path, &key_path, &auth_file],
    )
    .map_err(fs_error)?;
    txn.apply_locked(&config, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(crate::account::config_error)
}

fn publication_file(fs: &FsRoot, path: &Path) -> Result<Vec<u8>, ResponseError> {
    let mut bytes = Vec::new();
    let limit = 128 * 1024;
    fs.open_trusted_file(path, 0o022)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(fs_error)?;
    if bytes.is_empty() || bytes.len() as u64 > limit {
        return Err(conflict(
            "An app store publication file has an unexpected size.",
        ));
    }
    Ok(bytes)
}

async fn clear_volume(
    ops: &Operations,
    app: App,
    blue: bool,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let path = storage::volume(app, blue);
    if path_exists(&ops.fs, &path)? {
        tool(
            ops,
            app,
            runtime::podman(["unshare", "/usr/bin/find"], Duration::from_secs(30))
                .args([path])
                .args(["-xdev", "-mindepth", "1", "-delete"]),
            deadline,
            "Could not empty an unused app volume.",
        )
        .await?;
    }
    Ok(())
}

async fn cleanup_retired(
    ops: &Operations,
    app: App,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let path = cleanup_path(app);
    if !path_exists(&ops.fs, &path)? {
        return Ok(());
    }
    prepare_user(ops, app, deadline, false).await?;
    tool(
        ops,
        app,
        runtime::remove_container(),
        deadline,
        "Could not remove the retired app container.",
    )
    .await?;
    for blue in [false, true] {
        clear_volume(ops, app, blue, deadline).await?;
    }
    ops.fs.remove_file(&path).map_err(fs_error)
}

async fn initialize_volume(
    ops: &Operations,
    app: App,
    blue: bool,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if app == App::N8n {
        tool(
            ops,
            app,
            volume_backup::volume_tool("/usr/bin/chown", &["1000:1000"], app, blue),
            deadline,
            "Could not initialize the n8n volume owner.",
        )
        .await?;
    }
    Ok(())
}

async fn pull(
    ops: &Operations,
    app: App,
    reference: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    app_store::image(reference, catalog::entry(app).repository)?;
    tool(
        ops,
        app,
        runtime::podman(
            ["pull", "--tls-verify=true", reference],
            Duration::from_secs(240),
        ),
        deadline,
        "Could not pull the pinned catalog image.",
    )
    .await?;
    Ok(())
}

async fn apply(
    ops: &Operations,
    app: App,
    request: Request,
    old: Option<&Deployment>,
    archive_limit: Option<u64>,
    deadline: Instant,
    read_env: ReadEnv,
) -> Result<(), ResponseError> {
    let backup_limit =
        || archive_limit.ok_or_else(|| failure("App volume storage was not planned."));
    match request {
        Request::Install {
            domain, volume_mib, ..
        } => {
            if let Some(old) = old {
                if old.domain == domain && old.volume_mib == volume_mib {
                    return align(ops, app, Some(old), deadline).await;
                }
                return Err(conflict(
                    "Remove this app before changing its domain or volume limit.",
                ));
            }
            let reference = catalog::entry(app).image();
            let reservation = {
                let _guard = guard(ops, deadline).await?;
                crate::site::check_app_store_domain(&ops.fs, &vhost(app), &domain, true, deadline)?;
                if path_exists(&ops.fs, &vhost(app))? {
                    return Err(conflict("The app store vhost path is already in use."));
                }
                ops.issuance_reservations
                    .reserve(std::slice::from_ref(&domain))?
            };
            cleanup_retired(ops, app, deadline).await?;
            prepare_user(ops, app, deadline, true).await?;
            pull(ops, app, &reference, deadline).await?;
            let _slot = ops.issuance_reservations.acquire_slot()?;
            let tls = issue(ops, &domain, deadline).await?;
            stop(ops, app, deadline).await?;
            tool(
                ops,
                app,
                runtime::remove_container(),
                deadline,
                "Could not remove an interrupted app install.",
            )
            .await?;
            for blue in [false, true] {
                storage::provision(ops, app, blue, volume_mib, true)?;
                clear_volume(ops, app, blue, deadline).await?;
                initialize_volume(ops, app, blue, deadline).await?;
            }
            let next = Deployment {
                domain,
                image: reference,
                blue: true,
                running: true,
                expires_at: tls.expires_at.unix_timestamp(),
                setup_password: Some(setup_password()?),
                volume_mib,
            };
            storage::preflight(ops, app, &next, true)?;
            align(ops, app, Some(&next), deadline).await?;
            let result = publish(ops, app, Some(&next), Some(tls), deadline, read_env).await;
            drop(reservation);
            result
        }
        Request::Update { .. } => {
            let old = old.ok_or_else(missing)?;
            let image = catalog::entry(app).image();
            if old.image == image {
                return Ok(());
            }
            let limit = backup_limit()?;
            stop(ops, app, deadline).await?;
            let archive = save_backup(ops, app, old, limit, deadline).await?;
            let mut next = Deployment {
                image,
                blue: !old.blue,
                running: true,
                ..old.clone()
            };
            tool(
                ops,
                app,
                runtime::remove_container(),
                deadline,
                "Could not remove the previous app container.",
            )
            .await?;
            clear_volume(ops, app, next.blue, deadline).await?;
            initialize_volume(ops, app, next.blue, deadline).await?;
            import_volume(ops, app, next.blue, archive, limit, deadline).await?;
            align(ops, app, Some(&next), deadline).await?;
            if old.setup_password.is_none() {
                require_initialized(ops, app, &next, deadline).await?;
            }
            next.running = old.running;
            if !next.running {
                stop(ops, app, deadline).await?;
            }
            publish(ops, app, Some(&next), None, deadline, read_env).await
        }
        Request::Start { .. } | Request::Stop { .. } => {
            let old = old.ok_or_else(missing)?;
            let next = Deployment {
                running: matches!(request, Request::Start { .. }),
                ..old.clone()
            };
            align(ops, app, Some(&next), deadline).await?;
            if old.running == next.running {
                return Ok(());
            }
            publish(ops, app, Some(&next), None, deadline, read_env).await
        }
        Request::Publish { .. } => {
            let old = old.ok_or_else(missing)?;
            if old.setup_password.is_none() {
                return Ok(());
            }
            if !is_running(ops, app, old, deadline).await? {
                return Err(conflict(
                    "Start the app and finish setup before making it public.",
                ));
            }
            require_initialized(ops, app, old, deadline).await?;
            let next = Deployment {
                setup_password: None,
                ..old.clone()
            };
            publish(ops, app, Some(&next), None, deadline, read_env).await
        }
        Request::Backup { .. } => {
            let old = old.ok_or_else(missing)?;
            let limit = backup_limit()?;
            stop(ops, app, deadline).await?;
            save_backup(ops, app, old, limit, deadline).await?;
            align(ops, app, Some(old), deadline).await
        }
        Request::Remove { .. } => {
            if let Some(old) = old {
                let limit = backup_limit()?;
                stop(ops, app, deadline).await?;
                save_backup(ops, app, old, limit, deadline).await?;
                publish(ops, app, None, None, deadline, read_env).await?;
            } else if path_exists(&ops.fs, &vhost(app))? {
                return Err(conflict("App store deployment and vhost state disagree."));
            }
            cleanup_retired(ops, app, deadline).await
        }
        _ => Err(failure("Unexpected app store action.")),
    }
}

async fn status(
    ops: &Operations,
    deadline: Instant,
    read_env: ReadEnv,
) -> Result<Value, ResponseError> {
    let enabled = app_store_package::enabled(&ops.fs)?;
    let mut entries = Vec::new();
    for app in App::ALL {
        let catalog = catalog::entry(app);
        let live = deployment(&ops.fs, app, read_env)?;
        let installed = if let Some(live) = live {
            let active = is_running(ops, app, &live, deadline).await?;
            Some(json!({
                "domain": live.domain, "image": live.image, "running": live.running,
                "active": active, "volume_mib": live.volume_mib,
                "expires_at": live.expires_at, "setup_required": live.setup_password.is_some(),
            }))
        } else {
            None
        };
        entries.push(json!({
            "app": app, "name": catalog.label, "version": catalog.version, "image": catalog.image(),
            "installed": installed, "backup": path_exists(&ops.fs, &backup_path(app))?,
            "logs_available": path_exists(&ops.fs, &log_marker(app))? || installed.is_some(),
        }));
    }
    Ok(json!({"enabled": enabled, "entries": entries}))
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_with_env(ops, params, deadline, |key| env::var(key)).await
}

async fn dispatch_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: ReadEnv,
) -> Result<Value, ResponseError> {
    let request = app_store::params(params, read_env)?;
    if matches!(request, Request::Status) {
        return status(ops, deadline, read_env).await;
    }
    if let Request::Deployment { app } = request {
        let _lock = timeout_at(deadline, ops.app_store_lock.lock())
            .await
            .map_err(|_| timed_out())?;
        let _guard = ConfigGuard::acquire_settled(&ops.fs, deadline)
            .await
            .map_err(crate::account::config_error)?;
        let live = deployment(&ops.fs, app, read_env)?;
        if live.is_some() != path_exists(&ops.fs, &vhost(app))? {
            return Err(conflict("App store deployment and vhost state disagree."));
        }
        return Ok(json!({"domain": live.map(|deployment| deployment.domain)}));
    }
    if let Request::Setup { app } = request {
        let live = deployment(&ops.fs, app, read_env)?.ok_or_else(missing)?;
        let password = live
            .setup_password
            .ok_or_else(|| conflict("App setup is already complete."))?;
        return Ok(json!({"username": "setup", "password": password}));
    }
    if let Request::Logs { app } = request {
        if !path_exists(&ops.fs, &log_marker(app))? && deployment(&ops.fs, app, read_env)?.is_none()
        {
            return Err(missing());
        }
        let output = command(
            ops,
            Command::new("/usr/bin/journalctl", Duration::from_secs(10))
                .clear_environment()
                .args([
                    "--no-pager",
                    "--quiet",
                    "--output=short-iso",
                    "--lines=100",
                    "--unit",
                    &runtime::unit(app),
                    "--unit",
                    &runtime::Tool::General.unit(app),
                    "--unit",
                    &runtime::Tool::Export.unit(app),
                    "--unit",
                    &runtime::Tool::Import.unit(app),
                ])
                .capture_output_tail()
                .stdout_limit(24 * 1024),
            deadline,
            "Could not read app logs.",
        )
        .await?;
        let mut text = Vec::new();
        match ops.fs.open_trusted_file(&log_marker(app), 0o077) {
            Ok(file) => {
                file.take(2048).read_to_end(&mut text).map_err(fs_error)?;
                if !text.is_empty() {
                    text.extend_from_slice(b"\n");
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
        text.extend_from_slice(&output.stdout);
        return Ok(json!({"text": String::from_utf8_lossy(&text)}));
    }
    let ops = ops.clone();
    tokio::spawn(async move {
        let lock = timeout_at(deadline, ops.app_store_lock.clone().lock_owned()).await.map_err(|_| timed_out())?;
        let app = match request {
            Request::Enable => {
                let _guard = guard(&ops, deadline).await?;
                app_store_package::enable(&ops, deadline).await?;
                return Ok(json!({"applied": true}));
            }
            Request::Install { app, .. } | Request::Update { app } | Request::Start { app }
            | Request::Stop { app } | Request::Remove { app } | Request::Backup { app } | Request::Publish { app } => app,
            _ => return Err(failure("Unexpected app store action.")),
        };
        if !app_store_package::enabled(&ops.fs)? {
            return Err(conflict("Enable the app store before managing apps."));
        }
        if let Err(error) = settle_tool(&ops, app, deadline).await {
            fence_recovery(ops, app, lock, read_env, true);
            return Err(error);
        }
        // Finish any interrupted nginx transaction before reading the deployment.
        let old = {
            let _guard = guard(&ops, deadline).await?;
            deployment(&ops.fs, app, read_env)?
        };
        let first_install = old.is_none() && matches!(request, Request::Install { .. });
        if first_install {
            record_install_log(&ops, app, "")?;
        }
        let mut changed_service = false;
        let result = async {
            let archive_limit = match (&request, old.as_ref()) {
                (Request::Update { .. }, Some(old)) if old.image != catalog::entry(app).image() => {
                    prepare_user(&ops, app, deadline, false).await?;
                    pull(&ops, app, &catalog::entry(app).image(), deadline).await?;
                    Some(storage::preflight(&ops, app, old, true)?)
                }
                (Request::Backup { .. } | Request::Remove { .. }, Some(old)) => {
                    prepare_user(&ops, app, deadline, false).await?;
                    Some(storage::preflight(&ops, app, old, false)?)
                }
                _ => None,
            };
            changed_service = true;
            apply(&ops, app, request, old.as_ref(), archive_limit, deadline, read_env).await
        }.await;
        if let Err(error) = result {
            if first_install && let Err(log_error) = record_install_log(&ops, app, &error.message) {
                tracing::warn!(app = app.name(), reason = %log_error.message, "could not save app install failure");
            }
            if settle_tool(&ops, app, Instant::now() + Duration::from_secs(25)).await.is_err() {
                fence_recovery(ops, app, lock, read_env, changed_service);
            } else if changed_service {
                recover_service(&ops, app, read_env).await;
            }
            return Err(error);
        }
        Ok(json!({"applied": true}))
    }).await.map_err(|_| failure("App store operation interrupted."))?
}

// Keep the lock until the transient writer is gone, even if the client has
// already received an error. The launch gates also survive an agent restart.
fn fence_recovery(
    ops: Operations,
    app: App,
    lock: OwnedMutexGuard<()>,
    read_env: ReadEnv,
    align_service: bool,
) {
    tokio::spawn(async move {
        let _lock = lock;
        while settle_tool(&ops, app, Instant::now() + Duration::from_secs(25))
            .await
            .is_err()
        {
            sleep(Duration::from_secs(1)).await;
        }
        if align_service {
            recover_service(&ops, app, read_env).await;
        }
    });
}

async fn recover_service(ops: &Operations, app: App, read_env: ReadEnv) {
    let deadline = Instant::now() + Duration::from_secs(160);
    let recovered = async {
        // The config transaction may have committed before its caller saw an error.
        let desired = {
            let _guard = guard(ops, deadline).await?;
            deployment(&ops.fs, app, read_env)?
        };
        align(ops, app, desired.as_ref(), deadline).await
    }
    .await;
    if let Err(error) = recovered {
        tracing::error!(app = app.name(), reason = %error.message, "could not recover app service");
    }
}

pub(crate) async fn maintain(ops: &Operations) {
    let mut next_renewal = Instant::now();
    loop {
        if app_store_package::enabled(&ops.fs).unwrap_or(false)
            && let Ok(lock) = ops.app_store_lock.clone().try_lock_owned()
        {
            let renew = Instant::now() >= next_renewal;
            if renew {
                next_renewal = Instant::now() + Duration::from_secs(12 * 3600);
            }
            for app in App::ALL {
                let read_env: ReadEnv = |key| env::var(key);
                if let Err(error) = maintain_app(ops, app, renew, read_env).await {
                    tracing::warn!(app = app.name(), reason = %error.message, "app store maintenance failed");
                    if settle_tool(ops, app, Instant::now() + Duration::from_secs(25))
                        .await
                        .is_err()
                    {
                        fence_recovery(ops.clone(), app, lock, read_env, true);
                        break;
                    }
                }
            }
        }
        sleep(Duration::from_secs(60)).await;
    }
}

async fn maintain_app(
    ops: &Operations,
    app: App,
    renew: bool,
    read_env: ReadEnv,
) -> Result<(), ResponseError> {
    let deadline = Instant::now() + Duration::from_secs(160);
    settle_tool(ops, app, deadline).await?;
    let old = {
        let _guard = guard(ops, deadline).await?;
        deployment(&ops.fs, app, read_env)?
    };
    align(ops, app, old.as_ref(), deadline).await?;
    if old.is_none() {
        return cleanup_retired(ops, app, deadline).await;
    }
    if let Some(mut old) = old
        && renew
        && old.expires_at < (OffsetDateTime::now_utc() + time::Duration::days(30)).unix_timestamp()
    {
        let _slot = ops.issuance_reservations.acquire_slot()?;
        let deadline = Instant::now() + ACME_TIMEOUT + Duration::from_secs(60);
        let tls = issue(ops, &old.domain, deadline).await?;
        old.expires_at = tls.expires_at.unix_timestamp();
        publish(ops, app, Some(&old), Some(tls), deadline, read_env).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
