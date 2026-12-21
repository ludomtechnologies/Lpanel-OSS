mod account;
mod account_quota;
mod account_slice;
pub mod acme;
mod app_store;
mod appinstall;
mod backup;
pub mod command;
pub mod config_txn;
pub use backup::{cleanup_staging as cleanup_backup_staging, run_worker as run_backup_worker};
mod cron;
mod database;
mod dns;
pub use database::cleanup_backup_database_staging;
pub use database::{
    check_mysql, cleanup_phpmyadmin_logins, recover_phpmyadmin_logins, revoke_phpmyadmin_logins,
};
pub use dns::replica::DnsReplicaService;
pub mod files;
mod firewall;
mod ftp;
pub use ftp::{
    apply as apply_ftp, check as check_ftp, launch as launch_ftp, probe as probe_ftp,
    reload as reload_ftp,
};
pub mod fs_root;
pub mod git;
mod guard;
mod hosted_runtime;
pub use hosted_runtime::network::serve as launch_hosted_network;
pub use hosted_runtime::{launch as launch_hosted_app, launch_project as launch_hosted_project};
pub use site::images::run_worker as run_image_worker;
mod license;
mod login_events;
mod mail;
mod modsecurity;
pub use modsecurity::audit::retain_audit_events as retain_waf_audit_events;
pub use modsecurity::{
    prepare_audit_storage as prepare_waf_audit_storage,
    prune_audit_storage as prune_waf_audit_storage,
};
pub mod monitoring;
mod operations;
mod package_log;
mod php_versions;
mod phpmyadmin;
mod pki;
mod postgresql;
mod project_quota;
mod rebuild;
mod resource_usage;
mod site;
pub use site::error_logs::{
    detach as detach_site_logs, prepare as prepare_site_logs, rotate as rotate_site_logs,
};

pub async fn account_limits_command(action: &str) -> std::io::Result<()> {
    let fs = fs_root::FsRoot::from_env()?;
    let ops = operations::Operations::new(
        fs.clone(),
        std::sync::Arc::new(command::RealRunner),
        config_txn::RecoveryHealth::default(),
    );
    let result = match action {
        "refresh-account-php" => {
            site::account_php::restore(&ops, site::account_php::Reconcile::PackageUpdate).await;
            Ok(())
        }
        "retire-account-limits" => site::account_php::retire_all(&ops).await,
        "resume-account-limits" => {
            let _guard = config_txn::ConfigGuard::acquire(
                &fs,
                ops.runner.as_ref(),
                tokio::time::Instant::now() + std::time::Duration::from_secs(30),
                &ops.recovery,
            )
            .await
            .map_err(std::io::Error::other)?;
            account_slice::set_retired(&fs, false)
        }
        _ => return Err(std::io::Error::other("unknown account limit command")),
    };
    result.map_err(|error| std::io::Error::other(error.message))
}

pub mod ssh;
mod system_info;
pub mod templates;
mod tools;
mod traffic;
mod webmail;

pub use phpmyadmin::{
    prepare_storage as prepare_phpmyadmin_storage, unmount_storage as unmount_phpmyadmin_storage,
};

use std::{future::Future, io, sync::Arc, time::Duration};

use command::RealRunner;
use config_txn::RecoveryHealth;
use fs_root::FsRoot;
pub use license::recover_pending_replacement;
use lpanel_proto::{ErrorCode, Progress, Request, Response, ResponseError, validate};
use nix::errno::Errno;
use operations::{OPERATIONS, Operations};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::mpsc,
    task::JoinSet,
    time::{Instant, sleep, timeout, timeout_at},
};
use zeroize::Zeroizing;

const MAX_LINE_BYTES: usize = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONNECTIONS: usize = 64;
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

pub async fn serve(listener: UnixListener, allowed_uid: u32) -> io::Result<()> {
    serve_with_recovery(listener, allowed_uid, RecoveryHealth::default()).await
}

pub async fn serve_with_recovery(
    listener: UnixListener,
    allowed_uid: u32,
    recovery: RecoveryHealth,
) -> io::Result<()> {
    let ops = Arc::new(Operations::new(
        FsRoot::from_env()?,
        Arc::new(RealRunner),
        recovery,
    ));
    database::remote::recover(&ops).await;
    let remote_mysql = ops.clone();
    let remote_mysql = tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(15)).await;
            database::remote::recover(&remote_mysql).await;
        }
    });
    let retry = ops.clone();
    let retry = tokio::spawn(async move {
        retry
            .recovery
            .retry_services(&retry.fs, retry.runner.as_ref())
            .await;
    });
    let installs = ops.clone();
    let installs = tokio::spawn(async move { appinstall::retry_pending(&installs).await });
    let workers = ops.clone();
    let workers = tokio::spawn(async move { appinstall::restore_workers(&workers).await });
    let schedules = tokio::spawn(cron::run(ops.clone()));
    let mail = ops.clone();
    let imports = tokio::spawn(async move { mail::cpanel::retry_pending(&mail).await });
    let hosted = ops.clone();
    let hosted = tokio::spawn(async move { hosted_runtime::restore(&hosted, None).await });
    let firewall = ops.clone();
    let firewall = tokio::spawn(async move { firewall::watch(&firewall).await });
    let ftp = ops.clone();
    let ftp = tokio::spawn(async move { ftp::restore(&ftp).await });
    let php = ops.clone();
    let php = tokio::spawn(async move { php_versions::migrate_repository(&php).await });
    let pools = ops.clone();
    let pools = tokio::spawn(async move {
        site::account_php::restore(&pools, site::account_php::Reconcile::Startup).await
    });
    let sessions = tokio::spawn(ssh::place_sessions(ops.clone()));
    let submission = ops.clone();
    let submission = tokio::spawn(async move {
        loop {
            if let Err(error) = mail::restore_submission(&submission).await {
                tracing::warn!(message = %error.message, "could not configure SMTP submission for existing mailboxes");
            }
            let ready = mail::submission_health(&submission.fs).is_ok_and(|host| host.is_some())
                && mail::submission::verify_published(
                    &submission.fs,
                    submission.runner.as_ref(),
                    None,
                    Instant::now() + Duration::from_secs(9),
                )
                .await
                .is_ok();
            *submission.submission_ready.write().await = ready.then_some(Instant::now());
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
    let uploads = tokio::spawn(guard::watch_uploads(ops.clone()));
    let metrics = tokio::spawn(monitoring::sample(ops.fs.clone(), ops.metrics.clone()));
    let traffic = tokio::spawn(traffic::run(ops.clone()));
    let store = ops.clone();
    let store = tokio::spawn(async move { app_store::maintain(&store).await });
    let page_cache = tokio::spawn(site::page_cache::maintain(ops.clone()));
    let result = serve_with_context(
        allowed_uid,
        || async { listener.accept().await.map(|(stream, _)| stream) },
        ops,
    )
    .await;
    retry.abort();
    remote_mysql.abort();
    installs.abort();
    workers.abort();
    schedules.abort();
    imports.abort();
    hosted.abort();
    firewall.abort();
    ftp.abort();
    php.abort();
    pools.abort();
    sessions.abort();
    submission.abort();
    metrics.abort();
    traffic.abort();
    store.abort();
    page_cache.abort();
    uploads.abort();
    result
}

#[cfg(test)]
async fn serve_with_accept<F: Future<Output = io::Result<UnixStream>>>(
    allowed_uid: u32,
    accept: impl FnMut() -> F,
) -> io::Result<()> {
    let root = tempfile::tempdir()?;
    serve_with_context(
        allowed_uid,
        accept,
        Arc::new(test_operations(&root, RecoveryHealth::default())),
    )
    .await
}

async fn serve_with_context<F: Future<Output = io::Result<UnixStream>>>(
    allowed_uid: u32,
    mut accept: impl FnMut() -> F,
    ops: Arc<Operations>,
) -> io::Result<()> {
    let mut connections = JoinSet::new();
    loop {
        let stream = tokio::select! {
            result = connections.join_next(), if !connections.is_empty() => {
                match result {
                    Some(Ok(Err(error))) => tracing::debug!(%error, "agent connection closed with an I/O error"),
                    Some(Err(error)) => tracing::warn!(%error, "agent connection task failed"),
                    _ => {}
                }
                continue;
            }
            accepted = async { accept().await }, if connections.len() < MAX_CONNECTIONS => {
                match accepted {
                    Ok(stream) => stream,
                    Err(error) if recoverable_accept_error(&error) => {
                        tracing::warn!(%error, "temporary agent socket accept failure");
                        sleep(ACCEPT_RETRY_DELAY).await;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
        };

        match stream.peer_cred() {
            Ok(credentials) if allowed_peer(credentials.uid(), allowed_uid) => {
                connections.spawn(serve_connection_with_context(stream, ops.clone()));
            }
            Ok(credentials) => {
                tracing::warn!(uid = credentials.uid(), "rejected agent socket peer");
            }
            Err(error) => tracing::warn!(%error, "could not verify agent socket peer"),
        }
    }
}

fn recoverable_accept_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(Errno::from_raw),
        Some(
            Errno::EINTR
                | Errno::ECONNABORTED
                | Errno::EAGAIN
                | Errno::EMFILE
                | Errno::ENFILE
                | Errno::ENOBUFS
                | Errno::ENOMEM
        )
    )
}

fn allowed_peer(uid: u32, allowed_uid: u32) -> bool {
    uid == 0 || uid == allowed_uid
}

#[cfg(test)]
async fn dispatch(line: &[u8], deadline: Instant) -> Response {
    dispatch_with_recovery(line, deadline, &RecoveryHealth::default()).await
}

#[cfg(test)]
async fn dispatch_with_recovery(
    line: &[u8],
    deadline: Instant,
    recovery: &RecoveryHealth,
) -> Response {
    let root = tempfile::tempdir().unwrap();
    dispatch_with_context(line, deadline, &test_operations(&root, recovery.clone())).await
}

fn parse_request(line: &[u8]) -> Result<Request, Response> {
    match serde_json::from_slice::<Request>(line) {
        // Serde also accepts positional arrays for structs; the wire envelope is an object.
        Ok(request) if line.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{') => {
            Ok(request)
        }
        _ => Err(Response::failure(
            None,
            ResponseError::new(ErrorCode::Validation, "invalid request envelope"),
        )),
    }
}

#[cfg(test)]
async fn dispatch_with_context(line: &[u8], deadline: Instant, ops: &Operations) -> Response {
    match parse_request(line) {
        Ok(request) => dispatch_request(request, deadline, ops).await,
        Err(error) => error,
    }
}

async fn dispatch_request(request: Request, deadline: Instant, ops: &Operations) -> Response {
    let expired = Instant::now() >= deadline;
    let timeout = match request.op.as_str() {
        "account.suspend"
        | "account.unsuspend"
        | "account.delete"
        | "site.delete"
        | "site.set_php"
        | "mail.apply"
        | "mail.reconcile"
        | "appinstall.set_queue_worker" => config_txn::queue::LIFECYCLE_TIMEOUT,
        "mail.relay" => Duration::from_secs(40),
        "postgresql.enable" | "dns.enable" => php_versions::PACKAGE_TIMEOUT,
        "app_store.manage"
            if !matches!(
                request
                    .params
                    .get("action")
                    .and_then(serde_json::Value::as_str),
                Some("status" | "logs" | "setup")
            ) =>
        {
            Duration::from_secs(720)
        }
        "account.finalize_bandwidth" => account_quota::FINALIZE_TIMEOUT,
        "backup.create" | "backup.restore" => backup::TIMEOUT,
        "site.copy" => Duration::from_secs(240),
        "backup.cpanel_inspect"
        | "backup.cpanel_access"
        | "backup.cpanel_files"
        | "backup.cpanel_database"
        | "backup.cpanel_certificate"
        | "backup.cpanel_mail_hashes"
        | "backup.cpanel_mail_apply" => backup::cpanel::TIMEOUT,
        "wordpress.manage" => Duration::from_secs(150),
        "site.optimize_images" => Duration::from_secs(105),
        "runtime.manage"
            if matches!(
                request
                    .params
                    .get("action")
                    .and_then(serde_json::Value::as_str),
                Some(
                    "node_install"
                        | "node_remove"
                        | "redis_install"
                        | "network_install"
                        | "image_install"
                )
            ) =>
        {
            php_versions::PACKAGE_TIMEOUT
        }
        "runtime.manage" => config_txn::queue::LIFECYCLE_TIMEOUT,
        "php.install"
        | "php.remove"
        | "php.enable_source"
        | "ftp.configure"
        | "webmail.configure"
        | "mail.configure_spam"
        | "waf.enable" => php_versions::PACKAGE_TIMEOUT,
        "ssh.enable" => ssh::component::TIMEOUT,
        "ftp.manage" => config_txn::queue::LIFECYCLE_TIMEOUT,
        "system.rebuild"
            if request
                .params
                .get("dry_run")
                .and_then(serde_json::Value::as_bool)
                != Some(true) =>
        {
            config_txn::queue::LIFECYCLE_TIMEOUT
        }
        _ => REQUEST_TIMEOUT,
    };
    let deadline = deadline + (timeout - REQUEST_TIMEOUT);
    let operation = OPERATIONS.iter().find(|(name, _)| *name == request.op);
    let package = match request.op.as_str() {
        "php.install" | "php.remove" | "php.enable_source" | "dns.enable" => true,
        "runtime.manage" => matches!(
            request
                .params
                .get("action")
                .and_then(serde_json::Value::as_str),
            Some(
                "node_install"
                    | "node_remove"
                    | "redis_install"
                    | "network_install"
                    | "image_install"
            )
        ),
        _ => false,
    };
    let log = if package {
        request
            .id
            .strip_prefix("package-")
            .and_then(|id| lpanel_proto::validate::package_job_id(id).ok())
            .and_then(|id| ops.package_logs.start(&ops.fs, id))
    } else {
        None
    };

    let result = match operation {
        Some(_) if expired => Err(ResponseError::new(ErrorCode::Internal, "request timed out")),
        // Operations enforce their deadline and finish any required rollback
        // before returning. Dropping the operation here could race that rollback.
        Some((_, op)) => package_log::scope(log, op(ops, &request.params, deadline)).await,
        None => Err(ResponseError::new(ErrorCode::NotFound, "unknown operation")),
    };

    match result {
        Ok(value) => Response::success(request.id, value),
        Err(error) => operation_failed(
            operation.map_or("unknown", |(name, _)| name),
            request.id,
            error,
        ),
    }
}

fn log_operation_failure(operation: &str, error: &ResponseError) {
    const MESSAGE: &str = "agent operation failed";
    static CALLSITE: tracing::callsite::DefaultCallsite =
        tracing::callsite::DefaultCallsite::new(&METADATA);
    static METADATA: tracing::Metadata<'static> = tracing::metadata! {
        name: MESSAGE,
        target: module_path!(),
        level: tracing::Level::WARN,
        fields: &["message", "operation", "code", "reason"],
        callsite: &CALLSITE,
        kind: tracing::metadata::Kind::EVENT,
    };

    if tracing::Level::WARN > tracing::level_filters::STATIC_MAX_LEVEL {
        return;
    }
    CALLSITE.register();
    // Check the active dispatcher directly. Registration on a thread without
    // a subscriber can cache disabled interest for other threads.
    tracing::dispatcher::get_default(|dispatcher| {
        if dispatcher.enabled(&METADATA) {
            // Request fields and subprocess output can contain credentials.
            let code = error.code.as_str();
            let reason = tracing::field::debug(&error.message);
            let values: &[Option<&dyn tracing::Value>] =
                &[Some(&MESSAGE), Some(&operation), Some(&code), Some(&reason)];
            let fields = METADATA.fields().value_set_all(values);
            dispatcher.event(&tracing::Event::new(&METADATA, &fields));
        }
    });
}

fn operation_failed(operation: &str, id: String, error: ResponseError) -> Response {
    if operation != "php.list" {
        log_operation_failure(operation, &error);
    }
    Response::failure(Some(id), error)
}

#[cfg(test)]
async fn serve_connection(stream: UnixStream) -> io::Result<()> {
    serve_connection_with_recovery(stream, RecoveryHealth::default()).await
}

#[cfg(test)]
async fn serve_connection_with_recovery(
    stream: UnixStream,
    recovery: RecoveryHealth,
) -> io::Result<()> {
    let root = tempfile::tempdir()?;
    serve_connection_with_context(stream, Arc::new(test_operations(&root, recovery))).await
}

#[cfg(test)]
fn test_operations(root: &tempfile::TempDir, recovery: RecoveryHealth) -> Operations {
    Operations::new(
        FsRoot::new(root.path()).unwrap(),
        Arc::new(command::test_support::FakeRunner::new([])),
        recovery,
    )
}

async fn serve_connection_with_context(
    mut stream: UnixStream,
    ops: Arc<Operations>,
) -> io::Result<()> {
    let uid = stream.peer_cred()?.uid();
    let (read, mut write) = stream.split();
    let mut reader = BufReader::new(read);
    let mut line = Vec::new();

    loop {
        line.clear();
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        // Leave room for the newline or the first byte beyond the limit.
        let mut frame = (&mut reader).take((MAX_LINE_BYTES + 1) as u64);
        let (response, close) = match timeout_at(deadline, frame.read_until(b'\n', &mut line)).await
        {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(_)) if line.last() == Some(&b'\n') => {
                line.pop();
                match parse_request(&line) {
                    Ok(request) if request.op == "appinstall.run" => {
                        return serve_appinstall(request, &mut reader, &mut write, &ops, deadline)
                            .await;
                    }
                    Ok(request)
                        if matches!(request.op.as_str(), "files.manage" | "files.upload") =>
                    {
                        return files::serve(request, &mut reader, &mut write, &ops, deadline)
                            .await;
                    }
                    Ok(request) if request.op == "git.repository" => {
                        return git::serve(request, &mut reader, &mut write, &ops, deadline).await;
                    }
                    Ok(request) if request.op == "dns.apply" => {
                        return serve_dns_apply(request, &mut reader, &mut write, &ops, deadline)
                            .await;
                    }
                    Ok(request) if request.op == "firewall.refresh_proxies" => {
                        let result = if uid == 0 {
                            firewall::refresh_proxies(&ops, &request.params, deadline).await
                        } else {
                            Err(ResponseError::new(ErrorCode::NotFound, "unknown operation"))
                        };
                        let response = match result {
                            Ok(value) => Response::success(request.id, value),
                            Err(error) => Response::failure(Some(request.id), error),
                        };
                        (response, false)
                    }
                    Ok(request) => (dispatch_request(request, deadline, &ops).await, false),
                    Err(response) => (response, false),
                }
            }
            Ok(Ok(_)) => {
                let message = if line.len() > MAX_LINE_BYTES {
                    "request line exceeds 1 MiB"
                } else {
                    "request line must end with a newline"
                };
                (
                    Response::failure(None, ResponseError::new(ErrorCode::Validation, message)),
                    true,
                )
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => (
                Response::failure(
                    None,
                    ResponseError::new(ErrorCode::Internal, "request timed out"),
                ),
                true,
            ),
        };

        write_frame(&mut write, &response).await?;
        if close {
            return Ok(());
        }
    }
}

async fn write_frame(
    write: &mut (impl AsyncWrite + Unpin),
    frame: &impl serde::Serialize,
) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(frame).map_err(io::Error::other)?;
    encoded.push(b'\n');
    timeout(REQUEST_TIMEOUT, write.write_all(&encoded)).await?
}

async fn serve_dns_apply(
    request: Request,
    read: &mut (impl tokio::io::AsyncRead + Unpin),
    write: &mut (impl AsyncWrite + Unpin),
    ops: &Operations,
    deadline: Instant,
) -> io::Result<()> {
    let Request { id, params, .. } = request;
    let request_id = &id;
    let challenge_writer = &mut *write;
    let result = dns::apply(ops, params, deadline, |generation| async move {
        let event = serde_json::json!({
            "id": request_id, "event": "dns_authorize", "generation": generation,
        });
        // One JSON string with 64 hexadecimal characters and a newline.
        let mut reply = [0; 67];
        let confirmed = timeout_at(deadline, async {
            write_frame(challenge_writer, &event).await?;
            read.read_exact(&mut reply).await
        })
        .await;
        if matches!(confirmed, Ok(Ok(_)))
            && reply[0] == b'"'
            && reply[1..65] == *generation.as_bytes()
            && reply[65..] == *b"\"\n"
        {
            Ok(())
        } else {
            Err(ResponseError::new(
                ErrorCode::Conflict,
                "DNS publication ownership was not authorized",
            ))
        }
    })
    .await;
    let response = match result {
        Ok(value) => Response::success(id, value),
        Err(error) => Response::failure(Some(id), error),
    };
    write_frame(write, &response).await
}

async fn serve_appinstall(
    request: Request,
    read: &mut (impl tokio::io::AsyncBufRead + Unpin),
    write: &mut (impl AsyncWrite + Unpin),
    ops: &Operations,
    deadline: Instant,
) -> io::Result<()> {
    const OPERATION: &str = "appinstall.run";
    let Request { id, params, .. } = request;
    let input = validate::appinstall_params(params, &ops.fs.system_path("/etc/passwd"), |name| {
        std::env::var(name)
    });
    let input = match input {
        Ok(input) => input,
        Err(error) => return write_frame(write, &operation_failed(OPERATION, id, error)).await,
    };
    // A separate bounded stdin frame keeps the password out of the JSON.
    let mut bytes = Zeroizing::new(Vec::new());
    let mut frame = read.take(129);
    let password = match timeout_at(deadline, frame.read_until(b'\n', &mut bytes)).await {
        Ok(Ok(_)) => bytes
            .strip_suffix(b"\n")
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .map(|password| {
                validate::appinstall_password(&input.app, password)?;
                Ok(Zeroizing::new(password.to_owned()))
            })
            .unwrap_or_else(|| {
                Err(ResponseError::new(
                    ErrorCode::Validation,
                    "invalid application password frame",
                ))
            }),
        Err(_) => Err(operations::timed_out()),
        Ok(Err(error)) => return Err(error),
    };
    let password = match password {
        Ok(password) => password,
        Err(error) => return write_frame(write, &operation_failed(OPERATION, id, error)).await,
    };
    drop(bytes);

    let (events, mut incoming) = mpsc::unbounded_channel();
    let ops = ops.clone();
    let worker = tokio::spawn(async move {
        let result = appinstall::run(ops, input, password, move |step, kind| {
            let _ = events.send((step, kind));
        })
        .await;
        if let Err(error) = &result {
            log_operation_failure(OPERATION, error);
        }
        result
    });
    // Dropping the socket's waiter leaves the install worker running.
    while let Some((step, kind)) = incoming.recv().await {
        write_frame(
            write,
            &Progress {
                id: &id,
                event: "progress",
                step,
                kind,
            },
        )
        .await?;
    }
    let response = match worker.await {
        Ok(Ok(result)) => Response::success(id, result),
        Ok(Err(error)) => Response::failure(Some(id), error),
        Err(_) => operation_failed(
            OPERATION,
            id,
            ResponseError::new(ErrorCode::Internal, "quick app install interrupted"),
        ),
    };
    write_frame(write, &response).await
}

pub async fn remove_firewall(fs: &FsRoot) -> io::Result<()> {
    let _state_lock = fs.lock_agent_state()?;
    firewall::remove(fs, &RealRunner, true).await
}

// Activation calls this after selecting and syncing a release whose agent
// never modifies the panel firewall. It holds the configuration lock.
pub async fn retire_firewall(fs: &FsRoot) -> io::Result<()> {
    firewall::remove(fs, &RealRunner, false).await
}

pub async fn restore_firewall(fs: &FsRoot) -> io::Result<()> {
    let _state_lock = fs.lock_agent_state()?;
    restore_smtp_network(fs).await?;
    firewall::restore_at_boot(fs, &RealRunner, firewall::unix_time()).await
}

pub async fn gate_mysql_listener(fs: &FsRoot) -> io::Result<()> {
    database::remote::gate_listener(fs, &RealRunner).await
}

pub async fn restore_smtp_network(fs: &FsRoot) -> io::Result<()> {
    // nftables and the routing socket cannot be redirected by FsRoot.
    if fs.system_path("/").canonicalize()? == std::path::Path::new("/") {
        firewall::restore_smtp_network(fs, &RealRunner).await?;
    }
    Ok(())
}

pub use ftp::ports::{check_tenant_bind, reserve_ftp_ports};

pub async fn run_app_store(args: impl Iterator<Item = String>) -> io::Result<()> {
    app_store::run(args).await
}

pub async fn run_appinstall_cron(fs: FsRoot) -> io::Result<()> {
    appinstall::tick(fs)
        .await
        .map_err(|error| io::Error::other(error.message))
}

/// Entry point for the unprivileged cron launcher.
pub fn launch_cron_job() -> std::io::Result<()> {
    cron::launch()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::unistd::geteuid;
    use serde_json::{Value, json};
    use std::cell::Cell;

    const PING: &[u8] = b"{\"id\":\"ping\",\"op\":\"system.ping\",\"params\":{}}\n";

    async fn expect_pong(client: &mut BufReader<UnixStream>) {
        let mut reply = String::new();
        timeout(Duration::from_secs(5), client.read_line(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&reply).unwrap(),
            json!({"id": "ping", "ok": true, "result": {"pong": true}}),
        );
    }

    #[test]
    fn only_root_and_the_configured_uid_are_allowed() {
        assert!(allowed_peer(0, 1000));
        assert!(allowed_peer(1000, 1000));
        assert!(!allowed_peer(1001, 1000));
    }

    #[tokio::test(start_paused = true)]
    async fn waits_for_capacity_before_serving_another_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let accepted = Cell::new(0);
        let server = serve_with_accept(geteuid().as_raw(), || async {
            let (stream, _) = listener.accept().await?;
            accepted.set(accepted.get() + 1);
            Ok(stream)
        });
        let clients = async {
            let mut clients = Vec::new();
            for _ in 0..MAX_CONNECTIONS {
                let mut client = BufReader::new(UnixStream::connect(&path).await.unwrap());
                client.get_mut().write_all(PING).await.unwrap();
                expect_pong(&mut client).await;
                clients.push(client);
            }

            let mut queued = BufReader::new(UnixStream::connect(&path).await.unwrap());
            queued.get_mut().write_all(PING).await.unwrap();
            assert!(
                timeout(Duration::from_secs(1), queued.fill_buf())
                    .await
                    .is_err()
            );
            assert_eq!(accepted.get(), MAX_CONNECTIONS);

            drop(clients.pop().unwrap());
            expect_pong(&mut queued).await;
            assert_eq!(accepted.get(), MAX_CONNECTIONS + 1);
        };
        tokio::select! {
            result = server => panic!("agent stopped: {result:?}"),
            () = clients => {}
        }
    }

    #[tokio::test(start_paused = true)]
    async fn accepts_connections_after_temporary_accept_errors() {
        let (client, stream) = UnixStream::pair().unwrap();
        let errors = [
            Errno::EINTR,
            Errno::ECONNABORTED,
            Errno::EAGAIN,
            Errno::EMFILE,
            Errno::ENFILE,
            Errno::ENOBUFS,
            Errno::ENOMEM,
        ];
        let mut outcomes = errors
            .into_iter()
            .map(|errno| Err(io::Error::from_raw_os_error(errno as i32)))
            .chain(std::iter::once(Ok(stream)));
        let started = Instant::now();
        let server = tokio::spawn(async move {
            serve_with_accept(geteuid().as_raw(), || {
                let outcome = outcomes.next();
                async move {
                    match outcome {
                        Some(result) => result,
                        None => std::future::pending().await,
                    }
                }
            })
            .await
        });

        let mut client = BufReader::new(client);
        client.get_mut().write_all(PING).await.unwrap();
        expect_pong(&mut client).await;
        assert!(started.elapsed() >= ACCEPT_RETRY_DELAY * errors.len() as u32);
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn returns_fatal_accept_errors() {
        let error = timeout(
            Duration::from_secs(1),
            serve_with_accept(0, || async {
                Err(io::Error::from_raw_os_error(Errno::EBADF as i32))
            }),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(Errno::EBADF as i32));
    }

    #[tokio::test]
    async fn dispatch_rejects_requests_at_the_deadline() {
        let reply = dispatch(PING, Instant::now()).await;
        assert_eq!(
            serde_json::to_value(reply).unwrap(),
            json!({"id": "ping", "ok": false, "error": {"code": "internal", "message": "request timed out"}}),
        );
    }

    #[tokio::test(start_paused = true)]
    async fn partial_request_times_out() {
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(b"{").await.unwrap();
        let connection = tokio::spawn(serve_connection(server));

        let mut reply = String::new();
        let mut client = BufReader::new(client);
        timeout(
            REQUEST_TIMEOUT + Duration::from_secs(1),
            client.read_line(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&reply).unwrap(),
            json!({"id": null, "ok": false, "error": {"code": "internal", "message": "request timed out"}}),
        );
        connection.await.unwrap().unwrap();
    }
}
