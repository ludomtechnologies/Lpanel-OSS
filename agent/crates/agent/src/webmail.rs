use std::{
    fs,
    io::{self, Read, Seek},
    os::unix::fs::{DirBuilderExt, MetadataExt, symlink},
    path::{Path, PathBuf},
    time::Duration,
};

use data_encoding::BASE64;
use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{
        self,
        webmail::{self as protocol, Change, Request},
    },
};
use nix::unistd::{Group, User, fchown};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use x509_parser::pem::parse_x509_pem;
use zeroize::Zeroizing;

use crate::{
    account::config_error,
    command::{Command, CommandRunner, MAX_CAPTURE_BYTES},
    config_txn::{ConfigError, ConfigGuard, ConfigTxn, run_before_deadline},
    fs_root::{FsRoot, Owner},
    operations::{Operations, timed_out},
    php_versions::webmail_package,
    site::{self, agent_owner},
    templates::pool_path,
};

mod render;
#[cfg(test)]
mod tests;

pub(crate) const USER: &str = "lpanel-webmail";
const DIR: &str = "/etc/lpanel-webmail";
const CONFIG: &str = "/etc/lpanel-webmail/config.inc.php";
const LOGO: &str = "/etc/lpanel-webmail/brand-logo";
const STATE: &str = "/var/lib/lpanel-webmail";
const KEY: &str = "/var/lib/lpanel-agent/webmail-key";
pub(crate) const VHOST: &str = "/etc/nginx/conf.d/roundcube-webmail.conf";
const REDIRECT: &str = "/etc/nginx/lpanel/webmail/redirect.inc";
const BRAND_CSS: &str = "/etc/lpanel-webmail/brand.css";
const STATIC_CONFIG: &[(&str, &[u8])] = &[
    (
        "/etc/lpanel-webmail/defaults.inc.php",
        b"<?php require '/etc/roundcube/defaults.inc.php';\n",
    ),
    (
        "/etc/lpanel-webmail/index.php",
        include_bytes!("webmail/index.php"),
    ),
    (
        "/etc/lpanel-webmail/output.php",
        include_bytes!("webmail/output.php"),
    ),
    (
        "/etc/lpanel-webmail/plugins/lpanel_brand/lpanel_brand.php",
        include_bytes!("webmail/lpanel_brand.php"),
    ),
    (
        "/etc/lpanel-webmail/controls.js",
        include_bytes!("webmail/controls.js"),
    ),
];
pub(crate) const PUBLICATION: &str = "/var/lib/lpanel-agent/webmail.json";
const REQUIRED_PLUGINS: [&str; 2] = ["filesystem_attachments", "jqueryui"];
const TIMEOUT: Duration = Duration::from_secs(7);
const IMAP_REPLY_LIMIT: usize = 8192;

pub(crate) fn domain() -> Result<String, ResponseError> {
    let mail = std::env::var("LPANEL_MAIL_HOST")
        .ok()
        .and_then(|value| validate::normalize_domain(&value).ok())
        .ok_or_else(|| conflict("Configure the Mail Server Host before enabling webmail."))?;
    let host = validate::normalize_domain(&format!("webmail.{mail}"))?;
    for key in [
        "LPANEL_ADMIN_DOMAIN",
        "LPANEL_PANEL_DOMAIN",
        "LPANEL_LANDING_DOMAIN",
        "LPANEL_AUTHOR_DOMAIN",
        "LPANEL_ACCOUNT_PORTAL_DOMAIN",
    ] {
        if std::env::var(key)
            .ok()
            .and_then(|value| validate::normalize_domain(&value).ok())
            .as_ref()
            == Some(&host)
        {
            return Err(conflict(
                "The webmail hostname is assigned to another panel service.",
            ));
        }
    }
    Ok(host)
}

fn managed(fs: &FsRoot, path: &Path, marker: &str) -> io::Result<bool> {
    match fs.open_trusted_file(path, 0o022) {
        Ok(mut file) => {
            let mut bytes = vec![0; marker.len()];
            file.read_exact(&mut bytes)?;
            if bytes == marker.as_bytes() {
                Ok(true)
            } else {
                Err(io::Error::other(format!(
                    "Unmanaged configuration at {}",
                    path.display()
                )))
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn check_package(fs: &FsRoot) -> io::Result<()> {
    for path in [
        "/usr/share/roundcube/index.php",
        "/usr/share/roundcube/program/include/iniset.php",
        "/usr/share/roundcube/SQL/sqlite.initial.sql",
        "/usr/share/roundcube/skins/elastic/styles/styles.min.css",
        "/usr/share/roundcube/skins/elastic/templates/includes/layout.html",
        "/etc/roundcube/defaults.inc.php",
    ] {
        fs.open_trusted_file(Path::new(path), 0o022)?;
    }
    for plugin in REQUIRED_PLUGINS {
        let path = format!("/usr/share/roundcube/plugins/{plugin}/{plugin}.php");
        fs.open_trusted_file(Path::new(&path), 0o022)?;
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    generation: String,
    host: Option<String>,
}

fn publication(fs: &FsRoot) -> Result<Option<Publication>, ResponseError> {
    match fs.open_trusted_file(Path::new(PUBLICATION), 0o077) {
        Ok(file) => serde_json::from_reader(file.take(1024))
            .map(Some)
            .map_err(failed),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(failed(error)),
    }
}

async fn overview(ops: &Operations, deadline: Instant) -> Result<Value, ResponseError> {
    let enabled = managed(&ops.fs, Path::new(VHOST), render::MARKER).map_err(failed)?;
    let installed = check_package(&ops.fs).is_ok();
    let publication = publication(&ops.fs)?;
    let generation = publication.as_ref().map(|state| state.generation.clone());
    let host = publication.and_then(|state| state.host).filter(|_| enabled);
    let configured_host = domain().ok();
    let issue = if enabled {
        match (&configured_host, &host) {
            (_, _) if !crate::mail::hosting_enabled() => Some("Hosted mail is disabled.".into()),
            (Some(expected), Some(host)) if expected == host => {
                verify_readiness(ops.runner.as_ref(), host, deadline)
                    .await
                    .err()
                    .map(|error| error.to_string())
            }
            _ => Some("Refresh webmail to publish the current Mail Server Host.".into()),
        }
    } else {
        None
    };
    Ok(json!({
        "enabled": enabled, "installed": installed, "host": host,
        "generation": generation, "configured_host": configured_host, "issue": issue,
    }))
}

pub(crate) async fn status(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    protocol::status(params)?;
    let _guard = ConfigGuard::acquire_settled(&ops.fs, deadline)
        .await
        .map_err(config_error)?;
    overview(ops, deadline).await
}

pub(crate) async fn configure(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let request = protocol::configure(params)?;
    let ops = ops.clone();
    tokio::spawn(async move {
        let _packages = tokio::time::timeout_at(deadline, ops.runtime_install_lock.lock())
            .await
            .map_err(|_| timed_out())?;
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        apply(&ops, &guard, request, deadline).await?;
        Ok(json!({}))
    })
    .await
    .map_err(failed)?
}

async fn apply(
    ops: &Operations,
    guard: &ConfigGuard,
    request: Request,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let vhost = Path::new(VHOST);
    let redirect = Path::new(REDIRECT);
    let enabled = managed(fs, vhost, render::MARKER).map_err(failed)?;
    let redirect_exists = managed(fs, redirect, render::MARKER).map_err(failed)?;
    let published = publication(fs)?;
    if published
        .as_ref()
        .is_some_and(|state| state.generation == request.generation)
    {
        return Ok(());
    }
    if !enabled && matches!(request.change, Change::Refresh { .. }) {
        return Ok(());
    }
    let php = webmail_package::php(fs)?;
    let pool = pool_path(USER, php);
    let pool_exists = managed(fs, &pool, render::POOL_MARKER).map_err(failed)?;
    let mut txn = ConfigTxn::new(fs.clone());
    let mut nginx_paths = Vec::new();
    let host = match request.change {
        Change::Disable {} => {
            for (exists, path) in [(enabled, vhost), (redirect_exists, redirect)] {
                if exists {
                    txn.stage_removal(path).map_err(failed)?;
                    nginx_paths.push(path.to_owned());
                }
            }
            if pool_exists {
                txn.stage_removal(&pool).map_err(failed)?;
                if site::php_binary_exists(fs, php)? {
                    reload_pool(&mut txn, php, &pool).map_err(failed)?;
                } else {
                    txn.check_uninstalled_php_pool(USER, php.to_owned());
                }
            }
            None
        }
        Change::Enable { branding } | Change::Refresh { branding } => {
            if !crate::mail::hosting_enabled() {
                return Err(conflict("Enable hosted mail before enabling webmail."));
            }
            let host = domain()?;
            let mail = host
                .strip_prefix("webmail.")
                .ok_or_else(|| conflict("Invalid Mail Server Host."))?;
            nginx_paths = site::stage_webmail_redirects(fs, &mut txn, &host, deadline)?;
            let cert = certificate(ops, &host, deadline).await?;
            if !site::php_binary_exists(fs, php)? {
                return Err(conflict(
                    "Install the distribution PHP-FPM service before enabling webmail.",
                ));
            }
            if !enabled || check_package(fs).is_err() {
                webmail_package::install(ops, php, deadline).await?;
            }
            let worker = prepare_worker(ops, deadline).await?;
            prepare_config_directories(fs).map_err(failed)?;
            fs.ensure_public_directory(Path::new("/etc/nginx/lpanel/webmail"))
                .map_err(failed)?;
            let key = key(fs)?;
            let submission = submission_available(ops, deadline).await;
            let logo = branding.logo.as_deref().map(decode_logo).transpose()?;
            let logo_url = if let Some((bytes, extension)) = logo {
                stage_changed(fs, &mut txn, Path::new(LOGO), bytes, 0o644, agent_owner())
                    .map_err(failed)?;
                Some(format!("https://{host}/_lpanel/logo.{extension}"))
            } else {
                if fs.path_exists(Path::new(LOGO)).map_err(failed)? {
                    txn.stage_removal(LOGO).map_err(failed)?;
                }
                None
            };
            let worker_config = Owner {
                uid: agent_owner().uid,
                gid: worker.gid,
            };
            stage_changed(
                fs,
                &mut txn,
                Path::new(CONFIG),
                render::config(&branding, mail, &key, submission, logo_url.as_deref()).into_bytes(),
                0o640,
                worker_config,
            )
            .map_err(failed)?;
            let css = render::css(&branding.color);
            for (path, bytes) in STATIC_CONFIG
                .iter()
                .copied()
                .chain([(BRAND_CSS, css.as_bytes())])
            {
                stage_changed(
                    fs,
                    &mut txn,
                    Path::new(path),
                    bytes.to_vec(),
                    0o644,
                    agent_owner(),
                )
                .map_err(failed)?;
            }
            for (path, contents) in [
                (vhost, render::nginx(&host, &cert)),
                (redirect, render::redirect(&host)),
            ] {
                if stage_changed(
                    fs,
                    &mut txn,
                    path,
                    contents.into_bytes(),
                    0o644,
                    agent_owner(),
                )
                .map_err(failed)?
                {
                    nginx_paths.push(path.to_owned());
                }
            }
            stage_pool(fs, &mut txn, php, &pool).map_err(failed)?;
            Some(host)
        }
    };
    if txn.is_empty() && published.as_ref().and_then(|state| state.host.as_ref()) == host.as_ref() {
        if let Some(host) = host {
            verify_readiness(ops.runner.as_ref(), &host, deadline)
                .await
                .map_err(config_error)?;
        }
        return Ok(());
    }
    if !nginx_paths.is_empty() {
        txn.require_active_nginx();
        site::test_nginx(&mut txn);
        txn.reload_for(site::nginx_command("reload"), nginx_paths)
            .map_err(failed)?;
    }
    if let Some(host) = &host {
        txn.require_webmail_readiness(host.clone());
    }
    // Status holds the same lock and only reads settled transactions.
    let state = Publication {
        generation: request.generation,
        host,
    };
    txn.stage(
        PUBLICATION,
        serde_json::to_vec(&state).map_err(failed)?,
        0o600,
        agent_owner(),
    )
    .map_err(failed)?;
    txn.apply_locked(guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

pub(crate) fn is_config_file(path: &Path) -> bool {
    [PUBLICATION, CONFIG, BRAND_CSS, LOGO]
        .into_iter()
        .chain(STATIC_CONFIG.iter().map(|(file, _)| *file))
        .any(|file| path == Path::new(file))
}

fn decode_logo(encoded: &str) -> Result<(Vec<u8>, &'static str), ResponseError> {
    let bytes = BASE64.decode(encoded.as_bytes()).map_err(failed)?;
    let extension = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        "jpeg"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "gif"
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        "webp"
    } else {
        return Err(conflict(
            "The webmail logo must be a PNG, JPEG, GIF or WebP image.",
        ));
    };
    Ok((bytes, extension))
}

fn stage_changed(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    path: &Path,
    contents: Vec<u8>,
    mode: u32,
    owner: Owner,
) -> io::Result<bool> {
    match fs.open_trusted_file(path, 0o022) {
        Ok(file) => {
            let metadata = file.metadata()?;
            let mut current = Vec::new();
            file.take((contents.len() + 1) as u64)
                .read_to_end(&mut current)?;
            if current == contents
                && metadata.mode() & 0o777 == mode
                && metadata.uid() == owner.uid
                && metadata.gid() == owner.gid
            {
                return Ok(false);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    txn.stage(path, contents, mode, owner)?;
    Ok(true)
}

fn stage_pool(fs: &FsRoot, txn: &mut ConfigTxn, php: &str, pool: &Path) -> io::Result<()> {
    if stage_changed(
        fs,
        txn,
        pool,
        render::pool().into_bytes(),
        0o644,
        agent_owner(),
    )? {
        reload_pool(txn, php, pool)?;
    }
    Ok(())
}

fn reload_pool(txn: &mut ConfigTxn, php: &str, pool: &Path) -> io::Result<()> {
    let probe = txn.stage_php_probe(php)?;
    txn.test(site::php_test(php));
    txn.apply_php_pool(site::php_command("reload", php), pool, probe.as_deref())
}

pub(crate) async fn verify_readiness(
    runner: &dyn CommandRunner,
    host: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let mail_host = host
        .strip_prefix("webmail.")
        .ok_or(ConfigError::WebmailImapUnavailable)?;
    verify_sign_in(runner, host, deadline).await?;
    verify_imaps(runner, mail_host, deadline).await
}

async fn verify_sign_in(
    runner: &dyn CommandRunner,
    host: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    // Keep the URL hostname for SNI and verification against the system CA store.
    // Pin the TCP destination to loopback and ignore curl config and proxy settings.
    let command = Command::new("/usr/bin/curl", TIMEOUT)
        .clear_environment()
        .args([
            "--disable",
            "--silent",
            "--show-error",
            "--http1.1",
            "--noproxy",
            "*",
            "--resolve",
            &format!("{host}:443:127.0.0.1"),
            "--include",
            "--",
            &format!("https://{host}/"),
        ])
        .stop_after_stdout_limit();
    let output = run_before_deadline(runner, &command, "verify webmail HTTPS", deadline)
        .await
        .map_err(|error| match error {
            ConfigError::TimedOut => error,
            _ => ConfigError::WebmailHttpsUnavailable,
        })?;
    if valid_sign_in(&output.stdout) {
        Ok(())
    } else {
        Err(ConfigError::WebmailSignInUnavailable)
    }
}

async fn verify_imaps(
    runner: &dyn CommandRunner,
    mail_host: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    // Quiet mode keeps reading after stdin closes. LOGOUT lets the server
    // close the connection. Require a complete greeting even if TLS ends
    // without a close_notify after the server has finished responding.
    let command = Command::new("/usr/bin/openssl", TIMEOUT)
        .clear_environment()
        .args([
            "s_client",
            "-quiet",
            "-ignore_unexpected_eof",
            "-connect",
            "127.0.0.1:993",
            "-servername",
            mail_host,
            "-verify_hostname",
            mail_host,
            "-verify_return_error",
        ])
        .input(Zeroizing::new(
            b"lpanel CAPABILITY\r\nlpanel-quit LOGOUT\r\n".to_vec(),
        ))
        .stdout_limit(IMAP_REPLY_LIMIT)
        .stop_after_stdout_limit();
    let output = run_before_deadline(runner, &command, "verify local IMAPS", deadline)
        .await
        .map_err(|error| match error {
            ConfigError::TimedOut => error,
            _ => ConfigError::WebmailImapUnavailable,
        })?;
    let mut lines = output.stdout.split_inclusive(|&byte| byte == b'\n');
    let greeting = lines.next().unwrap_or_default();
    let mut capabilities = false;
    let mut complete = false;
    for line in lines {
        if let Some(tokens) = line
            .strip_prefix(b"* CAPABILITY ")
            .and_then(|line| line.strip_suffix(b"\r\n"))
        {
            capabilities = tokens.split(|&byte| byte == b' ').any(|token| {
                token.eq_ignore_ascii_case(b"IMAP4REV1") || token.eq_ignore_ascii_case(b"IMAP4REV2")
            });
        } else if line.starts_with(b"lpanel OK ") && line.ends_with(b"\r\n") {
            complete = true;
            break;
        }
    }
    if output.stdout.len() < IMAP_REPLY_LIMIT
        && greeting.starts_with(b"* OK ")
        && greeting.ends_with(b"\r\n")
        && capabilities
        && complete
    {
        Ok(())
    } else {
        Err(ConfigError::WebmailImapUnavailable)
    }
}

fn valid_sign_in(response: &[u8]) -> bool {
    if response.len() >= MAX_CAPTURE_BYTES {
        return false;
    }
    let Ok(response) = std::str::from_utf8(response) else {
        return false;
    };
    let Some((headers, body)) = response.split_once("\r\n\r\n") else {
        return false;
    };
    let mut headers = headers.lines();
    if headers
        .next()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        != Some("200")
    {
        return false;
    }
    let headers = headers.filter_map(|line| line.split_once(':'));
    if !headers.clone().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type")
            && value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("text/html"))
    }) {
        return false;
    }
    let mut policies =
        headers.filter(|(name, _)| name.eq_ignore_ascii_case("content-security-policy"));
    let Some((_, policy)) = policies.next() else {
        return false;
    };
    if policies.next().is_some() {
        return false;
    }
    let mut directives = policy.split(';').map(str::trim);
    if ![
        "default-src 'none'",
        "script-src-attr 'none'",
        "frame-ancestors 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
    ]
    .into_iter()
    .all(|expected| directives.clone().any(|directive| directive == expected))
    {
        return false;
    }
    let nonce = directives.find_map(|directive| {
        let nonce = directive
            .strip_prefix("script-src 'nonce-")?
            .strip_suffix("' 'strict-dynamic'")?;
        (nonce.len() == 32 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(nonce)
    });
    nonce.is_some_and(|nonce| {
        body.contains("id=\"login-form\"")
            && body.contains("name=\"_user\"")
            && body.contains("name=\"_pass\"")
            && body.contains(&format!(
                "<script nonce=\"{nonce}\" src=\"_lpanel/controls.js"
            ))
            && body.contains(&format!("<script nonce=\"{nonce}\">"))
    })
}

fn prepare_config_directories(fs: &FsRoot) -> io::Result<()> {
    fs.ensure_public_directory(Path::new(DIR))?;
    let plugins = fs.ensure_public_directory(Path::new(&format!("{DIR}/plugins")))?;
    fs.ensure_public_directory(Path::new(&format!("{DIR}/plugins/lpanel_brand")))?;
    for plugin in REQUIRED_PLUGINS {
        let link = plugins.join(plugin);
        let target = Path::new("/usr/share/roundcube/plugins").join(plugin);
        match symlink(&target, &link) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if fs::read_link(link)? != target {
                    return Err(io::Error::other("Unexpected Roundcube plugin path"));
                }
            }
            Err(error) => return Err(error),
        }
    }
    fs::File::open(plugins)?.sync_all()
}

async fn certificate(
    ops: &Operations,
    host: &str,
    deadline: Instant,
) -> Result<PathBuf, ResponseError> {
    let manual = Path::new("/etc/lpanel/ssl/system").join(host);
    let live = Path::new("/etc/letsencrypt/live").join(host);
    for dir in [&manual, &live] {
        if valid_certificate(ops, dir, host, deadline).await {
            return Ok(dir.clone());
        }
    }
    let command = Command::new("/usr/bin/certbot", Duration::from_secs(180))
        .clear_environment()
        .args([
            "certonly",
            "--webroot",
            "-w",
            "/var/lib/lpanel-acme",
            "--non-interactive",
            "--agree-tos",
            "--register-unsafely-without-email",
            "--keep-until-expiring",
            "--no-directory-hooks",
            "--cert-name",
            host,
            "-d",
            host,
        ]);
    if run_before_deadline(
        ops.runner.as_ref(),
        &command,
        "issue webmail TLS certificate",
        deadline,
    )
    .await
    .is_ok()
        && valid_certificate(ops, &live, host, deadline).await
    {
        return Ok(live);
    }
    Err(conflict(
        "Point the webmail hostname at this server for TLS issuance or install its system TLS certificate.",
    ))
}

async fn valid_certificate(ops: &Operations, dir: &Path, host: &str, deadline: Instant) -> bool {
    let file = |name: &str, forbidden| -> io::Result<fs::File> {
        let source = dir.join(name);
        let target = ops.fs.resolved_config_path(&source)?;
        if dir.starts_with("/etc/letsencrypt/live") {
            let archive = Path::new("/etc/letsencrypt/archive").join(host);
            if target.parent() != Some(archive.as_path()) {
                return Err(io::Error::other("Unexpected webmail certificate path."));
            }
        } else if source != target {
            return Err(io::Error::other("Unexpected webmail certificate path."));
        }
        ops.fs.open_trusted_file(&target, forbidden)
    };
    let Ok(mut cert) = file("fullchain.pem", 0o022) else {
        return false;
    };
    if file("privkey.pem", 0o077).is_err() {
        return false;
    }
    let mut bytes = Vec::new();
    if cert
        .by_ref()
        .take(1024 * 1024)
        .read_to_end(&mut bytes)
        .is_err()
        || !parse_x509_pem(&bytes).is_ok_and(|(_, pem)| {
            pem.parse_x509().is_ok_and(|leaf| {
                leaf.validity().not_before.to_datetime() <= time::OffsetDateTime::now_utc()
            })
        })
        || cert.rewind().is_err()
    {
        return false;
    }
    let Ok(expiry_input) = cert.try_clone() else {
        return false;
    };
    let x509 = Command::new("/usr/bin/openssl", TIMEOUT)
        .clear_environment()
        .args(["x509", "-noout"]);
    // OpenSSL exits after -checkend, and -checkhost can exit zero on mismatch.
    let expiry = x509
        .clone()
        .args(["-checkend", "0"])
        .with_input_file(expiry_input);
    if run_before_deadline(
        ops.runner.as_ref(),
        &expiry,
        "check webmail TLS certificate expiration",
        deadline,
    )
    .await
    .is_err()
        || cert.rewind().is_err()
    {
        return false;
    }
    let hostname = x509.args(["-checkhost", host]).with_input_file(cert);
    run_before_deadline(
        ops.runner.as_ref(),
        &hostname,
        "check webmail TLS certificate hostname",
        deadline,
    )
    .await
    .is_ok_and(|output| {
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line == format!("Hostname {host} does match certificate"))
    })
}

async fn prepare_worker(ops: &Operations, deadline: Instant) -> Result<Owner, ResponseError> {
    let read = || User::from_name(USER).map_err(failed);
    let user = match read()? {
        Some(user) => user,
        None => {
            let command = Command::new("/usr/sbin/useradd", TIMEOUT)
                .clear_environment()
                .args([
                    "--system",
                    "--user-group",
                    "--no-create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    "--home-dir",
                    STATE,
                    USER,
                ]);
            run_before_deadline(
                ops.runner.as_ref(),
                &command,
                "create isolated webmail user",
                deadline,
            )
            .await
            .map_err(config_error)?;
            read()?.ok_or_else(|| conflict("The dedicated webmail account is missing."))?
        }
    };
    let owner = Owner {
        uid: user.uid.as_raw(),
        gid: user.gid.as_raw(),
    };
    if !(1..1000).contains(&owner.uid)
        || owner.gid == 0
        || !Group::from_name(USER)
            .map_err(failed)?
            .is_some_and(|group| group.gid == user.gid)
        || user.dir != Path::new(STATE)
        || user.shell != Path::new("/usr/sbin/nologin")
    {
        return Err(conflict(
            "The existing webmail system account is unmanaged.",
        ));
    }
    let parent = ops
        .fs
        .ensure_public_directory(Path::new(STATE))
        .map_err(failed)?;
    let data = parent.join("data");
    match fs::DirBuilder::new().mode(0o700).create(&data) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(failed(error)),
    }
    let mut meta = fs::symlink_metadata(&data).map_err(failed)?;
    // An interrupted setup can leave the new private directory with its
    // original agent ownership. Only adopt it while it is still empty.
    if meta.is_dir()
        && meta.uid() == agent_owner().uid
        && meta.mode() & 0o777 == 0o700
        && fs::read_dir(&data).map_err(failed)?.next().is_none()
    {
        let dir = fs::File::open(&data).map_err(failed)?;
        fchown(&dir, Some(user.uid), Some(user.gid)).map_err(failed)?;
        dir.sync_all().map_err(failed)?;
        fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(failed)?;
        meta = dir.metadata().map_err(failed)?;
    }
    if !meta.is_dir()
        || meta.uid() != owner.uid
        || meta.gid() != owner.gid
        || meta.mode() & 0o077 != 0
    {
        return Err(conflict(
            "The webmail database directory has unsafe ownership or permissions.",
        ));
    }
    Ok(owner)
}

fn key(fs: &FsRoot) -> Result<String, ResponseError> {
    match fs.open_trusted_file(Path::new(KEY), 0o077) {
        Ok(file) => {
            let mut key = String::new();
            file.take(25).read_to_string(&mut key).map_err(failed)?;
            if key.len() == 24 && BASE64.decode(key.as_bytes()).is_ok() {
                Ok(key)
            } else {
                Err(conflict("The webmail session key is invalid."))
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut bytes = [0; 18];
            SystemRandom::new()
                .fill(&mut bytes)
                .map_err(|_| conflict("Cannot generate the webmail session key."))?;
            let key = BASE64.encode(&bytes);
            fs.write_atomic(KEY, key.as_bytes(), 0o600, agent_owner())
                .map_err(failed)?;
            Ok(key)
        }
        Err(error) => Err(failed(error)),
    }
}

async fn submission_available(ops: &Operations, deadline: Instant) -> bool {
    let settings = [
        ("smtpd_sasl_auth_enable", "yes"),
        ("smtpd_tls_security_level", "encrypt"),
        (
            "smtpd_relay_restrictions",
            "permit_sasl_authenticated,reject",
        ),
    ];
    for (key, expected) in settings {
        let name = format!("submission/inet/{key}");
        let command = Command::new("/usr/sbin/postconf", TIMEOUT)
            .clear_environment()
            .args(["-Ph", &name]);
        if !run_before_deadline(
            ops.runner.as_ref(),
            &command,
            "check authenticated submission",
            deadline,
        )
        .await
        .is_ok_and(|output| {
            String::from_utf8_lossy(&output.stdout)
                .split_ascii_whitespace()
                .collect::<String>()
                == expected
        }) {
            return false;
        }
    }
    true
}

fn conflict(message: impl Into<String>) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

fn failed(error: impl std::fmt::Display) -> ResponseError {
    ResponseError::new(ErrorCode::Internal, error.to_string())
}
