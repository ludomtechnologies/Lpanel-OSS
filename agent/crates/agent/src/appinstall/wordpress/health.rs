use std::time::Duration;

use lpanel_proto::ResponseError;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{Installed, inventory, update_conflict};
use crate::{command::Command, config_txn::run_before_deadline, operations::Operations};

pub(super) fn token_hash(token: &str) -> String {
    data_encoding::HEXLOWER
        .encode(ring::digest::digest(&ring::digest::SHA256, token.as_bytes()).as_ref())
}

pub(super) fn maintenance(token: &str) -> String {
    let hash = token_hash(token);
    format!(
        r#"<?php
if (defined('WP_CLI') && WP_CLI) {{ $upgrading = 0; return; }}
if (in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)
    && hash_equals('{hash}', hash('sha256', $_SERVER['HTTP_X_LPANEL_HEALTH'] ?? ''))) {{
    $upgrading = 0;
    header_register_callback(static function () {{
        if (isset($GLOBALS['wp_version']) && did_action('wp_loaded')) {{
            header('X-Lpanel-WordPress-Version: ' . $GLOBALS['wp_version']);
        }}
    }});
    return;
}}
header('Cache-Control: no-store');
http_response_code(503);
exit;
"#
    )
}

pub(super) async fn check(
    ops: &Operations,
    app: &Installed,
    version: &str,
    token: Option<&str>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let path = format!("{}/", app.path.trim_end_matches('/'));
    let (headers, code) = request(ops, &app.domain, &path, token, deadline).await?;
    if !(200..500).contains(&code)
        || token.is_some() && !header(&headers, "X-Lpanel-WordPress-Version", version)
    {
        return Err(unhealthy());
    }
    Ok(())
}

pub(super) async fn verify_gate(
    ops: &Operations,
    app: &Installed,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let path = format!("{}/", app.path.trim_end_matches('/'));
    verify_gate_at(ops, &app.domain, &path, deadline).await
}

pub(super) async fn verify_gate_at(
    ops: &Operations,
    domain: &str,
    path: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let (headers, code) = request(ops, domain, path, None, deadline).await?;
    if code == 503 && header(&headers, "X-Lpanel-WordPress-Maintenance", "yes") {
        return Ok(());
    }
    Err(update_conflict(
        "PHP-FPM did not enter WordPress maintenance mode.",
    ))
}

pub(super) async fn verify_copy(
    ops: &Operations,
    domain: &str,
    token: &str,
    database: &str,
    version: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let (headers, code) = request(ops, domain, "/", Some(token), deadline).await?;
    let proof = token_hash(&format!("{token}:{database}:{version}"));
    if (200..400).contains(&code) && header(&headers, "X-Lpanel-WordPress-Copy", &proof) {
        return Ok(());
    }
    Err(unhealthy())
}

pub(super) async fn verify_cutover_gate(
    ops: &Operations,
    domain: &str,
    generation: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    // Only this vhost generation can return the marker on a new connection.
    // Existing connections may still belong to workers from an older reload.
    let expected = format!("nginx-{generation}");
    loop {
        if let Ok((headers, 503)) = request(ops, domain, "/", None, deadline).await
            && header(&headers, "X-Lpanel-WordPress-Maintenance", &expected)
        {
            return Ok(());
        }
        if !crate::config_txn::wait_for_service(deadline).await {
            break;
        }
    }
    Err(update_conflict(
        "nginx did not enter WordPress maintenance mode.",
    ))
}

fn header(headers: &str, name: &str, expected: &str) -> bool {
    headers.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(key, value)| key.eq_ignore_ascii_case(name) && value.trim() == expected)
    })
}

async fn request(
    ops: &Operations,
    domain: &str,
    path: &str,
    token: Option<&str>,
    deadline: Instant,
) -> Result<(String, u16), ResponseError> {
    let tls = inventory::https(&ops.fs, domain)?;
    let (scheme, port) = if tls { ("https", 443) } else { ("http", 80) };
    let url = format!("{scheme}://{domain}{path}");
    let command = Command::new("/usr/bin/curl", Duration::from_secs(10))
        .clear_environment()
        .args([
            "--disable",
            "--silent",
            "--show-error",
            "--http1.1",
            "--noproxy",
            "*",
            "--insecure",
            "--resolve",
            &format!("{domain}:{port}:127.0.0.1"),
            "--output",
            "/dev/null",
            "--dump-header",
            "-",
            "--header",
            "Cache-Control: no-cache",
            "--header",
            "Connection: close",
            "--write-out",
            "\n%{http_code}",
            "--config",
            "-",
            &url,
        ])
        .input(Zeroizing::new(token.map_or_else(Vec::new, |token| {
            format!("header = \"X-Lpanel-Health: {token}\"\n").into_bytes()
        })));
    let output = run_before_deadline(
        ops.runner.as_ref(),
        &command,
        "WordPress loopback health",
        deadline,
    )
    .await
    .map_err(|_| unhealthy())?;
    let text = std::str::from_utf8(&output.stdout).map_err(|_| unhealthy())?;
    let (headers, code) = text.rsplit_once('\n').ok_or_else(unhealthy)?;
    let code = code.parse::<u16>().map_err(|_| unhealthy())?;
    Ok((headers.to_owned(), code))
}

fn unhealthy() -> ResponseError {
    update_conflict("The WordPress front page failed its local health check.")
}
