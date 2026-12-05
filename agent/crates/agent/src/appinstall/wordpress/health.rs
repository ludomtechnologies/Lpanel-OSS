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
    let (headers, code) = request(ops, app, token, deadline).await?;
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
    let (headers, code) = request(ops, app, None, deadline).await?;
    if code == 503 && header(&headers, "X-Lpanel-WordPress-Maintenance", "yes") {
        return Ok(());
    }
    Err(update_conflict(
        "PHP-FPM did not enter WordPress maintenance mode.",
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
    app: &Installed,
    token: Option<&str>,
    deadline: Instant,
) -> Result<(String, u16), ResponseError> {
    let tls = inventory::https(&ops.fs, &app.domain)?;
    let (scheme, port) = if tls { ("https", 443) } else { ("http", 80) };
    let url = format!(
        "{scheme}://{}{}/",
        app.domain,
        app.path.trim_end_matches('/')
    );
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
            &format!("{}:{port}:127.0.0.1", app.domain),
            "--output",
            "/dev/null",
            "--dump-header",
            "-",
            "--header",
            "Cache-Control: no-cache",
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
