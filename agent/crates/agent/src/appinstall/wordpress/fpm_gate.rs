use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ResponseError, validate};
use tokio::time::Instant;

use super::{fs_error, health, update_conflict};
use crate::{
    account::config_error,
    config_txn::{ConfigGuard, ConfigTxn, drain_php},
    fs_root::FsRoot,
    operations::Operations,
    site,
    templates::pool_path,
};

fn php_dir(version: &str) -> PathBuf {
    Path::new("/etc/php").join(version).join("fpm")
}

fn guard_path(version: &str, user: &str) -> PathBuf {
    php_dir(version).join(format!("lpanel-wordpress-{user}.php"))
}

fn marker_path(version: &str, user: &str) -> PathBuf {
    guard_path(version, user).with_extension("maintenance")
}

fn gate_script(version: &str, user: &str) -> String {
    let marker = marker_path(version, user);
    format!(
        r#"<?php
(function () {{
    $marker = '{}';
    if (!is_file($marker)) {{ return; }}
    if (in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)
        && hash_equals((string) file_get_contents($marker), hash('sha256', $_SERVER['HTTP_X_LPANEL_HEALTH'] ?? ''))) {{
        $token = $_SERVER['HTTP_X_LPANEL_HEALTH'];
        if (str_starts_with($token, 'copy-')) {{
            unset($_SERVER['HTTP_X_LPANEL_HEALTH']);
            header_register_callback(static function () use ($token) {{
                if (defined('DB_NAME') && isset($GLOBALS['wp_version'], $GLOBALS['wpdb'])
                    && function_exists('did_action') && did_action('wp_loaded')
                    && !$GLOBALS['wpdb']->last_error) {{
                    header('X-Lpanel-WordPress-Copy: ' .
                        hash('sha256', $token . ':' . DB_NAME . ':' . $GLOBALS['wp_version']));
                }}
            }});
        }}
        return;
    }}
    header('Cache-Control: no-store');
    header('X-Lpanel-WordPress-Maintenance: yes');
    http_response_code(503);
    exit;
}})();
"#,
        marker.display()
    )
}

pub(super) fn arm(
    fs: &FsRoot,
    version: &str,
    user: &str,
    token: &str,
) -> Result<(), ResponseError> {
    fs.write_atomic(
        marker_path(version, user),
        health::token_hash(token).as_bytes(),
        0o644,
        site::agent_owner(),
    )
    .map_err(fs_error)
}

pub(in crate::appinstall) fn release(
    fs: &FsRoot,
    version: &str,
    user: &str,
) -> Result<(), ResponseError> {
    match fs.remove_file(&marker_path(version, user)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(fs_error(error)),
    }
}

const DRAIN_TIMEOUT: Duration = Duration::from_secs(4);

pub(super) async fn install_and_drain(
    ops: &Operations,
    version: &str,
    user: &str,
    deadline: Instant,
    config: &ConfigGuard,
) -> Result<(), ResponseError> {
    // Stay below the managed FPM process-control grace period.
    let deadline = deadline.min(Instant::now() + DRAIN_TIMEOUT);
    validate::php_version_name(version)?;
    let fs = &ops.fs;
    let dedicated = site::dedicated_php_pool(fs, user)?;
    let pool = dedicated
        .clone()
        .unwrap_or_else(|| pool_path(user, version));
    let guard = guard_path(version, user);
    let marker = marker_path(version, user);
    let prepend = format!("php_admin_value[auto_prepend_file] = {}", guard.display());
    let mut contents = String::new();
    fs.open_trusted_file(&pool, 0o022)
        .map_err(fs_error)?
        .take(64 * 1024 + 1)
        .read_to_string(&mut contents)
        .map_err(fs_error)?;
    if contents.len() > 64 * 1024
        || !contents
            .as_bytes()
            .starts_with(crate::templates::POOL_MARKER)
    {
        return Err(update_conflict(
            "The account has no supported managed PHP-FPM pool.",
        ));
    }
    let script = gate_script(version, user);
    let mut prepends = contents
        .lines()
        .filter(|line| line.contains("[auto_prepend_file]"));
    let pool_has_gate = match (prepends.next(), prepends.next()) {
        (None, _) => false,
        (Some(line), None) if line == prepend => true,
        _ => {
            return Err(update_conflict(
                "The PHP-FPM pool already uses a custom prepend file.",
            ));
        }
    };
    let script_matches = if pool_has_gate {
        let mut installed = Vec::new();
        fs.open_trusted_file(&guard, 0o022)
            .map_err(fs_error)?
            .take(64 * 1024)
            .read_to_end(&mut installed)
            .map_err(fs_error)?;
        installed == script.as_bytes()
    } else {
        false
    };
    if !script_matches {
        let mut txn = ConfigTxn::new(fs.clone());
        txn.require_active_services();
        txn.stage(&guard, script, 0o644, site::agent_owner())
            .map_err(fs_error)?;
        let pool_contents = if pool_has_gate {
            contents
        } else {
            let basedir = contents
                .lines()
                .find(|line| line.starts_with("php_admin_value[open_basedir] = "))
                .ok_or_else(|| update_conflict("The PHP-FPM pool has no managed open_basedir."))?;
            let updated = contents.replacen(
                basedir,
                &format!("{basedir}:{}:{}", guard.display(), marker.display()),
                1,
            );
            format!("{updated}\n{prepend}\n")
        };
        // The reload must also recover after an interrupted guard-script upgrade.
        txn.stage(&pool, pool_contents, 0o644, site::agent_owner())
            .map_err(fs_error)?;
        if dedicated.is_some() {
            site::account_php::stage_unit(fs, &mut txn, user, version, true)?;
        } else {
            txn.test(site::php_test(version));
            txn.apply_php_pool(site::php_command("reload", version), &pool, [&*guard])
                .map_err(fs_error)?;
        }
        txn.apply_locked(config, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
    }
    drain(ops, user, version, deadline).await
}

pub(in crate::appinstall) async fn drain(
    ops: &Operations,
    user: &str,
    version: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let unit = if site::dedicated_php_pool(&ops.fs, user)?.is_some() {
        site::account_php::unit(user, version)
    } else {
        format!("php{version}-fpm.service")
    };
    drain_php(
        &ops.fs,
        ops.runner.as_ref(),
        &unit,
        deadline.min(Instant::now() + DRAIN_TIMEOUT),
    )
    .await
    .map_err(|error| {
        tracing::warn!(%error, "PHP-FPM drain did not complete");
        update_conflict("PHP-FPM requests did not drain before the WordPress update deadline.")
    })
}
