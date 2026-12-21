use std::{
    fs::{self, File, Permissions},
    io::{Seek, Write},
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    sync::Arc,
};

use tempfile::{TempDir, tempdir};

use super::*;
use crate::{
    command::test_support::FakeRunner, config_txn::RecoveryHealth, templates,
    traffic::enable_logging,
};

const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEXT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const DOMAIN: &str = "example.test";

fn fixture() -> (TempDir, Operations) {
    let root = tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    fs.durable_private_directory(Path::new(PREFIX)).unwrap();
    fs::create_dir_all(fs.system_path(templates::SITES_DIR)).unwrap();
    fs::write(
        fs.system_path("/etc/passwd"),
        "alice:x:1201:1201::/home/alice:/bin/bash\nbob:x:1202:1202::/home/bob:/bin/bash\n",
    )
    .unwrap();
    let ops = Operations::new(
        fs,
        Arc::new(FakeRunner::default()),
        RecoveryHealth::default(),
    );
    (root, ops)
}

fn config(root: &TempDir, user: &str, id: &str) -> String {
    let mut rendered = templates::render_vhost_with_root_and_rules(
        user,
        DOMAIN,
        templates::SiteAttachments::default(),
        false,
        false,
        "/var/www",
        templates::VhostRules::default(),
    )
    .unwrap();
    enable_logging(&mut rendered.contents, DOMAIN, id).unwrap();
    fs::write(
        root.path().join(rendered.path.strip_prefix("/").unwrap()),
        &rendered.contents,
    )
    .unwrap();
    rendered.contents
}

fn params(user: &str) -> Map<String, Value> {
    json!({"user": user, "domain": DOMAIN, "source": "nginx", "kib": 1, "search": "", "level": null})
        .as_object().unwrap().clone()
}

async fn read_params(
    ops: &Operations,
    params: &Map<String, Value>,
) -> Result<Value, ResponseError> {
    read(
        ops,
        params,
        Instant::now() + Duration::from_secs(5),
        |key| match key {
            "LPANEL_PANEL_DOMAIN" => Ok("panel.panel-host.test".into()),
            "LPANEL_LANDING_DOMAIN" => Ok("panel-host.test".into()),
            "LPANEL_MAIL_HOST" => Ok("mail.panel-host.test".into()),
            _ => Err(env::VarError::NotPresent),
        },
    )
    .await
}

#[test]
fn generated_php_and_nginx_logs_use_the_site_incarnation() {
    let (root, _) = fixture();
    let first = config(&root, "alice", ID);
    assert!(configured(&first, ID));
    assert!(!configured(&first, NEXT));
    assert!(!first.contains(&legacy_error_log_path(DOMAIN)));
    assert!(first.contains(&php_parameter(ID)));
    assert!(!first.contains("        error_log "));
    assert!(!name(SiteLogSource::Php, ID).contains(DOMAIN));
}

#[tokio::test]
async fn reads_only_committed_site_and_rejects_links_or_an_unprotected_directory() {
    let (root, ops) = fixture();
    config(&root, "alice", ID);
    let legacy = root
        .path()
        .join(legacy_error_log_path(DOMAIN).trim_start_matches('/'));
    fs::write(&legacy, "2026/12/20 04:06:01 [error] stale secret\n").unwrap();
    let active = legacy.with_file_name(name(SiteLogSource::Nginx, ID));
    symlink(&legacy, &active).unwrap();
    assert!(read_params(&ops, &params("alice")).await.is_err());
    fs::remove_file(&active).unwrap();
    fs::hard_link(&legacy, &active).unwrap();
    assert!(read_params(&ops, &params("alice")).await.is_err());
    fs::remove_file(&active).unwrap();
    fs::write(&active, "2026/12/20 04:06:01 [error] from Alice\n").unwrap();
    assert!(matches!(
        read_params(&ops, &params("bob")).await.unwrap_err().code,
        ErrorCode::NotFound
    ));
    assert_eq!(
        read_params(&ops, &params("alice")).await.unwrap()["entries"][0]["text"],
        "2026/12/20 04:06:01 [error] from Alice"
    );

    config(&root, "bob", NEXT);
    assert_eq!(
        read_params(&ops, &params("bob")).await.unwrap()["entries"],
        json!([])
    );
    fs::set_permissions(active.parent().unwrap(), Permissions::from_mode(0o755)).unwrap();
    assert!(read_params(&ops, &params("bob")).await.is_err());
}

#[tokio::test]
async fn rotation_filters_redaction_and_sparse_files_respect_budgets() {
    let (root, ops) = fixture();
    config(&root, "alice", ID);
    let log = root
        .path()
        .join(PREFIX.trim_start_matches('/'))
        .join(name(SiteLogSource::Nginx, ID));
    fs::write(
        log.with_extension("log.1"),
        "2026/12/20 04:06:00 [warn] old\n",
    )
    .unwrap();
    fs::write(&log, concat!(
        "2026/12/20 04:06:01 [warn] failed OPEN, client: 10.0.0.1, request: \"GET /?token=hidden\"\n",
        "2026/12/20 04:06:02 [error] Authorization: Bearer hidden\n",
        "2026/12/20 04:06:03 [error] database_password=\"first hidden\"\n",
        "2026/12/20 04:06:04 [error] PHP token=truncated"
    )).unwrap();
    let result = read_params(&ops, &params("alice")).await.unwrap();
    let lines = result["entries"].as_array().unwrap();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["text"], "[Log entry redacted]");
    assert_eq!(lines[1]["text"], "[Log entry redacted]");
    assert_eq!(lines[2]["text"], "2026/12/20 04:06:01 [warn] failed OPEN");
    assert_eq!(lines[3]["text"], "2026/12/20 04:06:00 [warn] old");

    let php = log.with_file_name(name(SiteLogSource::Php, ID));
    fs::write(php, "2026/12/20 04:06:04 [error] 123#123: *3 FastCGI sent in stderr: \"PHP message: PHP Warning: sample warning\", client: 10.0.0.1\n").unwrap();
    let mut php_request = params("alice");
    php_request.insert("source".into(), json!("php"));
    php_request.insert("level".into(), json!("warn"));
    let report = read_params(&ops, &php_request).await.unwrap();
    assert_eq!(report["entries"].as_array().unwrap().len(), 1);
    assert_eq!(report["entries"][0]["level"], "warn");

    let mut filtered = params("alice");
    filtered.insert("search".into(), json!("open"));
    filtered.insert("level".into(), json!("warn"));
    assert_eq!(
        read_params(&ops, &filtered).await.unwrap()["entries"],
        json!([lines[2]])
    );
    filtered.insert("search".into(), json!("hidden"));
    assert_eq!(
        read_params(&ops, &filtered).await.unwrap()["entries"],
        json!([])
    );
    filtered.insert("path".into(), json!("/etc/shadow"));
    assert!(matches!(
        read_params(&ops, &filtered).await.unwrap_err().code,
        ErrorCode::Validation
    ));

    let mut file = File::create(log).unwrap();
    file.seek(SeekFrom::Start(50 * 1024 * 1024 * 1024)).unwrap();
    file.write_all(b"\n2026/12/20 04:06:05 [error] latest\n")
        .unwrap();
    let result = read_params(&ops, &params("alice")).await.unwrap();
    assert_eq!(result["limited"], true);
    assert_eq!(result["entries"].as_array().unwrap().len(), 1);
    assert_eq!(
        result["entries"][0]["text"],
        "2026/12/20 04:06:05 [error] latest"
    );

    file.set_len(0).unwrap();
    file.rewind().unwrap();
    file.write_all(
        "2026/12/20 04:06:05 [error] latest\n"
            .repeat(MAX_LINES + 10)
            .as_bytes(),
    )
    .unwrap();
    filtered = params("alice");
    filtered.insert("kib".into(), json!(128));
    let result = read_params(&ops, &filtered).await.unwrap();
    assert_eq!(result["limited"], true);
    assert_eq!(result["entries"].as_array().unwrap().len(), MAX_LINES);
}

#[test]
fn migration_keeps_the_waf_threshold_for_php_requests() {
    let (root, _) = fixture();
    let active = storage::nginx_directory(ID);
    let old_php = name(SiteLogSource::Php, ID);
    let mut existing = config(&root, "alice", ID)
        .replace(
            &format!("{}/nginx.log;", active.display()),
            &format!("{PREFIX}{} crit;", name(SiteLogSource::Nginx, ID)),
        )
        .replace(
            &php_parameter(ID),
            &format!(
                "        error_log {PREFIX}{old_php};\n{}",
                r#"        fastcgi_param PHP_ADMIN_VALUE "log_errors=1\nerror_log=''";"#
            ),
        );
    assert!(!configured(&existing, ID));
    configure(&mut existing, DOMAIN, ID);
    assert!(configured(&existing, ID));
    assert!(existing.contains(&format!("error_log {}/nginx.log crit;", active.display())));
    assert!(!existing.contains("        error_log "));
    assert!(!existing.contains(&old_php));
    assert!(existing.contains(&php_parameter(ID)));
    let migrated = existing.clone();
    configure(&mut existing, DOMAIN, ID);
    assert_eq!(existing, migrated);
}

#[test]
fn legacy_sibling_resets_the_shared_pools_log_destination() {
    let (root, _) = fixture();
    let mut legacy = config(&root, "alice", ID).replace(&format!("{}\n", php_parameter(ID)), "");
    assert!(set_pool_log_fallback(&mut legacy));
    assert!(legacy.contains(PHP_STDERR));
    assert!(!set_pool_log_fallback(&mut legacy));
    let safe_directive = &format!("{}\n{}", php_parameter(ID), FASTCGI);
    configure(&mut legacy, DOMAIN, ID);
    assert!(legacy.contains(safe_directive));
    assert!(!set_pool_log_fallback(&mut legacy));
}

#[test]
fn native_php_errors_and_only_the_sites_pool_diagnostics_reach_the_viewer() {
    let (root, ops) = fixture();
    let rendered = config(&root, "alice", ID);
    let site = storage::site_path(ID);
    let pool = storage::pool_path(1201);
    for path in [&site, &pool] {
        fs::create_dir_all(root.path().join(path.strip_prefix("/").unwrap())).unwrap();
    }
    let php_path = site.join("php.log");
    assert!(rendered.contains(&format!("error_log={}", php_path.display())));
    let php = root.path().join(php_path.strip_prefix("/").unwrap());
    fs::write(
        &php,
        concat!(
            "[20-Dec-2026 04:06:03 UTC] PHP Warning: after fastcgi_finish_request()\n",
            "[20-Dec-2026 04:06:04 UTC] PHP Fatal error: password=hidden\n",
            "unlabelled stack frame\n",
        ),
    )
    .unwrap();
    fs::set_permissions(php, Permissions::from_mode(0o620)).unwrap();

    let slow = pool.join("slow.log");
    assert!(storage::pool_directives(1201).contains(&format!("slowlog = {}", slow.display())));
    let slow = root.path().join(slow.strip_prefix("/").unwrap());
    fs::write(
        &slow,
        concat!(
            "\n[20-Dec-2026 04:06:01] [pool lp-alice-1201] pid 100\n",
            "script_filename = /home/alice/web/example.test/public_html/index.php\n",
            "[0xf00] opaque frame\n",
            "\n[20-Dec-2026 04:06:02] [pool lp-alice-1201] pid 100\n",
            "script_filename = /home/alice/web/example.test.other/public_html/index.php\n",
            "\n[20-Dec-2026 04:06:02] [pool lp-alice-1201] pid 100\n",
            "script_filename = /home/alice/web/example.test/../other.test/index.php\n",
            "\n[20-Dec-2026 04:06:02] [pool lp-bob-1202] pid 100\n",
            "script_filename = /home/alice/web/example.test/public_html/not-alice.php\n",
        ),
    )
    .unwrap();
    fs::set_permissions(slow, Permissions::from_mode(0o600)).unwrap();

    let input = SiteLogRead {
        user: "alice".into(),
        domain: DOMAIN.into(),
        source: SiteLogSource::Php,
        kib: 8,
        search: String::new(),
        level: None,
    };
    let master = root.path().join("var/log/php8.3-fpm.log");
    fs::write(master, concat!(
        "[20-Dec-2026 04:06:00] WARNING: [pool lp-alice-1201] server reached pm.max_children setting (5), consider raising it\n",
        "[20-Dec-2026 04:06:01] WARNING: [pool lp-bob-1202] child 100 exited with code 1\n",
        "[20-Dec-2026 04:06:01] WARNING: [pool lp-alice-1203] child 100 exited with code 1\n",
        "[20-Dec-2026 04:06:02] WARNING: [pool lp-alice-1201] child 100 said into stderr: private\n",
    )).unwrap();
    let result = read_tail(&ops.fs, ID, &input, Some(1201), Some("8.3")).unwrap();
    assert_eq!(
        result["entries"],
        json!([
            {"level": "error", "text": "[Log entry redacted]"},
            {"level": "warn", "text": "[20-Dec-2026 04:06:03 UTC] PHP Warning: after fastcgi_finish_request()"},
            {"level": "warn", "text": "[20-Dec-2026 04:06:01] PHP-FPM slow request: /home/alice/web/example.test/public_html/index.php"},
        {"level": "warn", "text": "[20-Dec-2026 04:06:00] PHP-FPM pool reached its 5-worker limit"}
        ])
    );
}
