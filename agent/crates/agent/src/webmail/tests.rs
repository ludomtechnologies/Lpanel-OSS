use std::{
    os::unix::process::ExitStatusExt,
    process::{ExitStatus, Output},
    sync::Arc,
};

use lpanel_proto::validate::webmail::Branding;

use super::*;
use crate::command::{
    RealRunner,
    test_support::{FakeRunner, HostedRunner, INITIAL_GENERATION},
};

const MAIL_HOST: &str = "mail.example.test";
const HOST: &str = "webmail.mail.example.test";
const NONCE: &str = "0123456789abcdef0123456789abcdef";
const IMAP_READY: &[u8] = b"* OK Ready\r\n* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\nlpanel OK done\r\n";

fn branding() -> Branding {
    Branding {
        name: "Example's Mail".into(),
        logo: None,
        color: "#123456".into(),
    }
}

#[test]
fn isolated_origin_serves_only_roundcube_entrypoint_and_assets() {
    let nginx = render::nginx(HOST, Path::new("/etc/cert"));
    assert_eq!(nginx.matches(&format!("server_name {HOST};")).count(), 2);
    assert!(nginx.contains("ssl_certificate /etc/cert/fullchain.pem;"));
    assert!(nginx.contains("default-src 'none'; script-src 'nonce-$request_id' 'strict-dynamic';"));
    assert!(!nginx.contains("'unsafe-eval'"));
    assert!(nginx.contains(
        "script-src-attr $lpanel_webmail_script_attr; style-src 'self' 'unsafe-inline';"
    ));
    assert!(
        nginx.contains("map $upstream_http_x_lpanel_webmail_controls $lpanel_webmail_script_attr")
    );
    assert!(nginx.contains("default \"'none'\";\n    1 \"'unsafe-inline'\";"));
    assert!(nginx.contains("img-src 'self' data: blob:;"));
    assert!(nginx.contains(
        "frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"
    ));
    assert!(!nginx.contains("https://assets.example.test"));
    assert!(nginx.contains("alias /etc/lpanel-webmail/brand-logo;"));
    assert!(nginx.contains("location = /index.php"));
    assert!(nginx.contains("SCRIPT_FILENAME /etc/lpanel-webmail/index.php;"));
    assert!(nginx.contains("location / { return 404; }"));
    assert!(nginx.contains("plugins/jqueryui/"));
    assert!(!nginx.contains("proxy_pass"));
    assert!(
        render::redirect(HOST).contains(
            "if ($uri ~ ^/webmail/?$) { return 302 https://webmail.mail.example.test/; }"
        )
    );
}

#[test]
fn roundcube_uses_local_verified_mail_and_dedicated_sqlite_and_worker() {
    let pool = render::pool();
    assert!(pool.contains("user = lpanel-webmail\ngroup = lpanel-webmail"));
    assert!(pool.contains("listen = /run/php/lp-lpanel-webmail.sock"));
    assert!(pool.contains("listen.mode = 0660"));
    assert!(pool.contains("session.cookie_secure] = on"));
    assert!(pool.contains("opcache.revalidate_freq] = 0"));
    assert!(pool.contains("sendmail_path] = /usr/bin/false"));
    assert!(!pool.contains("/home"));

    let render = |submission| {
        render::config(
            &branding(),
            MAIL_HOST,
            "fixture",
            submission,
            Some("https://webmail.mail.example.test/_lpanel/logo.png"),
        )
    };
    let receive_only = render(false);
    assert!(
        receive_only.contains("sqlite:////var/lib/lpanel-webmail/data/webmail.sqlite?mode=0600")
    );
    assert!(receive_only.contains("'ssl://127.0.0.1:993'"));
    assert!(receive_only.contains("'peer_name' => 'mail.example.test'"));
    assert!(receive_only.contains("'verify_peer' => true, 'verify_peer_name' => true"));
    assert!(receive_only.contains("$config['smtp_host'] = '';"));
    assert!(receive_only.contains("$config['lpanel_receive_only'] = true;"));
    assert!(receive_only.contains("'mail.bounce', 'mail.send', 'mail.sendmdn'"));
    assert!(receive_only.contains("'show_images', 'mdn_requests'"));
    assert!(receive_only.contains("$config['show_images'] = 0;"));
    assert!(receive_only.contains("$config['session_domain'] = '';"));
    assert!(receive_only.contains(r"$config['product_name'] = 'Example\'s Mail';"));
    assert!(receive_only.contains("'https://webmail.mail.example.test/_lpanel/logo.png'"));
    assert_eq!(
        decode_logo("R0lGODlh").unwrap(),
        (b"GIF89a".to_vec(), "gif")
    );
    assert!(decode_logo("PHNjcmlwdD4=").is_err());
    assert!(render::css(&branding().color).contains("background-color: #123456"));
    assert!(render(true).contains("$config['smtp_host'] = 'tls://127.0.0.1:587';"));
    assert!(render(true).contains("$config['lpanel_receive_only'] = false;"));
}

fn output(code: i32) -> Output {
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

#[tokio::test]
async fn webmail_certificate_requires_both_unexpired_leaf_and_matching_hostname() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let dir = Path::new("/etc/lpanel/ssl/system").join(HOST);
    fs::create_dir_all(root.path().join(dir.strip_prefix("/").unwrap())).unwrap();
    let ops = Operations::new(fs.clone(), Arc::new(RealRunner), Default::default());
    let key = rcgen::KeyPair::generate().unwrap();
    fs.write_atomic(
        dir.join("privkey.pem"),
        key.serialize_pem().as_bytes(),
        0o600,
        agent_owner(),
    )
    .unwrap();
    for (name, expired, future, expected) in [
        (HOST, false, false, true),
        (MAIL_HOST, false, false, false),
        (HOST, true, false, false),
        (HOST, false, true, false),
    ] {
        let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
        if expired {
            params.not_after = rcgen::date_time_ymd(2000, 1, 1);
        }
        if future {
            params.not_before = time::OffsetDateTime::now_utc() + time::Duration::days(1);
        }
        let cert = params.self_signed(&key).unwrap();
        fs.write_atomic(
            dir.join("fullchain.pem"),
            cert.pem().as_bytes(),
            0o644,
            agent_owner(),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        assert_eq!(
            valid_certificate(&ops, &dir, HOST, deadline).await,
            expected,
            "name={name}, expired={expired}, future={future}"
        );
    }
}

fn imap_reply(code: i32, reply: &[u8]) -> Output {
    Output {
        stdout: reply.to_vec(),
        ..output(code)
    }
}

#[tokio::test]
async fn imaps_probe_requires_verified_tls_and_a_complete_ready_greeting() {
    let runner = FakeRunner::new([
        Ok(imap_reply(1, IMAP_READY)),
        Ok(imap_reply(0, b"* BYE Unavailable\r\n* OK Ready\r\n")),
        Ok(imap_reply(0, b"* OK Ready")),
        Ok(imap_reply(0, b"* OK Ready\r\n")),
        Ok(imap_reply(
            0,
            b"* OK Ready\r\n* CAPABILITY IMAP4rev1\r\nlpanel NO denied\r\n",
        )),
        Ok(imap_reply(0, IMAP_READY)),
    ]);
    let deadline = Instant::now() + Duration::from_secs(10);
    for _ in 0..5 {
        assert!(matches!(
            verify_imaps(&runner, MAIL_HOST, deadline).await,
            Err(ConfigError::WebmailImapUnavailable)
        ));
    }
    verify_imaps(&runner, MAIL_HOST, deadline).await.unwrap();
    let calls = runner.calls();
    assert_eq!(calls[0].program, "/usr/bin/openssl");
    assert_eq!(
        calls[0].args,
        [
            "s_client",
            "-quiet",
            "-ignore_unexpected_eof",
            "-connect",
            "127.0.0.1:993",
            "-servername",
            MAIL_HOST,
            "-verify_hostname",
            MAIL_HOST,
            "-verify_return_error",
        ]
    );
    assert_eq!(
        calls[0].stdin_bytes(),
        Some(b"lpanel CAPABILITY\r\nlpanel-quit LOGOUT\r\n".as_slice())
    );
}

fn active() -> Output {
    Output {
        stdout: format!(
            "ActiveState=active\nJob=\nMainPID={}\nType=notify\nNotifyAccess=main\n",
            std::process::id()
        )
        .into_bytes(),
        ..output(0)
    }
}

fn sign_in(status: &str, nonce: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=UTF-8\r\n\
        Content-Security-Policy: default-src 'none'; script-src 'nonce-{NONCE}' 'strict-dynamic'; script-src-attr 'none'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'\r\n\r\n\
        <form id=\"login-form\"><input name=\"_user\"><input name=\"_pass\"></form>\
        <script nonce=\"{nonce}\" src=\"_lpanel/controls.js\"></script><script nonce=\"{nonce}\">/* init */</script>"
    )
}

#[test]
fn sign_in_probe_requires_successful_login_form_and_matching_strict_script_policy() {
    let page = sign_in("200 OK", NONCE);
    assert!(valid_sign_in(page.as_bytes()));
    for bad in [
        sign_in("503 Service Unavailable", NONCE),
        sign_in("302 Found", NONCE),
        sign_in("200 OK", INITIAL_GENERATION),
        page.replace("text/html", "text/plain"),
        page.replace("login-form", "error"),
        page.replace("Content-Security-Policy", "X-Other-Header"),
        page.replace("object-src 'none'", "object-src 'self'"),
        page.replace("script-src-attr 'none'", "script-src-attr 'unsafe-inline'"),
        page.replace("'strict-dynamic'", "'self' 'unsafe-eval'"),
        page.replace("_lpanel/controls.js", "unexpected.js"),
        format!("{page}{}", "x".repeat(MAX_CAPTURE_BYTES)),
    ] {
        assert!(!valid_sign_in(bad.as_bytes()));
    }
}

#[tokio::test]
async fn failed_sign_in_probe_rolls_back_first_publication() {
    assert_failed_publication_rolls_back("503 Service Unavailable", None).await;
}

#[tokio::test]
async fn failed_imaps_probe_rolls_back_first_publication() {
    assert_failed_publication_rolls_back("200 OK", Some(imap_reply(0, b"* BYE Unavailable\r\n")))
        .await;
}

async fn assert_failed_publication_rolls_back(status: &str, imaps: Option<Output>) {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let vhost = Path::new(VHOST);
    let redirect = Path::new(REDIRECT);
    let config = Path::new(CONFIG);
    for path in [vhost, redirect, config, Path::new(PUBLICATION)] {
        let parent = path.parent().unwrap().strip_prefix("/").unwrap();
        std::fs::create_dir_all(root.path().join(parent)).unwrap();
    }
    let page = Output {
        stdout: sign_in(status, NONCE).into_bytes(),
        ..output(0)
    };
    let rejected_imaps = imaps.is_some();
    let runner = HostedRunner::new(
        root.path(),
        [
            output(0),
            output(0),
            output(0),
            active(),
            output(0),
            active(),
            page,
        ]
        .into_iter()
        .chain(imaps)
        .chain([output(0), active(), output(0), active()]),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let recovery = Default::default();
    let guard = ConfigGuard::acquire(&fs, &runner, deadline, &recovery)
        .await
        .unwrap();
    let mut txn = ConfigTxn::new(fs.clone());
    txn.require_active_nginx();
    for (path, contents) in [
        (vhost, render::nginx(HOST, Path::new("/cert"))),
        (redirect, render::redirect(HOST)),
    ] {
        txn.stage(path, contents, 0o644, agent_owner()).unwrap();
    }
    txn.stage(
        config,
        render::config(&branding(), MAIL_HOST, "fixture", false, None),
        0o640,
        agent_owner(),
    )
    .unwrap();
    site::test_nginx(&mut txn);
    txn.reload_for(site::nginx_command("reload"), [vhost, redirect])
        .unwrap();
    txn.require_webmail_readiness(HOST.into());

    stage_publication(&mut txn, NONCE, HOST);
    let error = txn
        .apply_locked(&guard, &runner, deadline, &recovery)
        .await
        .unwrap_err();
    if rejected_imaps {
        assert!(
            matches!(error, ConfigError::WebmailImapUnavailable),
            "{error:?}"
        );
    } else {
        assert!(
            matches!(error, ConfigError::WebmailSignInUnavailable),
            "{error:?}"
        );
    }
    let generations = runner.services.served_generations();
    assert_ne!(generations.first().unwrap(), INITIAL_GENERATION);
    assert_eq!(generations.last().unwrap(), INITIAL_GENERATION);
    assert!(!fs.path_exists(vhost).unwrap());
    assert!(!fs.path_exists(redirect).unwrap());
    assert!(!fs.path_exists(config).unwrap());
    assert!(publication(&fs).unwrap().is_none());
    let calls = runner.calls();
    assert_eq!(calls[6].program, "/usr/bin/curl");
    assert!(
        !calls[6]
            .args
            .iter()
            .any(|arg| arg == "--insecure" || arg == "-k")
    );
    assert_eq!(
        calls[6].args.last().unwrap(),
        &format!("https://{HOST}/").as_str()
    );
    assert!(
        calls[6]
            .args
            .contains(&format!("{HOST}:443:127.0.0.1").into())
    );
    if rejected_imaps {
        assert_eq!(calls[7].program, "/usr/bin/openssl");
    }
}

fn stage_publication(txn: &mut ConfigTxn, generation: &str, host: &str) {
    let state = Publication {
        generation: generation.into(),
        host: Some(host.into()),
    };
    txn.stage(
        PUBLICATION,
        serde_json::to_vec(&state).unwrap(),
        0o600,
        agent_owner(),
    )
    .unwrap();
}

#[tokio::test]
async fn branding_refresh_uses_readiness_without_reloading_nginx_or_php() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let vhost = Path::new(VHOST);
    let config = Path::new(CONFIG);
    let pool = pool_path(USER, "8.2");
    for path in [vhost, config, pool.as_path(), Path::new(PUBLICATION)] {
        let parent = path.parent().unwrap().strip_prefix("/").unwrap();
        std::fs::create_dir_all(root.path().join(parent)).unwrap();
    }
    fs.write_atomic(&pool, render::pool().as_bytes(), 0o644, agent_owner())
        .unwrap();
    let nginx = render::nginx(HOST, Path::new("/cert")).into_bytes();
    fs.write_atomic(vhost, &nginx, 0o644, agent_owner())
        .unwrap();
    let ready = Output {
        stdout: sign_in("200 OK", NONCE).into_bytes(),
        ..output(0)
    };
    let runner = FakeRunner::new([Ok(ready), Ok(imap_reply(0, IMAP_READY)), Ok(output(60))]);
    let deadline = Instant::now() + Duration::from_secs(10);
    let recovery = Default::default();
    let guard = ConfigGuard::acquire(&fs, &runner, deadline, &recovery)
        .await
        .unwrap();
    let mut txn = ConfigTxn::new(fs.clone());
    stage_pool(&fs, &mut txn, "8.2", &pool).unwrap();
    assert!(!stage_changed(&fs, &mut txn, vhost, nginx, 0o644, agent_owner()).unwrap());
    assert!(txn.is_empty());
    let candidate = render::config(&branding(), MAIL_HOST, "fixture", false, None);
    assert!(
        stage_changed(
            &fs,
            &mut txn,
            config,
            candidate.clone().into_bytes(),
            0o640,
            agent_owner()
        )
        .unwrap()
    );
    stage_publication(&mut txn, NONCE, HOST);
    txn.require_webmail_readiness(HOST.into());
    txn.apply_locked(&guard, &runner, deadline, &recovery)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(fs.system_path(CONFIG)).unwrap(),
        candidate
    );
    assert_eq!(publication(&fs).unwrap().unwrap().generation, NONCE);

    let mut txn = ConfigTxn::new(fs.clone());
    assert!(
        !stage_changed(
            &fs,
            &mut txn,
            config,
            candidate.into_bytes(),
            0o640,
            agent_owner()
        )
        .unwrap()
    );
    assert!(txn.is_empty());
    txn.stage(config, b"new brand", 0o640, agent_owner())
        .unwrap();
    stage_publication(&mut txn, INITIAL_GENERATION, HOST);
    txn.require_webmail_readiness(HOST.into());
    assert!(matches!(
        txn.apply_locked(&guard, &runner, deadline, &recovery).await,
        Err(ConfigError::WebmailHttpsUnavailable)
    ));
    assert_eq!(publication(&fs).unwrap().unwrap().generation, NONCE);
    assert_eq!(
        runner
            .calls()
            .iter()
            .map(|call| call.program.to_str().unwrap())
            .collect::<Vec<_>>(),
        ["/usr/bin/curl", "/usr/bin/openssl", "/usr/bin/curl"]
    );
}

#[tokio::test]
async fn pool_change_reloads_active_php_fpm() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let pool = pool_path(USER, "8.2");
    fs::create_dir_all(fs.system_path("/etc/php/8.2/fpm/pool.d")).unwrap();
    fs.write_atomic(&pool, b"old pool", 0o644, agent_owner())
        .unwrap();
    let runner = HostedRunner::new(
        root.path(),
        [
            output(0),
            output(0),
            active(),
            output(0),
            active(),
            active(),
        ],
    );
    fs::write(
        root.path()
            .join(format!("proc/{}/maps", std::process::id())),
        "master address space",
    )
    .unwrap();
    fs::create_dir_all(fs.system_path("/run/php")).unwrap();
    let _socket =
        std::os::unix::net::UnixListener::bind(fs.system_path("/run/php/lp-lpanel-webmail.sock"))
            .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let recovery = Default::default();
    let guard = ConfigGuard::acquire(&fs, &runner, deadline, &recovery)
        .await
        .unwrap();
    let mut txn = ConfigTxn::new(fs.clone());
    stage_pool(&fs, &mut txn, "8.2", &pool).unwrap();
    txn.apply_locked(&guard, &runner, deadline, &recovery)
        .await
        .unwrap();
    let operations: Vec<_> = runner
        .calls()
        .into_iter()
        .filter(|call| call.program == "/usr/bin/systemctl")
        .map(|call| call.args[0].clone())
        .collect();
    assert!(operations.contains(&"reload".into()));
    assert!(!operations.contains(&"restart".into()));
}

#[tokio::test]
async fn failed_nginx_validation_restores_webmail_vhost_redirect_and_pool() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let pool = pool_path(USER, "8.2");
    let configs = [
        (Path::new(VHOST), render::nginx(HOST, Path::new("/cert"))),
        (Path::new(REDIRECT), render::redirect(HOST)),
        (pool.as_path(), render::pool()),
    ];
    for (path, contents) in &configs {
        let parent = path.parent().unwrap().strip_prefix("/").unwrap();
        std::fs::create_dir_all(root.path().join(parent)).unwrap();
        fs.write_atomic(path, contents.as_bytes(), 0o644, agent_owner())
            .unwrap();
    }
    std::fs::write(
        fs.system_path("/etc/os-release"),
        "ID=debian\nVERSION_CODENAME=bookworm\n",
    )
    .unwrap();
    std::fs::create_dir_all(fs.system_path("/usr/sbin")).unwrap();
    std::fs::write(fs.system_path("/usr/sbin/php-fpm8.2"), []).unwrap();
    let runner = Arc::new(HostedRunner::new(root.path(), [0, 0, 1, 0, 0].map(output)));
    let ops = Operations::new(fs.clone(), runner.clone(), Default::default());
    let deadline = Instant::now() + Duration::from_secs(10);
    let guard = ConfigGuard::acquire(&fs, runner.as_ref(), deadline, &ops.recovery)
        .await
        .unwrap();
    let error = apply(
        &ops,
        &guard,
        Request {
            generation: NONCE.into(),
            change: Change::Disable {},
        },
        deadline,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    let calls = runner.calls();
    assert_eq!(calls[0].args, ["-t", "-q"]);
    assert_eq!(calls[1].program, "/usr/sbin/php-fpm8.2");
    assert_eq!(calls[2].program, "/usr/sbin/nginx");
    assert_eq!(calls.len(), 5);
    for (path, contents) in configs {
        let mut restored = String::new();
        fs.open_trusted_file(path, 0o022)
            .unwrap()
            .read_to_string(&mut restored)
            .unwrap();
        assert_eq!(restored, contents);
    }
}

#[tokio::test]
async fn disable_withdraws_the_committed_host() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    for (path, contents) in [
        (VHOST, render::nginx(HOST, Path::new("/cert"))),
        (REDIRECT, render::redirect(HOST)),
        (
            "/etc/os-release",
            "ID=debian\nVERSION_CODENAME=bookworm\n".into(),
        ),
        (
            PUBLICATION,
            serde_json::to_string(&Publication {
                generation: NONCE.into(),
                host: Some(HOST.into()),
            })
            .unwrap(),
        ),
    ] {
        let parent = fs.system_path(path).parent().unwrap().to_owned();
        fs::create_dir_all(parent).unwrap();
        fs.write_atomic(path, contents.as_bytes(), 0o600, agent_owner())
            .unwrap();
    }
    let runner = Arc::new(HostedRunner::new(
        root.path(),
        [
            output(0),
            output(0),
            output(0),
            active(),
            output(0),
            active(),
        ],
    ));
    let ops = Operations::new(fs.clone(), runner.clone(), Default::default());
    let deadline = Instant::now() + Duration::from_secs(10);
    let guard = ConfigGuard::acquire(&fs, runner.as_ref(), deadline, &ops.recovery)
        .await
        .unwrap();
    apply(
        &ops,
        &guard,
        Request {
            generation: INITIAL_GENERATION.into(),
            change: Change::Disable {},
        },
        deadline,
    )
    .await
    .unwrap();
    let state = publication(&fs).unwrap().unwrap();
    assert_eq!(state.generation, INITIAL_GENERATION);
    assert_eq!(state.host, None);
    assert!(!fs.path_exists(Path::new(VHOST)).unwrap());
    assert!(!fs.path_exists(Path::new(REDIRECT)).unwrap());
    drop(guard);
    let status = status(&ops, &Map::new(), deadline).await.unwrap();
    assert_eq!(status["host"], Value::Null);
    assert_eq!(status["enabled"], false);
    assert_eq!(status["generation"], INITIAL_GENERATION);
}
