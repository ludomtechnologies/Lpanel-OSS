use std::{
    fs,
    os::unix::{
        fs::{PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    path::Path,
    process::ExitStatus,
    sync::Mutex,
    time::Duration,
};

use nix::fcntl::{Flock, FlockArg};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::oneshot,
    time::advance,
};

use super::*;
use crate::{
    command::test_support::{FakeRunner, HostedRunner},
    config_txn::{ConfigError, ConfigTxn, recover},
    dispatch_with_context, serve_connection_with_context,
};

const UNIT_RUNNING: &str = "LoadState=loaded\nActiveState=active\nSubState=running\nJob=\n";
const UNIT_STOPPED: &str = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nJob=\n";
const PHP_STOP_POLICY: &str =
    "TimeoutStopUSec=10s\nKillMode=control-group\nSendSIGKILL=yes\nFinalKillSignal=9\n";
const CLAMAV_SOCKET_LISTENING: &str =
    "LoadState=loaded\nActiveState=active\nSubState=listening\nJob=\n";
const UNIT_MISSING: &str = "LoadState=not-found\nActiveState=inactive\nSubState=dead\nJob=\n";
const TEST_PROGRESS_TIMEOUT: Duration = Duration::from_secs(30);

fn output(code: i32, stdout: &str) -> io::Result<Output> {
    Ok(Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    })
}

fn operations(root: &tempfile::TempDir, runner: Arc<FakeRunner>) -> Operations {
    Operations::new(
        FsRoot::new(root.path()).unwrap(),
        runner,
        RecoveryHealth::default(),
    )
}

async fn request(ops: &Operations, op: &str, params: Value) -> Value {
    request_with_timeout(ops, op, params, TEST_PROGRESS_TIMEOUT).await
}

async fn request_with_timeout(
    ops: &Operations,
    op: &str,
    params: Value,
    timeout: Duration,
) -> Value {
    let request = serde_json::to_vec(&json!({"id": "test", "op": op, "params": params})).unwrap();
    let deadline = Instant::now() + timeout;
    serde_json::to_value(dispatch_with_context(&request, deadline, ops).await).unwrap()
}

async fn wait_for_service(ops: &Operations, service: &str, id: i64) -> Value {
    tokio::time::timeout(TEST_PROGRESS_TIMEOUT, async {
        loop {
            let response = request(
                ops,
                "service.operation",
                json!({"service": service, "operation_id": id}),
            )
            .await;
            assert_eq!(response["ok"], true, "{response}");
            let result = &response["result"];
            if result["status"] != "running" {
                return result.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap()
}

async fn control(ops: &Operations, op: &str, mut params: Value) -> Value {
    params["operation_id"] = json!(1);
    let response = request(ops, op, params.clone()).await;
    if response["ok"] == false {
        return response;
    }
    assert_eq!(
        response["result"],
        json!({"operation_id": 1, "status": "running"})
    );
    wait_for_service(ops, params["service"].as_str().unwrap(), 1).await
}

fn write(root: &tempfile::TempDir, path: &str, contents: &str) {
    let path = root.path().join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

#[tokio::test]
async fn postfix_status_detects_an_outage_behind_the_legacy_wrapper() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, "LoadState=loaded\nActiveState=failed\nSubState=failed\n"),
        output(0, UNIT_STOPPED),
        output(1, UNIT_MISSING),
        output(0, UNIT_RUNNING),
    ]));
    let ops = operations(&root, runner.clone());
    for expected in ["failed", "inactive", "active"] {
        let response = request(&ops, "service.status", json!({"service": "postfix"})).await;
        assert_eq!(
            response["result"],
            json!({"service": "postfix", "status": expected})
        );
    }
    let calls = runner.calls();
    assert_eq!(
        calls
            .iter()
            .map(|call| call.args.last().unwrap().as_os_str())
            .collect::<Vec<_>>(),
        [
            "postfix@-.service",
            "postfix@-.service",
            "postfix@-.service",
            "postfix.service"
        ]
    );
}

#[tokio::test]
async fn system_health_reports_an_enabled_mail_admission_socket_that_stops_answering() {
    use tokio::{io::AsyncReadExt, net::UnixListener};

    // Keep the generation-specific Unix socket within the pathname limit.
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let ops = operations(&root, Arc::new(FakeRunner::new([])));
    let read_health =
        || async { request(&ops, "system.info", json!({})).await["result"]["health"].clone() };
    assert_eq!(read_health().await["status"], "ok");
    let generation = "a".repeat(64);
    write(
        &root,
        "etc/postfix/main.cf",
        &format!(
            "# BEGIN LPANEL MAIL HOSTING\n\
             virtual_mailbox_domains = proxy:texthash:/etc/postfix/lpanel-domains\n\
             virtual_mailbox_maps = proxy:texthash:/etc/postfix/lpanel-mailboxes\n\
             virtual_alias_maps = proxy:texthash:/etc/postfix/lpanel-aliases\n\
             lpanel_mail_delivery_routes = proxy:texthash:/etc/postfix/lpanel-transports\n\
             lpanel_mail_admission = /etc/postfix/lpanel-admission.{generation}\n\
             # END LPANEL MAIL HOSTING\n"
        ),
    );
    let spool = root.path().join("var/spool/postfix/private");
    fs::create_dir_all(&spool).unwrap();
    let listener = UnixListener::bind(spool.join(mail::admission_service(&generation))).unwrap();
    let responder = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 17];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[..9], b"\0\0\0\x0dO\0\0\0\x06");
        stream.write_all(&request).await.unwrap();
    });
    assert_eq!(read_health().await["status"], "ok");
    responder.await.unwrap();
    let health = read_health().await;
    assert_eq!(health["status"], "degraded");
    assert_eq!(
        health["recovery_errors"],
        json!([{
            "service": "Mail admission",
            "message": "Mail admission is enabled but its Postfix socket is not answering. Mail may be deferred.",
        }])
    );
}

#[tokio::test]
async fn postfix_start_and_restart_require_a_running_default_instance() {
    for (verb, state, substate, success) in [
        ("start", "failed", "failed", false),
        ("start", "inactive", "dead", false),
        ("start", "active", "exited", false),
        ("restart", "failed", "failed", false),
        ("start", "active", "running", true),
        ("restart", "active", "running", true),
    ] {
        let root = tempfile::tempdir().unwrap();
        let runner = Arc::new(FakeRunner::new([
            output(0, ""),
            output(
                0,
                "LoadState=loaded\nType=oneshot\nActiveState=active\nSubState=exited\nJob=\n",
            ),
            output(
                0,
                &format!(
                    "LoadState=loaded\nType=forking\nActiveState={state}\nSubState={substate}\nJob=\n"
                ),
            ),
        ]));
        let ops = operations(&root, runner.clone());
        let reply = control(
            &ops,
            &format!("service.{verb}"),
            json!({"service":"postfix"}),
        )
        .await;
        assert_eq!(reply["status"] == "succeeded", success, "{reply}");
        if !success {
            assert_eq!(reply["error"]["code"], "command_failed");
        }
        let calls = runner.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(
            calls[0].args,
            [
                "--no-block",
                "--job-mode=fail",
                verb,
                "--",
                "postfix.service"
            ]
        );
        assert_eq!(calls[1].args.last().unwrap(), "postfix.service");
        assert_eq!(calls[2].args.last().unwrap(), "postfix@-.service");
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn postfix_stop_waits_for_the_wrapper_instance_to_stop() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, ""),
        output(
            0,
            "LoadState=loaded\nType=oneshot\nActiveState=inactive\nSubState=dead\nJob=\n",
        ),
        output(
            0,
            "LoadState=loaded\nType=forking\nActiveState=active\nSubState=running\nJob=42\n",
        ),
        output(
            0,
            "LoadState=loaded\nType=forking\nActiveState=inactive\nSubState=dead\nJob=\n",
        ),
    ]));
    let ops = operations(&root, runner.clone());
    let reply = control(&ops, "service.stop", json!({"service":"postfix"})).await;
    assert_eq!(reply["status"], "succeeded");
    let calls = runner.calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(
        calls[0].args,
        [
            "--no-block",
            "--job-mode=fail",
            "stop",
            "--",
            "postfix.service"
        ]
    );
    assert_eq!(calls[1].args.last().unwrap(), "postfix.service");
    assert!(
        calls[2..]
            .iter()
            .all(|call| call.args.last().unwrap() == "postfix@-.service")
    );
}

#[tokio::test]
async fn direct_postfix_service_uses_its_own_daemon_state() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, ""),
        output(
            0,
            "LoadState=loaded\nType=forking\nActiveState=active\nSubState=running\nJob=\n",
        ),
        output(0, ""),
        output(
            0,
            "LoadState=loaded\nType=forking\nActiveState=active\nSubState=running\nJob=\n",
        ),
    ]));
    let ops = operations(&root, runner.clone());
    let start = control(&ops, "service.start", json!({"service":"postfix"})).await;
    assert_eq!(start["status"], "succeeded", "{start}");
    let stop = control(&ops, "service.stop", json!({"service":"postfix"})).await;
    assert_eq!(stop["error"]["code"], "command_failed", "{stop}");
    assert!(
        runner
            .calls()
            .iter()
            .all(|call| call.args.last().unwrap() == "postfix.service")
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn unverified_postfix_operation_fails_without_creating_a_config_guard() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, ""),
        output(
            0,
            "LoadState=loaded\nType=oneshot\nActiveState=active\nSubState=exited\nJob=\n",
        ),
        output(1, ""),
    ]));
    let ops = operations(&root, runner);
    let reply = control(&ops, "service.start", json!({"service":"postfix"})).await;
    assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn managed_service_controls_require_allowed_units_and_confirm_critical_actions() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, ""),
        output(0, UNIT_RUNNING),
        output(0, ""),
        output(0, UNIT_STOPPED),
    ]));
    let ops = operations(&root, runner.clone());
    for op in ["service.start", "service.stop", "service.restart"] {
        for params in [
            json!({"service": "nginx"}),
            json!({"service": "mariadb", "confirmed": false}),
            json!({"service": "nginx", "confirmed": "true"}),
            json!({"service": "nginx", "confirmed": true, "flags": ["--all"]}),
            json!({"service": "nginx.service", "confirmed": true}),
            json!({"service": "php8.4-fpm", "confirmed": true}),
            json!({"service": "postfix@-", "confirmed": true}),
            json!({"service": "lpanel-agent", "confirmed": true}),
        ] {
            let reply = if op == "service.status" {
                request(&ops, op, params).await
            } else {
                control(&ops, op, params).await
            };
            assert_eq!(reply["error"]["code"], "validation", "{reply}");
        }
    }
    assert!(runner.calls().is_empty());
    let reply = control(&ops, "service.start", json!({"service": "dovecot"})).await;
    assert_eq!(reply["status"], "succeeded");
    let reply = control(
        &ops,
        "service.stop",
        json!({"service": "nginx", "confirmed": true}),
    )
    .await;
    assert_eq!(reply["status"], "succeeded");
    let calls = runner.calls();
    assert_eq!(
        calls[0].args,
        [
            "--no-block",
            "--job-mode=fail",
            "start",
            "--",
            "dovecot.service"
        ]
    );
    assert_eq!(
        calls[2].args,
        [
            "--no-block",
            "--job-mode=fail",
            "stop",
            "--",
            "nginx.service"
        ]
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn service_start_and_restart_fail_when_systemd_skips_the_start() {
    for action in ["start", "restart"] {
        let root = tempfile::tempdir().unwrap();
        let runner = Arc::new(FakeRunner::new([output(0, ""), output(0, UNIT_STOPPED)]));
        let ops = operations(&root, runner.clone());
        let reply = control(
            &ops,
            &format!("service.{action}"),
            json!({"service":"clamav-daemon"}),
        )
        .await;
        assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
        assert!(
            reply["error"]["message"]
                .as_str()
                .unwrap()
                .contains("requested state")
        );
        let calls = runner.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0].args,
            ["--no-block", "--job-mode=fail", action, "--", CLAMAV_UNIT]
        );
        assert_eq!(calls[1].args[0], "show");
        assert_eq!(calls[1].args.last().unwrap(), CLAMAV_UNIT);
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn clamav_stop_controls_and_verifies_the_packaged_socket() {
    for (socket_installed, socket_after, success) in [
        (true, UNIT_STOPPED, true),
        (true, CLAMAV_SOCKET_LISTENING, false),
        (false, UNIT_MISSING, true),
    ] {
        let root = tempfile::tempdir().unwrap();
        let socket_before = if socket_installed {
            output(0, "LoadState=loaded\n")
        } else {
            output(1, "LoadState=not-found\n")
        };
        let runner = Arc::new(FakeRunner::new([
            socket_before,
            output(0, ""),
            output(0, UNIT_STOPPED),
            output(i32::from(socket_after == UNIT_MISSING), socket_after),
        ]));
        let ops = operations(&root, runner.clone());
        let reply = control(&ops, "service.stop", json!({"service":"clamav-daemon"})).await;
        assert_eq!(reply["status"] == "succeeded", success, "{reply}");
        if !success {
            assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
            assert!(
                reply["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("activation socket")
            );
        }
        let calls = runner.calls();
        assert_eq!(calls.len(), 4);
        assert_eq!(
            calls[0].args,
            ["show", "--property=LoadState", "--", CLAMAV_SOCKET]
        );
        let expected_stop = if socket_installed {
            vec![
                "--no-block",
                "--job-mode=fail",
                "stop",
                "--",
                CLAMAV_SOCKET,
                CLAMAV_UNIT,
            ]
        } else {
            vec!["--no-block", "--job-mode=fail", "stop", "--", CLAMAV_UNIT]
        };
        assert_eq!(calls[1].args, expected_stop);
        assert_eq!(calls[2].args.last().unwrap(), CLAMAV_UNIT);
        assert_eq!(calls[3].args.last().unwrap(), CLAMAV_SOCKET);
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn clamav_stop_refuses_when_socket_presence_is_unknown() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([output(1, "")]));
    let ops = operations(&root, runner.clone());
    let reply = control(&ops, "service.stop", json!({"service":"clamav-daemon"})).await;
    assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].args,
        ["show", "--property=LoadState", "--", CLAMAV_SOCKET]
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn service_list_identifies_critical_units_and_omits_missing_optional_units() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("etc/php/8.4/fpm")).unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, "LoadState=loaded\nActiveState=active\n"),
        output(0, "LoadState=loaded\nActiveState=inactive\n"),
        output(1, UNIT_MISSING), // Postfix instance
        output(1, UNIT_MISSING), // Postfix wrapper
        output(0, "LoadState=loaded\nActiveState=active\n"), // Dovecot
        output(1, "LoadState=not-found\n"), // PowerDNS
        output(1, "LoadState=not-found\n"), // ClamAV
        output(1, ""),           // Installed PHP-FPM, status probe failed
    ]));
    let ops = operations(&root, runner);
    let reply = request(&ops, "service.list", json!({})).await;
    assert_eq!(
        reply["result"]["services"],
        json!([
            {"service": "nginx", "status": "active", "critical": true},
            {"service": "mariadb", "status": "inactive", "critical": true},
            {"service": "dovecot", "status": "active", "critical": false},
            {"service": "php8.4-fpm", "status": null, "critical": true},
        ])
    );
}

#[tokio::test]
async fn php_service_controls_verify_the_shared_and_dedicated_masters() {
    let root = tempfile::tempdir().unwrap();
    write(&root, "etc/php/8.4/fpm/lpanel-pool-alice.conf", "");
    write(&root, "etc/php/8.4/fpm/lpanel-pool-bobby.conf", "");
    write(&root, "etc/php/8.4/fpm/lpanel-pool-carol.off", "");
    let runner = Arc::new(FakeRunner::new([
        output(0, UNIT_RUNNING),
        output(0, UNIT_STOPPED),
        output(0, UNIT_RUNNING),
        output(0, PHP_STOP_POLICY),
        output(0, ""),
        output(0, UNIT_STOPPED),
        output(0, UNIT_STOPPED),
        output(0, UNIT_STOPPED),
        output(0, ""),
        output(0, UNIT_RUNNING),
        output(0, UNIT_RUNNING),
        output(0, UNIT_STOPPED),
    ]));
    let ops = operations(&root, runner.clone());
    let result = request(&ops, "service.status", json!({"service": "php8.4-fpm"})).await;
    assert_eq!(result["result"]["status"], "failed", "{result}");
    let result = control(
        &ops,
        "service.stop",
        json!({"service":"php8.4-fpm", "confirmed": true}),
    )
    .await;
    assert_eq!(result["status"], "succeeded", "{result}");
    let marker = site::account_php::stop_marker("8.4");
    assert!(ops.fs.path_exists(&marker).unwrap());
    let result = control(
        &ops,
        "service.start",
        json!({"service":"php8.4-fpm", "confirmed": true}),
    )
    .await;
    assert_eq!(result["status"], "failed", "{result}");
    assert!(
        result["error"]["message"]
            .as_str()
            .unwrap()
            .contains("lpanel-php-fpm@bobby-8.4.service")
    );
    assert!(!ops.fs.path_exists(&marker).unwrap());
    let calls = runner.calls();
    for index in [4, 8] {
        assert!(
            calls[index].args.ends_with(
                &[
                    "php8.4-fpm.service",
                    "lpanel-php-fpm@alice-8.4.service",
                    "lpanel-php-fpm@bobby-8.4.service",
                ]
                .map(Into::into)
            )
        );
    }
}

#[tokio::test]
async fn php_stop_and_restart_refuse_an_unmanaged_stop_policy_without_writing_config() {
    const DROP_IN: &str = "etc/systemd/system/php8.4-fpm.service.d/50-lpanel.conf";
    const OLD_POLICY: &str = "[Service]\nTimeoutStopSec=90s\n";
    for action in ["stop", "restart"] {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("etc/php/8.4/fpm")).unwrap();
        write(&root, DROP_IN, OLD_POLICY);
        let runner = Arc::new(FakeRunner::new([output(0, "TimeoutStopUSec=90s\n")]));
        let ops = operations(&root, runner.clone());
        let reply = control(
            &ops,
            &format!("service.{action}"),
            json!({"service":"php8.4-fpm", "confirmed":true}),
        )
        .await;
        assert_eq!(reply["error"]["code"], "conflict", "{reply}");
        assert_eq!(
            fs::read_to_string(root.path().join(DROP_IN)).unwrap(),
            OLD_POLICY
        );
        let calls = runner.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].args[0], "show");
        assert_eq!(calls[0].args.last().unwrap(), "php8.4-fpm.service");
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn php_stop_uses_the_verified_policy_without_writing_a_drop_in() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("etc/php/8.4/fpm")).unwrap();
    fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, PHP_STOP_POLICY),
        output(0, ""),
        output(0, UNIT_STOPPED),
    ]));
    let ops = operations(&root, runner.clone());
    let reply = control(
        &ops,
        "service.stop",
        json!({"service":"php8.4-fpm", "confirmed":true}),
    )
    .await;
    assert_eq!(reply["status"], "succeeded", "{reply}");
    let calls = runner.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].args[0], "show");
    assert_eq!(
        calls[1].args,
        [
            "--no-block",
            "--job-mode=fail",
            "stop",
            "--",
            "php8.4-fpm.service"
        ]
    );
    assert_eq!(calls[2].args[0], "show");
    assert!(
        !root
            .path()
            .join("etc/systemd/system/php8.4-fpm.service.d")
            .exists()
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn license_store_token_persists_refusals_and_only_clears_them_after_renewal() {
    let root = tempfile::tempdir().unwrap();
    let token_path = root.path().join("etc/lpanel/license.token");
    let refusal_path = root.path().join("etc/lpanel/license-status.json");
    write(&root, "etc/lpanel/license.token", "previous\n");
    write(
        &root,
        "etc/lpanel/license-status.json.next",
        &" ".repeat(4096),
    );
    fs::set_permissions(
        root.path().join("etc/lpanel/license-status.json.next"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    let renewed = format!("e30.e30.{}", "A".repeat(86));
    let oversized = format!("{}.e30.{}", "A".repeat(16384), "A".repeat(86));
    let runner = Arc::new(FakeRunner::new([
        output(0, r#"{"outcome":"refused","code":"suspended"}"#),
        output(0, r#"{"outcome":"unavailable"}"#),
        output(0, r#"{"outcome":"renewed","token":"bad.format"}"#),
        output(
            0,
            &json!({"outcome":"renewed", "token": oversized}).to_string(),
        ),
        output(
            0,
            &json!({"outcome":"renewed", "token": renewed}).to_string(),
        ),
    ]));
    let ops = operations(&root, runner.clone());
    ops.fs
        .private_directory(Path::new("/var/lib/lpanel/backups"))
        .unwrap();
    let op = "license.store_token";
    let stats = json!({"stats":{"accounts":2,"sites":3,"apps":0,"servers":0}});
    for params in [
        json!({"token": renewed, "path": "/tmp/anything"}),
        json!({"stats":{"accounts":-1,"sites":3,"apps":0,"servers":0}}),
    ] {
        assert_eq!(
            request(&ops, op, params).await["error"]["code"],
            "validation"
        );
    }
    assert!(runner.calls().is_empty());
    assert_eq!(
        request(&ops, op, stats.clone()).await["result"]["outcome"],
        "refused"
    );
    let refused = serde_json::from_slice::<Value>(&fs::read(&refusal_path).unwrap()).unwrap();
    assert_eq!(refused["state"], "restricted");
    assert_eq!(refused["code"], "suspended");
    assert!(refused["checked_at"].as_u64().unwrap() > 0);
    assert_eq!(
        fs::metadata(&refusal_path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(
        request(&ops, op, stats.clone()).await["result"]["outcome"],
        "unavailable"
    );
    for _ in 0..2 {
        assert_eq!(
            request(&ops, op, stats.clone()).await["error"]["code"],
            "validation"
        );
    }
    assert!(refusal_path.exists());
    assert_eq!(fs::read_to_string(&token_path).unwrap(), "previous\n");
    assert_eq!(
        request(&ops, op, stats.clone()).await["result"]["outcome"],
        "renewed"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(refusal_path).unwrap()).unwrap(),
        json!({"state":"active"})
    );
    assert_eq!(
        fs::read_to_string(&token_path).unwrap(),
        format!("{renewed}\n")
    );
    assert_eq!(
        fs::metadata(&token_path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    for call in runner.calls() {
        assert_eq!(call.program, "/opt/lpanel/current/venv/bin/python");
        assert_eq!(
            call.args,
            [
                "-I",
                "-m",
                "lpanel.license.portal",
                &stats["stats"].to_string()
            ]
        );
    }
}

#[tokio::test]
async fn failed_refusal_write_quarantines_the_token_until_renewal() {
    let root = tempfile::tempdir().unwrap();
    let token = root.path().join("etc/lpanel/license.token");
    let quarantine = root.path().join("etc/lpanel/license.token.refused");
    write(&root, "etc/lpanel/license.token", "previous\n");
    write(&root, "etc/lpanel/license.token.refused", "");
    write(
        &root,
        "etc/lpanel/license-status.json",
        r#"{"state":"active"}"#,
    );
    // A damaged reserved stage makes the overwrite fail before publication.
    write(&root, "etc/lpanel/license-status.json.next", "damaged");
    let renewed = format!("e30.e30.{}", "A".repeat(86));
    let runner = Arc::new(FakeRunner::new([
        output(0, r#"{"outcome":"refused","code":"suspended"}"#),
        output(
            0,
            &json!({"outcome":"renewed", "token": renewed}).to_string(),
        ),
    ]));
    let ops = operations(&root, runner);
    ops.fs
        .private_directory(Path::new("/var/lib/lpanel/backups"))
        .unwrap();
    let params = json!({"stats":{"accounts":0,"sites":0,"apps":0,"servers":0}});
    assert_eq!(
        request(&ops, "license.store_token", params.clone()).await["result"]["outcome"],
        "restricted"
    );
    assert!(!token.exists());
    assert_eq!(fs::read_to_string(&quarantine).unwrap(), "previous\n");
    assert_eq!(
        request(&ops, "license.store_token", params).await["result"]["outcome"],
        "renewed"
    );
    assert_eq!(fs::read_to_string(token).unwrap(), format!("{renewed}\n"));
}

#[tokio::test]
async fn repeat_expiry_and_offline_checks_keep_the_first_refusal() {
    let root = tempfile::tempdir().unwrap();
    let refusal = r#"{"state":"restricted","code":"expired","checked_at":100}"#;
    write(&root, "etc/lpanel/license-status.json", refusal);
    let runner = Arc::new(FakeRunner::new([
        output(0, r#"{"outcome":"refused","code":"expired"}"#),
        output(0, r#"{"outcome":"unavailable"}"#),
    ]));
    let ops = operations(&root, runner);
    let params = json!({"stats":{"accounts":0,"sites":0,"apps":0,"servers":0}});
    for outcome in ["refused", "unavailable"] {
        assert_eq!(
            request(&ops, "license.store_token", params.clone()).await["result"]["outcome"],
            outcome
        );
        assert_eq!(
            fs::read_to_string(root.path().join("etc/lpanel/license-status.json")).unwrap(),
            refusal
        );
    }
}

struct RefusingLicenseChecker(FsRoot);

impl CommandRunner for RefusingLicenseChecker {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            let directory = self
                .0
                .private_directory(Path::new("/var/lib/lpanel-agent/license"))
                .unwrap();
            let (_, error) = Flock::lock(directory, FlockArg::LockExclusiveNonblock).unwrap_err();
            assert_eq!(error, nix::errno::Errno::EWOULDBLOCK);
            advance(command.timeout).await;
            output(0, r#"{"outcome":"refused","code":"suspended"}"#)
        })
    }
}

#[tokio::test(start_paused = true)]
async fn license_refresh_excludes_activation_and_records_a_refusal_at_the_deadline() {
    let root = tempfile::tempdir().unwrap();
    write(&root, "etc/lpanel/license.token", "previous\n");
    write(
        &root,
        "etc/lpanel/license-status.json.next",
        &" ".repeat(4096),
    );
    let fs = FsRoot::new(root.path()).unwrap();
    let ops = Operations::new(
        fs.clone(),
        Arc::new(RefusingLicenseChecker(fs.clone())),
        RecoveryHealth::default(),
    );
    let lock_path = Path::new("/var/lib/lpanel-agent/license");
    let activation = Flock::lock(
        fs.private_directory(lock_path).unwrap(),
        FlockArg::LockExclusiveNonblock,
    )
    .unwrap();
    let op = "license.store_token";
    let stats = json!({"stats":{"accounts":0,"sites":0,"apps":0,"servers":0}});
    assert_eq!(
        request(&ops, op, stats.clone()).await["error"]["message"],
        "could not acquire the license lock"
    );
    drop(activation);

    assert_eq!(
        request(&ops, op, stats).await["result"]["outcome"],
        "refused"
    );
    let _activation = Flock::lock(
        fs.private_directory(lock_path).unwrap(),
        FlockArg::LockExclusiveNonblock,
    )
    .unwrap();
    let refused = fs::read(root.path().join("etc/lpanel/license-status.json")).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&refused).unwrap()["code"],
        "suspended"
    );
}

#[tokio::test]
async fn system_info_reports_unsafe_hosted_log_directory_for_doctor() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("var/log/nginx/domains");
    fs::create_dir_all(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o770)).unwrap();
    let ops = operations(&root, Arc::new(FakeRunner::default()));
    let reply = request(&ops, "system.info", json!({})).await;
    let health = &reply["result"]["health"];
    assert_eq!(health["status"], "degraded");
    let issues = health["recovery_errors"].as_array().unwrap();
    let issue = issues
        .iter()
        .find(|issue| issue["service"] == "Hosted nginx logs")
        .unwrap();
    let message = issue["message"].as_str().unwrap();
    assert!(message.contains("Account quota and site traffic collection"));
    assert!(message.contains("/var/log/nginx/domains"));
}

#[tokio::test]
async fn system_info_adds_host_metrics_to_the_socket_response() {
    let root = tempfile::tempdir().unwrap();
    write(
        &root,
        "usr/lib/os-release",
        "NAME=Debian\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n",
    );
    write(&root, "proc/sys/kernel/osrelease", "6.1.0-39-amd64\n");
    write(&root, "proc/uptime", "123.45 987.65\n");
    write(&root, "proc/loadavg", "0.10 0.20 0.30 1/241 2818\n");
    write(
        &root,
        "proc/meminfo",
        "MemTotal: 8192 kB\nMemFree: 1500 kB\nMemAvailable: 4096 kB\n",
    );
    write(&root, "opt/lpanel/releases/test/VERSION", "1.5.0-beta.1\n");
    for path in [
        "etc/php/8.4/fpm",
        "etc/php/8.2/fpm",
        "etc/php/8.3/cli",
        "etc/php/invalid/fpm",
    ] {
        fs::create_dir_all(root.path().join(path)).unwrap();
    }
    write(&root, "usr/sbin/php-fpm8.2", "");
    write(&root, "usr/sbin/php-fpm8.4", "");
    write(&root, "usr/bin/php8.4", "fake PHP CLI");
    fs::set_permissions(
        root.path().join("usr/bin/php8.4"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    symlink("../usr/lib/os-release", root.path().join("etc/os-release")).unwrap();
    symlink(
        root.path().join("opt/lpanel/releases/test"),
        root.path().join("opt/lpanel/current"),
    )
    .unwrap();

    let (client, stream) = UnixStream::pair().unwrap();
    let ops = operations(&root, Arc::new(FakeRunner::default()));
    let connection = tokio::spawn(serve_connection_with_context(stream, Arc::new(ops)));
    let mut client = BufReader::new(client);
    client
        .get_mut()
        .write_all(b"{\"id\":\"test\",\"op\":\"system.info\",\"params\":{}}\n")
        .await
        .unwrap();
    let mut line = String::new();
    client.read_line(&mut line).await.unwrap();
    let mut response: Value = serde_json::from_str(&line).unwrap();
    let disk = response["result"]
        .as_object_mut()
        .unwrap()
        .remove("disk")
        .unwrap();
    let total = disk["total_bytes"].as_u64().unwrap();
    assert!(total > 0);
    assert!(disk["available_bytes"].as_u64().unwrap() <= total);
    assert_eq!(
        response,
        json!({"id": "test", "ok": true, "result": {
            "distro": "Debian GNU/Linux 12",
            "kernel": "6.1.0-39-amd64",
            "uptime_seconds": 123.45,
            "load": [0.10, 0.20, 0.30],
            "memory": {"total_bytes": 8_388_608, "available_bytes": 4_194_304},
            "php_versions": ["8.2", "8.4"],
            "php_cli_versions": ["8.4"],
            "php_default": "8.4",
            "version": "1.5.0-beta.1",
            "health": {"status": "ok", "recovery_errors": []},
        }})
    );
    drop(client);
    connection.await.unwrap().unwrap();
}

#[tokio::test]
async fn service_operations_validate_targets_and_preserve_inactive_status() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("etc/php/8.4/fpm")).unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, "LoadState=loaded\nActiveState=active\n"),
        output(0, "LoadState=loaded\nActiveState=inactive\n"),
        output(0, "ActiveState=failed\nLoadState=loaded\n"),
        output(1, UNIT_MISSING),
        output(0, "LoadState=not-found\nActiveState=inactive\n"),
        output(0, PHP_STOP_POLICY),
        output(0, ""),
        output(0, UNIT_RUNNING),
        output(1, ""),
        output(0, UNIT_STOPPED),
    ]));
    let ops = operations(&root, runner.clone());
    let probe = |service| {
        request_with_timeout(
            &ops,
            "service.status",
            json!({"service": service}),
            Duration::from_secs(5),
        )
    };
    for (service, status) in [
        ("nginx", "active"),
        ("mariadb", "inactive"),
        ("php8.4-fpm", "failed"),
    ] {
        let reply = probe(service).await;
        assert_eq!(
            reply["result"],
            json!({"service": service, "status": status})
        );
    }
    let reply = probe("postfix").await;
    assert_eq!(reply["error"]["code"], "not_found");
    let reply = control(
        &ops,
        "service.restart",
        json!({"service": "php8.4-fpm", "confirmed": true}),
    )
    .await;
    assert_eq!(reply["status"], "succeeded");
    let reply = control(
        &ops,
        "service.restart",
        json!({"service": "mariadb", "confirmed": true}),
    )
    .await;
    assert_eq!(reply["error"]["code"], "command_failed");

    for op in ["service.status", "service.restart"] {
        for params in [
            json!({}),
            json!({"service": false}),
            json!({"service": "--all"}),
            json!({"service": "nginx.service"}),
            json!({"service": "php8.5-fpm"}),
            json!({"service": "php../../8.4-fpm"}),
            json!({"service": "ssh"}),
            json!({"service": "nginx", "flags": ["--all"]}),
        ] {
            let reply = if op == "service.status" {
                request(&ops, op, params).await
            } else {
                control(&ops, op, params).await
            };
            assert_eq!(reply["error"]["code"], "validation", "{reply}");
        }
    }
    let calls = runner.calls();
    assert_eq!(calls.len(), 9);
    for (call, unit) in calls[..5].iter().zip([
        "nginx.service",
        "mariadb.service",
        "php8.4-fpm.service",
        "postfix@-.service",
        "postfix.service",
    ]) {
        assert_eq!(call.program, "/usr/bin/systemctl");
        assert_eq!(
            call.args,
            [
                "show",
                "--property=LoadState",
                "--property=ActiveState",
                "--",
                unit
            ]
        );
        assert!(call.timeout <= Duration::from_secs(5));
    }
    assert_eq!(calls[5].args[0], "show");
    assert_eq!(calls[5].args.last().unwrap(), "php8.4-fpm.service");
    for (index, unit) in [(6, "php8.4-fpm.service"), (8, "mariadb.service")] {
        assert_eq!(calls[index].program, "/usr/bin/systemctl");
        assert_eq!(
            calls[index].args,
            ["--no-block", "--job-mode=fail", "restart", "--", unit]
        );
        assert!(calls[index].timeout <= JOB_PROBE_TIMEOUT);
        if unit == "php8.4-fpm.service" {
            assert_eq!(calls[index + 1].args[0], "show");
            assert_eq!(calls[index + 1].args.last().unwrap(), unit);
        }
    }
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn percona_uses_the_mysql_unit_through_the_existing_service_id() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, "LoadState=loaded\nActiveState=active\n"),
        output(0, ""),
        output(0, UNIT_RUNNING),
    ]));
    let mut ops = operations(&root, runner.clone());
    ops.mysql_provider = database::Provider::Percona;
    let status = request(&ops, "service.status", json!({"service": "mariadb"})).await;
    assert_eq!(
        status["result"],
        json!({"service": "mariadb", "status": "active"})
    );
    let restart = control(
        &ops,
        "service.restart",
        json!({"service": "mariadb", "confirmed": true}),
    )
    .await;
    assert_eq!(restart["status"], "succeeded");
    let calls = runner.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].args.last().unwrap(), "mysql.service");
    assert_eq!(
        calls[1].args,
        [
            "--no-block",
            "--job-mode=fail",
            "restart",
            "--",
            "mysql.service"
        ]
    );
    assert_eq!(calls[2].args.last().unwrap(), "mysql.service");
}

#[tokio::test]
async fn restart_refuses_to_load_configs_with_pending_recovery() {
    let root = tempfile::tempdir().unwrap();
    write(&root, "var/lib/lpanel-agent/transactions/orphan.commit", "");
    fs::set_permissions(
        root.path().join("var/lib/lpanel-agent/transactions"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let ops = operations(&root, Arc::new(FakeRunner::default()));
    let reply = control(
        &ops,
        "service.restart",
        json!({"service": "nginx", "confirmed": true}),
    )
    .await;
    assert_eq!(reply["error"]["code"], "conflict");
}

struct SlowStop {
    observed: Mutex<Option<oneshot::Sender<()>>>,
    stopped: std::sync::atomic::AtomicBool,
}

impl CommandRunner for SlowStop {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            let unit = command.args.last().unwrap();
            if unit == "dovecot.service" {
                return match command.args[0].to_str() {
                    Some("--no-block") => output(0, ""),
                    Some("show") => output(0, UNIT_RUNNING),
                    _ => panic!("unexpected command: {command:?}"),
                };
            }
            assert_eq!(unit, "mariadb.service");
            if command.args[0] == "show" {
                if let Some(observed) = self.observed.lock().unwrap().take() {
                    observed.send(()).unwrap();
                }
                return if self.stopped.load(std::sync::atomic::Ordering::Relaxed) {
                    output(0, UNIT_STOPPED)
                } else {
                    output(
                        0,
                        "LoadState=loaded\nActiveState=deactivating\nSubState=stop\nJob=42\n",
                    )
                };
            }
            assert_eq!(
                command.args,
                [
                    "--no-block",
                    "--job-mode=fail",
                    "stop",
                    "--",
                    "mariadb.service"
                ]
            );
            assert!(command.timeout <= JOB_PROBE_TIMEOUT);
            output(0, "")
        })
    }
}

#[tokio::test]
async fn slow_service_stop_allows_a_tenant_config_write_and_other_service_control() {
    let root = tempfile::tempdir().unwrap();
    let (observed, first_probe) = oneshot::channel();
    let fs = FsRoot::new(root.path()).unwrap();
    let runner = Arc::new(SlowStop {
        observed: Mutex::new(Some(observed)),
        stopped: false.into(),
    });
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    let stop = json!({"service": "mariadb", "confirmed": true, "operation_id": 5});
    let reply = tokio::time::timeout(
        TEST_PROGRESS_TIMEOUT,
        request(&ops, "service.stop", stop.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        reply["result"],
        json!({"operation_id":5, "status":"running"})
    );
    tokio::time::timeout(TEST_PROGRESS_TIMEOUT, first_probe)
        .await
        .unwrap()
        .unwrap();
    for action in ["start", "stop", "restart"] {
        let mut duplicate = stop.clone();
        duplicate["operation_id"] = json!(6);
        let reply = request(&ops, &format!("service.{action}"), duplicate).await;
        assert_eq!(
            reply["error"],
            json!({"code":"conflict","message":"Service operation 5 is running"})
        );
    }

    let tenant_config = "/etc/nginx/lpanel/sites/alice.example.test.conf";
    write(
        &root,
        tenant_config.trim_start_matches('/'),
        "# previous tenant site\n",
    );
    let mut txn = ConfigTxn::new(fs.clone());
    txn.stage(
        tenant_config,
        b"# tenant site\n".to_vec(),
        0o644,
        Owner {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        },
    )
    .unwrap();
    txn.test(Command::new("/usr/sbin/nginx", TEST_PROGRESS_TIMEOUT).args(["-t"]));
    txn.reload_for(
        Command::new(SYSTEMCTL, TEST_PROGRESS_TIMEOUT).args(["reload", "nginx.service"]),
        [tenant_config],
    )
    .unwrap();
    let nginx = Arc::new(HostedRunner::new(
        root.path(),
        [
            output(0, ""),
            output(0, ""),
            output(0, ""),
            output(0, UNIT_RUNNING),
            output(0, ""),
            output(0, UNIT_RUNNING),
        ]
        .into_iter()
        .map(Result::unwrap),
    ));
    txn.apply(
        nginx,
        Instant::now() + TEST_PROGRESS_TIMEOUT,
        RecoveryHealth::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read(fs.system_path(tenant_config)).unwrap(),
        b"# tenant site\n"
    );
    assert!(fs.journals().unwrap().is_empty());
    let other = control(&ops, "service.start", json!({"service": "dovecot"})).await;
    assert_eq!(other["status"], "succeeded");
    let status = request(
        &ops,
        "service.operation",
        json!({"service":"mariadb", "operation_id":5}),
    )
    .await;
    assert_eq!(status["result"]["status"], "running");

    runner
        .stopped
        .store(true, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        wait_for_service(&ops, "mariadb", 5).await["status"],
        "succeeded"
    );
}

#[tokio::test]
async fn unsettled_service_stop_reports_timeout_without_a_config_guard() {
    let root = tempfile::tempdir().unwrap();
    let (observed, first_probe) = oneshot::channel();
    let fs = FsRoot::new(root.path()).unwrap();
    let ops = Operations::new(
        fs.clone(),
        Arc::new(SlowStop {
            observed: Mutex::new(Some(observed)),
            stopped: false.into(),
        }),
        RecoveryHealth::default(),
    );
    let reply = request(
        &ops,
        "service.stop",
        json!({
            "service": "mariadb", "confirmed": true, "operation_id": 5
        }),
    )
    .await;
    assert_eq!(reply["result"]["status"], "running");
    tokio::time::timeout(TEST_PROGRESS_TIMEOUT, first_probe)
        .await
        .unwrap()
        .unwrap();
    tokio::time::pause();
    advance(SERVICE_CONTROL_TIMEOUT).await;
    assert_eq!(
        wait_for_service(&ops, "mariadb", 5).await["status"],
        "timed_out"
    );
    assert!(fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn activation_lock_excludes_mutations_and_allows_agent_startup() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([output(0, ""), output(0, UNIT_RUNNING)]));
    let ops = operations(&root, runner.clone());
    let activation = ops.fs.lock_configuration().unwrap();
    assert!(
        recover(ops.fs.clone(), runner.clone())
            .await
            .service_errors
            .is_empty()
    );
    let reply = control(
        &ops,
        "service.restart",
        json!({"service": "nginx", "confirmed": true}),
    )
    .await;
    assert_eq!(reply["error"]["code"], "conflict");
    let mut txn = ConfigTxn::new(ops.fs.clone());
    txn.test(Command::new("nginx", TEST_PROGRESS_TIMEOUT).args(["-t"]));
    txn.reload(Command::new("systemctl", TEST_PROGRESS_TIMEOUT).args(["reload", "nginx"]));
    let result = txn
        .apply(
            runner.clone(),
            Instant::now() + TEST_PROGRESS_TIMEOUT,
            ops.recovery.clone(),
        )
        .await;
    assert!(matches!(result, Err(ConfigError::ActivationInProgress)));
    assert!(runner.calls().is_empty());
    drop(activation);
    let reply = control(
        &ops,
        "service.restart",
        json!({"service": "nginx", "confirmed": true}),
    )
    .await;
    assert_eq!(reply["status"], "succeeded");
}

#[tokio::test]
async fn update_operations_return_check_codes_and_start_a_detached_unit() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, ""),
        output(10, ""),
        output(1, ""),
        output(0, ""),
        output(1, ""),
    ]));
    let ops = operations(&root, runner.clone());
    for code in [0, 10, 1] {
        let reply = request(&ops, "update.check", json!({})).await;
        assert_eq!(reply["result"], json!({"exit_code": code}));
    }
    let reply = request(&ops, "update.apply", json!({})).await;
    assert_eq!(reply["result"]["started"], true);
    assert_eq!(reply["result"]["unit"], "lpanel-update-manual.service");
    let attempt_id = reply["result"]["attempt_id"].as_str().unwrap();
    assert_eq!(HEXLOWER.decode(attempt_id.as_bytes()).unwrap().len(), 16);
    let reply = request(&ops, "update.apply", json!({})).await;
    assert_eq!(reply["error"]["code"], "command_failed");

    for op in ["update.check", "update.apply"] {
        let reply = request(&ops, op, json!({"version": "0.1.0"})).await;
        assert_eq!(reply["error"]["code"], "validation");
    }
    let calls = runner.calls();
    assert_eq!(calls.len(), 5);
    for call in &calls[..3] {
        assert_eq!(call.program, "/usr/local/sbin/lpanel-update");
        assert_eq!(call.args, ["--check"]);
    }
    for call in &calls[3..] {
        assert_eq!(call.program, "/usr/bin/systemd-run");
        assert_eq!(call.args.len(), 9);
        assert_eq!(
            call.args[..8],
            [
                "--unit=lpanel-update-manual",
                "--collect",
                "--property=Type=notify",
                "--property=NotifyAccess=all",
                "--property=TimeoutStartSec=15s",
                "/usr/local/sbin/lpanel-update",
                "--yes",
                "--notify-ready"
            ]
        );
    }
    assert_eq!(
        calls[3].args[8],
        format!("--attempt-id={attempt_id}").as_str()
    );
    assert_ne!(calls[3].args[8], calls[4].args[8]);
}

#[tokio::test]
async fn replacement_uses_stdin_and_refresh_reads_the_replaced_key() {
    let root = tempfile::tempdir().unwrap();
    write(&root, "etc/lpanel/license.token", "previous\n");
    write(
        &root,
        "etc/lpanel/license-status.json",
        "{\"state\":\"restricted\",\"code\":\"unknown_key\"}",
    );
    let secret_path = root.path().join("etc/lpanel/secrets.env");
    let old = "LPANEL_LICENSE_KEY=\"previous\"\nOTHER=\"unrelated\"\n";
    write(&root, "etc/lpanel/secrets.env", old);
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o640)).unwrap();
    let canonical = "LPK-01234-56789-ABCDE-FGHJS";
    let token = format!("e30.e30.{}", "A".repeat(86));
    let runner = Arc::new(FakeRunner::new([
        output(0, r#"{"outcome":"refused","code":"fingerprint_mismatch"}"#),
        output(0, &json!({"outcome":"renewed", "token":token, "key_spans":[[0, "LPANEL_LICENSE_KEY=\"previous\"\n".len()]]}).to_string()),
        output(0, r#"{"outcome":"unavailable"}"#),
    ]));
    let ops = operations(&root, runner.clone());
    ops.fs
        .private_directory(Path::new("/var/lib/lpanel/backups"))
        .unwrap();
    let change = "license.replace_key";
    let params = json!({"key": " lpk-o1234-56789-abcdE-fghjs "});
    assert_eq!(
        request(&ops, change, json!({"key":"invalid"})).await["error"]["code"],
        "validation"
    );
    assert_eq!(
        request(&ops, change, params.clone()).await["result"]["code"],
        "fingerprint_mismatch"
    );
    assert_eq!(fs::read_to_string(&secret_path).unwrap(), old);
    assert_eq!(
        fs::read_to_string(root.path().join("etc/lpanel/license.token")).unwrap(),
        "previous\n"
    );
    assert_eq!(
        request(&ops, change, params).await["result"],
        json!({"outcome":"replaced","state":"active"})
    );
    let installed = format!("LPANEL_LICENSE_KEY=\"{canonical}\"\nOTHER=\"unrelated\"\n");
    assert_eq!(fs::read_to_string(&secret_path).unwrap(), installed);
    assert_eq!(
        fs::metadata(&secret_path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(
        fs::read_to_string(root.path().join("etc/lpanel/license-status.json")).unwrap(),
        "{\"state\":\"active\"}\n"
    );
    let stats = json!({"stats":{"accounts":0,"sites":0,"apps":0,"servers":0}});
    assert_eq!(
        request(&ops, "license.store_token", stats).await["result"]["outcome"],
        "unavailable"
    );
    let calls = runner.calls();
    assert_eq!(calls.len(), 3);
    assert!(
        calls
            .iter()
            .all(|call| !format!("{call:?}").contains(canonical))
    );
    let input: Value = serde_json::from_slice(calls[1].stdin_bytes().unwrap()).unwrap();
    assert_eq!(input["key"], canonical);
    assert_eq!(input["environment"], old);
    assert_eq!(calls[2].stdin_bytes(), Some(installed.as_bytes()));
}
