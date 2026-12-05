use std::{
    fs,
    os::unix::{
        fs::{PermissionsExt, symlink},
        process::ExitStatusExt,
    },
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
    command::test_support::FakeRunner,
    config_txn::{ConfigError, ConfigTxn, recover},
    dispatch_with_context, serve_connection_with_context,
};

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
    let request = serde_json::to_vec(&json!({"id": "test", "op": op, "params": params})).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    serde_json::to_value(dispatch_with_context(&request, deadline, ops).await).unwrap()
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
        output(0, "LoadState=loaded\nActiveState=active\nSubState=exited\n"),
        output(0, "LoadState=loaded\nActiveState=failed\nSubState=failed\n"),
        output(
            0,
            "LoadState=loaded\nActiveState=active\nSubState=running\n",
        ),
    ]));
    let ops = operations(&root, runner.clone());
    for expected in ["failed", "active"] {
        let response = request(&ops, "service.status", json!({"service": "postfix"})).await;
        assert_eq!(
            response["result"],
            json!({"service": "postfix", "status": expected})
        );
    }
    let calls = runner.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].args.last().unwrap(), "postfix.service");
    assert_eq!(calls[1].args.last().unwrap(), "postfix@-.service");
    assert_eq!(calls[2].args.last().unwrap(), "postfix.service");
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
        output(0, "LoadState=not-found\nActiveState=inactive\n"),
        output(0, ""),
        output(1, ""),
        output(0, "ActiveState=inactive\nJob=\n"),
    ]));
    let ops = operations(&root, runner.clone());
    for (service, status) in [
        ("nginx", "active"),
        ("mariadb", "inactive"),
        ("php8.4-fpm", "failed"),
    ] {
        let reply = request(&ops, "service.status", json!({"service": service})).await;
        assert_eq!(
            reply["result"],
            json!({"service": service, "status": status})
        );
    }
    let reply = request(&ops, "service.status", json!({"service": "postfix"})).await;
    assert_eq!(reply["error"]["code"], "not_found");
    let reply = request(&ops, "service.restart", json!({"service": "php8.4-fpm"})).await;
    assert_eq!(
        reply["result"],
        json!({"service": "php8.4-fpm", "restarted": true})
    );
    let reply = request(&ops, "service.restart", json!({"service": "mariadb"})).await;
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
            let reply = request(&ops, op, params).await;
            assert_eq!(reply["error"]["code"], "validation", "{reply}");
        }
    }
    let calls = runner.calls();
    assert_eq!(calls.len(), 7);
    for (call, (verb, unit)) in calls[..6].iter().zip([
        ("show", "nginx.service"),
        ("show", "mariadb.service"),
        ("show", "php8.4-fpm.service"),
        ("show", "postfix.service"),
        ("restart", "php8.4-fpm.service"),
        ("restart", "mariadb.service"),
    ]) {
        assert_eq!(call.program, "/usr/bin/systemctl");
        if verb == "restart" {
            assert_eq!(call.args, [verb, "--", unit]);
            assert_eq!(call.timeout, RESTART_TIMEOUT);
        } else {
            assert_eq!(
                call.args,
                [
                    verb,
                    "--property=LoadState",
                    "--property=ActiveState",
                    "--property=SubState",
                    "--",
                    unit
                ]
            );
            assert!(call.timeout <= Duration::from_secs(5));
        }
    }
    assert_eq!(
        calls[6].args,
        [
            "show",
            "--all",
            "--property=Job",
            "--property=ActiveState",
            "--",
            "mariadb.service"
        ]
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn percona_uses_the_mysql_unit_through_the_existing_service_id() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([
        output(0, "LoadState=loaded\nActiveState=active\n"),
        output(0, ""),
    ]));
    let mut ops = operations(&root, runner.clone());
    ops.mysql_provider = database::Provider::Percona;
    let status = request(&ops, "service.status", json!({"service": "mariadb"})).await;
    assert_eq!(
        status["result"],
        json!({"service": "mariadb", "status": "active"})
    );
    let restart = request(&ops, "service.restart", json!({"service": "mariadb"})).await;
    assert_eq!(
        restart["result"],
        json!({"service": "mariadb", "restarted": true})
    );
    let calls = runner.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].args.last().unwrap(), "mysql.service");
    assert_eq!(calls[1].args, ["restart", "--", "mysql.service"]);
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
    let reply = request(&ops, "service.restart", json!({"service": "nginx"})).await;
    assert_eq!(reply["error"]["code"], "conflict");
}

struct DelayedRestart {
    started: Mutex<Option<oneshot::Sender<()>>>,
    finished: Mutex<Option<oneshot::Receiver<()>>>,
}

impl CommandRunner for DelayedRestart {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            assert_eq!(command.args, ["restart", "--", "nginx.service"]);
            let finished = self.finished.lock().unwrap().take().unwrap();
            self.started
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(())
                .unwrap();
            finished.await.unwrap();
            output(0, "")
        })
    }
}

#[tokio::test]
async fn restart_keeps_config_transactions_blocked_after_the_rpc_deadline() {
    let root = tempfile::tempdir().unwrap();
    let (started, wait_started) = oneshot::channel();
    let (finish, finished) = oneshot::channel();
    let fs = FsRoot::new(root.path()).unwrap();
    let ops = Operations::new(
        fs.clone(),
        Arc::new(DelayedRestart {
            started: Mutex::new(Some(started)),
            finished: Mutex::new(Some(finished)),
        }),
        RecoveryHealth::default(),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let restart = tokio::spawn(async move {
        let params = json!({"service": "nginx"});
        ops.service_restart(params.as_object().unwrap(), deadline)
            .await
    });
    wait_started.await.unwrap();
    tokio::time::pause();
    let guards = fs.journals().unwrap();
    assert_eq!(
        guards,
        [Path::new(JOURNAL_DIR).join("nginx.service.restart")]
    );
    advance(Duration::from_secs(30)).await;
    assert_eq!(
        restart.await.unwrap().unwrap_err().message,
        "request timed out"
    );

    let mut txn = ConfigTxn::new(fs.clone());
    txn.test(Command::new("/usr/sbin/nginx", Duration::from_secs(1)).args(["-t"]));
    txn.reload(Command::new(SYSTEMCTL, Duration::from_secs(1)).args(["reload", "nginx.service"]));
    let result = txn
        .apply(
            Arc::new(FakeRunner::default()),
            Instant::now() + Duration::from_secs(1),
            RecoveryHealth::default(),
        )
        .await;
    assert!(matches!(result, Err(ConfigError::TimedOut)));

    finish.send(()).unwrap();
    let _lock = fs.queue_configuration().await;
    assert!(fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn uncertain_restarts_leave_a_guard_that_blocks_recovery() {
    for results in [
        vec![Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "restart timed out",
        ))],
        vec![output(1, ""), output(0, "ActiveState=active\nJob=123\n")],
        vec![output(1, ""), output(0, "ActiveState=activating\nJob=\n")],
        vec![output(1, ""), output(1, "")],
    ] {
        let root = tempfile::tempdir().unwrap();
        let mut ops = operations(&root, Arc::new(FakeRunner::new(results)));
        let reply = request(&ops, "service.restart", json!({"service": "nginx"})).await;
        assert_eq!(reply["error"]["code"], "command_failed");
        let live = request(&ops, "system.info", json!({})).await;
        assert_eq!(live["result"]["health"]["status"], "degraded");
        assert!(
            live["result"]["health"]["recovery_errors"]
                .to_string()
                .contains("nginx.service.restart")
        );
        let runner = Arc::new(FakeRunner::new([output(
            0,
            "LoadState=loaded\nActiveState=active\n",
        )]));
        let report = recover(ops.fs.clone(), runner.clone()).await;
        assert!(runner.calls().is_empty());
        ops.recovery = RecoveryHealth::new(report);
        ops.runner = runner.clone();
        let reply = request(&ops, "system.info", json!({})).await;
        assert_eq!(reply["result"]["health"]["status"], "degraded");
        assert!(
            reply["result"]["health"]["recovery_errors"][0]["message"]
                .as_str()
                .unwrap()
                .contains("nginx.service.restart")
        );
        let reply = request(&ops, "service.status", json!({"service": "nginx"})).await;
        assert_eq!(reply["result"]["status"], "active");
        let reply = request(&ops, "service.restart", json!({"service": "nginx"})).await;
        assert_eq!(reply["error"]["code"], "conflict");
        let mut txn = ConfigTxn::new(ops.fs.clone());
        txn.test(Command::new("nginx", Duration::from_secs(1)).args(["-t"]));
        txn.reload(Command::new("systemctl", Duration::from_secs(1)).args(["reload", "nginx"]));
        let result = txn
            .apply(
                runner.clone(),
                Instant::now() + Duration::from_secs(5),
                ops.recovery.clone(),
            )
            .await;
        assert!(
            matches!(result, Err(ConfigError::RestartPending(path)) if path.ends_with("nginx.service.restart"))
        );
        assert_eq!(runner.calls().len(), 1);
    }
}

#[tokio::test]
async fn activation_lock_excludes_mutations_and_allows_agent_startup() {
    let root = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new([output(0, "")]));
    let ops = operations(&root, runner.clone());
    let activation = ops.fs.lock_configuration().unwrap();
    assert!(
        recover(ops.fs.clone(), runner.clone())
            .await
            .service_errors
            .is_empty()
    );
    let reply = request(&ops, "service.restart", json!({"service": "nginx"})).await;
    assert_eq!(reply["error"]["code"], "conflict");
    let mut txn = ConfigTxn::new(ops.fs.clone());
    txn.test(Command::new("nginx", Duration::from_secs(1)).args(["-t"]));
    txn.reload(Command::new("systemctl", Duration::from_secs(1)).args(["reload", "nginx"]));
    let result = txn
        .apply(
            runner.clone(),
            Instant::now() + Duration::from_secs(5),
            ops.recovery.clone(),
        )
        .await;
    assert!(matches!(result, Err(ConfigError::ActivationInProgress)));
    assert!(runner.calls().is_empty());
    drop(activation);
    let reply = request(&ops, "service.restart", json!({"service": "nginx"})).await;
    assert_eq!(reply["result"]["restarted"], true);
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
