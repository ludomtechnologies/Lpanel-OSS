use std::{
    collections::{HashMap, HashSet},
    future::Future,
    os::unix::{
        fs::{PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    pin::Pin,
    process::{ExitStatus, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

use tokio::{net::UnixListener, sync::oneshot, task::JoinHandle};

use super::*;
use crate::{
    command::{Command, CommandRunner, test_support::HostedServices},
    config_txn::{RecoveryHealth, nginx_generation},
    fs_root::Owner,
};

struct Runner {
    fs: FsRoot,
    services: HostedServices,
    active: Arc<Mutex<HashSet<String>>>,
    sockets: Mutex<HashMap<String, JoinHandle<()>>>,
    calls: Mutex<Vec<Command>>,
    reject_nginx: AtomicBool,
    reject_app_start: AtomicBool,
    reject_reload_after: Mutex<usize>,
    keep_unit_active_after_stop: Mutex<Option<(String, usize)>>,
    silent_http: Arc<AtomicBool>,
    silent_app: Arc<Mutex<Option<String>>>,
    reject_version_probe: AtomicBool,
    status_probe_gate: Mutex<Option<StatusProbeGate>>,
}

struct StatusProbeGate {
    unit: String,
    started: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

impl Runner {
    fn stop_socket(&self, unit: &str) {
        if let Some(task) = self.sockets.lock().unwrap().remove(unit) {
            task.abort();
            let id = unit
                .strip_prefix("lpanel-hosted-")
                .unwrap()
                .strip_suffix(".socket")
                .unwrap();
            fs::remove_file(self.fs.system_path(LIVE_DIR).join(socket_name(id))).unwrap();
        }
    }

    fn start_socket(&self, unit: &str) {
        let Some(id) = unit
            .strip_prefix("lpanel-hosted-")
            .and_then(|unit| unit.strip_suffix(".socket"))
        else {
            return;
        };
        self.stop_socket(unit);
        let path = self.fs.system_path(LIVE_DIR).join(socket_name(id));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = UnixListener::bind(path).unwrap();
        let active = self.active.clone();
        let service = format!("lpanel-hosted-{id}.service");
        let silent_http = self.silent_http.clone();
        let silent_app = self.silent_app.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let active = active.lock().unwrap().contains(&service);
                let silent = silent_http.load(Ordering::SeqCst)
                    || silent_app.lock().unwrap().as_ref() == Some(&service);
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut request = [0; PROBE_REQUEST.len()];
                    if stream.read_exact(&mut request).await.is_ok() {
                        assert_eq!(request, PROBE_REQUEST);
                        if active && silent {
                            // The readiness check has set its deadline and
                            // delivered a request. Expire it on the test clock.
                            tokio::time::pause();
                            tokio::time::advance(STARTUP_TIMEOUT).await;
                            tokio::time::resume();
                        } else if active {
                            let _ = stream
                                .get_mut()
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });
        self.sockets.lock().unwrap().insert(unit.to_owned(), task);
    }
}

impl CommandRunner for Runner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(command.clone());
            if command.program == "/usr/sbin/runuser" {
                tokio::task::yield_now().await;
                if self.reject_version_probe.load(Ordering::SeqCst) {
                    return Err(io::Error::other("version probe unavailable"));
                }
            }
            if command.program == "/usr/bin/systemctl"
                && command.args.first().is_some_and(|arg| arg == "show")
            {
                let gate = self.status_probe_gate.lock().unwrap().take_if(|gate| {
                    command
                        .args
                        .last()
                        .is_some_and(|unit| unit == gate.unit.as_str())
                });
                if let Some(gate) = gate {
                    gate.started.send(()).unwrap();
                    gate.release.await.unwrap();
                }
            }
            let mut active = self.active.lock().unwrap();
            let program = Path::new(&command.program)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap();
            let args: Vec<_> = command
                .args
                .iter()
                .map(|arg| arg.to_str().unwrap())
                .collect();
            let output = |stdout: &str, status| Output {
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
                status: ExitStatus::from_raw(status << 8),
            };
            let result = match (program, args.as_slice()) {
                ("systemd-run", args) if args.contains(&"hosted-project") => {
                    let unit = args
                        .iter()
                        .find_map(|arg| arg.strip_prefix("--unit="))
                        .unwrap();
                    active.insert(unit.to_owned());
                    output("", 0)
                }
                (
                    "systemctl",
                    [
                        "show",
                        "--property=ActiveState,SubState,Result,InvocationID",
                        "--",
                        unit,
                    ],
                ) => {
                    assert!(unit.starts_with("lpanel-hosted-build-"));
                    let state = if active.contains(*unit) {
                        "active"
                    } else {
                        "inactive"
                    };
                    output(
                        &format!(
                            "ActiveState={state}\nSubState=running\nResult=success\nInvocationID={}\n",
                            "1".repeat(32)
                        ),
                        0,
                    )
                }
                (
                    "journalctl",
                    [
                        "--no-pager",
                        "--quiet",
                        "--output=json",
                        "--output-fields=MESSAGE",
                        "--lines=80",
                        "--",
                        unit,
                        invocation,
                        "_TRANSPORT=stdout",
                    ],
                ) => {
                    assert!(unit.starts_with("_SYSTEMD_UNIT=lpanel-hosted-build-"));
                    assert!(invocation.starts_with("_SYSTEMD_INVOCATION_ID="));
                    let lines = [
                        json!({"MESSAGE": "running build\x1b"}),
                        json!({"MESSAGE": "test secret"}),
                        json!({"MESSAGE": "x".repeat(900)}),
                    ];
                    output(
                        &lines
                            .iter()
                            .map(Value::to_string)
                            .collect::<Vec<_>>()
                            .join("\n"),
                        0,
                    )
                }
                ("systemctl", ["show", .., unit]) => {
                    let state = if active.contains(*unit) {
                        "active"
                    } else {
                        "inactive"
                    };
                    output(
                        &format!(
                            "ActiveState={state}\nJob=\nLoadState=loaded\nType=notify\nNotifyAccess=main\n"
                        ),
                        0,
                    )
                }
                ("systemctl", ["is-active", "--quiet", unit]) => {
                    output("", if active.contains(*unit) { 0 } else { 3 })
                }
                ("systemctl", ["start", "--", unit])
                    if unit.starts_with("lpanel-hosted-")
                        && unit.ends_with(".service")
                        && self.reject_app_start.load(Ordering::SeqCst) =>
                {
                    output("", 1)
                }
                ("systemctl", ["start" | "restart", units @ ..]) => {
                    for unit in units {
                        self.start_socket(unit);
                    }
                    active.extend(
                        units
                            .iter()
                            .filter(|unit| **unit != "--")
                            .map(|unit| (*unit).to_owned()),
                    );
                    output("", 0)
                }
                ("systemctl", ["stop", units @ ..]) => {
                    for unit in units {
                        if let Some((target, countdown)) =
                            self.keep_unit_active_after_stop.lock().unwrap().as_mut()
                            && target.as_str() == *unit
                        {
                            *countdown = countdown.saturating_sub(1);
                            if *countdown == 0 {
                                continue;
                            }
                        }
                        self.stop_socket(unit);
                        active.remove(*unit);
                    }
                    output("", 0)
                }
                ("systemctl", ["daemon-reload"]) => {
                    let mut countdown = self.reject_reload_after.lock().unwrap();
                    let fail = *countdown == 1;
                    *countdown = countdown.saturating_sub(1);
                    output("", i32::from(fail))
                }
                ("systemctl", ["reload", ..])
                | ("systemd-analyze", ["verify", ..])
                | ("nginx", ["-t", "-q"]) => output("", 0),
                ("nginx", ["-t"]) => output(
                    "",
                    i32::from(self.reject_nginx.swap(false, Ordering::SeqCst)),
                ),
                ("journalctl", ["--no-pager", "--output=cat", "--lines=100", "--", unit]) => {
                    assert!(unit.starts_with("_SYSTEMD_UNIT=lpanel-hosted-"));
                    output("Hello from the app\n", 0)
                }
                ("runuser", ["-u", "nobody", "--", "/usr/bin/node", "--version"]) => {
                    assert_eq!(*command, command.clone().clear_environment());
                    output("v22.6.0\n", 0)
                }
                ("redis-server", ["--version"]) => output("Redis server v=7.0.15 sha=00000000", 0),
                ("pgrep", ["--uid", _]) => output("", 1),
                _ => panic!("unexpected command: {command:?}"),
            };
            self.services.applied(command, &result)?;
            Ok(result)
        })
    }
}

struct Fixture {
    root: tempfile::TempDir,
    runner: Arc<Runner>,
    ops: Operations,
}

fn system_domains(key: &str) -> Result<String, env::VarError> {
    match key {
        "LPANEL_PANEL_DOMAIN" => Ok("panel.example.net".into()),
        "LPANEL_MAIL_HOST" => Ok("mail.example.net".into()),
        "LPANEL_LANDING_DOMAIN" => Ok("example.net".into()),
        _ => Err(env::VarError::NotPresent),
    }
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        for directory in [
            "home",
            "etc/systemd/system",
            "etc/nginx/lpanel/sites",
            "usr/bin",
            "opt/lpanel/runtimes/node/22.5.1/bin",
            "opt/lpanel/runtimes/python/3.12.0/bin",
        ] {
            std::fs::create_dir_all(root.path().join(directory)).unwrap();
        }
        for path in [
            "opt/lpanel/runtimes/node/22.5.1/bin/node",
            "opt/lpanel/runtimes/python/3.12.0/bin/python3",
            "usr/bin/redis-server",
        ] {
            fs.write_atomic(format!("/{path}"), &[], 0o755, agent_owner())
                .unwrap();
        }
        let agent = agent_owner();
        let [alice, bob] = if geteuid().is_root() {
            [
                Owner {
                    uid: 23001,
                    gid: 23001,
                },
                Owner {
                    uid: 23002,
                    gid: 23002,
                },
            ]
        } else {
            [agent; 2]
        };
        let web_gid = if geteuid().is_root() { 33 } else { agent.gid };
        std::fs::write(
            root.path().join("etc/passwd"),
            format!(
                "alice:x:{}:{}:Lpanel hosting account:/home/alice:/usr/sbin/nologin\nbob:x:{}:{}:Lpanel hosting account:/home/bob:/usr/sbin/nologin\n",
                alice.uid, alice.gid, bob.uid, bob.gid
            ),
        )
        .unwrap();
        std::fs::write(
            root.path().join("etc/group"),
            format!(
                "www-data:x:{web_gid}:\nalice:x:{}:\nbob:x:{}:\n",
                alice.gid, bob.gid
            ),
        )
        .unwrap();
        fs.write_atomic(
            "/etc/shadow",
            b"alice:!:20000:0:99999:7:::\nbob:!:20000:0:99999:7:::\n",
            0o600,
            agent,
        )
        .unwrap();
        fs.private_directory(Path::new("/var/lib/lpanel-agent/accounts"))
            .unwrap();
        for (user, owner, domain) in [
            ("alice", alice, "alice.example.test"),
            ("bob", bob, "bob.example.test"),
        ] {
            fs.create_account_home(user, owner, web_gid).unwrap();
            fs::create_dir_all(root.path().join(format!("home/{user}/apps/demo"))).unwrap();
            fs.write_atomic(format!("/var/lib/lpanel-agent/accounts/{user}.json"), &serde_json::to_vec(&json!({
                "disk_mb": null, "state": {"phase":"ready", "owner": owner, "suspended": false, "quota_enforced": false}
            })).unwrap(), 0o600, agent).unwrap();
            // Exercise upgrade from a vhost with no runtime include.
            fs.write_atomic(vhost_path(domain), format!("# managed-by: lpanel\n# lpanel-account: {user}\nserver {{\n    server_name {domain};\n    location / {{\n    }}\n}}\n").as_bytes(), 0o644, agent).unwrap();
        }
        let runner = Arc::new(Runner {
            fs: fs.clone(),
            services: HostedServices::new(root.path()),
            active: Arc::new(Mutex::new(HashSet::from(["nginx.service".to_owned()]))),
            sockets: Mutex::default(),
            calls: Mutex::default(),
            reject_nginx: AtomicBool::new(false),
            reject_app_start: AtomicBool::new(false),
            reject_reload_after: Mutex::default(),
            keep_unit_active_after_stop: Mutex::default(),
            silent_http: Arc::new(AtomicBool::new(false)),
            silent_app: Arc::default(),
            reject_version_probe: AtomicBool::new(false),
            status_probe_gate: Mutex::default(),
        });
        let ops = Operations::new(fs, runner.clone(), RecoveryHealth::default());
        Self { root, runner, ops }
    }

    fn path(&self, path: impl AsRef<Path>) -> PathBuf {
        let path = path.as_ref();
        self.root
            .path()
            .join(path.strip_prefix("/").unwrap_or(path))
    }

    async fn call(&self, user: &str, mut action: Value) -> Result<Value, ResponseError> {
        action["user"] = json!(user);
        action["domain"] = json!(format!("{user}.example.test"));
        dispatch(
            &self.ops,
            action.as_object().unwrap(),
            Instant::now() + Duration::from_secs(30),
            system_domains,
        )
        .await
    }

    async fn set_suspended(&self, suspended: bool) -> Value {
        let action = if suspended {
            crate::account::Action::Suspend
        } else {
            crate::account::Action::Unsuspend
        };
        crate::account::dispatch(
            &self.ops,
            action,
            json!({"user": "alice"}).as_object().unwrap(),
            Instant::now() + Duration::from_secs(30),
        )
        .await
        .unwrap()
    }

    async fn inventory(&self) -> Result<Value, ResponseError> {
        dispatch(
            &self.ops,
            json!({"action":"inventory"}).as_object().unwrap(),
            Instant::now() + Duration::from_secs(30),
            system_domains,
        )
        .await
    }
}

fn app_input() -> Value {
    json!({"action": "create", "name": "demo", "app": {
        "kind": "node", "version": "22.5.1", "path": "/api",
        "args": ["server.js", "$literal%value"], "env": {"APP_SECRET":"test secret"},
        "limits": {"memory_mb":128, "cpu_percent":25, "tasks_max":16}
    }})
}

#[tokio::test]
async fn inventory_probes_system_versions_without_inheriting_the_agent_environment() {
    let fixture = Fixture::new();
    fixture
        .ops
        .fs
        .write_atomic("/usr/bin/node", &[], 0o755, agent_owner())
        .unwrap();
    let result = fixture.inventory().await.unwrap();
    assert_eq!(
        result,
        json!({"runtimes": [
            {"kind": "node", "version": "22.5.1", "managed": false},
            {"kind": "node", "version": "22.6.0", "managed": false},
            {"kind": "python", "version": "3.12.0", "managed": false}
        ], "redis_available": true, "redis_version": "7.0.15", "image_tools_available": false, "port_network_available": false, "node_lts": [22,24,26]})
    );
}

#[tokio::test(start_paused = true)]
async fn inventory_coalesces_refreshes_and_caches_probe_failures() {
    let fixture = Fixture::new();
    fixture
        .ops
        .fs
        .write_atomic("/usr/bin/node", &[], 0o755, agent_owner())
        .unwrap();
    let probe_count = || {
        fixture
            .runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|command| command.program == "/usr/sbin/runuser")
            .count()
    };
    let (first, second, third) = tokio::join!(
        fixture.inventory(),
        fixture.inventory(),
        fixture.inventory()
    );
    let first = first.unwrap();
    assert_eq!(second.unwrap(), first);
    assert_eq!(third.unwrap(), first);
    assert_eq!(probe_count(), 1);

    fixture
        .runner
        .reject_version_probe
        .store(true, Ordering::SeqCst);
    assert_eq!(fixture.inventory().await.unwrap(), first);
    assert_eq!(probe_count(), 1);
    tokio::time::advance(INVENTORY_TTL).await;
    let (first_error, second_error) = tokio::join!(fixture.inventory(), fixture.inventory());
    assert!(matches!(
        first_error.unwrap_err().code,
        ErrorCode::CommandFailed
    ));
    assert!(matches!(
        second_error.unwrap_err().code,
        ErrorCode::CommandFailed
    ));
    assert_eq!(probe_count(), 2);

    fixture
        .runner
        .reject_version_probe
        .store(false, Ordering::SeqCst);
    tokio::time::advance(INVENTORY_ERROR_TTL).await;
    assert_eq!(fixture.inventory().await.unwrap(), first);
    assert_eq!(probe_count(), 3);
}

#[tokio::test]
async fn app_uses_an_isolated_socket_and_limits_and_survives_stop_restart_and_removal() {
    let fixture = Fixture::new();
    let original_generation = nginx_generation(&fixture.ops.fs).unwrap();
    let app = fixture.call("alice", app_input()).await.unwrap();
    let created_generation = nginx_generation(&fixture.ops.fs).unwrap();
    assert_ne!(created_generation, original_generation);
    assert_eq!(
        fixture.runner.services.served_generations().last(),
        Some(&created_generation)
    );
    assert_eq!(app["root"], "apps/demo");
    assert_eq!(app["status"], "running");
    let id = app["id"].as_str().unwrap();
    let record = read_record::<App>(&fixture.ops.fs, &app_path("alice", id))
        .unwrap()
        .unwrap();
    let unit_path = fixture.path(queue::unit_path(&record.unit("service")));
    let unit = fs::read_to_string(&unit_path).unwrap();
    for text in [
        "User=alice",
        "Slice=lpanel-acct-alice.slice",
        "MemoryMax=128M",
        "MemorySwapMax=0",
        "CPUQuota=25%",
        "TasksMax=16",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict\n",
        "ReadWritePaths=/home/alice\n",
    ] {
        assert!(unit.contains(text), "{unit}");
    }
    assert!(!unit.contains("test secret") && !unit.contains("$literal%value"));
    assert_eq!(
        fs::metadata(fixture.path(app_path("alice", id)))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let socket =
        fs::read_to_string(fixture.path(queue::unit_path(&record.unit("socket")))).unwrap();
    assert!(socket.contains("SocketUser=root\n") && socket.contains("SocketMode=0660\n"));
    let nginx = fs::read_to_string(fixture.path(record.proxy_path())).unwrap();
    assert!(nginx.contains("location = /api {") && nginx.contains("location ^~ /api/ {"));
    assert!(nginx.contains("proxy_ignore_headers X-Accel-Redirect X-Accel-Limit-Rate;"));
    let vhost = fs::read_to_string(fixture.path(vhost_path("alice.example.test"))).unwrap();
    assert!(vhost.contains(&proxy_include("alice", "alice.example.test")));
    let logs = json!({"action": "logs", "id": id});
    assert!(matches!(
        fixture.call("bob", logs.clone()).await.unwrap_err().code,
        ErrorCode::NotFound
    ));
    assert_eq!(
        fixture.call("alice", logs).await.unwrap()["text"],
        "Hello from the app\n"
    );
    assert!(fixture.call("alice", app_input()).await.is_err());
    for (operation, status) in [
        ("stop", "stopped"),
        ("start", "running"),
        ("restart", "running"),
        ("delete", "stopped"),
    ] {
        let reply = fixture
            .call(
                "alice",
                json!({"action": "control", "id": id, "operation": operation}),
            )
            .await
            .unwrap();
        assert_eq!(reply["status"], status);
        assert_eq!(unit_path.exists(), status == "running");
    }
    assert!(!fixture.path(record.proxy_path()).exists());
    let removed_generation = nginx_generation(&fixture.ops.fs).unwrap();
    assert_ne!(removed_generation, created_generation);
    assert_eq!(
        fixture.runner.services.served_generations().last(),
        Some(&removed_generation)
    );
    // Other fixtures share CONFIG_LOCK. Keep their scheduling delays from
    // consuming the list deadline, with a real-time deadlock bound.
    tokio::time::pause();
    let (finish, wait) = mpsc::channel();
    let clock = tokio::task::spawn_blocking(move || wait.recv_timeout(Duration::from_secs(60)));
    let listed = fixture.call("alice", json!({"action":"list"})).await;
    finish.send(()).unwrap();
    clock.await.unwrap().unwrap();
    assert_eq!(listed.unwrap(), json!([]));
}

#[tokio::test]
async fn inactive_nginx_rejects_app_creation_and_restores_config() {
    let fixture = Fixture::new();
    assert!(
        fixture
            .runner
            .active
            .lock()
            .unwrap()
            .remove("nginx.service")
    );
    let old_generation = nginx_generation(&fixture.ops.fs).unwrap();
    let vhost = fixture.path(vhost_path("alice.example.test"));
    let prior = fs::read(&vhost).unwrap();

    let error = fixture.call("alice", app_input()).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert!(
        error.message.contains("nginx.service is inactive"),
        "{error:?}"
    );
    assert_eq!(fs::read(vhost).unwrap(), prior);
    assert_eq!(nginx_generation(&fixture.ops.fs).unwrap(), old_generation);
    assert!(fixture.runner.services.served_generations().is_empty());
    assert!(apps(&fixture.ops.fs, None).unwrap().is_empty());
    for directory in [
        fixture.path(proxy_dir("alice", "alice.example.test")),
        fixture.path("/etc/systemd/system"),
    ] {
        assert!(fs::read_dir(directory).unwrap().next().is_none());
    }
    assert!(fixture.runner.active.lock().unwrap().is_empty());
    assert!(fixture.runner.sockets.lock().unwrap().is_empty());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn slow_app_status_probe_does_not_block_another_accounts_mutation() {
    // Other fixtures share CONFIG_LOCK. Keep their scheduling delays from
    // consuming this test's probe deadline, with a real-time deadlock bound.
    let (finish, wait) = mpsc::channel();
    let clock = tokio::task::spawn_blocking(move || wait.recv_timeout(Duration::from_secs(60)));
    let fixture = Fixture::new();
    let app = fixture.call("alice", app_input()).await.unwrap();
    let id = app["id"].as_str().unwrap();
    let (started, probe_started) = oneshot::channel();
    let (release_probe, release) = oneshot::channel();
    *fixture.runner.status_probe_gate.lock().unwrap() = Some(StatusProbeGate {
        unit: format!("lpanel-hosted-{id}.service"),
        started,
        release,
    });
    let status = fixture.call("alice", json!({"action":"list"}));
    tokio::pin!(status);
    tokio::select! {
        result = &mut status => panic!("status finished before the probe started: {result:?}"),
        started = probe_started => started.unwrap(),
    }

    let bob = fixture.call(
        "bob",
        json!({"action":"cache_enable", "limits":{"memory_mb":96,"cpu_percent":50,"tasks_max":20}}),
    );
    tokio::select! {
        biased;
        result = &mut status => panic!("status finished before Bob's mutation: {result:?}"),
        result = bob => assert_eq!(result.unwrap()["memory_mb"], 48),
    }
    release_probe.send(()).unwrap();
    assert_eq!(status.await.unwrap(), json!([app]));
    finish.send(()).unwrap();
    clock.await.unwrap().unwrap();
}

#[tokio::test]
async fn rejects_escape_injection_uninstalled_runtime_and_rolls_back_invalid_proxy() {
    let fixture = Fixture::new();
    symlink(
        fixture.path("home/bob"),
        fixture.path("home/alice/apps/escape"),
    )
    .unwrap();
    for name in ["../bob", "apps/demo", "escape", "missing"] {
        let mut request = app_input();
        request["name"] = json!(name);
        assert!(matches!(
            fixture.call("alice", request).await.unwrap_err().code,
            ErrorCode::Validation
        ));
    }
    for (key, value) in [
        ("root", json!(".")),
        ("path", json!("/api;include")),
        ("version", json!("22.5.0")),
        ("env", json!({"LISTEN_FDS":"2"})),
        (
            "limits",
            json!({"memory_mb":0,"cpu_percent":25,"tasks_max":16}),
        ),
    ] {
        let mut request = app_input();
        request["app"][key] = value;
        assert!(matches!(
            fixture.call("alice", request).await.unwrap_err().code,
            ErrorCode::Validation
        ));
    }
    let path = fixture.path(vhost_path("alice.example.test"));
    let old = fs::read(&path).unwrap();
    for rejection in [
        &fixture.runner.reject_nginx,
        &fixture.runner.reject_app_start,
    ] {
        rejection.store(true, Ordering::SeqCst);
        assert!(fixture.call("alice", app_input()).await.is_err());
        assert_eq!(fs::read(&path).unwrap(), old);
        assert!(apps(&fixture.ops.fs, None).unwrap().is_empty());
        assert!(
            fixture
                .ops
                .fs
                .protected_names(Path::new("/etc/systemd/system"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(fixture.runner.active.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn active_service_without_http_rolls_back_create() {
    let fixture = Fixture::new();
    let vhost = fixture.path(vhost_path("alice.example.test"));
    let prior = fs::read(&vhost).unwrap();
    fixture.runner.silent_http.store(true, Ordering::SeqCst);

    let error = fixture.call("alice", app_input()).await.unwrap_err();
    assert!(
        error.message.contains("did not confirm HTTP readiness"),
        "{error:?}"
    );
    assert_eq!(fs::read(vhost).unwrap(), prior);
    assert!(apps(&fixture.ops.fs, None).unwrap().is_empty());
    assert!(fixture.runner.sockets.lock().unwrap().is_empty());
    assert_eq!(fixture.runner.active.lock().unwrap().len(), 1);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn readiness_requires_a_complete_http_response_without_a_server_error() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let id = "ab".repeat(16);
    let directory = fs.system_path(LIVE_DIR);
    fs::create_dir_all(&directory).unwrap();
    let listener = UnixListener::bind(directory.join(socket_name(&id))).unwrap();

    for (response, expected) in [
        (b"HTTP/1.1 200 OK\r\n\r\n".as_slice(), true),
        (
            b"HTTP/1.1 503 Service Unavailable\r\n\r\n".as_slice(),
            false,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n".as_slice(),
            false,
        ),
    ] {
        let respond = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; PROBE_REQUEST.len()];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, PROBE_REQUEST);
            stream.write_all(response).await.unwrap();
        };
        let (ready, ()) = tokio::join!(
            answers_http(&fs, &id, Instant::now() + PROBE_ATTEMPT),
            respond
        );
        assert_eq!(ready, expected);
    }
}

#[tokio::test]
async fn failed_app_start_during_live_rollback_does_not_block_other_tenants() {
    let fixture = Fixture::new();
    let app = fixture.call("alice", app_input()).await.unwrap();
    let id = app["id"].as_str().unwrap();
    let service = format!("lpanel-hosted-{id}.service");
    let unit = fixture.path(queue::unit_path(&service));
    let record = fixture.path(app_path("alice", id));
    let prior_unit = fs::read(&unit).unwrap();
    let prior_record = fs::read(&record).unwrap();

    fixture.runner.silent_http.store(true, Ordering::SeqCst);
    let list = fixture
        .call("alice", json!({"action":"list"}))
        .await
        .unwrap();
    assert_eq!(list[0]["status"], "starting");
    fixture
        .runner
        .reject_app_start
        .store(true, Ordering::SeqCst);
    for operation in ["restart", "start"] {
        let error = fixture
            .call(
                "alice",
                json!({"action":"control", "id":id, "operation":operation}),
            )
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::CommandFailed), "{error:?}");
        assert_eq!(fs::read(&unit).unwrap(), prior_unit);
        assert_eq!(fs::read(&record).unwrap(), prior_record);
        assert!(fixture.runner.sockets.lock().unwrap().is_empty());
    }
    assert!(!fixture.runner.active.lock().unwrap().contains(&service));
    let bob = fixture.call("bob", json!({"action":"cache_enable", "limits":{"memory_mb":96,"cpu_percent":50,"tasks_max":20}})).await.unwrap();
    assert_eq!(bob["memory_mb"], 48);
    let report = fixture.ops.recovery.report().await;
    assert!(
        report
            .service_errors
            .iter()
            .any(|error| error.service == service)
    );

    fixture
        .runner
        .reject_app_start
        .store(false, Ordering::SeqCst);
    fixture.runner.silent_http.store(false, Ordering::SeqCst);
    let start = fixture
        .call(
            "alice",
            json!({"action":"control", "id":id, "operation":"start"}),
        )
        .await
        .unwrap();
    assert_eq!(start["status"], "running");
    assert!(
        fixture
            .ops
            .recovery
            .report()
            .await
            .service_errors
            .is_empty()
    );
}

#[tokio::test]
async fn rollback_keeps_journal_while_the_restored_socket_is_still_active() {
    let fixture = Fixture::new();
    let app = fixture.call("alice", app_input()).await.unwrap();
    let id = app["id"].as_str().unwrap();
    let service = format!("lpanel-hosted-{id}.service");
    let socket = format!("lpanel-hosted-{id}.socket");
    fixture
        .runner
        .reject_app_start
        .store(true, Ordering::SeqCst);
    // Keep the socket live after the final stop, following the initial drain
    // and the stop before restoring the previous unit files.
    *fixture.runner.keep_unit_active_after_stop.lock().unwrap() = Some((socket.clone(), 3));

    let error = fixture
        .call(
            "alice",
            json!({"action":"control", "id":id, "operation":"restart"}),
        )
        .await
        .unwrap_err();
    assert!(error.message.contains("rollback failed"), "{error:?}");
    assert!(fixture.runner.active.lock().unwrap().contains(&socket));
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);
    assert!(
        fixture
            .ops
            .recovery
            .report()
            .await
            .service_errors
            .iter()
            .any(|issue| {
                issue.service == service && issue.message.contains("could not stop restored unit")
            })
    );

    let redis =
        json!({"action":"cache_enable", "limits":{"memory_mb":96,"cpu_percent":50,"tasks_max":20}});
    assert!(fixture.call("bob", redis.clone()).await.is_err());
    assert!(cache(&fixture.ops.fs, "bob").unwrap().is_none());
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);

    *fixture.runner.keep_unit_active_after_stop.lock().unwrap() = None;
    fixture.call("bob", redis).await.unwrap();
    assert!(!fixture.runner.active.lock().unwrap().contains(&socket));
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn existing_app_record_keeps_its_working_directory() {
    let fixture = Fixture::new();
    let app = fixture.call("alice", app_input()).await.unwrap();
    let id = app["id"].as_str().unwrap();
    let path = app_path("alice", id);
    let mut record: Value =
        serde_json::from_slice(&fs::read(fixture.path(&path)).unwrap()).unwrap();
    record["spec"]["root"] = json!(".");
    fixture
        .ops
        .fs
        .write_atomic(
            &path,
            &serde_json::to_vec(&record).unwrap(),
            0o600,
            agent_owner(),
        )
        .unwrap();

    let result = fixture
        .call(
            "alice",
            json!({"action":"control", "id":id, "operation":"restart"}),
        )
        .await
        .unwrap();
    assert_eq!(result["root"], ".");
    assert_eq!(result["status"], "running");
}

#[tokio::test]
async fn recovery_requires_systemd_reload_and_releases_journal_if_only_app_start_fails() {
    let fixture = Fixture::new();
    let app = fixture.call("alice", app_input()).await.unwrap();
    let id = app["id"].as_str().unwrap();
    let service = format!("lpanel-hosted-{id}.service");
    fixture
        .runner
        .reject_app_start
        .store(true, Ordering::SeqCst);
    *fixture.runner.reject_reload_after.lock().unwrap() = 2;
    let error = fixture
        .call(
            "alice",
            json!({"action":"control", "id":id, "operation":"restart"}),
        )
        .await
        .unwrap_err();
    assert!(error.message.contains("rollback failed"), "{error:?}");
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);

    let report = crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
    assert_eq!(report.service_errors.len(), 1, "{report:?}");
    assert_eq!(report.service_errors[0].service, service);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert!(fixture.runner.sockets.lock().unwrap().is_empty());
    fixture.call("bob", json!({"action":"cache_enable", "limits":{"memory_mb":96,"cpu_percent":50,"tasks_max":20}})).await.unwrap();
}

#[tokio::test]
async fn redis_uses_one_password_protected_cache_per_account() {
    let fixture = Fixture::new();
    let input = json!({"action": "cache_enable", "limits": {"memory_mb":96,"cpu_percent":50,"tasks_max":20}});
    let alice = fixture.call("alice", input.clone()).await.unwrap();
    assert_eq!(fixture.call("alice", input.clone()).await.unwrap(), alice);
    let bob = fixture.call("bob", input).await.unwrap();
    assert_ne!(alice["password"], bob["password"]);
    assert_ne!(alice["socket"], bob["socket"]);
    assert_eq!(alice["memory_mb"], 48);
    let record = cache(&fixture.ops.fs, "alice").unwrap().unwrap();
    let config = fs::read_to_string(fixture.path(record.config_path())).unwrap();
    for text in [
        "port 0",
        "unixsocketperm 700",
        "maxmemory 48mb",
        "user default off",
        "user cache on #",
    ] {
        assert!(config.contains(text), "{config}");
    }
    let unit = fs::read_to_string(fixture.path(queue::unit_path(&record.unit()))).unwrap();
    for line in [
        "ProtectSystem=strict",
        "RuntimeDirectory=lpanel-cache-alice",
        "RuntimeDirectoryMode=0700",
        "User=alice",
    ] {
        assert!(unit.lines().any(|actual| actual == line), "{unit}");
    }
    assert!(!unit.contains("ReadWritePaths="));
    assert!(!config.contains(&record.password) && !unit.contains(&record.password));
    assert!(!format!("{:?}", fixture.runner.calls.lock().unwrap()).contains(&record.password));
    fixture
        .call("alice", json!({"action":"cache_disable"}))
        .await
        .unwrap();
    assert!(cache(&fixture.ops.fs, "alice").unwrap().is_none());
    assert_eq!(
        fixture
            .call("bob", json!({"action":"cache_status"}))
            .await
            .unwrap(),
        bob
    );
}

#[tokio::test]
async fn reactivation_commits_even_when_a_hosted_app_fails_http_readiness() {
    let fixture = Fixture::new();
    let broken = fixture.call("alice", app_input()).await.unwrap();
    let mut input = app_input();
    input["app"]["path"] = json!("/other");
    let healthy = fixture.call("alice", input).await.unwrap();
    let vhost = fixture.path(vhost_path("alice.example.test"));
    let original_vhost = fs::read(&vhost).unwrap();
    let original_shadow = fs::read(fixture.path("/etc/shadow")).unwrap();
    assert_eq!(fixture.set_suspended(true).await["suspended"], true);
    assert_ne!(fs::read(&vhost).unwrap(), original_vhost);
    assert_ne!(
        fs::read(fixture.path("/etc/shadow")).unwrap(),
        original_shadow
    );

    let broken_unit = format!("lpanel-hosted-{}.service", broken["id"].as_str().unwrap());
    let healthy_unit = format!("lpanel-hosted-{}.service", healthy["id"].as_str().unwrap());
    *fixture.runner.silent_app.lock().unwrap() = Some(broken_unit.clone());
    assert_eq!(fixture.set_suspended(false).await["suspended"], false);
    assert!(
        !crate::account::ready_account(&fixture.ops.fs, "alice")
            .unwrap()
            .1
    );
    assert_eq!(fs::read(&vhost).unwrap(), original_vhost);
    assert_eq!(
        fs::read(fixture.path("/etc/shadow")).unwrap(),
        original_shadow
    );

    let restored = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            let report = fixture.ops.recovery.report().await;
            if report.service_errors.iter().any(|issue| {
                issue.service == broken_unit
                    && issue.message.contains("did not confirm HTTP readiness")
            }) && fixture
                .runner
                .active
                .lock()
                .unwrap()
                .contains(&healthy_unit)
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let report = fixture.ops.recovery.report().await;
    assert!(restored.is_ok(), "{report:?}");
    let list = fixture
        .call("alice", json!({"action":"list"}))
        .await
        .unwrap();
    let list = list.as_array().unwrap();
    assert!(
        list.iter()
            .any(|app| app["id"] == broken["id"] && app["status"] == "failed")
    );
    assert!(
        list.iter()
            .any(|app| app["id"] == healthy["id"] && app["status"] == "running")
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn reactivation_retry_repairs_missing_units_without_draining_healthy_apps_or_redis() {
    let fixture = Fixture::new();
    let healthy = fixture.call("alice", app_input()).await.unwrap();
    let mut input = app_input();
    input["app"]["path"] = json!("/missing");
    let missing = fixture.call("alice", input).await.unwrap();
    fixture.call("alice", json!({"action":"cache_enable", "limits":{"memory_mb":96,"cpu_percent":50,"tasks_max":20}})).await.unwrap();

    let id = missing["id"].as_str().unwrap();
    let service = format!("lpanel-hosted-{id}.service");
    let socket = format!("lpanel-hosted-{id}.socket");
    fixture
        .runner
        .run(
            &Command::new("/usr/bin/systemctl", Duration::from_secs(1))
                .args(["stop", "--", &socket, &service]),
        )
        .await
        .unwrap();
    for unit in [&socket, &service] {
        fs::remove_file(fixture.path(queue::unit_path(unit))).unwrap();
    }
    fixture.runner.calls.lock().unwrap().clear();

    assert_eq!(fixture.set_suspended(false).await["suspended"], false);
    tokio::time::timeout(Duration::from_secs(10), async {
        while !fixture.runner.active.lock().unwrap().contains(&service) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.set_suspended(false).await["suspended"], false);
    restore(&fixture.ops, Some("alice")).await;
    assert!(fixture.path(queue::unit_path(&service)).is_file());
    assert!(fixture.path(queue::unit_path(&socket)).is_file());
    let healthy_id = healthy["id"].as_str().unwrap();
    let preserved = [
        format!("lpanel-hosted-{healthy_id}.service"),
        format!("lpanel-hosted-{healthy_id}.socket"),
        Cache::unit_for("alice"),
    ];
    let calls = fixture.runner.calls.lock().unwrap();
    assert!(
        !calls.iter().any(|command| {
            command
                .args
                .first()
                .is_some_and(|action| action == "stop" || action == "restart" || action == "start")
                && command
                    .args
                    .iter()
                    .any(|arg| preserved.iter().any(|unit| arg == unit.as_str()))
        }),
        "healthy units were disturbed: {calls:?}"
    );
    assert_eq!(
        calls
            .iter()
            .filter(|command| command.args == ["start", "--", &service])
            .count(),
        1
    );
}

#[tokio::test]
async fn startup_waits_for_the_config_lock_and_restores_only_enabled_services() {
    let fixture = Fixture::new();
    let running = fixture.call("alice", app_input()).await.unwrap();
    let stopped = fixture.call("bob", app_input()).await.unwrap();
    fixture
        .call(
            "bob",
            json!({"action": "control", "id": stopped["id"], "operation": "stop"}),
        )
        .await
        .unwrap();
    fixture
        .call(
            "alice",
            json!({"action":"cache_enable", "limits":{"memory_mb":96,"cpu_percent":50,"tasks_max":20}}),
        )
        .await
        .unwrap();
    fixture.runner.active.lock().unwrap().clear();

    let activation = fixture.ops.fs.lock_configuration().unwrap();
    let ops = fixture.ops.clone();
    let mut worker = tokio::spawn(async move { restore(&ops, None).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut worker)
            .await
            .is_err()
    );
    assert!(fixture.runner.active.lock().unwrap().is_empty());
    drop(activation);
    tokio::time::timeout(Duration::from_secs(10), worker)
        .await
        .unwrap()
        .unwrap();

    let id = running["id"].as_str().unwrap();
    let cache_unit =
        fs::read_to_string(fixture.path(queue::unit_path("lpanel-cache-alice.service"))).unwrap();
    assert!(
        cache_unit
            .lines()
            .any(|line| line == "Slice=lpanel-acct-alice.slice")
    );
    assert!(
        cache_unit
            .lines()
            .any(|line| line == "RestrictAddressFamilies=AF_UNIX")
    );
    assert_eq!(
        *fixture.runner.active.lock().unwrap(),
        HashSet::from([
            format!("lpanel-hosted-{id}.socket"),
            format!("lpanel-hosted-{id}.service"),
            "lpanel-cache-alice.service".to_owned(),
        ])
    );
}

#[tokio::test]
async fn port_apps_publish_only_after_starting_and_use_a_private_loopback() {
    let fixture = Fixture::new();
    let mut input = app_input();
    input["app"]["listening_mode"] = json!("port");
    input["app"]["start"] = json!(false);
    assert!(matches!(
        fixture.call("alice", input.clone()).await.unwrap_err().code,
        ErrorCode::Conflict
    ));
    install_network_fixture(&fixture.ops.fs);
    let view = fixture.call("alice", input).await.unwrap();
    assert_eq!(view["listening_mode"], "port");
    assert_eq!(view["status"], "stopped");
    let id = view["id"].as_str().unwrap();
    let app = read_record::<App>(&fixture.ops.fs, &app_path("alice", id))
        .unwrap()
        .unwrap();
    let port = app.spec.port.unwrap();
    assert!((20000..30000).contains(&port));
    assert!(!fixture.path(app.proxy_path()).exists());
    assert!(
        !fixture
            .path(queue::unit_path(&app.unit("service")))
            .exists()
    );

    let account_slice = queue::unit_path(&crate::account_slice::name("alice"));
    fixture
        .ops
        .fs
        .write_atomic(
            account_slice,
            b"# managed-by: lpanel\n[Slice]\nMemoryMax=512M\n",
            0o644,
            agent_owner(),
        )
        .unwrap();
    let view = fixture
        .call(
            "alice",
            json!({"action":"control","id":id,"operation":"start"}),
        )
        .await
        .unwrap();
    assert_eq!(view["status"], "running");
    let service = fs::read_to_string(fixture.path(queue::unit_path(&app.unit("service")))).unwrap();
    assert!(service.contains("PrivateNetwork=yes\n"));
    assert!(service.contains("RestrictNamespaces=yes\n"));
    assert!(service.contains("SocketBindDeny=1-65535\n"));
    assert!(service.contains(&format!("SocketBindAllow=ipv4:tcp:{port}\n")));
    let network = app.network_service();
    let slice = app.slice();
    assert!(service.contains(&format!(
        "BindsTo={network}\nAfter={network}\nJoinsNamespaceOf={network}\n"
    )));
    assert!(service.contains(&format!("Slice={slice}\n")));
    let helper = fs::read_to_string(fixture.path(queue::unit_path(&network))).unwrap();
    assert!(helper.contains("Type=notify\nNotifyAccess=main\n"));
    assert!(helper.contains("PrivateNetwork=yes\n"));
    assert!(
        helper
            .contains("ExecStart=/opt/lpanel/current/bin/lpanel-agent run-hosted-network alice\n")
    );
    assert!(helper.contains(&format!("Slice={slice}\n")));
    assert!(helper.contains(&format!("PartOf={}\n", app.unit("service"))));
    let calls = fixture.runner.calls.lock().unwrap();
    let started = |unit: &str| {
        calls
            .iter()
            .position(|command| command.args == ["start", "--", unit])
            .unwrap()
    };
    assert!(started(&slice) < started(&network));
    assert!(started(&network) < started(&app.unit("service")));
    let proxy = fs::read_to_string(fixture.path(app.proxy_path())).unwrap();
    assert!(proxy.contains(&format!(
        "proxy_pass http://unix:/run/lpanel-hosted/{id}.sock;"
    )));
}

#[tokio::test]
async fn port_app_preserves_the_legacy_slice_for_release_rollback() {
    let fixture = Fixture::new();
    install_network_fixture(&fixture.ops.fs);
    let release = "/opt/lpanel/releases/1.2.3";
    let dir = fixture.path(format!("{release}/scripts"));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("lpanel-activate"), "#!/bin/bash\n").unwrap();
    std::os::unix::fs::symlink(release, fixture.path("/opt/lpanel/previous")).unwrap();
    let mut input = app_input();
    input["app"]["listening_mode"] = json!("port");
    input["app"]["start"] = json!(true);
    let view = fixture.call("alice", input).await.unwrap();
    let id = view["id"].as_str().unwrap();
    let app = read_record::<App>(&fixture.ops.fs, &app_path("alice", id))
        .unwrap()
        .unwrap();
    let legacy_slice = app.unit("slice");
    assert!(!fixture.path(queue::unit_path(&app.slice())).exists());
    assert!(fixture.path(queue::unit_path(&legacy_slice)).exists());
    for unit in [app.unit("service"), app.network_service()] {
        let contents = fs::read_to_string(fixture.path(queue::unit_path(&unit))).unwrap();
        assert!(contents.contains(&format!("Slice={legacy_slice}\n")));
    }
}

#[tokio::test]
async fn startup_replaces_an_active_legacy_smtp_relay_once() {
    let fixture = Fixture::new();
    install_network_fixture(&fixture.ops.fs);
    let mut input = app_input();
    input["app"]["listening_mode"] = json!("port");
    let view = fixture.call("alice", input).await.unwrap();
    let id = view["id"].as_str().unwrap();
    let app = read_record::<App>(&fixture.ops.fs, &app_path("alice", id))
        .unwrap()
        .unwrap();
    let network = app.network_service();
    let unit = fixture.path(queue::unit_path(&network));
    let slice = app.compatible_slice(&fixture.ops.fs).unwrap();
    let current = app.network_unit(&slice);
    let legacy = current.replace(
        "Description=Hosted app network and account SMTP relay\n",
        "",
    );
    assert_ne!(legacy, current);
    fs::write(&unit, legacy).unwrap();
    fixture.runner.calls.lock().unwrap().clear();

    restore(&fixture.ops, None).await;
    assert_eq!(fs::read_to_string(unit).unwrap(), current);
    assert!(
        fixture
            .runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|command| { command.args == ["start", "--", &network] })
    );
    fixture.runner.calls.lock().unwrap().clear();

    restore(&fixture.ops, None).await;
    assert!(
        !fixture
            .runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|command| { command.args == ["start", "--", &network] })
    );
}

#[tokio::test]
async fn port_app_start_rolls_back_when_network_helper_fails() {
    let fixture = Fixture::new();
    install_network_fixture(&fixture.ops.fs);
    let mut input = app_input();
    input["app"]["listening_mode"] = json!("port");
    input["app"]["start"] = json!(false);
    let view = fixture.call("alice", input).await.unwrap();
    let id = view["id"].as_str().unwrap();
    let app = read_record::<App>(&fixture.ops.fs, &app_path("alice", id))
        .unwrap()
        .unwrap();
    fixture
        .runner
        .reject_app_start
        .store(true, Ordering::SeqCst);
    assert!(
        fixture
            .call(
                "alice",
                json!({"action":"control","id":id,"operation":"start"})
            )
            .await
            .is_err()
    );
    assert!(!fixture.path(app.proxy_path()).exists());
    assert!(
        !fixture
            .path(queue::unit_path(&app.network_service()))
            .exists()
    );
    assert!(!fixture.path(queue::unit_path(&app.slice())).exists());
    let calls = fixture.runner.calls.lock().unwrap();
    assert!(
        calls
            .iter()
            .any(|command| command.args == ["start", "--", &app.network_service()])
    );
    assert!(
        !calls
            .iter()
            .any(|command| command.args == ["start", "--", &app.unit("service")])
    );
}

pub(super) fn install_network_fixture(fs: &FsRoot) {
    std::fs::create_dir_all(fs.system_path("/usr/bin")).unwrap();
    std::fs::create_dir_all(fs.system_path("/usr/sbin")).unwrap();
    for program in [network::SLIRP, network::IP, network::NFT] {
        fs.write_atomic(program, b"fake", 0o755, agent_owner())
            .unwrap();
    }
}

#[tokio::test]
async fn app_builds_are_scoped_bounded_and_cancellable() {
    let fixture = Fixture::new();
    let app = fixture.call("alice", app_input()).await.unwrap();
    let id = app["id"].as_str().unwrap();
    let token = "a".repeat(32);
    let build = json!({"action":"build_start","id":id,"job":token,"operation":"build",
        "limits":{"memory_mb":192,"cpu_percent":60,"tasks_max":50},"minutes":7});
    assert!(fixture.call("bob", build.clone()).await.is_err());
    assert_eq!(
        fixture.call("alice", build.clone()).await.unwrap()["status"],
        "running"
    );
    let mut second = build;
    second["job"] = json!("b".repeat(32));
    assert!(matches!(
        fixture.call("alice", second).await.unwrap_err().code,
        ErrorCode::Conflict
    ));
    let command = fixture
        .runner
        .calls
        .lock()
        .unwrap()
        .iter()
        .find(|command| command.program == "/usr/bin/systemd-run")
        .unwrap()
        .clone();
    for value in [
        "--property=MemoryMax=192M",
        "--property=CPUQuota=60%",
        "--property=TasksMax=50",
        "--property=RuntimeMaxSec=420s",
        "--property=KillMode=control-group",
        "--property=BindPaths=/home/alice",
        "--property=NoNewPrivileges=yes",
        "/opt/lpanel/runtimes/node/22.5.1/bin/node",
    ] {
        assert!(
            command.args.iter().any(|arg| arg == value),
            "{value} missing"
        );
    }
    assert!(
        command
            .args
            .iter()
            .any(|arg| arg == "--slice=lpanel-acct-alice.slice")
    );
    assert!(!format!("{command:?}").contains("test secret"));
    let view = fixture
        .call(
            "alice",
            json!({"action":"build_status","id":id,"job":token}),
        )
        .await
        .unwrap();
    assert_eq!(view["lines"][0], "running build");
    assert_eq!(view["lines"][1], "[configured environment value redacted]");
    assert_eq!(view["lines"][2].as_str().unwrap().len(), 768);
    let cancelled = fixture
        .call(
            "alice",
            json!({"action":"build_cancel","id":id,"job":token}),
        )
        .await
        .unwrap();
    assert_eq!(cancelled["status"], "cancelled");
    assert!(
        !fixture
            .runner
            .active
            .lock()
            .unwrap()
            .contains(&build::unit(id))
    );
}
