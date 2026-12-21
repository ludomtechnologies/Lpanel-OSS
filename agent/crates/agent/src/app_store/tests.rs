use std::{
    fs,
    future::Future,
    io::Write,
    os::unix::process::ExitStatusExt,
    pin::Pin,
    process::ExitStatus,
    sync::{Arc, Mutex},
};

use super::*;
use crate::{
    acme::{AcmeError, AcmeIssuer},
    command::{CommandRunner, test_support::HostedServices},
    config_txn::RecoveryHealth,
};

const APP: App = App::Ghost;

fn system_domains(key: &str) -> Result<String, VarError> {
    match key {
        "LPANEL_PANEL_DOMAIN" => Ok("panel.system.test".into()),
        "LPANEL_ADMIN_DOMAIN" => Ok("admin.system.test".into()),
        "LPANEL_MAIL_HOST" => Ok("mail.system.test".into()),
        "LPANEL_LANDING_DOMAIN" => Ok("landing.system.test".into()),
        _ => Err(VarError::NotPresent),
    }
}

fn sample() -> Deployment {
    Deployment {
        domain: "blog.example.test".into(),
        image: catalog::entry(APP).image(),
        blue: true,
        running: true,
        expires_at: 2_000_000_000,
        setup_password: Some("fixture-setup-password".into()),
        volume_mib: 1024,
    }
}

fn result(code: i32, stdout: impl Into<Vec<u8>>) -> Output {
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: stdout.into(),
        stderr: vec![],
    }
}

fn volume_tar() -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_ustar();
    header.set_mode(0o600);
    header.set_size(7);
    tar.append_data(&mut header, "state.db", &b"fixture"[..])
        .unwrap();
    let mut compressed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    compressed.write_all(&tar.into_inner().unwrap()).unwrap();
    compressed.finish().unwrap()
}

struct Issuer(FsRoot);

impl AcmeIssuer for Issuer {
    fn issue<'a>(
        &'a self,
        domains: &'a [String],
        _: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<StagedCertificate, AcmeError>> + Send + 'a>> {
        Box::pin(async move {
            assert_eq!(domains, ["blog.example.test"]);
            Ok(self.0.stage_acme_certificate(
                b"fake fullchain",
                b"fake private key",
                OffsetDateTime::from_unix_timestamp(2_000_000_000).unwrap(),
            )?)
        })
    }
}

struct Runner {
    services: HostedServices,
    root: PathBuf,
    description: Mutex<Option<String>>,
    refuse_candidate: Mutex<Option<String>>,
    reject_publication: Mutex<bool>,
    publication_dependencies: Mutex<Vec<PathBuf>>,
    relay_down: Mutex<bool>,
    setup_reply: Mutex<Vec<u8>>,
    backup_size: Mutex<Option<u64>>,
    import_times_out: Mutex<bool>,
    tool_running: Mutex<Option<String>>,
    refuse_tool_stop: Mutex<bool>,
    commands: Mutex<Vec<Command>>,
}

impl CommandRunner for Runner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            self.commands.lock().unwrap().push(command.clone());
            let args: Vec<_> = command
                .args
                .iter()
                .map(|arg| arg.to_str().unwrap())
                .collect();
            let successful = match command.program.to_str().unwrap() {
                "/usr/sbin/nginx" => {
                    let vhost = self.root.join(vhost(APP).strip_prefix("/").unwrap());
                    if let Some(path) = FsRoot::new(&self.root)?.journals()?.first() {
                        let bytes = fs::read(self.root.join(path.strip_prefix("/").unwrap()))?;
                        let journal: Value = serde_json::from_slice(&bytes)?;
                        *self.publication_dependencies.lock().unwrap() =
                            serde_json::from_value(journal["reloads"][0]["paths"].clone())?;
                    }
                    if vhost.exists() && *self.reject_publication.lock().unwrap() {
                        *self.reject_publication.lock().unwrap() = false;
                        false
                    } else {
                        true
                    }
                }
                "/usr/bin/systemctl" if args.contains(&"nginx.service") => {
                    let reply = if args[0] == "show" {
                        result(
                            0,
                            format!("ActiveState=active\nJob=\nMainPID={}\n", std::process::id()),
                        )
                    } else {
                        result(0, [])
                    };
                    self.services.applied(command, &reply)?;
                    return Ok(reply);
                }
                "/usr/bin/systemctl"
                    if args.last().is_some_and(|unit| {
                        ["-tool.service", "-export.service", "-import.service"]
                            .iter()
                            .any(|suffix| unit.ends_with(suffix))
                    }) =>
                {
                    let mut running = self.tool_running.lock().unwrap();
                    let unit = *args.last().unwrap();
                    let active = running.as_deref() == Some(unit);
                    match args[0] {
                        "show"
                            if args.contains(&"--property=LoadState")
                                && !args.contains(&"--all") =>
                        {
                            return Ok(result(
                                0,
                                if active {
                                    "LoadState=loaded\n"
                                } else {
                                    "LoadState=not-found\n"
                                },
                            ));
                        }
                        "show" if active => {
                            return Ok(result(0, "LoadState=loaded\nActiveState=active\nJob=\n"));
                        }
                        "show" => {
                            return Ok(result(
                                1,
                                "LoadState=not-found\nActiveState=inactive\nJob=\n",
                            ));
                        }
                        "stop" => {
                            let gates = self.root.join(tool_gates(APP).strip_prefix("/").unwrap());
                            assert!(fs::read_dir(gates)?.next().is_none());
                            if *self.refuse_tool_stop.lock().unwrap() {
                                return Ok(result(1, []));
                            }
                            assert_eq!(running.as_deref(), Some(unit));
                            *running = None;
                        }
                        _ => panic!("unexpected tool service command {args:?}"),
                    }
                    true
                }
                "/usr/bin/systemctl" => {
                    let mut description = self.description.lock().unwrap();
                    match args[0] {
                        "show" => {
                            return Ok(match description.as_ref() {
                                Some(description) => result(
                                    0,
                                    format!(
                                        "LoadState=loaded\nActiveState=active\nDescription={description}\n"
                                    ),
                                ),
                                None => result(1, "LoadState=not-found\nActiveState=inactive\n"),
                            });
                        }
                        "stop" => *description = None,
                        _ => panic!("unexpected app service command {args:?}"),
                    }
                    true
                }
                "/usr/bin/systemd-run" => {
                    if let Some(description) = args
                        .iter()
                        .find_map(|arg| arg.strip_prefix("--description="))
                    {
                        if self
                            .refuse_candidate
                            .lock()
                            .unwrap()
                            .as_ref()
                            .is_some_and(|suffix| description.ends_with(suffix))
                        {
                            false
                        } else {
                            assert!(self.tool_running.lock().unwrap().is_none());
                            *self.description.lock().unwrap() = Some(description.to_owned());
                            *self.relay_down.lock().unwrap() = false;
                            true
                        }
                    } else {
                        assert!(self.tool_running.lock().unwrap().is_none());
                        let name = args
                            .iter()
                            .find_map(|arg| arg.strip_prefix("--unit="))
                            .unwrap();
                        let gate = args
                            .iter()
                            .find_map(|arg| arg.strip_prefix("--property=AssertPathExists="))
                            .unwrap();
                        assert!(
                            Path::new(gate).starts_with(&self.root) && Path::new(gate).is_file()
                        );
                        if args.iter().any(|arg| arg.contains("emit('needSetup'")) {
                            return Ok(result(0, self.setup_reply.lock().unwrap().clone()));
                        }
                        let size = *self.backup_size.lock().unwrap();
                        if args.contains(&"--create") {
                            assert_eq!(name, runtime::Tool::Export.unit(APP));
                            assert!(args.contains(&"--gzip"));
                            assert!(args.contains(&"/usr/bin/tar"));
                            let limit = args
                                .iter()
                                .find_map(|arg| arg.strip_prefix("--property=LimitFSIZE="))
                                .unwrap()
                                .parse::<u64>()
                                .unwrap();
                            assert_eq!(limit, storage::archive_limit(1024));
                            if let Some(size) = size {
                                command.output_file().unwrap().set_len(size)?;
                            } else {
                                command.output_file().unwrap().write_all(&volume_tar())?;
                            }
                        }
                        if args.contains(&"--extract") {
                            assert_eq!(name, runtime::Tool::Import.unit(APP));
                            assert!(args.contains(&"--gzip"));
                            if *self.import_times_out.lock().unwrap() {
                                *self.tool_running.lock().unwrap() = Some(name.to_owned());
                                return Err(io::Error::from(io::ErrorKind::TimedOut));
                            }
                            assert_eq!(args.last(), storage::volume(APP, false).to_str().as_ref());
                            let mut file = command.input_file().unwrap();
                            let mut bytes = Vec::new();
                            file.read_to_end(&mut bytes)?;
                            assert_eq!(bytes, volume_tar());
                        }
                        true
                    }
                }
                "/usr/sbin/runuser" => {
                    assert!(args.contains(&"--unix-socket"));
                    assert!(args.contains(&"/usr/bin/curl"));
                    assert!(args.iter().any(|arg| arg.ends_with("-probe.sock")));
                    if args.contains(&"--head") {
                        !*self.relay_down.lock().unwrap()
                    } else {
                        assert!(args.last().is_some_and(|url| {
                            url.ends_with("/ghost/api/admin/authentication/setup/")
                                || url.ends_with("/rest/settings")
                        }));
                        return Ok(result(0, self.setup_reply.lock().unwrap().clone()));
                    }
                }
                "/usr/bin/journalctl" => {
                    assert!(args.contains(&"--lines=100"));
                    assert!(args.contains(&"--no-pager"));
                    assert!(args.contains(&runtime::unit(APP).as_str()));
                    return Ok(result(0, "unit log\n"));
                }
                "/usr/bin/pgrep" => return Ok(result(1, [])),
                program => panic!("unexpected command {program} {args:?}"),
            };
            Ok(result(i32::from(!successful), []))
        })
    }
}

struct Fixture {
    root: tempfile::TempDir,
    ops: Operations,
    runner: Arc<Runner>,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for dir in ["etc/nginx/lpanel/sites", "var/lib", "run"] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        let fs = FsRoot::new(root.path())
            .unwrap()
            .with_mount_usage(|_| Ok([16 << 30, 8 << 30, 1_000_000, 500_000]));
        let web_gid = if nix::unistd::geteuid().is_root() {
            33
        } else {
            agent_owner().gid
        };
        fs.write_atomic(
            "/etc/group",
            format!("www-data:x:{web_gid}:\n").as_bytes(),
            0o644,
            agent_owner(),
        )
        .unwrap();
        let runner = Arc::new(Runner {
            services: HostedServices::new(root.path()),
            root: root.path().to_owned(),
            description: Mutex::default(),
            refuse_candidate: Mutex::default(),
            reject_publication: Mutex::default(),
            publication_dependencies: Mutex::default(),
            relay_down: Mutex::default(),
            setup_reply: Mutex::default(),
            backup_size: Mutex::default(),
            import_times_out: Mutex::default(),
            tool_running: Mutex::default(),
            refuse_tool_stop: Mutex::default(),
            commands: Mutex::default(),
        });
        let mut ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
        ops.app_store_test_quota = true;
        ops.acme = Ok(Arc::new(Issuer(fs)));
        Self { root, ops, runner }
    }

    fn path(&self, path: impl AsRef<Path>) -> PathBuf {
        self.root
            .path()
            .join(path.as_ref().strip_prefix("/").unwrap())
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    async fn request(&self, params: Value) -> Result<Value, ResponseError> {
        dispatch_with_env(
            &self.ops,
            params.as_object().unwrap(),
            Self::deadline(),
            system_domains,
        )
        .await
    }

    fn enable(&self) {
        self.ops
            .fs
            .durable_private_directory(Path::new(STATE))
            .unwrap();
        self.ops
            .fs
            .write_atomic(
                Path::new(STATE).join("enabled"),
                b"enabled\n",
                0o600,
                agent_owner(),
            )
            .unwrap();
    }

    fn record(&self, app: App, state: &Deployment) {
        self.ops
            .fs
            .write_atomic(
                manifest(app),
                &serde_json::to_vec(state).unwrap(),
                0o600,
                agent_owner(),
            )
            .unwrap();
        *self.runner.description.lock().unwrap() =
            state.running.then(|| runtime::description(app, state));
    }

    async fn install(&self) {
        self.ops.fs.write_atomic(
            "/etc/passwd",
            b"lpanel-store-ghost:x:997:997:Lpanel app store:/var/lib/lpanel-app-store/ghost:/usr/sbin/nologin\n",
            0o644, agent_owner(),
        ).unwrap();
        self.enable();
        self.request(json!({"action": "install", "app": APP, "domain": "blog.example.test"}))
            .await
            .unwrap();
    }

    fn stage_update(&self) -> Deployment {
        let mut state = deployment(&self.ops.fs, APP, system_domains)
            .unwrap()
            .unwrap();
        state.image = format!(
            "{}@sha256:{}",
            catalog::entry(APP).repository,
            "1".repeat(64)
        );
        self.record(APP, &state);
        state
    }
}

#[test]
fn catalog_uses_distinct_pinned_images_and_private_ports() {
    for app in App::ALL {
        let entry = catalog::entry(app);
        app_store::image(&entry.image(), entry.repository).unwrap();
        assert!(
            catalog::environment(app, "apps.example.test")
                .iter()
                .any(|var| var.ends_with("=127.0.0.1"))
        );

        let runtime = runtime::start(app, &sample());
        let arguments = runtime
            .args
            .iter()
            .map(|arg| arg.to_str().unwrap())
            .collect::<Vec<_>>();
        assert!(arguments.contains(&format!("--uid={}", user(app)).as_str()));
        assert!(arguments.contains(&"--property=Type=notify"));
        assert!(arguments.contains(&"--property=MemoryMax=1536M"));
        assert!(arguments.contains(&"--property=CPUQuota=100%"));
        assert!(arguments.contains(&"--property=TasksMax=384"));
    }
}

#[tokio::test]
async fn orphaned_vhost_prevents_confirmation_that_a_domain_is_unused() {
    let fixture = Fixture::new();
    fixture.enable();
    let inspect = json!({"action": "deployment", "app": APP});
    assert_eq!(
        fixture.request(inspect.clone()).await.unwrap(),
        json!({"domain": null})
    );
    fs::write(fixture.path(vhost(APP)), render_vhost(APP, &sample())).unwrap();
    assert!(fixture.request(inspect.clone()).await.is_err());
    assert!(
        fixture
            .request(json!({"action": "remove", "app": APP}))
            .await
            .is_err()
    );
    fixture.record(APP, &sample());
    assert_eq!(
        fixture.request(inspect).await.unwrap(),
        json!({"domain": "blog.example.test"})
    );
}

#[test]
fn nginx_authenticates_setup_and_routes_to_the_selected_socket() {
    let mut state = sample();
    let rendered = render_vhost(APP, &state);
    assert!(rendered.contains("server_name blog.example.test;"));
    assert!(rendered.contains("return 308 https://blog.example.test$request_uri;"));
    assert!(
        rendered.contains("ssl_certificate /var/lib/lpanel-agent/app-store/ghost/fullchain.pem;")
    );
    assert!(rendered.contains("auth_basic_user_file /etc/nginx/lpanel/app-store-auth/ghost;"));
    assert!(rendered.contains("proxy_set_header Authorization \"\";"));
    assert!(
        rendered
            .contains("proxy_pass http://unix:/var/lib/lpanel-app-store/ghost-ingress/a.sock:;")
    );
    assert!(!rendered.contains("fixture-setup-password"));

    state.setup_password = None;
    state.blue = false;
    let rendered = render_vhost(APP, &state);
    assert!(!rendered.contains("auth_basic"));
    assert!(rendered.contains("ghost-ingress/b.sock"));

    state.running = false;
    let rendered = render_vhost(APP, &state);
    assert!(rendered.contains("return 503;"));
    assert!(!rendered.contains("proxy_pass"));
}

#[tokio::test]
async fn refuses_unenabled_mutations_and_never_uses_a_caller_image() {
    let fixture = Fixture::new();
    let status = fixture.request(json!({"action": "status"})).await.unwrap();
    assert_eq!(status["enabled"], false);
    let entries = status["entries"].as_array().unwrap();
    assert_eq!(entries.len(), App::ALL.len());
    assert!(entries.iter().all(|entry| entry["backup"] == false));

    let request = json!({"action": "install", "app": APP, "domain": "blog.example.test"});
    assert!(matches!(
        fixture.request(request.clone()).await.unwrap_err().code,
        ErrorCode::Conflict
    ));
    let mut malformed = request;
    malformed["image"] = json!("unknown.test/a");
    assert!(matches!(
        fixture.request(malformed).await.unwrap_err().code,
        ErrorCode::Validation
    ));
    assert!(matches!(
        fixture
            .request(json!({"action": "install", "app": APP, "domain": "admin.system.test"}))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Validation
    ));
    assert!(fixture.runner.commands.lock().unwrap().is_empty());
}

#[tokio::test]
async fn nginx_failure_reverts_the_vhost_setup_secret_and_certificate() {
    let fixture = Fixture::new();
    let state = sample();
    let cert = issue(&fixture.ops, &state.domain, Fixture::deadline())
        .await
        .unwrap();
    *fixture.runner.reject_publication.lock().unwrap() = true;
    assert!(
        publish(
            &fixture.ops,
            APP,
            Some(&state),
            Some(cert),
            Fixture::deadline(),
            system_domains,
        )
        .await
        .is_err()
    );
    for path in [
        manifest(APP),
        vhost(APP),
        credentials(APP),
        certificate(APP, "privkey.pem"),
    ] {
        assert!(!fixture.path(path).exists());
    }
    let cert = issue(&fixture.ops, &state.domain, Fixture::deadline())
        .await
        .unwrap();
    publish(
        &fixture.ops,
        APP,
        Some(&state),
        Some(cert),
        Fixture::deadline(),
        system_domains,
    )
    .await
    .unwrap();
    assert_eq!(
        deployment(&fixture.ops.fs, APP, system_domains)
            .unwrap()
            .unwrap()
            .domain,
        state.domain
    );
    let htpasswd = fs::read_to_string(fixture.path(credentials(APP))).unwrap();
    assert!(htpasswd.starts_with("setup:$6$"));
    assert!(!htpasswd.contains(state.setup_password.as_ref().unwrap()));
    let paths = fixture.runner.publication_dependencies.lock().unwrap();
    for path in [
        vhost(APP),
        certificate(APP, "fullchain.pem"),
        certificate(APP, "privkey.pem"),
        credentials(APP),
        PathBuf::from(crate::config_txn::NGINX_PROBE_CONFIG),
    ] {
        assert!(
            paths.contains(&path),
            "missing nginx reload dependency {path:?}"
        );
    }
}

#[tokio::test]
async fn failed_candidate_start_recovers_the_old_volume_and_published_generation() {
    // The provisioning path changes ownership to the fixture's dedicated UID.
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let fixture = Fixture::new();
    fixture.install().await;
    let installed = fixture.stage_update();
    let vhost_bytes = fs::read(fixture.path(vhost(APP))).unwrap();
    *fixture.runner.refuse_candidate.lock().unwrap() = Some(" b".into());

    let error = fixture
        .request(json!({"action": "update", "app": APP}))
        .await
        .unwrap_err();
    assert!(error.message.contains("did not start"));
    assert_eq!(fs::read(fixture.path(vhost(APP))).unwrap(), vhost_bytes);
    assert_eq!(
        *fixture.runner.description.lock().unwrap(),
        Some(runtime::description(APP, &installed))
    );
    assert_eq!(
        fs::read(fixture.path(backup_path(APP))).unwrap(),
        volume_tar()
    );
    let commands = fixture.runner.commands.lock().unwrap();
    assert!(commands.iter().any(|cmd| {
        cmd.args.iter().any(|arg| arg == "--extract")
            && cmd
                .args
                .last()
                .is_some_and(|arg| arg == storage::volume(APP, false).as_os_str())
    }));
    assert!(commands.iter().any(|cmd| {
        cmd.args.iter().any(|arg| arg == "--create")
            && cmd
                .args
                .iter()
                .any(|arg| arg == storage::volume(APP, true).as_os_str())
    }));
}

#[tokio::test]
async fn stopped_app_stays_stopped_after_update_and_removal_keeps_its_backup() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let fixture = Fixture::new();
    fixture.install().await;
    fixture
        .request(json!({"action": "stop", "app": APP}))
        .await
        .unwrap();
    fixture.stage_update();

    fixture
        .request(json!({"action": "update", "app": APP}))
        .await
        .unwrap();
    let updated = deployment(&fixture.ops.fs, APP, system_domains)
        .unwrap()
        .unwrap();
    assert_eq!(updated.image, catalog::entry(APP).image());
    assert!(!updated.running);
    assert!(!updated.blue);
    assert!(fixture.runner.description.lock().unwrap().is_none());
    assert!(
        fs::read_to_string(fixture.path(vhost(APP)))
            .unwrap()
            .contains("return 503;")
    );

    fixture
        .request(json!({"action": "start", "app": APP}))
        .await
        .unwrap();
    assert!(fixture.runner.description.lock().unwrap().is_some());
    fixture
        .request(json!({"action": "remove", "app": APP}))
        .await
        .unwrap();
    assert!(fixture.runner.description.lock().unwrap().is_none());
    assert!(
        deployment(&fixture.ops.fs, APP, system_domains)
            .unwrap()
            .is_none()
    );
    assert!(!fixture.path(vhost(APP)).exists());
    assert!(!fixture.path(cleanup_path(APP)).exists());
    assert_eq!(
        fs::read(fixture.path(backup_path(APP))).unwrap(),
        volume_tar()
    );
}

#[tokio::test]
async fn publish_requires_an_explicit_setup_confirmation_from_each_app() {
    let cases: [(App, &[u8], &[u8]); 3] = [
        (App::Ghost, b"{\"setup\":[{\"status\":false}]}\n200", b"{\"setup\":[{\"status\":true}]}\n200"),
        (App::N8n, b"{\"data\":{\"previewMode\":false,\"userManagement\":{\"showSetupOnFirstLoad\":true}}}\n200",
            b"{\"data\":{\"previewMode\":false,\"userManagement\":{\"showSetupOnFirstLoad\":false}}}\n200"),
        (App::UptimeKuma, b"setup required\n", b"initialized\n"),
    ];
    for (app, incomplete, complete) in cases {
        let fixture = Fixture::new();
        fixture.enable();
        let state = Deployment {
            image: catalog::entry(app).image(),
            ..sample()
        };
        let tls = issue(&fixture.ops, &state.domain, Fixture::deadline())
            .await
            .unwrap();
        publish(
            &fixture.ops,
            app,
            Some(&state),
            Some(tls),
            Fixture::deadline(),
            system_domains,
        )
        .await
        .unwrap();
        fixture.record(app, &state);
        let previous_vhost = fs::read(fixture.path(vhost(app))).unwrap();
        let previous_credentials = fs::read(fixture.path(credentials(app))).unwrap();
        let request = json!({"action": "publish", "app": app});

        for reply in [incomplete, b"", b"{\"setup\":[{\"status\":true}]}\n302"] {
            *fixture.runner.setup_reply.lock().unwrap() = reply.to_vec();
            let error = fixture.request(request.clone()).await.unwrap_err();
            assert!(error.message.contains("verify app setup"));
            assert_eq!(fs::read(fixture.path(vhost(app))).unwrap(), previous_vhost);
            assert_eq!(
                fs::read(fixture.path(credentials(app))).unwrap(),
                previous_credentials
            );
            assert!(
                deployment(&fixture.ops.fs, app, system_domains)
                    .unwrap()
                    .unwrap()
                    .setup_password
                    .is_some()
            );
        }

        *fixture.runner.setup_reply.lock().unwrap() = complete.to_vec();
        fixture.request(request).await.unwrap();
        assert!(!fixture.path(credentials(app)).exists());
        assert!(
            !fs::read_to_string(fixture.path(vhost(app)))
                .unwrap()
                .contains("auth_basic")
        );
    }
    assert!(!initialized(App::N8n, b"{\"data\":{\"previewMode\":true,\"userManagement\":{\"showSetupOnFirstLoad\":false}}}\n200"));
}

#[tokio::test]
async fn update_keeps_the_existing_public_deployment_if_the_candidate_needs_setup() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let fixture = Fixture::new();
    fixture.install().await;
    *fixture.runner.setup_reply.lock().unwrap() = b"{\"setup\":[{\"status\":true}]}\n200".to_vec();
    fixture
        .request(json!({"action": "publish", "app": APP}))
        .await
        .unwrap();
    let existing = fixture.stage_update();
    let previous_vhost = fs::read(fixture.path(vhost(APP))).unwrap();

    *fixture.runner.setup_reply.lock().unwrap() = b"{\"setup\":[{\"status\":false}]}\n200".to_vec();
    let error = fixture
        .request(json!({"action": "update", "app": APP}))
        .await
        .unwrap_err();
    assert!(error.message.contains("verify app setup"));
    assert_eq!(fs::read(fixture.path(vhost(APP))).unwrap(), previous_vhost);
    assert_eq!(
        *fixture.runner.description.lock().unwrap(),
        Some(runtime::description(APP, &existing))
    );
}

#[tokio::test]
async fn timed_out_import_blocks_rollback_and_retry_until_the_writer_stops() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let fixture = Fixture::new();
    fixture.install().await;
    let previous = fixture.stage_update();
    let previous_vhost = fs::read(fixture.path(vhost(APP))).unwrap();
    let update = json!({"action": "update", "app": APP});
    *fixture.runner.import_times_out.lock().unwrap() = true;
    *fixture.runner.refuse_tool_stop.lock().unwrap() = true;

    assert!(fixture.request(update.clone()).await.is_err());
    assert_eq!(
        fixture.runner.tool_running.lock().unwrap().as_deref(),
        Some(runtime::Tool::Import.unit(APP).as_str())
    );
    assert!(fixture.runner.description.lock().unwrap().is_none());
    assert_eq!(fs::read(fixture.path(vhost(APP))).unwrap(), previous_vhost);
    assert_eq!(
        deployment(&fixture.ops.fs, APP, system_domains)
            .unwrap()
            .unwrap()
            .image,
        previous.image
    );
    assert!(fixture.ops.app_store_lock.try_lock().is_err());
    *fixture.runner.refuse_tool_stop.lock().unwrap() = false;
    let lock = tokio::time::timeout(Duration::from_secs(5), fixture.ops.app_store_lock.lock())
        .await
        .unwrap();
    assert!(fixture.runner.tool_running.lock().unwrap().is_none());
    assert_eq!(
        *fixture.runner.description.lock().unwrap(),
        Some(runtime::description(APP, &previous))
    );
    drop(lock);

    *fixture.runner.import_times_out.lock().unwrap() = false;
    fixture.request(update).await.unwrap();
    assert!(
        !deployment(&fixture.ops.fs, APP, system_domains)
            .unwrap()
            .unwrap()
            .blue
    );
}

#[tokio::test]
async fn retry_revokes_a_stale_tool_gate_and_rejects_a_populated_cgroup() {
    let fixture = Fixture::new();
    fixture.enable();
    let gate = tool_gates(APP).join("previous-attempt");
    fixture
        .ops
        .fs
        .durable_private_directory(&tool_gates(APP))
        .unwrap();
    fixture
        .ops
        .fs
        .write_atomic(&gate, b"", 0o600, agent_owner())
        .unwrap();
    let events = Path::new("/sys/fs/cgroup/system.slice")
        .join(runtime::Tool::General.unit(APP))
        .join("cgroup.events");
    fs::create_dir_all(fixture.path(events.parent().unwrap())).unwrap();
    fixture
        .ops
        .fs
        .write_atomic(&events, b"populated 1\n", 0o644, agent_owner())
        .unwrap();

    let error = fixture
        .request(json!({"action": "start", "app": APP}))
        .await
        .unwrap_err();
    assert!(
        error
            .message
            .contains("previous app store tool is still running")
    );
    assert!(!fixture.path(gate).exists());
    fixture
        .ops
        .fs
        .write_atomic(&events, b"populated 0\n", 0o644, agent_owner())
        .unwrap();
    settle_tool(&fixture.ops, APP, Fixture::deadline())
        .await
        .unwrap();
}

#[tokio::test]
async fn maintenance_restarts_an_active_service_with_a_dead_ingress_relay() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let fixture = Fixture::new();
    fixture.install().await;
    let active = |status: Value| {
        status["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["app"] == json!(APP))
            .unwrap()["installed"]["active"]
            .as_bool()
            .unwrap()
    };
    let status = json!({"action": "status"});
    assert!(active(fixture.request(status.clone()).await.unwrap()));
    *fixture.runner.relay_down.lock().unwrap() = true;
    assert!(!active(fixture.request(status.clone()).await.unwrap()));
    assert!(fixture.runner.description.lock().unwrap().is_some());
    maintain_app(&fixture.ops, APP, false, system_domains)
        .await
        .unwrap();
    assert!(active(fixture.request(status).await.unwrap()));
    assert!(fixture.runner.commands.lock().unwrap().iter().any(|cmd| {
        cmd.program == "/usr/bin/systemctl"
            && cmd.args[0] == "stop"
            && cmd
                .args
                .last()
                .is_some_and(|arg| arg == runtime::unit(APP).as_str())
    }));
}

#[tokio::test]
async fn backup_budget_protects_the_old_archive_and_running_deployment() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.install().await;
    fixture
        .request(json!({"action": "backup", "app": APP}))
        .await
        .unwrap();
    let previous = fs::read(fixture.path(backup_path(APP))).unwrap();
    fixture.runner.commands.lock().unwrap().clear();
    let remove = json!({"action": "remove", "app": APP});

    fixture.ops.fs = fixture
        .ops
        .fs
        .clone()
        .with_mount_usage(|_| Ok([16 << 30, 1 << 30, 1_000_000, 500_000]));
    assert!(
        fixture
            .request(remove.clone())
            .await
            .unwrap_err()
            .message
            .contains("Insufficient")
    );
    assert!(!fixture.runner.commands.lock().unwrap().iter().any(|cmd| {
        cmd.args.first().is_some_and(|arg| arg == "stop")
            && cmd
                .args
                .last()
                .is_some_and(|arg| arg == runtime::unit(APP).as_str())
    }));
    fixture.ops.fs = fixture
        .ops
        .fs
        .clone()
        .with_mount_usage(|_| Ok([16 << 30, 8 << 30, 1_000_000, 500_000]));
    *fixture.runner.backup_size.lock().unwrap() = Some(storage::archive_limit(1024) + 1);
    assert!(
        fixture
            .request(remove)
            .await
            .unwrap_err()
            .message
            .contains("storage budget")
    );
    assert_eq!(fs::read(fixture.path(backup_path(APP))).unwrap(), previous);
    assert!(
        !fixture
            .path(Path::new(STATE).join(".ghost-volume-export"))
            .exists()
    );
    assert!(fixture.path(vhost(APP)).exists());
    assert!(fixture.runner.description.lock().unwrap().is_some());
}

#[tokio::test]
async fn update_checks_candidate_mount_space_and_inodes_before_import() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.install().await;
    let previous = fixture.stage_update();
    fixture.runner.commands.lock().unwrap().clear();
    fn limited_bytes(path: &str) -> io::Result<[u64; 4]> {
        let available = if path == STATE {
            8 << 30
        } else {
            (1 << 30) + 2048
        };
        Ok([8 << 30, available, 1_000_000, 500_000])
    }
    fn limited_inodes(path: &str) -> io::Result<[u64; 4]> {
        let free = if path == STATE { 500_000 } else { 101_000 };
        Ok([16 << 30, 8 << 30, 1_000_000, free])
    }
    for usage in [limited_bytes as fn(&str) -> _, limited_inodes] {
        fixture.ops.fs = fixture.ops.fs.clone().with_mount_usage(usage);
        let error = fixture
            .request(json!({"action": "update", "app": APP}))
            .await
            .unwrap_err();
        assert!(error.message.contains("second copy"));
        assert_eq!(
            *fixture.runner.description.lock().unwrap(),
            Some(runtime::description(APP, &previous))
        );
        assert!(!fixture.path(backup_path(APP)).exists());
        let commands = fixture.runner.commands.lock().unwrap();
        assert!(!commands.iter().any(|cmd| {
            cmd.args
                .iter()
                .any(|arg| arg == "--extract" || arg == "--create")
        }));
        assert!(!commands.iter().any(|cmd| {
            cmd.args.first().is_some_and(|arg| arg == "stop")
                && cmd
                    .args
                    .last()
                    .is_some_and(|arg| arg == runtime::unit(APP).as_str())
        }));
    }
}

#[tokio::test]
async fn first_install_failure_exposes_bounded_unit_logs_without_a_deployment() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let fixture = Fixture::new();
    fixture.enable();
    fixture.ops.fs.write_atomic(
        "/etc/passwd",
        b"lpanel-store-ghost:x:997:997:Lpanel app store:/var/lib/lpanel-app-store/ghost:/usr/sbin/nologin\n",
        0o644, agent_owner(),
    ).unwrap();
    assert!(
        fixture
            .request(json!({"action": "logs", "app": APP}))
            .await
            .is_err()
    );
    *fixture.runner.refuse_candidate.lock().unwrap() = Some("a".into());
    let error = fixture
        .request(json!({"action": "install", "app": APP, "domain": "blog.example.test"}))
        .await
        .unwrap_err();
    assert!(!fixture.path(manifest(APP)).exists());
    let status = fixture.request(json!({"action": "status"})).await.unwrap();
    assert!(status["entries"].as_array().unwrap().iter().any(|entry| {
        entry["app"] == "ghost" && entry["installed"].is_null() && entry["logs_available"] == true
    }));
    let logs = fixture
        .request(json!({"action": "logs", "app": APP}))
        .await
        .unwrap();
    assert!(logs["text"].as_str().unwrap().contains(&error.message));
    assert!(logs["text"].as_str().unwrap().contains("unit log"));
}

#[tokio::test]
async fn interrupted_ingress_creation_recovers_an_app_owned_private_directory() {
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let fixture = Fixture::new();
    fixture
        .ops
        .fs
        .ensure_public_directory(Path::new(HOMES))
        .unwrap();
    let path = ingress(APP);
    directory(&fixture.ops.fs, &path, 997, 33, 0o700).unwrap();
    directory(&fixture.ops.fs, &path, 997, 33, 0o2750).unwrap();
    let metadata = fs::metadata(fixture.path(&path)).unwrap();
    assert_eq!(
        (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777),
        (997, 33, 0o2750)
    );
}
