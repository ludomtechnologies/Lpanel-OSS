use std::{
    collections::HashMap,
    future::Future,
    os::fd::AsRawFd,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, chown, symlink},
        process::ExitStatusExt,
    },
    path::PathBuf,
    pin::Pin,
    process::{ExitStatus, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use nix::unistd::geteuid;
use ring::digest::digest;
use tokio::sync::oneshot;

use super::*;
use crate::{
    command::{CommandRunner, RealRunner, test_support::HostedServices},
    database::tests::FakeSession,
    fs_root::FsRoot,
};

const PASSWORD: &str = "a password for tests";
const ARCHIVE: &[u8] = b"fake release archive";
const DOCROOT: &str = "home/alice/web/example.com/public_html";
const SITE: &str = "home/alice/web/example.com";
const VHOST: &str = "etc/nginx/lpanel/sites/example.com.conf";
const RECIPE: &str = include_str!("../../recipes/fixtures/engine.toml");
const PLAN_LIMITS: lpanel_proto::validate::AppQueueLimits =
    lpanel_proto::validate::AppQueueLimits {
        memory_mb: 192,
        cpu_percent: 40,
        tasks_max: 19,
    };

#[derive(Clone, Copy, Default)]
enum Failure {
    #[default]
    None,
    Checksum,
    Nginx,
    WriterSymlink,
    LaravelMigration,
    LaravelPlatform,
}

struct Runner {
    services: HostedServices,
    root: PathBuf,
    calls: Mutex<Vec<Command>>,
    cron_gate: Mutex<Option<CronGate>>,
    reload_gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    cron_scope_active: AtomicBool,
    queue: Mutex<FakeArtisan>,
    scheduler: Mutex<FakeArtisan>,
    queue_stop_gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    failure: Failure,
}

#[derive(Default)]
struct FakeArtisan {
    hold_workers: bool,
    start_times_out: bool,
    stop_fails: bool,
    active: HashMap<String, PathBuf>,
    launches: usize,
}

struct CronGate {
    site: &'static str,
    started: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

impl Runner {
    fn artisan_jobs(&self, unit: &str) -> Option<&Mutex<FakeArtisan>> {
        if unit.starts_with("lpanel-queue-") || unit.starts_with("lpanel-laravel-queue-") {
            Some(&self.queue)
        } else if unit.starts_with("lpanel-laravel-schedule-") {
            Some(&self.scheduler)
        } else {
            None
        }
    }

    fn check_php_config(&self, argv: &[&str]) {
        let php = argv
            .iter()
            .position(|arg| *arg == "/usr/bin/php8.3")
            .unwrap();
        assert_eq!(argv[php + 1], "-c");
        assert_eq!(
            Path::new(argv[php + 2]),
            self.root.join("etc/php/8.3/fpm/php.ini")
        );
        let scan = format!(
            "PHP_INI_SCAN_DIR={}",
            self.root.join("etc/php/8.3/fpm/conf.d").display()
        );
        assert!(
            argv.iter()
                .any(|arg| arg.strip_prefix("--setenv=").unwrap_or(arg) == scan)
        );
        assert!(!argv.contains(&"/usr/bin/php"));
    }

    fn checking_new_project(&self, published: bool) -> bool {
        let path = self
            .root
            .join("var/lib/lpanel-agent/app-install-pending/alice.json");
        let Ok(bytes) = fs::read(path) else {
            return false;
        };
        let pending: Value = serde_json::from_slice(&bytes).unwrap();
        let Some(id) = pending["project"]
            .as_str()
            .filter(|_| pending["path"] == "/")
        else {
            return false;
        };
        let project = format!(".lpanel-app-{id}");
        let Ok(vhost) = fs::read_to_string(self.root.join(VHOST)) else {
            return false;
        };
        let uses_project = vhost.contains(&format!("/{project}/public;"));
        if uses_project {
            assert_eq!(self.root.join(SITE).join(&project).exists(), published);
            assert!(!self.root.join(DOCROOT).join("public/index.php").exists());
        }
        uses_project
    }
}

impl CommandRunner for Runner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(command.clone());
            let argv: Vec<_> = command
                .args
                .iter()
                .map(|arg| arg.to_str().unwrap())
                .collect();
            let mut output = Output {
                status: ExitStatus::from_raw(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            };
            match command.program.to_str().unwrap() {
                "/usr/bin/systemd-run"
                    if !argv.contains(&"--scope") && argv.contains(&"schedule:run") =>
                {
                    let workdir = argv
                        .iter()
                        .find_map(|arg| arg.strip_prefix("--working-directory="))
                        .unwrap();
                    let owner = fs::metadata(workdir)?;
                    assert!(argv.contains(&format!("--uid={}", owner.uid()).as_str()));
                    assert!(argv.contains(&format!("--gid={}", owner.gid()).as_str()));
                    assert!(argv.contains(&"--property=NoNewPrivileges=yes"));
                    assert!(argv.contains(&"--property=MemoryMax=192M"));
                    assert!(argv.contains(&"--property=CPUQuota=40%"));
                    assert!(argv.contains(&"--property=TasksMax=19"));
                    assert!(argv.contains(&"--property=Type=exec"));
                    assert!(argv.contains(&"--property=ExitType=cgroup"));
                    self.check_php_config(&argv);
                    let unit = argv
                        .iter()
                        .find_map(|arg| arg.strip_prefix("--unit="))
                        .unwrap();
                    let gate = argv
                        .iter()
                        .find_map(|arg| arg.strip_prefix("--property=ConditionPathExists="))
                        .map(PathBuf::from)
                        .unwrap();
                    assert!(gate.is_file());
                    assert!(Path::new(workdir).join(".env").is_file());
                    let mut jobs = self.artisan_jobs(unit).unwrap().lock().unwrap();
                    jobs.launches += 1;
                    if jobs.hold_workers || jobs.start_times_out {
                        jobs.active.insert(unit.to_owned(), gate);
                    }
                    if jobs.start_times_out {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "start outcome unknown",
                        ));
                    }
                }
                "/usr/bin/systemd-run" => {
                    let cwd = argv
                        .iter()
                        .find_map(|arg| arg.strip_prefix("--chdir="))
                        .unwrap();
                    let cwd = Path::new(cwd);
                    assert!(argv.contains(&"--scope"));
                    assert!(argv.contains(&"--no-new-privs"));
                    assert!(argv.contains(&"--clear-groups"));
                    assert!(argv.iter().any(|arg| arg.starts_with("--reuid=")));
                    assert!(
                        argv.iter()
                            .any(|arg| arg.starts_with("--property=MemoryMax="))
                    );
                    assert!(
                        argv.iter()
                            .any(|arg| arg.starts_with("--property=RuntimeMaxSec="))
                    );
                    // These are accepted by Bookworm's systemd 252 scope API.
                    assert_eq!(
                        argv.iter()
                            .filter_map(|arg| arg.strip_prefix("--property=")?.split_once('='))
                            .map(|(name, _)| name)
                            .collect::<Vec<_>>(),
                        ["MemoryMax", "RuntimeMaxSec", "TasksMax", "TimeoutStopSec"]
                    );
                    assert!(!format!("{command:?}").contains(PASSWORD));
                    if argv.contains(&"/usr/bin/curl") {
                        use std::io::Write as _;
                        let owner = fs::metadata(self.root.join(DOCROOT))?;
                        assert!(argv.contains(&format!("--reuid={}", owner.uid()).as_str()));
                        assert!(argv.contains(&format!("--regid={}", owner.gid()).as_str()));
                        assert!(argv.contains(&"--max-time"));
                        let mut file = command.output_file().unwrap();
                        if argv.last().unwrap().ends_with(".sha256") {
                            assert!(argv.contains(&"--fsize=8192:8192"));
                            let expected = if matches!(self.failure, Failure::Checksum) {
                                HEXLOWER.encode(&[0; 32])
                            } else {
                                HEXLOWER.encode(digest(&SHA256, ARCHIVE).as_ref())
                            };
                            writeln!(file, "{expected} *fixture.tar.gz")?;
                        } else {
                            assert!(argv.contains(&"--fsize=134217728:134217728"));
                            file.write_all(ARCHIVE)?;
                        }
                    } else if argv.contains(&"/usr/bin/tar") {
                        let archive =
                            argv[argv.iter().position(|arg| *arg == "--file").unwrap() + 1];
                        assert_eq!(fs::read(archive)?, ARCHIVE);
                        fs::create_dir(cwd.join("public"))?;
                        if geteuid().is_root() {
                            let owner = fs::metadata(cwd)?;
                            chown(cwd.join("public"), Some(owner.uid()), Some(owner.gid()))?;
                        }
                        fs::write(cwd.join("public/index.php"), b"fixture")?;
                        fs::create_dir(cwd.join("installation"))?;
                        if matches!(self.failure, Failure::WriterSymlink) {
                            symlink(self.root.join("outside"), cwd.join(".env"))?;
                        }
                    } else if argv
                        .iter()
                        .any(|arg| arg.ends_with("/laravel-composer.php"))
                    {
                        let project_args = &argv[argv.len() - 3..];
                        assert_eq!(project_args[1], "^12.0");
                        assert_eq!(project_args[2], "8.3");
                        self.check_php_config(&argv);
                        let launcher = Path::new(project_args[0]);
                        assert_eq!(launcher.parent(), cwd.parent());
                        assert_eq!(fs::metadata(launcher)?.mode() & 0o777, 0o440);
                        assert_eq!(
                            fs::read(launcher)?,
                            include_bytes!("../../recipes/laravel-composer.php")
                        );
                        if matches!(self.failure, Failure::LaravelPlatform) {
                            output.status = ExitStatus::from_raw(1 << 8);
                            output.stderr = b"PHP platform requirement failed".to_vec();
                            return Ok(output);
                        }
                        fs::create_dir(cwd.join("public"))?;
                        if geteuid().is_root() {
                            let owner = fs::metadata(cwd)?;
                            chown(cwd.join("public"), Some(owner.uid()), Some(owner.gid()))?;
                        }
                        fs::write(cwd.join("public/index.php"), b"laravel")?;
                        output.stdout = b"LPANEL_LARAVEL_VERSION=v12.0.1\n".to_vec();
                    } else if argv.contains(&"/usr/bin/rm") {
                        fs::remove_dir(cwd.join(argv.last().unwrap()))?;
                    } else {
                        if argv.contains(&"/usr/bin/php8.3") {
                            self.check_php_config(&argv);
                        } else {
                            assert!(argv.contains(&"/usr/bin/php"));
                        }
                        if argv.contains(&"key:generate") {
                            let path = cwd.join(".env");
                            let env = fs::read_to_string(&path)?;
                            assert!(env.lines().any(|line| line == "APP_KEY="));
                            fs::write(path, env.replace("APP_KEY=\n", "APP_KEY=base64:test\n"))?;
                        }
                        if argv.contains(&"migrate") {
                            assert!(argv.contains(&"--force"));
                            assert!(
                                fs::read_to_string(cwd.join(".env"))?
                                    .contains("APP_KEY=base64:test")
                            );
                            if matches!(self.failure, Failure::LaravelMigration) {
                                output.status = ExitStatus::from_raw(1 << 8);
                            }
                        }
                        if argv.contains(&"schedule:run") {
                            let gate = {
                                let mut pending = self.cron_gate.lock().unwrap();
                                pending
                                    .as_ref()
                                    .is_some_and(|gate| cwd.starts_with(self.root.join(gate.site)))
                                    .then(|| pending.take().unwrap())
                            };
                            if let Some(gate) = gate {
                                gate.started.send(()).unwrap();
                                gate.resume.await.unwrap();
                            }
                        }
                    }
                }
                "/usr/bin/pgrep" => output.status = ExitStatus::from_raw(1 << 8),
                "/usr/sbin/nginx" => {
                    if self.checking_new_project(false) && matches!(self.failure, Failure::Nginx) {
                        output.status = ExitStatus::from_raw(1 << 8);
                    }
                }
                program if program.starts_with("/usr/sbin/php-fpm") => (),
                "/usr/bin/systemd-analyze" => {
                    assert_eq!(&argv[..2], ["verify", "--"]);
                    for path in &argv[2..] {
                        let contents =
                            fs::read_to_string(self.root.join(path.trim_start_matches('/')))?;
                        assert!(contents.contains("ExecStart=/usr/bin/php8."));
                    }
                }
                "/usr/bin/systemctl"
                    if argv[0] == "start" && argv.last().unwrap().starts_with("lpanel-queue-") =>
                {
                    let unit = argv.last().unwrap();
                    let contents =
                        fs::read_to_string(self.root.join("etc/systemd/system").join(unit))?;
                    let project = contents
                        .lines()
                        .find_map(|line| line.strip_prefix("WorkingDirectory=/"))
                        .unwrap();
                    assert!(self.root.join(project).join(".env").is_file());
                    let mut queue = self.queue.lock().unwrap();
                    queue.launches += 1;
                    queue
                        .active
                        .insert((*unit).to_owned(), self.root.join(project));
                    if queue.start_times_out {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "start outcome unknown",
                        ));
                    }
                }
                "/usr/bin/systemctl" if argv[0] == "show" => {
                    let response = if let Some(jobs) = self.artisan_jobs(argv.last().unwrap()) {
                        let jobs = jobs.lock().unwrap();
                        if jobs.active.contains_key(*argv.last().unwrap()) {
                            if jobs.start_times_out {
                                "Job=42\nActiveState=activating\nLoadState=loaded\n".to_owned()
                            } else {
                                "Job=\nActiveState=active\nLoadState=loaded\n".to_owned()
                            }
                        } else {
                            "Job=\nActiveState=inactive\nLoadState=not-found\n".to_owned()
                        }
                    } else if argv.last().unwrap().ends_with(".scope") {
                        if self.cron_scope_active.load(Ordering::Relaxed) {
                            "Job=\nActiveState=active\nLoadState=loaded\n".to_owned()
                        } else {
                            "Job=\nActiveState=inactive\nLoadState=not-found\n".to_owned()
                        }
                    } else {
                        format!(
                            "Job=\nActiveState=active\nMainPID={}\nType=notify\nNotifyAccess=main\n",
                            std::process::id()
                        )
                    };
                    output.stdout = response.into_bytes();
                }
                "/usr/bin/systemctl" if argv[0] == "is-enabled" => {
                    output.stdout = b"enabled\n".to_vec();
                }
                "/usr/bin/systemctl" if argv[0] == "reload" => {
                    self.checking_new_project(true);
                    let gate = self.reload_gate.lock().unwrap().take();
                    if let Some((started, resume)) = gate {
                        started.send(()).unwrap();
                        resume.await.unwrap();
                    }
                }
                "/usr/bin/systemctl"
                    if argv[0] == "stop" && self.artisan_jobs(argv.last().unwrap()).is_some() =>
                {
                    let gate = self.queue_stop_gate.lock().unwrap().take();
                    if let Some((started, resume)) = gate {
                        started.send(()).unwrap();
                        resume.await.unwrap();
                    }
                    for &unit in &argv[2..] {
                        let mut jobs = self.artisan_jobs(unit).unwrap().lock().unwrap();
                        if unit.starts_with("lpanel-laravel-")
                            && let Some(gate) = jobs.active.get(unit)
                        {
                            assert!(!gate.exists());
                        }
                        if jobs.stop_fails {
                            output.status = ExitStatus::from_raw(1 << 8);
                        } else {
                            jobs.active.remove(unit);
                        }
                    }
                }
                "/usr/bin/systemctl"
                    if argv[0] == "stop" && argv.last().unwrap().ends_with(".scope") =>
                {
                    self.cron_scope_active.store(false, Ordering::Relaxed);
                }
                "/usr/bin/systemctl" => (),
                _ => panic!("unexpected command {command:?}"),
            }
            self.services.applied(command, &output)?;
            Ok(output)
        })
    }
}

struct Fixture {
    root: tempfile::TempDir,
    ops: Operations,
    runner: Arc<Runner>,
}

impl Fixture {
    fn new(failure: Failure) -> Self {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        drop(fs.lock_configuration().unwrap());
        for directory in ["home", "etc/nginx/lpanel/sites", "var/lib/lpanel/backups"] {
            std::fs::create_dir_all(root.path().join(directory)).unwrap();
        }
        std::fs::set_permissions(
            root.path().join("var/lib/lpanel/backups"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        add_hosted_site(&fs, "alice", "example.com", 23001);
        std::fs::create_dir_all(root.path().join("usr/bin")).unwrap();
        fs.write_atomic("/usr/bin/git", b"fake git", 0o755, site::agent_owner())
            .unwrap();
        std::fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
        let runner = Arc::new(Runner {
            services: HostedServices::new(root.path()),
            root: root.path().to_owned(),
            calls: Mutex::default(),
            cron_gate: Mutex::default(),
            reload_gate: Mutex::default(),
            cron_scope_active: AtomicBool::default(),
            queue: Mutex::default(),
            scheduler: Mutex::default(),
            queue_stop_gate: Mutex::default(),
            failure,
        });
        let mut ops = Operations::new(fs, runner.clone(), Default::default());
        ops.database_session = Some(Arc::new(tokio::sync::Mutex::new(FakeSession::quick_app(
            false,
        ))));
        Self { root, ops, runner }
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.path().join(path)
    }

    fn manifest(&self) -> Installed {
        state::read(
            &self.ops.fs,
            &state::install_file("alice", "example.com", "/"),
        )
        .unwrap()
        .unwrap()
    }

    fn project(&self) -> PathBuf {
        self.at(SITE)
            .join(app_root(self.manifest().project.as_deref(), None))
    }

    fn cron_runs(&self) -> usize {
        self.cron_runs_in("home")
    }

    fn cron_runs_in(&self, path: &str) -> usize {
        let home = self.at(path);
        self.runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|command| {
                command.args.iter().any(|arg| arg == "schedule:run")
                    && command.args.iter().any(|arg| {
                        arg.to_str()
                            .and_then(|arg| {
                                arg.strip_prefix("--chdir=")
                                    .or_else(|| arg.strip_prefix("--working-directory="))
                            })
                            .is_some_and(|cwd| Path::new(cwd).starts_with(&home))
                    })
            })
            .count()
    }

    async fn install(
        &self,
        progress: impl Fn(usize, &'static str) + Send + Sync,
    ) -> Result<Value, ResponseError> {
        install(
            &self.ops,
            params(),
            Zeroizing::new(PASSWORD.to_owned()),
            Recipe::parse(RECIPE).unwrap(),
            progress,
            Instant::now() + INSTALL_TIMEOUT,
        )
        .await
    }

    async fn database_present(&self) -> (bool, bool) {
        let db = self.ops.database_session.as_ref().unwrap().lock().await;
        (db.schema, db.login)
    }

    async fn install_laravel(&self, queue_worker: bool) -> Result<Value, ResponseError> {
        add_php_pool(&self.ops.fs, "alice", "8.3");
        let input = install_params("laravel", "^12.0", queue_worker).unwrap();
        run(
            self.ops.clone(),
            input,
            Zeroizing::new(PASSWORD.to_owned()),
            |_, _| {},
        )
        .await
    }
}

fn add_php_pool(fs: &FsRoot, user: &str, version: &str) {
    let agent = site::agent_owner();
    let config = fs.system_path("/etc/php").join(version).join("fpm");
    std::fs::create_dir_all(config.join("conf.d")).unwrap();
    std::fs::create_dir_all(config.join("pool.d")).unwrap();
    for directory in ["/usr/bin", "/usr/sbin"] {
        std::fs::create_dir_all(fs.system_path(directory)).unwrap();
    }
    fs.write_atomic(
        format!("/etc/php/{version}/fpm/php.ini"),
        b"; FPM runtime",
        0o644,
        agent,
    )
    .unwrap();
    for program in [
        format!("/usr/bin/php{version}"),
        format!("/usr/sbin/php-fpm{version}"),
    ] {
        fs.write_atomic(program, b"fake executable", 0o755, agent)
            .unwrap();
    }
    let pool = templates::render_php_pool(user, version).unwrap();
    fs.write_atomic(pool.path, pool.contents.as_bytes(), 0o644, agent)
        .unwrap();
}

fn add_hosted_site(fs: &FsRoot, user: &str, domain: &str, uid: u32) {
    let agent = site::agent_owner();
    let (owner, web_gid) = if geteuid().is_root() {
        (Owner { uid, gid: uid }, 33)
    } else {
        (agent, agent.gid)
    };
    let append = |path: &'static str, line: &str, mode| {
        let mut records = match std::fs::read(fs.system_path(path)) {
            Ok(records) => records,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("{error}"),
        };
        if path == "/etc/group" && records.is_empty() {
            records.extend_from_slice(format!("www-data:x:{web_gid}:\n").as_bytes());
        }
        records.extend_from_slice(line.as_bytes());
        fs.write_atomic(path, &records, mode, agent).unwrap();
    };
    append(
        "/etc/passwd",
        &format!(
            "{user}:x:{}:{}:Lpanel hosting account:/home/{user}:/usr/sbin/nologin\n",
            owner.uid, owner.gid
        ),
        0o644,
    );
    append("/etc/group", &format!("{user}:x:{}:\n", owner.gid), 0o644);
    append(
        "/etc/shadow",
        &format!("{user}:!:20000:0:99999:7:::\n"),
        0o600,
    );
    fs.private_directory(Path::new("/var/lib/lpanel-agent/accounts"))
        .unwrap();
    fs.write_atomic(
        format!("/var/lib/lpanel-agent/accounts/{user}.json"),
        json!({
            "disk_mb": null,
            "state": {"phase": "ready", "owner": owner, "suspended": false, "quota_enforced": false}
        })
        .to_string()
        .as_bytes(),
        0o600,
        agent,
    )
    .unwrap();
    fs.create_account_home(user, owner, web_gid).unwrap();
    let site = SiteDocroot {
        user: user.into(),
        domain: domain.into(),
        owner,
        web_gid,
    };
    let staging = PathBuf::from(format!("/{domain}.json"));
    site.stage(fs, &staging).unwrap();
    site.publish(fs, &staging).unwrap();
    let vhost =
        templates::render_vhost(fs, user, domain, &[format!("www.{domain}")], false).unwrap();
    fs.write_atomic(vhost.path, vhost.contents.as_bytes(), 0o644, agent)
        .unwrap();
}

fn write_manifest(fs: &FsRoot, app: &Installed) {
    let path = app.file();
    fs.durable_private_directory(path.parent().unwrap())
        .unwrap();
    fs.write_atomic(
        path,
        &serde_json::to_vec(app).unwrap(),
        0o600,
        site::agent_owner(),
    )
    .unwrap();
}

fn scheduled_root(fs: &FsRoot, user: &str, domain: &str, first: u64) -> Installed {
    let (site, _) = site::active_app_site(fs, user, domain).unwrap();
    Installed {
        id: database::new_operation_lock().unwrap(),
        user: user.into(),
        domain: domain.into(),
        site: site.app_site_identity(fs).unwrap(),
        path: "/".into(),
        project: None,
        base: None,
        docroot: None,
        cron: vec![Cron {
            every_minutes: 1,
            argv: vec![
                "/usr/bin/php".into(),
                "artisan".into(),
                "schedule:run".into(),
            ],
        }],
        scheduled_from: Some(first),
        queue_limits: None,
        queue_worker: None,
    }
}

fn scheduled_queue(fs: &FsRoot, user: &str, domain: &str, first: u64) -> Installed {
    add_php_pool(fs, user, "8.3");
    std::fs::write(
        fs.system_path("/home")
            .join(user)
            .join("web")
            .join(domain)
            .join("public_html/.env"),
        b"QUEUE_CONNECTION=database",
    )
    .unwrap();
    let mut app = scheduled_root(fs, user, domain, first);
    app.cron[0].argv = [
        "/usr/bin/php",
        "artisan",
        "queue:work",
        "--stop-when-empty",
        "--max-time=50",
        "--timeout=45",
        "--no-interaction",
    ]
    .map(str::to_owned)
    .into();
    app.queue_limits = Some(PLAN_LIMITS);
    app
}

fn scheduled_laravel(fs: &FsRoot, user: &str, domain: &str, first: u64) -> Installed {
    let mut app = scheduled_queue(fs, user, domain, first);
    app.cron.insert(
        0,
        Cron {
            every_minutes: 1,
            argv: laravel::SCHEDULE_ARGV.map(str::to_owned).into(),
        },
    );
    app
}

fn params() -> AppInstallParams {
    install_params("joomla", "1.2.3", false).unwrap()
}

fn install_params(
    app: &str,
    version: &str,
    queue_worker: bool,
) -> Result<AppInstallParams, ResponseError> {
    install_params_with_limits(
        app,
        version,
        queue_worker,
        (app == "laravel").then_some(json!(PLAN_LIMITS)),
    )
}

fn install_params_with_limits(
    app: &str,
    version: &str,
    queue_worker: bool,
    limits: Option<Value>,
) -> Result<AppInstallParams, ResponseError> {
    let vars = HashMap::from([
        ("LPANEL_ADMIN_DOMAIN", "admin.example.net"),
        ("LPANEL_PANEL_DOMAIN", "panel.example.net"),
        ("LPANEL_MAIL_HOST", "mail.example.net"),
        ("LPANEL_LANDING_DOMAIN", "example.net"),
    ]);
    let passwd = tempfile::NamedTempFile::new().unwrap();
    lpanel_proto::validate::appinstall_params(
        json!({
            "site_id": {"user": "alice", "domain": "example.com"},
            "app": app, "version": version, "path": "/", "db_name": "alice_store",
            "admin_user": "owner", "admin_email": "owner@example.net", "locale": "en_US",
            "queue_worker": queue_worker, "queue_limits": limits
        })
        .as_object()
        .unwrap()
        .clone(),
        passwd.path(),
        |name| {
            vars.get(name)
                .map(|value| (*value).to_owned())
                .ok_or(std::env::VarError::NotPresent)
        },
    )
}

#[tokio::test]
async fn publishes_all_recipe_steps_and_persists_the_docroot_and_schedule() {
    let fixture = Fixture::new(Failure::None);
    let steps = Mutex::new(Vec::new());
    let result = fixture
        .install(|index, kind| steps.lock().unwrap().push((index, kind)))
        .await
        .unwrap();
    assert_eq!(result["database"], "alice_store");
    assert_eq!(
        *steps.lock().unwrap(),
        [
            (1, "download"),
            (2, "extract"),
            (3, "create_database"),
            (4, "write_file"),
            (5, "run"),
            (6, "set_docroot"),
            (7, "cron"),
            (8, "cleanup"),
            (0, "publish"),
        ]
    );
    let project = fixture.project();
    assert_eq!(
        fs::read(project.join("public/index.php")).unwrap(),
        b"fixture"
    );
    let secret = project.join(".env");
    assert_eq!(
        fs::metadata(secret).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!project.join("installation").exists());
    assert!(fixture.at(DOCROOT).join("index.html").exists());
    assert!(!fixture.at(DOCROOT).join(".env").exists());
    assert!(!project.starts_with(fixture.at(DOCROOT)));
    assert_eq!(fixture.database_present().await, (true, true));
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    let vhost =
        templates::render_vhost(&fixture.ops.fs, "alice", "example.com", &[], false).unwrap();
    let manifest = fixture.manifest();
    let root = format!("root /{SITE}/.lpanel-app-{}/public;", manifest.id);
    assert!(vhost.contents.contains(&root));
    assert_eq!(manifest.cron[0].argv[2], "schedule:run");

    // Alias and certificate changes can re-render the saved normal vhost
    // while the account is suspended.
    let record = "/var/lib/lpanel-agent/accounts/alice.json";
    let mut account: Value =
        serde_json::from_slice(&fs::read(fixture.at(record.trim_start_matches('/'))).unwrap())
            .unwrap();
    account["state"]["suspended"] = json!(true);
    fixture
        .ops
        .fs
        .write_atomic(
            record,
            account.to_string().as_bytes(),
            0o600,
            site::agent_owner(),
        )
        .unwrap();
    let saved =
        templates::render_vhost(&fixture.ops.fs, "alice", "example.com", &[], false).unwrap();
    assert!(saved.contents.contains(&root));

    let result = site::dispatch(
        &fixture.ops,
        site::Action::Delete,
        json!({"user": "alice", "domain": "example.com"})
            .as_object()
            .unwrap(),
        Instant::now() + INSTALL_TIMEOUT,
    )
    .await;
    assert!(result.is_ok(), "{result:?}");
    let retained = state::read(
        &fixture.ops.fs,
        &state::install_file("alice", "example.com", "/"),
    )
    .unwrap()
    .unwrap();
    assert_eq!(retained.docroot.as_deref(), Some("public"));
    assert!(retained.cron.is_empty());
}

#[tokio::test]
async fn laravel_publishes_only_public_and_schedules_the_opt_in_worker() {
    for queue_worker in [false, true] {
        let fixture = Fixture::new(Failure::None);
        assert!(
            fs::read_to_string(fixture.at(VHOST))
                .unwrap()
                .contains("try_files $uri $uri/ =404;")
        );
        let result = fixture.install_laravel(queue_worker).await.unwrap();
        assert_eq!(result["version"], "12.0.1");
        assert_eq!(fixture.manifest().queue_limits, Some(PLAN_LIMITS));
        assert_eq!(fixture.manifest().worker_enabled(), queue_worker);
        let project = fixture.project();
        assert_eq!(
            fs::read(project.join("public/index.php")).unwrap(),
            b"laravel"
        );
        let root = format!("/{SITE}/.lpanel-app-{}/public;", fixture.manifest().id);
        let config = fs::read_to_string(fixture.at(VHOST)).unwrap();
        let rendered = templates::render_vhost_with_tls(
            &fixture.ops.fs,
            "alice",
            "example.com",
            &["alias.example.com".into()],
            false,
            true,
        )
        .unwrap();
        for contents in [&config, &rendered.contents] {
            assert!(contents.contains(&root));
            assert!(contents.contains("try_files $uri $uri/ /index.php?$query_string;"));
        }
        let env_path = project.join(".env");
        let env = fs::read_to_string(&env_path).unwrap();
        assert_eq!(fs::metadata(env_path).unwrap().mode() & 0o777, 0o600);
        for setting in [
            "APP_ENV=production",
            "APP_DEBUG=false",
            "APP_URL=\"http://example.com/\"",
            "APP_KEY=base64:test",
            "DB_CONNECTION=mysql",
            "DB_HOST=localhost",
            "DB_DATABASE=alice_store",
            "DB_USERNAME=alice_store",
            if queue_worker {
                "QUEUE_CONNECTION=database"
            } else {
                "QUEUE_CONNECTION=sync"
            },
        ] {
            assert!(env.lines().any(|line| line == setting), "{setting}");
        }
        assert!(!env.contains(PASSWORD));
        assert!(!project.join("public/.env").exists());
        assert_eq!(fixture.database_present().await, (true, true));

        let minute = fixture.manifest().scheduled_from.unwrap();
        schedule::tick_at(&fixture.ops, minute).await.unwrap();
        schedule::tick_at(&fixture.ops, minute).await.unwrap();
        assert_eq!(fixture.cron_runs(), 1);
        assert_eq!(
            fixture.runner.queue.lock().unwrap().launches,
            usize::from(queue_worker)
        );
    }
}

#[tokio::test]
async fn laravel_migration_failure_removes_database_and_staging() {
    let fixture = Fixture::new(Failure::LaravelMigration);
    let vhost = fs::read(fixture.at(VHOST)).unwrap();
    let error = fixture.install_laravel(true).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed));
    assert_eq!(fixture.database_present().await, (false, false));
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    assert!(
        state::root_install(&fixture.ops.fs, "alice", "example.com")
            .unwrap()
            .is_none()
    );
    assert_eq!(fs::read(fixture.at(VHOST)).unwrap(), vhost);
}

#[test]
fn composer_constraints_and_queue_workers_are_laravel_specific() {
    assert!(install_params("laravel", ">=11.0 <13.0", true).is_ok());
    assert!(install_params("laravel", "*", false).is_ok());
    assert!(install_params("laravel", "--ignore-platform-reqs", false).is_err());
    assert!(install_params("joomla", "1.2.*", false).is_err());
    assert!(install_params("joomla", "1.2.3", true).is_err());
}

#[test]
fn laravel_queue_requires_all_positive_plan_limits() {
    for limits in [
        None,
        Some(json!({"memory_mb": 192, "cpu_percent": 40})),
        Some(json!({"memory_mb": 0, "cpu_percent": 40, "tasks_max": 19})),
        Some(json!({"memory_mb": 192, "cpu_percent": 0, "tasks_max": 19})),
        Some(json!({"memory_mb": 192, "cpu_percent": 40, "tasks_max": 0})),
    ] {
        assert!(install_params_with_limits("laravel", "^12.0", true, limits).is_err());
    }
    assert!(
        install_params_with_limits("laravel", "^12.0", false, Some(json!(PLAN_LIMITS))).is_ok()
    );
}

#[tokio::test]
async fn laravel_launcher_is_readable_after_dropping_privileges() {
    let fixture = Fixture::new(Failure::None);
    let (site, _) = site::active_app_site(&fixture.ops.fs, "alice", "example.com").unwrap();
    let workspace = Workspace::create(
        &fixture.ops.fs,
        &database::new_operation_lock().unwrap(),
        site.owner,
    )
    .unwrap();
    let source = include_bytes!("../../recipes/laravel-composer.php");
    let launcher = workspace.write_launcher(source, site.owner.gid).unwrap();
    let metadata = fs::metadata(&launcher).unwrap();
    assert_eq!(metadata.uid(), geteuid().as_raw());
    assert_eq!(metadata.gid(), site.owner.gid);
    assert_eq!(metadata.mode() & 0o777, 0o440);
    assert!(
        !workspace
            .path("payload")
            .unwrap()
            .join("laravel-composer.php")
            .exists()
    );

    if geteuid().is_root() {
        fs::set_permissions(fixture.root.path(), fs::Permissions::from_mode(0o711)).unwrap();
        for (uid, gid, readable) in [
            (site.owner.uid, site.owner.gid, true),
            (23002, 23002, false),
        ] {
            let output = RealRunner
                .run(
                    &Command::new("/usr/bin/setpriv", Duration::from_secs(2)).args([
                        format!("--reuid={uid}").into(),
                        format!("--regid={gid}").into(),
                        "--clear-groups".into(),
                        "--".into(),
                        "/usr/bin/cat".into(),
                        launcher.clone().into_os_string(),
                    ]),
                )
                .await
                .unwrap();
            assert_eq!(output.status.success(), readable);
            if readable {
                assert_eq!(output.stdout, source);
            }
        }
    }
}

#[tokio::test]
async fn laravel_missing_matching_php_cli_fails_before_running_composer() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    add_php_pool(fs, "alice", "8.3");
    fs.remove_file(Path::new("/usr/bin/php8.3")).unwrap();
    fs.write_atomic(
        "/usr/bin/php",
        b"distro default",
        0o755,
        site::agent_owner(),
    )
    .unwrap();
    let result = run(
        fixture.ops.clone(),
        install_params("laravel", "^12.0", false).unwrap(),
        Zeroizing::new(PASSWORD.to_owned()),
        |_, _| {},
    )
    .await;
    assert!(result.unwrap_err().message.contains("requires PHP 8.3 CLI"));
    assert!(
        fixture
            .runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|cmd| cmd.program != "/usr/bin/systemd-run")
    );
    assert_eq!(fixture.database_present().await, (false, false));
}

#[tokio::test]
async fn laravel_platform_mismatch_fails_before_database_creation_or_publication() {
    let fixture = Fixture::new(Failure::LaravelPlatform);
    let vhost = fs::read(fixture.at(VHOST)).unwrap();
    let error = fixture.install_laravel(false).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed));
    assert_eq!(fixture.database_present().await, (false, false));
    assert_eq!(fs::read(fixture.at(VHOST)).unwrap(), vhost);
    assert!(
        state::root_install(&fixture.ops.fs, "alice", "example.com")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn laravel_refuses_publication_after_a_php_pool_switch() {
    let fixture = Fixture::new(Failure::None);
    let fs = fixture.ops.fs.clone();
    add_php_pool(&fs, "alice", "8.3");
    let vhost = std::fs::read(fixture.at(VHOST)).unwrap();
    let result = run(
        fixture.ops.clone(),
        install_params("laravel", "^12.0", false).unwrap(),
        Zeroizing::new(PASSWORD.to_owned()),
        move |_, step| {
            if step == "write_file" {
                fs.remove_file(&templates::pool_path("alice", "8.3"))
                    .unwrap();
                add_php_pool(&fs, "alice", "8.2");
            }
        },
    )
    .await;
    assert!(result.unwrap_err().message.contains("version changed"));
    assert_eq!(fixture.database_present().await, (false, false));
    assert_eq!(std::fs::read(fixture.at(VHOST)).unwrap(), vhost);
}

#[tokio::test]
async fn legacy_queue_without_plan_limits_stays_disabled() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let mut app = scheduled_queue(fs, "alice", "example.com", 1000);
    app.queue_limits = None;
    write_manifest(fs, &app);
    schedule::tick_at(&fixture.ops, 1000).await.unwrap();
    assert_eq!(fixture.runner.queue.lock().unwrap().launches, 0);
}

#[tokio::test]
async fn persistent_queue_worker_has_graceful_shutdown_and_plan_limits() {
    let fixture = Fixture::new(Failure::None);
    fixture.install_laravel(true).await.unwrap();
    let unit = queue::unit("alice", "example.com");
    let contents = fs::read_to_string(fixture.at("etc/systemd/system").join(unit)).unwrap();
    for directive in [
        "Slice=lpanel-alice.slice",
        "MemoryMax=192M",
        "CPUQuota=40%",
        "TasksMax=19",
        "Restart=always",
        "RestartSec=5s",
        "KillMode=mixed",
        "TimeoutStopSec=65s",
    ] {
        assert!(
            contents.lines().any(|line| line == directive),
            "{directive}"
        );
    }
    assert!(contents.contains("queue:work database --max-time=30 --timeout=45"));
}

#[tokio::test]
async fn a_busy_queue_is_independent_of_the_shared_scheduler() {
    let fixture = Fixture::new(Failure::None);
    fixture.install_laravel(true).await.unwrap();
    let fs = &fixture.ops.fs;
    let now = fixture.manifest().scheduled_from.unwrap();
    add_hosted_site(fs, "bobby", "bobby.example", 24001);
    write_manifest(fs, &scheduled_laravel(fs, "bobby", "bobby.example", now));
    fixture.runner.calls.lock().unwrap().clear();
    for minute in [now, now + 1] {
        schedule::tick_at(&fixture.ops, minute).await.unwrap();
    }
    assert_eq!(fixture.cron_runs_in(SITE), 2);
    assert_eq!(fixture.cron_runs_in("home/bobby"), 2);
    let calls = fixture.runner.calls.lock().unwrap();
    assert!(
        !calls
            .iter()
            .flat_map(|cmd| &cmd.args)
            .any(|arg| { arg.to_string_lossy().contains("lpanel-queue-") || arg == "queue:work" })
    );
    let queue = fixture.runner.queue.lock().unwrap();
    assert_eq!(queue.launches, 1);
    assert_eq!(queue.active.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn sub_minute_schedule_has_a_full_minute_and_does_not_hold_the_tick() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let now = 1000;
    let mut app = scheduled_laravel(fs, "alice", "example.com", now);
    app.cron.truncate(1);
    write_manifest(fs, &app);
    fixture.runner.scheduler.lock().unwrap().hold_workers = true;

    tokio::time::timeout(Duration::from_secs(2), schedule::tick_at(&fixture.ops, now))
        .await
        .unwrap()
        .unwrap();
    {
        let calls = fixture.runner.calls.lock().unwrap();
        let command = calls
            .iter()
            .find(|command| command.args.iter().any(|arg| arg == "schedule:run"))
            .unwrap();
        let runtime = command
            .args
            .iter()
            .find_map(|arg| {
                arg.to_str()?
                    .strip_prefix("--property=RuntimeMaxSec=")?
                    .strip_suffix('s')?
                    .parse::<u64>()
                    .ok()
            })
            .unwrap();
        assert!(runtime > 60);
        assert!(command.timeout <= Duration::from_secs(5));
    }

    tokio::time::advance(Duration::from_secs(50)).await;
    assert_eq!(fixture.runner.scheduler.lock().unwrap().active.len(), 1);
    fixture.runner.scheduler.lock().unwrap().active.clear();
    tokio::time::advance(Duration::from_secs(10)).await;
    schedule::tick_at(&fixture.ops, now + 1).await.unwrap();
    assert_eq!(fixture.cron_runs_in(SITE), 2);
    assert_eq!(fixture.runner.scheduler.lock().unwrap().active.len(), 1);

    tokio::time::resume();
    crate::account::dispatch(
        &fixture.ops,
        crate::account::Action::Suspend,
        json!({"user": "alice"}).as_object().unwrap(),
        Instant::now() + INSTALL_TIMEOUT,
    )
    .await
    .unwrap();
    assert!(fixture.runner.scheduler.lock().unwrap().active.is_empty());
    schedule::tick_at(&fixture.ops, now + 2).await.unwrap();
    assert_eq!(fixture.cron_runs_in(SITE), 2);
}

#[tokio::test(start_paused = true)]
async fn long_laravel_schedules_do_not_use_other_sites_launch_slots() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let now = 1000;
    for index in 0..10 {
        let user = format!("tenant{index}");
        let domain = format!("tenant{index}.example");
        add_hosted_site(fs, &user, &domain, 24000 + index);
        write_manifest(fs, &scheduled_laravel(fs, &user, &domain, now));
    }
    fixture.runner.scheduler.lock().unwrap().hold_workers = true;
    tokio::time::timeout(Duration::from_secs(2), schedule::tick_at(&fixture.ops, now))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fixture.cron_runs(), 10);
    assert_eq!(fixture.runner.scheduler.lock().unwrap().active.len(), 10);
}

#[tokio::test]
async fn queue_must_stop_before_suspending_and_restarts_on_unsuspend() {
    let fixture = Fixture::new(Failure::None);
    fixture.install_laravel(true).await.unwrap();
    let fs = &fixture.ops.fs;
    let unit = queue::unit("alice", "example.com");
    let unit_path = fixture.at("etc/systemd/system").join(&unit);
    let ops = &fixture.ops;
    let change = |action| async move {
        crate::account::dispatch(
            ops,
            action,
            json!({"user": "alice"}).as_object().unwrap(),
            Instant::now() + INSTALL_TIMEOUT,
        )
        .await
    };
    fixture.runner.queue.lock().unwrap().stop_fails = true;
    assert!(change(crate::account::Action::Suspend).await.is_err());
    assert!(site::active_app_site(fs, "alice", "example.com").is_ok());
    assert!(unit_path.exists());

    fixture.runner.queue.lock().unwrap().stop_fails = false;
    let now = fixture.manifest().scheduled_from.unwrap();
    add_hosted_site(fs, "bobby", "bobby.example", 24001);
    write_manifest(fs, &scheduled_laravel(fs, "bobby", "bobby.example", now));
    let (stopping, wait_for_stop) = oneshot::channel();
    let (resume, wait_for_resume) = oneshot::channel();
    *fixture.runner.queue_stop_gate.lock().unwrap() = Some((stopping, wait_for_resume));
    let while_draining = async {
        wait_for_stop.await.unwrap();
        assert!(site::active_app_site(fs, "alice", "example.com").is_ok());
        tokio::time::timeout(
            Duration::from_secs(3),
            schedule::tick_with_budget(&fixture.ops, now, Duration::from_secs(1)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(fixture.cron_runs_in("home/bobby"), 1);
        assert_eq!(fixture.cron_runs_in(SITE), 0);
        resume.send(()).unwrap();
    };
    let (suspended, ()) = tokio::join!(change(crate::account::Action::Suspend), while_draining);
    suspended.unwrap();
    assert!(!unit_path.exists());
    assert!(fixture.runner.queue.lock().unwrap().active.is_empty());

    change(crate::account::Action::Unsuspend).await.unwrap();
    assert!(unit_path.exists());
    assert!(
        fixture
            .runner
            .queue
            .lock()
            .unwrap()
            .active
            .contains_key(&unit)
    );
}

#[tokio::test]
async fn toggling_queue_rolls_back_a_failed_start_and_site_deletion_stops_it() {
    let fixture = Fixture::new(Failure::None);
    fixture.install_laravel(false).await.unwrap();
    let ops = &fixture.ops;
    let toggle = |enabled| async move {
        queue::set_worker_with_env(
            ops,
            json!({"site_id": {"user": "alice", "domain": "example.com"}, "enabled": enabled})
                .as_object()
                .unwrap(),
            Instant::now() + INSTALL_TIMEOUT,
            |_| Ok("system.example.test".into()),
        )
        .await
    };
    let unit = queue::unit("alice", "example.com");
    let path = fixture.at("etc/systemd/system").join(&unit);
    fixture.runner.queue.lock().unwrap().start_times_out = true;
    assert!(toggle(true).await.is_err());
    assert!(!fixture.manifest().worker_enabled());
    assert!(!path.exists());
    assert!(fixture.runner.queue.lock().unwrap().active.is_empty());

    fixture.runner.queue.lock().unwrap().start_times_out = false;
    toggle(true).await.unwrap();
    assert!(path.exists());
    assert!(fixture.manifest().worker_enabled());
    toggle(false).await.unwrap();
    assert!(!path.exists());
    assert!(!fixture.manifest().worker_enabled());

    toggle(true).await.unwrap();
    site::dispatch(
        ops,
        site::Action::Delete,
        json!({"user": "alice", "domain": "example.com"})
            .as_object()
            .unwrap(),
        Instant::now() + INSTALL_TIMEOUT,
    )
    .await
    .unwrap();
    assert!(!path.exists());
    assert!(fixture.runner.queue.lock().unwrap().active.is_empty());
}

#[tokio::test]
async fn laravel_without_git_fails_before_recipe_side_effects() {
    let fixture = Fixture::new(Failure::None);
    fixture
        .ops
        .fs
        .remove_file(Path::new("/usr/bin/git"))
        .unwrap();
    let error = fixture.install_laravel(true).await.unwrap_err();
    assert!(error.message.contains("requires /usr/bin/git"));
    assert!(fixture.runner.calls.lock().unwrap().is_empty());
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    assert_eq!(fixture.database_present().await, (false, false));
}

#[tokio::test]
async fn restores_root_and_database_after_nginx_validation_fails() {
    let fixture = Fixture::new(Failure::Nginx);
    let existing = fs::read(fixture.at(VHOST)).unwrap();
    let placeholder = fs::read(fixture.at(&format!("{DOCROOT}/index.html"))).unwrap();
    let failure = fixture.install(|_, _| {}).await.unwrap_err();
    assert!(
        matches!(failure.code, ErrorCode::ConfigTestFailed),
        "{failure:?}"
    );
    assert_eq!(fixture.database_present().await, (false, false));
    assert_eq!(fs::read(fixture.at(VHOST)).unwrap(), existing);
    assert_eq!(
        fs::read(fixture.at(&format!("{DOCROOT}/index.html"))).unwrap(),
        placeholder
    );
    assert!(!fixture.at(&format!("{DOCROOT}/public")).exists());
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn rolls_back_publication_when_nginx_keeps_serving_the_old_generation() {
    let fixture = Fixture::new(Failure::None);
    let previous = fs::read(fixture.at(VHOST)).unwrap();
    fixture.runner.services.reject_nginx_reloads(1);
    let result = install(
        &fixture.ops,
        params(),
        Zeroizing::new(PASSWORD.to_owned()),
        Recipe::parse(RECIPE).unwrap(),
        |_, _| {},
        Instant::now() + Duration::from_secs(5),
    )
    .await;

    assert!(result.unwrap_err().message.contains("expected generation"));
    assert_eq!(fs::read(fixture.at(VHOST)).unwrap(), previous);
    assert_eq!(fs::read_dir(fixture.at(SITE)).unwrap().count(), 1);
    assert_eq!(fixture.database_present().await, (false, false));
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn oversized_manifest_is_rejected_before_recipe_steps() {
    let fixture = Fixture::new(Failure::None);
    let large_args = std::iter::once("/usr/bin/php".to_owned())
        .chain(std::iter::repeat_n("x".repeat(4096), 63))
        .collect::<Vec<_>>();
    let recipe = Recipe {
        steps: vec![
            Step::CreateDatabase,
            Step::Cron {
                every_minutes: 1,
                argv: large_args.clone(),
            },
            Step::Cron {
                every_minutes: 1,
                argv: large_args,
            },
        ],
    };
    let result = install(
        &fixture.ops,
        params(),
        Zeroizing::new(PASSWORD.to_owned()),
        recipe,
        |_, _| panic!("oversized manifest started the recipe"),
        Instant::now() + INSTALL_TIMEOUT,
    )
    .await;
    assert_eq!(result.unwrap_err().message, invalid_recipe().message);
    assert_eq!(fixture.database_present().await, (false, false));
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn committed_app_receipt_leaves_db_requests_available_and_is_retried() {
    let fixture = Fixture::new(Failure::None);
    let session = fixture.ops.database_session.as_ref().unwrap();
    session.lock().await.busy_operation_lock = Some(2);
    fixture.install(|_, _| {}).await.unwrap();
    assert!(
        Pending::load(&fixture.ops.fs, "alice")
            .unwrap()
            .unwrap()
            .committed
    );
    for (action, params) in [
        (database::Action::List, json!({"user": "alice"})),
        (
            database::Action::SetPassword,
            json!({
                "user": "alice", "name": "alice_store", "db_user": "alice_store", "password": "a test value ; # !",
            }),
        ),
    ] {
        let result = database::dispatch(
            &fixture.ops,
            action,
            params.as_object().unwrap(),
            Instant::now() + INSTALL_TIMEOUT,
        )
        .await;
        assert!(result.is_ok(), "{result:?}");
    }

    let ops = fixture.ops.clone();
    let retry = tokio::spawn(async move { retry_pending(&ops).await });
    tokio::time::timeout(Duration::from_secs(2), async {
        while Pending::load(&fixture.ops.fs, "alice").unwrap().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    retry.abort();
    assert_eq!(fixture.database_present().await, (true, true));
}

#[tokio::test]
async fn config_rollback_uses_the_pinned_app_destination() {
    recover_renamed_publication(false).await;
}

#[tokio::test]
async fn config_startup_recovers_a_renamed_app_destination_by_identity() {
    recover_renamed_publication(true).await;
}

#[tokio::test]
async fn forced_account_deletion_removes_only_its_app_manifests() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    std::fs::create_dir_all(fixture.at("proc/self")).unwrap();
    std::fs::write(
        fixture.at("proc/self/mountinfo"),
        "1 0 8:1 / / rw - ext4 /dev/test rw\n",
    )
    .unwrap();
    std::fs::create_dir_all(fixture.at("etc/php")).unwrap();
    fixture.install_laravel(true).await.unwrap();
    let alice = fixture.manifest();
    let unit = queue::unit("alice", "example.com");
    add_hosted_site(fs, "bobby", "other.example", 23002);
    let bobby = scheduled_root(fs, "bobby", "other.example", 0);
    write_manifest(fs, &bobby);
    let params = json!({"user": "alice", "force": true});
    let result = crate::account::dispatch(
        &fixture.ops,
        crate::account::Action::Delete,
        params.as_object().unwrap(),
        Instant::now() + INSTALL_TIMEOUT,
    )
    .await;
    assert!(result.is_ok(), "{result:?}");
    assert!(state::read(fs, &alice.file()).unwrap().is_none());
    assert!(!fixture.at("etc/systemd/system").join(unit).exists());
    assert!(fixture.runner.queue.lock().unwrap().active.is_empty());
    assert!(state::read(fs, &bobby.file()).unwrap().is_some());
}

async fn recover_renamed_publication(restart: bool) {
    let fixture = Fixture::new(Failure::None);
    let original = fs::read(fixture.at(VHOST)).unwrap();
    let parent = fixture.at(DOCROOT).join("parent");
    fs::create_dir(&parent).unwrap();
    let owner = fs::metadata(fixture.at(DOCROOT)).unwrap();
    chown(&parent, Some(owner.uid()), Some(owner.gid())).unwrap();
    let (started, wait_for_reload) = oneshot::channel();
    let (resume, wait_for_resume) = oneshot::channel();
    *fixture.runner.reload_gate.lock().unwrap() = Some((started, wait_for_resume));
    let ops = fixture.ops.clone();
    let run = tokio::spawn(async move {
        let mut input = params();
        input.path = "/parent/shop".into();
        let recipe = Recipe::parse(
            r#"
            [[steps]]
            kind = "write_file"
            path = "index.php"
            contents = "fake app"
        "#,
        )
        .unwrap();
        install(
            &ops,
            input,
            Zeroizing::new(PASSWORD.to_owned()),
            recipe,
            |_, _| {},
            Instant::now() + INSTALL_TIMEOUT,
        )
        .await
    });
    wait_for_reload.await.unwrap();
    let moved = fixture.at(DOCROOT).join("moved");
    fs::rename(&parent, &moved).unwrap();
    assert!(moved.join("shop/index.php").exists());
    fs::create_dir_all(parent.join("shop")).unwrap();
    fs::write(parent.join("shop/tenant.txt"), b"preserve").unwrap();

    if restart {
        run.abort();
        assert!(run.await.unwrap_err().is_cancelled());
        drop(resume);
        let report =
            crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
        assert!(report.service_errors.is_empty(), "{report:?}");
        recover(&fixture.ops).await;
    } else {
        resume.send(()).unwrap();
        assert!(run.await.unwrap().is_err());
    }
    assert!(!moved.join("shop").exists());
    assert_eq!(
        fs::read(parent.join("shop/tenant.txt")).unwrap(),
        b"preserve"
    );
    assert_eq!(fs::read(fixture.at(VHOST)).unwrap(), original);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    assert!(
        state::read(
            &fixture.ops.fs,
            &state::install_file("alice", "example.com", "/parent/shop")
        )
        .unwrap()
        .is_none()
    );
}

#[tokio::test]
async fn database_compensation_releases_the_configuration_lock() {
    let fixture = Fixture::new(Failure::Nginx);
    let (started, wait_for_drop) = oneshot::channel();
    let (resume, wait_for_resume) = oneshot::channel();
    fixture
        .ops
        .database_session
        .as_ref()
        .unwrap()
        .lock()
        .await
        .before_schema_drop = Some((started, wait_for_resume));
    let check_config = async {
        tokio::time::timeout(Duration::from_secs(30), wait_for_drop)
            .await
            .unwrap()
            .unwrap();
        let fs = &fixture.ops.fs;
        let guard = fs.lock_configuration().unwrap();
        assert!(
            Pending::load(fs, "alice")
                .unwrap()
                .unwrap()
                .publication
                .is_none()
        );
        drop(guard);
        resume.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(fixture.install(|_, _| {}), check_config);

    assert!(matches!(
        result.unwrap_err().code,
        ErrorCode::ConfigTestFailed
    ));
    assert_eq!(fixture.database_present().await, (false, false));
}

#[tokio::test(start_paused = true)]
async fn database_cleanup_times_out_and_preserves_ownership_for_retry() {
    let fixture = Fixture::new(Failure::None);
    let make_deadline = || Instant::now() + Duration::from_secs(1);
    let id = database::new_operation_lock().unwrap();
    let db = DbIdentity {
        name: "alice_store",
        db_user: "alice_store",
    };
    let finish = || {
        database::app_database(
            &fixture.ops,
            &db,
            &id,
            database::AppDatabaseAction::Finish {
                committed: false,
                legacy: false,
            },
            make_deadline(),
        )
    };
    database::app_database(
        &fixture.ops,
        &db,
        &id,
        database::AppDatabaseAction::Create(PASSWORD),
        make_deadline(),
    )
    .await
    .unwrap();
    let (started, wait_for_drop) = oneshot::channel();
    let (_resume, wait_for_resume) = oneshot::channel();
    let session = fixture.ops.database_session.as_ref().unwrap();
    session.lock().await.before_schema_drop = Some((started, wait_for_resume));
    let (result, started) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(finish(), wait_for_drop)
    })
    .await
    .unwrap();
    assert!(started.is_ok());
    assert_eq!(result.unwrap_err().message, timed_out().message);
    assert_eq!(fixture.database_present().await, (true, true));
    assert!(session.lock().await.locked);

    finish().await.unwrap();

    assert_eq!(fixture.database_present().await, (false, false));
    let session = session.lock().await;
    assert_eq!(session.operation_locks.len(), 3);
    assert!(
        session
            .operation_locks
            .iter()
            .all(|query| query == &session.operation_locks[0] && !query.contains(&id))
    );
}

#[tokio::test]
async fn rejects_unverified_archives_and_protects_targets_of_tenant_symlinks() {
    for failure in [Failure::Checksum, Failure::WriterSymlink] {
        let fixture = Fixture::new(failure);
        fs::write(fixture.at("outside"), b"keep").unwrap();
        assert!(fixture.install(|_, _| {}).await.is_err());
        assert_eq!(fixture.database_present().await, (false, false));
        assert_eq!(fs::read(fixture.at("outside")).unwrap(), b"keep");
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
        if matches!(failure, Failure::Checksum) {
            assert!(
                fixture
                    .runner
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|call| call.program != "/usr/bin/systemd-run"
                        || call.args.iter().any(|arg| arg == "/usr/bin/curl"))
            );
        }
    }
}

#[tokio::test]
async fn restart_recovers_publication_and_database_after_login_changes_password() {
    recover_after_password_change(false, false).await;
}

#[tokio::test]
async fn restart_restores_the_original_root_after_the_payload_was_moved() {
    recover_after_password_change(true, false).await;
}

#[tokio::test]
async fn restart_restores_the_original_root_and_preserves_a_replacement() {
    recover_after_password_change(true, true).await;
}

async fn recover_after_password_change(move_payload: bool, replace: bool) {
    let fixture = Fixture::new(Failure::None);
    let (site, _) = site::active_app_site(&fixture.ops.fs, "alice", "example.com").unwrap();
    let id = database::new_operation_lock().unwrap();
    let password = Zeroizing::new(database::new_operation_lock().unwrap());
    let root = Path::new("public_html");
    let target = site.app_destination(&fixture.ops.fs, "/", root).unwrap();
    let original = fs::metadata(fixture.at(DOCROOT)).unwrap().ino();
    let workspace = Workspace::create(&fixture.ops.fs, &id, site.owner).unwrap();
    let publication = workspace.publication(&target).unwrap();
    workspace
        .write_file("new-file", b"partial", 0o600, site.owner)
        .unwrap();
    let pending = Pending {
        id: id.clone(),
        site: site.clone(),
        path: "/".into(),
        base: None,
        project: None,
        database: Some(PendingDatabase {
            name: "alice_store".into(),
            legacy_password: None,
        }),
        publication: Some(publication.clone()),
        scope: None,
        committed: false,
        transactional: false,
    };
    pending.store(&fixture.ops.fs).unwrap();
    database::app_database(
        &fixture.ops,
        &DbIdentity {
            name: "alice_store",
            db_user: "alice_store",
        },
        &id,
        database::AppDatabaseAction::Create(&password),
        Instant::now() + INSTALL_TIMEOUT,
    )
    .await
    .unwrap();
    fixture
        .ops
        .database_session
        .as_ref()
        .unwrap()
        .lock()
        .await
        .quick_app_password = Some("changed password".into());
    workspace
        .publish(&target, &publication, site.owner)
        .unwrap();
    let project = fixture.at(SITE).join(root);
    assert!(project.join("new-file").exists());
    let moved = fixture.at(SITE).join("moved");
    if move_payload {
        fs::rename(&project, &moved).unwrap();
    }
    if replace {
        fs::create_dir(&project).unwrap();
        fs::write(project.join("tenant.txt"), b"preserve replacement").unwrap();
    }

    recover(&fixture.ops).await;

    assert_eq!(fixture.database_present().await, (false, false));
    assert!(!project.join("new-file").exists());
    assert_eq!(fs::metadata(&project).unwrap().ino(), original);
    assert!(project.join("index.html").exists());
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    if move_payload {
        assert!(!moved.exists());
    }
    if replace {
        assert_eq!(
            fs::read(
                fixture
                    .at("home/.lpanel-appinstall/.retained")
                    .join(&id)
                    .join("tenant.txt")
            )
            .unwrap(),
            b"preserve replacement"
        );
    }
}

#[tokio::test]
async fn committed_cleanup_preserves_writes_through_a_displaced_directory_descriptor() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let (site, _) = site::active_app_site(fs, "alice", "example.com").unwrap();
    let root = Path::new("public_html");
    let old = File::open(fixture.at(DOCROOT)).unwrap();
    // Exercise the empty-directory cleanup path as well as the placeholder check.
    std::fs::remove_file(fixture.at(DOCROOT).join("index.html")).unwrap();
    let target = site.app_destination(fs, "/", root).unwrap();
    let id = database::new_operation_lock().unwrap();
    let workspace = Workspace::create(fs, &id, site.owner).unwrap();
    workspace
        .write_file("app.php", b"installed", 0o600, site.owner)
        .unwrap();
    let publication = workspace.publication(&target).unwrap();
    workspace
        .publish(&target, &publication, site.owner)
        .unwrap();
    std::fs::write(
        format!("/proc/self/fd/{}/late.txt", old.as_raw_fd()),
        b"tenant data",
    )
    .unwrap();

    let pending = Pending {
        id: id.clone(),
        site,
        path: "/".into(),
        base: None,
        project: None,
        database: None,
        publication: None,
        scope: None,
        committed: true,
        transactional: false,
    };
    pending.store(fs).unwrap();
    assert!(pending.finish(&fixture.ops, None).await.unwrap());

    let staging = fixture.at("home/.lpanel-appinstall");
    let retained = staging.join(".retained/alice").join(&id);
    assert_eq!(
        std::fs::read(retained.join("late.txt")).unwrap(),
        b"tenant data"
    );
    assert_eq!(
        std::fs::metadata(retained).unwrap().ino(),
        old.metadata().unwrap().ino()
    );
    assert!(!staging.join(&id).exists());
    assert_eq!(
        std::fs::read(fixture.at(DOCROOT).join("app.php")).unwrap(),
        b"installed"
    );
}

#[tokio::test]
async fn rollback_uses_the_pinned_parent_after_a_tenant_rename() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let (site, _) = site::active_app_site(fs, "alice", "example.com").unwrap();
    let parent = fixture.at(DOCROOT).join("parent");
    fs::create_dir(&parent).unwrap();
    chown(&parent, Some(site.owner.uid), Some(site.owner.gid)).unwrap();
    let root = Path::new("public_html");
    let path = "/parent/shop";
    let target = site.app_destination(fs, path, root).unwrap();
    let id = database::new_operation_lock().unwrap();
    let workspace = Workspace::create(fs, &id, site.owner).unwrap();
    workspace
        .write_file("index.php", b"partial", 0o600, site.owner)
        .unwrap();
    let publication = workspace.publication(&target).unwrap();
    let mut pending = Pending {
        id,
        site: site.clone(),
        path: path.into(),
        base: None,
        project: None,
        database: None,
        publication: Some(publication.clone()),
        scope: None,
        committed: false,
        transactional: false,
    };
    pending.store(fs).unwrap();
    let guard = ConfigGuard::acquire(
        fs,
        fixture.ops.runner.as_ref(),
        Instant::now() + INSTALL_TIMEOUT,
        &fixture.ops.recovery,
    )
    .await
    .unwrap();
    workspace
        .publish(&target, &publication, site.owner)
        .unwrap();
    let moved = fixture.at(DOCROOT).join("moved");
    fs::rename(&parent, &moved).unwrap();
    fs::create_dir_all(parent.join("shop")).unwrap();
    fs::write(parent.join("shop/replacement"), b"leave alone").unwrap();

    let file_error = pending
        .settle_publication(fs, Some((&workspace, &target)))
        .unwrap();
    drop(guard);
    assert!(!pending.finish(&fixture.ops, file_error).await.unwrap());

    assert!(!moved.join("shop").exists());
    assert_eq!(
        fs::read(parent.join("shop/replacement")).unwrap(),
        b"leave alone"
    );
    assert!(Pending::load(fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn rollback_does_not_remove_a_database_that_already_existed() {
    let fixture = Fixture::new(Failure::None);
    let session = fixture.ops.database_session.as_ref().unwrap();
    *session.lock().await = FakeSession::quick_app(true);

    let failure = fixture.install(|_, _| {}).await.unwrap_err();

    assert!(matches!(failure.code, ErrorCode::Conflict));
    assert_eq!(fixture.database_present().await, (true, true));
    assert!(session.lock().await.statements.is_empty());
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn legacy_recovery_preserves_databases_with_uncertain_ownership() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let (site, _) = site::active_app_site(fs, "alice", "example.com").unwrap();
    let session = fixture.ops.database_session.as_ref().unwrap();
    *session.lock().await = FakeSession::quick_app(true);
    Pending {
        id: database::new_operation_lock().unwrap(),
        site,
        path: "/".into(),
        base: None,
        project: None,
        database: Some(PendingDatabase {
            name: "alice_store".into(),
            legacy_password: Some(Zeroizing::new(database::new_operation_lock().unwrap())),
        }),
        publication: None,
        scope: None,
        committed: false,
        transactional: false,
    }
    .store(fs)
    .unwrap();

    let record = Pending::load(fs, "alice").unwrap().unwrap();
    let error = record
        .recover(&fixture.ops, Instant::now() + INSTALL_TIMEOUT)
        .await
        .unwrap_err();

    assert!(matches!(error.code, ErrorCode::Conflict));
    assert_eq!(fixture.database_present().await, (true, true));
    assert!(session.lock().await.statements.is_empty());
    assert!(Pending::load(fs, "alice").unwrap().is_some());
}

#[tokio::test]
async fn subfolder_installs_use_the_active_document_root() {
    let fixture = Fixture::new(Failure::None);
    fixture.install(|_, _| {}).await.unwrap();
    let mut input = params();
    input.path = "/shop".into();
    let recipe = Recipe::parse(
        r#"
        [[steps]]
        kind = "write_file"
        path = "index.html"
        contents = "{{ url }}"
    "#,
    )
    .unwrap();

    install(
        &fixture.ops,
        input,
        Zeroizing::new(PASSWORD.to_owned()),
        recipe,
        |_, _| {},
        Instant::now() + INSTALL_TIMEOUT,
    )
    .await
    .unwrap();

    let project = fixture.project();
    let path = project.join("public/shop/index.html");
    assert_eq!(fs::read_to_string(path).unwrap(), "http://example.com/shop");
    assert!(!project.join("shop").exists());
    assert!(!fixture.at(DOCROOT).join("shop").exists());
}

#[tokio::test]
async fn schedules_coalesce_minutes_missed_while_the_configuration_lock_is_held() {
    let fixture = Fixture::new(Failure::None);
    fixture.install(|_, _| {}).await.unwrap();
    let first = fixture.manifest().scheduled_from.unwrap();
    let guard = ConfigGuard::acquire(
        &fixture.ops.fs,
        fixture.ops.runner.as_ref(),
        Instant::now() + INSTALL_TIMEOUT,
        &fixture.ops.recovery,
    )
    .await
    .unwrap();

    let release = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fixture.cron_runs(), 0);
        drop(guard);
    };
    let (result, ()) = tokio::join!(schedule::tick_at(&fixture.ops, first + 2), release);
    result.unwrap();
    assert_eq!(fixture.cron_runs(), 1);
    schedule::tick_at(&fixture.ops, first + 2).await.unwrap();
    assert_eq!(fixture.cron_runs(), 1);
}

#[tokio::test]
async fn schedules_coalesce_minutes_that_elapsed_while_a_batch_was_running() {
    let fixture = Fixture::new(Failure::None);
    fixture.install(|_, _| {}).await.unwrap();
    let first = fixture.manifest().scheduled_from.unwrap();
    let (started, wait_for_run) = oneshot::channel();
    let (resume, wait_for_resume) = oneshot::channel();
    *fixture.runner.cron_gate.lock().unwrap() = Some(CronGate {
        site: SITE,
        started,
        resume: wait_for_resume,
    });
    let during_batch = async {
        wait_for_run.await.unwrap();
        schedule::tick_at(&fixture.ops, first + 5).await.unwrap();
        assert_eq!(fixture.cron_runs(), 1);
        resume.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(schedule::tick_at(&fixture.ops, first), during_batch);
    result.unwrap();

    schedule::tick_at(&fixture.ops, first + 10).await.unwrap();
    assert_eq!(fixture.cron_runs(), 2);
    schedule::tick_at(&fixture.ops, first + 10).await.unwrap();
    assert_eq!(fixture.cron_runs(), 2);
}

#[tokio::test]
async fn queued_schedule_is_rechecked_after_site_deletion() {
    check_queued_lifecycle(false).await;
}

#[tokio::test]
async fn queued_schedule_is_rechecked_after_account_suspension() {
    check_queued_lifecycle(true).await;
}

async fn check_queued_lifecycle(suspend: bool) {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let now = 1_000;
    let app = Arc::new(scheduled_root(fs, "alice", "example.com", now));
    write_manifest(fs, &app);
    let queued =
        schedule::SiteJobs::plan(fs, "alice".into(), "example.com".into(), &[app], now, None)
            .unwrap();
    let identity = std::fs::metadata(fixture.at(SITE)).unwrap().ino();

    let ops = &fixture.ops;
    let change = |deadline| async move {
        if suspend {
            crate::account::dispatch(
                ops,
                crate::account::Action::Suspend,
                json!({"user": "alice"}).as_object().unwrap(),
                deadline,
            )
            .await
        } else {
            site::dispatch(
                ops,
                site::Action::Delete,
                json!({"user": "alice", "domain": "example.com"})
                    .as_object()
                    .unwrap(),
                deadline,
            )
            .await
        }
    };

    // A lifecycle operation must wait while the scheduler is starting a scope.
    let (started, wait_for_start) = oneshot::channel();
    let (resume, wait_for_resume) = oneshot::channel();
    *fixture.runner.cron_gate.lock().unwrap() = Some(CronGate {
        site: SITE,
        started,
        resume: wait_for_resume,
    });
    let during_launch = async {
        wait_for_start.await.unwrap();
        let error = change(Instant::now() + Duration::from_millis(100))
            .await
            .unwrap_err();
        assert_eq!(error.message, timed_out().message);
        // Once systemd confirms the scope exists, the same lifecycle action
        // can complete while the job is still running.
        fixture
            .runner
            .cron_scope_active
            .store(true, Ordering::Relaxed);
        let result = change(Instant::now() + INSTALL_TIMEOUT).await;
        assert!(result.is_ok(), "{result:?}");
        resume.send(()).unwrap();
    };
    let (tick, ()) = tokio::join!(schedule::tick_at(&fixture.ops, now), during_launch);
    tick.unwrap();
    assert_eq!(fixture.cron_runs(), 1);

    assert_eq!(std::fs::metadata(fixture.at(SITE)).unwrap().ino(), identity);
    queued
        .run_next(
            &fixture.ops,
            Instant::now() + Duration::from_secs(1),
            &mut false,
        )
        .await
        .unwrap();
    assert_eq!(fixture.cron_runs(), 1);
}

#[tokio::test]
async fn queued_schedule_uses_the_current_manifest() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let now = 1_000;
    let app = Arc::new(scheduled_root(fs, "alice", "example.com", now));
    write_manifest(fs, &app);
    let queued = schedule::SiteJobs::plan(
        fs,
        "alice".into(),
        "example.com".into(),
        std::slice::from_ref(&app),
        now,
        None,
    )
    .unwrap();
    let mut current = state::read(fs, &app.file()).unwrap().unwrap();
    current.cron[0].argv[1] = "updated-artisan".into();
    write_manifest(fs, &current);

    let refreshed = queued
        .run_next(
            &fixture.ops,
            Instant::now() + Duration::from_secs(1),
            &mut false,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fixture.cron_runs(), 0);
    assert!(
        refreshed
            .run_next(
                &fixture.ops,
                Instant::now() + Duration::from_secs(1),
                &mut false
            )
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(fixture.cron_runs(), 1);
    assert!(
        fixture
            .runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|command| { command.args.iter().any(|arg| arg == "updated-artisan") })
    );
}

#[tokio::test(start_paused = true)]
async fn a_slow_sites_backlog_cannot_fill_other_sites_worker_slots() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let now = 1_000;
    let other_site = fixture.at("home/alice/web/other.example");
    std::fs::create_dir_all(other_site.join("public_html")).unwrap();
    let owner = std::fs::metadata(fixture.at(DOCROOT)).unwrap();
    for path in [&other_site, &other_site.join("public_html")] {
        chown(path, Some(owner.uid()), Some(owner.gid())).unwrap();
    }
    std::fs::write(
        fixture.at("etc/nginx/lpanel/sites/other.example.conf"),
        templates::render_vhost(fs, "alice", "other.example", &[], false)
            .unwrap()
            .contents,
    )
    .unwrap();
    write_manifest(fs, &scheduled_root(fs, "alice", "other.example", now - 100));
    let app = scheduled_root(fs, "alice", "example.com", now - 100);
    write_manifest(fs, &app);
    let owner = std::fs::metadata(fixture.at(DOCROOT)).unwrap();
    for index in 0..8 {
        let mut subfolder = scheduled_root(fs, "alice", "example.com", now - 100);
        subfolder.path = format!("/app{index}");
        let dir = fixture.at(DOCROOT).join(format!("app{index}"));
        std::fs::create_dir(&dir).unwrap();
        chown(dir, Some(owner.uid()), Some(owner.gid())).unwrap();
        write_manifest(fs, &subfolder);
    }
    let (started, wait_for_start) = oneshot::channel();
    let (resume, wait_for_resume) = oneshot::channel();
    *fixture.runner.cron_gate.lock().unwrap() = Some(CronGate {
        site: SITE,
        started,
        resume: wait_for_resume,
    });
    let inspect = async {
        wait_for_start.await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(fixture.cron_runs_in("home/alice/web/other.example"), 1);
        assert_eq!(fixture.cron_runs_in(SITE), 1);
        tokio::time::advance(Duration::from_secs(11)).await;
        resume.send(()).unwrap();
    };

    let (tick, ()) = tokio::join!(schedule::tick_at(&fixture.ops, now), inspect);
    tick.unwrap();
    assert_eq!(fixture.cron_runs_in(SITE), 1);
    schedule::tick_at(&fixture.ops, now).await.unwrap();
    assert_eq!(fixture.cron_runs_in(SITE), 9);
    assert_eq!(fixture.cron_runs_in("home/alice/web/other.example"), 1);
}
