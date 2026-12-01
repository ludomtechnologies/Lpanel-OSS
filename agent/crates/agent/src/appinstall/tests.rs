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
    command::{CommandRunner, test_support::HostedServices},
    database::tests::FakeSession,
    fs_root::FsRoot,
};

const PASSWORD: &str = "a password for tests";
const ARCHIVE: &[u8] = b"fake release archive";
const DOCROOT: &str = "home/alice/web/example.com/public_html";
const SITE: &str = "home/alice/web/example.com";
const VHOST: &str = "etc/nginx/lpanel/sites/example.com.conf";
const RECIPE: &str = include_str!("../../recipes/fixtures/engine.toml");
const JOOMLA_VERSION: &str = "5.4.10";
const JOOMLA_ARCHIVE: &str = "Joomla_5.4.10-Stable-Full_Package.tar.gz";
const JOOMLA_URL: &str = "https://github.com/joomla/joomla-cms/releases/download/5.4.10/Joomla_5.4.10-Stable-Full_Package.tar.gz";

#[derive(Clone, Copy, Default)]
enum Failure {
    #[default]
    None,
    Checksum,
    JoomlaInstall,
    JoomlaMissingAdmin,
    JoomlaUpdate,
    JoomlaUpdateNoCompletion,
    JoomlaUpdateChecksum,
    JoomlaPublish,
    JoomlaPrivatePaths,
    Nginx,
    WriterSymlink,
}

struct Runner {
    services: HostedServices,
    root: PathBuf,
    calls: Mutex<Vec<Command>>,
    cron_gate: Mutex<Option<CronGate>>,
    reload_gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    cron_scope_active: AtomicBool,
    failure: Failure,
    joomla_database: Mutex<Vec<u8>>,
    restore_blocked: AtomicBool,
}

struct CronGate {
    site: &'static str,
    started: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

impl Runner {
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
                        let url = *argv.last().unwrap();
                        let expected = if matches!(self.failure, Failure::Checksum) {
                            HEXLOWER.encode(&[0; 32])
                        } else {
                            HEXLOWER.encode(digest(&SHA256, ARCHIVE).as_ref())
                        };
                        if url.ends_with(".sha256") {
                            assert!(argv.contains(&"--fsize=8192:8192"));
                            writeln!(file, "{expected} *fixture.tar.gz")?;
                        } else if url.starts_with("https://api.github.com") {
                            assert!(argv.contains(&"--fsize=131072:131072"));
                            let release = if url.ends_with("/5.4.11") {
                                let mut release: Value = serde_json::from_str(include_str!(
                                    "../../recipes/fixtures/joomla-update-release.json"
                                ))
                                .unwrap();
                                let digest =
                                    if matches!(self.failure, Failure::JoomlaUpdateChecksum) {
                                        "0".repeat(64)
                                    } else {
                                        expected
                                    };
                                release["assets"][0]["digest"] = json!(format!("sha256:{digest}"));
                                release
                            } else {
                                assert_eq!(
                                    url,
                                    "https://api.github.com/repos/joomla/joomla-cms/releases/tags/5.4.10"
                                );
                                json!({
                                    "draft": false,
                                    "prerelease": false,
                                    "assets": [{
                                        "name": JOOMLA_ARCHIVE,
                                        "browser_download_url": JOOMLA_URL,
                                        "digest": format!("sha256:{expected}"),
                                    }],
                                })
                            };
                            write!(file, "{release}")?;
                        } else {
                            assert!(argv.contains(&"--fsize=134217728:134217728"));
                            assert!(
                                url == JOOMLA_URL
                                    || url.ends_with("/fixture.tar.gz")
                                    || url.ends_with("/Joomla_5.4.11-Stable-Update_Package.zip")
                            );
                            file.write_all(ARCHIVE)?;
                        }
                    } else if argv.contains(&"/usr/bin/tar") {
                        let archive =
                            argv[argv.iter().position(|arg| *arg == "--file").unwrap() + 1];
                        let commands = self.calls.lock().unwrap();
                        if let Some(download) = commands.iter().find(|command| {
                            command.args.last().is_some_and(|arg| arg == JOOMLA_URL)
                        }) {
                            use std::os::unix::fs::FileExt;

                            // Even a writer holding the old download descriptor cannot
                            // replace the verified bytes that extraction opens.
                            let download = download.output_file().unwrap();
                            download.write_all_at(b"changed release archive", 0)?;
                            let verified = fs::metadata(archive)?;
                            assert_ne!(verified.ino(), download.metadata()?.ino());
                            assert_eq!(verified.uid(), geteuid().as_raw());
                            assert_eq!(verified.mode() & 0o777, 0o440);
                        }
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
                    } else if argv.contains(&"/usr/bin/cp") {
                        let source = Path::new(argv[argv.len() - 2]);
                        copy_tree(source, cwd)?;
                    } else if argv.contains(&"/usr/bin/mariadb-dump") {
                        assert!(argv.contains(&"--single-transaction"));
                        assert!(argv.contains(&"--add-drop-database"));
                        assert_eq!(argv.last(), Some(&"alice_store"));
                        let options = argv
                            .iter()
                            .find_map(|arg| arg.strip_prefix("--defaults-file="))
                            .unwrap();
                        assert!(fs::read_to_string(options)?.contains("user=alice_store"));
                        assert!(argv.iter().all(|arg| !arg.contains("fixture-db-password")));
                        command
                            .output_file()
                            .unwrap()
                            .write_all(&self.joomla_database.lock().unwrap())?;
                    } else if argv.contains(&"/usr/bin/mariadb") {
                        assert!(argv.contains(&"--binary-mode"));
                        assert!(argv.iter().all(|arg| !arg.contains("fixture-db-password")));
                        let dump = command.input_file().unwrap();
                        assert_eq!(dump.metadata()?.mode() & 0o777, 0o600);
                        let mut database = self.joomla_database.lock().unwrap();
                        database.clear();
                        if self.restore_blocked.load(Ordering::Relaxed) {
                            output.status = ExitStatus::from_raw(1 << 8);
                        } else {
                            (&*dump).read_to_end(&mut database)?;
                        }
                    } else if argv.contains(&"/usr/bin/rm") {
                        fs::remove_dir(cwd.join(argv.last().unwrap()))?;
                    } else {
                        assert!(argv.contains(&"/usr/bin/php"));
                        if argv.contains(&"installation/joomla.php") {
                            assert!(cwd.join("installation").is_dir());
                            assert!(argv.contains(&"--site-name=example.com"));
                            assert!(argv.contains(&"--admin-user=owner"));
                            assert!(argv.contains(&"--admin-username=owner"));
                            assert!(argv.contains(&"--admin-email=owner@example.net"));
                            assert!(argv.contains(&"--db-type=mysqli"));
                            assert!(argv.contains(&"--db-host=localhost"));
                            assert!(argv.contains(&"--db-user=alice_store"));
                            assert!(argv.contains(&"--db-name=alice_store"));
                            let stdin =
                                std::str::from_utf8(command.stdin_bytes().unwrap()).unwrap();
                            let (admin, db) =
                                stdin.trim_end_matches('\n').split_once('\n').unwrap();
                            assert!(admin == PASSWORD);
                            assert!(database::valid_operation_lock(db));
                            assert!(
                                !argv
                                    .iter()
                                    .any(|arg| arg.contains(db) || arg.contains(admin))
                            );
                            fs::write(cwd.join("configuration.php"), b"fixture")?;
                            for (dir, file) in [
                                ("administrator/logs", "install.log"),
                                ("tmp", "install.tmp"),
                            ] {
                                fs::create_dir_all(cwd.join(dir))?;
                                fs::write(cwd.join(dir).join(file), b"private fixture")?;
                            }
                            if matches!(self.failure, Failure::JoomlaInstall) {
                                output.status = ExitStatus::from_raw(1 << 8);
                            }
                        } else if argv.contains(&"core:update") {
                            assert!(argv.contains(&"cli/joomla.php"));
                            let adapter = argv
                                .iter()
                                .find_map(|arg| arg.strip_prefix("auto_prepend_file="))
                                .unwrap();
                            let adapter = Path::new(adapter);
                            let workspace = adapter.parent().unwrap();
                            assert!(
                                fs::read_to_string(adapter)?.contains("extends UpdateCoreCommand")
                            );
                            assert_eq!(fs::read(cwd.join("configuration.php"))?, b"fixture");
                            if workspace.join("joomla-target").is_file() {
                                let archive = workspace.join("package.zip");
                                assert_eq!(archive.metadata()?.mode() & 0o777, 0o440);
                                assert_eq!(fs::read(archive)?, ARCHIVE);
                                assert_eq!(fs::read(workspace.join("joomla-target"))?, b"5.4.11");
                                assert!(workspace.join("database.sql").is_file());
                                fs::write(cwd.join("configuration.php"), b"updated fixture")?;
                                fs::write(cwd.join("update.php"), b"new release")?;
                                *self.joomla_database.lock().unwrap() = b"updated schema".to_vec();
                                match self.failure {
                                    Failure::JoomlaUpdate => {
                                        output.status = ExitStatus::from_raw(1 << 8)
                                    }
                                    Failure::JoomlaUpdateNoCompletion => (),
                                    _ => {
                                        output.stdout = b"LPANEL_JOOMLA_UPDATE_COMPLETE\n".to_vec()
                                    }
                                }
                            } else {
                                output.stdout = b"LPANEL_JOOMLA_TARGET=5.4.11\n".to_vec();
                            }
                        } else if argv.iter().any(|arg| arg.contains("user_usergroup_map")) {
                            assert!(!cwd.join("installation").exists());
                            assert!(cwd.join("configuration.php").is_file());
                            assert!(argv.iter().any(|arg| arg.contains("user_usergroup_map")));
                            assert_eq!(
                                &argv[argv.len() - 4..],
                                ["alice_store", "alice_store", "owner", "owner@example.net"]
                            );
                            let input = command.stdin_bytes().unwrap();
                            assert!(input.starts_with(PASSWORD.as_bytes()));
                            if matches!(self.failure, Failure::JoomlaMissingAdmin) {
                                output.status = ExitStatus::from_raw(1 << 8);
                            }
                        } else if argv
                            .iter()
                            .any(|arg| arg.contains("JSON_UNESCAPED_SLASHES"))
                        {
                            output.stdout =
                                br#"{"database":"alice_store","password":"fixture-db-password"}"#
                                    .to_vec();
                        } else if argv.iter().any(|arg| arg.contains("simplexml_load_file")) {
                            assert_eq!(&argv[argv.len() - 2..], ["5.4.11", "alice_store"]);
                            assert_eq!(
                                fs::read(cwd.join("configuration.php"))?,
                                b"updated fixture"
                            );
                        } else if let Some([_, _, script]) = argv
                            .windows(3)
                            .find(|args| args[..2] == ["/usr/bin/php", "-r"])
                        {
                            // Model the relocation without running PHP in the test suite.
                            assert!(script.contains(r#"$private = ".lpanel-joomla""#));
                            assert!(script.contains("mkdir($private, 0700)"));
                            assert!(script.contains(r#""log_path" => "administrator/logs""#));
                            assert!(script.contains(r#""tmp_path" => "tmp""#));
                            assert!(script.contains("rename($source, $destination)"));
                            assert!(script.contains("chmod($destination, 0700)"));
                            assert!(
                                script.contains(r#""__DIR__ . " . var_export($paths[$key], true)"#)
                            );
                            let private = cwd.join(".lpanel-joomla");
                            fs::create_dir(&private)?;
                            fs::set_permissions(&private, fs::Permissions::from_mode(0o700))?;
                            for (source, name) in [("administrator/logs", "logs"), ("tmp", "tmp")] {
                                if name == "tmp"
                                    && matches!(self.failure, Failure::JoomlaPrivatePaths)
                                {
                                    output.status = ExitStatus::from_raw(1 << 8);
                                    break;
                                }
                                let destination = private.join(name);
                                fs::rename(cwd.join(source), &destination)?;
                                fs::set_permissions(
                                    destination,
                                    fs::Permissions::from_mode(0o700),
                                )?;
                            }
                        } else if argv.contains(&"schedule:run") {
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
                "/usr/bin/systemctl" if argv[0] == "show" => {
                    let response = if argv.last().unwrap().ends_with(".scope") {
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
                    if matches!(self.failure, Failure::JoomlaPublish)
                        && self.root.join(DOCROOT).join("cms/update.php").exists()
                    {
                        output.status = ExitStatus::from_raw(1 << 8);
                    }
                    let gate = self.reload_gate.lock().unwrap().take();
                    if let Some((started, resume)) = gate {
                        started.send(()).unwrap();
                        resume.await.unwrap();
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

fn copy_tree(source: &Path, destination: &Path) -> io::Result<()> {
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            fs::create_dir(&target)?;
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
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
        let runner = Arc::new(Runner {
            services: HostedServices::new(root.path()),
            root: root.path().to_owned(),
            calls: Mutex::default(),
            cron_gate: Mutex::default(),
            reload_gate: Mutex::default(),
            cron_scope_active: AtomicBool::default(),
            failure,
            joomla_database: Mutex::new(b"original schema and rows".to_vec()),
            restore_blocked: AtomicBool::new(false),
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
                            .and_then(|arg| arg.strip_prefix("--chdir="))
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
    }
}

fn params() -> AppInstallParams {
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
            "app": "joomla", "version": "1.2.3", "path": "/", "db_name": "alice_store",
            "admin_user": "owner", "admin_email": "owner@example.net", "locale": "en_US"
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
    .unwrap()
}

async fn install_joomla(fixture: &Fixture, path: &str) -> Result<Value, ResponseError> {
    let mut input = params();
    input.version = JOOMLA_VERSION.into();
    input.path = path.into();
    super::run(
        fixture.ops.clone(),
        input,
        Zeroizing::new(PASSWORD.to_owned()),
        |_, _| {},
    )
    .await
}

#[tokio::test]
async fn installs_joomla_in_the_recorded_subfolder_from_the_verified_copy() {
    let fixture = Fixture::new(Failure::None);
    let installed = install_joomla(&fixture, "/cms").await.unwrap();
    assert_eq!(
        installed,
        json!({"app": "joomla", "version": JOOMLA_VERSION, "path": "/cms", "database": "alice_store"})
    );
    let dir = fixture.at(DOCROOT).join("cms");
    assert!(dir.join("configuration.php").exists());
    assert!(!dir.join("installation").exists());
    assert!(fixture.at(DOCROOT).join("index.html").exists());
    assert_eq!(fixture.database_present().await, (true, true));

    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    assert_eq!(
        fs::read_dir(fixture.at("home/.lpanel-appinstall"))
            .unwrap()
            .count(),
        0
    );

    let manifest = state::install_file("alice", "example.com", "/cms");
    let receipt = fixture
        .root
        .path()
        .join(manifest.with_extension("joomla").strip_prefix("/").unwrap());
    assert!(receipt.is_file());
    site::dispatch(
        &fixture.ops,
        site::Action::Delete,
        json!({"user": "alice", "domain": "example.com"})
            .as_object()
            .unwrap(),
        Instant::now() + INSTALL_TIMEOUT,
    )
    .await
    .unwrap();
    assert!(!receipt.exists());
}

#[tokio::test]
async fn joomla_protects_existing_log_and_temporary_files_on_publication() {
    for path in ["/", "/apps/cms"] {
        let fixture = Fixture::new(Failure::None);
        let docroot = fixture.at(DOCROOT);
        if path != "/" {
            fs::create_dir(docroot.join("apps")).unwrap();
            let metadata = fs::metadata(&docroot).unwrap();
            if geteuid().is_root() {
                chown(
                    docroot.join("apps"),
                    Some(metadata.uid()),
                    Some(metadata.gid()),
                )
                .unwrap();
            }
        }
        install_joomla(&fixture, path).await.unwrap();
        let dir = docroot.join(path.trim_start_matches('/'));
        assert!(!dir.join("administrator/logs").exists());
        assert!(!dir.join("tmp").exists());
        let private = dir.join(".lpanel-joomla");
        for directory in [&private, &private.join("logs"), &private.join("tmp")] {
            assert_eq!(directory.metadata().unwrap().mode() & 0o777, 0o700);
        }
        for file in ["logs/install.log", "tmp/install.tmp"] {
            assert_eq!(fs::read(private.join(file)).unwrap(), b"private fixture");
        }
        let vhost = fs::read_to_string(fixture.at(VHOST)).unwrap();
        let deny_hidden = vhost.find("location ~ /\\. {\n        deny all;").unwrap();
        assert!(deny_hidden < vhost.find("fastcgi_pass").unwrap());
    }
}

async fn update_joomla(fixture: &Fixture, path: &str) -> Result<Value, ResponseError> {
    let params = json!({"site_id": {"user": "alice", "domain": "example.com"}, "path": path});
    joomla::update_with_env(
        &fixture.ops,
        params.as_object().unwrap(),
        Instant::now() + INSTALL_TIMEOUT,
        |_| Ok("panel.example.net".into()),
    )
    .await
}

#[tokio::test]
async fn joomla_update_publishes_verified_files_and_database_for_existing_install() {
    for path in ["/", "/cms"] {
        let fixture = Fixture::new(Failure::None);
        install_joomla(&fixture, path).await.unwrap();
        let manifest = state::install_file("alice", "example.com", path);
        let old_id = state::read(&fixture.ops.fs, &manifest).unwrap().unwrap().id;
        let app = fixture.at(DOCROOT).join(path.trim_start_matches('/'));
        fs::write(app.join("custom.txt"), b"tenant content").unwrap();
        assert_eq!(
            update_joomla(&fixture, path).await.unwrap(),
            json!({"app": "joomla", "path": path, "updated": true, "version": "5.4.11"})
        );
        let installed = state::read(&fixture.ops.fs, &manifest).unwrap().unwrap();
        assert_ne!(installed.id, old_id);
        assert!(installed.is_joomla(&fixture.ops.fs).unwrap());
        assert_eq!(
            fs::read(app.join("configuration.php")).unwrap(),
            b"updated fixture"
        );
        assert_eq!(fs::read(app.join("custom.txt")).unwrap(), b"tenant content");
        assert_eq!(
            *fixture.runner.joomla_database.lock().unwrap(),
            b"updated schema"
        );
        assert_eq!(fixture.database_present().await, (true, true));
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn joomla_update_restores_files_and_database_after_failures() {
    for failure in [
        Failure::JoomlaUpdate,
        Failure::JoomlaUpdateNoCompletion,
        Failure::JoomlaUpdateChecksum,
        Failure::JoomlaPublish,
    ] {
        let fixture = Fixture::new(failure);
        install_joomla(&fixture, "/cms").await.unwrap();
        let config = fixture.at(DOCROOT).join("cms/configuration.php");
        let manifest = state::install_file("alice", "example.com", "/cms");
        let snapshots = [
            config.clone(),
            fixture.at(VHOST),
            fixture.at(manifest.strip_prefix("/").unwrap().to_str().unwrap()),
        ]
        .map(|file| (fs::read(&file).unwrap(), file));
        let error = update_joomla(&fixture, "/cms").await.unwrap_err();
        assert!(
            matches!(error.code, ErrorCode::CommandFailed),
            "{}",
            error.message
        );
        if matches!(failure, Failure::JoomlaUpdateChecksum) {
            assert!(error.message.contains("SHA-256 mismatch"));
        }
        for (bytes, file) in snapshots {
            assert_eq!(fs::read(file).unwrap(), bytes);
        }
        assert!(!config.with_file_name("update.php").exists());
        assert_eq!(
            *fixture.runner.joomla_database.lock().unwrap(),
            b"original schema and rows"
        );
        assert_eq!(fixture.database_present().await, (true, true));
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn joomla_update_retries_incomplete_database_restore() {
    let fixture = Fixture::new(Failure::JoomlaUpdate);
    install_joomla(&fixture, "/cms").await.unwrap();
    fixture
        .runner
        .restore_blocked
        .store(true, Ordering::Relaxed);
    let error = update_joomla(&fixture, "/cms").await.unwrap_err();
    assert!(error.message.contains("rollback incomplete"));
    assert!(fixture.runner.joomla_database.lock().unwrap().is_empty());
    let pending = Pending::load(&fixture.ops.fs, "alice").unwrap().unwrap();
    assert_eq!(pending.update_database.as_deref(), Some("alice_store"));
    fixture
        .runner
        .restore_blocked
        .store(false, Ordering::Relaxed);
    recover(&fixture.ops).await;
    assert_eq!(
        *fixture.runner.joomla_database.lock().unwrap(),
        b"original schema and rows"
    );
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn joomla_update_rejects_unmanaged_path_before_running_commands() {
    let fixture = Fixture::new(Failure::None);
    install_joomla(&fixture, "/cms").await.unwrap();
    fixture.runner.calls.lock().unwrap().clear();
    let error = update_joomla(&fixture, "/").await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::NotFound));
    assert!(fixture.runner.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn joomla_update_rpc_rejects_caller_supplied_package_metadata() {
    let fixture = Fixture::new(Failure::None);
    let request = br#"{
        "id": "joomla-update",
        "op": "appinstall.update",
        "params": {
            "site_id": {"user": "alice", "domain": "example.com"},
            "path": "/cms",
            "checksum_url": "https://example.net/checksum"
        }
    }"#;
    let reply =
        crate::dispatch_with_context(request, Instant::now() + INSTALL_TIMEOUT, &fixture.ops).await;
    assert!(matches!(reply.error.unwrap().code, ErrorCode::Validation));
    assert!(fixture.runner.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn joomla_install_rejects_bad_checksums_and_rolls_back_failed_installers() {
    for failure in [Failure::Checksum, Failure::JoomlaInstall] {
        let fixture = Fixture::new(failure);
        let error = install_joomla(&fixture, "/").await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::CommandFailed));
        let extracted = fixture
            .runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|command| command.args.iter().any(|arg| arg == "/usr/bin/tar"));
        assert_eq!(extracted, matches!(failure, Failure::JoomlaInstall));
        assert_eq!(fixture.database_present().await, (false, false));
        assert!(fixture.at(DOCROOT).join("index.html").is_file());
        assert!(!fixture.at(DOCROOT).join("configuration.php").exists());
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn joomla_rolls_back_if_cli_writes_config_without_creating_admin() {
    let fixture = Fixture::new(Failure::JoomlaMissingAdmin);
    let error = install_joomla(&fixture, "/cms").await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed));
    assert_eq!(fixture.database_present().await, (false, false));
    assert!(!fixture.at(DOCROOT).join("cms").exists());
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    let manifest = state::install_file("alice", "example.com", "/cms");
    assert!(state::read(&fixture.ops.fs, &manifest).unwrap().is_none());
}

#[tokio::test]
async fn joomla_rejects_long_password_before_starting_install() {
    let fixture = Fixture::new(Failure::None);
    let mut input = params();
    input.app = "joomla".into();
    let password = "é".repeat(36);
    assert!(lpanel_proto::validate::appinstall_password("joomla", &password).is_ok());
    let error = run(
        fixture.ops.clone(),
        input,
        Zeroizing::new(format!("{password}a")),
        |_, _| panic!("rejected password reached the recipe"),
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation));
    assert!(error.message.contains("72 bytes"));
    assert!(fixture.runner.calls.lock().unwrap().is_empty());
    assert_eq!(fixture.database_present().await, (false, false));
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn joomla_rolls_back_if_private_path_setup_fails() {
    let fixture = Fixture::new(Failure::JoomlaPrivatePaths);
    let original_vhost = fs::read(fixture.at(VHOST)).unwrap();
    let error = install_joomla(&fixture, "/cms").await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed));
    assert!(!fixture.at(DOCROOT).join("cms").exists());
    assert_eq!(fs::read(fixture.at(VHOST)).unwrap(), original_vhost);
    assert_eq!(fixture.database_present().await, (false, false));
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    let manifest = state::install_file("alice", "example.com", "/cms");
    assert!(state::read(&fixture.ops.fs, &manifest).unwrap().is_none());
}

#[test]
fn github_checksum_requires_a_stable_release_and_exact_asset() {
    let digest = "a".repeat(64);
    let asset = json!({
        "name": JOOMLA_ARCHIVE,
        "browser_download_url": JOOMLA_URL,
        "digest": format!("sha256:{digest}"),
    });
    let mut release = json!({
        "draft": false,
        "prerelease": false,
        "assets": [asset],
    });
    let checksum =
        |release: &Value| github_asset_checksum(&release.to_string(), JOOMLA_ARCHIVE, JOOMLA_URL);
    assert_eq!(checksum(&release), Some(digest.clone()));
    release["prerelease"] = json!(true);
    assert_eq!(checksum(&release), None);
    release["prerelease"] = json!(false);
    release["assets"] = json!([asset, asset]);
    assert_eq!(checksum(&release), None);
    release["assets"] = json!([asset]);
    release["assets"][0]["digest"] = Value::Null;
    assert_eq!(checksum(&release), None);
    release["body"] = json!(format!("| [GNU Zip Archive]({JOOMLA_URL}) | `{digest}` |"));
    assert_eq!(checksum(&release), Some(digest.clone()));
    release["body"] = json!(format!(
        "| [GNU Zip Archive]({JOOMLA_URL}) | `{digest}` |\n| [Conflicting archive]({JOOMLA_URL}) | `{digest}` |"
    ));
    assert_eq!(checksum(&release), None);
    release["assets"][0] = asset;
    release["assets"][0]["browser_download_url"] = json!("https://example.net/other.tar.gz");
    assert_eq!(checksum(&release), None);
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
    fixture.install(|_, _| {}).await.unwrap();
    let alice = fixture.manifest();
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
        update_database: None,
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
        update_database: None,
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
        update_database: None,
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
        update_database: None,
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
        .run_next(&fixture.ops, Instant::now() + Duration::from_secs(1))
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
        .run_next(&fixture.ops, Instant::now() + Duration::from_secs(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fixture.cron_runs(), 0);
    assert!(
        refreshed
            .run_next(&fixture.ops, Instant::now() + Duration::from_secs(1))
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
