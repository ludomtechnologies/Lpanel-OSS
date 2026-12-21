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
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use lpanel_proto::validate::{
    AppInstallSchedule, AppInstallSite, AppInstallTarget, WordPressSchedule,
};
use nix::unistd::geteuid;
use ring::digest::digest;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::{Notify, oneshot},
};

use super::*;
use crate::{
    command::{CommandRunner, RealRunner, test_support::HostedServices},
    database::tests::FakeSession,
    fs_root::FsRoot,
};

const PASSWORD: &str = "a password for tests";
const SITE_COPY_DUMP: &[u8] =
    br#"INSERT INTO wp_options VALUES ('fixture','s:23:"http://example.com/path";');"#;
const ARCHIVE: &[u8] = b"fake release archive";
const DOCROOT: &str = "home/alice/web/example.com/public_html";
const SITE: &str = "home/alice/web/example.com";
const VHOST: &str = "etc/nginx/lpanel/sites/example.com.conf";
const NGINX_CGROUP: &str = "sys/fs/cgroup/system.slice/nginx.service/cgroup.procs";
const RECIPE: &str = include_str!("../../recipes/fixtures/engine.toml");
const PLAN_LIMITS: lpanel_proto::validate::AppQueueLimits =
    lpanel_proto::validate::AppQueueLimits {
        memory_mb: 192,
        cpu_percent: 40,
        tasks_max: 19,
    };
const CORE_ZIP_URL: &str = "https://downloads.wordpress.org/release/fr_FR/wordpress-7.1.zip";
const PLUGIN_ZIP_URL: &str = "https://downloads.wordpress.org/plugin/litespeed-cache.7.9.4.zip";
const PLUGIN_CHECKSUM_URL: &str =
    "https://downloads.wordpress.org/plugin-checksums/litespeed-cache/7.9.4.json";
const CORE_ZIP: &[u8] = b"fixture core zip";
const PLUGIN_FILE: &str = "litespeed-cache/litespeed-cache.php";
const PLUGIN_ZIP: &[u8] = b"fixture plugin zip";
const THEME_ZIP: &[u8] = b"fixture theme zip";
const THEME_FILE: &str = "twentytwentyfive/style.css";
const THEME_ZIP_URL: &str = "https://downloads.wordpress.org/theme/twentytwentyfive.1.5.zip";
const PACKAGE_MANIFEST: &[u8] = b"fixture plugin manifest";
const WORDPRESS_ARCHIVE_URL: &str = "https://fr.wordpress.org/wordpress-7.0-fr_FR.tar.gz";
const LONG_WORDPRESS_PATH: &str = concat!(
    "wp-includes/blocks/fixture/",
    "a-very-long-wordpress-core-filename-that-must-be-kept-in-full-during-tar-extraction.php"
);

fn wordpress_archive() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| {
        let root = tempfile::tempdir().unwrap();
        let wordpress = root.path().join("wordpress");
        let long_path = wordpress.join(LONG_WORDPRESS_PATH);
        fs::create_dir_all(long_path.parent().unwrap()).unwrap();
        fs::write(long_path, b"long filename fixture").unwrap();
        fs::write(wordpress.join("index.php"), b"fixture").unwrap();
        fs::create_dir_all(wordpress.join("wp-content/plugins")).unwrap();
        fs::create_dir_all(wordpress.join("wp-content/themes/twentytwentyfive")).unwrap();
        fs::write(wordpress.join("wp-content/index.php"), b"bundled content").unwrap();
        let archive = std::process::Command::new("/usr/bin/tar")
            .args([
                "--format=pax",
                "--create",
                "--gzip",
                "--file=-",
                "wordpress",
            ])
            .current_dir(root.path())
            .output()
            .unwrap();
        assert!(archive.status.success());
        archive.stdout
    })
}
const JOOMLA_VERSION: &str = "5.4.10";
const JOOMLA_ARCHIVE: &str = "Joomla_5.4.10-Stable-Full_Package.tar.gz";
const JOOMLA_URL: &str = "https://github.com/joomla/joomla-cms/releases/download/5.4.10/Joomla_5.4.10-Stable-Full_Package.tar.gz";
const JOOMLA_METADATA_URL: &str =
    "https://api.github.com/repos/joomla/joomla-cms/releases/tags/5.4.10";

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
    SiteCopyValidation,
    SiteCopyDrain,
    SiteCopyLegacyPool,
    SiteCopyTenantConfig,
    SiteCopyMovedRoot,
    SiteCopyWrongConnection,
    SiteCopyProtectedClone,
    SiteCopyNestedApp,
    SiteCopyWordPressStaging,
    SiteCopyQuotaAfterImport,
    WriterSymlink,
    LaravelMigration,
    LaravelPlatform,
    LaravelUpdate,
    LaravelStagedBoot,
    LaravelLiveBoot,
    LaravelQueueRestart,
    WordPressLoginLint,
    WordPressThemeChecksum,
    WordPressLoginGrant,
    WordPressArchiveChecksum,
    WordPressMissingChecksum,
    WordPressFilesChecksum,
    CoreZipMismatch,
    PluginZipMismatch,
    UntrustedPluginOffer,
    MixedPluginOffers,
    DatabaseUpgradeTimeout,
    WordPressDatabaseVersionMismatch,
    WordPressMultisite,
    WordPressFileExchange,
    WordPressDrain,
    WordPressDump,
    WordPressCopyImport,
    WordPressCopyReload,
    WordPressCopyHealth,
    WordPressCopyMissedGate,
    WordPressCopyMissedCutoverGate,
    WordPressCopyOldNginxWorker,
    WordPressCopyLateDrain,
    WordPressCopySourceChanged,
    WordPressCopyUnsafeDump,
    WordPressCopyProductionReferences,
    WordPressExtensionActivation,
    WordPressSqlError,
    WordPressCacheSilentExit,
    WordPressCoreChecksum,
    WordPressCoreHealth,
    WordPressThemeHealth,
    WordPressThemeRequiresPhp,
    WordPressThemeRequiresCore,
    ExtractedPluginMismatch,
    CoreScopeUnsettled,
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
    install_scope_gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    wordpress_update_started: Mutex<Option<oneshot::Sender<()>>>,
    wordpress_probe_gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    expect_wordpress_schedule_lock: AtomicBool,
    wordpress_stop_gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    wordpress_stopped: Notify,
    wordpress_database_upgraded: AtomicBool,
    wordpress_database: Mutex<Vec<u8>>,
    refuse_scope_stop: AtomicBool,
    failure: Failure,
    joomla_database: Mutex<Vec<u8>>,
    tamper_joomla_archive: AtomicBool,
    restore_blocked: AtomicBool,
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
        let Some(id) = pending["project"].as_str().filter(|_| {
            pending["path"] == "/"
                && pending["committed"] == false
                && pending["site_copy_databases"].is_null()
        }) else {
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
                "/usr/bin/setpriv" if argv.contains(&"fingerprint-site-copy") => {
                    let root = command.input_file().unwrap();
                    output.stdout =
                        crate::files::fingerprint_site_copy(root, argv.last() == Some(&"backup"))?
                            .as_ref()
                            .to_vec();
                }
                "/usr/bin/prlimit" | "/usr/bin/setpriv"
                    if argv.contains(&"save-site-copy-files") =>
                {
                    let pending = Pending::load(&FsRoot::new(&self.root)?, "alice")
                        .map_err(|error| io::Error::other(error.message))?
                        .unwrap();
                    assert!(
                        self.root
                            .join(
                                super::site_copy::maintenance_marker(&pending.id)
                                    .strip_prefix("/")
                                    .unwrap()
                            )
                            .is_file()
                    );
                    assert!(
                        self.calls.lock().unwrap().iter().any(|call| call
                            .args
                            .first()
                            .is_some_and(|arg| arg == "reload")
                            && call.args.last().is_some_and(|arg| arg == "nginx.service"))
                    );
                    crate::backup::tests::capture_site_copy_files(
                        command.input_file().unwrap(),
                        command.output_file().unwrap(),
                    )?;
                    if matches!(self.failure, Failure::SiteCopyTenantConfig) {
                        let root = self.root.join(DOCROOT);
                        fs::write(root.join("index.html"), "upload outside HTTP")?;
                    }
                }
                "/usr/bin/prlimit" if matches!(argv.last(), Some(&"alice_live" | &"alice_old")) => {
                    assert!(argv.contains(&"--single-transaction"));
                    assert!(argv.contains(&"--no-defaults"));
                    command.output_file().unwrap().write_all(SITE_COPY_DUMP)?;
                }
                "/usr/bin/curl"
                    if argv
                        .last()
                        .unwrap()
                        .contains("/.well-known/lpanel-site-copy-") =>
                {
                    let fs_root = FsRoot::new(&self.root)?;
                    let pending = Pending::load(&fs_root, "alice")
                        .map_err(|error| io::Error::other(error.message))?
                        .unwrap();
                    assert!(
                        fs_root.path_exists(&super::site_copy::maintenance_marker(&pending.id))?
                    );
                    if argv.last().unwrap().ends_with("-status") {
                        if matches!(self.failure, Failure::SiteCopyDrain) {
                            output.status = ExitStatus::from_raw(1 << 8);
                        } else {
                            output.stdout = br#"{"active processes":1,"listen queue":0}"#.to_vec();
                        }
                    } else {
                        assert!(pending.publication.is_some());
                        assert!(fs_root.path_exists(&super::site_copy::probe_script(&pending.id))?);
                        let probe = fs::read_to_string(
                            self.root.join(
                                super::site_copy::probe_script(&pending.id)
                                    .strip_prefix("/")
                                    .unwrap(),
                            ),
                        )?;
                        let proof = probe
                            .lines()
                            .find_map(|line| {
                                line.trim()
                                    .strip_prefix("echo '")
                                    .and_then(|value| value.strip_suffix("';"))
                            })
                            .unwrap();
                        assert!(
                            !command
                                .stdin_bytes()
                                .unwrap()
                                .windows(proof.len())
                                .any(|bytes| bytes == proof.as_bytes())
                        );
                        output.stdout = proof.as_bytes().to_vec();
                        if matches!(self.failure, Failure::SiteCopyMovedRoot) {
                            fs::rename(
                                self.root.join(DOCROOT),
                                self.root.join("home/alice/displaced-site"),
                            )?;
                            fs::create_dir(self.root.join(DOCROOT))?;
                            output.stdout = b"wrong database".to_vec();
                        }
                    }
                }
                "/usr/bin/curl" => {
                    let url = argv.last().unwrap();
                    let (scheme, authority) = url.split_once("://").unwrap();
                    let (domain, _) = authority.split_once('/').unwrap();
                    let port = if scheme == "https" { 443 } else { 80 };
                    assert!(argv.contains(&format!("{domain}:{port}:127.0.0.1").as_str()));
                    let token = command.stdin_bytes().unwrap();
                    let path = if url.ends_with("/blog/") { "blog" } else { "" };
                    let docroot = self
                        .root
                        .join(format!("home/alice/web/{domain}/public_html"))
                        .join(path);
                    let core_new =
                        fs::read(docroot.join("index.php")).is_ok_and(|bytes| bytes == b"new core");
                    let gate = self
                        .root
                        .join("etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance");
                    if let Some(token) = std::str::from_utf8(token)
                        .unwrap()
                        .strip_prefix("header = \"X-Lpanel-Health: copy-")
                        .and_then(|token| token.strip_suffix("\"\n"))
                    {
                        let token = format!("copy-{token}");
                        let hash =
                            |text: &str| HEXLOWER.encode(digest(&SHA256, text.as_bytes()).as_ref());
                        assert_eq!(fs::read_to_string(&gate)?, hash(&token));
                        let pending = Pending::load(&FsRoot::new(&self.root)?, "alice")
                            .map_err(|error| io::Error::other(error.message))?
                            .unwrap();
                        assert!(!pending.committed);
                        assert!(pending.publication.is_some());
                        let marker = wordpress::copy::nginx_marker(&pending.id);
                        assert!(self.root.join(marker.strip_prefix("/").unwrap()).is_file());
                        let vhost = templates::vhost_path(domain);
                        let contents =
                            fs::read_to_string(self.root.join(vhost.strip_prefix("/").unwrap()))?;
                        assert!(contents.contains(&format!("if (-f {})", marker.display())));
                        let replacement = fs::read(docroot.join("index.php"))?;
                        let database = if replacement == b"Edited on staging"
                            && matches!(self.failure, Failure::WordPressCopyHealth)
                        {
                            "alice_live"
                        } else {
                            pending.database.as_ref().unwrap().name.as_str()
                        };
                        let proof = hash(&format!("{token}:{database}:7.0"));
                        output.stdout = format!(
                            "HTTP/1.1 200 OK\r\nX-Lpanel-WordPress-Copy: {proof}\r\n\r\n\n200"
                        )
                        .into_bytes();
                    } else if token.is_empty()
                        && url.ends_with(&format!("{domain}/"))
                        && gate.is_file()
                        && let Some(pending) = Pending::load(&FsRoot::new(&self.root)?, "alice")
                            .map_err(|error| io::Error::other(error.message))?
                        && self
                            .root
                            .join(
                                wordpress::copy::nginx_marker(&pending.id)
                                    .strip_prefix("/")
                                    .unwrap(),
                            )
                            .is_file()
                    {
                        assert!(pending.publication.is_some());
                        let missed = domain == "example.com"
                            && matches!(self.failure, Failure::WordPressCopyMissedCutoverGate);
                        let generation = if missed { "previous" } else { &pending.id };
                        assert!(
                            argv.windows(2)
                                .any(|pair| pair == ["--header", "Connection: close"])
                        );
                        output.stdout = format!(
                            "HTTP/1.1 503 Service Unavailable\r\nX-Lpanel-WordPress-Maintenance: nginx-{generation}\r\n\r\n\n503"
                        )
                        .into_bytes();
                    } else if token.is_empty()
                        && gate.is_file()
                        && !matches!(self.failure, Failure::WordPressCopyMissedGate)
                    {
                        output.stdout = b"HTTP/1.1 503 Service Unavailable\r\nX-Lpanel-WordPress-Maintenance: yes\r\n\r\n\n503".to_vec();
                    } else if core_new && matches!(self.failure, Failure::WordPressCoreHealth)
                        || token.is_empty()
                            && matches!(self.failure, Failure::WordPressThemeHealth)
                            && fs::read(docroot.join("wp-content/themes").join(THEME_FILE))
                                .is_ok_and(|bytes| bytes == b"verified theme")
                    {
                        output.stdout = b"HTTP/1.1 500 Internal Server Error\r\n\r\n\n500".to_vec();
                    } else {
                        let version = if core_new { "7.1" } else { "7.0" };
                        output.stdout = format!(
                            "HTTP/1.1 200 OK\r\nX-Lpanel-WordPress-Version: {version}\r\n\r\n\n200"
                        )
                        .into_bytes();
                    }
                }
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
                    let account = gate
                        .parent()
                        .unwrap()
                        .file_name()
                        .unwrap()
                        .to_str()
                        .unwrap();
                    assert!(
                        argv.contains(&format!("--slice=lpanel-acct-{account}.slice").as_str())
                    );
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
                    let gate = self.install_scope_gate.lock().unwrap().take();
                    if let Some((started, stopped)) = gate {
                        self.cron_scope_active.store(true, Ordering::Relaxed);
                        started.send(()).unwrap();
                        stopped.await.unwrap();
                        assert!(!self.cron_scope_active.load(Ordering::Relaxed));
                        return Err(io::Error::other("installation scope stopped"));
                    }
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
                        assert!(argv.contains(&"--max-time"));
                        let mut file = command.output_file().unwrap();
                        let url = *argv.last().unwrap();
                        let expected = if matches!(self.failure, Failure::Checksum) {
                            HEXLOWER.encode(&[0; 32])
                        } else {
                            HEXLOWER.encode(digest(&SHA256, ARCHIVE).as_ref())
                        };
                        if url.starts_with("https://api.wordpress.org/")
                            || url.starts_with("https://downloads.wordpress.org/")
                        {
                            let may_download_as_site =
                                [CORE_ZIP_URL, PLUGIN_ZIP_URL, THEME_ZIP_URL].contains(&url)
                                    && !argv.contains(&"--head");
                            let vendor = argv.contains(&"--reuid=65534");
                            if may_download_as_site && !vendor {
                                let owner = fs::metadata(self.root.join(DOCROOT))?;
                                assert!(
                                    argv.contains(&format!("--reuid={}", owner.uid()).as_str())
                                );
                                assert!(
                                    argv.contains(&format!("--regid={}", owner.gid()).as_str())
                                );
                            } else {
                                assert!(vendor);
                                assert!(argv.contains(&"--regid=65534"));
                            }
                            assert!(!argv.contains(&"--location"));
                            assert_eq!(cwd, Path::new("/"));
                            if url.starts_with("https://api.wordpress.org/core/version-check/1.7/")
                            {
                                assert!(
                                    url.ends_with("?version=7.0&locale=fr_FR")
                                        || url.ends_with("?version=7.1&locale=fr_FR")
                                );
                                write!(
                                    file,
                                    "{}",
                                    json!({"offers": [{
                                        "response": "upgrade", "locale": "fr_FR", "version": "7.1",
                                        "download": CORE_ZIP_URL
                                    }]})
                                )?;
                            } else if url.starts_with("https://api.wordpress.org/plugins/info/1.2/")
                            {
                                write!(
                                    file,
                                    "{}",
                                    json!({
                                        "slug": "litespeed-cache", "version": "7.9.4",
                                        "download_link": PLUGIN_ZIP_URL,
                                    })
                                )?;
                            } else if url.starts_with("https://api.wordpress.org/themes/info/1.2/")
                            {
                                write!(
                                    file,
                                    "{}",
                                    json!({
                                        "slug": "twentytwentyfive", "version": "1.5",
                                        "download_link": THEME_ZIP_URL,
                                    })
                                )?;
                            } else if url == THEME_ZIP_URL {
                                if argv.contains(&"--head") {
                                    assert!(vendor);
                                    assert!(
                                        argv.windows(2)
                                            .any(|args| args == ["--max-filesize", "134217728"])
                                    );
                                    assert!(argv.contains(&"--fsize=16384:16384"));
                                    writeln!(
                                        file,
                                        "Content-MD5: 1234567890abcdef1234567890abcdef"
                                    )?;
                                } else {
                                    file.write_all(THEME_ZIP)?;
                                }
                            } else if url == format!("{CORE_ZIP_URL}.sha1") {
                                let sum = digest(&SHA1_FOR_LEGACY_USE_ONLY, CORE_ZIP);
                                writeln!(file, "{}", HEXLOWER.encode(sum.as_ref()))?;
                            } else if url == CORE_ZIP_URL {
                                assert!(!vendor);
                                file.write_all(CORE_ZIP)?;
                                if matches!(self.failure, Failure::CoreZipMismatch) {
                                    file.write_all(b"tampered")?;
                                }
                            } else if url == PLUGIN_CHECKSUM_URL {
                                file.write_all(PACKAGE_MANIFEST)?;
                            } else {
                                assert_eq!(url, PLUGIN_ZIP_URL);
                                file.write_all(PLUGIN_ZIP)?;
                            }
                            return Ok(output);
                        }
                        if url.starts_with(WORDPRESS_ARCHIVE_URL)
                            || url.starts_with("https://api.github.com/repos/joomla/joomla-cms/")
                            || url.starts_with("https://github.com/joomla/joomla-cms/")
                        {
                            assert!(argv.contains(&"--reuid=65534"));
                            assert!(argv.contains(&"--regid=65534"));
                            assert_eq!(cwd, Path::new("/"));
                        } else {
                            let owner = fs::metadata(self.root.join(DOCROOT))?;
                            assert!(argv.contains(&format!("--reuid={}", owner.uid()).as_str()));
                            assert!(argv.contains(&format!("--regid={}", owner.gid()).as_str()));
                        }
                        if url.starts_with(WORDPRESS_ARCHIVE_URL) {
                            if url == format!("{WORDPRESS_ARCHIVE_URL}.sha1") {
                                assert!(argv.contains(&"--fsize=8192:8192"));
                                if matches!(self.failure, Failure::WordPressMissingChecksum) {
                                    output.status = ExitStatus::from_raw(22 << 8);
                                } else {
                                    let sum =
                                        digest(&SHA1_FOR_LEGACY_USE_ONLY, wordpress_archive());
                                    writeln!(file, "{}", HEXLOWER.encode(sum.as_ref()))?;
                                }
                            } else {
                                assert_eq!(url, WORDPRESS_ARCHIVE_URL);
                                assert!(argv.contains(&"--fsize=134217728:134217728"));
                                file.write_all(wordpress_archive())?;
                                if matches!(self.failure, Failure::WordPressArchiveChecksum) {
                                    file.write_all(b"changed archive bytes")?;
                                }
                            }
                        } else if url.ends_with(".sha256") {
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
                                assert_eq!(url, JOOMLA_METADATA_URL);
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
                            if url == JOOMLA_URL
                                && self.tamper_joomla_archive.load(Ordering::Relaxed)
                            {
                                file.write_all(b"changed archive bytes")?;
                            }
                        }
                    } else if argv.contains(&"/usr/bin/tar") {
                        let index = argv.iter().position(|arg| *arg == "/usr/bin/tar").unwrap();
                        let archive =
                            argv[argv.iter().position(|arg| *arg == "--file").unwrap() + 1];
                        let bytes = fs::read(archive)?;
                        if bytes.as_slice() != ARCHIVE {
                            assert_eq!(bytes, wordpress_archive());
                            let owner = fs::metadata(cwd)?;
                            let archive_stat = fs::metadata(archive)?;
                            let staging = Path::new(archive).parent().unwrap();
                            assert_eq!(staging, cwd.parent().unwrap());
                            assert_eq!(archive_stat.uid(), geteuid().as_raw());
                            assert_eq!(archive_stat.gid(), owner.gid());
                            assert_eq!(archive_stat.mode() & 0o777, 0o440);
                            assert_eq!(fs::metadata(staging)?.mode() & 0o777, 0o710);
                            assert!(argv.contains(&format!("--reuid={}", owner.uid()).as_str()));
                            assert!(argv.contains(&"--strip-components=1"));
                            assert!(
                                std::process::Command::new(argv[index])
                                    .args(&argv[index + 1..])
                                    .current_dir(cwd)
                                    .status()?
                                    .success()
                            );
                            return Ok(output);
                        }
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
                    } else if argv.iter().any(|arg| arg.ends_with("/site-copy.cnf")) {
                        assert!(argv.contains(&"--local-infile=0"));
                        assert_eq!(argv.last(), Some(&"alice_store"));
                        let mut input = Vec::new();
                        command.input_file().unwrap().read_to_end(&mut input)?;
                        assert_eq!(input, SITE_COPY_DUMP);
                        if matches!(self.failure, Failure::WordPressCopyImport) {
                            output.status = ExitStatus::from_raw(1 << 8);
                        }
                    } else if argv
                        .iter()
                        .any(|arg| arg.ends_with("/laravel-composer.php"))
                    {
                        if argv.contains(&"--update") {
                            self.check_php_config(&argv);
                            assert!(FsRoot::new(&self.root)?.lock_configuration().is_ok());
                            assert!(self.queue.lock().unwrap().active.is_empty());
                            assert!(!cwd.join("storage/large-upload").exists());
                            assert_eq!(&argv[argv.len() - 3..], ["--update", "8.3", "12.0.1"]);
                            assert_eq!(fs::read(cwd.join("composer.lock"))?, b"lock-12.0.1");
                            fs::write(cwd.join("composer.lock"), b"lock-12.0.2")?;
                            write_laravel_version(cwd, "12.0.2")?;
                            fs::write(cwd.join("public/index.php"), b"staged only")?;
                            if matches!(self.failure, Failure::LaravelUpdate) {
                                output.status = ExitStatus::from_raw(1 << 8);
                            } else {
                                output.stdout = b"LPANEL_LARAVEL_UPDATED=12.0.2\n".to_vec();
                            }
                            return Ok(output);
                        }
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
                        fs::create_dir_all(cwd.join("bootstrap/cache"))?;
                        for name in ["packages.php", "services.php"] {
                            let path = cwd.join("bootstrap/cache").join(name);
                            fs::write(&path, b"old manifests")?;
                            own_like(&path, cwd)?;
                        }
                        fs::write(cwd.join("artisan"), b"site entrypoint")?;
                        fs::write(cwd.join("bootstrap/app.php"), b"application bootstrap")?;
                        for (name, bytes) in [
                            ("composer.json", b"{}".as_slice()),
                            ("composer.lock", b"lock-12.0.1"),
                        ] {
                            let file = cwd.join(name);
                            fs::write(&file, bytes)?;
                            own_like(&file, cwd)?;
                        }
                        write_laravel_version(cwd, "12.0.1")?;
                        output.stdout = b"LPANEL_LARAVEL_VERSION=v12.0.1\n".to_vec();
                    } else if argv.iter().any(|arg| arg.ends_with("/laravel-boot.php")) {
                        self.check_php_config(&argv);
                        let uid = fs::metadata(cwd)?.uid();
                        assert!(uid >= 1000);
                        assert!(argv.contains(&format!("--reuid={uid}").as_str()));
                        assert!(argv.contains(&"opcache.enable_cli=0"));
                        let [launcher, mode, domain] = &argv[argv.len() - 3..] else {
                            unreachable!();
                        };
                        assert!(FsRoot::new(&self.root)?.lock_configuration().is_ok());
                        assert_eq!(fs::metadata(launcher)?.mode() & 0o777, 0o440);
                        assert_eq!(
                            fs::read(launcher)?,
                            include_bytes!("../../recipes/laravel-boot.php")
                        );
                        if *mode == "--stage" {
                            assert!(Path::new(domain).join("storage/framework/down").is_file());
                            fs::create_dir(cwd.join("public"))?;
                            return Ok(output);
                        }
                        assert_eq!(domain, &"example.com");
                        assert_eq!(fs::read(cwd.join("composer.lock"))?, b"lock-12.0.2");
                        for name in ["packages.php", "services.php"] {
                            let path = cwd.join("bootstrap/cache").join(name);
                            match *mode {
                                "--prepare" => {
                                    assert_eq!(cwd.file_name().unwrap(), "payload");
                                    assert_eq!(fs::read(&path)?, b"old manifests");
                                    fs::write(&path, b"regenerated manifests")?;
                                }
                                "--verify" => {
                                    assert!(cwd.starts_with(self.root.join(SITE)));
                                    assert!(self.queue.lock().unwrap().active.is_empty());
                                    assert_eq!(fs::read(&path)?, b"regenerated manifests");
                                    if matches!(self.failure, Failure::LaravelLiveBoot) {
                                        // A rewritten manifest has a new inode. Rollback
                                        // must restore the original directory as a unit.
                                        let replacement = path.with_extension("new");
                                        fs::write(&replacement, b"changed during boot")?;
                                        fs::rename(replacement, &path)?;
                                    }
                                }
                                _ => panic!("unexpected Laravel boot probe"),
                            }
                        }
                        match (*mode, self.failure) {
                            ("--prepare", Failure::LaravelStagedBoot) => {
                                output.status = ExitStatus::from_raw(1 << 8);
                            }
                            ("--verify", Failure::LaravelLiveBoot) => (),
                            _ => output.stdout = b"LPANEL_LARAVEL_BOOTED\n".to_vec(),
                        }
                    } else if let Some(start) = argv.iter().position(|arg| *arg == "--parents") {
                        assert!(argv.contains(&"/usr/bin/cp"));
                        let paths = &argv[start + 2..argv.len() - 1];
                        assert_eq!(
                            paths,
                            [
                                "composer.json",
                                "composer.lock",
                                "vendor",
                                "bootstrap/cache",
                                "artisan",
                                "bootstrap/app.php"
                            ]
                        );
                        let stage = Path::new(argv.last().unwrap());
                        assert!(cwd.join("storage/framework/down").is_file());
                        assert!(FsRoot::new(&self.root)?.lock_configuration().is_ok());
                        for name in paths {
                            let source = cwd.join(name);
                            let target = stage.join(name);
                            if source.is_dir() {
                                fs::create_dir_all(&target)?;
                                own_like(&target, stage)?;
                                copy_tree(&source, &target)?;
                            } else {
                                fs::copy(source, &target)?;
                                own_like(&target, stage)?;
                            }
                        }
                    } else if argv.contains(&"/usr/bin/cp") {
                        let source = Path::new(argv[argv.len() - 2]);
                        copy_tree(source, cwd)?;
                    } else if argv
                        .windows(2)
                        .any(|args| args == ["artisan", "down"] || args == ["artisan", "up"])
                    {
                        self.check_php_config(&argv);
                        let fs = FsRoot::new(&self.root)?;
                        assert!(fs.lock_configuration().is_ok());
                        assert!(schedule::lock_site_job(&fs, "alice", "example.com").is_err());
                        let down = cwd.join("storage/framework/down");
                        if argv.contains(&"down") {
                            assert!(argv.contains(&"--render=errors::503"));
                            std::fs::create_dir_all(down.parent().unwrap())?;
                            let maintenance = down.with_file_name("maintenance.php");
                            std::fs::write(&down, br#"{"status":503,"template":"Maintenance","except":[],"secret":null}"#)?;
                            std::fs::write(&maintenance, b"stub")?;
                            own_like(&down, cwd)?;
                            own_like(&maintenance, cwd)?;
                        } else {
                            std::fs::remove_file(down.with_file_name("maintenance.php"))?;
                            std::fs::remove_file(down)?;
                        }
                    } else if argv.contains(&"fingerprint-wordpress") {
                        assert!(FsRoot::new(&self.root)?.lock_configuration().is_ok());
                        let source = command.input_file().unwrap();
                        output.stdout = crate::files::fingerprint_wordpress(source)?
                            .as_ref()
                            .to_vec();
                    } else if argv.contains(&"copy-site") || argv.contains(&"copy-site-wordpress") {
                        let source = fs::read_link(crate::fs_root::directory_path(
                            command.input_file().unwrap(),
                        ))?;
                        let bytes = copy_site_fixture(
                            &source,
                            cwd,
                            &source,
                            0,
                            argv.contains(&"copy-site-wordpress"),
                        )?;
                        let limit = argv.last().unwrap().parse::<u64>().unwrap();
                        if bytes > limit {
                            output.status = ExitStatus::from_raw(1 << 8);
                        } else {
                            output.stdout = bytes.to_le_bytes().to_vec();
                        }
                    } else if argv.contains(&"rewrite-site-config") {
                        let live = command.input_file().unwrap();
                        let stage = File::open(cwd)?;
                        let metadata = stage.metadata()?;
                        let owner = Owner {
                            uid: metadata.uid(),
                            gid: metadata.gid(),
                        };
                        super::site_copy::config::prepare(
                            File::open(cwd.join("../site-copy-input"))?,
                            live,
                            &stage,
                            owner,
                            &mut output.stdout,
                        )?;
                        let prepared: Value = serde_json::from_slice(&output.stdout)?;
                        for app in prepared["apps"].as_array().unwrap() {
                            let name = match app["format"].as_str().unwrap() {
                                "wordpress" => "wp-config.php",
                                "laravel" => ".env",
                                _ => "configuration.php",
                            };
                            let dir = cwd.join(app["path"].as_str().unwrap());
                            own_like(&dir.join(name), &dir)?;
                        }
                    } else if let Some(index) = argv
                        .iter()
                        .position(|arg| *arg == "verify-site-application")
                    {
                        let name = argv[index + 1];
                        let expected = argv[index + 2];
                        let config = fs::read_to_string(cwd.join(name))?;
                        if !expected.is_empty() {
                            assert!(config.contains(expected));
                        }
                        if matches!(self.failure, Failure::SiteCopyWrongConnection) {
                            output.stdout = b"wrong effective connection".to_vec();
                        } else if !argv.contains(&"search-replace") {
                            output.stdout = b"verified".to_vec();
                        }
                    } else if argv.contains(&"sync-site-copy") {
                        let stage = command.input_file().unwrap();
                        if crate::files::sync_site_copy_tree(stage, argv.last() == Some(&"static"))
                            .is_err()
                        {
                            output.status = ExitStatus::from_raw(1 << 8);
                        }
                    } else if argv.contains(&"copy-wordpress") {
                        assert!(FsRoot::new(&self.root)?.lock_configuration().is_ok());
                        assert!(
                            self.root
                                .join("etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance")
                                .is_file()
                        );
                        let source = command.input_file().unwrap();
                        let destination = command.output_file().unwrap();
                        let source = crate::fs_root::directory_path(source);
                        let destination = crate::fs_root::directory_path(destination);
                        assert!(!destination.join("wp-config.php").exists());
                        for name in [
                            "index.php",
                            "wp-load.php",
                            "wp-content",
                            "wp-includes",
                            "wp-admin",
                        ] {
                            if source.join(name).is_dir() {
                                fs::create_dir(destination.join(name))?;
                                own_like(&destination.join(name), &destination)?;
                                copy_tree(&source.join(name), &destination.join(name))?;
                                if name == "wp-content" {
                                    let marker = destination
                                        .join("wp-content/mu-plugins/lpanel-staging.php");
                                    if marker.exists() {
                                        fs::remove_file(marker)?;
                                    }
                                }
                            } else {
                                fs::copy(source.join(name), destination.join(name))?;
                                own_like(&destination.join(name), &destination)?;
                            }
                        }
                    } else if argv
                        .iter()
                        .any(|arg| arg.ends_with("/wordpress-copy-source.cnf"))
                    {
                        assert!(
                            argv.contains(&"/usr/bin/mariadb-dump")
                                || argv.contains(&"/usr/bin/mysqldump")
                        );
                        let fs = FsRoot::new(&self.root)?;
                        assert!(fs.lock_configuration().is_ok());
                        assert!(wordpress::check_rebuild(&fs).is_err());
                        assert!(argv.contains(&"--single-transaction"));
                        assert!(!argv.contains(&"--databases"));
                        assert!(
                            self.root
                                .join("etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance")
                                .is_file()
                        );
                        if matches!(self.failure, Failure::WordPressCopySourceChanged) {
                            fs::write(
                                self.root.join(DOCROOT).join("wp-content/new-upload"),
                                b"new file",
                            )?;
                        }
                        let sql: &[u8] = if matches!(self.failure, Failure::WordPressCopyUnsafeDump)
                        {
                            b"CREATE TABLE wp_fixture (id INT) ENGINE=InnoDB DATA DIRECTORY='/external';\n"
                        } else {
                            b"SQL fixture without a database selector"
                        };
                        command.output_file().unwrap().write_all(sql)?;
                    } else if argv
                        .iter()
                        .any(|arg| arg.ends_with("/wordpress-copy-destination.cnf"))
                    {
                        assert!(
                            argv.contains(&"/usr/bin/mariadb") || argv.contains(&"/usr/bin/mysql")
                        );
                        assert!(argv.contains(&"--local-infile=0"));
                        assert!(matches!(
                            argv.last(),
                            Some(&("alice_store" | "alice_store2"))
                        ));
                        let dump = command.input_file().unwrap();
                        let flags = nix::fcntl::fcntl(dump, nix::fcntl::FcntlArg::F_GETFL)?;
                        assert_eq!(flags & nix::libc::O_ACCMODE, nix::libc::O_RDONLY);
                        let mut input = Vec::new();
                        (&*dump).read_to_end(&mut input)?;
                        assert_eq!(input, b"SQL fixture without a database selector");
                        if matches!(self.failure, Failure::WordPressCopyImport) {
                            output.status = ExitStatus::from_raw(1 << 8);
                        }
                    } else if argv.contains(&"/usr/bin/mkdir") {
                        let directory = cwd.join(argv.last().unwrap());
                        fs::create_dir_all(&directory)?;
                        own_like(&directory, cwd)?;
                    } else if argv.contains(&"/usr/bin/mariadb-dump")
                        || argv.contains(&"/usr/bin/mysqldump")
                    {
                        assert!(argv.contains(&"--single-transaction"));
                        assert!(argv.contains(&"--add-drop-database"));
                        assert_eq!(
                            argv.contains(&"--set-gtid-purged=OFF"),
                            argv.contains(&"/usr/bin/mysqldump")
                        );
                        assert_eq!(argv.last(), Some(&"alice_store"));
                        let options = argv
                            .iter()
                            .find_map(|arg| arg.strip_prefix("--defaults-file="))
                            .unwrap();
                        assert!(fs::read_to_string(options)?.contains("user=alice_store"));
                        assert!(argv.iter().all(|arg| !arg.contains("fixture-db-password")));
                        let database = if options.ends_with("/wordpress-db-options") {
                            assert!(
                                self.root
                                    .join("etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance")
                                    .is_file()
                            );
                            if matches!(self.failure, Failure::WordPressDump) {
                                output.status = ExitStatus::from_raw(1 << 8);
                                return Ok(output);
                            }
                            assert!(
                                self.root.join(DOCROOT).join(".maintenance").exists()
                                    || self.root.join(DOCROOT).join("blog/.maintenance").exists()
                            );
                            if matches!(self.failure, Failure::WordPressFileExchange) {
                                std::os::unix::fs::symlink(
                                    "wp-config.php",
                                    self.root.join(DOCROOT).join("wp-login.php"),
                                )?;
                            }
                            &self.wordpress_database
                        } else {
                            &self.joomla_database
                        };
                        command
                            .output_file()
                            .unwrap()
                            .write_all(&database.lock().unwrap())?;
                    } else if argv.contains(&"/usr/bin/mariadb") || argv.contains(&"/usr/bin/mysql")
                    {
                        assert!(argv.contains(&"--binary-mode"));
                        assert_eq!(
                            argv.contains(&"--no-login-paths"),
                            argv.contains(&"/usr/bin/mysql")
                        );
                        assert!(argv.iter().all(|arg| !arg.contains("fixture-db-password")));
                        let wordpress = argv
                            .iter()
                            .any(|arg| arg.ends_with("/wordpress-db-options"));
                        let mut database = if wordpress {
                            self.wordpress_database.lock().unwrap()
                        } else {
                            self.joomla_database.lock().unwrap()
                        };
                        if wordpress && argv.contains(&"--execute") {
                            assert_eq!(database.as_slice(), b"56000\noriginal WordPress data");
                            output.stdout = b"56000\n".to_vec();
                        } else {
                            let dump = command.input_file().unwrap();
                            assert_eq!(dump.metadata()?.mode() & 0o777, 0o600);
                            database.clear();
                            if self.restore_blocked.load(Ordering::Relaxed) {
                                output.status = ExitStatus::from_raw(1 << 8);
                            } else {
                                (&*dump).read_to_end(&mut database)?;
                            }
                        }
                    } else if argv.contains(&"/usr/bin/rm") {
                        fs::remove_dir(cwd.join(argv.last().unwrap()))?;
                    } else if argv.contains(&"/usr/bin/unzip") {
                        assert!(argv.contains(&"--reuid=65534"));
                        let archive = Path::new(argv.last().unwrap());
                        assert_eq!(fs::metadata(archive)?.mode() & 0o777, 0o444);
                        assert_eq!(fs::metadata(archive)?.uid(), geteuid().as_raw());
                        assert_eq!(archive.parent(), cwd.parent());
                        match fs::read(archive)?.as_slice() {
                            CORE_ZIP => {
                                let root = cwd.join("wordpress");
                                fs::create_dir_all(root.join("wp-includes"))?;
                                fs::create_dir_all(root.join("wp-admin"))?;
                                fs::create_dir_all(root.join("wp-content"))?;
                                fs::write(root.join("index.php"), b"new core")?;
                                fs::write(
                                    root.join("wp-includes/version.php"),
                                    b"<?php\n$wp_version = '7.1';\n",
                                )?;
                                fs::write(root.join("wp-login.php"), b"new login")?;
                                fs::write(
                                    root.join("wp-content/index.php"),
                                    b"new bundled content",
                                )?;
                                fs::write(root.join("wp-config.php"), b"new bundled config")?;
                            }
                            PLUGIN_ZIP => {
                                let plugin = cwd.join("litespeed-cache");
                                fs::create_dir(&plugin)?;
                                fs::write(plugin.join("litespeed-cache.php"), b"new plugin")?;
                            }
                            THEME_ZIP => {
                                fs::create_dir(cwd.join("twentytwentyfive"))?;
                                let content: &[u8] = match self.failure {
                                    Failure::WordPressThemeRequiresPhp => {
                                        b"/*\n * Requires PHP: 9.4\n */"
                                    }
                                    Failure::WordPressThemeRequiresCore => {
                                        b"/*\n * Requires at least: 8.2\n */"
                                    }
                                    _ => b"verified theme",
                                };
                                fs::write(cwd.join(THEME_FILE), content)?;
                            }
                            _ => panic!("unzip received an unverified archive"),
                        }
                    } else if let Some(index) = argv.iter().position(|arg| *arg == "extension=zip")
                    {
                        assert!(argv.contains(&"--reuid=65534"));
                        assert_eq!(cwd, Path::new("/"));
                        assert!(argv.contains(&"-n"));
                        assert!(argv[index + 2].contains("ZipArchive::CHECKCONS"));
                        assert!(!argv[index + 2].contains("WP_CLI"));
                        let archive = Path::new(argv[index + 5]);
                        assert_eq!(fs::metadata(archive)?.mode() & 0o777, 0o444);
                        assert_eq!(fs::metadata(archive)?.uid(), geteuid().as_raw());
                        if argv[index + 4] == "core" {
                            assert_eq!(fs::read(archive)?, CORE_ZIP);
                            output.stdout =
                                br#"["index.php","wp-admin","wp-includes","wp-login.php"]"#
                                    .to_vec();
                        } else if argv[index + 4] == "extracted" {
                            let bytes = fs::read(archive)?;
                            let core = bytes == CORE_ZIP;
                            let path = Path::new(argv[index + 6]);
                            assert!(
                                path.join(if core {
                                    "wordpress/index.php"
                                } else if bytes == THEME_ZIP {
                                    THEME_FILE
                                } else {
                                    PLUGIN_FILE
                                })
                                .is_file()
                            );
                            if !core && matches!(self.failure, Failure::ExtractedPluginMismatch) {
                                output.status = ExitStatus::from_raw(1 << 8);
                            }
                        } else if argv[index + 4] == "theme" {
                            assert_eq!(fs::read(archive)?, THEME_ZIP);
                            assert_eq!(argv[index + 6], "twentytwentyfive");
                            assert_eq!(argv[index + 7], "1.5");
                            assert_eq!(argv[index + 8], "1234567890abcdef1234567890abcdef");
                            if matches!(self.failure, Failure::WordPressThemeChecksum) {
                                output.status = ExitStatus::from_raw(1 << 8);
                            }
                        } else {
                            assert_eq!(argv[index + 4], "plugin");
                            assert_eq!(fs::read(archive)?, PLUGIN_ZIP);
                            assert_eq!(fs::read(argv[index + 8])?, PACKAGE_MANIFEST);
                            if matches!(self.failure, Failure::PluginZipMismatch) {
                                output.status = ExitStatus::from_raw(1 << 8);
                            }
                        }
                    } else if argv
                        .iter()
                        .any(|arg| arg.ends_with("/payload/wp-config.php"))
                        && argv.contains(&"-l")
                    {
                        let path = argv.last().unwrap();
                        assert!(fs::read_to_string(path)?.contains("AUTOMATIC_UPDATER_DISABLED"));
                    } else if argv.last() == Some(&"-l") {
                        self.check_php_config(&argv);
                        assert_eq!(
                            command.stdin_bytes(),
                            Some(include_bytes!("../../recipes/wordpress-login.php").as_slice())
                        );
                        if matches!(self.failure, Failure::WordPressLoginLint) {
                            output.status = ExitStatus::from_raw(1 << 8);
                        }
                    } else if argv
                        .iter()
                        .any(|arg| arg.contains("LPANEL_LARAVEL_LOGIN_READY"))
                    {
                        self.check_php_config(&argv);
                        assert_eq!(argv.last(), Some(&"https://example.com/login"));
                        assert!(
                            argv.iter()
                                .any(|arg| arg.contains("APP_RUNNING_IN_CONSOLE"))
                        );
                        if cwd.join("routes/has-login").is_file() {
                            output.stdout = b"LPANEL_LARAVEL_LOGIN_READY\n".to_vec();
                        }
                    } else if argv.iter().any(|arg| arg.contains("LPANEL_LOGIN_ISSUED")) {
                        self.check_php_config(&argv);
                        assert!(argv.contains(&"/opt/lpanel/tools/bin/wp"));
                        assert!(argv.contains(&"eval"));
                        assert_eq!(cwd, self.root.join(DOCROOT).join("blog"));
                        let input: Value =
                            serde_json::from_slice(command.stdin_bytes().unwrap()).unwrap();
                        assert_eq!(input["origin"], "https://example.com");
                        assert_eq!(input["path"], "/blog/");
                        let digest = input["digest"].as_str().unwrap();
                        assert_eq!(digest.len(), 64);
                        assert!(!format!("{command:?}").contains(digest));
                        if input["revoke"] == true {
                            return Ok(output);
                        }
                        let directory = cwd.join("wp-content/mu-plugins");
                        fs::create_dir_all(&directory)?;
                        own_like(&directory, cwd)?;
                        if matches!(self.failure, Failure::WordPressLoginGrant) {
                            // The PHP process can fail during shutdown after
                            // preparing the grant and printing its receipt.
                            output.status = ExitStatus::from_raw(1 << 8);
                        }
                        output.stdout = b"LPANEL_LOGIN_ISSUED\n".to_vec();
                    } else if let Some(wp) = argv
                        .iter()
                        .position(|arg| *arg == "/opt/lpanel/tools/bin/wp")
                    {
                        assert!(argv.iter().any(|arg| arg.starts_with("--reuid=")));
                        match &argv[wp + 1..wp + 3] {
                            ["core", "download"] | ["core", "update"] | ["plugin", "install"] => {
                                panic!("unexpected WP-CLI file update")
                            }
                            ["eval", script] if script.contains("LPANEL_COPY_LAYOUT_OK") => {
                                output.stdout = b"LPANEL_COPY_LAYOUT_OK\n".to_vec();
                            }
                            ["eval", script] if script.contains("lpanel_is_live(") => {
                                let drop_in = cwd.join("wp-content/object-cache.php");
                                if let Some(candidate) = command.stdin_bytes() {
                                    assert!(!drop_in.exists());
                                    assert!(argv.iter().any(|arg| {
                                        arg.contains("enable_loading_object_cache_dropin")
                                    }));
                                    assert!(
                                        std::str::from_utf8(candidate)
                                            .unwrap()
                                            .contains("function lpanel_is_live(")
                                    );
                                } else {
                                    assert!(
                                        fs::read_to_string(drop_in)?
                                            .contains("function lpanel_is_live(")
                                    );
                                }
                                assert!(script.contains("wp_using_ext_object_cache()"));
                                assert!(
                                    !argv
                                        .iter()
                                        .any(|arg| arg.contains("fixture-redis-password"))
                                );
                                let inspect = script.contains("auto_update_core_minor");
                                let unreachable = self.root.join("redis-unreachable").exists();
                                if unreachable && !inspect {
                                    output.status = ExitStatus::from_raw(1 << 8);
                                } else if !unreachable
                                    && !matches!(self.failure, Failure::WordPressCacheSilentExit)
                                {
                                    output.stdout = b"lpanel-cache-live\n".to_vec();
                                }
                                if inspect {
                                    output.stdout.extend_from_slice(b"\"on\"");
                                }
                            }
                            ["eval", script]
                                if script
                                    .contains("Could not check for production host references") =>
                            {
                                assert!(script.contains("'options' =>"));
                                assert!(script.contains("'posts' =>"));
                                assert!(script.contains("'postmeta' =>"));
                                assert!(script.contains(r"(?:\\.|%2e)"));
                                assert!(script.contains(r"(?<=%2f)"));
                                output.stdout = if matches!(
                                    self.failure,
                                    Failure::WordPressCopyProductionReferences
                                ) {
                                    b"[1,2,3]".to_vec()
                                } else {
                                    b"[0,0,0]".to_vec()
                                };
                            }
                            ["eval", script] if script.contains("WP_PLUGIN_DIR") => {}
                            ["eval", "echo get_locale();"] => {
                                output.stdout = b"fr_FR".to_vec();
                            }
                            ["option", "get"] if matches!(argv[wp + 3], "home" | "siteurl") => {
                                let url = argv
                                    .iter()
                                    .find_map(|arg| arg.strip_prefix("--url="))
                                    .unwrap();
                                output.stdout =
                                    format!("{}\n", url.trim_end_matches('/')).into_bytes();
                            }
                            ["option", "get"] if argv[wp + 3] == "blog_public" => {
                                output.stdout = b"1\n".to_vec();
                            }
                            ["search-replace", _] => {
                                assert!(argv.contains(&"--regex"));
                                assert!(argv.contains(&"--regex-flags=i"));
                                assert!(argv.contains(&"--precise"));
                                assert!(argv.contains(&"--all-tables-with-prefix"));
                                if argv[wp + 3].contains("%3A%2F%2F") {
                                    assert!(argv[wp + 2].contains(r"(?:/|%2f){2}"));
                                } else {
                                    assert!(argv[wp + 3].contains(":${1}${2}"));
                                    assert!(argv[wp + 2].contains(r"(\\?/)(\\?/)"));
                                }
                            }
                            ["theme", "activate"]
                                if matches!(
                                    self.failure,
                                    Failure::WordPressExtensionActivation
                                ) =>
                            {
                                output.status = ExitStatus::from_raw(1 << 8);
                            }
                            ["eval", script] if script.contains("SHOW FULL TABLES") => {
                                let database = if cwd
                                    .starts_with(self.root.join("home/alice/web/stage.example.com"))
                                {
                                    "alice_stage"
                                } else if fs::read(cwd.join("index.php"))
                                    .is_ok_and(|body| body == b"original WordPress")
                                {
                                    "alice_live"
                                } else {
                                    "alice_store"
                                };
                                output.stdout =
                                    if matches!(self.failure, Failure::WordPressMultisite) {
                                        br#"{"multisite":true}"#.to_vec()
                                    } else {
                                        serde_json::to_vec(&json!({
                                            "name": database,
                                            "user": database,
                                        "host": "localhost",
                                            "prefix": "wp_",
                                            "version": 56000,
                                            "password": "fixture-db-password",
                                        }))?
                                    };
                            }
                            ["eval", script] if script.contains("auto_update_core_major") => {
                                output.stdout = if fs::read_to_string(cwd.join("wp-config.php"))
                                    .is_ok_and(|content| {
                                        content.contains("AUTOMATIC_UPDATER_DISABLED")
                                    }) {
                                    b"\"off\"".to_vec()
                                } else {
                                    b"\"on\"".to_vec()
                                };
                            }
                            ["eval", script] if script.starts_with("echo is_multisite()") => {
                                if self.expect_wordpress_schedule_lock.load(Ordering::Relaxed) {
                                    let fs = FsRoot::new(&self.root)?;
                                    assert_eq!(
                                        fs.lock_configuration().unwrap_err().kind(),
                                        io::ErrorKind::WouldBlock
                                    );
                                }
                                output.stdout =
                                    if matches!(self.failure, Failure::WordPressMultisite) {
                                        b"yes".to_vec()
                                    } else {
                                        b"no".to_vec()
                                    };
                            }
                            ["eval", script] if script.contains("PHP_VERSION") => {
                                output.stdout =
                                    br#"{"php":"8.3.0","wordpress":"7.0","multisite":false}"#
                                        .to_vec();
                            }
                            ["core", "verify-checksums"] => {
                                if matches!(self.failure, Failure::WordPressFilesChecksum)
                                    || argv.contains(&"--version=7.1")
                                        && matches!(self.failure, Failure::WordPressCoreChecksum)
                                {
                                    output.status = ExitStatus::from_raw(1 << 8);
                                }
                            }
                            ["config", "create"] => {
                                assert!(argv.contains(&"--exec=umask(0077);"));
                                let password = command.stdin_bytes().unwrap();
                                assert!(password.ends_with(b"\n"));
                                assert!(!String::from_utf8_lossy(password).trim_end().is_empty());
                                assert!(argv.iter().all(|arg| {
                                    !arg.contains(String::from_utf8_lossy(password).trim_end())
                                }));
                                let config =
                                    if argv.iter().any(|arg| arg.starts_with("--dbprefix=")) {
                                        WORDPRESS_COPY_CONFIG.as_bytes()
                                    } else {
                                        b"fixture"
                                    };
                                fs::write(cwd.join("wp-config.php"), config)?;
                                if geteuid().is_root() {
                                    let owner = fs::metadata(cwd)?;
                                    chown(
                                        cwd.join("wp-config.php"),
                                        Some(owner.uid()),
                                        Some(owner.gid()),
                                    )?;
                                }
                                fs::set_permissions(
                                    cwd.join("wp-config.php"),
                                    fs::Permissions::from_mode(0o600),
                                )?;
                            }
                            ["config", "set"] if argv.contains(&"AUTOMATIC_UPDATER_DISABLED") => {
                                if let Some(path) = argv
                                    .iter()
                                    .find_map(|arg| arg.strip_prefix("--config-file="))
                                {
                                    assert_ne!(path, cwd.join("wp-config.php").to_str().unwrap());
                                    fs::write(
                                        path,
                                        b"<?php define('AUTOMATIC_UPDATER_DISABLED', true);",
                                    )?;
                                }
                            }
                            ["core", "install"] => {
                                assert_eq!(
                                    command.stdin_bytes().unwrap(),
                                    format!("{PASSWORD}\n").as_bytes()
                                );
                            }
                            ["core", "version"] => {
                                output.stdout = if fs::read(cwd.join("index.php"))
                                    .is_ok_and(|file| file == b"new core")
                                {
                                    b"7.1\n".to_vec()
                                } else {
                                    b"7.0\n".to_vec()
                                };
                            }
                            ["eval", script] if script.contains("LPANEL_MIGRATION_VERIFIED") => {
                                assert!(script.contains("$wpdb->show_errors()"));
                                assert!(script.contains("$wpdb->last_error"));
                                assert!(argv.contains(&"--skip-plugins"));
                                assert_eq!(fs::read(cwd.join("index.php"))?, b"new core");
                                assert_eq!(
                                    fs::read(cwd.join("wp-content/index.php"))?,
                                    b"bundled content"
                                );
                                assert_eq!(fs::read(cwd.join("wp-config.php"))?, b"fixture");
                                assert!(wordpress_record_path(&self.root).is_file());
                                assert!(cwd.join(".maintenance").exists());
                                assert!(argv.iter().any(|arg| arg.contains("is_multisite()")));
                                *self.wordpress_database.lock().unwrap() =
                                    b"partial WordPress migration".to_vec();
                                let started = self.wordpress_update_started.lock().unwrap().take();
                                let migrated = self.wordpress_database_upgraded.swap(
                                    !matches!(
                                        self.failure,
                                        Failure::WordPressDatabaseVersionMismatch
                                    ),
                                    Ordering::Relaxed,
                                );
                                if !migrated && matches!(self.failure, Failure::CoreScopeUnsettled)
                                {
                                    self.cron_scope_active.store(true, Ordering::Relaxed);
                                    self.refuse_scope_stop.store(true, Ordering::Relaxed);
                                }
                                if let Some(started) = started {
                                    self.cron_scope_active.store(true, Ordering::Relaxed);
                                    started.send(()).unwrap();
                                    self.wordpress_stopped.notified().await;
                                }
                                if !migrated
                                    && matches!(
                                        self.failure,
                                        Failure::DatabaseUpgradeTimeout
                                            | Failure::CoreScopeUnsettled
                                    )
                                {
                                    return Err(io::Error::new(
                                        io::ErrorKind::TimedOut,
                                        "database upgrade interrupted",
                                    ));
                                }
                                if self.wordpress_database_upgraded.load(Ordering::Relaxed) {
                                    output.stdout = b"LPANEL_MIGRATION_VERIFIED\n".to_vec();
                                } else {
                                    output.status = ExitStatus::from_raw(1 << 8);
                                }
                                if matches!(self.failure, Failure::WordPressSqlError) {
                                    output.stderr =
                                        b"WordPress database error: duplicate key".to_vec();
                                }
                            }
                            ["plugin", "list"]
                                if !argv.contains(&"--update=available,unavailable") =>
                            {
                                output.stdout = serde_json::to_vec(&[json!({
                                    "name": "litespeed-cache", "status": "inactive",
                                    "version": "7.9.3", "update_version": "7.9.4", "auto_update": "off"
                                })])?;
                            }
                            ["theme", "list"]
                                if argv.contains(&"--update=available,unavailable") =>
                            {
                                output.stdout = serde_json::to_vec(&[json!({
                                    "name": "twentytwentyfive", "update_version": "1.5",
                                    "update_package": THEME_ZIP_URL
                                })])?;
                            }
                            ["theme", "list"] => {
                                output.stdout = serde_json::to_vec(&[json!({
                                    "name": "twentytwentyfive", "status": "active",
                                    "version": "1.4", "update_version": "1.5", "auto_update": "on"
                                })])?;
                            }
                            ["plugin", "list"] => {
                                let package =
                                    if matches!(self.failure, Failure::UntrustedPluginOffer) {
                                        "https://untrusted.example/plugin/litespeed-cache.7.9.4.zip"
                                    } else {
                                        PLUGIN_ZIP_URL
                                    };
                                let mut offers = vec![json!({
                                    "name": "litespeed-cache", "file": "litespeed-cache/litespeed-cache.php",
                                    "update_version": "7.9.4", "update_package": package
                                })];
                                if matches!(self.failure, Failure::MixedPluginOffers) {
                                    offers.insert(0, json!({
                                        "name": "custom-plugin", "file": "custom-plugin/custom.php",
                                        "update_version": "1.0",
                                        "update_package": "https://untrusted.example/custom-plugin.zip"
                                    }));
                                }
                                output.stdout = serde_json::to_vec(&offers)?;
                            }
                            _ => (),
                        }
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
                        } else if let Some([_, script]) = argv
                            .windows(2)
                            .find(|args| args[0] == "-r" && args[1].contains("$private = "))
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
                    let failed_site_copy = matches!(self.failure, Failure::SiteCopyValidation)
                        && self
                            .root
                            .join(
                                super::site_copy::receipt_path("alice", "clone.example.org")
                                    .strip_prefix("/")
                                    .unwrap(),
                            )
                            .exists();
                    if failed_site_copy
                        || self.checking_new_project(false)
                            && matches!(self.failure, Failure::Nginx)
                    {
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
                    if self
                        .root
                        .join(project)
                        .join("storage/framework/down")
                        .try_exists()?
                    {
                        assert!(FsRoot::new(&self.root)?.lock_configuration().is_ok());
                        if queue.launches == 2
                            && matches!(self.failure, Failure::LaravelQueueRestart)
                        {
                            output.status = ExitStatus::from_raw(1 << 8);
                            return Ok(output);
                        }
                    }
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
                "/usr/bin/systemctl"
                    if argv[0] == "show" && argv[1].starts_with("--property=TimeoutStopUSec,") =>
                {
                    output.stdout = b"TimeoutStopUSec=10s\nKillMode=control-group\nSendSIGKILL=yes\nFinalKillSignal=9\n".to_vec();
                }
                "/usr/bin/systemctl" if argv[0] == "show" => {
                    if argv.contains(&"--property=ControlGroup") {
                        assert!(argv.contains(&"nginx.service"));
                        output.stdout = b"/system.slice/nginx.service\n".to_vec();
                        return Ok(output);
                    }
                    if argv
                        .last()
                        .is_some_and(|unit| *unit == schedule::site_unit("alice", "example.com"))
                    {
                        let gate = self.wordpress_probe_gate.lock().unwrap().take();
                        if let Some((started, resume)) = gate {
                            started.send(()).unwrap();
                            resume.await.unwrap();
                        }
                    }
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
                    if argv.last() == Some(&"nginx.service")
                        && let Some(pending) = Pending::load(&FsRoot::new(&self.root)?, "alice")
                            .map_err(|error| io::Error::other(error.message))?
                        && pending.site_copy_databases.is_some()
                        && self
                            .root
                            .join(
                                super::site_copy::maintenance_marker(&pending.id)
                                    .strip_prefix("/")
                                    .unwrap(),
                            )
                            .is_file()
                    {
                        let marker = crate::config_txn::nginx_workers::site_copy_log(&pending.id);
                        let marker = self.root.join(marker.strip_prefix("/").unwrap());
                        let group = self.root.join(NGINX_CGROUP);
                        fs::create_dir_all(group.parent().unwrap())?;
                        let worker = self.root.join("proc/9012/fd");
                        fs::create_dir_all(&worker)?;
                        if worker.join("3").is_symlink() {
                            fs::remove_file(worker.join("3"))?;
                        }
                        symlink(&marker, worker.join("3"))?;
                        fs::write(group, b"9012\n")?;
                    }
                    if argv.last() == Some(&"nginx.service")
                        && self.root.join(NGINX_CGROUP).exists()
                        && let Some(pending) = Pending::load(&FsRoot::new(&self.root)?, "alice")
                            .map_err(|error| io::Error::other(error.message))?
                        && pending.site_copy_databases.is_none()
                    {
                        let vhost = templates::vhost_path(&pending.site.domain);
                        let marker = crate::config_txn::nginx_workers::marker(&pending.id);
                        let active =
                            fs::read_to_string(self.root.join(vhost.strip_prefix("/").unwrap()))?
                                .contains(&format!("access_log {}", marker.display()));
                        let pushing = active && pending.site.domain == "example.com";
                        if pushing && matches!(self.failure, Failure::WordPressCopyReload) {
                            assert_eq!(
                                fs::read(self.root.join(DOCROOT).join("index.php"))?,
                                b"original WordPress"
                            );
                            output.status = ExitStatus::from_raw(1 << 8);
                            return Ok(output);
                        }
                        let old_worker =
                            pushing && matches!(self.failure, Failure::WordPressCopyOldNginxWorker);
                        fs::write(
                            self.root.join(NGINX_CGROUP),
                            if old_worker {
                                "101\n102\n103\n"
                            } else {
                                "101\n102\n"
                            },
                        )?;
                        for pid in [101, 102] {
                            let fd = self.root.join(format!("proc/{pid}/fd/1"));
                            if fd.is_symlink() {
                                fs::remove_file(&fd)?;
                            }
                            if active {
                                symlink(self.root.join(marker.strip_prefix("/").unwrap()), fd)?;
                            }
                        }
                    }
                    if matches!(self.failure, Failure::WordPressCopyLateDrain)
                        && argv.last() == Some(&"php8.3-fpm.service")
                        && Pending::load(&FsRoot::new(&self.root)?, "alice")
                            .map_err(|error| io::Error::other(error.message))?
                            .is_some_and(|pending| pending.committed)
                    {
                        output.status = ExitStatus::from_raw(1 << 8);
                        return Ok(output);
                    }
                    if matches!(self.failure, Failure::WordPressDrain)
                        && argv.last() == Some(&"php8.3-fpm.service")
                    {
                        output.status = ExitStatus::from_raw(1 << 8);
                        return Ok(output);
                    }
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
                    if self.refuse_scope_stop.load(Ordering::Relaxed) {
                        output.status = ExitStatus::from_raw(1 << 8);
                        return Ok(output);
                    }
                    let gate = self
                        .cron_scope_active
                        .load(Ordering::Relaxed)
                        .then(|| self.wordpress_stop_gate.lock().unwrap().take())
                        .flatten();
                    if let Some((stopping, resume)) = gate {
                        stopping.send(()).unwrap();
                        resume.await.unwrap();
                    }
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

#[tokio::test]
async fn site_copy_publishes_static_files_or_rolls_back_the_destination() {
    for failure in [
        Failure::None,
        Failure::SiteCopyValidation,
        Failure::SiteCopyProtectedClone,
    ] {
        let fixture = Fixture::new(failure);
        let fs = &fixture.ops.fs;
        let domain = "clone.example.org";
        let (site, _) = site::active_app_site(fs, "alice", "example.com").unwrap();
        add_site_docroot(
            fs,
            &SiteDocroot {
                domain: domain.into(),
                ..site
            },
        );
        let source = fixture.at(DOCROOT);
        let destination = fixture.at("home/alice/web/clone.example.org/public_html/index.html");
        let placeholder = fs::read(&destination).unwrap();
        let index = source.join("index.html");
        fs::write(&index, b"source web page").unwrap();
        own_like(&index, &source).unwrap();
        symlink(&index, source.join("current.html")).unwrap();
        let vhost = fs.system_path("/etc/nginx/lpanel/sites/clone.example.org.conf");
        let old_vhost = fs::read(&vhost).unwrap();
        let id = "1".repeat(32);
        if matches!(failure, Failure::SiteCopyProtectedClone) {
            protect_site_copy(
                &fixture,
                "example.com",
                Instant::now() + Duration::from_secs(20),
            )
            .await;
        }
        let params = json!({
            "user": "alice", "source": "example.com", "destination": domain,
            "mode": "clone", "parts": "files", "request_id": id,
            "dispatch_deadline_ns": u64::MAX, "disk_bytes": 1024,
            "max_user_connections": 5, "databases": []
        });
        let copy = || {
            super::site_copy::dispatch_with_env(
                &fixture.ops,
                params.as_object().unwrap(),
                Instant::now() + Duration::from_secs(20),
                system_domains,
            )
        };
        let result = copy().await;
        if matches!(failure, Failure::None | Failure::SiteCopyProtectedClone) {
            assert_eq!(result.unwrap()["state"], "installed");
            assert_eq!(fs::read(&destination).unwrap(), b"source web page");
            let published_link = destination.with_file_name("current.html");
            assert_eq!(
                fs::read_link(&published_link).unwrap(),
                Path::new("index.html")
            );
            assert_eq!(fs::read(&published_link).unwrap(), b"source web page");
            let repeated = copy().await.unwrap();
            assert_eq!(repeated["state"], "installed");
            if matches!(failure, Failure::SiteCopyProtectedClone) {
                let rules = site::hosting_tools::read(fs, "alice", domain).unwrap();
                assert_eq!(rules.protection[0].path, "/");
                assert_eq!(rules.protection[0].username, "staging");
                assert_eq!(repeated["site_tools"]["protection"][0]["path"], "/");
                assert!(fs::read_to_string(vhost).unwrap().contains("auth_basic"));
                assert!(
                    site::hosting_tools::rebuild_rules(
                        fs,
                        "alice",
                        domain,
                        Some(&Default::default()),
                        &[],
                        [crate::templates::vhost_path(domain).as_path()],
                    )
                    .is_err()
                );
            }
        } else {
            let error = result.unwrap_err();
            assert!(
                matches!(error.code, ErrorCode::ConfigTestFailed),
                "{error:?}"
            );
            assert_eq!(fs::read(&destination).unwrap(), placeholder);
            assert_eq!(fs::read(vhost).unwrap(), old_vhost);
        }
        assert_eq!(fs::read(index).unwrap(), b"source web page");
        assert!(Pending::load(fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn site_copy_imports_a_separate_wordpress_database_and_rolls_it_back_on_failure() {
    for failure in [
        Failure::None,
        Failure::WordPressCopyImport,
        Failure::SiteCopyValidation,
        Failure::SiteCopyQuotaAfterImport,
        Failure::SiteCopyNestedApp,
        Failure::SiteCopyWrongConnection,
        Failure::SiteCopyWordPressStaging,
    ] {
        let fixture = Fixture::new(failure);
        let fs = &fixture.ops.fs;
        let staging = matches!(failure, Failure::SiteCopyWordPressStaging);
        let clone = if staging {
            "staging.example.com"
        } else {
            "clone.example.org"
        };
        let (site, _) = site::active_app_site(fs, "alice", "example.com").unwrap();
        add_site_docroot(
            fs,
            &SiteDocroot {
                domain: clone.into(),
                ..site
            },
        );
        add_php_pool(fs, "alice", "8.3");
        let socket = fs.system_path(database::SOCKET);
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        fs::write(socket, []).unwrap();
        let tools = fixture.at("opt/lpanel/tools");
        fs::create_dir_all(tools.join("wp-cli/2.12.0")).unwrap();
        fs::create_dir_all(tools.join("bin")).unwrap();
        fs.write_atomic(
            "/opt/lpanel/tools/wp-cli/2.12.0/wp.phar",
            b"stub",
            0o755,
            site::agent_owner(),
        )
        .unwrap();
        symlink("2.12.0", tools.join("wp-cli/current")).unwrap();
        symlink("../wp-cli/current/wp.phar", tools.join("bin/wp")).unwrap();
        {
            let mut database = fixture.ops.database_session.as_ref().unwrap().lock().await;
            database.site_copy_source = true;
            if matches!(failure, Failure::SiteCopyQuotaAfterImport) {
                database.site_copy_restored_bytes = Some(3 * 1024 * 1024);
            }
        }
        let root = fixture.at(DOCROOT);
        let config = root.join("wp-config.php");
        let original = "<?php\ndefine('DB_NAME', 'alice_live');\ndefine('DB_USER', 'alice_live');\ndefine('DB_PASSWORD', 'old-password');\ndefine('DB_HOST', 'localhost');\ndefine('WP_HOME', 'http://example.com');\nrequire_once __DIR__ . '/wp-settings.php';\n";
        fs::write(&config, original).unwrap();
        own_like(&config, &root).unwrap();
        if matches!(failure, Failure::SiteCopyNestedApp) {
            let nested = root.join("blog");
            fs::create_dir(&nested).unwrap();
            own_like(&nested, &root).unwrap();
            let nested_config = nested.join("wp-config.php");
            fs::write(&nested_config, original).unwrap();
            own_like(&nested_config, &root).unwrap();
        }
        if staging {
            protect_site_copy(&fixture, clone, Instant::now() + Duration::from_secs(20)).await;
        }
        let input = json!({
            "user": "alice", "source": "example.com", "destination": clone,
            "mode": if staging { "staging" } else { "clone" },
            "parts": "both", "request_id": "1".repeat(32),
            "dispatch_deadline_ns": u64::MAX, "disk_bytes": 2 * 1024 * 1024,
            "max_user_connections": 5,
            "databases": [{
                "source": "alice_live", "source_user": "alice_live",
                "destination": "alice_store", "engine": "mariadb"
            }]
        });
        let result = super::site_copy::dispatch_with_env(
            &fixture.ops,
            input.as_object().unwrap(),
            Instant::now() + Duration::from_secs(20),
            system_domains,
        )
        .await;
        let copied = fixture.at(&format!("home/alice/web/{clone}/public_html/wp-config.php"));
        if staging || matches!(failure, Failure::None | Failure::SiteCopyNestedApp) {
            let result = result.unwrap();
            assert_eq!(result["state"], "installed");
            if matches!(failure, Failure::SiteCopyNestedApp) {
                assert!(
                    fs::read_to_string(copied.parent().unwrap().join("blog/wp-config.php"))
                        .unwrap()
                        .contains("alice_store")
                );
            }
            if staging {
                assert_eq!(result["push_parts"], json!(["both", "database"]));
            }
            assert_eq!(fixture.database_present().await, (true, true));
            let contents = fs::read_to_string(&copied).unwrap();
            assert!(contents.contains("define('DB_NAME', 'alice_store');"));
            let scheme = if staging { "https" } else { "http" };
            assert!(contents.contains(&format!("define('WP_HOME', '{scheme}://{clone}');")));
            if staging {
                assert!(contents.contains("define('DISABLE_WP_CRON', true);"));
                let plugin = copied
                    .parent()
                    .unwrap()
                    .join("wp-content/mu-plugins/lpanel-staging.php");
                assert_eq!(fs::read(&plugin).unwrap(), wordpress::copy::STAGING_PLUGIN);
            }
            assert!(!contents.contains("old-password"));
            let calls = fixture.wp_calls();
            assert!(calls.iter().any(|argv| {
                argv[0] == "search-replace"
                    && argv[2] == format!("{scheme}:${{1}}${{2}}{clone}")
                    && argv.iter().any(|arg| arg == "--precise")
            }));
        } else {
            let error = result.unwrap_err();
            if matches!(failure, Failure::SiteCopyWrongConnection) {
                assert!(error.message.contains("effective database"), "{error:?}");
                assert!(fixture.wp_calls().is_empty());
            }
            if matches!(failure, Failure::SiteCopyQuotaAfterImport) {
                assert!(error.message.contains("disk quota"), "{error:?}");
                assert!(fixture.runner.calls.lock().unwrap().iter().any(|call| {
                    call.args
                        .iter()
                        .any(|arg| arg.as_encoded_bytes().ends_with(b"/site-copy.cnf"))
                }));
            }
            assert!(!copied.exists());
            assert_eq!(fixture.database_present().await, (false, false));
        }
        assert_eq!(fs::read_to_string(config).unwrap(), original);
        assert!(Pending::load(fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn site_copy_publishes_protected_staging_and_pushes_files_to_its_live_site() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let live = "example.com";
    let staging = "staging.example.com";
    let (site, _) = site::active_app_site(fs, "alice", live).unwrap();
    add_site_docroot(
        fs,
        &SiteDocroot {
            domain: staging.into(),
            ..site
        },
    );
    let live_root = fixture.at(DOCROOT);
    let stage_root = fixture.at("home/alice/web/staging.example.com/public_html");
    let placeholder = fs::read(stage_root.join("index.html")).unwrap();
    let index = live_root.join("index.html");
    fs::write(&index, b"live page").unwrap();
    own_like(&index, &live_root).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let staging_request = json!({
        "user": "alice", "source": live, "destination": staging,
        "mode": "staging", "parts": "files", "request_id": "1".repeat(32),
        "dispatch_deadline_ns": u64::MAX, "disk_bytes": 1024,
        "max_user_connections": 5, "databases": []
    });
    let stage = || {
        super::site_copy::dispatch_with_env(
            &fixture.ops,
            staging_request.as_object().unwrap(),
            deadline,
            system_domains,
        )
    };
    assert!(
        stage()
            .await
            .unwrap_err()
            .message
            .contains("directory protection")
    );
    assert_eq!(
        fs::read(stage_root.join("index.html")).unwrap(),
        placeholder
    );
    protect_site_copy(&fixture, staging, deadline).await;
    assert_eq!(
        stage().await.unwrap(),
        json!({"state": "installed", "push_parts": ["files"]})
    );
    let staged_index = stage_root.join("index.html");
    assert_eq!(fs::read(&staged_index).unwrap(), b"live page");
    fs::write(&staged_index, b"changed on staging").unwrap();
    let push = json!({
        "user": "alice", "source": staging, "destination": live,
        "mode": "push", "parts": "files", "request_id": "2".repeat(32),
        "dispatch_deadline_ns": u64::MAX, "disk_bytes": 1024,
        "max_user_connections": 5, "databases": [],
        "backup": site_copy_backup(live, json!([])),
    });
    let new_upload = live_root.join("new-upload.html");
    fs::write(&new_upload, b"uploaded before backup").unwrap();
    own_like(&new_upload, &live_root).unwrap();
    let old_root = File::open(&live_root).unwrap();
    fixture.runner.calls.lock().unwrap().clear();
    let pushed = super::site_copy::dispatch_with_env(
        &fixture.ops,
        push.as_object().unwrap(),
        deadline,
        system_domains,
    )
    .await
    .unwrap();
    assert_eq!(pushed["state"], "installed");
    assert!(pushed["backup"]["site_fingerprint"].as_str().is_some());
    assert_eq!(fs::read(index).unwrap(), b"changed on staging");
    assert_eq!(fs::read(staged_index).unwrap(), b"changed on staging");
    let late_upload = crate::fs_root::directory_path(&old_root).join("late.html");
    fs::write(late_upload, b"late writer through old directory descriptor").unwrap();
    let retained = fixture
        .at("home/.lpanel-appinstall/.retained/alice")
        .join("2".repeat(32));
    assert_eq!(
        fs::read(retained.join("new-upload.html")).unwrap(),
        b"uploaded before backup"
    );
    assert_eq!(
        fs::read(retained.join("late.html")).unwrap(),
        b"late writer through old directory descriptor"
    );
    let calls = fixture.runner.calls.lock().unwrap();
    assert!(
        calls
            .iter()
            .any(|call| call.args.first().is_some_and(|arg| arg == "reload")
                && call.args.last().is_some_and(|arg| arg == "nginx.service"))
    );
    assert!(!calls.iter().any(|call| {
        call.args
            .first()
            .is_some_and(|arg| matches!(arg.to_str(), Some("reload" | "restart")))
            && call.args.last().is_some_and(|arg| {
                arg == "php8.3-fpm.service" || arg == "nginx.service" && call.args[0] == "restart"
            })
    }));
}

#[tokio::test]
async fn site_copy_laravel_sqlite_keeps_storage_link_through_staging_and_push() {
    let fixture = Fixture::new(Failure::None);
    fixture.install_laravel(false).await.unwrap();
    assert!(!fixture.manifest().cron.is_empty());
    let fs = &fixture.ops.fs;
    let live = "example.com";
    let staging = "staging.example.com";
    let (site, _) = site::active_app_site(fs, "alice", live).unwrap();
    add_site_docroot(
        fs,
        &SiteDocroot {
            domain: staging.into(),
            ..site
        },
    );
    let project = fixture.project();
    for entry in [
        "public/index.php",
        "bootstrap",
        "bootstrap/cache",
        "bootstrap/app.php",
        "artisan",
    ] {
        own_like(&project.join(entry), &project).unwrap();
    }
    let database = project.join("database");
    fs::create_dir_all(&database).unwrap();
    own_like(&database, &project).unwrap();
    let sqlite = database.join("database.sqlite");
    fs::write(&sqlite, b"SQLite file fixture").unwrap();
    own_like(&sqlite, &project).unwrap();
    let storage = project.join("storage/app/public");
    fs::create_dir_all(&storage).unwrap();
    for path in [
        project.join("storage"),
        project.join("storage/app"),
        storage.clone(),
    ] {
        own_like(&path, &project).unwrap();
    }
    let link = project.join("public/storage");
    let _ = fs::remove_file(&link);
    symlink(&storage, &link).unwrap();
    let owner = fs::metadata(&project).unwrap();
    std::os::unix::fs::lchown(&link, Some(owner.uid()), Some(owner.gid())).unwrap();
    let asset = storage.join("asset.txt");
    fs::write(&asset, "live image").unwrap();
    own_like(&asset, &project).unwrap();
    let env = project.join(".env");
    fs::write(&env, "APP_URL=http://example.com\nDB_CONNECTION=sqlite\n").unwrap();
    own_like(&env, &project).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    protect_site_copy(&fixture, staging, deadline).await;
    let stage = json!({
        "user": "alice", "source": live, "destination": staging,
        "mode": "staging", "parts": "both", "request_id": "1".repeat(32),
        "dispatch_deadline_ns": u64::MAX, "disk_bytes": 2 * 1024 * 1024,
        "max_user_connections": 5, "databases": [],
    });
    let staged = super::site_copy::dispatch_with_env(
        &fixture.ops,
        stage.as_object().unwrap(),
        deadline,
        system_domains,
    )
    .await
    .unwrap();
    assert_eq!(staged["push_parts"], json!(["both"]));
    let stage_project = fixture.at(&format!(
        "home/alice/web/{staging}/.lpanel-app-{}",
        "1".repeat(32)
    ));
    assert_eq!(
        fs::read_link(stage_project.join("public/storage")).unwrap(),
        Path::new("../storage/app/public")
    );
    assert_eq!(
        fs::read(stage_project.join("public/storage/asset.txt")).unwrap(),
        b"live image"
    );
    assert!(
        state::read(fs, &state::install_file("alice", staging, "/"))
            .unwrap()
            .unwrap()
            .cron
            .is_empty()
    );
    fs::write(
        stage_project.join("public/storage/asset.txt"),
        "edited image",
    )
    .unwrap();
    let push = json!({
        "user": "alice", "source": staging, "destination": live,
        "mode": "push", "parts": "both", "request_id": "2".repeat(32),
        "dispatch_deadline_ns": u64::MAX, "disk_bytes": 2 * 1024 * 1024,
        "max_user_connections": 5, "databases": [],
        "backup": site_copy_backup(live, json!([])),
    });
    let pushed = super::site_copy::dispatch_with_env(
        &fixture.ops,
        push.as_object().unwrap(),
        deadline,
        system_domains,
    )
    .await
    .unwrap();
    assert_eq!(pushed["state"], "installed");
    assert!(pushed["backup"]["site_fingerprint"].is_string());
    assert_eq!(
        fs::read_link(&link).unwrap(),
        Path::new("../storage/app/public")
    );
    assert_eq!(fs::read(link.join("asset.txt")).unwrap(), b"edited image");
}

#[tokio::test]
async fn site_copy_live_delete_clears_the_linked_agent_receipt() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let live = "example.com";
    let staging = "staging.example.com";
    let (site, _) = site::active_app_site(fs, "alice", live).unwrap();
    let staged_site = SiteDocroot {
        domain: staging.into(),
        ..site.clone()
    };
    add_site_docroot(fs, &staged_site);
    let path = super::site_copy::receipt_path("alice", staging);
    fs.durable_private_directory(path.parent().unwrap())
        .unwrap();
    fs.write_atomic(
        &path,
        &serde_json::to_vec(&json!({
            "id": "1".repeat(32), "site": staged_site.app_site_identity(fs).unwrap(),
            "live": {"domain": live, "identity": site.app_site_identity(fs).unwrap()},
        }))
        .unwrap(),
        0o600,
        site::agent_owner(),
    )
    .unwrap();
    let params = json!({"user": "alice", "domain": live});
    let removed = site::dispatch_with_env(
        &fixture.ops,
        site::Action::Delete,
        params.as_object().unwrap(),
        Instant::now() + Duration::from_secs(10),
        system_domains,
    )
    .await
    .unwrap();
    assert_eq!(removed, json!({"deleted": true}));
    assert!(!fs.path_exists(&path).unwrap());
}

fn site_copy_backup(domain: &str, databases: Value) -> Value {
    json!({
        "user": "alice", "account_id": 1, "archive": "a".repeat(32),
        "plan_id": 1, "disk_mb": 8, "snapshot_site": domain,
        "sites": [{"domain": domain, "aliases": [], "php_version": "8.3", "ssl_enabled": false}],
        "databases": databases,
    })
}

async fn protect_site_copy(fixture: &Fixture, staging: &str, deadline: Instant) {
    use crate::site::hosting_tools::{Action, dispatch_with_env};

    let tools = json!({
        "user": "alice", "domain": staging, "revision": 0, "redirects": [], "errors": [],
        "protection": [{"path": "/", "username": "staging", "password": "private test password"}]
    });
    let rules = dispatch_with_env(
        &fixture.ops,
        tools.as_object().unwrap(),
        Action::Prepare,
        deadline,
        system_domains,
    )
    .await
    .unwrap();
    let apply = json!({"user": "alice", "domain": staging, "previous_revision": 0, "rules": rules});
    dispatch_with_env(
        &fixture.ops,
        apply.as_object().unwrap(),
        Action::Apply,
        deadline,
        system_domains,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn site_copy_rejects_unrecognized_php_and_unavailable_or_exhausted_quota() {
    for (parts, file_bytes, expected) in [
        ("both", Some(0), "settings.php"),
        ("files", Some(0), "settings.php"),
        ("files", Some(4097), "disk quota"),
        ("files", None, "filesystem quota"),
    ] {
        let fixture = Fixture::new(Failure::None);
        let fs = &fixture.ops.fs;
        let staging = "staging.example.com";
        let (site, _) = site::active_app_site(fs, "alice", "example.com").unwrap();
        add_site_docroot(
            fs,
            &SiteDocroot {
                domain: staging.into(),
                ..site
            },
        );
        let source = fixture.at(DOCROOT);
        let private = source.join("settings.php");
        fs::write(&private, b"<?php $dsn = 'mysql:dbname=alice_live';").unwrap();
        own_like(&private, &source).unwrap();
        fixture
            .ops
            .database_session
            .as_ref()
            .unwrap()
            .lock()
            .await
            .site_copy_file_bytes = file_bytes;
        let deadline = Instant::now() + Duration::from_secs(20);
        protect_site_copy(&fixture, staging, deadline).await;
        let input = json!({
            "user": "alice", "source": "example.com", "destination": staging,
            "mode": "staging", "parts": parts, "request_id": "1".repeat(32),
            "dispatch_deadline_ns": u64::MAX, "disk_bytes": 4096,
            "max_user_connections": 5, "databases": []
        });
        let error = super::site_copy::dispatch_with_env(
            &fixture.ops,
            input.as_object().unwrap(),
            deadline,
            system_domains,
        )
        .await
        .unwrap_err();
        assert!(error.message.contains(expected), "{error:?}");
        assert!(
            !fixture
                .at("home/alice/web/staging.example.com/public_html/settings.php")
                .exists()
        );
        assert!(Pending::load(fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn site_copy_database_only_push_gates_requests_and_exchanges_only_the_connection_config() {
    for failure in [
        Failure::None,
        Failure::SiteCopyLegacyPool,
        Failure::SiteCopyDrain,
        Failure::SiteCopyTenantConfig,
        Failure::SiteCopyMovedRoot,
    ] {
        let fixture = Fixture::new(failure);
        let fs = &fixture.ops.fs;
        if matches!(failure, Failure::SiteCopyLegacyPool) {
            let pool = templates::pool_path("alice", "8.3");
            let mut contents = String::new();
            fs.open_trusted_file(&pool, 0o022)
                .unwrap()
                .read_to_string(&mut contents)
                .unwrap();
            let legacy = contents.replace(
                "pm.status_path = /.well-known/lpanel-site-copy-status\n",
                "",
            );
            fs.write_atomic(&pool, legacy.as_bytes(), 0o644, site::agent_owner())
                .unwrap();
        }
        let live = "example.com";
        let staging = "staging.example.com";
        let (site, _) = site::active_app_site(fs, "alice", live).unwrap();
        let staged_site = SiteDocroot {
            domain: staging.into(),
            ..site.clone()
        };
        add_site_docroot(fs, &staged_site);
        let receipt = super::site_copy::receipt_path("alice", staging);
        fs.durable_private_directory(receipt.parent().unwrap())
            .unwrap();
        fs.write_atomic(
            &receipt,
            &serde_json::to_vec(&json!({
                "id": "1".repeat(32),
                "site": staged_site.app_site_identity(fs).unwrap(),
                "live": {"domain": live, "identity": site.app_site_identity(fs).unwrap()}
            }))
            .unwrap(),
            0o600,
            site::agent_owner(),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(25);
        protect_site_copy(&fixture, staging, deadline).await;
        let socket = fs.system_path(database::SOCKET);
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        fs::write(socket, []).unwrap();
        let tools = fixture.at("opt/lpanel/tools");
        fs::create_dir_all(tools.join("wp-cli/2.12.0")).unwrap();
        fs::create_dir_all(tools.join("bin")).unwrap();
        fs.write_atomic(
            "/opt/lpanel/tools/wp-cli/2.12.0/wp.phar",
            b"stub",
            0o755,
            site::agent_owner(),
        )
        .unwrap();
        symlink("2.12.0", tools.join("wp-cli/current")).unwrap();
        symlink("../wp-cli/current/wp.phar", tools.join("bin/wp")).unwrap();
        fixture
            .ops
            .database_session
            .as_ref()
            .unwrap()
            .lock()
            .await
            .site_copy_source = true;
        fs::write(
            fixture.at(&format!("proc/{}/maps", std::process::id())),
            b"address space",
        )
        .unwrap();
        let root = fixture.at(DOCROOT);
        let page = root.join("index.html");
        let config = root.join("wp-config.php");
        let original = "<?php
define('DB_NAME', 'alice_old');
define('DB_USER', 'alice_old');
define('DB_PASSWORD', 'old-password');
define('DB_HOST', 'localhost');
require_once __DIR__ . '/wp-settings.php';
";
        fs::write(&config, original).unwrap();
        own_like(&config, &root).unwrap();
        let root_inode = fs::metadata(&root).unwrap().ino();
        let page_inode = fs::metadata(&page).unwrap().ino();
        let config_inode = fs::metadata(&config).unwrap().ino();
        let marker = super::site_copy::maintenance_marker(&"2".repeat(32));
        let input = json!({
            "user": "alice", "source": staging, "destination": live,
            "mode": "push", "parts": "database", "request_id": "2".repeat(32),
            "dispatch_deadline_ns": u64::MAX, "disk_bytes": 2 * 1024 * 1024,
            "max_user_connections": 5,
            "backup": site_copy_backup(live, json!([{
                "id": 1, "name": "alice_old", "db_user": "alice_old"
            }])),
            "databases": [{
                "source": "alice_live", "source_user": "alice_live",
                "live": "alice_old", "live_user": "alice_old",
                "destination": "alice_store", "engine": "mariadb"
            }]
        });
        let result = super::site_copy::dispatch_with_env(
            &fixture.ops,
            input.as_object().unwrap(),
            deadline,
            system_domains,
        )
        .await;
        let checked_root = if matches!(failure, Failure::SiteCopyMovedRoot) {
            fixture.at("home/alice/displaced-site")
        } else {
            root
        };
        assert_eq!(fs::metadata(&checked_root).unwrap().ino(), root_inode);
        assert_eq!(
            fs::metadata(checked_root.join("index.html")).unwrap().ino(),
            page_inode
        );
        let checked_config = checked_root.join("wp-config.php");
        let config_contents = fs::read_to_string(&checked_config).unwrap();
        if matches!(failure, Failure::None | Failure::SiteCopyLegacyPool) {
            assert_eq!(result.unwrap()["state"], "installed");
            assert!(config_contents.contains("alice_store"));
            assert_ne!(fs::metadata(&checked_config).unwrap().ino(), config_inode);
            assert_eq!(fixture.database_present().await, (true, true));
        } else {
            assert!(result.is_err());
            assert_eq!(config_contents, original);
            assert_eq!(fs::metadata(&checked_config).unwrap().ino(), config_inode);
            assert_eq!(fixture.database_present().await, (false, false));
        }
        assert!(!fs.path_exists(&marker).unwrap());
        assert!(Pending::load(fs, "alice").unwrap().is_none());
        assert!(
            ConfigGuard::acquire(
                fs,
                fixture.ops.runner.as_ref(),
                deadline,
                &fixture.ops.recovery
            )
            .await
            .is_ok()
        );
        let calls = fixture.runner.calls.lock().unwrap();
        let php_drains = calls
            .iter()
            .filter(|call| {
                call.args.first().is_some_and(|arg| arg == "reload")
                    && call
                        .args
                        .last()
                        .is_some_and(|arg| arg == "php8.3-fpm.service")
            })
            .count();
        assert_eq!(
            php_drains,
            usize::from(matches!(failure, Failure::SiteCopyLegacyPool))
        );
    }
}

fn copy_site_fixture(
    source: &Path,
    destination: &Path,
    root: &Path,
    depth: usize,
    wordpress: bool,
) -> io::Result<u64> {
    let mut bytes = 0;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        if wordpress && depth == 0 && entry.file_name() == "wp-config.php" {
            continue;
        }
        let target = destination.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            fs::create_dir(&target)?;
            own_like(&target, destination)?;
            bytes += copy_site_fixture(&entry.path(), &target, root, depth + 1, wordpress)?;
        } else if kind.is_symlink() {
            let link = fs::read_link(entry.path())?;
            let relative = if let Ok(suffix) = link.strip_prefix(root) {
                let mut target = PathBuf::new();
                target.extend(std::iter::repeat_n("..", depth));
                target.join(suffix)
            } else {
                link
            };
            symlink(relative, target)?;
        } else {
            bytes += fs::copy(entry.path(), &target)?;
            own_like(&target, destination)?;
        }
    }
    Ok(bytes)
}

fn copy_tree(source: &Path, destination: &Path) -> io::Result<u64> {
    let mut bytes = 0;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            fs::create_dir(&target)?;
            own_like(&target, destination)?;
            bytes += copy_tree(&entry.path(), &target)?;
        } else {
            bytes += fs::copy(entry.path(), &target)?;
            own_like(&target, destination)?;
        }
    }
    Ok(bytes)
}

fn own_like(path: &Path, directory: &Path) -> io::Result<()> {
    if geteuid().is_root() {
        let owner = fs::metadata(directory)?;
        chown(path, Some(owner.uid()), Some(owner.gid()))?;
    }
    Ok(())
}

fn write_laravel_version(project: &Path, version: &str) -> io::Result<()> {
    let vendor = project.join("vendor");
    let composer = vendor.join("composer");
    fs::create_dir_all(&composer)?;
    own_like(&vendor, project)?;
    own_like(&composer, project)?;
    let metadata = composer.join("installed.json");
    fs::write(
        &metadata,
        format!(r#"{{"packages":[{{"name":"laravel/framework","version":"v{version}"}}]}}"#),
    )?;
    own_like(&metadata, project)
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
        add_php_pool(&fs, "alice", "8.3");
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
            install_scope_gate: Mutex::default(),
            wordpress_update_started: Mutex::default(),
            wordpress_probe_gate: Mutex::default(),
            expect_wordpress_schedule_lock: AtomicBool::default(),
            wordpress_stop_gate: Mutex::default(),
            wordpress_stopped: Notify::new(),
            wordpress_database_upgraded: AtomicBool::default(),
            wordpress_database: Mutex::new(b"56000\noriginal WordPress data".to_vec()),
            refuse_scope_stop: AtomicBool::default(),
            failure,
            joomla_database: Mutex::new(b"original schema and rows".to_vec()),
            tamper_joomla_archive: AtomicBool::default(),
            restore_blocked: AtomicBool::new(false),
        });
        let mut ops = Operations::new(fs, runner.clone(), Default::default());
        let mut database = FakeSession::quick_app(false);
        database.site_copy_file_bytes = Some(0);
        ops.database_session = Some(Arc::new(tokio::sync::Mutex::new(database)));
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
    add_site_docroot(fs, &site);
}

fn add_site_docroot(fs: &FsRoot, site: &SiteDocroot) {
    let domain = &site.domain;
    let staging = PathBuf::from(format!("/{domain}.json"));
    site.stage(fs, &staging).unwrap();
    site.publish(fs, &staging).unwrap();
    let vhost = templates::render_vhost(
        fs,
        &site.user,
        domain,
        SiteAttachments::aliases_only(&[format!("www.{domain}")]),
        false,
    )
    .unwrap();
    fs.write_atomic(
        vhost.path,
        vhost.contents.as_bytes(),
        0o644,
        site::agent_owner(),
    )
    .unwrap();
}

fn prepare_account_group_for_deletion(fs: &FsRoot) {
    if !geteuid().is_root() {
        // Site setup used the runner's group for both the web server and the
        // tenant. Deletion requires the tenant's group to be private.
        let owner = site::agent_owner();
        let web_gid = if owner.gid == 33 { 34 } else { 33 };
        fs.write_atomic(
            "/etc/group",
            format!("www-data:x:{web_gid}:\nalice:x:{}:\n", owner.gid).as_bytes(),
            0o644,
            owner,
        )
        .unwrap();
    }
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

#[tokio::test]
async fn backup_file_restore_allows_wordpress_without_pending_changes() {
    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    state::check_backup_home_exchange(fs, "alice").unwrap();
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    let manifest = fixture.manifest();
    assert!(manifest.wordpress.is_some());
    crate::backup::tests::restore_files_with_stub_worker(fs).await;
    assert!(fixture.manifest().site == manifest.site);
    let (site, _) = site::active_app_site(fs, "alice", "example.com").unwrap();
    Pending {
        id: database::new_operation_lock().unwrap(),
        site,
        path: "/".into(),
        base: None,
        project: None,
        database: None,
        update_database: None,
        publication: None,
        laravel_update: None,
        site_copy_databases: None,
        wordpress_maintenance_php: None,
        scope: None,
        committed: false,
        transactional: false,
    }
    .store(fs)
    .unwrap();
    let error = state::check_backup_home_exchange(fs, "alice").unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    state::check_backup_home_exchange(fs, "bobby").unwrap();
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
        wordpress: None,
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
        system_domains,
    )
}

fn system_domains(name: &str) -> Result<String, std::env::VarError> {
    let domain = match name {
        "LPANEL_ADMIN_DOMAIN" => "admin.example.net",
        "LPANEL_PANEL_DOMAIN" => "panel.example.net",
        "LPANEL_MAIL_HOST" => "mail.example.net",
        "LPANEL_LANDING_DOMAIN" => "example.net",
        _ => return Err(std::env::VarError::NotPresent),
    };
    Ok(domain.to_owned())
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
async fn install_status_matches_only_the_dispatched_request() {
    let fixture = Fixture::new(Failure::None);
    let mut input = params();
    input.version = JOOMLA_VERSION.into();
    let id = "1".repeat(32);
    input.request_id = Some(id.clone());
    input.dispatch_deadline_ns = Some(std::num::NonZeroU64::MIN);
    let error = super::run(
        fixture.ops.clone(),
        input,
        Zeroizing::new(PASSWORD.to_owned()),
        |_, _| {},
    )
    .await
    .unwrap_err();
    assert_eq!(error.message, timed_out().message);
    assert!(fixture.runner.calls.lock().unwrap().is_empty());

    let mut input = params();
    input.version = JOOMLA_VERSION.into();
    input.request_id = Some(id.clone());
    super::run(
        fixture.ops.clone(),
        input,
        Zeroizing::new(PASSWORD.to_owned()),
        |_, _| {},
    )
    .await
    .unwrap();
    for (request_id, expected) in [(id, "installed"), ("2".repeat(32), "absent")] {
        let reply = super::status(
            &fixture.ops,
            json!({
                "site_id": {"user": "alice", "domain": "example.com"},
                "path": "/", "request_id": request_id,
            })
            .as_object()
            .unwrap(),
            Instant::now() + INSTALL_TIMEOUT,
            system_domains,
        )
        .await
        .unwrap();
        assert_eq!(reply, json!({"state": expected}));
    }
}

#[tokio::test]
async fn published_install_is_reported_while_staging_cleanup_is_pending() {
    let fixture = Fixture::new(Failure::None);
    let staging_root = fixture.at("home/.lpanel-appinstall");
    fixture
        .install(|_, phase| {
            if phase == "publish" {
                let record = Pending::load(&fixture.ops.fs, "alice").unwrap().unwrap();
                // Publication uses its pinned descriptor, while cleanup must reopen it.
                fs::set_permissions(
                    staging_root.join(record.id),
                    fs::Permissions::from_mode(0o770),
                )
                .unwrap();
            }
        })
        .await
        .unwrap();
    let record = Pending::load(&fixture.ops.fs, "alice").unwrap().unwrap();
    assert!(record.committed);
    let staging = staging_root.join(&record.id);
    assert!(staging.exists());
    assert_eq!(fixture.database_present().await, (true, true));
    let params = json!({
        "site_id": {"user": "alice", "domain": "example.com"},
        "path": "/", "request_id": record.id,
    });
    // Background cleanup can hold this lock. A committed receipt stays readable.
    let account = fixture
        .ops
        .lock_account_database("alice", Instant::now() + INSTALL_TIMEOUT)
        .await
        .unwrap();
    let result = super::status(
        &fixture.ops,
        params.as_object().unwrap(),
        Instant::now() + Duration::from_millis(50),
        system_domains,
    )
    .await
    .unwrap();
    assert_eq!(result, json!({"state": "installed"}));
    drop(account);

    let result = site::dispatch(
        &fixture.ops,
        site::Action::Delete,
        json!({"user": "alice", "domain": "example.com", "preserve_php_pool": true})
            .as_object()
            .unwrap(),
        Instant::now() + INSTALL_TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(result, json!({"deleted": true}));

    fs::set_permissions(&staging, fs::Permissions::from_mode(0o710)).unwrap();
    recover(&fixture.ops).await;
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    assert!(!staging.exists());
    assert_eq!(fixture.database_present().await, (true, true));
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
async fn orphaned_joomla_receipts_are_removed_after_rollback() {
    let fixture = Fixture::new(Failure::None);
    install_joomla(&fixture, "/cms").await.unwrap();
    let fs = &fixture.ops.fs;
    let manifest = state::install_file("alice", "example.com", "/cms");
    let app = state::read(fs, &manifest).unwrap().unwrap();

    // An older agent removed the other site's JSON manifest during deletion.
    let orphan = state::install_file("freddy", "retired.example", "/").with_extension("joomla");
    fs.durable_private_directory(orphan.parent().unwrap())
        .unwrap();
    fs.write_atomic(&orphan, app.id.as_bytes(), 0o600, site::agent_owner())
        .unwrap();

    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    let activation = fs.lock_configuration().unwrap();
    assert!(
        state::reap_orphaned_joomla_receipts(&fixture.ops, deadline)
            .await
            .is_err()
    );
    assert!(fs.path_exists(&orphan).unwrap());
    drop(activation);

    state::reap_orphaned_joomla_receipts(&fixture.ops, deadline)
        .await
        .unwrap();
    assert!(!fs.path_exists(&orphan).unwrap());
    assert!(app.is_joomla(fs).unwrap());
}

#[tokio::test]
async fn joomla_reuses_verified_release_metadata_and_checks_every_archive() {
    // A failure after verification makes the same install safe to retry.
    let fixture = Fixture::new(Failure::JoomlaInstall);
    let metadata_requests = || {
        fixture
            .runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|command| {
                command
                    .args
                    .last()
                    .is_some_and(|arg| arg == JOOMLA_METADATA_URL)
            })
            .count()
    };
    for _ in 0..2 {
        let error = install_joomla(&fixture, "/cms").await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::CommandFailed));
        assert!(!error.message.contains("SHA-256"), "{error:?}");
    }
    assert_eq!(metadata_requests(), 1);

    fixture
        .runner
        .tamper_joomla_archive
        .store(true, Ordering::Relaxed);
    let error = install_joomla(&fixture, "/cms").await.unwrap_err();
    assert!(error.message.contains("SHA-256 mismatch"));
    assert_eq!(metadata_requests(), 1);

    {
        let mut cache = fixture.ops.joomla_checksums.lock().await;
        let now = Instant::now();
        assert!(cache.get(JOOMLA_URL, now).is_some());
        assert!(
            cache
                .get(JOOMLA_URL, now + Duration::from_secs(3600))
                .is_none()
        );
        *cache = JoomlaReleaseChecksums::default();
    }
    for _ in 0..2 {
        let error = install_joomla(&fixture, "/cms").await.unwrap_err();
        assert!(error.message.contains("SHA-256 mismatch"));
    }
    assert_eq!(
        metadata_requests(),
        3,
        "failed verification must not populate the cache"
    );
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
    let target = validate::appinstall_target(
        params.as_object().unwrap(),
        &fixture.ops.fs.system_path("/etc/passwd"),
        |_| Ok("panel.example.net".into()),
    )?;
    super::update_target(&fixture.ops, target, Instant::now() + INSTALL_TIMEOUT).await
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
        let wrong_recipe = AppInstallTarget {
            site_id: wordpress_identity(),
            path: path.into(),
            app: Some(validate::AppUpdateRecipe::WordPress),
        };
        let error =
            super::update_target(&fixture.ops, wrong_recipe, Instant::now() + INSTALL_TIMEOUT)
                .await
                .unwrap_err();
        assert!(matches!(error.code, ErrorCode::NotFound));
        let site_lock = schedule::lock_site_job(&fixture.ops.fs, "alice", "example.com").unwrap();
        let error = update_joomla(&fixture, path).await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        drop(site_lock);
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
    for (provider, failure) in [
        (database::Provider::MariaDb, Failure::JoomlaUpdate),
        (
            database::Provider::MariaDb,
            Failure::JoomlaUpdateNoCompletion,
        ),
        (database::Provider::MariaDb, Failure::JoomlaUpdateChecksum),
        (database::Provider::MariaDb, Failure::JoomlaPublish),
        (database::Provider::Percona, Failure::JoomlaPublish),
    ] {
        let mut fixture = Fixture::new(failure);
        fixture.ops.mysql_provider = provider;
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
        if provider == database::Provider::Percona {
            let calls = fixture.runner.calls.lock().unwrap();
            for program in ["/usr/bin/mysqldump", "/usr/bin/mysql"] {
                assert!(
                    calls
                        .iter()
                        .any(|call| call.args.iter().any(|arg| arg == program))
                );
            }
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
        let mut input = params();
        input.version = JOOMLA_VERSION.into();
        let progress = Arc::new(Mutex::new(Vec::new()));
        let events = progress.clone();
        let error = super::run(
            fixture.ops.clone(),
            input,
            Zeroizing::new(PASSWORD.to_owned()),
            move |_, phase| events.lock().unwrap().push(phase),
        )
        .await
        .unwrap_err();
        assert!(
            progress
                .lock()
                .unwrap()
                .ends_with(&["rollback", "rollback_complete"])
        );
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
    let vhost = templates::render_vhost(
        &fixture.ops.fs,
        "alice",
        "example.com",
        SiteAttachments::default(),
        false,
    )
    .unwrap();
    let manifest = fixture.manifest();
    let root = format!("root /{SITE}/.lpanel-app-{}/public;", manifest.id);
    assert!(vhost.contents.contains(&root));
    assert_eq!(
        site::git_docroot(&fixture.ops.fs, "alice", "example.com")
            .unwrap()
            .0,
        format!(".lpanel-app-{}/public", manifest.id)
    );
    let vhost_path = templates::vhost_path("example.com");
    let wrong_root = vhost.contents.replace(&root, &format!("root /{DOCROOT};"));
    fixture
        .ops
        .fs
        .write_atomic(
            &vhost_path,
            wrong_root.as_bytes(),
            0o644,
            site::agent_owner(),
        )
        .unwrap();
    assert!(site::git_docroot(&fixture.ops.fs, "alice", "example.com").is_err());
    fixture
        .ops
        .fs
        .write_atomic(
            &vhost_path,
            vhost.contents.as_bytes(),
            0o644,
            site::agent_owner(),
        )
        .unwrap();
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
    let saved = templates::render_vhost(
        &fixture.ops.fs,
        "alice",
        "example.com",
        SiteAttachments::default(),
        false,
    )
    .unwrap();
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

    add_php_pool(&fixture.ops.fs, "alice", "8.3");
    fixture
        .ops
        .fs
        .remove_file(&templates::pool_path("alice", "8.3"))
        .unwrap();
    account["state"]["suspended"] = json!(false);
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
    let create = json!({
        "user": "alice", "domain": "example.com", "aliases": [], "php": "8.3",
        "request_id": "1234567890abcdef1234567890abcdef",
    });
    for _ in 0..2 {
        let result = site::dispatch_with_env(
            &fixture.ops,
            site::Action::Create,
            create.as_object().unwrap(),
            Instant::now() + INSTALL_TIMEOUT,
            system_domains,
        )
        .await
        .unwrap();
        assert_eq!(
            result["docroot"],
            format!("/{SITE}/.lpanel-app-{}/public", retained.id)
        );
    }
}

#[tokio::test]
async fn recreated_site_reports_the_retained_application_docroot() {
    let fixture = Fixture::new(Failure::None);
    fixture.install_laravel(false).await.unwrap();
    fixture
        .runner
        .run(&site::php_command("start", "8.3"))
        .await
        .unwrap();
    let project = fixture.manifest().project.unwrap();
    let retained_docroot = format!(
        "/{SITE}/{}/public",
        app_root(Some(&project), None).display()
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    site::dispatch(
        &fixture.ops,
        site::Action::Delete,
        json!({"user": "alice", "domain": "example.com", "preserve_php_pool": true})
            .as_object()
            .unwrap(),
        deadline,
    )
    .await
    .unwrap();

    let create = json!({"user": "alice", "domain": "example.com", "aliases": [], "php": "8.3",
        "request_id": "e4c1ec828e0d4c36b5295cf83cca2e0b"});
    for _ in 0..2 {
        let result = site::dispatch_with_env(
            &fixture.ops,
            site::Action::Create,
            create.as_object().unwrap(),
            deadline,
            system_domains,
        )
        .await
        .unwrap();
        assert_eq!(result, json!({"docroot": retained_docroot}));
    }
    assert!(
        fs::read_to_string(fixture.at(VHOST))
            .unwrap()
            .contains(&format!("root {retained_docroot};"))
    );
}

impl Fixture {
    async fn install_wordpress(
        &self,
        path: &str,
        environment: &wordpress::InstallEnvironment,
    ) -> Result<Value, ResponseError> {
        let mut input = params();
        input.app = "wordpress".into();
        input.path = path.into();
        input.version = "7.0".into();
        input.locale = "fr_FR".into();
        input.load_balanced = environment.private_ip.is_some();
        let result = install_with_env(
            &self.ops,
            input,
            Zeroizing::new(PASSWORD.into()),
            Recipe::load("wordpress").unwrap(),
            |_, _| (),
            Instant::now() + INSTALL_TIMEOUT,
            environment,
        )
        .await?;
        if !self.at("etc/php/8.3/fpm/pool.d/lp-alice.conf").exists() {
            add_php_pool(&self.ops.fs, "alice", "8.3");
        }
        fs::write(
            self.at(&format!("proc/{}/maps", std::process::id())),
            "address space",
        )
        .unwrap();
        let root = self.at(DOCROOT).join(path.trim_start_matches('/'));
        let version = root.join("wp-includes/version.php");
        fs::write(&version, "<?php\n$wp_version = '7.0';\n").unwrap();
        own_like(&version, &root).unwrap();
        if !environment.open_lite_speed {
            let plugins = self
                .at(DOCROOT)
                .join(path.trim_start_matches('/'))
                .join("wp-content/plugins");
            fs::create_dir(plugins.join("litespeed-cache")).unwrap();
            fs::write(plugins.join(PLUGIN_FILE), b"old plugin").unwrap();
            fs::write(
                plugins.join("litespeed-cache/removed.php"),
                b"old plugin file",
            )
            .unwrap();
        }
        Ok(result)
    }

    fn wp_calls(&self) -> Vec<Vec<String>> {
        self.runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter_map(|command| {
                if command
                    .args
                    .iter()
                    .any(|arg| arg == "verify-site-application")
                {
                    let index = command
                        .args
                        .iter()
                        .position(|arg| arg == "search-replace")?;
                    return Some(
                        command.args[index..]
                            .iter()
                            .map(|arg| arg.to_str().unwrap().to_owned())
                            .collect(),
                    );
                }
                let index = command
                    .args
                    .iter()
                    .position(|arg| arg == "/opt/lpanel/tools/bin/wp")?;
                Some(
                    command.args[index + 1..]
                        .iter()
                        .map(|arg| arg.to_str().unwrap().to_owned())
                        .collect(),
                )
            })
            .collect()
    }
}

#[tokio::test]
async fn wordpress_install_uses_verified_core_and_a_private_config() {
    assert_eq!(
        wordpress::archive_url("7.0", "en_US").unwrap(),
        "https://wordpress.org/wordpress-7.0.tar.gz"
    );
    assert_eq!(
        wordpress::archive_url("7.0", "pt_BR").unwrap(),
        "https://br.wordpress.org/wordpress-7.0-pt_BR.tar.gz"
    );
    assert_eq!(
        wordpress::archive_url("7.0", "en_GB").unwrap(),
        "https://en-gb.wordpress.org/wordpress-7.0-en_GB.tar.gz"
    );
    assert_eq!(
        wordpress::archive_url("7.0", "nl_NL_formal").unwrap(),
        "https://downloads.wordpress.org/release/nl_NL_formal/wordpress-7.0.tar.gz"
    );
    let fixture = Fixture::new(Failure::None);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    let calls = fixture.wp_calls();
    assert_eq!(
        &calls[0],
        &[
            "core",
            "verify-checksums",
            "--version=7.0",
            "--locale=fr_FR"
        ]
    );
    assert!(calls[1].iter().any(|arg| arg == "--dbhost=localhost"));
    assert_eq!(&calls[2][..4], &["config", "set", "FS_METHOD", "direct"]);
    assert_eq!(
        &calls[3][..4],
        &["config", "set", "AUTOMATIC_UPDATER_DISABLED", "true"]
    );
    assert!(
        calls[4]
            .iter()
            .any(|arg| arg == "--url=http://example.com/")
    );
    assert_eq!(calls.len(), 5);
    assert_eq!(
        fs::read(fixture.at(DOCROOT).join(LONG_WORDPRESS_PATH)).unwrap(),
        b"long filename fixture"
    );
    assert_eq!(
        fs::read(fixture.at(DOCROOT).join("wp-content/index.php")).unwrap(),
        b"bundled content"
    );
    assert_eq!(
        fs::metadata(fixture.at(DOCROOT).join("wp-config.php"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    assert!(fixture.manifest().wordpress.unwrap().schedule.is_none());
    assert_eq!(fixture.database_present().await, (true, true));
}

#[tokio::test]
async fn wordpress_install_rolls_back_when_either_checksum_check_fails() {
    for failure in [
        Failure::WordPressArchiveChecksum,
        Failure::WordPressMissingChecksum,
        Failure::WordPressFilesChecksum,
    ] {
        let fixture = Fixture::new(failure);
        let error = fixture
            .install_wordpress("/", &Default::default())
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::CommandFailed));
        if matches!(failure, Failure::WordPressFilesChecksum) {
            assert_eq!(fixture.wp_calls().len(), 1);
        } else {
            assert!(fixture.wp_calls().is_empty());
            assert!(
                !fixture
                    .runner
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|command| { command.args.iter().any(|arg| arg == "/usr/bin/tar") })
            );
        }
        assert!(fixture.at(DOCROOT).join("index.html").exists());
        assert!(!fixture.at(DOCROOT).join("index.php").exists());
        assert_eq!(fixture.database_present().await, (false, false));
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn wordpress_extension_set_verifies_packages_and_rolls_back_on_activation_failure() {
    use lpanel_proto::validate::WordPressExtensions;

    for failure in [
        Failure::None,
        Failure::WordPressThemeChecksum,
        Failure::WordPressExtensionActivation,
    ] {
        let fixture = Fixture::new(failure);
        let mut input = params();
        input.app = "wordpress".into();
        input.version = "7.0".into();
        input.locale = "fr_FR".into();
        input.wordpress_extensions = Some(WordPressExtensions {
            plugins: vec!["litespeed-cache".into()],
            theme: Some("twentytwentyfive".into()),
        });
        let result = install_with_env(
            &fixture.ops,
            input,
            Zeroizing::new(PASSWORD.into()),
            Recipe::load("wordpress").unwrap(),
            |_, _| (),
            Instant::now() + INSTALL_TIMEOUT,
            &Default::default(),
        )
        .await;
        let calls = fixture.wp_calls();
        if matches!(failure, Failure::WordPressThemeChecksum) {
            assert!(!calls.iter().any(|argv| argv[1] == "activate"));
        } else {
            assert_eq!(
                calls[calls.len() - 2..],
                [
                    ["plugin", "activate", "litespeed-cache", "--path=."],
                    ["theme", "activate", "twentytwentyfive", "--path=."],
                ]
            );
        }
        let root = fixture.at(DOCROOT);
        if matches!(failure, Failure::None) {
            result.unwrap();
            assert!(root.join("wp-content/plugins").join(PLUGIN_FILE).is_file());
            assert!(root.join("wp-content/themes").join(THEME_FILE).is_file());
            assert_eq!(fixture.database_present().await, (true, true));
        } else {
            result.unwrap_err();
            assert!(root.join("index.html").is_file());
            assert!(!root.join("wp-content").exists());
            assert_eq!(fixture.database_present().await, (false, false));
        }
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn wordpress_ols_install_and_updates_share_the_verified_scoped_commands() {
    let fixture = Fixture::new(Failure::None);
    let environment = wordpress::InstallEnvironment {
        open_lite_speed: true,
        private_ip: Some("10.0.0.5".parse().unwrap()),
    };
    fixture
        .install_wordpress("/blog", &environment)
        .await
        .unwrap();
    let calls = fixture.wp_calls();
    assert_eq!(&calls[5], &["plugin", "activate", "litespeed-cache"]);
    assert_eq!(&calls[6][..4], &["config", "set", "DB_HOST", "10.0.0.5"]);
    assert_eq!(
        &calls[3][..4],
        &["config", "set", "AUTOMATIC_UPDATER_DISABLED", "true"]
    );
    assert!(
        calls[4]
            .iter()
            .any(|arg| arg == "--url=http://example.com/blog")
    );

    let root = fixture.at(DOCROOT).join("blog/wp-content/plugins");
    fs::write(root.join(PLUGIN_FILE), b"old plugin").unwrap();
    let identity = || AppInstallSite {
        user: "alice".into(),
        domain: "example.com".into(),
    };
    let target = || AppInstallTarget {
        app: None,
        site_id: identity(),
        path: "/blog".into(),
    };
    let deadline = || Instant::now() + Duration::from_secs(10);
    let site_lock = schedule::lock_site_job(&fixture.ops.fs, "alice", "example.com").unwrap();
    assert!(matches!(
        super::update_target(&fixture.ops, target(), deadline())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    ));
    drop(site_lock);
    super::update_target(&fixture.ops, target(), deadline())
        .await
        .unwrap();
    let schedule = |value| AppInstallSchedule {
        site_id: identity(),
        path: "/blog".into(),
        schedule: value,
    };
    let first = wordpress::set_target_schedule(
        &fixture.ops,
        schedule(Some(WordPressSchedule::Daily)),
        deadline(),
    )
    .await
    .unwrap()["first_run_minute"]
        .as_u64()
        .unwrap();
    let fs = &fixture.ops.fs;
    add_hosted_site(fs, "bobby", "bobby.example", 24001);
    write_manifest(fs, &scheduled_laravel(fs, "bobby", "bobby.example", first));
    fixture
        .runner
        .expect_wordpress_schedule_lock
        .store(true, Ordering::Relaxed);
    schedule::tick_at(&fixture.ops, first - 1).await.unwrap();
    assert_eq!(fixture.wp_calls().len(), 15);
    assert_eq!(fixture.cron_runs_in("home/bobby"), 0);
    schedule::tick_at(&fixture.ops, first + 2).await.unwrap();
    schedule::tick_at(&fixture.ops, first + 3).await.unwrap();
    assert_eq!(fixture.cron_runs_in("home/bobby"), 2);
    let calls = fixture.wp_calls();
    {
        let batch = &calls[7..15];
        assert_eq!(&batch[1][..2], &["core", "version"]);
        assert!(batch[2][1].contains("SHOW FULL TABLES"));
        assert!(batch[3][1].contains("LPANEL_MIGRATION_VERIFIED"));
        assert_eq!(&batch[4][..2], &["core", "verify-checksums"]);
        assert_eq!(&batch[5][..2], &["plugin", "list"]);
        assert!(batch[6][1].contains("PHP_VERSION"));
        assert!(batch[7].iter().any(|arg| arg == "--skip-update-check"));
    }

    wordpress::set_target_schedule(&fixture.ops, schedule(None), deadline())
        .await
        .unwrap();
    schedule::tick_at(&fixture.ops, first + 1500).await.unwrap();
    assert_eq!(fixture.wp_calls().len(), 20);
}

fn wordpress_identity() -> AppInstallSite {
    AppInstallSite {
        user: "alice".into(),
        domain: "example.com".into(),
    }
}

async fn set_wordpress_schedule(
    fixture: &Fixture,
    schedule: WordPressSchedule,
) -> Result<Value, ResponseError> {
    wordpress::set_target_schedule(
        &fixture.ops,
        AppInstallSchedule {
            site_id: wordpress_identity(),
            path: "/".into(),
            schedule: Some(schedule),
        },
        Instant::now() + Duration::from_secs(10),
    )
    .await
}

#[tokio::test]
async fn wordpress_schedule_restores_the_live_manifest_after_a_post_rename_error() {
    use crate::fs_root::TransactionWrite;

    let fixture = Fixture::new(Failure::None);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    let first = set_wordpress_schedule(&fixture, WordPressSchedule::Daily)
        .await
        .unwrap()["first_run_minute"]
        .as_u64()
        .unwrap();
    let manifest = fixture.manifest().file();
    let on_disk = fixture
        .root
        .path()
        .join(manifest.strip_prefix("/").unwrap());
    let prior = fs::read(&on_disk).unwrap();
    let fs = fixture.ops.fs.clone();
    fixture.ops.fs.on_transaction_write(move |path, operation| {
        if path == manifest && operation == TransactionWrite::SyncFile {
            assert_eq!(
                fs.lock_configuration_for_read().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            let live: Value = serde_json::from_slice(&std::fs::read(&on_disk)?).unwrap();
            assert_eq!(live["wordpress"]["schedule"], "weekly");
            return Err(io::Error::other("injected error after schedule rename"));
        }
        Ok(())
    });
    let error = set_wordpress_schedule(&fixture, WordPressSchedule::Weekly)
        .await
        .unwrap_err();
    assert!(
        error
            .message
            .contains("injected error after schedule rename"),
        "{error:?}"
    );
    assert_eq!(fixture.manifest().encode().unwrap(), prior);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    schedule::tick_at(&fixture.ops, first).await.unwrap();
    assert_eq!(fixture.wp_calls().len(), 13);
}

#[tokio::test]
async fn wordpress_timer_rechecks_a_schedule_disabled_before_launch() {
    let fixture = Fixture::new(Failure::None);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    let first = set_wordpress_schedule(&fixture, WordPressSchedule::Daily)
        .await
        .unwrap()["first_run_minute"]
        .as_u64()
        .unwrap();
    let (started, wait_for_probe) = oneshot::channel();
    let (resume, finish_probe) = oneshot::channel();
    *fixture.runner.wordpress_probe_gate.lock().unwrap() = Some((started, finish_probe));
    let ops = fixture.ops.clone();
    let tick = tokio::spawn(async move { schedule::tick_at(&ops, first).await });
    tokio::time::timeout(Duration::from_secs(2), wait_for_probe)
        .await
        .unwrap()
        .unwrap();
    wordpress::set_target_schedule(
        &fixture.ops,
        AppInstallSchedule {
            site_id: wordpress_identity(),
            path: "/".into(),
            schedule: None,
        },
        Instant::now() + Duration::from_secs(5),
    )
    .await
    .unwrap();
    resume.send(()).unwrap();
    tick.await.unwrap().unwrap();
    assert_eq!(fixture.wp_calls().len(), 5);
}

async fn suspend_wordpress_account(ops: &Operations) -> Result<Value, ResponseError> {
    crate::account::dispatch(
        ops,
        crate::account::Action::Suspend,
        json!({"user": "alice"}).as_object().unwrap(),
        Instant::now() + Duration::from_secs(5),
    )
    .await
}

async fn manual_wordpress_update(ops: &Operations) -> Result<Value, ResponseError> {
    super::update_target(
        ops,
        AppInstallTarget {
            app: None,
            site_id: wordpress_identity(),
            path: "/".into(),
        },
        Instant::now() + Duration::from_secs(5),
    )
    .await
}

#[tokio::test]
async fn wordpress_rejects_unverified_packages_before_wp_cli_can_apply_them() {
    for failure in [
        Failure::CoreZipMismatch,
        Failure::PluginZipMismatch,
        Failure::ExtractedPluginMismatch,
        Failure::UntrustedPluginOffer,
    ] {
        let fixture = Fixture::new(failure);
        fixture
            .install_wordpress("/", &Default::default())
            .await
            .unwrap();
        assert!(manual_wordpress_update(&fixture.ops).await.is_err());
        let root = fixture.at(DOCROOT);
        assert_eq!(
            fs::read(root.join("wp-content/plugins").join(PLUGIN_FILE)).unwrap(),
            b"old plugin"
        );
        assert!(
            root.join("wp-content/plugins/litespeed-cache/removed.php")
                .is_file()
        );
        if matches!(failure, Failure::CoreZipMismatch) {
            assert_core_restored(&fixture);
        }
        if matches!(failure, Failure::UntrustedPluginOffer) {
            assert!(!fixture.runner.calls.lock().unwrap().iter().any(|call| {
                call.args
                    .iter()
                    .any(|arg| arg.to_string_lossy().contains("untrusted.example"))
            }));
        }
    }

    let fixture = Fixture::new(Failure::PluginZipMismatch);
    let environment = wordpress::InstallEnvironment {
        open_lite_speed: true,
        private_ip: None,
    };
    assert!(fixture.install_wordpress("/", &environment).await.is_err());
    assert!(fixture.wp_calls().iter().all(|argv| argv[0] != "plugin"));
    assert!(fixture.at(DOCROOT).join("index.html").exists());
}

#[tokio::test]
async fn wordpress_applies_verified_plugins_even_when_another_offer_is_rejected() {
    let fixture = Fixture::new(Failure::MixedPluginOffers);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    assert!(manual_wordpress_update(&fixture.ops).await.is_err());
    assert_core_published(&fixture);
    let root = fixture.at(DOCROOT).join("wp-content/plugins");
    assert_eq!(fs::read(root.join(PLUGIN_FILE)).unwrap(), b"new plugin");
    assert!(!root.join("litespeed-cache/removed.php").exists());
    assert!(!fixture.runner.calls.lock().unwrap().iter().any(|call| {
        call.args
            .iter()
            .any(|arg| arg.to_string_lossy().contains("untrusted.example"))
    }));
}

fn wordpress_record_path(root: &Path) -> PathBuf {
    root.join("var/lib/lpanel-agent/wordpress-updates/alice.json")
}

fn assert_core_restored(fixture: &Fixture) {
    let root = fixture.at(DOCROOT);
    assert_eq!(fs::read(root.join("index.php")).unwrap(), b"fixture");
    assert_eq!(
        fs::read(root.join(LONG_WORDPRESS_PATH)).unwrap(),
        b"long filename fixture"
    );
    assert!(!root.join("wp-includes/partial.php").exists());
    assert!(!root.join("wp-login.php").exists());
    assert!(!root.join(".maintenance").exists());
    assert_eq!(fs::read(root.join("wp-config.php")).unwrap(), b"fixture");
    assert_eq!(
        fs::read(root.join("wp-content/index.php")).unwrap(),
        b"bundled content"
    );
}

fn assert_wordpress_database_restored(fixture: &Fixture) {
    assert_eq!(
        fixture.runner.wordpress_database.lock().unwrap().as_slice(),
        b"56000\noriginal WordPress data"
    );
}

fn assert_core_published(fixture: &Fixture) {
    let root = fixture.at(DOCROOT);
    assert_eq!(fs::read(root.join("index.php")).unwrap(), b"new core");
    assert!(root.join("wp-login.php").is_file());
    assert_eq!(fs::read(root.join("wp-config.php")).unwrap(), b"fixture");
    assert_eq!(
        fs::read(root.join("wp-content/index.php")).unwrap(),
        b"bundled content"
    );
}

#[tokio::test]
async fn wordpress_timeout_restores_files_and_database() {
    let fixture = Fixture::new(Failure::DatabaseUpgradeTimeout);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    assert!(manual_wordpress_update(&fixture.ops).await.is_err());
    assert_core_restored(&fixture);
    assert_wordpress_database_restored(&fixture);
    assert!(
        wordpress::UpdateRecord::load(&fixture.ops.fs, "alice")
            .unwrap()
            .is_none()
    );
    assert!(fixture.wp_calls().last().unwrap()[1].contains("LPANEL_MIGRATION_VERIFIED"));
}

#[tokio::test]
async fn wordpress_retries_core_recovery_after_shutdown_cannot_be_verified() {
    let fixture = Fixture::new(Failure::CoreScopeUnsettled);
    fs::create_dir_all(fixture.at("etc/php")).unwrap();
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    assert!(manual_wordpress_update(&fixture.ops).await.is_err());
    assert!(fixture.at(DOCROOT).join("wp-login.php").is_file());
    assert!(
        wordpress::UpdateRecord::load(&fixture.ops.fs, "alice")
            .unwrap()
            .is_some()
    );
    assert!(suspend_wordpress_account(&fixture.ops).await.is_err());

    fixture
        .runner
        .refuse_scope_stop
        .store(false, Ordering::Relaxed);
    let restarted = Operations::new(
        fixture.ops.fs.clone(),
        fixture.runner.clone(),
        Default::default(),
    );
    wordpress::recover_interrupted(&restarted).await.unwrap();
    assert_core_restored(&fixture);
    assert_wordpress_database_restored(&fixture);
    assert!(
        wordpress::UpdateRecord::load(&fixture.ops.fs, "alice")
            .unwrap()
            .is_none()
    );
    assert!(suspend_wordpress_account(&fixture.ops).await.is_ok());
}

#[tokio::test]
async fn suspension_stops_manual_and_scheduled_wordpress_updates_before_proceeding() {
    for scheduled in [false, true] {
        let fixture = Fixture::new(Failure::None);
        fs::create_dir_all(fixture.at("etc/php")).unwrap();
        fixture
            .install_wordpress("/", &Default::default())
            .await
            .unwrap();
        let first = set_wordpress_schedule(&fixture, WordPressSchedule::Daily)
            .await
            .unwrap()["first_run_minute"]
            .as_u64()
            .unwrap();
        let (started, wait_for_update) = oneshot::channel();
        *fixture.runner.wordpress_update_started.lock().unwrap() = Some(started);
        let (stopping, wait_for_stop) = oneshot::channel();
        let (resume, finish_stop) = oneshot::channel();
        *fixture.runner.wordpress_stop_gate.lock().unwrap() = Some((stopping, finish_stop));
        let ops = fixture.ops.clone();
        let update = tokio::spawn(async move {
            if scheduled {
                schedule::tick_at(&ops, first).await.map(|()| Value::Null)
            } else {
                manual_wordpress_update(&ops).await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), wait_for_update)
            .await
            .unwrap()
            .unwrap();
        drop(
            schedule::lock_schedule_account(
                &fixture.ops,
                "alice",
                Some("unrelated.example"),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap(),
        );
        assert!(fixture.runner.cron_scope_active.load(Ordering::Relaxed));
        let upload = fixture.at(DOCROOT).join("wp-content/new-upload.txt");
        fs::write(&upload, b"new upload").unwrap();
        let ops = fixture.ops.clone();
        let suspension = tokio::spawn(async move { suspend_wordpress_account(&ops).await });
        tokio::time::timeout(Duration::from_secs(2), wait_for_stop)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            schedule::lock_account_for_launch(&fixture.ops.fs, "alice")
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(matches!(
            manual_wordpress_update(&fixture.ops)
                .await
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        ));
        assert!(
            !crate::account::ready_account(&fixture.ops.fs, "alice")
                .unwrap()
                .1
        );
        resume.send(()).unwrap();
        fixture.runner.wordpress_stopped.notify_one();
        suspension.await.unwrap().unwrap();
        assert_eq!(
            fs::read(fixture.at(DOCROOT).join("index.php")).unwrap(),
            b"new core"
        );
        assert_eq!(fs::read(upload).unwrap(), b"new upload");
        assert!(
            crate::account::ready_account(&fixture.ops.fs, "alice")
                .unwrap()
                .1
        );
        assert!(
            wordpress::UpdateRecord::load(&fixture.ops.fs, "alice")
                .unwrap()
                .unwrap()
                .needs_repair
        );
        assert_eq!(update.await.unwrap().is_ok(), scheduled);
        assert_eq!(
            fixture.wp_calls().len(),
            9,
            "later update steps must not run"
        );
        wordpress::recover_interrupted(&fixture.ops).await.unwrap();
        assert_core_restored(&fixture);
        assert_wordpress_database_restored(&fixture);
        assert!(
            wordpress::UpdateRecord::load(&fixture.ops.fs, "alice")
                .unwrap()
                .is_none()
        );
        assert_eq!(fixture.wp_calls().len(), 9);
        crate::account::dispatch(
            &fixture.ops,
            crate::account::Action::Unsuspend,
            json!({"user": "alice"}).as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!fixture.runner.cron_scope_active.load(Ordering::Relaxed));
        wordpress::recover_interrupted(&fixture.ops).await.unwrap();
        assert_core_restored(&fixture);
        assert_wordpress_database_restored(&fixture);
    }
}

#[tokio::test]
async fn wordpress_recovery_drift_allows_suspension_and_forced_deletion() {
    let fixture = Fixture::new(Failure::CoreScopeUnsettled);
    fs::create_dir_all(fixture.at("proc/self")).unwrap();
    fs::write(
        fixture.at("proc/self/mountinfo"),
        "1 0 8:1 / / rw - ext4 /dev/test rw\n",
    )
    .unwrap();
    fs::create_dir_all(fixture.at("etc/php")).unwrap();
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    assert!(manual_wordpress_update(&fixture.ops).await.is_err());

    let docroot = fixture.at(DOCROOT);
    fs::rename(docroot.join("wp-admin"), docroot.join("wp-admin-moved")).unwrap();
    fs::create_dir(docroot.join("wp-admin")).unwrap();
    fs::write(docroot.join("wp-admin/tenant.txt"), b"tenant data").unwrap();
    fixture
        .runner
        .refuse_scope_stop
        .store(false, Ordering::Relaxed);
    wordpress::recover_interrupted(&fixture.ops).await.unwrap();
    let fs = &fixture.ops.fs;
    assert!(
        wordpress::UpdateRecord::load(fs, "alice")
            .unwrap()
            .unwrap()
            .needs_repair
    );
    assert_eq!(
        fs::read(docroot.join("wp-admin/tenant.txt")).unwrap(),
        b"tenant data"
    );
    suspend_wordpress_account(&fixture.ops).await.unwrap();
    prepare_account_group_for_deletion(fs);

    crate::account::dispatch(
        &fixture.ops,
        crate::account::Action::Delete,
        json!({"user": "alice", "force": true}).as_object().unwrap(),
        Instant::now() + Duration::from_secs(5),
    )
    .await
    .unwrap();
    wordpress::recover_interrupted(&fixture.ops).await.unwrap();
    assert!(
        wordpress::UpdateRecord::load(fs, "alice")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn suspension_fails_closed_if_an_interrupted_wordpress_scope_cannot_stop() {
    let fixture = Fixture::new(Failure::None);
    fs::create_dir_all(fixture.at("etc/php")).unwrap();
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    let fs = &fixture.ops.fs;
    let app = fixture.manifest();
    let site = schedule::active_site(fs, &app).unwrap();
    let home = Workspace::create(fs, &database::new_operation_lock().unwrap(), site.owner).unwrap();
    wordpress::UpdateRecord::new(fs, &app, &site, &home, false, None)
        .unwrap()
        .store(fs, "alice")
        .unwrap();
    fixture
        .runner
        .cron_scope_active
        .store(true, Ordering::Relaxed);
    fixture
        .runner
        .refuse_scope_stop
        .store(true, Ordering::Relaxed);
    assert!(suspend_wordpress_account(&fixture.ops).await.is_err());
    assert!(!crate::account::ready_account(fs, "alice").unwrap().1);
    assert!(
        wordpress::UpdateRecord::load(fs, "alice")
            .unwrap()
            .is_some()
    );
    fixture
        .runner
        .refuse_scope_stop
        .store(false, Ordering::Relaxed);
    suspend_wordpress_account(&fixture.ops).await.unwrap();
    assert!(crate::account::ready_account(fs, "alice").unwrap().1);
    assert!(!fixture.runner.cron_scope_active.load(Ordering::Relaxed));
}

#[tokio::test]
async fn suspension_stops_an_active_quick_app_install_scope() {
    let fixture = Fixture::new(Failure::None);
    let (started, wait_for_start) = oneshot::channel();
    let (stopped, wait_for_stop) = oneshot::channel();
    *fixture.runner.install_scope_gate.lock().unwrap() = Some((started, wait_for_stop));
    let (stopping, wait_for_stop_request) = oneshot::channel();
    let (resume, finish_stop) = oneshot::channel();
    *fixture.runner.wordpress_stop_gate.lock().unwrap() = Some((stopping, finish_stop));

    let ops = fixture.ops.clone();
    let install = tokio::spawn(async move {
        let mut input = params();
        input.version = JOOMLA_VERSION.into();
        super::run(ops, input, Zeroizing::new(PASSWORD.to_owned()), |_, _| {}).await
    });
    tokio::time::timeout(Duration::from_secs(5), wait_for_start)
        .await
        .unwrap()
        .unwrap();
    let scope = Pending::load(&fixture.ops.fs, "alice")
        .unwrap()
        .unwrap()
        .scope
        .unwrap();

    let ops = fixture.ops.clone();
    let suspension = tokio::spawn(async move {
        crate::account::dispatch(
            &ops,
            crate::account::Action::Suspend,
            json!({"user": "alice"}).as_object().unwrap(),
            Instant::now() + INSTALL_TIMEOUT,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), wait_for_stop_request)
        .await
        .unwrap()
        .unwrap();
    let unit = Pending::unit(&scope);
    assert!(fixture.runner.calls.lock().unwrap().iter().any(|call| {
        call.program == "/usr/bin/systemctl" && call.args == ["stop", "--", &unit]
    }));
    resume.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.runner.cron_scope_active.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    stopped.send(()).unwrap();
    assert!(install.await.unwrap().is_err());
    suspension.await.unwrap().unwrap();
    assert!(
        crate::account::ready_account(&fixture.ops.fs, "alice")
            .unwrap()
            .1
    );
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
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
            SiteAttachments::aliases_only(&["alias.example.com".into()]),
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
    let slice = "Slice=lpanel-acct-alice.slice";
    fixture.install_laravel(true).await.unwrap();
    let unit = queue::unit("alice", "example.com");
    let contents = fs::read_to_string(fixture.at("etc/systemd/system").join(unit)).unwrap();
    for directive in [
        slice,
        "MemoryMax=192M",
        "CPUQuota=40%",
        "IOAccounting=yes",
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
async fn startup_migrates_a_legacy_queue_unit_without_restarting_current_units() {
    let fixture = Fixture::new(Failure::None);
    let (owner, _) = crate::account::ready_account(&fixture.ops.fs, "alice").unwrap();
    let slice = "Slice=lpanel-acct-alice.slice";
    fixture.install_laravel(true).await.unwrap();
    let unit = queue::unit("alice", "example.com");
    let path = fixture.at("etc/systemd/system").join(&unit);
    let current = fs::read_to_string(&path).unwrap();
    assert!(current.lines().any(|line| line == slice));
    let legacy = current
        .replace(slice, &format!("Slice=lpanel-{}.slice", owner.uid))
        .replace("IOAccounting=yes\n", "");
    fs::write(&path, legacy).unwrap();
    fixture.runner.calls.lock().unwrap().clear();

    queue::restore_workers(&fixture.ops).await;
    assert_eq!(fs::read_to_string(&path).unwrap(), current);
    {
        let calls = fixture.runner.calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .any(|cmd| cmd.program == "/usr/bin/systemd-analyze")
        );
        assert!(calls.iter().any(|cmd| cmd.args == ["stop", "--", &unit]));
        assert!(calls.iter().any(|cmd| cmd.args == ["start", "--", &unit]));
    }
    fixture.runner.calls.lock().unwrap().clear();
    queue::restore_workers(&fixture.ops).await;
    assert!(
        fixture
            .runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|cmd| { cmd.program == "/usr/bin/systemctl" && cmd.args[0] == "show" })
    );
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
        assert!(
            command
                .args
                .iter()
                .any(|arg| arg == "--slice=lpanel-acct-alice.slice")
        );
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

async fn queue_rebuild_fixture() -> Fixture {
    let fixture = Fixture::new(Failure::None);
    fixture.install_laravel(true).await.unwrap();
    let boot_id = fixture.at("proc/sys/kernel/random/boot_id");
    fs::create_dir_all(boot_id.parent().unwrap()).unwrap();
    fs::write(boot_id, "b66b4bd0-60ce-4faf-ad43-d364c421a621\n").unwrap();
    fs::write(
        fixture.at("etc/nginx/fastcgi.conf"),
        "# FastCGI parameters\n",
    )
    .unwrap();
    fs::write(
        fixture.at(&format!("proc/{}/maps", std::process::id())),
        "master address space",
    )
    .unwrap();
    fixture
}

#[tokio::test]
async fn rebuild_rpc_allows_a_healthy_worker_to_drain() {
    let fixture = queue_rebuild_fixture().await;
    fixture
        .ops
        .fs
        .remove_file(&templates::pool_path("alice", "8.3"))
        .unwrap();
    let unit_path = fixture
        .at("etc/systemd/system")
        .join(queue::unit("alice", "example.com"));
    let (stopping, started) = oneshot::channel();
    let (resume, drained) = oneshot::channel();
    *fixture.runner.queue_stop_gate.lock().unwrap() = Some((stopping, drained));
    let (client, server) = UnixStream::pair().unwrap();
    let server = tokio::spawn(crate::serve_connection_with_context(
        server,
        Arc::new(fixture.ops.clone()),
    ));
    let mut client = BufReader::new(client);
    let now = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC).unwrap();
    let cutoff = Duration::new(now.tv_sec() as u64, now.tv_nsec() as u32)
        + crate::config_txn::queue::LIFECYCLE_TIMEOUT;
    let request = json!({
        "id": "rebuild",
        "op": "system.rebuild",
        "params": {"dry_run": false, "accounts": [{"user": "alice", "suspended": false}],
                   "sites": [], "dispatch_deadline_ns": cutoff.as_nanos()}
    });
    client
        .get_mut()
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    let mut reply = String::new();
    tokio::select! {
        result = started => result.unwrap(),
        _ = client.read_line(&mut reply) => panic!("rebuild replied before drain: {reply}"),
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::time::resume();
    assert!(unit_path.is_file());
    assert!(fixture.at(VHOST).is_file());
    resume.send(()).unwrap();
    client.read_line(&mut reply).await.unwrap();
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply["id"], "rebuild");
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(!unit_path.exists());
    assert!(!fixture.at(VHOST).exists());
    assert!(fixture.runner.queue.lock().unwrap().active.is_empty());
    drop(client);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn rebuild_stops_the_queue_before_pruning_the_vhost() {
    let fixture = queue_rebuild_fixture().await;
    let retained = templates::render_vhost(
        &fixture.ops.fs,
        "alice",
        "retained.example.com",
        SiteAttachments::default(),
        false,
    )
    .unwrap();
    fixture
        .ops
        .fs
        .write_atomic(
            &retained.path,
            retained.contents.as_bytes(),
            0o644,
            site::agent_owner(),
        )
        .unwrap();
    let unit = queue::unit("alice", "example.com");
    let unit_path = fixture.at("etc/systemd/system").join(&unit);
    let rebuild = || async {
        crate::rebuild::dispatch_with_env(
            &fixture.ops,
            json!({"dry_run": false,
                "accounts": [{"user": "alice", "suspended": false}],
                "sites": [{"user": "alice", "domain": "retained.example.com", "aliases": [], "php": "8.3"}]})
                .as_object()
                .unwrap(),
            Instant::now() + INSTALL_TIMEOUT,
            system_domains,
        )
        .await
    };

    fixture.runner.queue.lock().unwrap().stop_fails = true;
    let error = rebuild().await.unwrap_err();
    assert!(error.message.contains(&unit), "{error:?}");
    assert!(unit_path.is_file());
    assert!(fixture.at(VHOST).is_file());

    fixture.runner.queue.lock().unwrap().stop_fails = false;
    rebuild().await.unwrap();
    assert!(!unit_path.exists());
    assert!(!fixture.at(VHOST).exists());
    assert!(fixture.ops.fs.path_exists(&retained.path).unwrap());
    assert!(fixture.runner.queue.lock().unwrap().active.is_empty());
    assert!(fixture.manifest().worker_enabled());

    let fs = &fixture.ops.fs;
    add_php_pool(fs, "alice", "8.2");
    fs.remove_file(&templates::pool_path("alice", "8.2"))
        .unwrap();
    let change_php = async |php| {
        site::dispatch(
            &fixture.ops,
            site::Action::SetPhp,
            json!({"user": "alice", "domain": "retained.example.com", "php": php})
                .as_object()
                .unwrap(),
            Instant::now() + INSTALL_TIMEOUT,
        )
        .await
        .unwrap();
        assert_eq!(site::active_app_php_version(fs, "alice").unwrap(), php);
        assert!(!unit_path.exists());
        assert!(fixture.runner.queue.lock().unwrap().active.is_empty());
    };
    change_php("8.2").await;

    // A managed vhost using the pruned domain can now belong to another account.
    add_hosted_site(fs, "bobby", "bobby.example", 24001);
    let reassigned = templates::render_vhost(
        fs,
        "bobby",
        "example.com",
        SiteAttachments::default(),
        false,
    )
    .unwrap();
    fs.write_atomic(
        &reassigned.path,
        reassigned.contents.as_bytes(),
        0o644,
        site::agent_owner(),
    )
    .unwrap();
    change_php("8.3").await;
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
    let bobby = if geteuid().is_root() {
        add_hosted_site(fs, "bobby", "other.example", 23002);
        scheduled_root(fs, "bobby", "other.example", 0)
    } else {
        // Seed the unrelated manifest without creating two logins with the same UID and GID.
        Installed {
            user: "bobby".into(),
            domain: "other.example".into(),
            ..scheduled_root(fs, "alice", "example.com", 0)
        }
    };
    write_manifest(fs, &bobby);
    prepare_account_group_for_deletion(fs);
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
        database::AppDatabaseAction::Create {
            password: PASSWORD,
            limit: validate::DEFAULT_DB_USER_CONNECTIONS,
        },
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
        laravel_update: None,
        site_copy_databases: None,
        wordpress_maintenance_php: None,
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
        database::AppDatabaseAction::Create {
            password: &password,
            limit: validate::DEFAULT_DB_USER_CONNECTIONS,
        },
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
    let late = PathBuf::from(format!("/proc/self/fd/{}/late.txt", old.as_raw_fd()));
    std::fs::write(&late, b"tenant data").unwrap();
    own_like(&late, &fixture.at(DOCROOT)).unwrap();

    let pending = Pending {
        id: id.clone(),
        site,
        path: "/".into(),
        base: None,
        project: None,
        database: None,
        update_database: None,
        publication: None,
        laravel_update: None,
        site_copy_databases: None,
        wordpress_maintenance_php: None,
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
        std::fs::metadata(&retained).unwrap().ino(),
        old.metadata().unwrap().ino()
    );
    assert!(!staging.join(&id).exists());
    assert_eq!(
        std::fs::read(fixture.at(DOCROOT).join("app.php")).unwrap(),
        b"installed"
    );

    let file = File::open(retained.join("late.txt")).unwrap();
    let link = retained.join("live-link");
    symlink(fixture.at(DOCROOT), &link).unwrap();
    // Both the directory and the link may use blocks on the backing filesystem.
    let expected = (file.metadata().unwrap().blocks()
        + old.metadata().unwrap().blocks()
        + fs::symlink_metadata(&link).unwrap().blocks())
        * 512;
    let deadline = Instant::now() + Duration::from_secs(5);
    let params = json!({"user": "alice"});
    let listed = super::retained(&fixture.ops, params.as_object().unwrap(), deadline, false)
        .await
        .unwrap();
    assert_eq!(listed, json!([{"id": id, "size_bytes": expected}]));
    let delete = json!({"user": "alice", "id": id});
    super::retained(&fixture.ops, delete.as_object().unwrap(), deadline, true)
        .await
        .unwrap();
    assert_eq!(file.metadata().unwrap().nlink(), 0);
    drop(file);
    assert!(!retained.exists());
    assert!(fixture.at(DOCROOT).join("app.php").exists());
    assert_eq!(
        super::retained(&fixture.ops, params.as_object().unwrap(), deadline, false)
            .await
            .unwrap(),
        json!([])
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
        laravel_update: None,
        site_copy_databases: None,
        wordpress_maintenance_php: None,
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
        laravel_update: None,
        site_copy_databases: None,
        wordpress_maintenance_php: None,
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
        templates::render_vhost(
            fs,
            "alice",
            "other.example",
            SiteAttachments::default(),
            false,
        )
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

#[tokio::test]
async fn installed_app_inventory_reads_live_versions_and_ignores_symlinked_metadata() {
    let fixture = Fixture::new(Failure::None);
    install_joomla(&fixture, "/cms").await.unwrap();
    let fs = &fixture.ops.fs;
    let target = json!({"site_id": {"user": "alice", "domain": "example.com"}});
    let manifest = fixture
        .at(DOCROOT)
        .join("cms/administrator/manifests/files/joomla.xml");
    std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    let owner = site::active_app_site(fs, "alice", "example.com")
        .unwrap()
        .0
        .owner;
    std::fs::write(
        &manifest,
        b"<extension><version>5.4.11</version></extension>",
    )
    .unwrap();
    if geteuid().is_root() {
        chown(&manifest, Some(owner.uid), Some(owner.gid)).unwrap();
    }
    let read = || {
        super::list(
            &fixture.ops,
            target.as_object().unwrap(),
            Instant::now() + INSTALL_TIMEOUT,
            system_domains,
        )
    };
    assert_eq!(
        read().await.unwrap(),
        json!([{"app": "joomla", "path": "/cms", "version": "5.4.11"}])
    );

    std::fs::rename(&manifest, manifest.with_extension("old")).unwrap();
    symlink(manifest.with_extension("old"), &manifest).unwrap();
    assert_eq!(
        read().await.unwrap(),
        json!([{"app": "joomla", "path": "/cms", "version": null}])
    );

    assert!(matches!(
        launch_app(&fixture, "/cms").await.unwrap_err().code,
        ErrorCode::Conflict
    ));
    enable_app_tls(&fixture);
    assert_eq!(
        launch_app(&fixture, "/cms").await.unwrap(),
        json!({"app": "joomla", "https": true})
    );
}

async fn launch_app(fixture: &Fixture, path: &str) -> Result<Value, ResponseError> {
    let target = state::read(
        &fixture.ops.fs,
        &state::install_file("alice", "example.com", path),
    )
    .unwrap();
    let mut params = json!({"site_id": {"user": "alice", "domain": "example.com"}});
    if let Some(app) = target.filter(|app| app.wordpress.is_some()) {
        params["installation_id"] = json!(app.id);
    } else {
        params["path"] = json!(path);
    }
    super::login(
        &fixture.ops,
        params.as_object().unwrap(),
        Instant::now() + INSTALL_TIMEOUT,
        system_domains,
    )
    .await
}

fn enable_app_tls(fixture: &Fixture) {
    let cert = certificate_dir("example.com");
    fs::create_dir_all(fixture.at("etc/lpanel/ssl/example.com")).unwrap();
    for (file, mode) in [("fullchain.pem", 0o644), ("privkey.pem", 0o600)] {
        fixture
            .ops
            .fs
            .write_atomic(cert.join(file), b"fixture", mode, site::agent_owner())
            .unwrap();
    }
}

fn laravel_project(fixture: &Fixture) -> PathBuf {
    let app = state::root_install(&fixture.ops.fs, "alice", "example.com")
        .unwrap()
        .unwrap();
    fixture
        .at(SITE)
        .join(app_root(app.project.as_deref(), None))
}

#[tokio::test]
async fn laravel_login_requires_https_and_falls_back_without_a_login_route() {
    let fixture = Fixture::new(Failure::None);
    fixture.install_laravel(false).await.unwrap();
    assert!(matches!(
        launch_app(&fixture, "/").await.unwrap_err().code,
        ErrorCode::Conflict
    ));
    assert!(!fixture.runner.calls.lock().unwrap().iter().any(|call| {
        call.args
            .iter()
            .any(|arg| arg == "https://example.com/login")
    }));
    enable_app_tls(&fixture);
    assert_eq!(
        launch_app(&fixture, "/").await.unwrap(),
        json!({"app": "laravel", "https": true, "login_path": "/"})
    );
    let project = laravel_project(&fixture);
    fs::create_dir(project.join("routes")).unwrap();
    fs::write(project.join("routes/has-login"), b"GET /login").unwrap();
    assert_eq!(
        launch_app(&fixture, "/").await.unwrap(),
        json!({
            "app": "laravel", "https": true, "login_path": "/login"
        })
    );
}

#[tokio::test]
async fn laravel_update_publishes_dependencies_and_preserves_existing_application_files() {
    for failure in [
        Failure::None,
        Failure::LaravelUpdate,
        Failure::LaravelStagedBoot,
        Failure::LaravelLiveBoot,
    ] {
        let fixture = Fixture::new(failure);
        fixture.install_laravel(false).await.unwrap();
        let project = laravel_project(&fixture);
        let env = fs::read(project.join(".env")).unwrap();
        fs::create_dir_all(project.join("storage")).unwrap();
        let upload = File::create(project.join("storage/large-upload")).unwrap();
        upload.set_len(300_000_000).unwrap();
        let result = super::update_target(
            &fixture.ops,
            laravel_target(),
            Instant::now() + INSTALL_TIMEOUT,
        )
        .await;
        let version = if matches!(failure, Failure::None) {
            assert_eq!(
                result.unwrap(),
                json!({
                    "app": "laravel", "path": "/", "updated": true, "version": "12.0.2"
                })
            );
            "12.0.2"
        } else {
            let error = result.unwrap_err();
            assert!(matches!(error.code, ErrorCode::CommandFailed));
            if matches!(
                failure,
                Failure::LaravelStagedBoot | Failure::LaravelLiveBoot
            ) {
                assert!(error.message.contains("boot"));
            }
            "12.0.1"
        };
        assert_eq!(laravel_project(&fixture), project);
        assert_eq!(
            fs::read(project.join("composer.lock")).unwrap(),
            format!("lock-{version}").as_bytes()
        );
        let (site, _) = site::active_app_site(&fixture.ops.fs, "alice", "example.com").unwrap();
        assert_eq!(
            inventory::laravel_version(&File::open(&project).unwrap(), site.owner).as_deref(),
            Some(version)
        );
        assert_eq!(
            fs::read(project.join("public/index.php")).unwrap(),
            b"laravel"
        );
        assert_eq!(fs::read(project.join(".env")).unwrap(), env);
        assert_eq!(upload.metadata().unwrap().len(), 300_000_000);
        assert!(!project.join("storage/framework/down").exists());
        assert_laravel_manifests(&project, version == "12.0.2");
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    }
}

fn laravel_target() -> AppInstallTarget {
    AppInstallTarget {
        site_id: wordpress_identity(),
        path: "/".into(),
        app: Some(AppUpdateRecipe::Laravel),
    }
}

fn assert_laravel_manifests(project: &Path, updated: bool) {
    let expected: &[u8] = if updated {
        b"regenerated manifests"
    } else {
        b"old manifests"
    };
    for name in ["packages.php", "services.php"] {
        assert_eq!(
            fs::read(project.join("bootstrap/cache").join(name)).unwrap(),
            expected
        );
    }
}

#[tokio::test]
async fn laravel_update_drains_queue_before_staging_and_checks_restart_before_commit() {
    for failure in [
        Failure::None,
        Failure::LaravelLiveBoot,
        Failure::LaravelQueueRestart,
    ] {
        let fixture = Fixture::new(failure);
        fixture.install_laravel(true).await.unwrap();
        let project = laravel_project(&fixture);
        let unit = queue::unit("alice", "example.com");
        let (stopping, wait_for_stop) = oneshot::channel();
        let (resume, wait_for_resume) = oneshot::channel();
        *fixture.runner.queue_stop_gate.lock().unwrap() = Some((stopping, wait_for_resume));
        let while_draining = async {
            tokio::time::timeout(Duration::from_secs(5), wait_for_stop)
                .await
                .unwrap()
                .unwrap();
            assert!(
                fixture
                    .runner
                    .queue
                    .lock()
                    .unwrap()
                    .active
                    .contains_key(&unit)
            );
            assert_eq!(
                fs::read(project.join("composer.lock")).unwrap(),
                b"lock-12.0.1"
            );
            assert_laravel_manifests(&project, false);
            assert!(project.join("storage/framework/down").is_file());
            assert!(fixture.ops.fs.lock_configuration().is_ok());
            assert!(
                !fixture
                    .runner
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|cmd| cmd.args.iter().any(|arg| arg == "--update"))
            );
            let record = Pending::load(&fixture.ops.fs, "alice").unwrap().unwrap();
            assert!(!record.committed);
            assert!(record.laravel_update.unwrap().restart_queue);
            resume.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(
            super::update_target(
                &fixture.ops,
                laravel_target(),
                Instant::now() + INSTALL_TIMEOUT,
            ),
            while_draining
        );
        let updated = matches!(failure, Failure::None);
        assert_eq!(result.is_ok(), updated);
        assert_laravel_manifests(&project, updated);
        let jobs = fixture.runner.queue.lock().unwrap();
        assert_eq!(
            jobs.launches,
            if matches!(failure, Failure::LaravelQueueRestart) {
                3
            } else {
                2
            }
        );
        assert!(jobs.active.contains_key(&unit));
        assert!(!project.join("storage/framework/down").exists());
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn laravel_update_refuses_publication_if_the_queue_does_not_stop() {
    let fixture = Fixture::new(Failure::None);
    fixture.install_laravel(true).await.unwrap();
    let project = laravel_project(&fixture);
    fixture.runner.queue.lock().unwrap().stop_fails = true;
    let error = super::update_target(
        &fixture.ops,
        laravel_target(),
        Instant::now() + INSTALL_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert!(error.message.contains("lpanel-queue-"));
    assert_eq!(
        fs::read(project.join("composer.lock")).unwrap(),
        b"lock-12.0.1"
    );
    assert_laravel_manifests(&project, false);
    assert_eq!(fixture.runner.queue.lock().unwrap().launches, 1);
    assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn laravel_update_rolls_back_commit_write_errors_after_restarting_the_queue() {
    for renamed in [false, true] {
        let fixture = Fixture::new(Failure::None);
        fixture.install_laravel(true).await.unwrap();
        let project = laravel_project(&fixture);
        let runner = fixture.runner.clone();
        let live = project.clone();
        let result = laravel::update_target_with_commit(
            &fixture.ops,
            laravel_target(),
            Instant::now() + INSTALL_TIMEOUT,
            move |record, fs| {
                assert!(record.committed);
                assert!(schedule::lock_site_job(fs, "alice", "example.com").is_err());
                assert_eq!(runner.queue.lock().unwrap().active.len(), 1);
                assert!(live.join("storage/framework/down").is_file());
                assert_eq!(
                    std::fs::read(live.join("composer.lock")).unwrap(),
                    b"lock-12.0.2"
                );
                assert_laravel_manifests(&live, true);
                if renamed {
                    record.store(fs).unwrap();
                }
                Err(fs_error(io::Error::other("commit write failed")))
            },
        )
        .await;
        assert!(result.unwrap_err().message.contains("commit write failed"));
        assert_eq!(
            fs::read(project.join("composer.lock")).unwrap(),
            b"lock-12.0.1"
        );
        assert_laravel_manifests(&project, false);
        assert!(!project.join("storage/framework/down").exists());
        assert_eq!(fixture.runner.queue.lock().unwrap().launches, 3);
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn laravel_update_recovery_restores_an_interrupted_dependency_exchange() {
    let fixture = Fixture::new(Failure::None);
    fixture.install_laravel(true).await.unwrap();
    let fs = &fixture.ops.fs;
    let app = state::root_install(fs, "alice", "example.com")
        .unwrap()
        .unwrap();
    let site = schedule::active_site(fs, &app).unwrap();
    let project = laravel_project(&fixture);
    let live = File::open(&project).unwrap();
    let id = database::new_operation_lock().unwrap();
    let workspace = Workspace::create(fs, &id, site.owner).unwrap();
    let payload = workspace.path("payload").unwrap();
    write_laravel_version(&payload, "12.0.2").unwrap();
    fs::write(payload.join("composer.lock"), b"lock-12.0.2").unwrap();
    fs::create_dir_all(payload.join("bootstrap/cache")).unwrap();
    for name in ["packages.php", "services.php"] {
        fs::write(
            payload.join("bootstrap/cache").join(name),
            b"regenerated manifests",
        )
        .unwrap();
    }
    let staged_cache = File::open(payload.join("bootstrap/cache")).unwrap();
    let live_cache = File::open(project.join("bootstrap/cache")).unwrap();
    // A missing previous file must be removed on rollback.
    fs::remove_file(project.join("bootstrap/cache/services.php")).unwrap();
    let staged = workspace.payload().unwrap();
    let files = ConfigTxn::prepare_app_tree(
        &staged,
        &live,
        vec!["vendor".into(), "composer.lock".into()],
        false,
    )
    .unwrap();
    Pending {
        id,
        site: site.clone(),
        path: "/".into(),
        base: None,
        project: None,
        database: None,
        update_database: None,
        publication: None,
        laravel_update: Some(laravel::Publication {
            project: app.project.unwrap(),
            site: app.site,
            files: Some(files),
            maintenance_php: None,
            manifests: Some(
                ConfigTxn::prepare_app_tree(
                    &staged_cache,
                    &live_cache,
                    vec!["packages.php".into(), "services.php".into()],
                    false,
                )
                .unwrap(),
            ),
            restart_queue: true,
        }),
        site_copy_databases: None,
        wordpress_maintenance_php: None,
        scope: None,
        committed: false,
        transactional: true,
    }
    .store(fs)
    .unwrap();
    fixture.runner.queue.lock().unwrap().active.clear();
    crate::fs_root::appinstall::move_update_entry(
        &staged,
        &live,
        std::ffi::OsStr::new("vendor"),
        true,
    )
    .unwrap();
    for (name, exchange) in [("packages.php", true), ("services.php", false)] {
        crate::fs_root::appinstall::move_update_entry(
            &staged_cache,
            &live_cache,
            std::ffi::OsStr::new(name),
            exchange,
        )
        .unwrap();
    }
    assert_eq!(
        inventory::laravel_version(&live, site.owner).as_deref(),
        Some("12.0.2")
    );

    assert!(Pending::laravel_update_pending(fs, "alice", "example.com").unwrap());
    assert!(fixture.runner.queue.lock().unwrap().active.is_empty());
    pending::recover_all(&fixture.ops).await.unwrap();
    assert_eq!(
        inventory::laravel_version(&live, site.owner).as_deref(),
        Some("12.0.1")
    );
    assert_eq!(
        fs::read(project.join("composer.lock")).unwrap(),
        b"lock-12.0.1"
    );
    assert_eq!(
        fs::read(project.join("bootstrap/cache/packages.php")).unwrap(),
        b"old manifests"
    );
    assert!(!project.join("bootstrap/cache/services.php").exists());
    assert_eq!(fixture.runner.queue.lock().unwrap().launches, 2);
    assert!(Pending::load(fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn wordpress_login_lint_failure_revokes_grant_and_removes_published_plugin() {
    let fixture = Fixture::new(Failure::WordPressLoginLint);
    fixture
        .install_wordpress("/blog", &wordpress::InstallEnvironment::default())
        .await
        .unwrap();
    add_php_pool(&fixture.ops.fs, "alice", "8.3");
    enable_app_tls(&fixture);
    // An earlier login may already have installed the managed plugin.
    let directory = fixture.at(DOCROOT).join("blog/wp-content/mu-plugins");
    fs::create_dir_all(&directory).unwrap();
    let plugin = directory.join("lpanel-admin-login.php");
    fs::write(&plugin, include_bytes!("../../recipes/wordpress-login.php")).unwrap();
    own_like(&plugin, &fixture.at(DOCROOT).join("blog")).unwrap();
    let failure = launch_app(&fixture, "/blog").await.unwrap_err();
    assert!(matches!(failure.code, ErrorCode::CommandFailed));
    assert!(
        failure
            .message
            .contains("validate the WordPress login plugin")
    );
    let commands = fixture.runner.calls.lock().unwrap();
    let issued = commands
        .iter()
        .position(|command| {
            command
                .stdin_bytes()
                .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
                .is_some_and(|value| value["digest"].is_string() && value["revoke"].is_null())
        })
        .unwrap();
    let linted = commands
        .iter()
        .position(|command| command.args.last().is_some_and(|arg| arg == "-l"))
        .unwrap();
    let revoked = commands
        .iter()
        .position(|command| {
            command
                .stdin_bytes()
                .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
                .is_some_and(|value| value["revoke"] == true)
        })
        .unwrap();
    assert!(issued < linted && linted < revoked);
    assert!(!plugin.exists());
}

#[tokio::test]
async fn wordpress_login_does_not_publish_after_grant_failure() {
    let fixture = Fixture::new(Failure::WordPressLoginGrant);
    fixture
        .install_wordpress("/blog", &wordpress::InstallEnvironment::default())
        .await
        .unwrap();
    add_php_pool(&fixture.ops.fs, "alice", "8.3");
    enable_app_tls(&fixture);
    assert!(matches!(
        launch_app(&fixture, "/blog").await.unwrap_err().code,
        ErrorCode::CommandFailed
    ));
    let directory = fixture.at(DOCROOT).join("blog/wp-content/mu-plugins");
    assert!(directory.is_dir());
    assert!(!directory.join("lpanel-admin-login.php").exists());
    assert!(fixture.runner.calls.lock().unwrap().iter().any(|command| {
        command
            .stdin_bytes()
            .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
            .is_some_and(|value| value["revoke"] == true)
    }));
}

#[tokio::test]
async fn wordpress_login_issues_unique_https_grants_using_only_the_digest_in_its_scope() {
    let fixture = Fixture::new(Failure::None);
    fixture
        .install_wordpress("/blog", &wordpress::InstallEnvironment::default())
        .await
        .unwrap();
    add_php_pool(&fixture.ops.fs, "alice", "8.3");
    let launch = || launch_app(&fixture, "/blog");
    assert!(matches!(
        launch().await.unwrap_err().code,
        ErrorCode::Conflict
    ));
    enable_app_tls(&fixture);

    let issued = launch().await.unwrap();
    let reissued = launch().await.unwrap();
    assert_eq!(issued["app"], "wordpress");
    assert_eq!(issued["https"], true);
    assert_ne!(issued["token"], reissued["token"]);
    let plugin = fixture
        .at(DOCROOT)
        .join("blog/wp-content/mu-plugins/lpanel-admin-login.php");
    assert_eq!(
        fs::read(&plugin).unwrap(),
        include_bytes!("../../recipes/wordpress-login.php")
    );
    assert_eq!(fs::metadata(&plugin).unwrap().mode() & 0o777, 0o644);
    let token = issued["token"].as_str().unwrap();
    let expected = HEXLOWER.encode(digest(&SHA256, token.as_bytes()).as_ref());
    let calls = fixture.runner.calls.lock().unwrap();
    let granted = calls
        .iter()
        .filter(|command| {
            command
                .args
                .iter()
                .any(|arg| arg.to_string_lossy().contains("LPANEL_LOGIN_ISSUED"))
        })
        .collect::<Vec<_>>();
    assert_eq!(granted.len(), 2);
    let payload: Value = serde_json::from_slice(granted[0].stdin_bytes().unwrap()).unwrap();
    assert_eq!(payload["digest"], expected);
    assert!(!String::from_utf8_lossy(granted[0].stdin_bytes().unwrap()).contains(token));
}

fn wordpress_request(installation_id: &str, change: Value) -> Map<String, Value> {
    json!({
        "site_id": {"user": "alice", "domain": "example.com"},
        "installation_id": installation_id,
        "change": change,
    })
    .as_object()
    .unwrap()
    .clone()
}

async fn detected_wordpress(fixture: &Fixture) -> Value {
    inventory::list(
        &fixture.ops,
        json!({"site_id": {"user": "alice", "domain": "example.com"}})
            .as_object()
            .unwrap(),
        Instant::now() + Duration::from_secs(30),
        system_domains,
    )
    .await
    .unwrap()
}

fn write_manual_wordpress(root: &Path, owner_dir: &Path) {
    for subdir in [
        "",
        "wp-includes",
        "wp-admin",
        "wp-content",
        "wp-content/plugins",
        "wp-content/themes",
    ] {
        let directory = root.join(subdir);
        fs::create_dir_all(&directory).unwrap();
        own_like(&directory, owner_dir).unwrap();
    }
    for (path, content) in [
        ("wp-includes/version.php", "<?php\n$wp_version = '7.0';\n"),
        ("wp-load.php", "<?php // fixture"),
    ] {
        let path = root.join(path);
        fs::write(&path, content).unwrap();
        own_like(&path, owner_dir).unwrap();
    }
}

fn stub_wp_cli(fixture: &Fixture) {
    let tools = fixture.at("opt/lpanel/tools");
    fs::create_dir_all(tools.join("wp-cli/2.12.0")).unwrap();
    fs::create_dir_all(tools.join("bin")).unwrap();
    fixture
        .ops
        .fs
        .write_atomic(
            "/opt/lpanel/tools/wp-cli/2.12.0/wp.phar",
            b"stub",
            0o755,
            site::agent_owner(),
        )
        .unwrap();
    std::os::unix::fs::symlink("2.12.0", tools.join("wp-cli/current")).unwrap();
    std::os::unix::fs::symlink("../wp-cli/current/wp.phar", tools.join("bin/wp")).unwrap();
}

#[tokio::test]
async fn wordpress_cache_enable_requires_live_verification_and_rolls_back_new_drop_ins() {
    for failure in [Failure::None, Failure::WordPressCacheSilentExit] {
        let fixture = Fixture::new(failure);
        let docroot = fixture.at(DOCROOT);
        write_manual_wordpress(&docroot, &docroot);
        stub_wp_cli(&fixture);
        let state = "/var/lib/lpanel-agent/hosted-runtime";
        fixture
            .ops
            .fs
            .durable_protected_directory(Path::new(state))
            .unwrap();
        fixture.ops.fs.write_atomic(
            format!("{state}/alice-redis.json"),
            br#"{"user":"alice","password":"fixture-redis-password","limits":{"memory_mb":128,"cpu_percent":100,"tasks_max":64}}"#,
            0o600,
            site::agent_owner(),
        ).unwrap();
        let apps = detected_wordpress(&fixture).await;
        let id = apps[0]["installation_id"].as_str().unwrap();
        let request = wordpress_request(id, json!({"action": "object_cache_enable"}));
        let target = json!({"site_id": request["site_id"], "installation_id": id});
        let deadline = Instant::now() + Duration::from_secs(30);
        let drop_in = docroot.join("wp-content/object-cache.php");
        let unavailable = fixture.at("redis-unreachable");
        if matches!(failure, Failure::None) {
            fs::write(&unavailable, b"").unwrap();
        }
        let enable =
            || wordpress::manager::manage(&fixture.ops, &request, deadline, system_domains);
        let error = enable().await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::CommandFailed), "{error:?}");
        assert!(!drop_in.exists());
        if matches!(failure, Failure::WordPressCacheSilentExit) {
            continue;
        }

        fs::remove_file(&unavailable).unwrap();
        enable().await.unwrap();
        let published = fs::read(&drop_in).unwrap();
        let inspect = || {
            wordpress::manager::inspect(
                &fixture.ops,
                target.as_object().unwrap(),
                deadline,
                system_domains,
            )
        };
        assert_eq!(inspect().await.unwrap()["object_cache"], "enabled");

        fs::write(&unavailable, b"").unwrap();
        assert_eq!(inspect().await.unwrap()["object_cache"], "needs_reconnect");
        assert!(enable().await.is_err());
        assert_eq!(fs::read(&drop_in).unwrap(), published);
    }
}

#[tokio::test]
async fn wordpress_manager_discovers_account_owned_installs_and_scopes_wp_cli() {
    let fixture = Fixture::new(Failure::None);
    let docroot = fixture.at(DOCROOT);
    write_manual_wordpress(&docroot, &docroot);
    write_manual_wordpress(&docroot.join("blog"), &docroot);
    let outside = fixture.at("outside");
    write_manual_wordpress(&outside, &docroot);
    std::os::unix::fs::symlink(outside, docroot.join("escaped")).unwrap();
    add_php_pool(&fixture.ops.fs, "alice", "8.3");
    let identity = json!({"site_id": {"user": "alice", "domain": "example.com"}});
    let manager = &fixture.ops;
    let deadline = Instant::now() + Duration::from_secs(30);
    let detected = detected_wordpress(&fixture).await;
    let apps = detected.as_array().unwrap();
    assert_eq!(apps.len(), 2);
    for (app, path) in apps.iter().zip(["/", "/blog"]) {
        assert_eq!(app["app"], "wordpress");
        assert_eq!(app["path"], path);
        assert_eq!(app["version"], "7.0");
        assert_eq!(app["discovered"], true);
    }
    let blog = apps[1]["installation_id"].as_str().unwrap();
    assert_ne!(apps[0]["installation_id"], blog);
    let discover = json!({"site_id": identity["site_id"], "installation_id": blog});
    let before = wordpress::manager::inspect(
        manager,
        discover.as_object().unwrap(),
        deadline,
        system_domains,
    )
    .await
    .unwrap();
    assert_eq!(before["ready"], false);

    stub_wp_cli(&fixture);
    let details = wordpress::manager::inspect(
        manager,
        discover.as_object().unwrap(),
        deadline,
        system_domains,
    )
    .await
    .unwrap();
    assert_eq!(details["ready"], true);
    assert_eq!(details["native_updates"], "on");
    assert_eq!(details["plugins"][0]["name"], "litespeed-cache");
    assert_eq!(details["plugins"][0]["auto_update"], "off");
    assert_eq!(details["themes"][0]["auto_update"], "on");

    for change in [
        json!({"action": "activate", "kind": "theme", "slug": "twentytwentyfive"}),
        json!({"action": "deactivate", "slug": "litespeed-cache"}),
    ] {
        wordpress::manager::manage(
            manager,
            &wordpress_request(blog, change),
            deadline,
            system_domains,
        )
        .await
        .unwrap();
    }

    for (id, slug, code) in [
        ("11".repeat(16), "litespeed-cache", ErrorCode::NotFound),
        (blog.to_owned(), "--all", ErrorCode::Validation),
        (
            blog.to_owned(),
            "https://example.net/archive.zip",
            ErrorCode::Validation,
        ),
    ] {
        let error = wordpress::manager::manage(
            manager,
            &wordpress_request(
                &id,
                json!({
                    "action": "activate", "kind": "plugin", "slug": slug,
                }),
            ),
            deadline,
            system_domains,
        )
        .await
        .unwrap_err();
        assert_eq!(
            std::mem::discriminant(&error.code),
            std::mem::discriminant(&code)
        );
    }
    let calls = fixture.runner.calls.lock().unwrap();
    let invocations: Vec<_> = calls
        .iter()
        .filter(|command| {
            command
                .args
                .iter()
                .any(|arg| arg == "/opt/lpanel/tools/bin/wp")
        })
        .collect();
    assert_eq!(invocations.len(), 5);
    let owner = fs::metadata(&docroot).unwrap();
    for command in &invocations {
        for expected in [
            format!("--reuid={}", owner.uid()),
            format!("--regid={}", owner.gid()),
            "--url=https://example.com/blog".into(),
            "/usr/bin/php8.3".into(),
        ] {
            assert!(
                command.args.iter().any(|arg| arg == expected.as_str()),
                "{command:?}"
            );
        }
    }
    assert!(invocations.iter().any(|command| {
        command
            .args
            .windows(3)
            .any(|args| args == ["theme", "activate", "twentytwentyfive"])
    }));
    assert!(
        invocations
            .iter()
            .all(|command| !command.args.iter().any(|arg| arg == "auto-updates"))
    );
    assert!(
        invocations
            .iter()
            .filter(|command| command.args.iter().any(|arg| arg == "list"))
            .all(|command| command.args.iter().any(|arg| arg == "--skip-update-check"))
    );
}

#[tokio::test]
async fn wordpress_manager_rejects_paths_stale_ids_and_invalid_auto_update_settings() {
    let fixture = Fixture::new(Failure::None);
    let root = fixture.at(DOCROOT);
    let blog = root.join("blog");
    write_manual_wordpress(&blog, &root);
    let apps = detected_wordpress(&fixture).await;
    let id = apps[0]["installation_id"].as_str().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let site = json!({"user": "alice", "domain": "example.com"});
    let path_request = json!({"site_id": site, "path": "/blog"});
    assert!(matches!(
        wordpress::manager::inspect(
            &fixture.ops,
            path_request.as_object().unwrap(),
            deadline,
            system_domains
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Validation
    ));
    assert!(matches!(
        login::login(
            &fixture.ops,
            path_request.as_object().unwrap(),
            deadline,
            system_domains
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    ));
    assert!(matches!(
        super::update_target(
            &fixture.ops,
            validate::AppInstallTarget {
                site_id: wordpress_identity(),
                path: "/blog".into(),
                app: None
            },
            deadline,
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    ));
    let mut path_manage = wordpress_request(id, json!({"action": "update_core"}));
    path_manage.insert("path".into(), json!("/blog"));
    assert!(matches!(
        wordpress::manager::manage(&fixture.ops, &path_manage, deadline, system_domains)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Validation
    ));
    for change in [
        json!({"action": "core_auto_updates", "mode": "nightly"}),
        json!({"action": "core_auto_updates", "mode": "off", "slug": "sample"}),
        json!({"action": "auto_updates", "kind": "plugin", "slug": "--all", "enabled": true}),
        json!({"action": "auto_updates", "kind": "theme", "slug": "sample", "enabled": "true"}),
    ] {
        assert!(matches!(
            wordpress::manager::manage(
                &fixture.ops,
                &wordpress_request(id, change),
                deadline,
                system_domains
            )
            .await
            .unwrap_err()
            .code,
            ErrorCode::Validation
        ));
    }
    fs::rename(&blog, root.join("old_blog")).unwrap();
    write_manual_wordpress(&blog, &root);
    assert!(matches!(
        wordpress::manager::manage(
            &fixture.ops,
            &wordpress_request(id, json!({"action": "update_core"})),
            deadline,
            system_domains,
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    ));
    assert!(fixture.wp_calls().is_empty());
}

#[tokio::test]
async fn wordpress_login_resolves_a_discovered_installation_id() {
    let fixture = Fixture::new(Failure::None);
    let docroot = fixture.at(DOCROOT);
    let blog = docroot.join("blog");
    write_manual_wordpress(&blog, &docroot);
    add_php_pool(&fixture.ops.fs, "alice", "8.3");
    enable_app_tls(&fixture);
    let apps = detected_wordpress(&fixture).await;
    let request = json!({
        "site_id": {"user": "alice", "domain": "example.com"},
        "installation_id": apps[0]["installation_id"],
    });
    let grant = login::login(
        &fixture.ops,
        request.as_object().unwrap(),
        Instant::now() + Duration::from_secs(30),
        system_domains,
    )
    .await
    .unwrap();
    assert_eq!(grant["app"], "wordpress");
    assert_eq!(grant["path"], "/blog");
    assert!(database::valid_operation_lock(
        grant["token"].as_str().unwrap()
    ));
}

#[tokio::test]
async fn wordpress_manager_theme_publication_requires_the_archive_checksum() {
    for failure in [
        Failure::None,
        Failure::WordPressThemeChecksum,
        Failure::WordPressThemeHealth,
        Failure::WordPressThemeRequiresPhp,
        Failure::WordPressThemeRequiresCore,
    ] {
        let fixture = Fixture::new(failure);
        let docroot = fixture.at(DOCROOT);
        write_manual_wordpress(&docroot, &docroot);
        add_php_pool(&fixture.ops.fs, "alice", "8.3");
        fs::write(
            fixture.at(&format!("proc/{}/maps", std::process::id())),
            "address space",
        )
        .unwrap();
        let themes = docroot.join("wp-content/themes");
        fs::create_dir(themes.join("twentytwentyfive")).unwrap();
        fs::write(themes.join(THEME_FILE), b"old theme").unwrap();
        let apps = detected_wordpress(&fixture).await;
        let result = wordpress::manager::manage(
            &fixture.ops,
            &wordpress_request(
                apps[0]["installation_id"].as_str().unwrap(),
                json!({"action": "update", "kind": "theme", "slug": "twentytwentyfive"}),
            ),
            Instant::now() + Duration::from_secs(30),
            system_domains,
        )
        .await;
        if !matches!(failure, Failure::None) {
            let error = result.unwrap_err();
            match failure {
                Failure::WordPressThemeHealth => {
                    assert!(error.message.contains("local health check"))
                }
                Failure::WordPressThemeRequiresPhp => {
                    assert!(error.message.contains("requires PHP 9.4"))
                }
                Failure::WordPressThemeRequiresCore => {
                    assert!(error.message.contains("requires WordPress 8.2"))
                }
                _ => (),
            }
            assert_eq!(fs::read(themes.join(THEME_FILE)).unwrap(), b"old theme");
        } else {
            result.unwrap();
            assert_eq!(
                fs::read(themes.join(THEME_FILE)).unwrap(),
                b"verified theme"
            );
        }
        assert!(!wordpress_record_path(fixture.root.path()).exists());
    }
}

#[tokio::test]
async fn wordpress_manager_recovers_a_manual_core_update_without_an_install_manifest() {
    let fixture = Fixture::new(Failure::DatabaseUpgradeTimeout);
    let docroot = fixture.at(DOCROOT);
    write_manual_wordpress(&docroot, &docroot);
    add_php_pool(&fixture.ops.fs, "alice", "8.3");
    fs::write(
        fixture.at(&format!("proc/{}/maps", std::process::id())),
        "address space",
    )
    .unwrap();
    for (name, content) in [
        ("index.php", "fixture"),
        ("wp-config.php", "fixture"),
        ("wp-content/index.php", "bundled content"),
    ] {
        let file = docroot.join(name);
        fs::write(&file, content).unwrap();
        own_like(&file, &docroot).unwrap();
    }
    let apps = detected_wordpress(&fixture).await;
    let result = wordpress::manager::manage(
        &fixture.ops,
        &wordpress_request(
            apps[0]["installation_id"].as_str().unwrap(),
            json!({"action": "update_core"}),
        ),
        Instant::now() + Duration::from_secs(30),
        system_domains,
    )
    .await;
    assert!(result.is_err());
    assert_eq!(fs::read(docroot.join("index.php")).unwrap(), b"fixture");
    assert!(!docroot.join(".maintenance").exists());
    assert!(!docroot.join("wp-login.php").exists());
    assert_wordpress_database_restored(&fixture);
    assert!(!wordpress_record_path(fixture.root.path()).exists());
    assert!(
        state::read(
            &fixture.ops.fs,
            &state::install_file("alice", "example.com", "/")
        )
        .unwrap()
        .is_none()
    );
    assert!(fixture.wp_calls().last().unwrap()[1].contains("LPANEL_MIGRATION_VERIFIED"));
}

#[tokio::test]
async fn wordpress_rolls_back_when_migration_cannot_be_verified() {
    let fixture = Fixture::new(Failure::WordPressDatabaseVersionMismatch);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    assert!(manual_wordpress_update(&fixture.ops).await.is_err());
    assert_core_restored(&fixture);
    assert_wordpress_database_restored(&fixture);
    assert!(!wordpress_record_path(fixture.root.path()).exists());
    assert_eq!(
        fixture
            .wp_calls()
            .iter()
            .filter(|call| call[1].contains("LPANEL_MIGRATION_VERIFIED"))
            .count(),
        1
    );
    assert!(fixture.wp_calls().iter().all(|call| call[0] != "plugin"));
}

#[tokio::test]
async fn wordpress_refuses_a_changed_core_entry_before_exchange_or_migration() {
    let fixture = Fixture::new(Failure::WordPressFileExchange);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    let root = fixture.at(DOCROOT);
    assert!(manual_wordpress_update(&fixture.ops).await.is_err());
    assert_eq!(fs::read(root.join("index.php")).unwrap(), b"fixture");
    assert_eq!(fs::read(root.join("wp-login.php")).unwrap(), b"fixture");
    assert_wordpress_database_restored(&fixture);
    assert!(!wordpress_record_path(fixture.root.path()).exists());

    fs::remove_file(root.join("wp-login.php")).unwrap();
    wordpress::recover_interrupted(&fixture.ops).await.unwrap();
    assert_core_restored(&fixture);
    assert_wordpress_database_restored(&fixture);
    assert!(!wordpress_record_path(fixture.root.path()).exists());
    assert!(
        fixture
            .wp_calls()
            .iter()
            .all(|call| !call[1].contains("LPANEL_MIGRATION_VERIFIED"))
    );
}

#[tokio::test]
async fn wordpress_uses_recovery_to_retry_a_failed_database_restore() {
    let fixture = Fixture::new(Failure::WordPressDatabaseVersionMismatch);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    fixture
        .runner
        .restore_blocked
        .store(true, Ordering::Relaxed);
    assert!(manual_wordpress_update(&fixture.ops).await.is_err());
    assert!(wordpress_record_path(fixture.root.path()).exists());
    assert_eq!(
        fs::read(fixture.at(DOCROOT).join("index.php")).unwrap(),
        b"fixture"
    );
    assert!(fixture.at(DOCROOT).join(".maintenance").exists());
    fixture
        .runner
        .restore_blocked
        .store(false, Ordering::Relaxed);
    wordpress::recover_interrupted(&fixture.ops).await.unwrap();
    assert_core_restored(&fixture);
    assert_wordpress_database_restored(&fixture);
    assert!(!wordpress_record_path(fixture.root.path()).exists());
}

#[tokio::test]
async fn wordpress_rejects_multisite_before_exchanging_core_files() {
    let fixture = Fixture::new(Failure::WordPressMultisite);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    let error = manual_wordpress_update(&fixture.ops).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains("Multisite"));
    assert_core_restored(&fixture);
    assert_wordpress_database_restored(&fixture);
    assert!(!wordpress_record_path(fixture.root.path()).exists());
    assert!(
        fixture
            .wp_calls()
            .iter()
            .all(|call| !call[1].contains("LPANEL_MIGRATION_VERIFIED"))
    );
}

#[tokio::test]
async fn wordpress_manager_rejects_a_directory_swap_after_id_resolution() {
    let fixture = Fixture::new(Failure::None);
    let root = fixture.at(DOCROOT);
    let blog = root.join("blog");
    write_manual_wordpress(&blog, &root);
    let apps = detected_wordpress(&fixture).await;
    let id = apps[0]["installation_id"].as_str().unwrap();
    let mut request = wordpress_request(
        id,
        json!({"action": "activate", "kind": "plugin", "slug": "sample"}),
    );
    request.insert("operation_id".into(), json!(42));
    let status = json!({"site_id": request["site_id"], "operation_id": 42});
    let (at_scope_probe, started) = oneshot::channel();
    let (resume, after_swap) = oneshot::channel();
    *fixture.runner.wordpress_probe_gate.lock().unwrap() = Some((at_scope_probe, after_swap));
    let ops = fixture.ops.clone();
    let update = tokio::spawn(async move {
        wordpress::manager::manage(
            &ops,
            &request,
            Instant::now() + Duration::from_secs(10),
            system_domains,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), started)
        .await
        .unwrap()
        .unwrap();
    let reply =
        wordpress::manager::status(&fixture.ops, status.as_object().unwrap(), system_domains)
            .unwrap();
    assert_eq!(reply["state"], "pending");
    fs::rename(&blog, root.join("old_blog")).unwrap();
    write_manual_wordpress(&blog, &root);
    resume.send(()).unwrap();
    let error = update.await.unwrap().unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(fixture.wp_calls().is_empty());
    assert!(!wordpress_record_path(fixture.root.path()).exists());
}

#[tokio::test]
async fn wordpress_core_update_restores_maintenance_files_and_database_at_each_failure() {
    for failure in [
        Failure::WordPressDrain,
        Failure::WordPressDump,
        Failure::WordPressSqlError,
        Failure::WordPressCoreChecksum,
        Failure::WordPressCoreHealth,
    ] {
        let fixture = Fixture::new(failure);
        fixture
            .install_wordpress("/", &Default::default())
            .await
            .unwrap();
        let result = manual_wordpress_update(&fixture.ops).await;
        assert!(result.is_err());
        assert_core_restored(&fixture);
        assert_wordpress_database_restored(&fixture);
        assert!(
            !fixture
                .at("etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance")
                .exists()
        );
        let called_migration = fixture
            .wp_calls()
            .iter()
            .any(|args| args[1].contains("LPANEL_MIGRATION_VERIFIED"));
        assert_eq!(
            called_migration,
            !matches!(failure, Failure::WordPressDrain | Failure::WordPressDump)
        );
        assert!(!wordpress_record_path(fixture.root.path()).exists());
    }
}

#[tokio::test]
async fn wordpress_returns_a_committed_receipt_after_recovering_a_verified_update() {
    use crate::fs_root::TransactionWrite;

    let fixture = Fixture::new(Failure::None);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    let receipt = fixture.at("var/lib/lpanel-agent/wordpress-updates/receipt-alice.json");
    fixture
        .ops
        .fs
        .durable_private_directory(Path::new("/var/lib/lpanel-agent/wordpress-updates"))
        .unwrap();
    fs::create_dir(&receipt).unwrap();
    fixture.ops.fs.on_transaction_write(|path, operation| {
        if operation == TransactionWrite::Remove
            && path.ends_with("lpanel-wordpress-alice.maintenance")
        {
            return Err(io::Error::other("interrupted maintenance release"));
        }
        Ok(())
    });
    let id = fixture.manifest().id;
    let mut request = wordpress_request(&id, json!({"action":"update_core"}));
    request.insert("operation_id".into(), json!(42));
    let status = json!({"site_id": request["site_id"], "operation_id": 42});
    let status = || {
        wordpress::manager::status(&fixture.ops, status.as_object().unwrap(), system_domains)
            .unwrap()
    };
    assert!(
        wordpress::manager::manage(
            &fixture.ops,
            &request,
            Instant::now() + Duration::from_secs(30),
            system_domains,
        )
        .await
        .is_err()
    );
    assert_eq!(status()["state"], "pending");
    fixture.ops.fs.on_transaction_write(|_, _| Ok(()));
    fs::remove_dir(&receipt).unwrap();
    wordpress::recover_interrupted(&fixture.ops).await.unwrap();
    assert_eq!(status()["state"], "committed");
    assert_core_published(&fixture);
    assert!(
        !fixture
            .at("etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance")
            .exists()
    );
}

#[tokio::test]
async fn wordpress_reaps_expired_dumps_when_the_installation_directory_was_lost() {
    let fixture = Fixture::new(Failure::WordPressDatabaseVersionMismatch);
    fixture
        .install_wordpress("/", &Default::default())
        .await
        .unwrap();
    fixture
        .runner
        .restore_blocked
        .store(true, Ordering::Relaxed);
    assert!(manual_wordpress_update(&fixture.ops).await.is_err());
    let dir = fixture.at("var/lib/lpanel-agent/wordpress-dumps/alice");
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
    let dump = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
    let file = fs::File::open(&dump).unwrap();
    assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
    file.set_modified(std::time::SystemTime::now() - Duration::from_secs(8 * 86400))
        .unwrap();
    wordpress::recover_interrupted(&fixture.ops).await.unwrap();
    assert!(dump.exists(), "the still-recoverable journal owns its dump");

    let root = fixture.at(DOCROOT);
    fs::rename(&root, fixture.at("lost-wordpress")).unwrap();
    fs::create_dir(&root).unwrap();
    own_like(&root, &fixture.at("lost-wordpress")).unwrap();
    wordpress::recover_interrupted(&fixture.ops).await.unwrap();
    assert!(!dump.exists());
    assert!(!wordpress_record_path(fixture.root.path()).exists());
    assert!(
        !fixture
            .at("etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance")
            .exists()
    );
}

#[tokio::test]
async fn wordpress_disables_native_updates_by_validating_and_publishing_the_config() {
    let fixture = Fixture::new(Failure::None);
    let docroot = fixture.at(DOCROOT);
    write_manual_wordpress(&docroot, &docroot);
    let config = docroot.join("wp-config.php");
    fs::write(&config, "<?php // fixture").unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    own_like(&config, &docroot).unwrap();
    add_php_pool(&fixture.ops.fs, "alice", "8.3");
    let apps = detected_wordpress(&fixture).await;
    wordpress::manager::manage(
        &fixture.ops,
        &wordpress_request(
            apps[0]["installation_id"].as_str().unwrap(),
            json!({"action":"disable_native_updates"}),
        ),
        Instant::now() + Duration::from_secs(30),
        system_domains,
    )
    .await
    .unwrap();
    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .contains("AUTOMATIC_UPDATER_DISABLED")
    );
    assert_eq!(fs::metadata(&config).unwrap().mode() & 0o777, 0o600);
    assert!(fixture.wp_calls().iter().all(|argv| {
        !argv
            .iter()
            .any(|arg| arg == "auto-updates" || arg == "option")
    }));
}

const WORDPRESS_COPY_CONFIG: &str = r#"<?php
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );
define( 'AUTOMATIC_UPDATER_DISABLED', true );
$table_prefix = 'wp_';
if ( ! defined( 'WP_DEBUG' ) ) {
    define( 'WP_DEBUG', false );
}
if ( ! defined( 'ABSPATH' ) ) {
    define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
"#;

async fn wordpress_copy_fixture(fixture: &Fixture, destination: &str) -> String {
    let fs = &fixture.ops.fs;
    let group = fixture.at(NGINX_CGROUP);
    fs::create_dir_all(group.parent().unwrap()).unwrap();
    fs::write(group, "101\n102\n").unwrap();
    for pid in [101, 102, 103] {
        fs::create_dir_all(fixture.at(&format!("proc/{pid}/fd"))).unwrap();
    }
    let (site, _) = site::active_app_site(fs, "alice", "example.com").unwrap();
    add_site_docroot(
        fs,
        &SiteDocroot {
            domain: destination.into(),
            ..site
        },
    );
    add_php_pool(fs, "alice", "8.3");
    fs::write(
        fixture.at(&format!("proc/{}/maps", std::process::id())),
        "address space",
    )
    .unwrap();
    for domain in ["example.com", destination] {
        let directory = templates::certificate_dir(domain);
        fs::create_dir_all(
            fixture
                .root
                .path()
                .join(directory.strip_prefix("/").unwrap()),
        )
        .unwrap();
        for (file, mode) in [("fullchain.pem", 0o644), ("privkey.pem", 0o600)] {
            fs.write_atomic(
                directory.join(file),
                b"certificate fixture",
                mode,
                site::agent_owner(),
            )
            .unwrap();
        }
    }
    let root = fixture.at(DOCROOT);
    for path in ["wp-includes", "wp-content", "wp-admin"] {
        fs::create_dir(root.join(path)).unwrap();
        own_like(&root.join(path), &root).unwrap();
    }
    for (path, content) in [
        ("wp-includes/version.php", "<?php\n$wp_version = '7.0';\n"),
        ("wp-load.php", "<?php // fixture"),
        ("index.php", "original WordPress"),
        ("wp-config.php", WORDPRESS_COPY_CONFIG),
    ] {
        fs::write(root.join(path), content).unwrap();
        own_like(&root.join(path), &root).unwrap();
    }
    let listed = inventory::list(
        &fixture.ops,
        json!({"site_id": {"user":"alice", "domain":"example.com"}})
            .as_object()
            .unwrap(),
        Instant::now() + Duration::from_secs(5),
        system_domains,
    )
    .await
    .unwrap();
    listed[0]["installation_id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn wordpress_clones_to_another_domain_and_rolls_back_after_failed_import() {
    use lpanel_proto::validate::{WordPressCopy, WordPressCopyMode};

    for failure in [
        Failure::WordPressCopyLateDrain,
        Failure::WordPressCopyImport,
    ] {
        let fixture = Fixture::new(failure);
        let domain = "clone.example.net";
        let source = wordpress_copy_fixture(&fixture, domain).await;
        let fs = &fixture.ops.fs;
        let pool = templates::pool_path("alice", "8.3");
        let guard = "/etc/php/8.3/fpm/lpanel-wordpress-alice.php";
        let contents =
            fs::read_to_string(fixture.root.path().join(pool.strip_prefix("/").unwrap())).unwrap();
        let basedir = contents
            .lines()
            .find(|line| line.starts_with("php_admin_value[open_basedir] = "))
            .unwrap();
        let contents = contents.replacen(
            basedir,
            &format!("{basedir}:{guard}:/etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance"),
            1,
        );
        fs.write_atomic(
            &pool,
            format!("{contents}\nphp_admin_value[auto_prepend_file] = {guard}\n").as_bytes(),
            0o644,
            site::agent_owner(),
        )
        .unwrap();
        fs.write_atomic(
            guard,
            b"<?php // earlier WordPress update gate",
            0o644,
            site::agent_owner(),
        )
        .unwrap();
        let mut input = params();
        input.app = "wordpress".into();
        input.site_id.domain = domain.into();
        input.wordpress_copy = Some(WordPressCopy {
            mode: WordPressCopyMode::Clone,
            source_domain: "example.com".into(),
            installation_id: source,
            backup_databases: vec![],
        });
        let result = run(
            fixture.ops.clone(),
            input,
            Zeroizing::new(PASSWORD.into()),
            |_, _| {},
        )
        .await;
        let destination = fixture.at("home/alice/web/clone.example.net/public_html");
        if matches!(failure, Failure::WordPressCopyLateDrain) {
            assert_eq!(result.unwrap()["database"], "alice_store");
            assert_eq!(
                fs::read(destination.join("index.php")).unwrap(),
                b"original WordPress"
            );
            assert!(
                !destination
                    .join("wp-content/mu-plugins/lpanel-staging.php")
                    .exists()
            );
            let copies = fixture.wp_calls();
            let replace = copies
                .iter()
                .find(|argv| argv[0] == "search-replace")
                .unwrap();
            assert!(replace[1].contains(r"(?:\.|%2e)"));
            assert_eq!(replace[2], "https:${1}${2}clone.example.net");
            assert_eq!(fixture.database_present().await, (true, true));
        } else {
            assert!(result.is_err());
            assert!(!destination.join("index.php").exists());
            assert_eq!(fixture.database_present().await, (false, false));
        }
        assert_eq!(
            fs::read(fixture.at(DOCROOT).join("index.php")).unwrap(),
            b"original WordPress"
        );
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
        assert!(
            fs::read_to_string(fs.system_path(guard))
                .unwrap()
                .contains("X-Lpanel-WordPress-Copy")
        );
    }
}

#[tokio::test]
async fn wordpress_copy_rejects_an_unconfirmed_snapshot_or_unsafe_dump_before_import() {
    use lpanel_proto::validate::{WordPressCopy, WordPressCopyMode};

    for (failure, message) in [
        (
            Failure::WordPressCopyMissedGate,
            "did not enter WordPress maintenance",
        ),
        (Failure::WordPressCopySourceChanged, "source files changed"),
        (
            Failure::WordPressCopyUnsafeDump,
            "unsupported by bounded staging",
        ),
        (Failure::None, "standard wp-config.php"),
    ] {
        let fixture = Fixture::new(failure);
        let domain = "clone.example.net";
        let source = wordpress_copy_fixture(&fixture, domain).await;
        if matches!(failure, Failure::None) {
            let file = fixture.at(DOCROOT).join("wp-config.php");
            fs::write(
                file,
                WORDPRESS_COPY_CONFIG.replacen(
                    "<?php",
                    "<?php\ndefine('WP_PLUGIN_DIR', '/home/alice/custom-plugins');",
                    1,
                ),
            )
            .unwrap();
        }
        let mut input = params();
        input.app = "wordpress".into();
        input.site_id.domain = domain.into();
        input.wordpress_copy = Some(WordPressCopy {
            mode: WordPressCopyMode::Clone,
            source_domain: "example.com".into(),
            installation_id: source,
            backup_databases: vec![],
        });
        let error = run(
            fixture.ops.clone(),
            input,
            Zeroizing::new(PASSWORD.into()),
            |_, _| {},
        )
        .await
        .unwrap_err();
        assert!(error.message.contains(message), "{}", error.message);
        assert!(
            !fixture
                .at("home/alice/web/clone.example.net/public_html/index.php")
                .exists()
        );
        assert!(
            !fixture
                .at("etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance")
                .exists()
        );
        assert_eq!(fixture.database_present().await, (false, false));
        assert!(!fixture.runner.calls.lock().unwrap().iter().any(|command| {
            command.args.iter().any(|arg| {
                arg.to_string_lossy()
                    .ends_with("/wordpress-copy-destination.cnf")
            })
        }));
        assert!(Pending::load(&fixture.ops.fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn wordpress_copy_recovery_holds_both_gates_when_configuration_cannot_be_replayed() {
    let fixture = Fixture::new(Failure::None);
    wordpress_copy_fixture(&fixture, "clone.example.net").await;
    let fs = &fixture.ops.fs;
    let (site, _) = site::active_app_site(fs, "alice", "example.com").unwrap();
    let pending = Pending {
        id: database::new_operation_lock().unwrap(),
        site,
        path: "/".into(),
        base: None,
        project: None,
        database: None,
        update_database: None,
        publication: None,
        laravel_update: None,
        site_copy_databases: None,
        wordpress_maintenance_php: Some("8.3".into()),
        scope: None,
        committed: false,
        transactional: true,
    };
    pending.store(fs).unwrap();
    let nginx_marker = wordpress::copy::nginx_marker(&pending.id);
    let php_marker = Path::new("/etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance");
    for marker in [&nginx_marker, php_marker] {
        fs.write_atomic(marker, b"gate", 0o644, site::agent_owner())
            .unwrap();
    }
    let nginx_marker = fixture
        .root
        .path()
        .join(nginx_marker.strip_prefix("/").unwrap());
    let php_marker = fixture
        .root
        .path()
        .join(php_marker.strip_prefix("/").unwrap());
    let journal = fs
        .create_journal(b"incomplete configuration record", false)
        .unwrap();

    let recover = || async {
        Pending::load(fs, "alice")
            .unwrap()
            .unwrap()
            .recover(&fixture.ops, Instant::now() + Duration::from_secs(10))
            .await
    };
    assert!(recover().await.is_err());
    assert!(nginx_marker.is_file());
    assert!(php_marker.is_file());

    fs.remove_file(&journal).unwrap();
    recover().await.unwrap();
    assert!(!nginx_marker.exists());
    assert!(!php_marker.exists());
    assert!(Pending::load(fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn wordpress_copy_stays_pending_until_nginx_maintenance_is_removed() {
    use crate::fs_root::TransactionWrite;
    use lpanel_proto::validate::{WordPressCopy, WordPressCopyMode};

    let fixture = Fixture::new(Failure::WordPressCopyLateDrain);
    let domain = "clone.example.com";
    let source = wordpress_copy_fixture(&fixture, domain).await;
    let id = database::new_operation_lock().unwrap();
    let mut input = params();
    input.app = "wordpress".into();
    input.site_id.domain = domain.into();
    input.request_id = Some(id.clone());
    input.wordpress_copy = Some(WordPressCopy {
        mode: WordPressCopyMode::Clone,
        source_domain: "example.com".into(),
        installation_id: source,
        backup_databases: vec![],
    });
    let fs = &fixture.ops.fs;
    let mut releases = 0;
    fs.on_transaction_write(move |path, operation| {
        if operation == TransactionWrite::Remove
            && path.ends_with("lpanel-wordpress-alice.maintenance")
        {
            releases += 1;
            if releases == 2 {
                return Err(io::Error::other(
                    "interrupted WordPress maintenance release",
                ));
            }
        }
        Ok(())
    });
    let error = run(
        fixture.ops.clone(),
        input,
        Zeroizing::new(PASSWORD.into()),
        |_, _| {},
    )
    .await
    .unwrap_err();
    assert!(
        error
            .message
            .contains("interrupted WordPress maintenance release")
    );
    let marker = wordpress::copy::nginx_marker(&id);
    assert!(fs.path_exists(&marker).unwrap());
    assert_eq!(fixture.database_present().await, (true, true));
    let request = json!({
        "site_id": {"user": "alice", "domain": domain},
        "request_id": id,
        "path": "/"
    });
    let copy_status = || {
        status(
            &fixture.ops,
            request.as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
            system_domains,
        )
    };
    assert_eq!(copy_status().await.unwrap()["state"], "pending");
    let pending = Pending::load(fs, "alice").unwrap().unwrap();
    assert!(pending.committed);
    pending
        .recover(&fixture.ops, Instant::now() + Duration::from_secs(10))
        .await
        .unwrap();
    assert!(!fs.path_exists(&marker).unwrap());
    assert_eq!(copy_status().await.unwrap()["state"], "installed");
    assert_eq!(fixture.database_present().await, (true, true));
}

#[tokio::test]
async fn wordpress_copies_refuse_to_publish_files_from_protected_sources() {
    use lpanel_proto::validate::{WordPressCopy, WordPressCopyMode, hosting_tools::Protection};

    let fixture = Fixture::new(Failure::None);
    let stage = "stage.example.com";
    let source = wordpress_copy_fixture(&fixture, stage).await;
    let fs = &fixture.ops.fs;
    let rules = site::hosting_tools::Rules {
        revision: 1,
        protection: vec![Protection {
            path: "/wp-content/uploads/private".into(),
            username: "reader".into(),
            hash: format!("$2y$10${}", "A".repeat(53)),
        }],
        ..Default::default()
    };
    let vhost = templates::render_vhost_with_root_and_rules(
        "alice",
        "example.com",
        SiteAttachments::default(),
        false,
        true,
        "/home/alice/web/example.com/public_html",
        templates::VhostRules {
            tools: Some(&rules),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(vhost.contents.contains("auth_basic "));
    let mut txn = ConfigTxn::new(fs.clone());
    site::hosting_tools::stage_rules(fs, &mut txn, "alice", "example.com", &rules, true).unwrap();
    txn.stage(&vhost.path, vhost.contents, 0o644, site::agent_owner())
        .unwrap();
    site::test_nginx(&mut txn);
    site::add_nginx_apply(&mut txn, &vhost.path, "reload").unwrap();
    txn.apply(
        fixture.ops.runner.clone(),
        Instant::now() + Duration::from_secs(10),
        fixture.ops.recovery.clone(),
    )
    .await
    .unwrap();
    let private = fixture.at(DOCROOT).join("wp-content/uploads/private");
    fs::create_dir_all(&private).unwrap();
    fs::write(private.join("media.txt"), b"protected content").unwrap();
    for mode in [WordPressCopyMode::Staging, WordPressCopyMode::Clone] {
        let mut input = params();
        input.app = "wordpress".into();
        input.site_id.domain = stage.into();
        input.wordpress_copy = Some(WordPressCopy {
            mode,
            source_domain: "example.com".into(),
            installation_id: source.clone(),
            backup_databases: vec![],
        });
        let error = run(
            fixture.ops.clone(),
            input,
            Zeroizing::new(PASSWORD.into()),
            |_, _| {},
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("protected directories"));
        assert!(Pending::load(fs, "alice").unwrap().is_none());
        assert_eq!(fixture.database_present().await, (false, false));
    }
    assert!(
        !fixture
            .at("home/alice/web/stage.example.com/public_html/index.php")
            .exists()
    );
}

#[tokio::test]
async fn wordpress_staging_push_verifies_new_connections_and_retires_the_rollback_tree() {
    use lpanel_proto::validate::{WordPressCopy, WordPressCopyMode};

    for failure in [
        Failure::None,
        Failure::WordPressCopyReload,
        Failure::WordPressCopyMissedCutoverGate,
        Failure::WordPressCopyOldNginxWorker,
        Failure::WordPressCopyHealth,
    ] {
        let fixture = Fixture::new(failure);
        let fs = &fixture.ops.fs;
        let stage = "stage.example.com";
        let source = wordpress_copy_fixture(&fixture, stage).await;
        let root = fixture.at(DOCROOT);
        let mut input = params();
        input.app = "wordpress".into();
        input.site_id.domain = stage.into();
        input.wordpress_copy = Some(WordPressCopy {
            mode: WordPressCopyMode::Staging,
            source_domain: "example.com".into(),
            installation_id: source,
            backup_databases: vec![],
        });
        run(
            fixture.ops.clone(),
            input,
            Zeroizing::new(PASSWORD.into()),
            |_, _| {},
        )
        .await
        .unwrap();
        let staging = fixture.at("home/alice/web/stage.example.com/public_html");
        let manifest = state::read(fs, &state::install_file("alice", stage, "/"))
            .unwrap()
            .unwrap();
        assert_eq!(
            fs::read(staging.join("index.php")).unwrap(),
            b"original WordPress"
        );
        assert!(
            staging
                .join("wp-content/mu-plugins/lpanel-staging.php")
                .is_file()
        );
        fs::write(staging.join("index.php"), b"Edited on staging").unwrap();
        let (live_site, _) = site::active_app_site(fs, "alice", "example.com").unwrap();
        let identity = live_site.app_site_identity(fs).unwrap();
        let mut original_manifest = inventory::external_wordpress(&live_site, identity, "/");
        original_manifest.wordpress.as_mut().unwrap().schedule = Some(WordPressSchedule::Daily);
        original_manifest.scheduled_from = Some(123);
        write_manifest(fs, &original_manifest);

        let mut rejected = params();
        rejected.app = "wordpress".into();
        rejected.wordpress_copy = Some(WordPressCopy {
            mode: WordPressCopyMode::Push,
            source_domain: stage.into(),
            installation_id: manifest.id.clone(),
            backup_databases: vec!["alice_unrelated".into()],
        });
        let error = run(
            fixture.ops.clone(),
            rejected,
            Zeroizing::new(PASSWORD.into()),
            |_, _| {},
        )
        .await
        .unwrap_err();
        assert!(
            error
                .message
                .contains("backup did not include the live site")
        );
        assert_eq!(
            fs::read(root.join("index.php")).unwrap(),
            b"original WordPress"
        );
        let original_vhost = fs::read(fixture.at(VHOST)).unwrap();
        let original_generation = crate::config_txn::nginx_generation(fs).unwrap();

        *fixture.ops.database_session.as_ref().unwrap().lock().await =
            FakeSession::quick_app(false);
        let push_copy = |database: &str| WordPressCopy {
            mode: WordPressCopyMode::Push,
            source_domain: stage.into(),
            installation_id: manifest.id.clone(),
            backup_databases: vec![database.into()],
        };
        let mut input = params();
        input.app = "wordpress".into();
        input.wordpress_copy = Some(push_copy("alice_live"));
        let result = run(
            fixture.ops.clone(),
            input,
            Zeroizing::new(PASSWORD.into()),
            |_, _| {},
        )
        .await;
        let successful = matches!(
            failure,
            Failure::None | Failure::WordPressCopyOldNginxWorker
        );
        if !successful {
            let error = result.unwrap_err();
            assert_eq!(
                fs::read(root.join("index.php")).unwrap(),
                b"original WordPress"
            );
            assert_eq!(fs::read(fixture.at(VHOST)).unwrap(), original_vhost);
            assert_eq!(
                fixture.runner.services.served_generations().last(),
                Some(&original_generation)
            );
            assert_eq!(fixture.database_present().await, (false, false));
            let expected = match failure {
                Failure::WordPressCopyMissedCutoverGate => {
                    "nginx did not enter WordPress maintenance"
                }
                Failure::WordPressCopyHealth => "local health check",
                _ => "nginx",
            };
            assert!(error.message.contains(expected), "{error:?}");
            assert!(!fixture.runner.calls.lock().unwrap().iter().any(|command| {
                command.args.iter().any(|arg| arg == "nginx.service")
                    && command.args.iter().any(|arg| arg == "restart")
            }));
            for entry in fs::read_dir(fixture.at("etc/nginx/lpanel")).unwrap() {
                assert!(
                    !entry
                        .unwrap()
                        .path()
                        .extension()
                        .is_some_and(|ext| ext == "maintenance")
                );
            }
        } else {
            assert_eq!(result.unwrap()["database"], "alice_store");
            assert_eq!(
                fs::read(root.join("index.php")).unwrap(),
                b"Edited on staging"
            );
            assert_eq!(fixture.database_present().await, (true, true));
            let quarantine = fixture.at("home/.lpanel-appinstall/.retained/alice");
            assert!(!quarantine.join(fixture.manifest().id).exists());
            assert_eq!(fs::read_dir(&quarantine).unwrap().count(), 1); // staging's placeholder

            if matches!(failure, Failure::WordPressCopyOldNginxWorker) {
                tokio::time::sleep(Duration::from_millis(3100)).await;
                assert!(
                    fs::read_to_string(fixture.at(NGINX_CGROUP))
                        .unwrap()
                        .contains("103")
                );
                assert!(fixture.at("proc/103/fd").exists());
            } else {
                *fixture.ops.database_session.as_ref().unwrap().lock().await =
                    FakeSession::quick_app(false);
                let mut next = params();
                next.app = "wordpress".into();
                next.db_name = "alice_store2".into();
                next.wordpress_copy = Some(push_copy("alice_store"));
                let result = run(
                    fixture.ops.clone(),
                    next,
                    Zeroizing::new(PASSWORD.into()),
                    |_, _| {},
                )
                .await
                .unwrap();
                assert_eq!(result["database"], "alice_store2");
                assert!(!quarantine.join(fixture.manifest().id).exists());
                assert_eq!(fs::read_dir(&quarantine).unwrap().count(), 1);
            }
        }
        let live_manifest = fixture.manifest();
        assert_eq!(
            live_manifest.wordpress_id(),
            Some(original_manifest.id.as_str())
        );
        assert_eq!(live_manifest.id == original_manifest.id, !successful);
        assert_eq!(live_manifest.scheduled_from, Some(123));
        assert!(matches!(
            live_manifest.wordpress.unwrap().schedule,
            Some(WordPressSchedule::Daily)
        ));
        assert!(
            !root
                .join("wp-content/mu-plugins/lpanel-staging.php")
                .exists()
        );
        assert!(
            !fixture
                .at("etc/php/8.3/fpm/lpanel-wordpress-alice.maintenance")
                .exists()
        );
        assert!(Pending::load(fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn wordpress_rejects_nested_staging_and_legacy_nested_push() {
    use lpanel_proto::validate::{WordPressCopy, WordPressCopyMode};

    let fixture = Fixture::new(Failure::None);
    let fs = &fixture.ops.fs;
    let staging_domain = "stage.example.com";
    let nested_domain = "nested.stage.example.com";
    let source = wordpress_copy_fixture(&fixture, staging_domain).await;
    let mut input = params();
    input.app = "wordpress".into();
    input.site_id.domain = staging_domain.into();
    input.wordpress_copy = Some(WordPressCopy {
        mode: WordPressCopyMode::Staging,
        source_domain: "example.com".into(),
        installation_id: source,
        backup_databases: vec![],
    });
    run(
        fixture.ops.clone(),
        input,
        Zeroizing::new(PASSWORD.into()),
        |_, _| {},
    )
    .await
    .unwrap();
    let (stage, _) = site::active_app_site(fs, "alice", staging_domain).unwrap();
    let nested = SiteDocroot {
        domain: nested_domain.into(),
        ..stage.clone()
    };
    add_site_docroot(fs, &nested);
    let cert = templates::certificate_dir(nested_domain);
    fs::create_dir_all(fixture.at(cert.strip_prefix("/").unwrap().to_str().unwrap())).unwrap();
    for (file, mode) in [("fullchain.pem", 0o644), ("privkey.pem", 0o600)] {
        fs.write_atomic(
            cert.join(file),
            b"certificate fixture",
            mode,
            site::agent_owner(),
        )
        .unwrap();
    }
    let stage_manifest = state::install_file("alice", staging_domain, "/");
    let manifest_path = fixture
        .root
        .path()
        .join(stage_manifest.strip_prefix("/").unwrap());
    let original_manifest = fs::read(&manifest_path).unwrap();
    let stage_app = state::read(fs, &stage_manifest).unwrap().unwrap();
    let root = fixture.at("home/alice/web/stage.example.com/public_html");
    let config = fs::read(root.join("wp-config.php")).unwrap();
    let plugin = root.join("wp-content/mu-plugins/lpanel-staging.php");
    let before = fs::read(&plugin).unwrap();
    assert!(fixture.wp_calls().iter().any(|args| args.starts_with(&[
        "config".into(),
        "set".into(),
        "DISABLE_WP_CRON".into(),
        "true".into()
    ])));
    assert!(String::from_utf8_lossy(&before).contains("pre_wp_mail"));

    let mut input = params();
    input.app = "wordpress".into();
    input.site_id.domain = nested_domain.into();
    input.wordpress_copy = Some(WordPressCopy {
        mode: WordPressCopyMode::Staging,
        source_domain: staging_domain.into(),
        installation_id: stage_app.id,
        backup_databases: vec![],
    });
    let error = run(
        fixture.ops.clone(),
        input,
        Zeroizing::new(PASSWORD.into()),
        |_, _| {},
    )
    .await
    .unwrap_err();
    assert!(error.message.contains("source of another staging copy"));

    // Stand in for a nested staging manifest written by the previous agent.
    let nested_app =
        inventory::external_wordpress(&nested, nested.app_site_identity(fs).unwrap(), "/");
    let mut legacy = serde_json::to_value(&nested_app).unwrap();
    legacy["wordpress"]["staging_for"] = json!({
        "domain": staging_domain,
        "identity": stage.app_site_identity(fs).unwrap(),
    });
    write_manifest(fs, &serde_json::from_value(legacy).unwrap());
    let mut input = params();
    input.app = "wordpress".into();
    input.site_id.domain = staging_domain.into();
    input.wordpress_copy = Some(WordPressCopy {
        mode: WordPressCopyMode::Push,
        source_domain: nested_domain.into(),
        installation_id: nested_app.id,
        backup_databases: vec!["alice_stage".into()],
    });
    let error = run(
        fixture.ops.clone(),
        input,
        Zeroizing::new(PASSWORD.into()),
        |_, _| {},
    )
    .await
    .unwrap_err();
    assert!(
        error
            .message
            .contains("cannot replace another staging site")
    );
    assert_eq!(fs::read(manifest_path).unwrap(), original_manifest);
    assert_eq!(fs::read(root.join("wp-config.php")).unwrap(), config);
    assert_eq!(fs::read(plugin).unwrap(), before);
}

#[tokio::test]
async fn wordpress_staging_reports_residual_production_hosts_before_publication() {
    use lpanel_proto::validate::{WordPressCopy, WordPressCopyMode};

    let fixture = Fixture::new(Failure::WordPressCopyProductionReferences);
    let stage = "stage.example.com";
    let source = wordpress_copy_fixture(&fixture, stage).await;
    let mut input = params();
    input.app = "wordpress".into();
    input.site_id.domain = stage.into();
    input.wordpress_copy = Some(WordPressCopy {
        mode: WordPressCopyMode::Staging,
        source_domain: "example.com".into(),
        installation_id: source,
        backup_databases: vec![],
    });
    let error = run(
        fixture.ops.clone(),
        input,
        Zeroizing::new(PASSWORD.into()),
        |_, _| {},
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.message,
        "Staging still references example.com in 1 options, 2 posts and 3 post metadata rows."
    );
    assert!(
        !fixture
            .at("home/alice/web/stage.example.com/public_html/wp-config.php")
            .exists()
    );
    assert_eq!(fixture.database_present().await, (false, false));
}
