use std::{
    fs,
    future::Future,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    pin::Pin,
    process::ExitStatus,
    time::Duration,
};

use nix::unistd::{getegid, geteuid};
use tempfile::TempDir;
use tokio::sync::Notify;

use super::*;
use crate::command::test_support::{FakeRunner as ActionRunner, HostedRunner};
use std::sync::{
    Mutex as StdMutex,
    atomic::{AtomicBool, Ordering},
};

#[tokio::test]
async fn the_standalone_saved_vhost_validator_checks_the_base_config_without_waf() {
    struct SavedVhostValidator {
        page_cache: bool,
    }

    impl CommandRunner for SavedVhostValidator {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                assert_eq!(command.program, "/usr/sbin/nginx");
                assert_eq!(command.args[..2], ["-t", "-c"]);
                let candidate = fs::read_to_string(&command.args[2])?;
                assert_eq!(command.args[5], "-p");
                let prefix = Path::new(&command.args[6]);
                assert_eq!(Path::new(&command.args[2]).parent(), Some(prefix));
                assert_eq!(
                    fs::read_link(prefix.join("fastcgi.conf"))?,
                    Path::new("/etc/nginx/fastcgi.conf")
                );
                assert!(!candidate.contains("modules-enabled"));
                assert!(!candidate.contains("waf-enabled"));
                assert_eq!(
                    candidate.starts_with("user lpanel-nginx www-data;\n"),
                    self.page_cache
                );
                assert!(candidate.contains("include fastcgi.conf;"));
                assert!(candidate.contains("server_name example.com;"));
                Ok(Output {
                    status: ExitStatus::from_raw(0),
                    stdout: vec![],
                    stderr: vec![],
                })
            })
        }
    }

    let fixture = Fixture::new();
    let contents = b"server {
    server_name example.com;
    include /etc/nginx/lpanel/waf-enabled/fixture/server.con[f];
    include fastcgi.conf;
}
";
    for page_cache in [false, true] {
        let mut candidate = Vec::new();
        if page_cache {
            candidate.extend_from_slice(
                b"fastcgi_cache_path /var/cache/lpanel-page-cache/123/cache keys_zone=test:1m;\n",
            );
        }
        candidate.extend_from_slice(contents);
        check_disabled_vhost(
            &fixture.fs,
            &SavedVhostValidator { page_cache },
            &candidate,
            deadline(),
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn startup_restores_bandwidth_markers_after_interrupted_commit() {
    let fixture = Fixture::new();
    let block = crate::account_quota::block_path(23001);
    let rate = crate::account_quota::throttle_path(23001);
    let live_block = fixture.path(block.to_str().unwrap());
    let live_rate = fixture.path(rate.to_str().unwrap());
    fs::create_dir_all(live_block.parent().unwrap()).unwrap();
    fs::write(&live_block, []).unwrap();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    txn.stage_removal(&block).unwrap();
    txn.stage(&rate, b"", 0o644, fixture.owner).unwrap();
    txn.check_commands().unwrap();
    let (path, journal) = prepare(&fixture.fs, &txn.files, &txn.reloads, deadline()).unwrap();
    install(
        &fixture.fs,
        &path,
        journal,
        txn.files,
        deadline(),
        FsRoot::copy_backup,
        StagedFile::write,
    )
    .unwrap();
    assert!(!live_block.exists());
    assert!(live_rate.exists());

    let runner = Arc::new(FakeRunner::default());
    let report = recover(fixture.fs.clone(), runner.clone()).await;
    assert!(report.service_errors.is_empty(), "{report:?}");
    assert!(live_block.exists());
    assert!(!live_rate.exists());
    assert!(fixture.fs.journals().unwrap().is_empty());
    assert!(runner.calls().is_empty());
}

#[tokio::test]
async fn startup_restores_tool_links_after_interruption_between_switches() {
    for initial in [None, Some("2.1.0")] {
        let fixture = Fixture::new();
        let [wp, composer] = tools::current_paths();
        for path in [&wp, &composer] {
            let live = fixture.path(path.to_str().unwrap());
            fs::create_dir_all(live.parent().unwrap()).unwrap();
            if let Some(version) = initial {
                symlink(version, live).unwrap();
            }
        }
        let mut txn = ConfigTxn::new(fixture.fs.clone());
        for path in [&wp, &composer] {
            txn.stage_tool_link(path, "2.2.0".into()).unwrap();
            txn.test(command("/usr/sbin/runuser", &["--version"]));
        }
        let deadline = deadline();
        let journal = plan_journal(
            &fixture.fs,
            &txn.files,
            &txn.reloads,
            &txn.tests,
            JournalEffects::default(),
            deadline,
        )
        .unwrap();
        let bytes = journal.encode(&fixture.fs, Path::new(JOURNAL_DIR)).unwrap();
        let lock = fixture.fs.lock_configuration().unwrap();
        let path = fixture.fs.create_journal(&bytes, false).unwrap();
        let stopped = install(
            &fixture.fs,
            &path,
            journal,
            txn.files,
            deadline,
            FsRoot::copy_backup,
            |file, fs, backup| {
                if file.path == composer {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                file.write(fs, backup)
            },
        );
        assert!(matches!(stopped, Err(ConfigError::File { source, .. })
            if source.kind() == io::ErrorKind::Interrupted));
        assert_eq!(
            fixture.fs.read_trusted_symlink(&wp).unwrap(),
            Some("2.2.0".into())
        );
        assert_eq!(
            fixture.fs.read_trusted_symlink(&composer).unwrap(),
            initial.map(PathBuf::from)
        );
        assert_eq!(
            fs::metadata(fixture.path(path.to_str().unwrap()))
                .unwrap()
                .mode()
                & 0o7777,
            0o600
        );
        drop(lock);

        let runner = Arc::new(FakeRunner::default());
        let report = recover(fixture.fs.clone(), runner.clone()).await;
        assert!(report.service_errors.is_empty(), "{report:?}");
        assert!(runner.calls().is_empty());
        for path in [&wp, &composer] {
            assert_eq!(
                fixture.fs.read_trusted_symlink(path).unwrap(),
                initial.map(PathBuf::from)
            );
        }
        assert!(fixture.fs.journals().unwrap().is_empty());
    }
}

// Keep the pre-existing action scripts strict. Read-only service probes have
// independent state and a separate trace so they cannot consume validation or
// reload outcomes, and tests can assert them explicitly.
struct FakeRunner {
    actions: ActionRunner,
    active: AtomicBool,
    enabled: AtomicBool,
    probes: StdMutex<Vec<Command>>,
}

impl Default for FakeRunner {
    fn default() -> Self {
        Self::new([])
    }
}

impl FakeRunner {
    fn new(results: impl IntoIterator<Item = io::Result<Output>>) -> Self {
        Self {
            actions: ActionRunner::new(results),
            active: AtomicBool::new(true),
            enabled: AtomicBool::new(true),
            probes: StdMutex::new(Vec::new()),
        }
    }
    fn calls(&self) -> Vec<Command> {
        self.actions.calls()
    }
}

impl CommandRunner for FakeRunner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            if command.program == "systemctl"
                && command
                    .args
                    .first()
                    .is_some_and(|op| op == "is-active" || op == "is-enabled")
            {
                self.probes.lock().unwrap().push(command.clone());
                let active = command.args[0] == "is-active";
                let state = if active {
                    self.active.load(Ordering::SeqCst)
                } else {
                    self.enabled.load(Ordering::SeqCst)
                };
                return Ok(output(if state {
                    0
                } else if active {
                    3
                } else {
                    1
                }));
            }
            let result = self.actions.run(command).await?;
            if command.program == "systemctl" && result.status.success() {
                match command.args[0].to_str() {
                    Some("restart" | "reload-or-restart") => {
                        self.active.store(true, Ordering::SeqCst);
                    }
                    Some("stop") => self.active.store(false, Ordering::SeqCst),
                    _ => {}
                }
            }
            Ok(result)
        })
    }
}

// A directly prepared journal models a transaction already staged by a prior
// process; capture its validators and active service snapshot just like apply.
fn prepare(
    fs: &FsRoot,
    files: &[StagedFile],
    reloads: &[Reload],
    deadline: Instant,
) -> Result<(PathBuf, Journal), ConfigError> {
    let mut journal = plan_journal(
        fs,
        files,
        reloads,
        &[command("nginx", &["-t"])],
        JournalEffects::default(),
        deadline,
    )?;
    for service in journal.services.iter_mut().flatten() {
        service.was_active = Some(true);
    }
    let bytes = journal.encode(fs, Path::new(JOURNAL_DIR))?;
    let path = fs
        .create_journal(&bytes, false)
        .map_err(|source| journal_error(Path::new(JOURNAL_DIR), source))?;
    Ok((path, journal))
}

const NGINX: &str = "/config/example.com.conf";
const PHP: &str = "/etc/php/8.3/fpm/pool.d/lp-alice.conf";
const NEW_SITE: &str = "/config/new.example.com.conf";
const HOSTED_SITE: &str = "/etc/nginx/lpanel/sites/new.example.com.conf";
const OLD_NGINX: &[u8] = b"old nginx\n\xff\0";
const OLD_PHP: &[u8] = b"old PHP\r\n";
const TIMEOUT: Duration = Duration::from_secs(5);

fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}

#[tokio::test]
async fn phpmyadmin_startup_recovers_acl_pool_and_current_after_an_interrupted_first_install() {
    let fixture = Fixture::new();
    let fs = &fixture.fs;
    fs::create_dir_all(fixture.path("/opt/lpanel")).unwrap();
    let state = fixture.path("/var/lib/lpanel");
    fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = fs.phpmyadmin_store().unwrap();
    let mut activation = PhpMyAdminActivation::capture(
        fs,
        &store,
        "5.2.3".into(),
        crate::phpmyadmin::tests::worker(),
        None,
    )
    .unwrap();
    let mut txn = ConfigTxn::new(fs.clone());
    let pool = pma_pool_path("8.3");
    txn.stage(&pool, b"candidate PHP-FPM pool\n", 0o644, fixture.owner)
        .unwrap();
    txn.test(crate::site::php_test("8.3"));
    txn.apply_php_pool(crate::site::php_command("start", "8.3"), &pool, None)
        .unwrap();
    let mut journal = plan_journal(
        fs,
        &txn.files,
        &txn.reloads,
        &txn.tests,
        JournalEffects {
            phpmyadmin: Some(activation.clone()),
            ..Default::default()
        },
        deadline(),
    )
    .unwrap();
    journal.services.as_mut().unwrap()[0].was_active = Some(false);
    let bytes = journal.encode(fs, Path::new(JOURNAL_DIR)).unwrap();
    let path = fs.create_journal(&bytes, false).unwrap();
    journal = install(
        fs,
        &path,
        journal,
        txn.files,
        deadline(),
        FsRoot::copy_backup,
        StagedFile::write,
    )
    .unwrap();
    activation.record_storage_start();
    journal.phpmyadmin = Some(activation.clone());
    journal.store(fs, &path).unwrap();
    activation
        .prepare_storage(fs, &ActionRunner::new([Ok(output(0))]), deadline())
        .await
        .unwrap();
    activation.grant_traverse(fs).unwrap();
    journal.reloads_started = Some(1);
    journal.store(fs, &path).unwrap();
    activation.publish(fs).unwrap();
    assert_eq!(store.current().unwrap().as_deref(), Some("5.2.3"));
    assert_eq!(std::fs::metadata(&state).unwrap().mode() & 0o777, 0o710);

    let active = b"Job=\nActiveState=active\nType=notify\nNotifyAccess=main\n";
    let inactive = b"Job=\nActiveState=inactive\nType=notify\nNotifyAccess=main\n";
    let runner = ActionRunner::new([
        Ok(output(0)),
        Ok(Output {
            stdout: active.to_vec(),
            ..output(0)
        }),
        Ok(output(0)),
        Ok(Output {
            stdout: inactive.to_vec(),
            ..output(0)
        }),
    ]);
    let mut report = RecoveryReport::default();
    recover_inner(fs, &runner, &mut report, remove_journal)
        .await
        .unwrap();
    assert!(report.service_errors.is_empty());
    assert!(fs.journals().unwrap().is_empty());
    assert_eq!(store.current().unwrap(), None);
    assert_eq!(std::fs::metadata(&state).unwrap().mode() & 0o777, 0o700);
    assert!(!state.join("pma-tmp").exists());
    assert!(!fs.path_exists(&pool).unwrap());
    assert_eq!(runner.calls()[2].args, ["stop", "php8.3-fpm.service"]);
}

#[tokio::test]
async fn phpmyadmin_commit_failure_restores_the_previous_release_and_acl() {
    let fixture = Fixture::new();
    let fs = &fixture.fs;
    for directory in ["/opt/lpanel", "/run/php"] {
        std::fs::create_dir_all(fixture.path(directory)).unwrap();
    }
    let state = fixture.path("/var/lib/lpanel");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = fs.phpmyadmin_store().unwrap();
    store.switch_current(None, Some("5.2.2")).unwrap();
    let readiness = crate::phpmyadmin::tests::respond_to_probe(fs, "5.2.3", Some("5.2.2"));
    let activation = PhpMyAdminActivation::capture(
        fs,
        &store,
        "5.2.3".into(),
        crate::phpmyadmin::tests::worker(),
        None,
    )
    .unwrap();
    let mut txn = ConfigTxn::new(fs.clone());
    txn.test(crate::site::php_test("8.3"));
    txn.set_phpmyadmin_activation(activation);
    let error = txn
        .apply_inner(
            &ActionRunner::new([Ok(output(0)), Ok(output(0)), Ok(output(0))]),
            deadline(),
            &RecoveryHealth::default(),
            |fs, path| {
                assert_eq!(
                    fs.phpmyadmin_store().unwrap().current().unwrap().as_deref(),
                    Some("5.2.3")
                );
                Err(journal_error(
                    path,
                    io::Error::other("injected commit failure"),
                ))
            },
        )
        .await
        .unwrap_err();
    readiness.await.unwrap();
    assert!(
        matches!(error, ConfigError::Journal { source, .. } if source.to_string() == "injected commit failure")
    );
    assert_eq!(store.current().unwrap().as_deref(), Some("5.2.2"));
    assert_eq!(std::fs::metadata(state).unwrap().mode() & 0o777, 0o700);
    assert!(fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn phpmyadmin_first_install_commit_failure_removes_the_running_pool_and_release() {
    let fixture = Fixture::new();
    let fs = &fixture.fs;
    for directory in ["/opt/lpanel", "/run/php"] {
        std::fs::create_dir_all(fixture.path(directory)).unwrap();
    }
    let state = fixture.path("/var/lib/lpanel");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = fs.phpmyadmin_store().unwrap();
    let stage = store.stage().unwrap();
    let package = stage.path().join("phpMyAdmin-5.2.3-all-languages");
    std::fs::create_dir(&package).unwrap();
    let release = fixture.path("/opt/lpanel/tools/phpmyadmin/5.2.3");
    let readiness = crate::phpmyadmin::tests::respond_to_probe(fs, "5.2.3", None);
    let activation = PhpMyAdminActivation::capture(
        fs,
        &store,
        "5.2.3".into(),
        crate::phpmyadmin::tests::worker(),
        Some(&package),
    )
    .unwrap();
    let mut txn = ConfigTxn::new(fs.clone());
    let pool = pma_pool_path("8.3");
    txn.stage(&pool, b"candidate PHP-FPM pool\n", 0o644, fixture.owner)
        .unwrap();
    txn.test(crate::site::php_test("8.3"));
    txn.apply_php_pool(crate::site::php_command("start", "8.3"), &pool, None)
        .unwrap();
    let service = |state| {
        Ok(Output {
            stdout: format!("Job=\nActiveState={state}\nType=notify\nNotifyAccess=main\n")
                .into_bytes(),
            ..output(0)
        })
    };
    let runner = ActionRunner::new([
        Ok(output(3)), // PHP-FPM was inactive.
        Ok(output(0)), // Validate the candidate pool.
        Ok(output(0)), // Mount storage.
        service("inactive"),
        Ok(output(0)), // Start PHP-FPM.
        service("active"),
        Ok(output(0)), // Detach storage.
        service("active"),
        Ok(output(0)), // Stop PHP-FPM.
        service("inactive"),
    ]);
    txn.set_phpmyadmin_activation(activation);
    let error = txn
        .apply_inner(&runner, deadline(), &RecoveryHealth::default(), {
            let release = release.clone();
            let pool = pool.clone();
            move |fs, path| {
                assert_eq!(
                    fs.phpmyadmin_store().unwrap().current().unwrap().as_deref(),
                    Some("5.2.3")
                );
                assert!(release.is_dir());
                assert!(fs.path_exists(&pool).unwrap());
                Err(journal_error(
                    path,
                    io::Error::other("injected commit failure"),
                ))
            }
        })
        .await
        .unwrap_err();
    readiness.await.unwrap();
    assert!(
        matches!(&error, ConfigError::Journal { source, .. } if source.to_string() == "injected commit failure"),
        "{error:?}"
    );
    assert_eq!(store.current().unwrap(), None);
    assert_eq!(std::fs::metadata(&state).unwrap().mode() & 0o777, 0o700);
    assert!(!state.join("pma-tmp").exists());
    assert!(!release.exists());
    assert!(!fs.path_exists(&pool).unwrap());
    assert!(fs.journals().unwrap().is_empty());
    assert_eq!(runner.calls()[8].args, ["stop", "php8.3-fpm.service"]);
}

struct Fixture {
    dir: TempDir,
    fs: FsRoot,
    owner: Owner,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let fixture = Self {
            fs: FsRoot::new(dir.path()).unwrap(),
            dir,
            owner: Owner {
                uid: geteuid().as_raw(),
                gid: getegid().as_raw(),
            },
        };
        for path in [
            "/etc/nginx/lpanel/sites",
            "/config",
            "/etc/php/8.3/fpm/pool.d",
            "/var/lib/lpanel/backups",
        ] {
            fs::create_dir_all(fixture.path(path)).unwrap();
        }
        fs::set_permissions(
            fixture.path("/var/lib/lpanel/backups"),
            PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        fixture
            .fs
            .write_atomic(NGINX, OLD_NGINX, 0o640, fixture.owner)
            .unwrap();
        fixture
            .fs
            .write_atomic(PHP, OLD_PHP, 0o600, fixture.owner)
            .unwrap();
        fixture
    }

    fn path(&self, path: &str) -> PathBuf {
        self.dir.path().join(path.strip_prefix('/').unwrap())
    }

    fn stage(&self, txn: &mut ConfigTxn) {
        txn.stage(NGINX, b"new nginx", 0o644, self.owner).unwrap();
        txn.stage(PHP, b"new PHP", 0o644, self.owner).unwrap();
        txn.stage(NEW_SITE, b"new site", 0o644, self.owner).unwrap();
    }

    fn assert_restored(&self) {
        for (path, bytes, mode) in [(NGINX, OLD_NGINX, 0o640), (PHP, OLD_PHP, 0o600)] {
            let path = self.path(path);
            assert_eq!(fs::read(&path).unwrap(), bytes);
            let attrs = fs::metadata(path).unwrap();
            assert_eq!(
                (attrs.mode() & 0o7777, attrs.uid(), attrs.gid()),
                (mode, self.owner.uid, self.owner.gid)
            );
        }
        assert_eq!(
            fs::symlink_metadata(self.path(NEW_SITE))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }
}

fn command(program: &str, args: &[&str]) -> Command {
    Command::new(program, TIMEOUT).args(args.iter().copied())
}

#[tokio::test]
async fn legacy_site_reload_recovery_starts_a_failed_unit_and_requires_a_fastcgi_reply() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    txn.stage_removal(PHP).unwrap();
    txn.stage(HOSTED_SITE, b"candidate", 0o644, fixture.owner)
        .unwrap();
    txn.test(crate::site::php_test("8.3"));
    txn.test(command("/usr/sbin/nginx", &["-t"]));
    txn.apply_php_pool(
        crate::site::php_command("reload", "8.3"),
        Path::new(PHP),
        None,
    )
    .unwrap();
    txn.reload_for(crate::site::nginx_command("reload"), [HOSTED_SITE])
        .unwrap();
    txn.set_service_timeout(Duration::from_millis(500));
    let fs = &fixture.fs;
    let mut journal = plan_journal(
        fs,
        &txn.files,
        &txn.reloads,
        &txn.tests,
        JournalEffects::default(),
        deadline(),
    )
    .unwrap();
    let path = fs
        .create_journal(&journal.encode(fs, Path::new(JOURNAL_DIR)).unwrap(), false)
        .unwrap();
    journal = install(
        fs,
        &path,
        journal,
        txn.files,
        deadline(),
        FsRoot::copy_backup,
        StagedFile::write,
    )
    .unwrap();
    for service in journal.services.iter_mut().flatten() {
        service.was_active = Some(!service.is_nginx());
    }
    journal.reloads_started = Some(1);
    journal.store(fs, &path).unwrap();
    assert!(!fixture.path(PHP).exists());

    let state = |properties: &str| Output {
        stdout: properties.as_bytes().to_vec(),
        ..output(0)
    };
    let active = state(&format!(
        "Job=\nActiveState=active\nMainPID={}\nType=notify\nNotifyAccess=main\n",
        std::process::id()
    ));
    let failed = state("Job=\nActiveState=failed\nMainPID=0\n");
    let inactive_nginx = state("Job=\nActiveState=inactive\n");
    let runner = Arc::new(HostedRunner::new(
        fixture.dir.path(),
        [
            output(0), // restored nginx validation
            failed,
            output(0), // restored PHP validation
            output(0), // start the previously active PHP service
            active.clone(),
            inactive_nginx.clone(),
            output(0),
            active.clone(),
            output(0),
            output(0), // reload PHP with a working probe
            active.clone(),
            active,
            inactive_nginx,
        ],
    ));
    fs::write(
        fixture.path(&format!("/proc/{}/maps", std::process::id())),
        b"master address space",
    )
    .unwrap();
    runner.services.leave_next_php_probe_unresponsive("8.3");

    let report = recover(fs.clone(), runner.clone()).await;
    assert_eq!(fs::read(fixture.path(PHP)).unwrap(), OLD_PHP);
    assert_eq!(runner.services.php_version().as_deref(), Some("8.3"));
    assert_eq!(report.service_errors.len(), 1, "{report:?}");
    assert!(
        report.service_errors[0]
            .message
            .contains("serving FastCGI pings")
    );
    assert!(
        !fixture
            .path("/etc/php/8.3/fpm/pool.d/lpanel-probe.conf")
            .exists()
    );
    assert_eq!(fs.journals().unwrap(), std::slice::from_ref(&path));
    let retained = Journal::load(fs, &path).unwrap();
    assert_eq!(retained.recovery_php_probes.len(), 1);

    let report = recover(fs.clone(), runner.clone()).await;
    assert!(report.service_errors.is_empty(), "{report:?}");
    assert!(fs.journals().unwrap().is_empty());
    let calls = runner.calls();
    let actions: Vec<_> = calls
        .iter()
        .filter_map(|call| match call.args.as_slice() {
            [action, unit] if unit == "php8.3-fpm.service" => action.to_str(),
            _ => None,
        })
        .collect();
    assert_eq!(actions, ["start", "reload"]);
}

fn output(code: i32) -> Output {
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: Vec::new(),
        stderr: if code == 0 {
            Vec::new()
        } else {
            b"config rejected".to_vec()
        },
    }
}

#[tokio::test]
async fn startup_finishes_tls_snapshot_cleanup_without_replaying_terminal_journals() {
    const KEY: &str = "/etc/lpanel/ssl/example.com/privkey.pem";
    const OLD_KEY: &[u8] = b"old private key";
    const NEW_KEY: &[u8] = b"new private key";

    for (phase, live_key) in [(Phase::Committed, NEW_KEY), (Phase::RolledBack, OLD_KEY)] {
        let fixture = Fixture::new();
        fs::create_dir_all(fixture.path("/etc/lpanel/ssl/example.com")).unwrap();
        fixture
            .fs
            .write_atomic(KEY, OLD_KEY, 0o600, fixture.owner)
            .unwrap();
        let mut txn = ConfigTxn::new(fixture.fs.clone());
        txn.stage(KEY, NEW_KEY, 0o600, fixture.owner).unwrap();
        txn.reload(command("systemctl", &["reload", "nginx.service"]));
        let (path, journal) = prepare(&fixture.fs, &txn.files, &txn.reloads, deadline()).unwrap();
        let mut journal = install(
            &fixture.fs,
            &path,
            journal,
            txn.files,
            deadline(),
            FsRoot::copy_backup,
            StagedFile::write,
        )
        .unwrap();
        let backup = journal.tls_key_snapshots().next().unwrap();
        if phase == Phase::RolledBack {
            fixture.fs.restore_backup(backup).unwrap();
        }
        journal.phase = phase;
        journal.reloads_started = Some(1);
        journal.store(&fixture.fs, &path).unwrap();
        let snapshot = fs::read_dir(fixture.path("/var/lib/lpanel-agent/config-backups"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
            .join("privkey.pem");
        assert_eq!(fs::read(&snapshot).unwrap(), OLD_KEY);
        let runner = Arc::new(FakeRunner::default());
        let report = recover(fixture.fs.clone(), runner.clone()).await;
        assert!(report.service_errors.is_empty(), "{report:?}");
        assert_eq!(fs::read(fixture.path(KEY)).unwrap(), live_key);
        assert!(!snapshot.exists());
        assert!(fixture.fs.journals().unwrap().is_empty());
        assert!(runner.calls().is_empty());
    }
}

#[tokio::test]
async fn site_recovery_rolls_back_configuration_even_when_the_docroot_was_published() {
    for (phase, published, recorded, replaced_web) in [
        (Phase::Applied, false, false, false),
        (Phase::Applied, true, false, false),
        (Phase::PublishingSite, true, false, false),
        (Phase::PublishingSite, true, true, false),
        (Phase::PublishingSite, true, true, true),
    ] {
        let fixture = Fixture::new();
        let owner = if geteuid().is_root() {
            Owner {
                uid: 23001,
                gid: 23001,
            }
        } else {
            fixture.owner
        };
        let site = SiteDocroot {
            user: "alice".into(),
            domain: "new.example.com".into(),
            owner,
            web_gid: owner.gid,
        };
        fs::create_dir(fixture.path("/home")).unwrap();
        fixture
            .fs
            .create_account_home(&site.user, owner, site.web_gid)
            .unwrap();

        let mut txn = ConfigTxn::new(fixture.fs.clone());
        fixture.stage(&mut txn);
        txn.reload(command("systemctl", &["reload", "nginx.service"]));
        let (path, mut journal) =
            prepare(&fixture.fs, &txn.files, &txn.reloads, deadline()).unwrap();
        journal.version = SITE_DOCROOT_JOURNAL_VERSION;
        journal.site_docroot = Some(site.clone());
        journal.store(&fixture.fs, &path).unwrap();
        let mut journal = install(
            &fixture.fs,
            &path,
            journal,
            txn.files,
            deadline(),
            FsRoot::copy_backup,
            StagedFile::write,
        )
        .unwrap();
        journal.phase = phase;
        journal.reloads_started = Some(1);
        if recorded {
            journal.site_publication = Some(site.publication(&fixture.fs, &path).unwrap());
        }
        journal.store(&fixture.fs, &path).unwrap();
        let web = fixture.path("/home/alice/web");
        let renamed = web.with_file_name("renamed-web");
        if published {
            site.publish(&fixture.fs, &path).unwrap();
        }
        if published && (!recorded || replaced_web) {
            // A tenant can move and edit its own files immediately after publication.
            fs::rename(&web, &renamed).unwrap();
            fs::write(
                renamed.join("new.example.com/public_html/index.html"),
                b"tenant file",
            )
            .unwrap();
            if replaced_web {
                std::os::unix::fs::symlink(&renamed, &web).unwrap();
            }
        } else if recorded {
            fs::set_permissions(&web, PermissionsExt::from_mode(0o700)).unwrap();
        }
        let active = || Output {
            stdout: b"ActiveState=active\nJob=\n".to_vec(),
            ..output(0)
        };
        let runner = Arc::new(HostedRunner::new(
            fixture.dir.path(),
            [output(0), active(), output(0), active()],
        ));

        let result = recover(fixture.fs.clone(), runner.clone()).await;
        assert!(result.service_errors.is_empty(), "{result:?}");
        fixture.assert_restored();
        assert_eq!(
            runner.calls()[2],
            command("systemctl", &["reload", "nginx.service"])
        );
        assert!(fixture.fs.journals().unwrap().is_empty());
        assert_eq!(
            fs::read_dir(fixture.path("/home/.lpanel-site-staging"))
                .unwrap()
                .count(),
            usize::from(recorded && !replaced_web)
        );
        if published && (!recorded || replaced_web) {
            assert_eq!(
                fs::read(renamed.join("new.example.com/public_html/index.html")).unwrap(),
                b"tenant file"
            );
        } else {
            assert!(!web.join("new.example.com").exists());
        }
        if replaced_web {
            assert_eq!(fs::read_link(&web).unwrap(), renamed);
        }
    }
}

#[tokio::test]
async fn startup_reconciles_written_nginx_config_without_an_apply_command() {
    for startup in [false, true] {
        let fixture = Fixture::new();
        let old = crate::command::test_support::INITIAL_GENERATION;
        fs::write(fixture.path(NGINX_PROBE_CONFIG), nginx_probe_config(old)).unwrap();
        let mut txn = ConfigTxn::new(fixture.fs.clone());
        txn.stage(HOSTED_SITE, b"new site", 0o644, fixture.owner)
            .unwrap();
        txn.reload_for(
            Command::new("/usr/bin/systemctl", Duration::from_millis(250))
                .args(["reload", "nginx.service"]),
            [HOSTED_SITE],
        )
        .unwrap();
        let generation = txn.stage_nginx_probe().unwrap();
        let (path, mut journal) =
            prepare(&fixture.fs, &txn.files, &txn.reloads, deadline()).unwrap();
        if startup {
            journal.services.as_mut().unwrap()[0].was_active = Some(false);
        }
        let journal = install(
            &fixture.fs,
            &path,
            journal,
            txn.files,
            deadline(),
            FsRoot::copy_backup,
            StagedFile::write,
        )
        .unwrap();
        assert_eq!(journal.started(), 0);

        let active = || Output {
            stdout: b"ActiveState=active\nJob=\n".to_vec(),
            ..output(0)
        };
        // An independent nginx start has loaded the written files.
        let runner = Arc::new(HostedRunner::new(
            fixture.dir.path(),
            [output(0), active(), output(0), active()],
        ));
        if startup {
            let report = recover(fixture.fs.clone(), runner.clone()).await;
            assert!(report.service_errors.is_empty(), "{report:?}");
        } else {
            let health = RecoveryHealth::default();
            assert!(
                rollback(&fixture.fs, &path, runner.as_ref(), &health, &[], None)
                    .await
                    .is_empty()
            );
            assert!(health.report().await.service_errors.is_empty());
        }
        let served = runner.services.served_generations();
        if startup {
            assert_eq!(runner.calls()[2].args, ["restart", "nginx.service"]);
            assert_ne!(served.first(), Some(&generation));
            assert_eq!(served.last().map(String::as_str), Some(old));
        } else {
            assert_eq!(runner.calls().len(), 1);
            assert!(served.is_empty());
        }
        assert!(fixture.fs.journals().unwrap().is_empty());
        assert!(!fixture.path(HOSTED_SITE).exists());
    }
}

#[tokio::test]
async fn live_rollback_keeps_the_journal_if_restart_is_unconfirmed() {
    let fixture = Fixture::new();
    let health = RecoveryHealth::default();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    txn.stage(HOSTED_SITE, b"new site", 0o644, fixture.owner)
        .unwrap();
    txn.test(command("/usr/sbin/nginx", &["-t"]));
    txn.reload_for(
        Command::new("/usr/bin/systemctl", Duration::from_millis(300)).args([
            "reload",
            "--",
            "nginx.service",
        ]),
        [HOSTED_SITE],
    )
    .unwrap();
    let active = || Output {
        stdout: b"ActiveState=active\nJob=\n".to_vec(),
        ..output(0)
    };
    let runner = Arc::new(HostedRunner::new(
        fixture.dir.path(),
        [
            output(0), // validate baseline config
            output(0), // validate staged config
            output(0), // stage active state
            active(),
            output(1), // nginx apply may have started before the command failed
            output(0), // validate restored config
            active(),
            output(1), // rollback reload fails
            active(),  // settle before the fallback
            output(0), // fallback restart exits successfully, but the unit fails
            Output {
                stdout: b"ActiveState=failed\nJob=\n".to_vec(),
                ..output(0)
            },
        ],
    ));
    let result = txn.apply(runner.clone(), deadline(), health.clone()).await;
    assert!(matches!(result, Err(ConfigError::Rollback { failures, .. })
        if matches!(failures.as_slice(), [ConfigError::ServiceUnsettled(_)])));
    let calls = runner.calls();
    assert_eq!(calls[7].args, ["reload", "nginx.service"]);
    assert_eq!(calls[9].args, ["restart", "nginx.service"]);
    assert!(!fixture.path(HOSTED_SITE).exists());
    assert_eq!(fixture.fs.journals().unwrap().len(), 1);
    let errors = health.report().await.service_errors;
    assert_eq!(errors[0].service, "nginx.service");
    assert!(
        errors[0]
            .message
            .contains("no confirmed restart completion")
    );
}

#[tokio::test]
async fn alias_commit_failure_restarts_nginx_when_the_restored_generation_does_not_load() {
    for retry_on_startup in [false, true] {
        let fixture = Fixture::new();
        let old_vhost = b"server_name new.example.com old.example.com;\n";
        fs::write(fixture.path(HOSTED_SITE), old_vhost).unwrap();
        let mut txn = ConfigTxn::new(fixture.fs.clone());
        txn.stage(
            HOSTED_SITE,
            b"server_name new.example.com;\n",
            0o644,
            fixture.owner,
        )
        .unwrap();
        txn.nginx_alias_update();
        txn.test(command("/usr/sbin/nginx", &["-t"]));
        txn.reload_for(
            Command::new("/usr/bin/systemctl", Duration::from_millis(300))
                .args(["reload", "nginx.service"]),
            [HOSTED_SITE],
        )
        .unwrap();

        let active = || Output {
            stdout: b"ActiveState=active\nJob=\n".to_vec(),
            ..output(0)
        };
        let runner = Arc::new(HostedRunner::new(
            fixture.dir.path(),
            [
                output(0), // validate baseline
                output(0), // validate candidate
                output(0), // snapshot activity
                active(),
                output(0), // load candidate
                active(),
                output(0), // validate restored files
                active(),
                output(0), // successful signal, stale live generation
                active(),
                output(i32::from(retry_on_startup)), // live restart fallback
            ]
            .into_iter()
            .chain(
                retry_on_startup
                    .then(|| {
                        [
                            output(0),
                            active(),
                            output(1),
                            active(),
                            output(0),
                            active(),
                        ]
                    })
                    .into_iter()
                    .flatten(),
            )
            .chain((!retry_on_startup).then(active)),
        ));
        let old_generation = nginx_generation(&fixture.fs).unwrap();
        let commit_runner = runner.clone();
        let health = RecoveryHealth::default();
        let error = txn
            .apply_inner(runner.as_ref(), deadline(), &health, move |fs, path| {
                let candidate = nginx_generation(fs)?;
                assert_eq!(
                    commit_runner.services.served_generations().last(),
                    Some(&candidate)
                );
                commit_runner.services.reject_nginx_reloads(1);
                Err(journal_error(
                    path,
                    io::Error::other("injected commit failure"),
                ))
            })
            .await
            .unwrap_err();

        assert_eq!(fs::read(fixture.path(HOSTED_SITE)).unwrap(), old_vhost);
        assert_eq!(runner.calls()[10].args, ["restart", "nginx.service"]);
        if retry_on_startup {
            assert!(matches!(error, ConfigError::Rollback { .. }));
            assert!(!fixture.fs.journals().unwrap().is_empty());
            let report = recover(fixture.fs.clone(), runner.clone()).await;
            assert!(report.service_errors.is_empty(), "{report:?}");
            assert_eq!(runner.calls()[15].args, ["restart", "nginx.service"]);
        } else {
            assert!(health.report().await.service_errors.is_empty());
        }
        assert_eq!(
            runner.services.served_generations().last(),
            Some(&old_generation)
        );
        assert!(fixture.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn site_tools_commit_failure_restarts_nginx_with_the_protected_generation() {
    let fixture = Fixture::new();
    let protected = b"auth_basic private;\n";
    fs::write(fixture.path(HOSTED_SITE), protected).unwrap();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    txn.stage(HOSTED_SITE, b"auth_basic off;\n", 0o644, fixture.owner)
        .unwrap();
    txn.site_tools_update();
    txn.test(command("/usr/sbin/nginx", &["-t"]));
    txn.reload_for(
        Command::new("/usr/bin/systemctl", Duration::from_secs(1))
            .args(["reload", "nginx.service"]),
        [HOSTED_SITE],
    )
    .unwrap();
    let active = || Output {
        stdout: b"ActiveState=active\nJob=\n".to_vec(),
        ..output(0)
    };
    let runner = Arc::new(HostedRunner::new(
        fixture.dir.path(),
        [
            output(0),
            output(0),
            output(0),
            active(),
            output(0),
            active(),
            output(0),
            active(),
            output(1),
            active(),
            output(0),
            active(),
        ],
    ));
    let old_generation = nginx_generation(&fixture.fs).unwrap();
    let commit_runner = runner.clone();
    let previous_generation = old_generation.clone();
    let health = RecoveryHealth::default();
    let error = txn
        .apply_inner(runner.as_ref(), deadline(), &health, move |fs, path| {
            let candidate = nginx_generation(fs)?;
            assert_ne!(candidate, previous_generation);
            assert_eq!(
                commit_runner.services.served_generations().last(),
                Some(&candidate)
            );
            Err(journal_error(
                path,
                io::Error::other("injected commit failure"),
            ))
        })
        .await
        .unwrap_err();

    assert!(!matches!(error, ConfigError::Rollback { .. }), "{error}");
    assert_eq!(fs::read(fixture.path(HOSTED_SITE)).unwrap(), protected);
    assert_eq!(runner.calls()[8].args, ["reload", "nginx.service"]);
    assert_eq!(runner.calls()[10].args, ["restart", "nginx.service"]);
    assert_eq!(
        runner.services.served_generations().last(),
        Some(&old_generation)
    );
    assert!(fixture.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn rejects_missing_validation_or_reload_before_making_changes() {
    for (with_test, with_reload, missing) in [
        (false, false, "config test"),
        (false, true, "config test"),
        (true, false, "reload"),
    ] {
        let fixture = Fixture::new();
        let mut txn = ConfigTxn::new(fixture.fs.clone());
        fixture.stage(&mut txn);
        if with_test {
            txn.test(command("nginx", &["-t"]));
        }
        if with_reload {
            txn.reload(command("systemctl", &["reload", "nginx"]));
        }
        let runner = Arc::new(FakeRunner::default());

        assert!(matches!(
            txn.apply(runner.clone(), deadline(), RecoveryHealth::default()).await,
            Err(ConfigError::MissingCommand(phase)) if phase == missing
        ));
        assert!(runner.calls().is_empty());
        assert!(
            !fixture
                .path("/var/lib/lpanel-agent/config-backups")
                .exists()
        );
        fixture.assert_restored();
    }
}

#[tokio::test]
async fn rejects_an_unreadable_reload_before_writing_live_files() {
    let fixture = Fixture::new();
    let original = fs::metadata(fixture.path(NGINX)).unwrap();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    txn.test(command("nginx", &["-t"]));
    txn.reload(Command::new("systemctl", Duration::ZERO).args(["reload", "nginx"]));
    let runner = Arc::new(FakeRunner::default());

    assert!(matches!(
        txn.apply(runner.clone(), deadline(), RecoveryHealth::default()).await,
        Err(ConfigError::Journal { source, .. })
        if source.to_string() == "invalid journal reload command"
    ));
    assert!(runner.calls().is_empty());
    assert!(fixture.fs.journals().unwrap().is_empty());
    assert_eq!(
        fs::metadata(fixture.path(NGINX)).unwrap().ino(),
        original.ino()
    );
    fixture.assert_restored();
}

#[tokio::test]
async fn rejects_a_journal_whose_updated_record_would_exceed_the_read_limit() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    txn.stage(NEW_SITE, b"new site", 0o644, fixture.owner)
        .unwrap();
    txn.test(command("nginx", &["-t"]));
    txn.reload(Command::new("/usr/bin/printf", TIMEOUT).args([""]));
    let (path, mut journal) = prepare(&fixture.fs, &txn.files, &txn.reloads, deadline()).unwrap();
    let initial_len = fixture.fs.read_journal(&path).unwrap().len();
    remove_journal(&fixture.fs, &path).unwrap();

    // Each byte 120 adds four JSON bytes including its comma, except the last.
    let padding = vec![b'x'; (MAX_JOURNAL_BYTES - initial_len + 1) / 4];
    journal.reloads[0].args[0] = padding.clone();
    assert!(journal.encode(&fixture.fs, &path).unwrap().len() <= MAX_JOURNAL_BYTES);
    txn.reloads[0].command.args[0] = OsString::from_vec(padding);
    let runner = Arc::new(FakeRunner::default());
    assert!(matches!(
        txn.apply(runner.clone(), deadline(), RecoveryHealth::default()).await,
        Err(ConfigError::Journal { source, .. })
        if source.to_string() == "transaction journal exceeds size limit"
    ));
    assert!(runner.calls().is_empty());
    assert!(fixture.fs.journals().unwrap().is_empty());
    fixture.assert_restored();
}

#[test]
fn full_rewrite_of_40000_site_and_pool_pairs_has_a_replayable_journal() {
    let fixture = Fixture::new();
    let boot_id = fixture.path(BOOT_ID_PATH);
    fs::create_dir_all(boot_id.parent().unwrap()).unwrap();
    fs::write(boot_id, "b66b4bd0-60ce-4faf-ad43-d364c421a621\n").unwrap();
    let mut txn = ConfigTxn::for_rebuild(fixture.fs.clone());
    let mut vhosts = Vec::new();
    let mut pools = Vec::new();
    for index in 0..40_000 {
        let vhost = format!("{SITES_DIR}/site{index:05}.hosting.example.com.conf");
        let pool = pool_path(&format!("tenant{index:05}"), "8.3");
        for path in [Path::new(&vhost), pool.as_path()] {
            fs::write(fixture.path(path.to_str().unwrap()), []).unwrap();
            txn.stage(path, b"updated config", 0o644, fixture.owner)
                .unwrap();
        }
        vhosts.push(vhost);
        pools.push(pool);
    }
    txn.test(crate::site::php_test("8.3"));
    txn.test(command("/usr/sbin/nginx", &["-t"]));
    txn.reload_for(crate::site::php_command("restart", "8.3"), pools)
        .unwrap();
    txn.reload_for(crate::site::nginx_command("restart"), vhosts)
        .unwrap();
    fs::write(
        fixture.path(NGINX_PROBE_CONFIG),
        nginx_probe_config(crate::command::test_support::INITIAL_GENERATION),
    )
    .unwrap();
    txn.stage_nginx_probe().unwrap();
    let mut journal = plan_journal(
        &fixture.fs,
        &txn.files,
        &txn.reloads,
        &txn.tests,
        JournalEffects {
            rebuild: true,
            ..JournalEffects::default()
        },
        Instant::now() + Duration::from_secs(60),
    )
    .unwrap();
    assert!(
        !fixture
            .path("/var/lib/lpanel-agent/config-backups")
            .exists()
    );

    let bytes = journal.encode(&fixture.fs, Path::new(JOURNAL_DIR)).unwrap();
    assert!(bytes.len() > MAX_JOURNAL_BYTES);
    let path = fixture.fs.create_journal(&bytes, true).unwrap();
    journal.backups_ready = true;
    journal.phase = Phase::Applied;
    journal.reloads_started = Some(journal.reloads.len());
    for service in journal.services.iter_mut().flatten() {
        service.was_active = Some(true);
    }
    journal.store(&fixture.fs, &path).unwrap();
    let recovered = Journal::load(&fixture.fs, &path).unwrap();
    assert_eq!(recovered.written_backups().len(), 80_001);
    assert_eq!(recovered.started(), 2);
}

#[test]
fn rebuild_recovery_skips_file_restore_if_bulk_writes_never_started() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::for_rebuild(fixture.fs.clone());
    txn.stage_rendered(
        Path::new(NGINX),
        |_| Err(io::Error::other("interrupted before the first live write")),
        0o644,
        fixture.owner,
    )
    .unwrap();
    let journal = plan_journal(
        &fixture.fs,
        &txn.files,
        &[],
        &[],
        JournalEffects {
            rebuild: true,
            ..JournalEffects::default()
        },
        deadline(),
    )
    .unwrap();
    let bytes = journal.encode(&fixture.fs, Path::new(JOURNAL_DIR)).unwrap();
    let path = fixture.fs.create_journal(&bytes, true).unwrap();
    assert!(
        install(
            &fixture.fs,
            &path,
            journal,
            txn.files,
            deadline(),
            FsRoot::copy_backup,
            StagedFile::write,
        )
        .is_err()
    );
    let mut journal = Journal::load(&fixture.fs, &path).unwrap();
    assert!(journal.backups_ready);
    assert!(journal.written_backups().is_empty());
    let live = fixture.path(NGINX);
    let inode = fs::metadata(&live).unwrap().ino();
    assert!(
        restore(&fixture.fs, &path, &mut journal, None)
            .unwrap()
            .is_empty()
    );
    assert_eq!(fs::metadata(live).unwrap().ino(), inode);
}

#[tokio::test]
async fn retries_parent_sync_for_config_backup_directory() {
    assert_directory_sync_retried(false, NGINX, CONFIG_BACKUPS).await;
}

#[tokio::test]
async fn retries_parent_sync_for_rebuild_backup_directory() {
    assert_directory_sync_retried(true, NGINX, CONFIG_BACKUPS).await;
}

#[tokio::test]
async fn retries_parent_sync_for_config_journal_directory() {
    assert_directory_sync_retried(false, NEW_SITE, JOURNAL_DIR).await;
}

async fn assert_directory_sync_retried(rebuild: bool, target: &str, directory: &'static str) {
    let fixture = Fixture::new();
    let child = directory.rsplit('/').next().unwrap();
    let transaction = || {
        let mut txn = if rebuild {
            ConfigTxn::for_rebuild(fixture.fs.clone())
        } else {
            ConfigTxn::new(fixture.fs.clone())
        };
        txn.stage(target, b"new config", 0o644, fixture.owner)
            .unwrap();
        if !rebuild {
            txn.test(command("nginx", &["-t"]));
            txn.reload(command("systemctl", &["reload", "nginx"]));
        }
        txn
    };
    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(0))]));
    assert!(!fixture.path(directory).exists());

    for attempt in 1..=2 {
        fixture.fs.fail_next_protected_directory_parent_sync(child);
        let result = transaction()
            .apply(runner.clone(), deadline(), RecoveryHealth::default())
            .await;
        let Err(error) = result else {
            panic!("attempt {attempt} succeeded despite a sync failure for {directory}");
        };
        assert!(
            error
                .to_string()
                .contains("injected protected directory sync failure")
        );
        assert!(fixture.path(directory).is_dir());
        assert!(
            fs::read_dir(fixture.path(directory))
                .unwrap()
                .next()
                .is_none()
        );
        assert!(runner.calls().is_empty());
        fixture.assert_restored();
    }

    transaction()
        .apply(runner, deadline(), RecoveryHealth::default())
        .await
        .unwrap();
    assert_eq!(fs::read(fixture.path(target)).unwrap(), b"new config");
    assert!(fixture.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn failing_nginx_test_restores_every_file_byte_for_byte() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    let nginx_test = command("nginx", &["-t"]);
    txn.test(nginx_test.clone());
    txn.reload(command("systemctl", &["reload", "nginx"]));
    let runner = Arc::new(FakeRunner::new([Ok(output(1)), Ok(output(0))]));

    let error = txn
        .apply(runner.clone(), deadline(), RecoveryHealth::default())
        .await
        .unwrap_err();
    assert!(
        matches!(error, ConfigError::CommandExit { phase: "config test", output, .. }
        if output.status.code() == Some(1) && output.stderr == b"config rejected")
    );
    assert_eq!(runner.calls(), [nginx_test.clone(), nginx_test]);
    fixture.assert_restored();
    assert!(fixture.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn successful_validation_and_reload_keep_changes() {
    let fixture = Fixture::new();
    let original = fs::File::open(fixture.path(NGINX)).unwrap();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    let tests = [command("nginx", &["-t"]), command("php-fpm8.3", &["-t"])];
    let reload = command("systemctl", &["reload", "nginx"]);
    for test in &tests {
        txn.test(test.clone());
    }
    txn.reload(reload.clone());
    let runner = Arc::new(FakeRunner::new((0..3).map(|_| Ok(output(0)))));

    txn.apply(runner.clone(), deadline(), RecoveryHealth::default())
        .await
        .unwrap();
    assert_eq!(runner.calls(), [tests[0].clone(), tests[1].clone(), reload]);
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), b"new nginx");
    assert_eq!(fs::read(fixture.path(PHP)).unwrap(), b"new PHP");
    assert_eq!(fs::read(fixture.path(NEW_SITE)).unwrap(), b"new site");
    assert_eq!(original.metadata().unwrap().nlink(), 0);
    assert!(fixture.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn failed_write_rolls_back_earlier_writes_and_only_validates_restored_config() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    txn.stage(NGINX, b"new nginx", 0o640, fixture.owner)
        .unwrap();
    txn.stage(PHP, b"invalid mode", 0o10000, fixture.owner)
        .unwrap();
    txn.test(command("nginx", &["-t"]));
    txn.reload(command("systemctl", &["reload", "nginx"]));
    let runner = Arc::new(FakeRunner::new([Ok(output(0))]));

    assert!(matches!(
        txn.apply(runner.clone(), deadline(), RecoveryHealth::default())
            .await,
        Err(ConfigError::File {
            action: "write",
            ..
        })
    ));
    assert_eq!(runner.calls(), [command("nginx", &["-t"])]);
    fixture.assert_restored();
}

#[tokio::test]
async fn storage_full_during_later_write_restores_independent_bytes() {
    let fixture = Fixture::new();
    let nginx_path = fixture.path(NGINX);
    let original = fs::File::open(&nginx_path).unwrap();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);

    txn.reload(command("systemctl", &["reload", "nginx"]));
    let (path, journal) = prepare(&fixture.fs, &txn.files, &txn.reloads, deadline()).unwrap();
    let result = install(
        &fixture.fs,
        &path,
        journal,
        txn.files,
        deadline(),
        FsRoot::copy_backup,
        |file, staging_fs, backup| {
            if file.path == Path::new(PHP) {
                assert_eq!(fs::read(&nginx_path).unwrap(), b"new nginx");
                return Err(io::Error::from_raw_os_error(
                    nix::errno::Errno::ENOSPC as i32,
                ));
            }
            file.write(staging_fs, backup)
        },
    );

    assert!(
        matches!(result, Err(ConfigError::File { action: "write", path, source })
        if path == Path::new(PHP) && source.kind() == io::ErrorKind::StorageFull)
    );
    let runner = FakeRunner::new([Ok(output(0))]);
    assert!(
        rollback(
            &fixture.fs,
            &path,
            &runner,
            &RecoveryHealth::default(),
            &[],
            None
        )
        .await
        .is_empty()
    );
    assert_eq!(runner.calls(), [command("nginx", &["-t"])]);
    fixture.assert_restored();
    let restored = fs::metadata(&nginx_path).unwrap();
    assert_ne!(restored.ino(), original.metadata().unwrap().ino());
    assert_eq!(restored.nlink(), 1);
}

#[tokio::test]
async fn replacing_a_directory_after_backup_cannot_redirect_a_live_write() {
    let fixture = Fixture::new();
    let (txn, path, journal) = pending(&fixture);
    let php_path = fixture.path(PHP);
    let php_dir = php_path.parent().unwrap();
    let original_dir = php_dir.with_file_name("original-pools");

    let result = install(
        &fixture.fs,
        &path,
        journal,
        txn.files,
        deadline(),
        FsRoot::copy_backup,
        |file, root, backup| {
            if file.path == Path::new(PHP) {
                fs::rename(php_dir, &original_dir).unwrap();
                fs::create_dir(php_dir).unwrap();
                fs::write(&php_path, b"replacement directory's config").unwrap();
            }
            file.write(root, backup)
        },
    );
    assert!(
        matches!(result, Err(ConfigError::File { action: "write", path, .. })
        if path == Path::new(PHP))
    );
    assert_eq!(
        fs::read(&php_path).unwrap(),
        b"replacement directory's config"
    );
    assert_eq!(
        fs::read(original_dir.join(php_path.file_name().unwrap())).unwrap(),
        OLD_PHP
    );

    let runner = FakeRunner::default();
    assert!(
        matches!(rollback(&fixture.fs, &path, &runner, &RecoveryHealth::default(), &[], None).await.as_slice(),
        [ConfigError::File { action: "restore", path, .. }] if path == Path::new(PHP))
    );
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), OLD_NGINX);
    assert_eq!(
        fs::read(&php_path).unwrap(),
        b"replacement directory's config"
    );
    assert_eq!(fixture.fs.journals().unwrap(), [path]);
    assert!(runner.calls().is_empty());
}

#[tokio::test]
async fn failed_reload_retries_attempted_reloads_and_reports_recovery_errors() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    let test = command("nginx", &["-t"]);
    let nginx = command("systemctl", &["reload", "nginx"]);
    let php = command("systemctl", &["reload", "php8.3-fpm"]);
    txn.test(test.clone());
    txn.reload(nginx.clone());
    txn.reload(php.clone());
    txn.reload(command("systemctl", &["reload", "never-started"]));
    let runner = Arc::new(FakeRunner::new([
        Ok(output(0)),
        Ok(output(0)),
        Err(io::ErrorKind::TimedOut.into()),
        Ok(output(0)),
        Ok(output(1)),
        Ok(output(0)),
    ]));

    let ConfigError::Rollback { cause, failures } = txn
        .apply(runner.clone(), deadline(), RecoveryHealth::default())
        .await
        .unwrap_err()
    else {
        panic!("expected a rollback failure");
    };
    assert!(
        matches!(*cause, ConfigError::Command { phase: "reload", source, .. } if source.kind() == io::ErrorKind::TimedOut)
    );
    assert!(matches!(
        failures.as_slice(),
        [ConfigError::CommandExit {
            phase: "rollback reload",
            ..
        }]
    ));
    assert_eq!(
        runner.calls(),
        [
            test.clone(),
            nginx,
            php,
            test,
            command("systemctl", &["reload-or-restart", "nginx"]),
            command("systemctl", &["reload-or-restart", "php8.3-fpm"])
        ]
    );
    fixture.assert_restored();
}

#[tokio::test]
async fn live_rollback_blocks_reloads_and_new_writes_when_restored_validation_fails() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    let nginx_test = command("nginx", &["-t"]);
    let php_test = command("php-fpm8.3", &["-t"]);
    let reload = command("systemctl", &["reload", "nginx"]);
    txn.test(nginx_test.clone());
    txn.test(php_test.clone());
    txn.reload_for(reload.clone(), [NGINX]).unwrap();
    let runner = Arc::new(FakeRunner::new(
        [0, 0, 1, 0, 1].map(|code| Ok(output(code))),
    ));
    let health = RecoveryHealth::default();

    let error = txn
        .apply(runner.clone(), deadline(), health.clone())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ConfigError::Rollback { cause, failures }
            if matches!(*cause, ConfigError::CommandExit { phase: "reload", .. })
                && matches!(failures.as_slice(), [ConfigError::CommandExit {
                    phase: "restored config test", program, ..
                }] if program == "php-fpm8.3")
    ));
    assert_eq!(
        runner.calls(),
        [
            nginx_test.clone(),
            php_test.clone(),
            reload.clone(),
            nginx_test.clone(),
            php_test.clone()
        ]
    );
    fixture.assert_restored();
    let [journal]: [PathBuf; 1] = fixture.fs.journals().unwrap().try_into().unwrap();
    let record = fixture.fs.read_journal(&journal).unwrap();

    let mut next = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut next);
    next.test(nginx_test.clone());
    next.reload(reload);
    let retry = Arc::new(FakeRunner::new([0, 1].map(|code| Ok(output(code)))));
    assert!(matches!(
        next.apply(retry.clone(), deadline(), health).await,
        Err(ConfigError::Rollback { .. })
    ));
    assert_eq!(retry.calls(), [nginx_test, php_test]);
    assert!(retry.probes.lock().unwrap().is_empty());
    assert_eq!(
        fixture.fs.journals().unwrap(),
        std::slice::from_ref(&journal)
    );
    assert_eq!(fixture.fs.read_journal(&journal).unwrap(), record);
    fixture.assert_restored();
}

#[tokio::test]
async fn failed_live_rollback_restart_updates_system_info_before_a_retry() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    txn.test(command("nginx", &["-t"]));
    txn.reload(command("systemctl", &["reload", "nginx", "php8.3-fpm"]));
    txn.reload(command("systemctl", &["reload", "never-started"]));
    let runner = Arc::new(FakeRunner::new([0, 1, 0, 1].map(|code| Ok(output(code)))));
    let health = RecoveryHealth::default();
    assert!(health.report().await.service_errors.is_empty());

    let error = txn
        .apply(runner.clone(), deadline(), health.clone())
        .await
        .unwrap_err();

    let ops = crate::Operations::new(fixture.fs.clone(), runner.clone(), health);
    let response = crate::dispatch_with_context(
        br#"{"id":"health","op":"system.info","params":{}}"#,
        deadline(),
        &ops,
    )
    .await;
    let response = serde_json::to_value(response).unwrap();
    let report = &response["result"]["health"];
    assert_eq!(report["status"], "degraded");
    let errors = report["recovery_errors"].as_array().unwrap();
    assert_eq!(errors.len(), 2);
    for (error, unit) in errors.iter().zip(["nginx", "php8.3-fpm"]) {
        assert_eq!(error["service"], unit);
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("rollback reload")
        );
    }
    assert!(matches!(error, ConfigError::Rollback { failures, .. }
        if matches!(failures.as_slice(), [ConfigError::CommandExit { phase: "rollback reload", .. }])));
    assert_eq!(
        runner.calls().last(),
        Some(&command(
            "systemctl",
            &["reload-or-restart", "nginx", "php8.3-fpm"]
        ))
    );
    fixture.assert_restored();
    assert_eq!(fixture.fs.journals().unwrap().len(), 1);
}

#[tokio::test]
async fn live_rollback_stops_an_inactive_service_started_by_the_transaction() {
    for validation_status in [0, 1] {
        let fixture = Fixture::new();
        let mut txn = ConfigTxn::new(fixture.fs.clone());
        fixture.stage(&mut txn);
        let validate = command("nginx", &["-t"]);
        let restart = command("systemctl", &["restart", "nginx"]);
        let later_reload = command("reload-php", &[]);
        txn.test(validate.clone());
        txn.reload(restart.clone());
        txn.reload(later_reload.clone());
        let mut results = vec![0, 0, 1, validation_status];
        let mut calls = vec![validate.clone(), restart, later_reload.clone(), validate];
        if validation_status == 0 {
            results.push(0);
            calls.push(later_reload);
        }
        results.push(0);
        calls.push(command("systemctl", &["stop", "nginx"]));
        let runner = Arc::new(FakeRunner::new(
            results.into_iter().map(|code| Ok(output(code))),
        ));
        runner.active.store(false, Ordering::SeqCst);

        let error = txn
            .apply(runner.clone(), deadline(), RecoveryHealth::default())
            .await
            .unwrap_err();
        match validation_status {
            0 => assert!(matches!(
                error,
                ConfigError::CommandExit {
                    phase: "reload",
                    ..
                }
            )),
            _ => assert!(matches!(error, ConfigError::Rollback { .. })),
        }
        assert_eq!(runner.calls(), calls);
        assert!(!runner.active.load(Ordering::SeqCst));
        fixture.assert_restored();
        assert_eq!(
            fixture.fs.journals().unwrap().len(),
            validation_status as usize
        );
    }
}

struct PartialRestoreRunner {
    runner: FakeRunner,
    nginx: Command,
    failed_reload: Command,
    nginx_path: PathBuf,
    php_dir: PathBuf,
    fs: FsRoot,
}

impl CommandRunner for PartialRestoreRunner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            if command == &self.failed_reload {
                let paths = self.fs.journals().unwrap();
                assert_eq!(paths.len(), 1);
                let journal = Journal::load(&self.fs, &paths[0]).unwrap();
                assert_eq!(journal.started(), 4);
                // Make the PHP directory untrusted after it accepted the new file.
                fs::set_permissions(&self.php_dir, PermissionsExt::from_mode(0o777)).unwrap();
            }
            if command == &self.nginx
                || (command.program == "nginx"
                    && self.runner.calls().last() == Some(&self.failed_reload))
            {
                assert_eq!(fs::read(&self.nginx_path).unwrap(), OLD_NGINX);
            }
            self.runner.run(command).await
        })
    }
}

#[tokio::test]
async fn partial_restore_reloads_only_services_with_restored_dependencies() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    let test = command("nginx", &["-t"]);
    let nginx = command("systemctl", &["reload", "nginx"]);
    let shared = command("systemctl", &["reload", "shared"]);
    let unknown = command("systemctl", &["reload", "unknown"]);
    let php = command("systemctl", &["reload", "php8.3-fpm"]);
    txn.test(test.clone());
    txn.reload_for(nginx.clone(), [NGINX, NEW_SITE]).unwrap();
    txn.reload_for(shared.clone(), [NGINX, PHP]).unwrap();
    txn.reload(unknown.clone());
    txn.reload_for(php.clone(), [PHP]).unwrap();
    let runner = Arc::new(PartialRestoreRunner {
        runner: FakeRunner::new([0, 0, 0, 0, 1, 0, 0].map(|code| Ok(output(code)))),
        nginx: command("systemctl", &["reload-or-restart", "nginx"]),
        failed_reload: php.clone(),
        nginx_path: fixture.path(NGINX),
        php_dir: fixture.path(PHP).parent().unwrap().to_owned(),
        fs: fixture.fs.clone(),
    });

    let ConfigError::Rollback { cause, failures } = txn
        .apply(runner.clone(), deadline(), RecoveryHealth::default())
        .await
        .unwrap_err()
    else {
        panic!("expected a rollback failure");
    };
    assert!(matches!(
        *cause,
        ConfigError::CommandExit {
            phase: "reload",
            ..
        }
    ));
    assert!(
        matches!(failures.as_slice(), [ConfigError::File { action: "restore", path, source }]
        if path == Path::new(PHP) && source.kind() == io::ErrorKind::PermissionDenied)
    );
    assert_eq!(
        runner.runner.calls(),
        [
            test.clone(),
            nginx,
            shared,
            unknown,
            php,
            test,
            runner.nginx.clone()
        ]
    );
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), OLD_NGINX);
    assert_eq!(fs::read(fixture.path(PHP)).unwrap(), b"new PHP");
    assert!(!fixture.path(NEW_SITE).exists());
}

#[test]
fn rejects_empty_or_unstaged_reload_dependencies() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    txn.stage(NGINX, b"new nginx", 0o640, fixture.owner)
        .unwrap();
    for paths in [&[][..], &[NGINX, PHP]] {
        let error = txn
            .reload_for(command("systemctl", &["reload", "nginx"]), paths)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    assert!(txn.reloads.is_empty());
}

#[derive(Default)]
struct PausedTest {
    started: Notify,
    resume: Notify,
    waited: AtomicBool,
}

impl CommandRunner for PausedTest {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        if command.program == "systemctl" {
            return Box::pin(async { Ok(output(0)) });
        }
        assert_eq!(command.program, "nginx");
        Box::pin(async {
            if self.waited.swap(true, Ordering::SeqCst) {
                return Ok(output(0));
            }
            self.started.notify_one();
            self.resume.notified().await;
            Ok(output(1))
        })
    }
}

#[tokio::test]
async fn expired_queued_transaction_never_takes_effect() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    txn.test(command("nginx", &["-t"]));
    txn.reload(command("systemctl", &["reload", "nginx"]));
    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(0))]));

    let lock = fixture.fs.lock_local_configuration().await;
    tokio::time::pause();
    let request_deadline = deadline();
    assert!(matches!(
        timeout_at(
            request_deadline + TIMEOUT,
            txn.apply(runner.clone(), request_deadline, RecoveryHealth::default())
        )
        .await
        .unwrap(),
        Err(ConfigError::TimedOut)
    ));
    drop(lock);
    // A detached waiter would acquire the lock ahead of this one.
    let _lock = fixture.fs.lock_local_configuration().await;
    assert!(runner.calls().is_empty());
    assert!(
        !fixture
            .path("/var/lib/lpanel-agent/config-backups")
            .exists()
    );
    fixture.assert_restored();
}

#[tokio::test]
async fn active_transaction_rolls_back_before_returning_a_deadline_error() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    txn.test(command("nginx", &["-t"]));
    txn.reload(command("systemctl", &["reload", "nginx"]));
    let runner = Arc::new(PausedTest::default());
    let caller = tokio::spawn(txn.apply(runner.clone(), deadline(), RecoveryHealth::default()));
    tokio::time::timeout(TIMEOUT, runner.started.notified())
        .await
        .unwrap();
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), b"new nginx");

    tokio::time::pause();
    tokio::time::advance(TIMEOUT).await;
    assert!(matches!(
        tokio::time::timeout(TIMEOUT, caller)
            .await
            .unwrap()
            .unwrap(),
        Err(ConfigError::TimedOut)
    ));
    fixture.assert_restored();
}

#[tokio::test]
async fn cancelling_the_caller_leaves_the_worker_running_until_rollback() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    txn.test(command("nginx", &["-t"]));
    txn.reload(command("systemctl", &["reload", "nginx"]));
    let runner = Arc::new(PausedTest::default());
    let wait = Duration::from_secs(60);
    let caller = tokio::spawn(txn.apply(
        runner.clone(),
        Instant::now() + wait,
        RecoveryHealth::default(),
    ));
    tokio::time::timeout(wait, runner.started.notified())
        .await
        .unwrap();
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), b"new nginx");
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    runner.resume.notify_one();

    // The next waiter can acquire the lock only after rollback releases it.
    let _lock = tokio::time::timeout(wait, fixture.fs.lock_local_configuration())
        .await
        .unwrap();
    fixture.assert_restored();
}

#[test]
fn backup_is_private_and_persistent_after_restore() {
    let fixture = Fixture::new();
    let backup = fixture.fs.backup(NGINX).unwrap();
    let snapshots = fixture.path("/var/lib/lpanel-agent/config-backups");
    let stored = fs::read_dir(&snapshots)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    for path in [&snapshots, &stored] {
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o700);
    }
    fixture
        .fs
        .write_atomic(NGINX, b"new nginx", 0o644, fixture.owner)
        .unwrap();
    fixture.fs.restore(backup).unwrap();
    assert_eq!(
        fs::read(stored.join("example.com.conf")).unwrap(),
        OLD_NGINX
    );
    fixture.assert_restored();
}

#[test]
fn refuses_to_restore_into_a_replacement_directory() {
    let mut fixture = Fixture::new();
    fixture.fs = fixture.fs.with_backup_filesystem_ids([1, 2], [3, 4]);
    let backup = fixture.fs.backup(NGINX).unwrap();
    let path = fixture.path(NGINX);
    let parent = path.parent().unwrap();
    fs::rename(parent, parent.with_file_name("previous-sites")).unwrap();
    fs::create_dir(parent).unwrap();
    fs::write(&path, b"replacement").unwrap();

    assert!(fixture.fs.restore(backup).is_err());
    assert_eq!(fs::read(path).unwrap(), b"replacement");
}

#[test]
fn refuses_to_restore_a_serialized_backup_under_another_filesystem_root() {
    let mut fixture = Fixture::new();
    fixture.fs = fixture.fs.with_backup_filesystem_ids([1, 2], [3, 4]);
    let backup = fixture.fs.backup(NEW_SITE).unwrap();
    let backup = serde_json::from_slice(&serde_json::to_vec(&backup).unwrap()).unwrap();
    let other = tempfile::tempdir().unwrap();
    let sites = Path::new(NEW_SITE).parent().unwrap();
    let other_sites = other.path().join(sites.strip_prefix("/").unwrap());
    fs::create_dir_all(other_sites.parent().unwrap()).unwrap();
    fs::rename(fixture.path(sites.to_str().unwrap()), &other_sites).unwrap();
    let new_site = other_sites.join(Path::new(NEW_SITE).file_name().unwrap());
    fs::write(&new_site, b"other root").unwrap();

    let error = FsRoot::new(other.path())
        .unwrap()
        .with_backup_filesystem_ids([1, 2], [3, 4])
        .restore(backup)
        .unwrap_err();
    assert!(error.to_string().contains("different filesystem root"));
    assert_eq!(fs::read(new_site).unwrap(), b"other root");
}

#[test]
fn refuses_to_restore_if_the_target_filesystem_id_changed() {
    let mut fixture = Fixture::new();
    fixture.fs = fixture.fs.with_backup_filesystem_ids([1, 2], [3, 4]);
    let backup = fixture.fs.backup(NGINX).unwrap();
    let mut record = serde_json::to_value(backup).unwrap();
    record["directory_filesystem"]["id"] = serde_json::json!([5, 6]);
    fs::write(fixture.path(NGINX), b"changed config").unwrap();

    let error = fixture
        .fs
        .restore(serde_json::from_value(record).unwrap())
        .unwrap_err();
    assert!(error.to_string().contains("config directory changed"));
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), b"changed config");
}

#[test]
fn recovers_legacy_backup_paths_and_keeps_new_snapshots_in_agent_state() {
    let fixture = Fixture::new();
    let backup = fixture.fs.backup(NGINX).unwrap();
    let mut record = serde_json::to_value(backup).unwrap();
    let new_path = record["previous"].as_str().unwrap();
    assert!(new_path.starts_with(CONFIG_BACKUPS));
    let legacy_path = new_path.replacen(CONFIG_BACKUPS, "/var/lib/lpanel/backups/config", 1);
    let legacy = fixture.path(&legacy_path);
    fixture
        .fs
        .private_directory(Path::new(&legacy_path).parent().unwrap())
        .unwrap();
    fs::rename(fixture.path(new_path), &legacy).unwrap();
    record["previous"] = serde_json::json!(legacy_path);
    let fields = record.as_object_mut().unwrap();
    fields.remove("root_identity");
    fields.remove("root_filesystem");
    fields.remove("directory_filesystem");
    fs::write(fixture.path(NGINX), b"interrupted").unwrap();
    let backup = serde_json::from_value(record).unwrap();
    fixture.fs.restore_backup(&backup).unwrap();
    fixture.assert_restored();
    fixture.fs.discard_backup(&backup).unwrap();
    assert!(!legacy.parent().unwrap().exists());
}

#[test]
fn orphan_cleanup_discards_only_unpublished_journal_staging() {
    let fixture = Fixture::new();
    let _lock = fixture.fs.lock_configuration().unwrap();
    let journals = fixture.path(JOURNAL_DIR);
    let scratch = journals.join(".lpanel-a1B2c3");
    fs::create_dir(&scratch).unwrap();
    fs::set_permissions(&scratch, PermissionsExt::from_mode(0o700)).unwrap();
    fs::write(scratch.join("content"), b"partial replacement").unwrap();
    for name in [
        ".pending-a1B2c3",
        ".pending-rebuild-a1B2c3",
        ".pending-a1B2c3.json",
        "nginx.service.restart",
    ] {
        fs::write(journals.join(name), b"state").unwrap();
    }

    fixture.fs.remove_orphan_journal_staging().unwrap();
    let mut names = fs::read_dir(journals)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, [".pending-a1B2c3.json", "nginx.service.restart"]);
}

#[test]
fn refuses_symlinks_and_paths_that_escape_the_root() {
    let fixture = Fixture::new();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("file.conf"), b"outside").unwrap();
    symlink(outside.path(), fixture.path("/symlink")).unwrap();
    symlink(outside.path().join("file.conf"), fixture.path(NEW_SITE)).unwrap();
    for path in [
        "/symlink/file.conf",
        NEW_SITE,
        "/etc/../bad.conf",
        "relative.conf",
    ] {
        assert!(
            fixture
                .fs
                .write_atomic(path, b"overwrite", 0o600, fixture.owner)
                .is_err()
        );
        assert!(fixture.fs.backup(path).is_err());
    }
    assert_eq!(
        fs::read(outside.path().join("file.conf")).unwrap(),
        b"outside"
    );
}

#[test]
fn backup_survives_in_place_truncation_of_the_live_inode() {
    use std::io::Write;

    let fixture = Fixture::new();
    let original_path = fixture.path(NGINX);
    let original = fs::metadata(&original_path).unwrap();
    let backup = fixture.fs.backup(NGINX).unwrap();
    let stored: serde_json::Value = serde_json::to_value(&backup).unwrap();
    let snapshot = fixture.path(stored["previous"].as_str().unwrap());
    let metadata = fs::metadata(&snapshot).unwrap();
    assert_ne!(metadata.ino(), original.ino());
    assert_eq!(metadata.nlink(), 1);
    assert_eq!(
        (metadata.mode(), metadata.uid(), metadata.gid()),
        (original.mode(), original.uid(), original.gid())
    );

    let mut writer = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&original_path)
        .unwrap();
    writer.write_all(b"changed in place").unwrap();
    writer.sync_all().unwrap();
    assert_eq!(fs::metadata(&original_path).unwrap().ino(), original.ino());
    assert_eq!(fs::read(&snapshot).unwrap(), OLD_NGINX);
    fixture.fs.restore(backup).unwrap();
    fixture.assert_restored();
    assert_eq!(fs::read(&snapshot).unwrap(), OLD_NGINX);
}

fn pending(fixture: &Fixture) -> (ConfigTxn, PathBuf, Journal) {
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    txn.test(command("nginx", &["-t"]));
    txn.reload(command("systemctl", &["reload", "nginx"]));
    let (path, journal) = prepare(&fixture.fs, &txn.files, &txn.reloads, deadline()).unwrap();
    (txn, path, journal)
}

struct InterruptedCommand {
    runner: FakeRunner,
}

struct CopyingRunner {
    runner: FakeRunner,
    live: PathBuf,
    loaded: PathBuf,
}

impl CommandRunner for CopyingRunner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            assert_eq!(fs::read(&self.live).unwrap(), OLD_NGINX);
            let result = self.runner.run(command).await?;
            if result.status.success()
                && (command.program == "/usr/bin/cp"
                    || (command.program == "systemctl"
                        && command.args.first().is_some_and(|op| {
                            op == "reload" || op == "restart" || op == "reload-or-restart"
                        })))
            {
                fs::copy(&self.live, &self.loaded)?;
            }
            Ok(result)
        })
    }
}

async fn assert_serves(fixture: &Fixture, report: RecoveryReport, expected_status: &str) {
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{UnixListener, UnixStream},
    };
    let socket = fixture.path("/agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let expected_errors = serde_json::to_value(&report.service_errors).unwrap();
    let ops = Arc::new(crate::Operations::new(
        fixture.fs.clone(),
        Arc::new(FakeRunner::default()),
        RecoveryHealth::new(report),
    ));
    // Serve RPCs without background recovery so the test controls each retry.
    let task = tokio::spawn(async move {
        crate::serve_with_context(
            geteuid().as_raw(),
            || async { listener.accept().await.map(|(stream, _)| stream) },
            ops,
        )
        .await
    });
    let mut client = BufReader::new(UnixStream::connect(&socket).await.unwrap());
    client
        .get_mut()
        .write_all(b"{\"id\":\"ping\",\"op\":\"system.ping\",\"params\":{}}\n")
        .await
        .unwrap();
    let mut line = String::new();
    timeout_at(deadline(), client.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["result"]["pong"], true);
    client
        .get_mut()
        .write_all(b"{\"id\":\"health\",\"op\":\"system.info\",\"params\":{}}\n")
        .await
        .unwrap();
    line.clear();
    timeout_at(deadline(), client.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["result"]["health"]["status"], expected_status);
    assert_eq!(
        reply["result"]["health"]["recovery_errors"],
        expected_errors
    );
    client
        .get_mut()
        .write_all(b"{\"id\":\"invalid\",\"op\":\"system.info\",\"params\":{\"path\":\"/tmp\"}}\n")
        .await
        .unwrap();
    line.clear();
    timeout_at(deadline(), client.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["error"]["code"], "validation");
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    fs::remove_file(socket).unwrap();
}

impl CommandRunner for InterruptedCommand {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            self.runner.run(command).await?;
            std::future::pending().await
        })
    }
}

#[tokio::test]
async fn startup_recovers_crashes_in_every_transaction_phase() {
    for phase in [
        "staged",
        "mid-backup",
        "mid-write",
        "applied",
        "validation",
        "reload",
    ] {
        let fixture = Fixture::new();
        let (txn, path, journal) = pending(&fixture);
        let journal_path = fixture.path(path.to_str().unwrap());
        assert_eq!(fs::metadata(&journal_path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            Journal::load(&fixture.fs, &path).unwrap().phase,
            Phase::Staged
        );
        // The staged journal names all targets and every planned snapshot before copying.
        assert_eq!(journal.backups.len(), 3);
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(&journal_path).unwrap()).unwrap();
        assert!(record["backups"][2]["previous"].is_null());
        for entry in record["backups"].as_array().unwrap().iter().take(2) {
            assert!(!fixture.path(entry["previous"].as_str().unwrap()).exists());
        }

        match phase {
            "staged" => {}
            "mid-backup" => fixture.fs.copy_backup(&journal.backups[0]).unwrap(),
            "mid-write" => {
                // Abruptly lose the worker after a real rename, before its next write.
                let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    install(
                        &fixture.fs,
                        &path,
                        journal,
                        txn.files,
                        deadline(),
                        FsRoot::copy_backup,
                        |file, root, backup| {
                            file.write(root, backup)?;
                            panic!("simulated power loss after first live write");
                        },
                    )
                }));
                assert!(crashed.is_err());
                assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), b"new nginx");
            }
            _ => {
                install(
                    &fixture.fs,
                    &path,
                    journal,
                    txn.files,
                    deadline(),
                    FsRoot::copy_backup,
                    StagedFile::write,
                )
                .unwrap();
                assert_eq!(
                    Journal::load(&fixture.fs, &path).unwrap().phase,
                    Phase::Applied
                );
                if matches!(phase, "validation" | "reload") {
                    let runner = InterruptedCommand {
                        runner: FakeRunner::new([Ok(output(0))]),
                    };
                    if phase == "reload" {
                        let validator = FakeRunner::new([Ok(output(0))]);
                        run(&validator, &txn.tests[0], "config test").await.unwrap();
                        let mut journal = Journal::load(&fixture.fs, &path).unwrap();
                        journal.reloads_started = Some(1);
                        journal.store(&fixture.fs, &path).unwrap();
                    }
                    let cmd = if phase == "validation" {
                        &txn.tests[0]
                    } else {
                        &txn.reloads[0].command
                    };
                    assert!(
                        tokio::time::timeout(Duration::from_millis(1), run(&runner, cmd, phase))
                            .await
                            .is_err()
                    );
                    assert_eq!(runner.runner.calls().as_slice(), std::slice::from_ref(cmd));
                    // Dropping the suspended fake models a process killed during the command.
                }
            }
        }

        let may_have_written = !matches!(phase, "staged" | "mid-backup");
        let runner = Arc::new(FakeRunner::new(
            (0..if may_have_written { 2 } else { 0 }).map(|_| Ok(output(0))),
        ));
        let restarted = FsRoot::new(fixture.dir.path()).unwrap();
        assert!(
            recover(restarted, runner.clone())
                .await
                .service_errors
                .is_empty()
        );
        fixture.assert_restored();
        let expected = if may_have_written {
            vec![
                command("nginx", &["-t"]),
                command("systemctl", &["reload", "nginx"]),
            ]
        } else {
            Vec::new()
        };
        assert_eq!(runner.calls(), expected);
        assert!(
            !journal_path.exists(),
            "journal survived successful recovery at {phase}"
        );
        // Repeated startup recovery is harmless, including after a completed restore.
        assert!(
            recover(fixture.fs.clone(), runner.clone())
                .await
                .service_errors
                .is_empty()
        );
    }
}

#[tokio::test]
async fn startup_recovers_when_filesystem_device_numbers_change() {
    let mut fixture = Fixture::new();
    fixture.fs = fixture.fs.with_backup_filesystem_ids([1, 2], [3, 4]);
    let (txn, path, journal) = pending(&fixture);
    install(
        &fixture.fs,
        &path,
        journal,
        txn.files,
        deadline(),
        FsRoot::copy_backup,
        StagedFile::write,
    )
    .unwrap();
    let journal_path = fixture.path(path.to_str().unwrap());

    let wrong_root = FsRoot::new(fixture.dir.path())
        .unwrap()
        .with_backup_filesystem_ids([5, 6], [3, 4]);
    let runner = Arc::new(FakeRunner::new([]));
    let report = recover(wrong_root, runner.clone()).await;
    assert!(
        report
            .service_errors
            .iter()
            .any(|error| error.message.contains("different filesystem root"))
    );
    assert!(runner.calls().is_empty());
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), b"new nginx");

    // Simulate new kernel device numbers with the filesystem IDs and
    // directory inodes still matching the published journal.
    let mut record: serde_json::Value =
        serde_json::from_slice(&fs::read(&journal_path).unwrap()).unwrap();
    for backup in record["backups"].as_array_mut().unwrap() {
        let root_device = &mut backup["root_identity"][0];
        *root_device = serde_json::json!(root_device.as_u64().unwrap() ^ 1);
        let directory_device = &mut backup["directory_dev"];
        *directory_device = serde_json::json!(directory_device.as_u64().unwrap() ^ 1);
    }
    fs::write(&journal_path, serde_json::to_vec(&record).unwrap()).unwrap();

    let restarted = FsRoot::new(fixture.dir.path())
        .unwrap()
        .with_backup_filesystem_ids([1, 2], [3, 4]);
    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(0))]));
    let report = recover(restarted, runner.clone()).await;
    assert!(report.service_errors.is_empty(), "{report:?}");
    fixture.assert_restored();
    assert_eq!(
        runner.calls(),
        [
            command("nginx", &["-t"]),
            command("systemctl", &["reload", "nginx"]),
        ]
    );
    assert!(!journal_path.exists());
}

#[tokio::test]
async fn startup_reloads_the_restored_config_even_when_validation_was_interrupted() {
    let fixture = Fixture::new();
    let live = fixture.path(NGINX);
    let loaded = fixture.path("/running-nginx-config");
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    txn.test(command("nginx", &["-t"]));
    // Copying the file models a service loading its configuration.
    txn.reload(Command::new("/usr/bin/cp", TIMEOUT).args([&live, &loaded]));
    let (path, journal) = prepare(&fixture.fs, &txn.files, &txn.reloads, deadline()).unwrap();
    let journal = install(
        &fixture.fs,
        &path,
        journal,
        txn.files,
        deadline(),
        FsRoot::copy_backup,
        StagedFile::write,
    )
    .unwrap();
    assert_eq!(journal.started(), 0);
    fs::copy(&live, &loaded).unwrap();
    assert_eq!(fs::read(&loaded).unwrap(), b"new nginx");

    assert!(
        recover(
            FsRoot::new(fixture.dir.path()).unwrap(),
            Arc::new(CopyingRunner {
                runner: FakeRunner::new([Ok(output(0)), Ok(output(0))]),
                live: live.clone(),
                loaded: loaded.clone(),
            }),
        )
        .await
        .service_errors
        .is_empty()
    );
    assert_eq!(fs::read(&loaded).unwrap(), OLD_NGINX);
    fixture.assert_restored();
    assert!(fixture.fs.journals().unwrap().is_empty());
}

fn applied(fixture: &Fixture) -> (PathBuf, Journal) {
    let (txn, path, journal) = pending(fixture);
    let journal = install(
        &fixture.fs,
        &path,
        journal,
        txn.files,
        deadline(),
        FsRoot::copy_backup,
        StagedFile::write,
    )
    .unwrap();
    (path, journal)
}

fn committed(fixture: &Fixture) -> (PathBuf, Journal) {
    let (path, mut journal) = applied(fixture);
    journal.reloads_started = Some(journal.reloads.len());
    journal.phase = Phase::Committed;
    journal.store(&fixture.fs, &path).unwrap();
    (path, journal)
}

#[tokio::test]
async fn startup_deletes_a_committed_journal_and_keeps_the_successful_transaction() {
    for extension in ["json", COMMIT_GUARD_EXTENSION] {
        let fixture = Fixture::new();
        let (path, _) = committed(&fixture);
        let committed_path = path.with_extension(extension);
        fs::rename(
            fixture.path(path.to_str().unwrap()),
            fixture.path(committed_path.to_str().unwrap()),
        )
        .unwrap();
        let runner = Arc::new(FakeRunner::default());
        let report = recover(FsRoot::new(fixture.dir.path()).unwrap(), runner.clone()).await;
        assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), b"new nginx");
        assert_eq!(fs::read(fixture.path(PHP)).unwrap(), b"new PHP");
        assert_eq!(fs::read(fixture.path(NEW_SITE)).unwrap(), b"new site");
        assert!(runner.calls().is_empty());
        assert!(fixture.fs.journals().unwrap().is_empty());
        assert_eq!(
            fs::read_dir(fixture.path(CONFIG_BACKUPS)).unwrap().count(),
            0
        );
        assert_serves(&fixture, report, "ok").await;
    }
}

#[tokio::test]
async fn reboot_restores_validates_starts_previously_active_nginx_and_serves() {
    let fixture = Fixture::new();
    let (path, _) = applied(&fixture);
    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(0))]));
    runner.active.store(false, Ordering::SeqCst);
    let report = recover(FsRoot::new(fixture.dir.path()).unwrap(), runner.clone()).await;
    fixture.assert_restored();
    assert!(runner.active.load(Ordering::SeqCst));
    assert_eq!(
        runner.calls(),
        [
            command("nginx", &["-t"]),
            command("systemctl", &["reload-or-restart", "nginx"])
        ]
    );
    assert!(!fixture.path(path.to_str().unwrap()).exists());
    assert_serves(&fixture, report, "ok").await;
}

#[tokio::test]
async fn booted_nginx_reloads_restored_files_despite_an_inactive_staging_snapshot() {
    for (reload_status, restart_status) in [(0, None), (1, Some(0)), (1, Some(1))] {
        let fixture = Fixture::new();
        let (txn, path, mut journal) = pending(&fixture);
        journal.services.as_mut().unwrap()[0].was_active = Some(false);
        journal.store(&fixture.fs, &path).unwrap();

        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            install(
                &fixture.fs,
                &path,
                journal,
                txn.files,
                deadline(),
                FsRoot::copy_backup,
                |file, root, backup| {
                    file.write(root, backup)?;
                    panic!("power loss after a live write, before validation or reload");
                },
            )
        }));
        assert!(crashed.is_err());
        assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), b"new nginx");
        assert_eq!(
            Journal::load(&fixture.fs, &path).unwrap().services.unwrap()[0].was_active,
            Some(false)
        );

        // Boot started nginx with the interrupted file before the agent recovered.
        let loaded = fixture.path("/boot-loaded-nginx-config");
        fs::copy(fixture.path(NGINX), &loaded).unwrap();
        let outcomes = [0, reload_status]
            .into_iter()
            .chain(restart_status)
            .map(|code| Ok(output(code)));
        let runner = Arc::new(CopyingRunner {
            runner: FakeRunner::new(outcomes),
            live: fixture.path(NGINX),
            loaded: loaded.clone(),
        });
        assert!(runner.runner.active.load(Ordering::SeqCst));
        let mut report = RecoveryReport::default();
        let recovered =
            recover_inner(&fixture.fs, runner.as_ref(), &mut report, remove_journal).await;
        assert_eq!(recovered.is_err(), restart_status == Some(1));

        fixture.assert_restored();
        let mut expected = vec![
            command("nginx", &["-t"]),
            command("systemctl", &["reload", "nginx"]),
        ];
        if restart_status.is_some() {
            expected.push(command("systemctl", &["restart", "nginx"]));
        }
        assert_eq!(runner.runner.calls(), expected);
        assert_eq!(
            *runner.runner.probes.lock().unwrap(),
            [command("systemctl", &["is-active", "--quiet", "nginx"])]
        );
        if restart_status == Some(1) {
            assert!(fixture.path(path.to_str().unwrap()).exists());
            assert!(report.service_errors[0].message.contains("reload failed"));
            assert!(report.service_errors[0].message.contains("restart failed"));
            let retry = Arc::new(CopyingRunner {
                runner: FakeRunner::new([Ok(output(0)), Ok(output(0))]),
                live: fixture.path(NGINX),
                loaded: loaded.clone(),
            });
            let recovered = recover(fixture.fs.clone(), retry).await;
            assert!(fixture.fs.journals().unwrap().is_empty());
            assert_eq!(fs::read(&loaded).unwrap(), OLD_NGINX);
            assert_serves(&fixture, recovered, "ok").await;
        } else {
            assert!(!fixture.path(path.to_str().unwrap()).exists());
            assert_eq!(
                fs::read(&loaded).unwrap(),
                OLD_NGINX,
                "nginx must serve the restored bytes"
            );
            assert!(report.service_errors.is_empty());
            assert_serves(&fixture, report, "ok").await;
        }
    }
}

#[tokio::test]
async fn intentionally_stopped_service_stays_stopped_even_if_enabled() {
    let fixture = Fixture::new();
    let (path, mut journal) = applied(&fixture);
    journal.services.as_mut().unwrap()[0].was_active = Some(false);
    journal.store(&fixture.fs, &path).unwrap();
    let runner = Arc::new(FakeRunner::new([Ok(output(0))]));
    runner.active.store(false, Ordering::SeqCst);
    let report = recover(FsRoot::new(fixture.dir.path()).unwrap(), runner.clone()).await;
    assert!(!runner.active.load(Ordering::SeqCst));
    assert_eq!(runner.calls(), [command("nginx", &["-t"])]);
    assert_eq!(
        *runner.probes.lock().unwrap(),
        [command("systemctl", &["is-active", "--quiet", "nginx"])]
    );
    fixture.assert_restored();
    assert!(!fixture.path(path.to_str().unwrap()).exists());
    assert_serves(&fixture, report, "ok").await;
}

#[tokio::test]
async fn startup_reloads_a_running_service_started_by_an_interrupted_reload() {
    let fixture = Fixture::new();
    let (path, mut journal) = applied(&fixture);
    journal.reloads[0].args[0] = b"reload-or-restart".to_vec();
    journal.reloads_started = Some(1);
    journal.services.as_mut().unwrap()[0].was_active = Some(false);
    journal.store(&fixture.fs, &path).unwrap();
    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(0))]));
    assert!(runner.active.load(Ordering::SeqCst));
    let report = recover(FsRoot::new(fixture.dir.path()).unwrap(), runner.clone()).await;
    assert_eq!(
        runner.calls(),
        [
            command("nginx", &["-t"]),
            command("systemctl", &["reload", "nginx"])
        ]
    );
    assert!(runner.active.load(Ordering::SeqCst));
    fixture.assert_restored();
    assert!(fixture.fs.journals().unwrap().is_empty());
    assert_serves(&fixture, report, "ok").await;
}

#[tokio::test]
async fn staging_records_every_service_activity_and_validator_before_live_writes() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    txn.test(command("nginx", &["-t"]));
    txn.reload(command("systemctl", &["reload", "nginx", "php8.3-fpm"]));
    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(0))]));
    runner.active.store(false, Ordering::SeqCst);
    txn.apply_inner(
        runner.as_ref(),
        deadline(),
        &RecoveryHealth::default(),
        |root, path| {
            let journal = Journal::load(root, path)?;
            assert_eq!(journal.validators.as_ref().unwrap()[0].program, b"nginx");
            assert_eq!(journal.services.as_ref().unwrap().len(), 2);
            assert!(
                journal
                    .services
                    .as_ref()
                    .unwrap()
                    .iter()
                    .all(|service| service.was_active == Some(false))
            );
            remove_journal(root, path)
        },
    )
    .await
    .unwrap();
    assert_eq!(
        *runner.probes.lock().unwrap(),
        [
            command("systemctl", &["is-active", "--quiet", "nginx"]),
            command("systemctl", &["is-active", "--quiet", "php8.3-fpm"])
        ]
    );
}

#[tokio::test]
async fn failed_restored_config_validation_retains_journal_and_does_not_start_services() {
    let fixture = Fixture::new();
    let (path, _) = applied(&fixture);
    let runner = Arc::new(FakeRunner::new([Ok(output(1))]));
    let report = recover(fixture.fs.clone(), runner.clone()).await;
    assert!(
        report
            .service_errors
            .iter()
            .any(|error| error.message.contains("failed with"))
    );
    fixture.assert_restored();
    assert!(fixture.path(path.to_str().unwrap()).exists());
    assert_eq!(runner.calls(), [command("nginx", &["-t"])]);
}

#[tokio::test]
async fn missing_backup_fails_closed_without_running_validators_or_services() {
    let fixture = Fixture::new();
    let (path, journal) = applied(&fixture);
    let backup: serde_json::Value = serde_json::to_value(&journal.backups[0]).unwrap();
    fs::remove_file(fixture.path(backup["previous"].as_str().unwrap())).unwrap();
    let runner = Arc::new(FakeRunner::default());
    let report = recover(fixture.fs.clone(), runner.clone()).await;
    assert!(
        report
            .service_errors
            .iter()
            .any(|error| error.message.contains("transaction backup is missing"))
    );
    assert!(fixture.path(path.to_str().unwrap()).exists());
    assert!(runner.calls().is_empty());
}

#[tokio::test]
async fn legacy_journals_use_enabled_state_only_when_activity_was_not_recorded() {
    for enabled in [true, false] {
        let fixture = Fixture::new();
        let (path, mut journal) = applied(&fixture);
        journal.version = 2;
        journal.validators = None;
        journal.services = None;
        journal.store(&fixture.fs, &path).unwrap();
        let runner = Arc::new(FakeRunner::new(
            (0..if enabled { 2 } else { 1 }).map(|_| Ok(output(0))),
        ));
        runner.active.store(false, Ordering::SeqCst);
        runner.enabled.store(enabled, Ordering::SeqCst);
        let report = recover(fixture.fs.clone(), runner.clone()).await;
        fixture.assert_restored();
        assert_eq!(runner.active.load(Ordering::SeqCst), enabled);
        assert_eq!(
            *runner.probes.lock().unwrap(),
            [
                command("systemctl", &["is-active", "--quiet", "nginx"]),
                command("systemctl", &["is-enabled", "--quiet", "nginx"])
            ]
        );
        assert!(report.service_errors.is_empty());
        assert!(!fixture.path(path.to_str().unwrap()).exists());
    }
}

#[tokio::test(start_paused = true)]
async fn expiration_during_commit_guard_write_keeps_the_active_journal() {
    let fixture = Fixture::new();
    let (path, journal) = applied(&fixture);
    let guard = path.with_extension(COMMIT_GUARD_EXTENSION);
    let fs = fixture.fs.clone();
    let (durable, wait_durable) = tokio::sync::oneshot::channel();
    let (resume, wait_resume) = std::sync::mpsc::channel();
    let expires = Instant::now() + TIMEOUT;
    let commit = spawn_blocking(move || {
        commit_guarded(
            expires,
            || {
                journal.store(&fs, &guard)?;
                durable.send(()).unwrap();
                wait_resume.recv().unwrap();
                Ok(())
            },
            || remove_journal(&fs, &path),
        )
    });
    wait_durable.await.unwrap();
    tokio::time::advance(TIMEOUT).await;
    resume.send(()).unwrap();
    assert!(matches!(commit.await.unwrap(), Err(ConfigError::TimedOut)));
    assert_eq!(fixture.fs.journals().unwrap().len(), 2);

    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(0))]));
    let report = recover(fixture.fs.clone(), runner).await;
    assert!(report.service_errors.is_empty(), "{report:?}");
    fixture.assert_restored();
    assert!(fixture.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn failed_commit_retains_a_replayable_journal_if_live_restore_is_incomplete() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    let validate = command("nginx", &["-t"]);
    let reload = command("systemctl", &["reload", "nginx"]);
    txn.test(validate.clone());
    txn.reload(reload.clone());
    let runner = Arc::new(FakeRunner::new((0..4).map(|_| Ok(output(0)))));
    let php_dir = fixture.path(PHP).parent().unwrap().to_owned();
    let blocked_dir = php_dir.clone();

    let error = txn
        .apply_inner(
            runner.as_ref(),
            deadline(),
            &RecoveryHealth::default(),
            move |fs, path| {
                assert_eq!(Journal::load(fs, path)?.phase, Phase::Applied);
                fs::set_permissions(blocked_dir, PermissionsExt::from_mode(0o777)).unwrap();
                Err(journal_error(
                    path,
                    io::Error::from_raw_os_error(nix::errno::Errno::EIO as i32),
                ))
            },
        )
        .await
        .unwrap_err();

    assert!(matches!(error, ConfigError::Rollback { .. }));
    let [guard, path]: [PathBuf; 2] = fixture.fs.journals().unwrap().try_into().unwrap();
    assert_eq!(guard, path.with_extension(COMMIT_GUARD_EXTENSION));
    assert_eq!(
        Journal::load(&fixture.fs, &path).unwrap().phase,
        Phase::Applied
    );
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), OLD_NGINX);
    assert_eq!(fs::read(fixture.path(PHP)).unwrap(), b"new PHP");
    assert_eq!(runner.calls(), [validate.clone(), reload.clone()]);

    fs::set_permissions(php_dir, PermissionsExt::from_mode(0o755)).unwrap();
    assert!(
        recover(FsRoot::new(fixture.dir.path()).unwrap(), runner.clone())
            .await
            .service_errors
            .is_empty()
    );
    fixture.assert_restored();
    assert!(fixture.fs.journals().unwrap().is_empty());
    assert_eq!(
        runner.calls(),
        [
            validate.clone(),
            reload,
            validate,
            command("systemctl", &["reload", "nginx"])
        ]
    );
}

#[tokio::test]
async fn sync_failure_after_commit_unlink_restores_even_when_journal_cannot_be_rewritten() {
    for block_journal in [false, true] {
        let fixture = Fixture::new();
        let mut txn = ConfigTxn::new(fixture.fs.clone());
        fixture.stage(&mut txn);
        let validate = command("nginx", &["-t"]);
        let reload = command("systemctl", &["reload", "nginx"]);
        txn.test(validate.clone());
        txn.reload(reload.clone());
        let runner = Arc::new(FakeRunner::new((0..4).map(|_| Ok(output(0)))));
        let state_dir = fixture.path(JOURNAL_DIR);
        let commit_dir = state_dir.clone();
        let error = txn
            .apply_inner(
                runner.as_ref(),
                deadline(),
                &RecoveryHealth::default(),
                move |fs, path| {
                    assert_eq!(Journal::load(fs, path)?.phase, Phase::Applied);
                    fs::remove_file(commit_dir.join(path.file_name().unwrap())).unwrap();
                    if block_journal {
                        fs::set_permissions(&commit_dir, PermissionsExt::from_mode(0o777)).unwrap();
                    }
                    Err(journal_error(
                        path,
                        io::Error::from_raw_os_error(nix::errno::Errno::EIO as i32),
                    ))
                },
            )
            .await
            .unwrap_err();

        fixture.assert_restored();
        assert_eq!(
            runner.calls(),
            [
                validate.clone(),
                reload,
                validate,
                command("systemctl", &["reload-or-restart", "nginx"])
            ]
        );
        let restarted = FsRoot::new(fixture.dir.path()).unwrap();
        if block_journal {
            assert!(matches!(error, ConfigError::Rollback { .. }));
            fs::set_permissions(state_dir, PermissionsExt::from_mode(0o700)).unwrap();
            let [guard]: [PathBuf; 1] = restarted.journals().unwrap().try_into().unwrap();
            let report = recover(restarted.clone(), runner.clone()).await;
            assert!(
                report.service_errors[0]
                    .message
                    .contains(guard.to_str().unwrap())
            );
        } else {
            assert!(matches!(error, ConfigError::Journal { .. }));
            assert!(
                recover(restarted.clone(), runner.clone())
                    .await
                    .service_errors
                    .is_empty()
            );
            assert!(restarted.journals().unwrap().is_empty());
        }
        fixture.assert_restored();
    }
}

#[tokio::test]
async fn retained_commit_guard_blocks_recovery_if_unlink_and_rollback_both_fail() {
    let fixture = Fixture::new();
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    let validate = command("nginx", &["-t"]);
    let reload = command("systemctl", &["reload", "nginx"]);
    txn.test(validate.clone());
    txn.reload(reload.clone());
    let runner = Arc::new(FakeRunner::new((0..2).map(|_| Ok(output(0)))));
    let state_dir = fixture.path(JOURNAL_DIR);
    let commit_dir = state_dir.clone();
    let php_dir = fixture.path(PHP).parent().unwrap().to_owned();
    let blocked_dir = php_dir.clone();

    assert!(matches!(
        txn.apply_inner(
            runner.as_ref(),
            deadline(),
            &RecoveryHealth::default(),
            move |fs, path| {
                let guard = Journal::load(fs, &path.with_extension(COMMIT_GUARD_EXTENSION))?;
                assert_eq!(guard.phase, Phase::Applied);
                fs::remove_file(commit_dir.join(path.file_name().unwrap())).unwrap();
                fs::set_permissions(commit_dir, PermissionsExt::from_mode(0o777)).unwrap();
                fs::set_permissions(blocked_dir, PermissionsExt::from_mode(0o777)).unwrap();
                Err(journal_error(
                    path,
                    io::Error::from_raw_os_error(nix::errno::Errno::EIO as i32),
                ))
            }
        )
        .await,
        Err(ConfigError::Rollback { .. })
    ));
    fs::set_permissions(state_dir, PermissionsExt::from_mode(0o700)).unwrap();
    fs::set_permissions(php_dir, PermissionsExt::from_mode(0o755)).unwrap();
    let [guard]: [PathBuf; 1] = fixture.fs.journals().unwrap().try_into().unwrap();
    assert_eq!(guard.extension().unwrap(), COMMIT_GUARD_EXTENSION);
    let restarted = FsRoot::new(fixture.dir.path()).unwrap();
    let report = recover(restarted.clone(), runner.clone()).await;
    let message = &report.service_errors[0].message;
    assert!(message.contains(guard.to_str().unwrap()));
    assert!(message.contains("commit outcome is uncertain"));

    let mut next = ConfigTxn::new(restarted);
    fixture.stage(&mut next);
    next.test(validate.clone());
    next.reload(reload.clone());
    assert!(matches!(
        next.apply(runner.clone(), deadline(), RecoveryHealth::default()).await,
        Err(ConfigError::Journal { path, .. }) if path == guard
    ));
    assert!(fixture.path(guard.to_str().unwrap()).exists());
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), OLD_NGINX);
    assert_eq!(fs::read(fixture.path(PHP)).unwrap(), b"new PHP");
    assert_eq!(runner.calls(), [validate, reload]);
}

#[tokio::test]
async fn recovers_version_one_journals_using_the_progress_they_recorded() {
    for phase in [Phase::Staged, Phase::Applied] {
        let fixture = Fixture::new();
        let (path, mut journal) = if phase == Phase::Staged {
            let (_, path, journal) = pending(&fixture);
            (path, journal)
        } else {
            applied(&fixture)
        };
        journal.version = 1;
        journal.reloads_started = None;
        journal.validators = None;
        journal.services = None;
        journal.store(&fixture.fs, &path).unwrap();
        let runner = Arc::new(FakeRunner::new(
            (0..if phase == Phase::Applied { 2 } else { 0 }).map(|_| Ok(output(0))),
        ));

        assert!(
            recover(fixture.fs.clone(), runner.clone())
                .await
                .service_errors
                .is_empty()
        );
        assert_eq!(
            runner.calls().len(),
            2 * usize::from(phase == Phase::Applied)
        );
        fixture.assert_restored();
        assert!(fixture.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn invalid_reload_progress_blocks_recovery_and_preserves_the_journal() {
    let fixture = Fixture::new();
    let (path, mut journal) = applied(&fixture);
    journal.reloads_started = Some(journal.reloads.len() + 1);
    assert!(journal.store(&fixture.fs, &path).is_err());
    let invalid = serde_json::to_vec(&journal).unwrap();
    fixture.fs.store_journal(&path, &invalid).unwrap();
    let runner = Arc::new(FakeRunner::default());

    let report = recover(fixture.fs.clone(), runner.clone()).await;
    assert!(
        report.service_errors[0]
            .message
            .contains("invalid journal version or phase")
    );
    assert_eq!(fixture.fs.read_journal(&path).unwrap(), invalid);
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), b"new nginx");
    assert!(runner.calls().is_empty());
}

#[tokio::test]
async fn failed_startup_restart_keeps_journal_until_a_successful_retry() {
    let fixture = Fixture::new();
    let (path, _) = applied(&fixture);
    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(1))]));
    runner.active.store(false, Ordering::SeqCst);
    let report = recover(fixture.fs.clone(), runner.clone()).await;
    fixture.assert_restored();
    assert!(fixture.path(path.to_str().unwrap()).exists());
    assert!(
        report
            .service_errors
            .iter()
            .any(|error| error.service == "nginx")
    );
    assert_eq!(
        runner.calls(),
        [
            command("nginx", &["-t"]),
            command("systemctl", &["reload-or-restart", "nginx"])
        ]
    );
    assert_serves(&fixture, report, "degraded").await;
    let retry = FakeRunner::new([Ok(output(0)), Ok(output(1))]);
    retry.active.store(false, Ordering::SeqCst);
    assert!(matches!(
        ConfigGuard::acquire(&fixture.fs, &retry, deadline(), &RecoveryHealth::default()).await,
        Err(ConfigError::ServiceRecoveryPending(pending)) if pending == path
    ));
    assert_eq!(fixture.fs.journals().unwrap(), [path]);
    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(0))]));
    runner.active.store(false, Ordering::SeqCst);
    let report = recover(fixture.fs.clone(), runner.clone()).await;
    assert!(fixture.fs.journals().unwrap().is_empty());
    assert!(report.service_errors.is_empty());
    assert_eq!(
        runner.calls(),
        [
            command("nginx", &["-t"]),
            command("systemctl", &["reload-or-restart", "nginx"])
        ]
    );
    assert_serves(&fixture, report, "ok").await;
}

#[tokio::test]
async fn transaction_recovery_updates_health_on_an_open_connection() {
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::UnixStream,
    };

    async fn system_info(client: &mut BufReader<UnixStream>) -> serde_json::Value {
        client
            .get_mut()
            .write_all(b"{\"id\":\"health\",\"op\":\"system.info\",\"params\":{}}\n")
            .await
            .unwrap();
        let mut line = String::new();
        timeout_at(deadline(), client.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str::<serde_json::Value>(&line).unwrap()["result"]["health"].clone()
    }

    let fixture = Fixture::new();
    let (client, server) = UnixStream::pair().unwrap();
    let mut client = BufReader::new(client);
    let health = RecoveryHealth::default();
    let ops = Arc::new(crate::Operations::new(
        fixture.fs.clone(),
        Arc::new(FakeRunner::default()),
        health.clone(),
    ));
    let connection = tokio::spawn(crate::serve_connection_with_context(server, ops));
    assert_eq!(system_info(&mut client).await["status"], "ok");

    let (path, _) = applied(&fixture);
    let runner = Arc::new(FakeRunner::new([0, 1, 0, 0].map(|code| Ok(output(code)))));
    runner.active.store(false, Ordering::SeqCst);
    let mut txn = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut txn);
    txn.test(command("nginx", &["-t"]));
    txn.reload(command("systemctl", &["reload", "nginx"]));
    assert!(txn.apply(runner, deadline(), health.clone()).await.is_err());
    assert!(fixture.path(path.to_str().unwrap()).exists());

    let report = system_info(&mut client).await;
    assert_eq!(report["status"], "degraded");
    assert!(
        report["recovery_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|error| error["service"] == "nginx")
    );
    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(0))]));
    runner.active.store(false, Ordering::SeqCst);
    prepare_configuration(&fixture.fs, runner.as_ref(), &health)
        .await
        .unwrap();
    assert!(fixture.fs.journals().unwrap().is_empty());
    assert_eq!(system_info(&mut client).await["status"], "ok");
    drop(client);
    connection.await.unwrap().unwrap();
}

struct BlockJournalCleanup {
    state_dir: PathBuf,
}

impl CommandRunner for BlockJournalCleanup {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            if command.program == "systemctl" {
                if command.args[0] == "is-active" {
                    return Ok(output(0));
                }
                assert_eq!(command.args, ["reload", "nginx"]);
                fs::set_permissions(&self.state_dir, PermissionsExt::from_mode(0o777))?;
            } else {
                assert_eq!(command.program, "nginx");
            }
            Ok(output(0))
        })
    }
}

#[tokio::test]
async fn replayable_journal_cleanup_must_succeed_before_later_writes() {
    let fixture = Fixture::new();
    let (path, _) = applied(&fixture);
    let state_dir = fixture.path(JOURNAL_DIR);
    let health = RecoveryHealth::default();
    let next_transaction = || {
        let mut txn = ConfigTxn::new(fixture.fs.clone());
        txn.stage(NGINX, b"later nginx", 0o640, fixture.owner)
            .unwrap();
        txn.test(command("nginx", &["-t"]));
        txn.reload(command("systemctl", &["reload", "nginx"]));
        txn
    };
    assert!(matches!(
        next_transaction().apply(
            Arc::new(BlockJournalCleanup { state_dir: state_dir.clone() }),
            deadline(),
            health.clone(),
        ).await,
        Err(ConfigError::Journal { path: failed_path, .. })
            if failed_path == path.with_extension(COMMIT_GUARD_EXTENSION)
    ));
    fixture.assert_restored();
    assert!(fixture.path(path.to_str().unwrap()).exists());

    fs::set_permissions(state_dir, PermissionsExt::from_mode(0o700)).unwrap();
    let runner = Arc::new(FakeRunner::new([0, 0, 0, 0].map(|code| Ok(output(code)))));
    next_transaction()
        .apply(runner.clone(), deadline(), health)
        .await
        .unwrap();
    assert!(fixture.fs.journals().unwrap().is_empty());

    assert!(
        recover(FsRoot::new(fixture.dir.path()).unwrap(), runner)
            .await
            .service_errors
            .is_empty()
    );
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), b"later nginx");
}

#[tokio::test]
async fn failed_restore_blocks_later_transactions_until_operator_repairs_the_directory() {
    let fixture = Fixture::new();
    let (path, _) = applied(&fixture);
    let php_dir = fixture.path(PHP).parent().unwrap().to_owned();
    fs::set_permissions(&php_dir, PermissionsExt::from_mode(0o777)).unwrap();
    let runner = Arc::new(FakeRunner::new([Ok(output(0)), Ok(output(0))]));
    let report = recover(fixture.fs.clone(), runner.clone()).await;
    assert!(!report.service_errors.is_empty());
    assert!(fixture.path(path.to_str().unwrap()).exists());
    assert!(runner.calls().is_empty());
    let mut next = ConfigTxn::new(fixture.fs.clone());
    fixture.stage(&mut next);
    next.test(command("nginx", &["-t"]));
    next.reload(command("systemctl", &["reload", "nginx"]));
    assert!(
        next.apply(runner.clone(), deadline(), RecoveryHealth::default())
            .await
            .is_err()
    );
    assert_eq!(fs::read(fixture.path(NGINX)).unwrap(), OLD_NGINX);
    assert_eq!(fs::read(fixture.path(PHP)).unwrap(), b"new PHP");
    assert!(runner.calls().is_empty());
    fs::set_permissions(php_dir, PermissionsExt::from_mode(0o755)).unwrap();
    assert!(
        recover(fixture.fs.clone(), runner.clone())
            .await
            .service_errors
            .is_empty()
    );
    assert_eq!(
        runner.calls(),
        [
            command("nginx", &["-t"]),
            command("systemctl", &["reload", "nginx"])
        ]
    );
    fixture.assert_restored();
    assert!(!fixture.path(path.to_str().unwrap()).exists());
}

#[tokio::test]
async fn deadline_is_checked_before_every_backup_and_write_with_slow_filesystem_fakes() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for slow_backup in [true, false] {
        let fixture = Fixture::new();
        let (txn, path, journal) = pending(&fixture);
        let backups = AtomicUsize::new(0);
        let writes = AtomicUsize::new(0);
        let end = Instant::now() + Duration::from_millis(500);
        let slow = || {
            std::thread::sleep(
                end.saturating_duration_since(Instant::now()) + Duration::from_millis(10),
            )
        };
        let result = install(
            &fixture.fs,
            &path,
            journal,
            txn.files,
            end,
            |root, backup| {
                backups.fetch_add(1, Ordering::SeqCst);
                root.copy_backup(backup)?;
                if slow_backup {
                    slow();
                }
                Ok(())
            },
            |file, root, backup| {
                writes.fetch_add(1, Ordering::SeqCst);
                file.write(root, backup)?;
                slow();
                Ok(())
            },
        );
        assert!(matches!(result, Err(ConfigError::TimedOut)));
        assert_eq!(
            backups.load(Ordering::SeqCst),
            if slow_backup { 1 } else { 3 }
        );
        assert_eq!(
            writes.load(Ordering::SeqCst),
            if slow_backup { 0 } else { 1 }
        );
        assert_eq!(fs::read(fixture.path(PHP)).unwrap(), OLD_PHP);
        assert!(!fixture.path(NEW_SITE).exists());
        let runner = FakeRunner::new((0..usize::from(!slow_backup)).map(|_| Ok(output(0))));
        assert!(
            rollback(
                &fixture.fs,
                &path,
                &runner,
                &RecoveryHealth::default(),
                &[],
                None
            )
            .await
            .is_empty()
        );
        assert_eq!(runner.calls().len(), usize::from(!slow_backup));
        fixture.assert_restored();
    }
}

#[test]
fn state_lock_prevents_a_second_agent_from_recovering_live_transactions() {
    let fixture = Fixture::new();
    let lock = fixture.fs.lock_agent_state().unwrap();
    assert_eq!(
        fixture.fs.lock_agent_state().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(lock);
    fixture.fs.lock_agent_state().unwrap();
}

#[tokio::test]
async fn account_deletion_never_rolls_back_after_commit_unlink_sync_fails() {
    fn fail_after_unlink(fs: &FsRoot, path: &Path) -> Result<(), ConfigError> {
        assert_eq!(Journal::load(fs, path).unwrap().phase, Phase::Committed);
        // Unlink without syncing, then model a failed directory fsync.
        std::fs::remove_file(fs.system_path(JOURNAL_DIR).join(path.file_name().unwrap())).unwrap();
        Err(journal_error(
            path,
            io::Error::other("injected directory sync error"),
        ))
    }

    for startup in [false, true] {
        let fixture = Fixture::new();
        for dir in ["/home", "/proc/self"] {
            fs::create_dir_all(fixture.path(dir)).unwrap();
        }
        for file in [
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
            "/proc/self/mountinfo",
        ] {
            fixture
                .fs
                .write_atomic(file, b"", 0o600, fixture.owner)
                .unwrap();
        }
        let deletion = AccountDeletion::new(
            "alice",
            Owner {
                uid: 23001,
                gid: 23001,
            },
            false,
            true,
        );
        let mut txn = ConfigTxn::new(fixture.fs.clone());
        txn.stage_removal(NGINX).unwrap();

        let result = if startup {
            let mut journal = plan_journal(
                &fixture.fs,
                &txn.files,
                &[],
                &[],
                JournalEffects {
                    account_deletion: Some(deletion),
                    ..Default::default()
                },
                deadline(),
            )
            .unwrap();
            let path = fixture
                .fs
                .create_journal(
                    &journal.encode(&fixture.fs, Path::new(JOURNAL_DIR)).unwrap(),
                    false,
                )
                .unwrap();
            journal = install(
                &fixture.fs,
                &path,
                journal,
                txn.files,
                deadline(),
                FsRoot::copy_backup,
                StagedFile::write,
            )
            .unwrap();
            journal.phase = Phase::DeletingAccount;
            journal
                .account_deletion
                .as_mut()
                .unwrap()
                .capture(&fixture.fs, deadline())
                .unwrap();
            journal.store(&fixture.fs, &path).unwrap();
            recover_inner(
                &fixture.fs,
                &FakeRunner::new([Ok(output(1))]),
                &mut RecoveryReport::default(),
                fail_after_unlink,
            )
            .await
        } else {
            txn.set_account_deletion(deletion);
            txn.apply_inner(
                &FakeRunner::new([Ok(output(1)), Ok(output(1))]),
                deadline(),
                &RecoveryHealth::default(),
                fail_after_unlink,
            )
            .await
        };
        assert!(
            matches!(result, Err(ConfigError::Journal { source, .. }) if source.to_string() == "injected directory sync error")
        );
        assert!(!fixture.path(NGINX).exists());
        assert!(fixture.fs.journals().unwrap().is_empty());
        assert!(
            recover(fixture.fs.clone(), Arc::new(FakeRunner::default()))
                .await
                .service_errors
                .is_empty()
        );
        assert!(!fixture.path(NGINX).exists());
    }
}

#[tokio::test]
async fn required_home_is_checked_even_before_the_unix_deletion_phase() {
    for applied in [false, true] {
        let fixture = Fixture::new();
        fs::create_dir_all(fixture.path("/home")).unwrap();
        fs::create_dir_all(fixture.path("/proc/self")).unwrap();
        fs::write(
            fixture.path("/proc/self/mountinfo"),
            b"1 0 8:1 / / rw - ext4 /dev/test rw\n",
        )
        .unwrap();
        let deletion = AccountDeletion::new(
            "alice",
            Owner {
                uid: 23001,
                gid: 23001,
            },
            false,
            true,
        );
        let mut txn = ConfigTxn::new(fixture.fs.clone());
        txn.stage_removal(NGINX).unwrap();
        let mut journal = plan_journal(
            &fixture.fs,
            &txn.files,
            &[],
            &[],
            JournalEffects {
                account_deletion: Some(deletion),
                ..Default::default()
            },
            deadline(),
        )
        .unwrap();
        let path = fixture
            .fs
            .create_journal(
                &journal.encode(&fixture.fs, Path::new(JOURNAL_DIR)).unwrap(),
                false,
            )
            .unwrap();
        if applied {
            journal = install(
                &fixture.fs,
                &path,
                journal,
                txn.files,
                deadline(),
                FsRoot::copy_backup,
                StagedFile::write,
            )
            .unwrap();
        }
        assert_eq!(
            journal.phase,
            if applied {
                Phase::Applied
            } else {
                Phase::Staged
            }
        );
        let runner = FakeRunner::default();
        let mut report = RecoveryReport::default();
        assert!(
            recover_inner(&fixture.fs, &runner, &mut report, remove_journal)
                .await
                .is_err()
        );
        assert_eq!(fixture.fs.journals().unwrap(), [path]);
        assert!(
            report
                .service_errors
                .iter()
                .any(|error| error.message.contains("both missing"))
        );
        assert!(runner.calls().is_empty());
    }
}
