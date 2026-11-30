use std::{
    fs,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    process::{ExitStatus, Output},
    sync::Arc,
};

use super::*;
use crate::{
    command::test_support::{HostedRunner, INITIAL_GENERATION},
    config_txn::{RecoveryHealth, nginx_generation},
};

const VHOST: &str = "etc/nginx/lpanel/sites/example.com.conf";
const POOL: &str = "etc/php/8.3/fpm/pool.d/lp-alice.conf";
const SITE: &str = "home/alice/web/example.com";
const DOCROOT: &str = "/home/alice/web/example.com/public_html";
const RECORD: &str = "var/lib/lpanel-agent/accounts/alice.json";
const VALIDATION: [i32; 2] = [0, 0];
const CHANGE_PREFLIGHT: [i32; 5] = [0; 5];
const SUCCESSFUL_CHANGE_CALLS: usize = 11;
const SHARED_POOL_CHANGE_CALLS: usize = 6;

fn output(code: i32) -> Output {
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

fn service_state(state: &str, job: &str) -> Output {
    Output {
        stdout: format!("ActiveState={state}\nJob={job}\nType=notify\nNotifyAccess=main\n")
            .into_bytes(),
        ..output(0)
    }
}

fn active() -> Output {
    service_state("active", "")
}

fn successful_restart() -> [Output; 3] {
    [active(), output(0), active()]
}

fn successful_change() -> impl Iterator<Item = Output> {
    CHANGE_PREFLIGHT
        .map(output)
        .into_iter()
        .chain(successful_restart())
        .chain(successful_restart())
}

fn successful_rollback() -> impl Iterator<Item = Output> {
    VALIDATION
        .map(output)
        .into_iter()
        .chain(successful_restart())
        .chain(successful_restart())
}

fn shared_pool_change() -> impl Iterator<Item = Output> {
    [output(0), output(0), output(0)]
        .into_iter()
        .chain(successful_restart())
}

fn original_system_domains(key: &str) -> Result<String, env::VarError> {
    match key {
        "LPANEL_PANEL_DOMAIN" => Ok("panel.example.net".into()),
        "LPANEL_MAIL_HOST" => Ok("mail.example.net".into()),
        "LPANEL_LANDING_DOMAIN" => Ok("example.net".into()),
        _ => Err(env::VarError::NotPresent),
    }
}

struct Fixture {
    root: tempfile::TempDir,
    ops: Operations,
    runner: Arc<HostedRunner>,
    owner: Owner,
}

impl Fixture {
    fn new(codes: impl IntoIterator<Item = i32>) -> Self {
        Self::with_outputs(codes.into_iter().map(output))
    }

    fn with_outputs(outputs: impl IntoIterator<Item = Output>) -> Self {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        for dir in [
            "home",
            "etc/nginx/lpanel/sites",
            "etc/php/8.3/fpm/pool.d",
            "usr/sbin",
            "var/lib/lpanel/backups",
        ] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        fs::write(root.path().join("usr/sbin/php-fpm8.3"), []).unwrap();
        fs::set_permissions(
            root.path().join("var/lib/lpanel/backups"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let agent = Owner {
            uid: geteuid().as_raw(),
            gid: getegid().as_raw(),
        };
        let owner = if geteuid().is_root() {
            Owner {
                uid: 23001,
                gid: 23001,
            }
        } else {
            agent
        };
        let web_gid = if geteuid().is_root() { 33 } else { agent.gid };
        std::fs::write(
            root.path().join("etc/passwd"),
            format!(
                "alice:x:{}:{}:Lpanel hosting account:/home/alice:/usr/sbin/nologin\n",
                owner.uid, owner.gid
            ),
        )
        .unwrap();
        std::fs::write(
            root.path().join("etc/group"),
            format!("www-data:x:{web_gid}:\nalice:x:{}:\n", owner.gid),
        )
        .unwrap();
        fs.write_atomic("/etc/shadow", b"alice:!:20000:0:99999:7:::\n", 0o600, agent)
            .unwrap();
        fs.private_directory(Path::new("/var/lib/lpanel-agent/accounts"))
            .unwrap();
        fs.write_atomic(
            format!("/{RECORD}"),
            &serde_json::to_vec(&json!({
                "disk_mb": null, "state": {"phase": "ready", "owner": owner,
                "suspended": false, "quota_enforced": false}
            }))
            .unwrap(),
            0o600,
            agent,
        )
        .unwrap();
        fs.create_account_home("alice", owner, web_gid).unwrap();
        let runner = Arc::new(HostedRunner::new(root.path(), outputs));
        let ops = Operations {
            fs,
            runner: runner.clone(),
            recovery: RecoveryHealth::default(),
        };
        Self {
            root,
            ops,
            runner,
            owner,
        }
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.path().join(path.trim_start_matches('/'))
    }

    async fn site(&self, action: Action, params: Value) -> Result<Value, ResponseError> {
        dispatch_with_env(
            &self.ops,
            action,
            params.as_object().unwrap(),
            Instant::now() + Duration::from_secs(10),
            original_system_domains,
        )
        .await
    }

    async fn apply_with_short_deadline(&self, action: Action) -> Result<(), ResponseError> {
        // Start the probe deadline after waiting for other tests to release the config lock.
        let fs = &self.ops.fs;
        let deadline = Instant::now() + Duration::from_secs(10);
        let guard = ConfigGuard::acquire(fs, self.runner.as_ref(), deadline, &self.ops.recovery)
            .await
            .unwrap();
        let (txn, _) = match action {
            Action::Create => {
                let templates = SiteTemplates::with_system_domains(
                    fs,
                    "alice",
                    "example.com",
                    &[],
                    "8.3",
                    original_system_domains,
                )
                .unwrap();
                prepare_create(fs, &templates, "alice", "8.3", deadline).unwrap()
            }
            Action::Delete => prepare_delete(fs, "alice", "example.com", deadline).unwrap(),
        };
        txn.apply_locked(
            &guard,
            self.runner.as_ref(),
            Instant::now() + Duration::from_millis(500),
            &self.ops.recovery,
        )
        .await
        .map_err(config_error)
    }

    async fn create(&self, domain: &str, aliases: &[&str]) -> Result<Value, ResponseError> {
        self.site(
            Action::Create,
            json!({"user":"alice", "domain":domain, "aliases":aliases, "php":"8.3"}),
        )
        .await
    }

    async fn delete(&self, domain: &str) -> Result<Value, ResponseError> {
        self.site(Action::Delete, json!({"user":"alice", "domain":domain}))
            .await
    }

    fn assert_rolled_back(&self) {
        for path in [VHOST, POOL, SITE] {
            assert!(!self.path(path).exists(), "{path} remains after rollback");
        }
        assert_eq!(
            fs::read_dir(self.path("home/.lpanel-site-staging"))
                .unwrap()
                .count(),
            0
        );
        assert!(self.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn create_and_delete_share_a_pool_and_preserve_customer_files() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain(shared_pool_change())
            .chain(successful_change())
            .chain(successful_change()),
    );
    let result = fixture
        .create("Example.COM", &["www.example.com"])
        .await
        .unwrap();
    assert_eq!(result, json!({"docroot": DOCROOT}));
    let vhost = fs::read_to_string(fixture.path(VHOST)).unwrap();
    assert!(vhost.starts_with("# managed-by: lpanel\n# lpanel-account: alice\n"));
    assert!(vhost.contains("server_name example.com www.example.com;"));
    let pool = fixture.path(POOL);
    assert!(fs::read(&pool).unwrap().starts_with(POOL_MARKER));
    let index = fixture.path(DOCROOT).join("index.html");
    for (path, mode) in [(fixture.path(DOCROOT), 0o755), (index.clone(), 0o644)] {
        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (fixture.owner.uid, fixture.owner.gid)
        );
        assert_eq!(metadata.mode() & 0o7777, mode);
    }
    assert!(
        fs::read_to_string(&index)
            .unwrap()
            .contains("Your website is ready")
    );
    let calls = fixture.runner.calls();
    assert_eq!(calls[0].program, "/usr/sbin/nginx");
    assert_eq!(calls[0].args, ["-t", "-q"]);
    assert_eq!(calls[1].program, "/usr/sbin/nginx");
    assert_eq!(calls[1].args, ["-t"]);
    assert_eq!(calls[2].program, "/usr/sbin/php-fpm8.3");
    assert_eq!(calls[2].args, ["-t"]);
    assert_eq!(calls[6].args, ["restart", "--", "php8.3-fpm.service"]);
    assert_eq!(calls[7].args[0], "show");
    assert_eq!(calls[7].args.last().unwrap(), "php8.3-fpm.service");
    assert_eq!(calls[9].args, ["reload", "nginx.service"]);
    assert_eq!(calls[10].args[0], "show");
    assert_eq!(calls[10].args.last().unwrap(), "nginx.service");
    let generation = nginx_generation(&fixture.ops.fs).unwrap();
    assert_ne!(generation, INITIAL_GENERATION);
    assert_eq!(fixture.runner.services.served_generations(), [generation]);

    fs::write(&index, "Customer content").unwrap();
    let pool_inode = fs::metadata(&pool).unwrap().ino();
    fixture.create("other.example.com", &[]).await.unwrap();
    assert_eq!(fs::metadata(&pool).unwrap().ino(), pool_inode);
    fixture.delete("example.com").await.unwrap();
    let calls = fixture.runner.calls();
    let shared = &calls[SUCCESSFUL_CHANGE_CALLS..];
    assert_eq!(shared.len(), 2 * SHARED_POOL_CHANGE_CALLS);
    for (offset, change) in shared
        .as_chunks::<SHARED_POOL_CHANGE_CALLS>()
        .0
        .iter()
        .enumerate()
    {
        assert!(change.iter().all(|call| {
            call.program != "/usr/sbin/php-fpm8.3"
                && !call.args.iter().any(|arg| arg == "php8.3-fpm.service")
        }));
        let operation = if offset == 0 { "reload" } else { "restart" };
        assert_eq!(change[4].args, [operation, "nginx.service"]);
    }
    assert!(!fixture.path(VHOST).exists());
    assert_eq!(fs::metadata(&pool).unwrap().ino(), pool_inode);
    fixture.delete("other.example.com").await.unwrap();
    assert!(!pool.exists());
    assert_eq!(fs::read_to_string(&index).unwrap(), "Customer content");
    fixture.create("example.com", &[]).await.unwrap();
    assert_eq!(fs::read_to_string(&index).unwrap(), "Customer content");
}

#[tokio::test]
async fn creating_with_a_shared_pool_requires_the_existing_socket() {
    let fixture = Fixture::with_outputs(successful_change().chain([0, 0, 0].map(output)));
    fixture.create("other.example.com", &[]).await.unwrap();
    let before = fixture.runner.calls().len();
    fs::remove_file(fixture.path("/run/php/lp-alice.sock")).unwrap();

    let error = fixture
        .apply_with_short_deadline(Action::Create)
        .await
        .unwrap_err();
    assert!(
        error.message.contains("lp-alice.sock") && error.message.contains("connectable"),
        "{error:?}"
    );
    let calls = fixture.runner.calls();
    assert_eq!(calls.len() - before, 3);
    assert!(
        calls[before..]
            .iter()
            .all(|call| call.program == "/usr/sbin/nginx")
    );
    assert!(!fixture.path(VHOST).exists());
    assert!(!fixture.path(SITE).exists());
    assert!(fixture.path(POOL).is_file());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn all_sites_can_be_deleted_after_removing_their_shared_php_version() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain(shared_pool_change())
            .chain(shared_pool_change()),
    );
    fixture.create("other.example.com", &[]).await.unwrap();
    fixture.create("example.com", &[]).await.unwrap();
    let before = fixture.runner.calls().len();
    let pool = fs::read(fixture.path(POOL)).unwrap();
    fs::remove_file(fixture.path("usr/sbin/php-fpm8.3")).unwrap();
    fs::remove_file(fixture.path("/run/php/lp-alice.sock")).unwrap();

    fixture.delete("example.com").await.unwrap();
    assert!(!fixture.path(VHOST).exists());
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    fixture.delete("other.example.com").await.unwrap();

    assert!(!fixture.path(POOL).exists());
    assert!(fixture.path(DOCROOT).join("index.html").is_file());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert!(fixture.runner.calls()[before..].iter().all(|call| {
        call.program != "/usr/sbin/php-fpm8.3"
            && !call.args.iter().any(|arg| arg == "php8.3-fpm.service")
    }));
}

#[tokio::test]
async fn a_failed_nginx_test_rolls_back_both_configs_and_the_staged_docroot() {
    let fixture = Fixture::new([0, 1, 0, 0]);
    let error = fixture.create("example.com", &[]).await.unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    let calls = fixture.runner.calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].args, ["-t", "-q"]);
    assert!(calls[1..].iter().all(|call| call.args == ["-t"]));
    assert!(
        calls
            .iter()
            .all(|call| call.program != "/usr/bin/systemctl")
    );
    fixture.assert_rolled_back();
}

fn conflicting_name_warning(name: &str) -> Output {
    let mut warning = output(0);
    warning.stderr = format!("nginx: [warn] conflicting server name \"{name}\" on 0.0.0.0:80, ignored\nnginx: configuration file /etc/nginx/nginx.conf test is successful\n").into_bytes();
    warning
}

#[tokio::test]
async fn create_rejects_a_new_nginx_conflicting_name_warning() {
    let fixture = Fixture::with_outputs(
        [output(0), conflicting_name_warning("example.com")]
            .into_iter()
            .chain(VALIDATION.map(output)),
    );
    let error = fixture.create("example.com", &[]).await.unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert!(
        error.message.contains("conflicting server name"),
        "{error:?}"
    );
    fixture.assert_rolled_back();
}

#[tokio::test]
async fn delete_allows_an_unchanged_or_removed_nginx_conflict() {
    for (previous, candidate) in [
        (
            conflicting_name_warning("unrelated.example.org"),
            conflicting_name_warning("unrelated.example.org"),
        ),
        (conflicting_name_warning("example.com"), output(0)),
    ] {
        let fixture = Fixture::with_outputs(
            successful_change()
                .chain([previous, candidate])
                .chain(successful_change().skip(2)),
        );
        fixture.create("example.com", &[]).await.unwrap();
        fixture.delete("example.com").await.unwrap();
        assert!(!fixture.path(VHOST).exists());
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_successful_nginx_reload_serving_the_old_generation_rolls_back() {
    let fixture = Fixture::with_outputs(successful_change().chain(successful_rollback()));
    fixture.runner.services.reject_nginx_reloads(1);
    let error = fixture
        .apply_with_short_deadline(Action::Create)
        .await
        .unwrap_err();
    assert!(
        error
            .message
            .contains("nginx did not serve the expected generation"),
        "{error:?}"
    );
    let calls = fixture.runner.calls();
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.args == ["reload", "nginx.service"])
            .count(),
        2
    );
    assert!(
        !calls
            .iter()
            .any(|call| call.args == ["restart", "nginx.service"])
    );
    let served = fixture.runner.services.served_generations();
    assert!(served.len() > 1);
    assert!(served.iter().all(|id| id == INITIAL_GENERATION));
    assert_eq!(
        nginx_generation(&fixture.ops.fs).unwrap(),
        INITIAL_GENERATION
    );
    fixture.assert_rolled_back();
}

#[tokio::test]
async fn a_php_fpm_apply_without_a_listening_socket_rolls_back() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .take(8)
            .chain(successful_rollback().take(5)),
    );
    fixture.runner.services.keep_php_socket_state();
    let error = fixture
        .apply_with_short_deadline(Action::Create)
        .await
        .unwrap_err();
    assert!(
        error.message.contains("lp-alice.sock") && error.message.contains("connectable"),
        "{error:?}"
    );
    let calls = fixture.runner.calls();
    assert_eq!(calls[11].args, ["reload", "php8.3-fpm.service"]);
    assert_eq!(calls.len(), 13);
    assert!(fixture.runner.services.served_generations().is_empty());
    fixture.assert_rolled_back();
}

#[tokio::test]
async fn php_socket_does_not_substitute_for_main_process_readiness() {
    for properties in [
        "Type=simple\nNotifyAccess=main",
        "Type=notify\nNotifyAccess=all",
    ] {
        let mut unverified = active();
        unverified.stdout = format!("ActiveState=active\nJob=\n{properties}\n").into_bytes();
        let fixture = Fixture::with_outputs(
            successful_change()
                .take(7)
                .chain([unverified.clone()])
                .chain(VALIDATION.map(output))
                .chain([
                    active(),
                    output(0),
                    unverified.clone(),
                    output(0),
                    unverified,
                ])
                .chain(successful_rollback()),
        );
        fixture.runner.services.keep_php_socket_state();
        let socket = fixture.path("/run/php/lp-alice.sock");
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();

        let error = fixture.create("example.com", &[]).await.unwrap_err();
        assert!(
            error.message.contains("no confirmed restart completion"),
            "{error:?}"
        );
        assert!(error.message.contains("rollback failed"), "{error:?}");
        assert!(!fixture.path(VHOST).exists());
        assert!(!fixture.path(POOL).exists());
        assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);
        let calls = fixture.runner.calls();
        assert_eq!(calls[6].args, ["restart", "--", "php8.3-fpm.service"]);
        assert_eq!(calls[11].args, ["reload", "php8.3-fpm.service"]);
        assert_eq!(calls[13].args, ["restart", "php8.3-fpm.service"]);
        for check in [&calls[7], &calls[12], &calls[14]] {
            assert!(check.args.iter().any(|arg| arg == "--property=Type"));
            assert!(
                check
                    .args
                    .iter()
                    .any(|arg| arg == "--property=NotifyAccess")
            );
        }
        drop(listener);
        let report =
            crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
        assert!(report.service_errors.is_empty(), "{report:?}");
        fixture.assert_rolled_back();
    }
}

#[tokio::test]
async fn a_removed_pool_with_a_still_listening_socket_rolls_back() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(successful_change())
            .chain(successful_rollback()),
    );
    fixture.create("example.com", &[]).await.unwrap();
    fixture.runner.services.keep_php_socket_state();
    let error = fixture
        .apply_with_short_deadline(Action::Delete)
        .await
        .unwrap_err();
    assert!(
        error.message.contains("lp-alice.sock") && error.message.contains("unavailable"),
        "{error:?}"
    );
    assert!(fixture.path(VHOST).is_file());
    assert!(fixture.path(POOL).is_file());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn php_fpm_rollback_restarts_an_offline_service_with_the_restored_pool() {
    for restart_fails in [false, true] {
        let offline = || service_state("failed", "");
        let before_restart = successful_change()
            .chain(
                successful_change()
                    .take(SUCCESSFUL_CHANGE_CALLS - 1)
                    .chain([offline()]),
            )
            .chain(VALIDATION.map(output))
            .chain(successful_restart())
            .chain([offline()]);
        let fixture = Fixture::with_outputs(
            before_restart
                .chain([output(i32::from(restart_fails))])
                .chain((!restart_fails).then(active))
                .chain(
                    restart_fails
                        .then(|| {
                            VALIDATION
                                .map(output)
                                .into_iter()
                                .chain(successful_restart())
                                .chain([service_state("inactive", ""), output(0), active()])
                        })
                        .into_iter()
                        .flatten(),
                ),
        );
        fixture.create("example.com", &[]).await.unwrap();
        let pool = fs::read(fixture.path(POOL)).unwrap();

        assert!(fixture.delete("example.com").await.is_err());
        assert!(fixture.path(VHOST).is_file());
        assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
        let calls = fixture.runner.calls();
        let restarts = |calls: &[Command]| {
            calls
                .iter()
                .filter(|call| call.args == ["restart", "php8.3-fpm.service"])
                .count()
        };
        assert_eq!(restarts(&calls), 1);
        let socket = fixture.path("/run/php/lp-alice.sock");
        if restart_fails {
            assert!(!socket.exists());
            assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);
            let report =
                crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
            assert!(report.service_errors.is_empty(), "{report:?}");
            assert_eq!(restarts(&fixture.runner.calls()), 2);
        }
        assert!(tokio::net::UnixStream::connect(&socket).await.is_ok());
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn failures_after_docroot_rename_roll_back_live_configuration_and_allow_retry() {
    for block_journal in [false, true] {
        let fixture = Fixture::with_outputs(
            successful_change()
                .chain(successful_rollback())
                .chain(
                    block_journal
                        .then(successful_rollback)
                        .into_iter()
                        .flatten(),
                )
                .chain(successful_change()),
        );
        let index = fixture.path(DOCROOT).join("index.html");
        let published_index = index.clone();
        let web = fixture.path("/home/alice/web");
        let published_web = web.clone();
        let journal_dir = fixture.path(crate::fs_root::JOURNAL_DIR);
        let journal_dir_hook = journal_dir.clone();
        fixture.ops.fs.before_site_publication_sync(move || {
            // The docroot is already visible to the account at this point.
            assert!(published_index.is_file());
            fs::write(&published_index, b"customer data")?;
            fs::set_permissions(published_web, fs::Permissions::from_mode(0o700))?;
            if block_journal {
                fs::set_permissions(journal_dir_hook, fs::Permissions::from_mode(0o777))
            } else {
                Err(nix::errno::Errno::EIO.into())
            }
        });

        let error = fixture.create("example.com", &[]).await.unwrap_err();
        let expected_error = if block_journal {
            "transaction journal"
        } else {
            "publish site docroot"
        };
        assert!(error.message.contains(expected_error), "{error:?}");
        assert!(!fixture.path(VHOST).exists());
        assert!(!fixture.path(POOL).exists());
        assert_eq!(fs::metadata(&web).unwrap().mode() & 0o7777, 0o750);
        assert!(!fixture.path(SITE).exists());
        let staging = fixture.path("home/.lpanel-site-staging");
        let held = fs::read_dir(&staging)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(
            fs::read(held.join("public_html/index.html")).unwrap(),
            b"customer data"
        );
        let calls = fixture.runner.calls();
        assert_eq!(calls[calls.len() - 2].args, ["reload", "nginx.service"]);
        if block_journal {
            fs::set_permissions(journal_dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);
        } else {
            assert!(fixture.ops.fs.journals().unwrap().is_empty());
        }

        let report = crate::config_txn::recover(
            FsRoot::new(fixture.root.path()).unwrap(),
            fixture.runner.clone(),
        )
        .await;
        assert!(report.service_errors.is_empty(), "{report:?}");
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
        assert!(!fixture.path(VHOST).exists());
        assert!(!fixture.path(POOL).exists());
        fixture.create("example.com", &[]).await.unwrap();
        assert!(
            fs::read_to_string(index)
                .unwrap()
                .contains("Your website is ready")
        );
    }
}

#[tokio::test]
async fn a_displaced_entry_in_the_rollback_slot_cannot_block_configuration_recovery() {
    for replay in [false, true] {
        let fixture = Fixture::with_outputs(
            successful_change()
                .chain(successful_rollback())
                .chain(replay.then(successful_rollback).into_iter().flatten())
                .chain(successful_change()),
        );
        let journal_dir = fixture.path(crate::fs_root::JOURNAL_DIR);
        let site = fixture.path(SITE);
        let moved_site = site.with_file_name("tenant-moved-site");
        let staging = fixture.path("home/.lpanel-site-staging");
        let web = site.parent().unwrap().to_owned();
        let hook_paths = (
            journal_dir.clone(),
            staging.clone(),
            site.clone(),
            moved_site.clone(),
        );
        fixture.ops.fs.before_site_publication_sync(move || {
            let (journal_dir, staging, site, moved_site) = hook_paths;
            // Model a rollback that moved a replacement entry while the tenant
            // filled the domain name again. Replay sees the same private slot.
            let journal = fs::read_dir(&journal_dir)?.next().unwrap()?;
            let mut held = journal.file_name();
            held.push(".rollback");
            let held = staging.join(held);
            fs::rename(&site, moved_site)?;
            if replay {
                symlink("customer-link", held)?;
                fs::set_permissions(&journal_dir, fs::Permissions::from_mode(0o777))?;
            } else {
                fs::create_dir(&held)?;
                fs::write(held.join("data"), b"displaced data")?;
            }
            fs::create_dir(&site)?;
            fs::write(site.join("data"), b"current data")?;
            fs::set_permissions(site.parent().unwrap(), fs::Permissions::from_mode(0o700))?;
            Err(nix::errno::Errno::EIO.into())
        });

        fixture.create("example.com", &[]).await.unwrap_err();
        if replay {
            fs::set_permissions(&journal_dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);
            let report = crate::config_txn::recover(
                FsRoot::new(fixture.root.path()).unwrap(),
                fixture.runner.clone(),
            )
            .await;
            assert!(report.service_errors.is_empty(), "{report:?}");
        }
        assert!(!fixture.path(VHOST).exists());
        assert!(!fixture.path(POOL).exists());
        assert_eq!(fs::metadata(web).unwrap().mode() & 0o7777, 0o750);
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
        assert_eq!(fs::read(site.join("data")).unwrap(), b"current data");
        assert!(moved_site.join("public_html/index.html").is_file());
        let held = fs::read_dir(staging)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(held.extension().unwrap(), "quarantine");
        assert_eq!(fs::read_dir(held.parent().unwrap()).unwrap().count(), 1);
        if replay {
            assert_eq!(fs::read_link(held).unwrap(), Path::new("customer-link"));
        } else {
            assert_eq!(fs::read(held.join("data")).unwrap(), b"displaced data");
        }
        fixture.create("other.example.com", &[]).await.unwrap();
    }
}

#[tokio::test]
async fn failed_create_stops_nginx_if_it_started_after_the_service_snapshot() {
    let fixture = Fixture::with_outputs(
        [0, 0, 0, 0, 3]
            .map(output)
            .into_iter()
            .chain(successful_restart())
            .chain(successful_restart())
            .chain(VALIDATION.map(output))
            .chain(successful_restart())
            .chain([active(), output(0), service_state("inactive", "")]),
    );
    fixture
        .ops
        .fs
        .before_site_publication_sync(|| Err(nix::errno::Errno::EIO.into()));

    let error = fixture.create("example.com", &[]).await.unwrap_err();
    assert!(error.message.contains("publish site docroot"), "{error:?}");
    let calls = fixture.runner.calls();
    assert_eq!(calls[calls.len() - 2].args, ["stop", "nginx.service"]);
    assert_eq!(calls.last().unwrap().args[0], "show");
    assert!(!fixture.path(VHOST).exists());
    assert!(!fixture.path(POOL).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn site_create_fails_without_starting_inactive_php_fpm() {
    let fixture = Fixture::with_outputs(
        [0, 0, 0, 3, 0]
            .map(output)
            .into_iter()
            .chain([service_state("inactive", "")])
            .chain(VALIDATION.map(output))
            .chain([service_state("inactive", "")])
            .chain(successful_restart()),
    );
    let error = fixture.create("example.com", &[]).await.unwrap_err();
    assert!(error.message.contains("php8.3-fpm.service"), "{error:?}");
    assert!(
        fixture
            .runner
            .calls()
            .iter()
            .filter(|call| {
                call.args
                    .last()
                    .is_some_and(|arg| arg == "php8.3-fpm.service")
            })
            .all(|call| matches!(call.args[0].to_str(), Some("show" | "is-active")))
    );
    fixture.assert_rolled_back();
}

#[tokio::test]
async fn deletes_a_site_while_nginx_is_failed_or_inactive() {
    for state in ["failed", "inactive"] {
        let fixture = Fixture::with_outputs(
            successful_change()
                .chain([0, 0, 0, 3, 0].map(output))
                .chain([service_state(state, "")])
                .chain(successful_restart()),
        );
        fixture.create("example.com", &[]).await.unwrap();
        let probe_dir = fixture.path("/run/lpanel-nginx");
        fs::remove_dir_all(&probe_dir).unwrap();
        fixture.delete("example.com").await.unwrap();

        assert_eq!(fs::metadata(&probe_dir).unwrap().mode() & 0o777, 0o700);
        assert!(!fixture.path(VHOST).exists());
        assert!(!fixture.path(POOL).exists());
        assert!(fixture.path(DOCROOT).join("index.html").is_file());
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
        let calls = fixture.runner.calls();
        assert!(
            calls[SUCCESSFUL_CHANGE_CALLS..]
                .iter()
                .filter(|call| { call.args.last().is_some_and(|arg| arg == "nginx.service") })
                .all(|call| matches!(call.args[0].to_str(), Some("show" | "is-active")))
        );
        assert_eq!(fixture.runner.services.served_generations().len(), 1);
    }
}

#[tokio::test]
async fn site_creation_rolls_back_when_nginx_is_failed_or_inactive() {
    for state in ["failed", "inactive"] {
        let fixture = Fixture::with_outputs(
            [0, 0, 0, 0, 3]
                .map(output)
                .into_iter()
                .chain(successful_restart())
                .chain([service_state(state, "")])
                .chain(VALIDATION.map(output))
                .chain(successful_restart())
                .chain([service_state(state, "")]),
        );
        let error = fixture.create("example.com", &[]).await.unwrap_err();
        assert!(error.message.contains("nginx.service"), "{error:?}");
        assert!(fixture.runner.services.served_generations().is_empty());
        assert!(
            fixture
                .runner
                .calls()
                .iter()
                .filter(|call| { call.args.last().is_some_and(|arg| arg == "nginx.service") })
                .all(|call| matches!(call.args[0].to_str(), Some("show" | "is-active")))
        );
        fixture.assert_rolled_back();
    }
}

#[tokio::test]
async fn a_pending_nginx_job_blocks_deletion_when_nginx_was_inactive() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain([0, 0, 0, 3, 0].map(output))
            .chain([service_state("failed", "123")])
            .chain(VALIDATION.map(output))
            .chain([service_state("failed", "")])
            .chain(successful_restart()),
    );
    fixture.create("example.com", &[]).await.unwrap();
    let error = fixture.delete("example.com").await.unwrap_err();
    assert!(
        error.message.contains("no confirmed restart completion"),
        "{error:?}"
    );
    assert!(fixture.path(VHOST).exists());
    assert!(fixture.path(POOL).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn failed_or_unconfirmed_reload_rolls_back_create_and_delete() {
    for action in [Action::Create, Action::Delete] {
        for first_unit in [true, false] {
            for (status, state, job) in [
                (1, "", ""),
                (0, "active", "123"),
                (0, "failed", "123"),
                (0, "failed", ""),
                (0, "inactive", ""),
            ] {
                let deleting = matches!(action, Action::Delete);
                let fixture = Fixture::with_outputs(
                    deleting
                        .then(successful_change)
                        .into_iter()
                        .flatten()
                        .chain(CHANGE_PREFLIGHT.map(output))
                        .chain((!first_unit).then(successful_restart).into_iter().flatten())
                        .chain([active(), output(status)])
                        .chain((status == 0).then(|| service_state(state, job)))
                        .chain(successful_rollback()),
                );
                let error = if deleting {
                    fixture.create("example.com", &[]).await.unwrap();
                    let vhost = fs::read(fixture.path(VHOST)).unwrap();
                    let pool = fs::read(fixture.path(POOL)).unwrap();
                    let error = fixture.delete("example.com").await.unwrap_err();
                    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), vhost);
                    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
                    assert!(fixture.path(DOCROOT).join("index.html").is_file());
                    error
                } else {
                    let error = fixture.create("example.com", &[]).await.unwrap_err();
                    fixture.assert_rolled_back();
                    error
                };
                assert!(fixture.ops.fs.journals().unwrap().is_empty());
                let unit = if deleting == first_unit {
                    "nginx.service"
                } else {
                    "php8.3-fpm.service"
                };
                if status == 0 {
                    assert!(error.message.contains(unit), "{error:?}");
                    assert!(
                        error.message.contains("no confirmed restart completion"),
                        "{error:?}"
                    );
                } else {
                    assert!(matches!(error.code, ErrorCode::CommandFailed), "{error:?}");
                }
                let calls = fixture.runner.calls();
                let failed_restart = usize::from(deleting) * SUCCESSFUL_CHANGE_CALLS
                    + CHANGE_PREFLIGHT.len()
                    + usize::from(!first_unit) * 3
                    + 1;
                assert_eq!(calls[failed_restart].args.last().unwrap(), unit);
            }
        }
    }
}

#[tokio::test]
async fn recreating_with_a_retained_docroot_keeps_journal_when_rollback_cannot_confirm_nginx() {
    let unsettled = || service_state("active", "123");
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(successful_change())
            .chain(successful_change().take(SUCCESSFUL_CHANGE_CALLS - 1))
            .chain([unsettled()])
            .chain(VALIDATION.map(output))
            .chain(successful_restart())
            .chain([active(), output(0), unsettled(), output(0), unsettled()])
            .chain(VALIDATION.map(output))
            .chain(successful_restart())
            .chain(successful_restart()),
    );
    fixture.create("example.com", &[]).await.unwrap();
    fixture.delete("example.com").await.unwrap();
    let index = fixture.path(DOCROOT).join("index.html");
    fs::write(&index, b"customer content").unwrap();

    let error = fixture.create("example.com", &[]).await.unwrap_err();
    assert!(error.message.contains("rollback failed"), "{error:?}");
    assert!(!fixture.path(VHOST).exists());
    assert!(!fixture.path(POOL).exists());
    assert_eq!(fs::read(&index).unwrap(), b"customer content");
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);
    let calls = fixture.runner.calls();
    assert_eq!(calls[calls.len() - 2].args, ["restart", "nginx.service"]);
    let report = fixture.ops.recovery.report().await;
    assert_eq!(report.service_errors[0].service, "nginx.service");

    let recovery = crate::config_txn::recover(
        FsRoot::new(fixture.root.path()).unwrap(),
        fixture.runner.clone(),
    )
    .await;
    assert!(recovery.service_errors.is_empty(), "{recovery:?}");
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert_eq!(fs::read(index).unwrap(), b"customer content");
}

#[tokio::test]
async fn a_new_system_domain_reservation_blocks_creation_but_allows_managed_deletion() {
    let fixture = Fixture::with_outputs(successful_change().chain(successful_change()));
    let new_system_domains = |key: &str| match key {
        "LPANEL_LANDING_DOMAIN" => Ok("example.com".into()),
        _ => original_system_domains(key),
    };
    let create = json!({"user":"alice", "domain":"example.com", "php":"8.3"});
    let error = dispatch_with_env(
        &fixture.ops,
        Action::Create,
        create.as_object().unwrap(),
        Instant::now() + Duration::from_secs(10),
        new_system_domains,
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation), "{error:?}");
    assert!(
        error.message.contains("reserved system domain"),
        "{error:?}"
    );

    fixture.create("example.com", &[]).await.unwrap();
    let delete = json!({"user":"alice", "domain":"EXAMPLE.COM"});
    dispatch_with_env(
        &fixture.ops,
        Action::Delete,
        delete.as_object().unwrap(),
        Instant::now() + Duration::from_secs(10),
        new_system_domains,
    )
    .await
    .unwrap();
    assert!(!fixture.path(VHOST).exists());
    assert!(fixture.path(DOCROOT).join("index.html").is_file());
}

#[tokio::test]
async fn active_and_disabled_vhosts_reserve_their_names() {
    let fixture = Fixture::with_outputs(successful_change());
    fixture
        .create("example.com", &["alias.example.com"])
        .await
        .unwrap();
    let off = fixture.path(VHOST).with_extension("off");
    fs::rename(fixture.path(VHOST), &off).unwrap();
    for (domain, aliases) in [
        ("EXAMPLE.COM", &[][..]),
        ("alias.example.com", &[][..]),
        ("other.example.com", &["EXAMPLE.COM"][..]),
    ] {
        let error = fixture.create(domain, aliases).await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    }
    assert!(off.is_file());
    assert_eq!(fixture.runner.calls().len(), SUCCESSFUL_CHANGE_CALLS);
}

#[tokio::test]
async fn leading_dot_nginx_name_reserves_the_apex_as_a_domain_or_alias() {
    for extension in ["conf", "off"] {
        let fixture = Fixture::new([]);
        let vhost = fixture
            .path(VHOST)
            .with_file_name(format!("another.example.com.{extension}"));
        fs::write(
            &vhost,
            "server { listen 80; server_name \".EXAMPLE.COM\"; }\n",
        )
        .unwrap();
        for (domain, aliases) in [
            ("example.com", &[][..]),
            ("a.b.example.com", &[][..]),
            ("new.example.com", &["example.com"][..]),
            ("other.example.net", &["a.example.com"][..]),
        ] {
            let error = fixture.create(domain, aliases).await.unwrap_err();
            assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
        }
        assert!(!fixture.path(VHOST).exists());
        assert!(fixture.runner.calls().is_empty());
    }
}

#[tokio::test]
async fn an_unmanaged_hosted_wildcard_reserves_covered_names() {
    let fixture = Fixture::new([]);
    fs::write(
        fixture.path(VHOST).with_file_name("local.conf"),
        "server { server_name *.example.com mail.*; }\n",
    )
    .unwrap();
    for domain in ["foo.example.com", "mail.example.org"] {
        let error = fixture.create(domain, &[]).await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    }
    assert!(fixture.runner.calls().is_empty());
}

#[tokio::test]
async fn managed_wildcards_reserve_primary_and_alias_names_in_active_and_disabled_vhosts() {
    for (ext, names) in [
        ("conf", "*.example.com other.example.net"),
        ("off", "other.example.net *.example.com"),
    ] {
        let fixture = Fixture::new([]);
        let vhost = fixture
            .path(VHOST)
            .with_file_name(format!("other.example.net.{ext}"));
        fs::write(
            vhost,
            format!(
                "# managed-by: lpanel\n# lpanel-account: alice\nserver {{ server_name {names}; }}\n"
            ),
        )
        .unwrap();
        for (domain, aliases) in [
            ("a.example.com", &[][..]),
            ("test.example.net", &["a.b.example.com"][..]),
        ] {
            let error = fixture.create(domain, aliases).await.unwrap_err();
            assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
        }
        assert!(fixture.runner.calls().is_empty());
    }
}

#[tokio::test]
async fn trailing_wildcards_reserve_names_in_active_and_disabled_vhosts() {
    for ext in ["conf", "off"] {
        let fixture = Fixture::new([]);
        let vhost = fixture
            .path(VHOST)
            .with_file_name(format!("other.example.org.{ext}"));
        fs::write(vhost, "# managed-by: lpanel\n# lpanel-account: bob\nserver { server_name other.example.org \"MAIL.*\"; }\n").unwrap();

        let error = fixture.create("mail.example.org", &[]).await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
        let error = fixture
            .create("new.example.org", &["mail.sub.example.org"])
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
        assert!(fixture.runner.calls().is_empty());
    }
}

#[test]
fn hosted_name_overlap_is_symmetric_and_respects_label_boundaries() {
    for (wildcard, name, overlaps) in [
        ("*.example.com", "a.example.com", true),
        ("*.example.com", "example.com", false),
        (".example.com", "example.com", true),
        (".example.com", "a.b.example.com", true),
        ("*.example.com", "a.notexample.com", false),
        ("*.example.com", ".a.example.com", true),
        ("mail.*", "mail.example.org", true),
        ("mail.*", "mail.sub.example.org", true),
        ("mail.*", "webmail.example.org", false),
        ("mail.*", "mailing.example.org", false),
    ] {
        assert_eq!(hosted_names_overlap(wildcard, name), overlaps);
        assert_eq!(hosted_names_overlap(name, wildcard), overlaps);
    }
}

#[tokio::test]
async fn delete_allows_verified_vhost_without_an_installed_pool() {
    for missing in ["pool", "version", "binary"] {
        let fixture = Fixture::with_outputs(successful_change().chain(shared_pool_change()));
        fixture.create("example.com", &[]).await.unwrap();
        match missing {
            "pool" => fs::remove_file(fixture.path(POOL)).unwrap(),
            "version" => fs::remove_dir_all(fixture.path("etc/php/8.3")).unwrap(),
            _ => fs::remove_file(fixture.path("usr/sbin/php-fpm8.3")).unwrap(),
        }
        if missing == "binary" {
            let error = fixture.delete("example.com").await.unwrap_err();
            assert_eq!(error.message, "PHP 8.3 is uninstalled but still running");
            assert!(fixture.path(VHOST).exists());
            assert!(fixture.path(POOL).exists());
            assert!(fixture.ops.fs.journals().unwrap().is_empty());
            assert_eq!(fixture.runner.calls().len(), SUCCESSFUL_CHANGE_CALLS);
            fs::remove_file(fixture.path("/run/php/lp-alice.sock")).unwrap();
        }
        fixture.delete("example.com").await.unwrap();
        assert!(!fixture.path(VHOST).exists());
        assert!(!fixture.path(POOL).exists());
        assert!(fixture.path(DOCROOT).join("index.html").is_file());
        assert!(
            fixture.runner.calls()[SUCCESSFUL_CHANGE_CALLS..]
                .iter()
                .all(|call| {
                    call.program != "/usr/sbin/php-fpm8.3"
                        && !call.args.iter().any(|arg| arg == "php8.3-fpm.service")
                })
        );
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn deleting_a_pool_without_its_binary_rolls_back_if_nginx_validation_fails() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain([0, 1, 0].map(output))
            .chain(shared_pool_change()),
    );
    fixture.create("example.com", &[]).await.unwrap();
    fs::remove_file(fixture.path("usr/sbin/php-fpm8.3")).unwrap();
    fs::remove_file(fixture.path("/run/php/lp-alice.sock")).unwrap();
    let pool = fs::read(fixture.path(POOL)).unwrap();
    let vhost = fs::read(fixture.path(VHOST)).unwrap();

    let error = fixture.delete("example.com").await.unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), vhost);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());

    fixture.delete("example.com").await.unwrap();
    assert!(!fixture.path(POOL).exists());
    assert!(!fixture.path(VHOST).exists());
    assert!(fixture.path(DOCROOT).join("index.html").is_file());
}

#[tokio::test]
async fn delete_refuses_unmarked_vhost_or_pool_and_wrong_owner() {
    let fixture = Fixture::with_outputs(successful_change());
    fixture.create("example.com", &[]).await.unwrap();
    let vhost = fixture.path(VHOST);
    let original = fs::read(&vhost).unwrap();
    let unmarked = original.strip_prefix(MANAGED_MARKER).unwrap();
    fs::write(&vhost, unmarked).unwrap();
    let error = fixture.delete("example.com").await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert_eq!(fs::read(&vhost).unwrap(), unmarked);
    fs::write(&vhost, &original).unwrap();

    let error = fixture
        .site(
            Action::Delete,
            json!({"user":"mallory","domain":"example.com"}),
        )
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");

    let pool = fixture.path(POOL);
    let contents = fs::read(&pool).unwrap();
    let unmarked = contents.strip_prefix(POOL_MARKER).unwrap();
    fs::write(&pool, unmarked).unwrap();
    for binary_missing in [false, true] {
        if binary_missing {
            fs::remove_file(fixture.path("usr/sbin/php-fpm8.3")).unwrap();
        }
        let error = fixture.delete("example.com").await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
        assert_eq!(fs::read(&pool).unwrap(), unmarked);
        assert_eq!(fs::read(&vhost).unwrap(), original);
    }
    assert_eq!(fixture.runner.calls().len(), SUCCESSFUL_CHANGE_CALLS);
}

#[tokio::test]
async fn create_refuses_suspended_accounts_and_symlinked_site_directories() {
    let fixture = Fixture::new([]);
    let record = fixture.path(RECORD);
    let original = fs::read(&record).unwrap();
    let mut state: Value = serde_json::from_slice(&original).unwrap();
    state["state"]["suspended"] = json!(true);
    fs::write(&record, state.to_string()).unwrap();
    let error = fixture.create("example.com", &[]).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    fs::write(&record, &original).unwrap();

    let outside = tempfile::tempdir().unwrap();
    fs::create_dir(outside.path().join("public_html")).unwrap();
    symlink(outside.path(), fixture.path(SITE)).unwrap();
    assert!(fixture.create("example.com", &[]).await.is_err());
    assert!(!outside.path().join("public_html/index.html").exists());
    assert!(!fixture.path(VHOST).exists());
    assert!(fixture.runner.calls().is_empty());
}

#[tokio::test]
async fn socket_dispatch_rejects_unexpected_site_parameters() {
    let fixture = Fixture::new([]);
    for request in [
        br#"{"id":"create","op":"site.create","params":{"user":"alice","domain":"example.com","php":"8.3","path":"/tmp"}}"#.as_slice(),
        br#"{"id":"delete","op":"site.delete","params":{"user":"alice","domain":"example.com","path":"/tmp"}}"#,
    ] {
        let response = crate::dispatch_with_context(request, Instant::now() + Duration::from_secs(5), &fixture.ops).await;
        let error = response.error.unwrap();
        assert!(matches!(error.code, ErrorCode::Validation), "{error:?}");
        assert!(error.message.contains("expected only"), "{error:?}");
    }
    assert!(fixture.runner.calls().is_empty());
}
