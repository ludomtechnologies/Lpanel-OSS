use std::{
    fs,
    future::Future,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, symlink},
        process::{CommandExt, ExitStatusExt},
    },
    pin::Pin,
    process::{ExitStatus, Output},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use super::*;
use crate::{
    command::{
        CommandRunner,
        test_support::{HostedRunner, INITIAL_GENERATION},
    },
    config_txn::{PHP_PROBE_DIR, RecoveryHealth, nginx_generation},
    fs_root::CONFIG_BACKUPS,
    templates::docroot,
};

mod images;
mod page_cache;
mod ssl;
mod waf;

const VHOST: &str = "etc/nginx/lpanel/sites/example.com.conf";
const POOL: &str = "etc/php/8.3/fpm/pool.d/lp-alice.conf";
const NEW_POOL: &str = "etc/php/8.4/fpm/pool.d/lp-alice.conf";
const SITE: &str = "home/alice/web/example.com";
const DOCROOT: &str = "/home/alice/web/example.com/public_html";
const RECORD: &str = "var/lib/lpanel-agent/accounts/alice.json";
const VALIDATION: [i32; 2] = [0, 0];
const CHANGE_PREFLIGHT: [i32; 5] = [0; 5];
const SUCCESSFUL_CHANGE_CALLS: usize = 11;
const SHARED_POOL_CHANGE_CALLS: usize = 6;

#[tokio::test]
async fn app_store_and_hosted_sites_reject_parent_and_child_domains() {
    let fixture = Fixture::with_outputs(successful_change());
    fixture.create("unrelated.test", &[]).await.unwrap();
    let app = "/etc/nginx/lpanel/sites/app-store-ghost.conf";
    fs::write(
        fixture.path(app),
        "server { server_name store.example.test; }\n",
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    for domain in ["example.test", "child.store.example.test"] {
        let error = fixture.create(domain, &[]).await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        let error = fixture.create("another.test", &[domain]).await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        let error = fixture
            .set_site_aliases("unrelated.test", &[domain])
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
    }
    fs::remove_file(fixture.path(app)).unwrap();
    fs::write(
        fixture.path(VHOST),
        "server { server_name store.example.test; }\n",
    )
    .unwrap();
    for domain in ["example.test", "child.store.example.test"] {
        let error = check_app_store_domain(&fixture.ops.fs, Path::new(app), domain, true, deadline)
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
    }
    check_app_store_domain(
        &fixture.ops.fs,
        Path::new(app),
        "store.another.test",
        true,
        deadline,
    )
    .unwrap();
}

fn output(code: i32) -> Output {
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

fn service_state(state: &str, job: &str) -> Output {
    let pid = if state == "active" {
        std::process::id()
    } else {
        0
    };
    Output {
        stdout: format!(
            "ActiveState={state}\nJob={job}\nMainPID={pid}\nType=notify\nNotifyAccess=main\n"
        )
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

fn unit_enablement(state: &str, code: i32) -> Output {
    Output {
        stdout: format!("{state}\n").into_bytes(),
        ..output(code)
    }
}

fn php_switch_preflight(destination_active: bool) -> [Output; 5] {
    [
        output(0),
        output(if destination_active { 0 } else { 3 }),
        unit_enablement("enabled", 0),
        output(0),
        output(0),
    ]
}

fn php_source_reload() -> [Output; 4] {
    [active(), output(0), active(), active()]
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

pub(super) fn original_system_domains(key: &str) -> Result<String, env::VarError> {
    match key {
        "LPANEL_PANEL_DOMAIN" => Ok("panel.example.net".into()),
        "LPANEL_MAIL_HOST" => Ok("mail.example.net".into()),
        "LPANEL_LANDING_DOMAIN" => Ok("landing.example.net".into()),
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
        let ops = Operations::new(fs, runner.clone(), RecoveryHealth::default());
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

    async fn apply_with_short_deadline(
        &self,
        action: Action,
        pool_changes: PoolChanges,
    ) -> Result<(), ResponseError> {
        // Start the probe deadline after waiting for other tests to release the config lock.
        let fs = &self.ops.fs;
        let deadline = Instant::now() + Duration::from_secs(10);
        let guard = ConfigGuard::acquire(fs, self.runner.as_ref(), deadline, &self.ops.recovery)
            .await
            .unwrap();
        let (mut txn, _) = match action {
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
                let params = validate::SiteCreateParams {
                    user: "alice",
                    domain: "example.com",
                    aliases: vec![],
                    php: "8.3",
                    request_id: None,
                    initial_tools: None,
                };
                let (txn, result) =
                    prepare_create(fs, &templates, &params, pool_changes, deadline).unwrap();
                (txn.unwrap(), result)
            }
            Action::Delete => {
                prepare_delete(fs, "alice", "example.com", pool_changes, deadline).unwrap()
            }
            Action::Inspect | Action::PhpPool => {
                unreachable!("inspection does not apply a transaction")
            }
            Action::Webdav => unreachable!("WebDAV does not switch PHP pools"),
            Action::SetPhp => (
                prepare_php_switch(fs, "alice", "example.com", "8.4", false, deadline)
                    .unwrap()
                    .unwrap(),
                Value::Null,
            ),
        };
        if matches!(action, Action::SetPhp) {
            txn.set_service_timeout(Duration::from_millis(250));
        }
        txn.apply_locked(
            &guard,
            self.ops.runner.as_ref(),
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

    fn install_php_84(&self) {
        fs::create_dir_all(self.path(NEW_POOL).parent().unwrap()).unwrap();
        fs::write(self.path("usr/sbin/php-fpm8.4"), []).unwrap();
        let maps = self.path(&format!("proc/{}/maps", std::process::id()));
        fs::create_dir_all(maps.parent().unwrap()).unwrap();
        fs::write(maps, "master address space").unwrap();
    }

    async fn set_php(&self, version: &str) -> Result<Value, ResponseError> {
        self.site(
            Action::SetPhp,
            json!({"user":"alice", "domain":"EXAMPLE.COM", "php":version}),
        )
        .await
    }

    async fn set_aliases(&self, aliases: &[&str]) -> Result<Value, ResponseError> {
        self.set_site_aliases("example.com", aliases).await
    }

    async fn set_site_aliases(
        &self,
        domain: &str,
        aliases: &[&str],
    ) -> Result<Value, ResponseError> {
        crate::site::ssl::set_aliases_with_env(
            &self.ops,
            json!({"user":"alice", "domain":domain, "aliases":aliases})
                .as_object()
                .unwrap(),
            Instant::now() + crate::REQUEST_TIMEOUT,
            original_system_domains,
        )
        .await
    }

    async fn set_domains(
        &self,
        aliases: &[&str],
        pointers: &[&str],
    ) -> Result<Value, ResponseError> {
        crate::site::ssl::set_aliases_with_env(
            &self.ops,
            json!({"user":"alice", "domain":"example.com", "aliases":aliases,"pointers":pointers})
                .as_object()
                .unwrap(),
            Instant::now() + crate::REQUEST_TIMEOUT,
            original_system_domains,
        )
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
async fn client_site_cycles_reuse_the_pool_without_any_php_service_commands() {
    let fixture =
        Fixture::with_outputs(successful_change().chain((0..4).flat_map(|_| shared_pool_change())));
    fixture.create("example.com", &[]).await.unwrap();
    let pool = fs::read(fixture.path(POOL)).unwrap();
    let initial_calls = fixture.runner.calls().len();

    for flag in ["preserve_php_pool", "reload_php_only"] {
        fixture
            .site(
                Action::Delete,
                json!({"user":"alice", "domain":"example.com", (flag):true}),
            )
            .await
            .unwrap();
        assert!(!fixture.path(VHOST).exists());
        assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
        fixture
            .site(
                Action::Create,
                json!({"user":"alice", "domain":"example.com", "php":"8.3", (flag):true}),
            )
            .await
            .unwrap();
        assert!(fixture.path(VHOST).exists());
        assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    }

    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.3")
    );
    let calls = fixture.runner.calls();
    assert!(calls[initial_calls..].iter().all(|call| {
        call.program == "/usr/sbin/nginx"
            || call.args.last().is_some_and(|arg| arg == "nginx.service")
    }));
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn client_create_refuses_an_account_without_a_managed_pool() {
    let fixture = Fixture::new([]);
    for flag in ["preserve_php_pool", "reload_php_only"] {
        let result = fixture
            .site(
                Action::Create,
                json!({"user":"alice", "domain":"example.com", "php":"8.3", (flag):true}),
            )
            .await;
        let error = result.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(error.message.contains("administrator"));
    }
    assert!(fixture.runner.calls().is_empty());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    for path in [VHOST, POOL, SITE] {
        assert!(!fixture.path(path).exists(), "{path} was created");
    }
}

#[tokio::test]
async fn first_site_php_discovery_skips_a_newer_inactive_version() {
    let fixture =
        Fixture::with_outputs([unit_enablement("inactive", 3), unit_enablement("active", 0)]);
    fixture.install_php_84();
    let result = fixture
        .site(Action::PhpPool, json!({"user":"alice"}))
        .await
        .unwrap();
    assert_eq!(result, json!({"php":"8.3"}));
    let calls = fixture.runner.calls();
    assert_eq!(calls[0].args, ["is-active", "--", "php8.4-fpm.service"]);
    assert_eq!(calls[1].args, ["is-active", "--", "php8.3-fpm.service"]);
}

#[tokio::test]
async fn client_php_switch_refuses_an_inactive_destination_before_changing_the_pool() {
    let fixture = Fixture::with_outputs(successful_change().chain([output(0), output(3)]));
    fixture.install_php_84();
    fixture.create("example.com", &[]).await.unwrap();
    let original = fs::read(fixture.path(POOL)).unwrap();
    let error = fixture
        .site(
            Action::SetPhp,
            json!({"user":"alice", "domain":"example.com", "php":"8.4", "graceful_php":true}),
        )
        .await
        .unwrap_err();
    assert!(error.message.contains("inactive"), "{error:?}");
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), original);
    assert!(!fixture.path(NEW_POOL).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    let snapshots = fixture.path(CONFIG_BACKUPS);
    assert!(!snapshots.exists() || fs::read_dir(snapshots).unwrap().next().is_none());
}

#[tokio::test]
async fn client_first_create_and_last_delete_reload_php_and_discard_snapshots() {
    let fixture = Fixture::with_outputs((0..50).flat_map(|_| {
        CHANGE_PREFLIGHT
            .map(output)
            .into_iter()
            .chain(php_source_reload())
            .chain(successful_restart())
            .chain(CHANGE_PREFLIGHT.map(output))
            .chain(successful_restart())
            .chain(php_source_reload())
    }));
    fixture.install_php_84(); // Supplies the fake master's procfs maps file.
    let snapshots = fixture.path(CONFIG_BACKUPS);
    let before = fs::read_dir(&snapshots).map_or(0, |entries| entries.count());
    for _ in 0..50 {
        fixture
            .site(
                Action::Create,
                json!({"user":"alice", "domain":"example.com", "php":"8.3", "graceful_php":true}),
            )
            .await
            .unwrap();
        assert_eq!(
            fixture.runner.services.php_version().as_deref(),
            Some("8.3")
        );
        fixture
            .site(
                Action::Delete,
                json!({"user":"alice", "domain":"example.com", "graceful_php":true}),
            )
            .await
            .unwrap();
        assert!(fixture.runner.services.php_version().is_none());
    }
    let calls = fixture.runner.calls();
    let service_actions: Vec<_> = calls
        .iter()
        .filter(|call| {
            call.args
                .last()
                .is_some_and(|arg| arg == "php8.3-fpm.service")
                && call.args[0] != "show"
                && call.args[0] != "is-active"
        })
        .map(|call| call.args[0].to_str().unwrap())
        .collect();
    assert_eq!(service_actions, ["reload"; 100]);
    assert_eq!(fs::read_dir(snapshots).unwrap().count(), before);
    assert!(
        fs::read_to_string(fixture.path("etc/php/8.3/fpm/pool.d/lpanel-probe.conf"))
            .unwrap()
            .contains("[global]\nprocess_control_timeout = 5s\n")
    );
}

#[tokio::test]
async fn client_first_create_starts_the_previously_active_service_after_failed_reload() {
    let failed = || service_state("failed", "");
    let fixture = Fixture::with_outputs(CHANGE_PREFLIGHT.map(output).into_iter().chain([
        active(),
        output(0),
        failed(),  // reload left the master down
        output(0), // restored nginx config test
        failed(),
        output(0), // restored PHP-FPM config test
        output(0),
        active(),
        active(), // start and verify the restored service
    ]));
    fixture.install_php_84();
    let error = fixture
        .site(
            Action::Create,
            json!({"user":"alice", "domain":"example.com", "php":"8.3", "graceful_php":true}),
        )
        .await
        .unwrap_err();
    assert!(!error.message.contains("rollback failed"), "{error:?}");
    fixture.assert_rolled_back();
    let calls = fixture.runner.calls();
    assert!(
        calls
            .iter()
            .any(|call| call.args == ["reload", "php8.3-fpm.service"])
    );
    assert!(
        calls
            .iter()
            .any(|call| call.args == ["start", "php8.3-fpm.service"])
    );
    assert!(
        !calls
            .iter()
            .any(|call| call.args[0] == "restart" || call.args[0] == "stop")
    );
}

#[tokio::test]
async fn client_first_create_rolls_back_when_php_fails_to_answer_fastcgi() {
    let fixture = Fixture::with_outputs(CHANGE_PREFLIGHT.map(output).into_iter().chain([
        active(),
        output(0),
        active(),  // reload succeeded and the pool socket is listening
        output(0), // rollback nginx validation
        active(),
        output(0), // rollback PHP validation
        output(0),
        active(),
        active(), // verified reload of restored PHP
    ]));
    fixture.install_php_84();
    fixture
        .runner
        .services
        .leave_next_php_probe_unresponsive("8.3");
    let error = fixture
        .apply_with_short_deadline(Action::Create, PoolChanges::Reload)
        .await
        .unwrap_err();
    assert!(error.message.contains("serving FastCGI pings"), "{error:?}");
    assert!(!error.message.contains("rollback failed"), "{error:?}");
    fixture.assert_rolled_back();
    let calls = fixture.runner.calls();
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.args == ["reload", "php8.3-fpm.service"])
            .count(),
        2
    );
    assert!(
        !calls
            .iter()
            .any(|call| call.args[0] == "stop" || call.args[0] == "restart")
    );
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
    let id = crate::traffic::logging_id(vhost.as_bytes()).unwrap();
    assert!(error_logs::configured(&vhost, id));
    let pool = fixture.path(POOL);
    let pool_config = fs::read_to_string(&pool).unwrap();
    assert!(pool_config.as_bytes().starts_with(POOL_MARKER));
    assert!(error_logs::pool_enabled(&pool_config, fixture.owner.uid));
    assert!(pool_config.contains(&format!("[lp-alice-{}]", fixture.owner.uid)));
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
    for change in shared.as_chunks::<SHARED_POOL_CHANGE_CALLS>().0 {
        assert!(change.iter().all(|call| {
            call.program != "/usr/sbin/php-fpm8.3"
                && !call.args.iter().any(|arg| arg == "php8.3-fpm.service")
        }));
        assert_eq!(change[4].args, ["reload", "nginx.service"]);
        assert!(
            !change
                .iter()
                .any(|call| call.args == ["restart", "nginx.service"])
        );
    }
    assert!(!fixture.path(VHOST).exists());
    assert_eq!(fs::metadata(&pool).unwrap().ino(), pool_inode);
    fixture.delete("other.example.com").await.unwrap();
    let calls = fixture.runner.calls();
    let last_delete = &calls[calls.len() - SUCCESSFUL_CHANGE_CALLS..];
    assert!(
        last_delete
            .iter()
            .any(|call| call.args == ["reload", "nginx.service"])
    );
    assert!(
        !last_delete
            .iter()
            .any(|call| call.args == ["restart", "nginx.service"])
    );
    assert!(!pool.exists());
    assert_eq!(fs::read_to_string(&index).unwrap(), "Customer content");
    fixture.create("example.com", &[]).await.unwrap();
    assert_eq!(fs::read_to_string(&index).unwrap(), "Customer content");
}

#[tokio::test]
async fn site_create_replays_only_the_same_committed_request() {
    let fixture = Fixture::with_outputs(successful_change());
    let params = json!({
        "user": "alice", "domain": "example.com", "aliases": ["www.example.com"],
        "php": "8.3", "request_id": "11111111111111111111111111111111"
    });
    let result = fixture.site(Action::Create, params.clone()).await.unwrap();
    assert_eq!(result, json!({"docroot": DOCROOT}));
    let calls = fixture.runner.calls().len();
    assert_eq!(
        fixture.site(Action::Create, params.clone()).await.unwrap(),
        result
    );

    let mut different = params.clone();
    different["aliases"] = json!([]);
    assert!(matches!(
        fixture
            .site(Action::Create, different)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    ));
    let mut different = params.clone();
    different["request_id"] = json!("22222222222222222222222222222222");
    assert!(matches!(
        fixture
            .site(Action::Create, different)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    ));
    let mut invalid = params;
    invalid["request_id"] = json!("invalid");
    assert!(matches!(
        fixture
            .site(Action::Create, invalid)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Validation
    ));
    assert_eq!(fixture.runner.calls().len(), calls);
}

#[tokio::test]
async fn site_inspection_observes_only_matching_managed_configuration() {
    let fixture = Fixture::with_outputs(successful_change());
    let identity = json!({"user": "alice", "domain": "example.com"});
    assert_eq!(
        fixture
            .site(Action::Inspect, identity.clone())
            .await
            .unwrap(),
        json!({"site": null})
    );

    let request_id = "11111111111111111111111111111111";
    let mut create = identity.clone();
    create["aliases"] = json!(["www.example.com"]);
    create["php"] = json!("8.3");
    create["request_id"] = json!(request_id);
    fixture.site(Action::Create, create).await.unwrap();

    let calls = fixture.runner.calls().len();
    assert_eq!(
        fixture
            .site(Action::Inspect, identity.clone())
            .await
            .unwrap(),
        json!({"site": {
            "aliases": ["www.example.com"], "php": "8.3", "request_id": request_id
        }})
    );
    let mut different_owner = identity.clone();
    different_owner["user"] = json!("other");
    assert!(matches!(
        fixture
            .site(Action::Inspect, different_owner)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    ));
    let mut extra_field = identity;
    extra_field["dispatch_deadline_ns"] = json!(1);
    assert!(matches!(
        fixture
            .site(Action::Inspect, extra_field)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Validation
    ));
    assert_eq!(fixture.runner.calls().len(), calls);
}

#[tokio::test]
async fn expired_site_mutation_cannot_apply_after_inspection() {
    let fixture = Fixture::with_outputs([]);
    let identity = json!({"user": "alice", "domain": "example.com"});
    assert_eq!(
        fixture
            .site(Action::Inspect, identity.clone())
            .await
            .unwrap(),
        json!({"site": null})
    );
    let mut delayed = identity;
    delayed["php"] = json!("8.3");
    delayed["dispatch_deadline_ns"] = json!(1);

    let error = fixture
        .site(Action::Create, delayed.clone())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation));
    assert!(error.message.contains("dispatch deadline has passed"));
    delayed["dispatch_deadline_ns"] = json!("invalid");
    let error = fixture.site(Action::Create, delayed).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation));
    assert!(error.message.contains("positive integer"));
    assert!(!fixture.root.path().join(VHOST).exists());
    assert!(fixture.runner.calls().is_empty());
}

#[tokio::test]
async fn suspended_sites_can_change_aliases_and_saved_php_version_without_enabling_the_pool() {
    let account_change = || {
        (0..4)
            .map(|_| output(0))
            .chain(successful_restart())
            .chain(successful_restart())
    };
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(account_change())
            .chain([output(0)])
            .chain(shared_pool_change())
            .chain([
                unit_enablement("disabled", 1),
                unit_enablement("enabled-runtime", 0),
                unit_enablement("enabled", 0),
                output(1),
                unit_enablement("enabled", 0),
                output(0),
            ])
            .chain(account_change()),
    );
    fixture.install_php_84();
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    let account_params = json!({"user": "alice"});
    let change_account = |action| {
        crate::account::dispatch(
            &fixture.ops,
            action,
            account_params.as_object().unwrap(),
            Instant::now() + CONFIG_TIMEOUT,
        )
    };
    change_account(crate::account::Action::Suspend)
        .await
        .unwrap();
    let vhost = fixture.path(VHOST);
    let saved = vhost.with_extension("off");
    let old_pool = fixture.path(POOL).with_extension("off");
    let new_pool = fixture.path(NEW_POOL).with_extension("off");

    fixture.set_aliases(&["new.example.com"]).await.unwrap();
    for path in [&vhost, &saved] {
        let config = fs::read_to_string(path).unwrap();
        assert!(config.contains("server_name example.com new.example.com;"));
        assert!(!config.contains("old.example.com"));
    }
    assert!(fs::read_to_string(&vhost).unwrap().contains("return 503"));
    assert!(fs::read_to_string(&saved).unwrap().contains("fastcgi_pass"));

    let original = fs::read(&old_pool).unwrap();
    let inode = fs::metadata(&old_pool).unwrap().ino();
    for _ in 0..2 {
        let calls = fixture.runner.calls().len();
        let error = fixture.set_php("8.4").await.unwrap_err();
        assert!(
            error.message.contains("persistently enabled at boot"),
            "{error:?}"
        );
        assert_eq!(fs::metadata(&old_pool).unwrap().ino(), inode);
        assert_eq!(fs::read(&old_pool).unwrap(), original);
        assert!(!new_pool.exists());
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
        assert!(matches!(&fixture.runner.calls()[calls..], [check]
            if check.args == ["is-enabled", "php8.4-fpm.service"]));
    }
    let error = fixture.set_php("8.4").await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::ConfigTestFailed));
    assert!(old_pool.exists());
    assert!(!new_pool.exists());
    assert_eq!(fixture.set_php("8.4").await.unwrap(), json!({"php": "8.4"}));
    assert!(!old_pool.exists());
    assert!(new_pool.exists());
    assert_eq!(fixture.runner.services.php_version(), None);

    change_account(crate::account::Action::Unsuspend)
        .await
        .unwrap();
    assert!(!saved.exists());
    assert!(!new_pool.exists());
    assert!(
        fs::read_to_string(vhost)
            .unwrap()
            .contains("new.example.com;")
    );
    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.4")
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn suspended_account_with_legacy_pool_cannot_switch_php_or_rewrite_a_live_normal_vhost() {
    let fixture = Fixture::with_outputs(successful_change().chain([output(0)]));
    fixture.install_php_84();
    fixture.create("example.com", &[]).await.unwrap();
    let vhost = fixture.path(VHOST);
    let saved = vhost.with_extension("off");
    let normal = fs::read(&vhost).unwrap();
    let pool = fs::read(fixture.path(POOL)).unwrap();
    let record = fixture.path(RECORD);
    let mut account: Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    account["state"]["suspended"] = json!(true);
    fs::write(record, serde_json::to_vec(&account).unwrap()).unwrap();

    let error = fixture.set_aliases(&["new.example.com"]).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert_eq!(fs::read(&vhost).unwrap(), normal);
    assert!(!saved.exists());

    fs::rename(&vhost, &saved).unwrap();
    let error = fixture.set_php("8.4").await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    assert!(!fixture.path(NEW_POOL).exists());
    assert!(!fixture.path(NEW_POOL).with_extension("off").exists());
    assert_eq!(fixture.runner.calls().len(), SUCCESSFUL_CHANGE_CALLS);

    fixture.set_aliases(&["new.example.com"]).await.unwrap();
    assert!(!vhost.exists());
    assert!(
        fs::read_to_string(saved)
            .unwrap()
            .contains("server_name example.com new.example.com;")
    );
    assert!(
        matches!(&fixture.runner.calls()[SUCCESSFUL_CHANGE_CALLS..], [command]
        if command.program == "/usr/sbin/nginx" && command.args[..2] == ["-t", "-c"])
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn deleting_suspended_sites_removes_both_vhosts_and_only_the_last_saved_pool() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain((0..4).map(|_| output(0)))
            .chain(successful_restart())
            .chain(successful_restart())
            .chain(shared_pool_change())
            .chain(shared_pool_change()),
    );
    fixture.create("example.com", &[]).await.unwrap();
    fixture.create("second.example.com", &[]).await.unwrap();
    crate::account::dispatch(
        &fixture.ops,
        crate::account::Action::Suspend,
        json!({"user": "alice"}).as_object().unwrap(),
        Instant::now() + CONFIG_TIMEOUT,
    )
    .await
    .unwrap();

    let saved_pool = fixture.path(POOL).with_extension("off");
    for (domain, last) in [("example.com", false), ("second.example.com", true)] {
        fixture.delete(domain).await.unwrap();
        let vhost = fixture.path(vhost_path(domain).to_str().unwrap());
        assert!(!vhost.exists());
        assert!(!vhost.with_extension("off").exists());
        assert_eq!(saved_pool.exists(), !last);
        assert!(fixture.path(&docroot("alice", domain)).is_dir());
    }
    assert_eq!(fixture.runner.services.php_version(), None);
}

#[tokio::test]
async fn creating_with_a_shared_pool_requires_the_existing_socket() {
    let fixture = Fixture::with_outputs(successful_change().chain([0, 0, 0].map(output)));
    fixture.create("other.example.com", &[]).await.unwrap();
    let before = fixture.runner.calls().len();
    fs::remove_file(fixture.path("/run/php/lp-alice.sock")).unwrap();

    let error = fixture
        .apply_with_short_deadline(Action::Create, PoolChanges::Restart)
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
        .apply_with_short_deadline(Action::Create, PoolChanges::Restart)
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
        .apply_with_short_deadline(Action::Create, PoolChanges::Restart)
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
                    active(),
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
        assert_eq!(calls[14].args, ["restart", "php8.3-fpm.service"]);
        for check in [&calls[7], &calls[12], &calls[15]] {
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
        .apply_with_short_deadline(Action::Delete, PoolChanges::Restart)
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
            .chain([
                active(),
                output(0),
                unsettled(),
                active(),
                output(0),
                unsettled(),
            ])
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
        br#"{"id":"php","op":"site.set_php","params":{"user":"alice","domain":"example.com","php":"8.4","path":"/tmp"}}"#,
        br#"{"id":"aliases","op":"site.set_aliases","params":{"user":"alice","domain":"example.com","aliases":[],"path":"/tmp"}}"#,
    ] {
        let response = crate::dispatch_with_context(request, Instant::now() + Duration::from_secs(5), &fixture.ops).await;
        let error = response.error.unwrap();
        assert!(matches!(error.code, ErrorCode::Validation), "{error:?}");
        assert!(error.message.contains("expected only"), "{error:?}");
    }
    assert!(fixture.runner.calls().is_empty());
}

#[tokio::test]
async fn php_switch_moves_the_shared_pool_and_starts_the_destination_if_needed() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain(php_switch_preflight(false))
            .chain(php_source_reload())
            .chain([service_state("inactive", ""), output(0), active(), active()]),
    );
    fixture.install_php_84();
    fixture.create("example.com", &[]).await.unwrap();
    fixture.create("other.example.com", &[]).await.unwrap();
    let paths = [
        fixture.path(VHOST),
        fixture.path(VHOST).with_file_name("other.example.com.conf"),
    ];
    let originals = paths.each_ref().map(|path| fs::read(path).unwrap());
    let request = br#"{"id":"switch","op":"site.set_php","params":{"user":"alice","domain":"EXAMPLE.COM","php":"8.4"}}"#;
    let response = crate::dispatch_with_context(
        request,
        Instant::now() + Duration::from_secs(10),
        &fixture.ops,
    )
    .await;
    assert_eq!(response.result, Some(json!({"php":"8.4"})), "{response:?}");
    assert!(!fixture.path(POOL).exists());
    let contents = fs::read_to_string(fixture.path(NEW_POOL)).unwrap();
    assert!(contents.contains("listen = /run/php/lp-alice.sock"));
    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.4")
    );
    assert_eq!(paths.map(|path| fs::read(path).unwrap()), originals);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());

    let calls = fixture.runner.calls();
    let switch = &calls[SUCCESSFUL_CHANGE_CALLS + SHARED_POOL_CHANGE_CALLS..];
    assert_eq!(switch[2].args, ["is-enabled", "php8.4-fpm.service"]);
    assert_eq!(switch[3].program, "/usr/sbin/php-fpm8.4");
    assert_eq!(switch[4].program, "/usr/sbin/php-fpm8.3");
    assert_eq!(switch[6].args, ["reload", "php8.3-fpm.service"]);
    assert_eq!(switch[10].args, ["start", "php8.4-fpm.service"]);
    assert_eq!(fixture.set_php("8.4").await.unwrap(), json!({"php":"8.4"}));
    assert_eq!(fixture.runner.calls().len(), calls.len());

    // Both versions loaded with a private probe, including the source that
    // no longer has any account pools.
    let probe_dir = fixture.path(PHP_PROBE_DIR);
    let metadata = fs::metadata(&probe_dir).unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o700);
    assert_eq!(metadata.uid(), geteuid().as_raw());
    for version in ["8.3", "8.4"] {
        let config = fixture.path(&format!("etc/php/{version}/fpm/pool.d/lpanel-probe.conf"));
        let metadata = fs::metadata(&config).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o644);
        assert_eq!(metadata.uid(), geteuid().as_raw());
        let contents = fs::read_to_string(config).unwrap();
        assert_eq!(
            contents,
            format!(
                "; managed-by: lpanel\n[global]\nprocess_control_timeout = 5s\n[lpanel-probe]\nuser = nobody\ngroup = nogroup\n\
                 listen = {PHP_PROBE_DIR}/{version}.sock\nlisten.owner = root\nlisten.group = root\nlisten.mode = 0600\n\
                 pm = static\npm.max_children = 1\nping.path = /lpanel-ping\nping.response = lpanel-ready\n"
            )
        );
        assert_eq!(
            fs::metadata(probe_dir.join(format!("{version}.sock")))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert_eq!(
        fs::read_dir(fixture.path("etc/php/8.3/fpm/pool.d"))
            .unwrap()
            .count(),
        1
    );
    if geteuid().is_root() {
        // Expose the ancestors so the check exercises the probe directory's
        // own permissions against the actual tenant UID and GID.
        for dir in [fixture.root.path(), probe_dir.parent().unwrap()] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let tenant_can_traverse = |path: &Path| {
            std::process::Command::new("/usr/bin/test")
                .arg("-x")
                .arg(path)
                .uid(fixture.owner.uid)
                .gid(fixture.owner.gid)
                .status()
                .unwrap()
                .success()
        };
        assert!(tenant_can_traverse(probe_dir.parent().unwrap()));
        assert!(!tenant_can_traverse(&probe_dir));
    }
}

struct InspectDestinationTest {
    runner: Arc<HostedRunner>,
    source: PathBuf,
    destination: PathBuf,
}

impl CommandRunner for InspectDestinationTest {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        if command.program == "/usr/sbin/php-fpm8.4" {
            assert_eq!(command.args, ["-t"]);
            assert!(self.source.is_file());
            assert!(self.destination.is_file());
        }
        self.runner.run(command)
    }
}

#[tokio::test]
async fn php_switch_rejects_uninstalled_php_and_rolls_back_a_failed_destination_test() {
    let mut fixture = Fixture::with_outputs(successful_change().chain([
        output(0),
        output(3),
        unit_enablement("enabled", 0),
        output(1),
    ]));
    fixture.create("example.com", &[]).await.unwrap();
    let error = fixture.set_php("8.4").await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation), "{error:?}");
    assert_eq!(fixture.runner.calls().len(), SUCCESSFUL_CHANGE_CALLS);

    fixture.install_php_84();
    let binary = fixture.path("usr/sbin/php-fpm8.4");
    fs::remove_file(&binary).unwrap();
    let error = fixture.set_php("8.4").await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation), "{error:?}");
    assert_eq!(fixture.runner.calls().len(), SUCCESSFUL_CHANGE_CALLS);
    fs::write(binary, []).unwrap();

    let source = fixture.path(POOL);
    let original = fs::read(&source).unwrap();
    let inode = fs::metadata(&source).unwrap().ino();
    fixture.ops.runner = Arc::new(InspectDestinationTest {
        runner: fixture.runner.clone(),
        source: source.clone(),
        destination: fixture.path(NEW_POOL),
    });
    let error = fixture.set_php("8.4").await.unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert!(!fixture.path(NEW_POOL).exists());
    assert_eq!(fs::metadata(&source).unwrap().ino(), inode);
    assert_eq!(fs::read(source).unwrap(), original);
    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.3")
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn php_switch_checks_the_uninstalled_source_socket_before_starting_the_destination() {
    let fixture = Fixture::with_outputs(successful_change().chain([
        output(0), // The old service finishes stopping after package removal.
        output(3),
        unit_enablement("enabled", 0),
        output(0),
        service_state("inactive", ""),
        output(0),
        active(),
        active(),
    ]));
    fixture.create("example.com", &[]).await.unwrap();
    fixture.install_php_84();
    fs::remove_file(fixture.path("usr/sbin/php-fpm8.3")).unwrap();
    let error = fixture.set_php("8.4").await.unwrap_err();
    assert_eq!(error.message, "PHP 8.3 is uninstalled but still running");
    assert!(!fixture.path(NEW_POOL).exists());
    assert!(fixture.path(POOL).exists());

    fixture
        .runner
        .run(&php_command("stop", "8.3"))
        .await
        .unwrap();
    assert_eq!(fixture.set_php("8.4").await.unwrap(), json!({"php": "8.4"}));
    assert!(!fixture.path(POOL).exists());
    assert!(fixture.path(NEW_POOL).is_file());
    let calls = fixture.runner.calls();
    assert_eq!(
        calls[SUCCESSFUL_CHANGE_CALLS + 5].args,
        ["start", "php8.4-fpm.service"]
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn php_switch_reloads_an_active_destination_when_the_source_is_uninstalled() {
    let fixture = Fixture::with_outputs(successful_change().chain([
        output(0), // Stop the source before simulating its removal.
        output(0),
        unit_enablement("enabled", 0),
        output(0),
        active(),
        output(0),
        active(),
        active(),
    ]));
    fixture.create("example.com", &[]).await.unwrap();
    fixture.install_php_84();
    fixture
        .runner
        .run(&php_command("stop", "8.3"))
        .await
        .unwrap();
    fs::remove_file(fixture.path("usr/sbin/php-fpm8.3")).unwrap();
    let start_of_switch = fixture.runner.calls().len();

    assert_eq!(fixture.set_php("8.4").await.unwrap(), json!({"php": "8.4"}));
    assert!(!fixture.path(POOL).exists());
    assert!(fixture.path(NEW_POOL).is_file());
    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.4")
    );
    let calls = fixture.runner.calls();
    let service_changes = calls[start_of_switch..]
        .iter()
        .filter(|call| {
            matches!(
                call.args[0].to_str(),
                Some("reload" | "start" | "restart" | "stop")
            )
        })
        .map(|call| call.args.as_slice())
        .collect::<Vec<_>>();
    assert_eq!(service_changes, [&["reload", "php8.4-fpm.service"][..]]);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn php_switch_restores_an_active_destination_when_its_probe_fails_without_a_source() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain([
                output(0), // Stop the source before simulating its removal.
                output(0),
                unit_enablement("enabled", 0),
                output(0),
                active(),
                output(0),
                active(),
            ])
            .chain([active(), output(0), output(0), active()]),
    );
    fixture.create("example.com", &[]).await.unwrap();
    fixture.install_php_84();
    fixture
        .runner
        .run(&php_command("stop", "8.3"))
        .await
        .unwrap();
    fs::remove_file(fixture.path("usr/sbin/php-fpm8.3")).unwrap();
    let original = fs::read(fixture.path(POOL)).unwrap();
    fixture
        .runner
        .services
        .leave_next_php_probe_unresponsive("8.4");

    let error = fixture
        .apply_with_short_deadline(Action::SetPhp, PoolChanges::Restart)
        .await
        .unwrap_err();

    assert!(error.message.contains("serving FastCGI pings"), "{error:?}");
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), original);
    assert!(!fixture.path(NEW_POOL).exists());
    assert!(fixture.runner.services.php_version().is_none());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    let calls = fixture.runner.calls();
    let service_changes = calls[SUCCESSFUL_CHANGE_CALLS + 1..]
        .iter()
        .filter(|call| {
            matches!(
                call.args[0].to_str(),
                Some("reload" | "start" | "restart" | "stop")
            )
        })
        .map(|call| call.args.as_slice())
        .collect::<Vec<_>>();
    assert_eq!(service_changes, [&["reload", "php8.4-fpm.service"][..]; 2]);
}

#[tokio::test]
async fn php_switch_requires_persistent_destination_enablement_before_writing_files() {
    for (enablement, code) in [("disabled", 1), ("enabled-runtime", 0), ("static", 0)] {
        let fixture = Fixture::with_outputs(successful_change().chain([
            output(0),
            output(0),
            unit_enablement(enablement, code),
        ]));
        fixture.install_php_84();
        fixture.create("example.com", &[]).await.unwrap();
        let pool = fixture.path(POOL);
        let inode = fs::metadata(&pool).unwrap().ino();
        let error = fixture.set_php("8.4").await.unwrap_err();
        assert!(
            error.message.contains("persistently enabled at boot"),
            "{error:?}"
        );
        assert_eq!(fs::metadata(pool).unwrap().ino(), inode);
        assert!(!fixture.path(NEW_POOL).exists());
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
        let calls = fixture.runner.calls();
        assert_eq!(calls.len(), SUCCESSFUL_CHANGE_CALLS + 3);
        assert_eq!(
            calls.last().unwrap().args,
            ["is-enabled", "php8.4-fpm.service"]
        );
    }
}

#[tokio::test]
async fn php_switch_restores_the_source_when_an_empty_destination_fails_to_start() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(php_switch_preflight(false))
            .chain(php_source_reload())
            .chain([
                service_state("inactive", ""),
                output(1),
                service_state("failed", ""),
            ])
            .chain([active(), output(0), output(0), active(), active()]),
    );
    fixture.install_php_84();
    assert_eq!(
        fs::read_dir(fixture.path("etc/php/8.4/fpm/pool.d"))
            .unwrap()
            .count(),
        0
    );
    fixture.create("example.com", &[]).await.unwrap();
    let original = fs::read(fixture.path(POOL)).unwrap();
    let error = fixture.set_php("8.4").await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed), "{error:?}");
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), original);
    assert!(!fixture.path(NEW_POOL).exists());
    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.3")
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    let calls = fixture.runner.calls();
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.program == "/usr/sbin/php-fpm8.4")
            .count(),
        1
    );
    assert!(
        calls[SUCCESSFUL_CHANGE_CALLS..]
            .iter()
            .all(|call| call.args[0] != "restart")
    );
}

#[tokio::test]
async fn php_switch_rolls_back_when_the_reloaded_destination_has_no_ready_worker() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(php_switch_preflight(true))
            .chain(php_source_reload())
            .chain([active(), output(0), active()])
            .chain([active(), output(0), output(0), active()])
            .chain([active(), output(0), output(0), active(), active()]),
    );
    fixture.install_php_84();
    fixture.create("example.com", &[]).await.unwrap();
    let original = fs::read(fixture.path(POOL)).unwrap();
    fixture
        .runner
        .services
        .leave_next_php_probe_unresponsive("8.4");

    let error = fixture
        .apply_with_short_deadline(Action::SetPhp, PoolChanges::Restart)
        .await
        .unwrap_err();

    assert!(error.message.contains("serving FastCGI pings"), "{error:?}");
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), original);
    assert!(!fixture.path(NEW_POOL).exists());
    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.3")
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn repeated_php_switches_only_reload_running_units() {
    let switch = || {
        php_switch_preflight(true)
            .into_iter()
            .chain(php_source_reload())
            .chain([active(), output(0), active(), active()])
    };
    let fixture = Fixture::with_outputs(successful_change().chain(switch()).chain(switch()));
    fixture.install_php_84();
    fixture.create("example.com", &[]).await.unwrap();
    for version in ["8.4", "8.3"] {
        assert_eq!(
            fixture.set_php(version).await.unwrap(),
            json!({"php": version})
        );
        assert_eq!(
            fixture.runner.services.php_version().as_deref(),
            Some(version)
        );
    }
    let calls = fixture.runner.calls();
    assert!(
        calls[SUCCESSFUL_CHANGE_CALLS..]
            .iter()
            .all(|call| !matches!(call.args[0].to_str(), Some("start" | "restart" | "stop")))
    );
    assert_eq!(
        calls[SUCCESSFUL_CHANGE_CALLS..]
            .iter()
            .filter(|call| call.args[0] == "reload")
            .count(),
        4
    );
}

#[tokio::test]
async fn php_switch_waits_for_a_timed_out_destination_job_then_restores_the_source() {
    let unsettled = || service_state("active", "123");
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain(php_switch_preflight(true))
            .chain(php_source_reload())
            .chain([active(), output(0), unsettled()])
            .chain([active(), output(0), output(0), active()])
            .chain([active(), output(0), output(0), active(), active()]),
    );
    fixture.install_php_84();
    fixture.create("example.com", &[]).await.unwrap();
    fixture.ops.runner = Arc::new(TimedOutDestination::new(fixture.runner.clone(), false));
    let old_pool = fs::read(fixture.path(POOL)).unwrap();
    let error = fixture.set_php("8.4").await.unwrap_err();
    assert!(
        error.message.contains("simulated apply timeout"),
        "{error:?}"
    );
    assert!(matches!(error.code, ErrorCode::CommandFailed), "{error:?}");
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), old_pool);
    assert!(!fixture.path(NEW_POOL).exists());
    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.3")
    );
    let calls = fixture.runner.calls();
    let rollback_reloads = calls
        .iter()
        .rev()
        .filter(|call| call.args[0] == "reload")
        .take(2)
        .map(|call| call.args[1].to_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        rollback_reloads,
        ["php8.3-fpm.service", "php8.4-fpm.service"]
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

struct TimedOutDestination {
    runner: Arc<HostedRunner>,
    timed_out: AtomicBool,
    hold_job: AtomicBool,
    source_recovery_attempts: AtomicUsize,
}

impl TimedOutDestination {
    fn new(runner: Arc<HostedRunner>, hold_job: bool) -> Self {
        Self {
            runner,
            timed_out: AtomicBool::new(false),
            hold_job: AtomicBool::new(hold_job),
            source_recovery_attempts: AtomicUsize::new(0),
        }
    }
}

impl CommandRunner for TimedOutDestination {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            if self.timed_out.load(Ordering::Relaxed)
                && self.hold_job.load(Ordering::Relaxed)
                && command.args.first().is_some_and(|arg| arg == "show")
            {
                if command
                    .args
                    .last()
                    .is_some_and(|arg| arg == "php8.4-fpm.service")
                {
                    return Ok(service_state("active", "123"));
                }
                if command
                    .args
                    .last()
                    .is_some_and(|arg| arg == "php8.3-fpm.service")
                {
                    self.source_recovery_attempts
                        .fetch_add(1, Ordering::Relaxed);
                    // Both fake versions run in this test process. Until the
                    // destination releases the socket, report no source master
                    // so its ownership cannot be mistaken for the destination's.
                    return Ok(service_state("inactive", ""));
                }
            }
            let output = self.runner.run(command).await?;
            if command.args == ["reload", "php8.4-fpm.service"]
                && !self.timed_out.swap(true, Ordering::Relaxed)
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "simulated apply timeout",
                ));
            }
            Ok(output)
        })
    }
}

#[tokio::test]
async fn a_pending_php_job_keeps_the_journal_until_background_recovery_succeeds() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain(php_switch_preflight(true))
            .chain(php_source_reload())
            .chain([active(), output(0)])
            .chain([active(), output(0), output(0), active()])
            .chain([active(), output(0), output(0), active(), active()]),
    );
    fixture.install_php_84();
    fixture.create("example.com", &[]).await.unwrap();
    let runner = Arc::new(TimedOutDestination::new(fixture.runner.clone(), true));
    fixture.ops.runner = runner.clone();
    let ops = &fixture.ops;
    let retry = tokio::spawn({
        let fs = ops.fs.clone();
        let health = ops.recovery.clone();
        let runner = runner.clone();
        async move { health.retry_services(&fs, runner.as_ref()).await }
    });
    let old_pool = fs::read(fixture.path(POOL)).unwrap();
    let error = fixture
        .apply_with_short_deadline(Action::SetPhp, PoolChanges::Restart)
        .await
        .unwrap_err();
    assert!(error.message.contains("rollback failed"), "{error:?}");
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), old_pool);
    assert!(!fixture.path(NEW_POOL).exists());
    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.4")
    );
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);

    tokio::time::timeout(Duration::from_secs(15), async {
        while runner.source_recovery_attempts.load(Ordering::Relaxed) < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);
    runner.hold_job.store(false, Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(15), async {
        while !ops.fs.journals().unwrap().is_empty() || ops.recovery.is_degraded().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    retry.abort();
    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.3")
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn php_switch_recovers_the_source_even_when_the_destination_rollback_test_fails() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(php_switch_preflight(true))
            .chain(php_source_reload())
            .chain([active(), output(1)]) // Destination never acquires the account socket.
            .chain([active(), output(1)]) // The restored destination fails its config test.
            .chain([active(), output(0), output(0), active(), active()]),
    );
    fixture.install_php_84();
    fixture.create("example.com", &[]).await.unwrap();
    let error = fixture.set_php("8.4").await.unwrap_err();
    assert!(error.message.contains("rollback failed"), "{error:?}");
    assert_eq!(
        fixture.runner.services.php_version().as_deref(),
        Some("8.3")
    );
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);
    let report = fixture.ops.recovery.report().await;
    assert_eq!(report.service_errors.len(), 1);
    assert_eq!(report.service_errors[0].service, "php8.4-fpm.service");
}

#[tokio::test]
async fn alias_replacement_reserves_other_sites_names_and_keeps_a_disabled_vhost_off() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain([output(0)]),
    );
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    let vhost = fixture.path(VHOST);
    let disabled_other = vhost.with_file_name("other.example.org.off");
    fs::write(&disabled_other, "# managed-by: lpanel\n# lpanel-account: bob\nserver { server_name other.example.org busy.example.org *.wild.example.org; }\n").unwrap();
    fs::write(
        vhost.with_file_name("admin.example.org.conf"),
        b"# Admin comment: \xff\nserver { server_name admin.example.org; }\n",
    )
    .unwrap();
    for collision in [
        "OTHER.EXAMPLE.ORG",
        "busy.example.org",
        "nested.wild.example.org",
        "admin.example.org",
    ] {
        let error = fixture.set_aliases(&[collision]).await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    }
    fs::rename(&disabled_other, disabled_other.with_extension("conf")).unwrap();
    let error = fixture
        .set_aliases(&["busy.example.org"])
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    for invalid in ["EXAMPLE.COM", "www.landing.example.net"] {
        let error = fixture.set_aliases(&[invalid]).await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Validation), "{error:?}");
    }
    assert_eq!(fixture.runner.calls().len(), SUCCESSFUL_CHANGE_CALLS);

    assert_eq!(
        fixture.set_aliases(&["MÜNCHEN.EXAMPLE.COM"]).await.unwrap(),
        json!({"aliases":["xn--mnchen-3ya.example.com"]})
    );
    let contents = fs::read_to_string(&vhost).unwrap();
    assert!(contents.contains("server_name example.com xn--mnchen-3ya.example.com;"));
    assert!(!contents.contains("old.example.com"));
    let calls = fixture.runner.calls();
    assert_eq!(
        calls[SUCCESSFUL_CHANGE_CALLS + 4].args,
        ["reload", "nginx.service"]
    );

    let off = vhost.with_extension("off");
    fs::rename(&vhost, &off).unwrap();
    fs::remove_dir_all(fixture.path("etc/php/8.3")).unwrap();
    assert_eq!(
        fixture.set_aliases(&[]).await.unwrap(),
        json!({"aliases":[]})
    );
    assert!(
        fs::read_to_string(off)
            .unwrap()
            .contains("server_name example.com;")
    );
    assert!(!vhost.exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    let calls = fixture.runner.calls();
    let offline_edit = &calls[SUCCESSFUL_CHANGE_CALLS + SHARED_POOL_CHANGE_CALLS..];
    assert!(
        matches!(offline_edit, [command] if command.program == "/usr/sbin/nginx" && command.args[..2] == ["-t", "-c"])
    );
}

#[tokio::test]
async fn parked_domains_reserve_names_and_render_separate_redirects() {
    let fixture =
        Fixture::with_outputs(successful_change().chain((0..2).flat_map(|_| shared_pool_change())));
    fixture.create("example.com", &[]).await.unwrap();
    let child = fixture.create("blog.example.com", &[]).await.unwrap();
    let child_root = "/home/alice/web/blog.example.com/public_html";
    assert_eq!(child["docroot"], child_root);
    assert!(fixture.path(child_root).join("index.html").is_file());
    let foreign = fixture.path("etc/nginx/lpanel/sites/foreign.test.off");
    fs::write(
        &foreign,
        "# managed-by: lpanel\n# lpanel-account: bobby\nserver { server_name foreign.test; }\n",
    )
    .unwrap();
    for name in ["foreign.test", "blog.foreign.test"] {
        assert!(matches!(
            fixture.set_domains(&[], &[name]).await.unwrap_err().code,
            ErrorCode::Conflict
        ));
    }
    fs::remove_file(foreign).unwrap();
    for name in ["example.com", "parked.test; return 200"] {
        assert!(matches!(
            fixture.set_domains(&[], &[name]).await.unwrap_err().code,
            ErrorCode::Validation
        ));
    }
    assert_eq!(
        fixture
            .set_domains(&["alias.test"], &["PARKED.TEST"])
            .await
            .unwrap(),
        json!({"aliases": ["alias.test"], "pointers": ["parked.test"]})
    );
    let config = fs::read_to_string(fixture.path(VHOST)).unwrap();
    let (site, pointer) = config.split_once(POINTERS_MARKER).unwrap();
    assert!(site.contains("server_name example.com alias.test;"));
    assert!(site.contains(&format!("root {DOCROOT};")));
    assert!(pointer.contains("server_name parked.test;"));
    assert!(pointer.contains("return 302 http://example.com$request_uri;"));
    assert!(pointer.contains("location ^~ /.well-known/acme-challenge/"));
    assert!(!pointer.contains("fastcgi_pass"));
    assert!(matches!(
        fixture.create("parked.test", &[]).await.unwrap_err().code,
        ErrorCode::Conflict
    ));

    let observed = fixture
        .site(
            Action::Inspect,
            json!({"user":"alice", "domain":"example.com"}),
        )
        .await
        .unwrap();
    assert_eq!(observed["site"]["aliases"], json!(["alias.test"]));
    assert_eq!(observed["site"]["pointers"], json!(["parked.test"]));
    let suspended = render_vhost(
        &fixture.ops.fs,
        "alice",
        "example.com",
        SiteAttachments {
            aliases: &["alias.test".into()],
            pointers: &["parked.test".into()],
        },
        true,
    )
    .unwrap();
    let (_, pointer) = suspended.contents.split_once(POINTERS_MARKER).unwrap();
    assert!(pointer.contains("return 503"));
    assert!(!pointer.contains("return 302"));

    let state = json!({"dry_run": true, "accounts": [{"user":"alice", "suspended":false}],
    "sites": [
        {"user":"alice", "domain":"example.com", "php":"8.3", "aliases":["alias.test"], "pointers":["parked.test"]},
        {"user":"alice", "domain":"blog.example.com", "php":"8.3"},
    ]});
    let preview = crate::rebuild::dispatch_with_env(
        &fixture.ops,
        state.as_object().unwrap(),
        Instant::now() + crate::REQUEST_TIMEOUT,
        original_system_domains,
    )
    .await
    .unwrap();
    assert_eq!(preview["change"], json!([]));
}

#[tokio::test]
async fn alias_replacement_restores_the_previous_vhost_on_nginx_validation_failure() {
    let fixture = Fixture::with_outputs(successful_change().chain([0, 1, 0].map(output)));
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    let original = fs::read(fixture.path(VHOST)).unwrap();
    let error = fixture
        .set_domains(&["new.example.com"], &["parked.test"])
        .await
        .unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), original);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn webdav_requires_https_and_restores_a_legacy_vhost_on_validation_failure() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain([0, 1, 0].map(output))
            .chain(shared_pool_change()),
    );
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    let params = json!({"user":"alice", "domain":"example.com"});
    let error = fixture
        .site(Action::Webdav, params.clone())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    for (file, mode) in [("fullchain.pem", 0o644), ("privkey.pem", 0o600)] {
        let path = crate::templates::certificate_dir("example.com").join(file);
        let path = fixture.path(path.to_str().unwrap());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"certificate fixture").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }
    let original = fs::read(fixture.path(VHOST)).unwrap();
    let error = fixture
        .site(Action::Webdav, params.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), original);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert_eq!(
        fixture.site(Action::Webdav, params.clone()).await.unwrap(),
        json!({"enabled": true})
    );
    let rendered = fs::read_to_string(fixture.path(VHOST)).unwrap();
    assert!(rendered.contains("server_name example.com old.example.com;"));
    assert!(rendered.contains("if ($scheme != https)"));
    assert!(rendered.contains("if ($host != example.com)"));
    assert!(rendered.contains("proxy_http_version 1.1;"));
    assert!(rendered.contains("proxy_request_buffering off;"));
    let zone = rendered
        .lines()
        .find_map(|line| line.strip_prefix("limit_conn_zone $server_name zone="))
        .and_then(|line| line.strip_suffix(":512k;"))
        .unwrap();
    assert!(zone.starts_with("lpanel_webdav_"));
    assert!(rendered.contains(&format!("limit_conn {zone} 8;")));
    assert!(rendered.contains("limit_conn_dry_run off;"));
    assert!(rendered.contains("limit_conn_status 429;"));
    assert!(rendered.contains("client_body_timeout 15s;"));
    let calls = fixture.runner.calls();
    assert_eq!(calls[calls.len() - 2].args, ["reload", "nginx.service"]);
    assert_eq!(
        fixture.site(Action::Webdav, params).await.unwrap(),
        json!({"enabled": true})
    );
    assert_eq!(fixture.runner.calls().len(), calls.len());
}

struct InspectDisabledVhostCheck {
    runner: Arc<HostedRunner>,
    vhost: PathBuf,
    original: Vec<u8>,
}

impl CommandRunner for InspectDisabledVhostCheck {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        assert_eq!(command.program, "/usr/sbin/nginx");
        assert_eq!(command.args[..2], ["-t", "-c"]);
        let config = Path::new(&command.args[2]);
        let scratch = config.parent().unwrap();
        assert_eq!(fs::metadata(scratch).unwrap().mode() & 0o777, 0o700);
        assert_eq!(command.args[3..6], ["-e", "stderr", "-p"]);
        assert_eq!(command.args[6], scratch.as_os_str());
        let contents = fs::read_to_string(config).unwrap();
        assert!(contents.contains("http {\n"));
        assert!(contents.contains("# managed-by: lpanel\n# lpanel-account: alice\n"));
        let definition = "limit_req_zone $lpanel_directory_auth_site_key zone=lpanel_directory_auth_site_ceiling:2m rate=200r/s;";
        let usage = "limit_req zone=lpanel_directory_auth_site_ceiling burst=400 nodelay;";
        assert!(contents.find(definition).unwrap() < contents.find(usage).unwrap());
        assert_eq!(contents.matches("limit_req zone=").count(), 2);
        assert!(contents.contains("auth_basic_user_file"));
        assert!(contents.contains("server_name example.com new.example.com;"));
        assert!(contents.contains("include fastcgi.conf;"));
        assert_eq!(fs::read(&self.vhost).unwrap(), self.original);
        assert!(!self.vhost.with_extension("conf").exists());
        self.runner.run(command)
    }
}

#[tokio::test]
async fn disabled_alias_replacement_checks_the_candidate_without_enabling_it() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain([output(1)]),
    );
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    change_directory_password(&fixture, 0, "the original password")
        .await
        .unwrap();
    let vhost = fixture.path(VHOST);
    let disabled = vhost.with_extension("off");
    fs::rename(&vhost, &disabled).unwrap();
    let original = fs::read(&disabled).unwrap();
    let generation = nginx_generation(&fixture.ops.fs).unwrap();
    fixture.ops.runner = Arc::new(InspectDisabledVhostCheck {
        runner: fixture.runner.clone(),
        vhost: disabled.clone(),
        original: original.clone(),
    });
    let error = fixture.set_aliases(&["new.example.com"]).await.unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_eq!(fs::read(disabled).unwrap(), original);
    assert!(!vhost.exists());
    assert_eq!(nginx_generation(&fixture.ops.fs).unwrap(), generation);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    let calls = fixture.runner.calls();
    assert_eq!(
        calls.len(),
        SUCCESSFUL_CHANGE_CALLS + SHARED_POOL_CHANGE_CALLS + 1
    );
    assert!(!Path::new(&calls.last().unwrap().args[6]).exists());
}

#[tokio::test]
async fn alias_removal_restarts_nginx_when_rollback_reload_fails() {
    let fixture = Fixture::with_outputs(successful_change().chain([
        output(0),
        output(0),
        output(0),
        active(),
        output(1),
        output(0),
        active(),
        output(1),
        active(),
        output(0),
        active(),
    ]));
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    let original = fs::read(fixture.path(VHOST)).unwrap();
    let error = fixture.set_aliases(&[]).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed), "{error:?}");
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), original);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    let calls = fixture.runner.calls();
    assert_eq!(calls.last().unwrap().args[0], "show");
    assert_eq!(calls[calls.len() - 2].args, ["restart", "nginx.service"]);
}

#[tokio::test]
async fn hosting_rules_commit_sha512_and_rebuild_from_the_database_snapshot() {
    let fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain(shared_pool_change()),
    );
    fixture.create("example.com", &[]).await.unwrap();
    let fs = &fixture.ops.fs;
    let password = "private testing password";
    let result = apply_directory_tools(
        &fixture,
        json!({
            "user":"alice", "domain":"example.com", "revision":0,
            "redirects":[
                {"path":"/old", "mode":"prefix", "status":301, "target":"https://example.net/new"},
                {"path":"/old/report.txt", "mode":"exact", "status":302, "target":"/new/report.txt"}
            ],
            "errors":[{"status":404,"path":"/errors/404.html"}],
            "protection":[{"path":"/private/","username":"reader","password":password}]
        }),
    )
    .await
    .unwrap();
    assert_eq!(result["revision"], 1);
    assert_eq!(result["protection"][0]["path"], "/private");

    let config = fs::read_to_string(fixture.path(VHOST)).unwrap();
    assert!(
        config.find(r#"~^/old/report[.]txt\z"#).unwrap()
            < config.find(r#"~^/old(?:/|\z)"#).unwrap()
    );
    assert!(config.contains(r#""~^/private(?:/|\z)" /etc/nginx/lpanel/htpasswd/"#));
    assert!(config.contains("default example.com;"));
    assert!(config.contains("default $binary_remote_addr;"));
    assert!(config.contains(r#"map $lpanel_auth_"#));
    assert!(config.contains(r#""" "";"#));
    for limit in [
        "limit_req zone=lpanel_directory_auth_site_ceiling burst=400 nodelay;",
        "limit_req zone=lpanel_directory_auth_source_rate burst=80 nodelay;",
        "limit_req_dry_run off;",
        "if ($limit_req_status = REJECTED)",
    ] {
        assert!(config.find(limit).unwrap() < config.find("auth_basic ").unwrap());
    }
    assert_eq!(config.matches("limit_req zone=").count(), 2);
    assert!(config.contains("return 403;"));
    assert!(config.contains("error_page 404 /errors/404.html;"));
    let exact = config
        .split("location = /errors/404.html {")
        .nth(1)
        .unwrap();
    assert!(exact.contains(r#"if ($uri ~ /\.) { return 403; }"#));
    assert!(exact.contains(r#"if ($uri ~* \.php$) { return 404; }"#));
    assert!(exact.contains(r#"php[0-9]+)[.~][^/]*$) { return 404; }"#));
    assert!(exact.contains("try_files $uri =404;"));
    assert!(config.contains("fastcgi_intercept_errors on;"));
    assert!(config.contains("proxy_intercept_errors on;"));
    assert!(!config.contains(password));
    assert!(!config.contains("reader:"));
    let credentials = fs::read_dir(fixture.path("etc/nginx/lpanel/htpasswd"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(credentials.metadata().unwrap().mode() & 0o777, 0o640);
    let entry = fs::read_to_string(credentials.path()).unwrap();
    let hash = entry.trim_end().strip_prefix("reader:").unwrap();
    assert!(hash.starts_with("$6$"));
    assert!(!hash.contains("rounds=") || hash.starts_with("$6$rounds=5000$"));
    assert!(sha_crypt::sha512_check(password, hash).is_ok());

    let desired = json!({"dry_run": true,
        "accounts": [{"user": "alice", "suspended": false}],
        "sites": [{"user": "alice", "domain": "example.com", "aliases": [], "php": "8.3",
            "protected_paths": ["/private"], "site_tools": result}],
    });
    let preview = crate::rebuild::dispatch_with_env(
        &fixture.ops,
        desired.as_object().unwrap(),
        Instant::now() + Duration::from_secs(20),
        original_system_domains,
    )
    .await
    .unwrap();
    assert_eq!(preview["change"], json!([]));

    let rendered = render_vhost(
        fs,
        "alice",
        "example.com",
        SiteAttachments::aliases_only(&["extra.example.com".into()]),
        false,
    )
    .unwrap();
    assert!(
        rendered
            .contents
            .contains("server_name example.com extra.example.com;")
    );
    assert!(
        rendered
            .contents
            .contains("error_page 404 /errors/404.html;")
    );
    assert!(rendered.contents.contains("auth_basic_user_file"));
    assert!(rendered.contents.contains("default example.com;"));
    let other = crate::templates::render_vhost_with_saved_rules(
        fs,
        "bob",
        "other.example.com",
        SiteAttachments::aliases_only(&[]),
        false,
        crate::templates::VhostRules {
            tools: Some(&hosting_tools::read(fs, "alice", "example.com").unwrap()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(other.contents.contains("default other.example.com;"));

    let boot_id = fixture.path("proc/sys/kernel/random/boot_id");
    fs::create_dir_all(boot_id.parent().unwrap()).unwrap();
    fs::write(boot_id, "b66b4bd0-60ce-4faf-ad43-d364c421a621\n").unwrap();
    fs::remove_file(credentials.path()).unwrap();
    fs::remove_dir_all(fixture.path("var/lib/lpanel-agent/site-tools")).unwrap();
    fs::remove_file(fixture.path(VHOST)).unwrap();
    let mut apply = desired;
    apply["dry_run"] = json!(false);
    let mut missing = apply.clone();
    missing["sites"][0]
        .as_object_mut()
        .unwrap()
        .remove("site_tools");
    let error = crate::rebuild::dispatch_with_env(
        &fixture.ops,
        missing.as_object().unwrap(),
        Instant::now() + Duration::from_secs(20),
        original_system_domains,
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert!(error.message.contains("restore the saved rules"));
    assert!(!fixture.path(VHOST).exists());
    assert!(
        fixture
            .ops
            .recovery
            .report()
            .await
            .service_errors
            .iter()
            .any(|issue| issue.service == "site tools rebuild")
    );

    crate::rebuild::dispatch_with_env(
        &fixture.ops,
        apply.as_object().unwrap(),
        Instant::now() + Duration::from_secs(20),
        original_system_domains,
    )
    .await
    .unwrap();
    assert!(
        fs::read_to_string(fixture.path(VHOST))
            .unwrap()
            .contains("auth_basic_user_file")
    );
    assert_eq!(fs::read_to_string(credentials.path()).unwrap(), entry);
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

async fn change_directory_password(
    fixture: &Fixture,
    revision: u64,
    password: &str,
) -> Result<Value, ResponseError> {
    let params = json!({
        "user": "alice", "domain": "example.com", "revision": revision,
        "redirects": [], "errors": [],
        "protection": [{"path": "/private", "username": "reader", "password": password}]
    });
    apply_directory_tools(fixture, params).await
}

async fn apply_directory_tools(fixture: &Fixture, params: Value) -> Result<Value, ResponseError> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let rules = hosting_tools::dispatch_with_env(
        &fixture.ops,
        params.as_object().unwrap(),
        hosting_tools::Action::Prepare,
        deadline,
        original_system_domains,
    )
    .await?;
    let apply = json!({
        "user": params["user"], "domain": params["domain"],
        "previous_revision": params["revision"], "rules": rules,
    });
    hosting_tools::dispatch_with_env(
        &fixture.ops,
        apply.as_object().unwrap(),
        hosting_tools::Action::Apply,
        deadline,
        original_system_domains,
    )
    .await
}

struct InspectCredentialRotation {
    runner: Arc<HostedRunner>,
    vhost: PathBuf,
    original: String,
    old_file: PathBuf,
    old_password: &'static str,
    new_password: &'static str,
    inspected: AtomicBool,
}

impl CommandRunner for InspectCredentialRotation {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        if command.program == "/usr/sbin/nginx" && command.args == ["-t"] {
            let candidate = fs::read_to_string(&self.vhost).unwrap();
            if candidate != self.original {
                let directory = self.old_file.parent().unwrap();
                let new_file = fs::read_dir(directory)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .find(|path| *path != self.old_file)
                    .unwrap();
                assert!(candidate.contains(new_file.file_name().unwrap().to_str().unwrap()));
                assert!(!candidate.contains(self.old_file.file_name().unwrap().to_str().unwrap()));
                let old = fs::read_to_string(&self.old_file).unwrap();
                let new = fs::read_to_string(&new_file).unwrap();
                let old_hash = old.trim_end().strip_prefix("reader:").unwrap();
                let new_hash = new.trim_end().strip_prefix("reader:").unwrap();
                assert_eq!(fs::metadata(&new_file).unwrap().mode() & 0o777, 0o600);
                assert_eq!(fs::metadata(&self.old_file).unwrap().mode() & 0o777, 0o640);
                assert!(sha_crypt::sha512_check(self.old_password, old_hash).is_ok());
                assert!(sha_crypt::sha512_check(self.new_password, old_hash).is_err());
                assert!(sha_crypt::sha512_check(self.new_password, new_hash).is_ok());
                self.inspected.store(true, Ordering::SeqCst);
            }
        }
        self.runner.run(command)
    }
}

#[tokio::test]
async fn credential_rotation_retains_the_served_generation_until_commit() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain([0, 1, 0].map(output))
            .chain(shared_pool_change()),
    );
    fixture.create("example.com", &[]).await.unwrap();
    let vhost = fixture.path(VHOST);
    let credentials = fixture.path("etc/nginx/lpanel/htpasswd");
    let old_password = "the original password";
    let new_password = "the replacement password";
    change_directory_password(&fixture, 0, old_password)
        .await
        .unwrap();
    let old_file = fs::read_dir(&credentials)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let old_contents = fs::read(&old_file).unwrap();
    let original = fs::read_to_string(&vhost).unwrap();
    let probe = Arc::new(InspectCredentialRotation {
        runner: fixture.runner.clone(),
        vhost: vhost.clone(),
        original: original.clone(),
        old_file: old_file.clone(),
        old_password,
        new_password,
        inspected: AtomicBool::new(false),
    });
    fixture.ops.runner = probe.clone();
    let error = change_directory_password(&fixture, 1, new_password)
        .await
        .unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert!(probe.inspected.load(Ordering::SeqCst));
    assert_eq!(fs::read_to_string(&vhost).unwrap(), original);
    assert_eq!(fs::read(&old_file).unwrap(), old_contents);
    assert_eq!(fs::read_dir(&credentials).unwrap().count(), 1);

    let response = change_directory_password(&fixture, 1, new_password)
        .await
        .unwrap();
    assert_eq!(response["revision"], 2);
    assert!(!old_file.exists());
    assert_eq!(fs::read_dir(&credentials).unwrap().count(), 1);
    let calls = fixture.runner.calls();
    let operations: Vec<_> = calls[SUCCESSFUL_CHANGE_CALLS..]
        .iter()
        .filter(|call| call.args.last().is_some_and(|unit| unit == "nginx.service"))
        .map(|call| call.args[0].to_str().unwrap())
        .filter(|operation| matches!(*operation, "reload" | "restart" | "stop"))
        .collect();
    assert_eq!(operations, ["reload", "reload"]);
}

#[tokio::test]
async fn directory_tools_recovery_verifies_nginx_shutdown_when_restart_fails() {
    let fixture = Fixture::with_outputs(successful_change().chain(shared_pool_change()).chain([
        output(0),
        output(0),
        output(0),
        active(),
        output(1),
        output(0),
        active(),
        output(1),
        active(),
        output(1),
        output(0),
        service_state("inactive", ""),
    ]));
    fixture.create("example.com", &[]).await.unwrap();
    change_directory_password(&fixture, 0, "the original password")
        .await
        .unwrap();
    let previous = fs::read(fixture.path(VHOST)).unwrap();
    change_directory_password(&fixture, 1, "the replacement password")
        .await
        .unwrap_err();
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), previous);
    assert!(!fixture.ops.fs.journals().unwrap().is_empty());
    let calls = fixture.runner.calls();
    let switch: Vec<_> = calls[SUCCESSFUL_CHANGE_CALLS + SHARED_POOL_CHANGE_CALLS..]
        .iter()
        .filter(|call| call.args.last().is_some_and(|unit| unit == "nginx.service"))
        .map(|call| call.args[0].to_str().unwrap())
        .filter(|operation| matches!(*operation, "reload" | "restart" | "stop"))
        .collect();
    assert_eq!(switch, ["reload", "reload", "restart", "stop"]);
    assert_eq!(calls.last().unwrap().args[0], "show");
}

#[tokio::test]
async fn renderer_omits_legacy_php_backup_error_pages() {
    let fixture = Fixture::new([]);
    let rules = serde_json::from_value(json!({
        "revision": 1, "redirects": [], "protection": [],
        "errors": [{"status": 500, "path": "/config.PHP~backup.txt"},
                   {"status": 404, "path": "/404.html"}]
    }))
    .unwrap();
    let rendered = crate::templates::render_vhost_with_saved_rules(
        &fixture.ops.fs,
        "alice",
        "example.com",
        SiteAttachments::aliases_only(&[]),
        false,
        crate::templates::VhostRules {
            tools: Some(&rules),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!rendered.contents.contains("/config.PHP~backup.txt"));
    assert!(
        rendered
            .contents
            .contains(r#"location ~* \.(?:php|phar|phps|pht|phtm|phtml|php[0-9]+)[.~][^/]*$"#)
    );
    assert!(rendered.contents.contains("location = /404.html"));
}

#[tokio::test]
async fn hosting_rules_restore_state_and_vhost_when_nginx_validation_fails() {
    use lpanel_proto::validate::hosting_tools::{SiteSelector, SiteUpdate};

    let fixture = Fixture::with_outputs(successful_change().chain([0, 1, 0].map(output)));
    fixture.create("example.com", &[]).await.unwrap();
    let original = fs::read(fixture.path(VHOST)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let guard = ConfigGuard::acquire(
        &fixture.ops.fs,
        fixture.runner.as_ref(),
        deadline,
        &fixture.ops.recovery,
    )
    .await
    .unwrap();
    let input: SiteUpdate = serde_json::from_value(json!({
        "user":"alice", "domain":"example.com", "revision":0,
        "redirects":[], "errors":[{"status":502,"path":"/502.html"}], "protection":[]
    }))
    .unwrap();
    let selector = || SiteSelector {
        user: "alice".into(),
        domain: "example.com".into(),
    };
    let (txn, _) =
        hosting_tools::prepare(&fixture.ops.fs, selector(), Some(input), deadline).unwrap();
    let error = txn
        .unwrap()
        .apply_locked(
            &guard,
            fixture.runner.as_ref(),
            deadline,
            &fixture.ops.recovery,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        config_error(error).code,
        ErrorCode::ConfigTestFailed
    ));
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), original);
    let (_, current) = hosting_tools::prepare(&fixture.ops.fs, selector(), None, deadline).unwrap();
    assert_eq!(
        current,
        json!({"revision":0,"redirects":[],"errors":[],"protection":[]})
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn hosting_cron_limits_creates_but_can_remove_from_a_downgraded_plan() {
    let fixture = Fixture::new([]);
    let job = json!({"id":"b".repeat(32),"schedule":"*/5 * * * *","kind":{"type":"script","path":"bin/backup"},"args":["literal %s; $HOME"],"mail_output":false});
    let ops = &fixture.ops;
    let save = |revision, limit, jobs| async move {
        let params = json!({"user":"alice","revision":revision,"limit":limit,"jobs":jobs});
        crate::cron::dispatch(
            ops,
            params.as_object().unwrap(),
            true,
            Instant::now() + Duration::from_secs(20),
        )
        .await
    };
    let mut absolute = job.clone();
    absolute["kind"]["path"] = json!("/usr/bin/printf");
    assert!(matches!(
        save(0, 1, vec![absolute]).await.unwrap_err().code,
        ErrorCode::Validation
    ));
    let jobs = vec![job];
    assert!(matches!(
        save(0, 0, jobs.clone()).await.unwrap_err().code,
        ErrorCode::Conflict
    ));
    let saved = save(0, 1, jobs.clone()).await.unwrap();
    assert_eq!(saved["revision"], 1);
    assert_eq!(saved["jobs"], json!(jobs));
    assert_eq!(save(1, 1, jobs.clone()).await.unwrap(), saved);
    assert!(matches!(
        save(0, 1, jobs).await.unwrap_err().code,
        ErrorCode::Conflict
    ));
    let removed = save(1, 0, Vec::new()).await.unwrap();
    assert_eq!(removed["revision"], 2);
    assert_eq!(removed["jobs"], json!([]));
    let saved_path = "/var/lib/lpanel-agent/cron/alice.json";
    let legacy = json!({
        "id": "b".repeat(32), "schedule": "*/5 * * * *",
        "argv": ["/home/alice/.local/bin/php"], "mail_output": false
    });
    ops.fs
        .write_atomic(
            saved_path,
            &serde_json::to_vec(
                &json!({"revision": 2, "recipient": null, "jobs": [legacy.clone()]}),
            )
            .unwrap(),
            0o600,
            agent_owner(),
        )
        .unwrap();
    let read = json!({"user":"alice"});
    let disabled = crate::cron::dispatch(
        ops,
        read.as_object().unwrap(),
        false,
        Instant::now() + Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(disabled["legacy_jobs"], 1);
    assert_eq!(disabled["jobs"], json!([]));
    assert_eq!(save(2, 0, Vec::new()).await.unwrap()["legacy_jobs"], 0);
    assert!(fixture.runner.calls().is_empty());
}

#[tokio::test]
async fn invalid_quota_config_restores_only_the_affected_accounts_vhost() {
    let fixture = Fixture::new([0, 1, 0]);
    let initial = "# managed-by: lpanel\n# lpanel-account: alice\nserver { listen 80; server_name example.com; }\n";
    let other = "# managed-by: lpanel\n# lpanel-account: bobby\nserver { listen 80; server_name other.example.com; }\n";
    let target = fixture.path(VHOST);
    let unrelated = fixture.path("etc/nginx/lpanel/sites/other.example.com.conf");
    fs::write(&target, initial).unwrap();
    fs::write(&unrelated, other).unwrap();

    let mut txn = ConfigTxn::new(fixture.ops.fs.clone());
    let paths = stage_quota(
        &fixture.ops.fs,
        &mut txn,
        "alice",
        crate::account_quota::VhostQuota {
            uid: fixture.owner.uid,
            dedicated_ip: Some("192.0.2.123".parse().unwrap()),
        },
        Instant::now() + CONFIG_TIMEOUT,
    )
    .unwrap();
    assert_eq!(paths, [vhost_path("example.com")]);
    test_nginx(&mut txn);
    txn.reload_for(nginx_command("reload"), paths).unwrap();
    let error = txn
        .apply(
            fixture.runner.clone(),
            Instant::now() + CONFIG_TIMEOUT,
            fixture.ops.recovery.clone(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        crate::account::config_error(error).code,
        ErrorCode::ConfigTestFailed
    ));
    assert_eq!(fs::read_to_string(target).unwrap(), initial);
    assert_eq!(fs::read_to_string(unrelated).unwrap(), other);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

fn quota_request() -> Value {
    json!({
        "user": "alice", "disk_mb": 512, "inode_limit": 100,
        "bandwidth_bytes": 1024, "dedicated_ip": null,
    })
}

fn fake_quota_usage(
    fs: &FsRoot,
    input: &validate::AccountQuota,
    _owner: Owner,
    _deadline: Instant,
) -> Result<Value, ResponseError> {
    assert!(fs.system_path(QUOTA_POLICY).is_file());
    Ok(json!({
        "filesystem_enforced": input.disk_mb.is_some(),
        "bandwidth_bytes": 0,
    }))
}

const QUOTA_POLICY: &str = "/var/lib/lpanel-agent/account-quotas/alice.json";
const LEGACY_VHOST: &str = "# managed-by: lpanel\n# lpanel-account: alice\nserver { listen 80; server_name example.com; }\n";

#[tokio::test]
async fn final_bandwidth_requires_no_vhosts_and_drains_old_nginx_workers() {
    let fixture = Fixture::new([]);
    let request = json!({"user": "alice"});
    let finalize = |timeout| {
        crate::account_quota::finalize_bandwidth(
            &fixture.ops,
            request.as_object().unwrap(),
            Instant::now() + timeout,
        )
    };
    let site = fixture.path(VHOST);
    fs::write(&site, LEGACY_VHOST).unwrap();
    assert!(matches!(
        finalize(CONFIG_TIMEOUT).await.unwrap_err().code,
        ErrorCode::Conflict
    ));
    assert!(fixture.runner.calls().is_empty());
    fs::remove_file(site).unwrap();
    assert_eq!(
        finalize(CONFIG_TIMEOUT).await.unwrap()["bandwidth_bytes"],
        0
    );
    assert!(fixture.runner.calls().is_empty());

    let log = fixture.path(
        crate::account_quota::log_path(fixture.owner.uid)
            .to_str()
            .unwrap(),
    );
    quota_log(&fixture, 125);
    let initial = fs::read_to_string(&log).unwrap();
    let ledger = fixture.path(&format!(
        "/var/lib/lpanel-agent/account-quotas/{}.traffic",
        fixture.owner.uid
    ));
    let initial_ledger = fs::read(&ledger).unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let old = fixture.path("/proc/123");
    fs::create_dir_all(old.join("fd")).unwrap();
    symlink("/usr/sbin/nginx", old.join("exe")).unwrap();
    symlink(
        crate::account_quota::log_path(fixture.owner.uid),
        old.join("fd/7"),
    )
    .unwrap();
    let set_start = |start| {
        fs::write(
            old.join("stat"),
            format!("123 (nginx) S {} {start}\n", "0 ".repeat(18)),
        )
        .unwrap();
    };
    set_start(42);
    assert!(matches!(
        finalize(Duration::from_millis(100)).await.unwrap_err().code,
        ErrorCode::BandwidthDrainPending
    ));
    assert_eq!(fs::read_to_string(&log).unwrap(), initial);
    assert_eq!(fs::read(&ledger).unwrap(), initial_ledger);

    let reading = finalize(CONFIG_TIMEOUT);
    tokio::pin!(reading);
    tokio::select! {
        result = &mut reading => panic!("read before the old worker exited: {result:?}"),
        () = tokio::time::sleep(Duration::from_millis(100)) => (),
    }
    // The finalizer must release the configuration lock while waiting.
    let guard = ConfigGuard::acquire_settled(&fixture.ops.fs, Instant::now() + CONFIG_TIMEOUT)
        .await
        .unwrap();
    let complete = format!("{initial}{now}.000 75\n");
    fs::write(&log, &complete).unwrap();
    fs::remove_dir_all(old).unwrap();
    drop(guard);
    assert_eq!(reading.await.unwrap()["bandwidth_bytes"], 200);
    assert!(fixture.runner.calls().is_empty());

    fs::write(&log, format!("{complete}{now}.000 25")).unwrap();
    let error = finalize(CONFIG_TIMEOUT).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert!(
        error.message.contains("not fully accounted for"),
        "{error:?}"
    );
    assert!(fixture.runner.calls().is_empty());
}

fn quota_log(fixture: &Fixture, bytes: u64) {
    let log = fixture.path(
        crate::account_quota::log_path(fixture.owner.uid)
            .to_str()
            .unwrap(),
    );
    let directory = log.parent().unwrap();
    fs::create_dir_all(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    fs::write(log, format!("{now}.000 {bytes}\n")).unwrap();
}

#[tokio::test]
async fn quota_batch_reloads_once_and_repeated_plan_edits_only_change_markers() {
    let fixture = Fixture::with_outputs(shared_pool_change());
    let fs = &fixture.ops.fs;
    // Quota paths are keyed by UID. The fake usage reader needs no second home.
    let owner = Owner {
        uid: fixture.owner.uid + 1,
        gid: fixture.owner.gid + 1,
    };
    let passwd = fixture.path("/etc/passwd");
    let mut entries = std::fs::read_to_string(&passwd).unwrap();
    entries.push_str(&format!(
        "bobby:x:{}:{}:Lpanel hosting account:/home/bobby:/usr/sbin/nologin\n",
        owner.uid, owner.gid,
    ));
    fs::write(passwd, entries).unwrap();
    let group = fixture.path("/etc/group");
    let mut groups = std::fs::read_to_string(&group).unwrap();
    groups.push_str(&format!("bobby:x:{}:\n", owner.gid));
    fs::write(group, groups).unwrap();
    fs.write_atomic(
        "/etc/shadow",
        b"alice:!:20000:0:99999:7:::\nbobby:!:20000:0:99999:7:::\n",
        0o600,
        agent_owner(),
    )
    .unwrap();
    fs.write_atomic(
        "/var/lib/lpanel-agent/accounts/bobby.json",
        &serde_json::to_vec(&json!({
            "disk_mb": null, "state": {"phase": "ready", "owner": owner,
            "suspended": false, "quota_enforced": false}
        }))
        .unwrap(),
        0o600,
        agent_owner(),
    )
    .unwrap();
    fs::write(fixture.path(VHOST), LEGACY_VHOST).unwrap();
    let other = LEGACY_VHOST
        .replace("alice", "bobby")
        .replace("example.com", "other.example.com");
    let bobby_vhost = fixture.path("/etc/nginx/lpanel/sites/other.example.com.conf");
    fs::write(&bobby_vhost, &other).unwrap();
    let ops = &fixture.ops;
    let sync = |cap| {
        let mut alice = quota_request();
        alice["bandwidth_bytes"] = json!(cap);
        let mut bobby = quota_request();
        bobby["user"] = json!("bobby");
        let request = json!({"accounts": [alice, bobby]});
        async move {
            crate::account_quota::dispatch_batch_with_usage(
                ops,
                request.as_object().unwrap(),
                Instant::now() + CONFIG_TIMEOUT,
                |_, _, _, _| Ok(json!({})),
            )
            .await
            .unwrap()
        }
    };
    let initial = sync(1024).await;
    assert_eq!(initial["alice"]["Ok"]["bandwidth_blocked"], false);
    assert_eq!(initial["bobby"]["Ok"]["bandwidth_blocked"], false);
    assert_ne!(fs::read_to_string(&bobby_vhost).unwrap(), other);
    let marker = fixture.path(
        crate::account_quota::block_path(fixture.owner.uid)
            .to_str()
            .unwrap(),
    );
    let rate = fixture.path(
        crate::account_quota::throttle_path(fixture.owner.uid)
            .to_str()
            .unwrap(),
    );
    quota_log(&fixture, 90);
    assert_eq!(sync(100).await["alice"]["Ok"]["bandwidth_blocked"], false);
    assert!(!marker.exists() && !rate.exists());
    assert_eq!(sync(99).await["alice"]["Ok"]["bandwidth_blocked"], false);
    assert!(!marker.exists() && rate.exists());
    assert_eq!(sync(90).await["alice"]["Ok"]["bandwidth_blocked"], true);
    assert!(marker.exists());
    assert_eq!(sync(1024).await["alice"]["Ok"]["bandwidth_blocked"], false);
    assert!(!marker.exists() && !rate.exists());
    assert_eq!(
        fixture
            .runner
            .calls()
            .iter()
            .filter(|call| call.args == ["reload", "nginx.service"])
            .count(),
        1
    );
    assert!(
        !fixture
            .runner
            .calls()
            .iter()
            .any(|call| call.args == ["restart", "nginx.service"])
    );
    assert!(fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn failed_ip_validation_or_reload_does_not_skip_bandwidth_reconciliation() {
    for fail_reload in [false, true] {
        let outputs = if fail_reload {
            vec![
                output(0),
                output(0),
                output(0),
                active(),
                output(1),
                output(0),
                active(),
                output(0),
                active(),
            ]
        } else {
            vec![output(0), output(1), output(0)]
        };
        let fixture = Fixture::with_outputs(outputs);
        fs::write(fixture.path(VHOST), LEGACY_VHOST).unwrap();
        quota_log(&fixture, 1024);
        let fs = &fixture.ops.fs;
        let marker = fixture.path(
            crate::account_quota::block_path(fixture.owner.uid)
                .to_str()
                .unwrap(),
        );
        let rate = fixture.path(
            crate::account_quota::throttle_path(fixture.owner.uid)
                .to_str()
                .unwrap(),
        );
        // Exercise both bandwidth marker creation and removal during an IP failure.
        fs::write(&marker, []).unwrap();
        let mut request = quota_request();
        request["bandwidth_bytes"] = json!(1100);
        let reading = crate::account_quota::dispatch(
            &fixture.ops,
            request.as_object().unwrap(),
            Instant::now() + CONFIG_TIMEOUT,
        )
        .await
        .unwrap();
        assert!(reading["resource_errors"]["dedicated_ip"].is_string());
        assert!(reading["resource_errors"].get("bandwidth").is_none());
        assert_eq!(reading["bandwidth_bytes"], 1024);
        assert!(!marker.exists());
        assert!(rate.exists());
        assert!(!fixture.path(QUOTA_POLICY).exists());
        assert_eq!(
            std::fs::read_to_string(fixture.path(VHOST)).unwrap(),
            LEGACY_VHOST
        );
        assert!(
            !fixture
                .runner
                .calls()
                .iter()
                .any(|call| call.args == ["restart", "nginx.service"])
        );
        assert!(fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn first_quota_sync_with_no_live_changes_needs_no_nginx_command() {
    for existing_vhost in [false, true] {
        let fixture = Fixture::new([]);
        if existing_vhost {
            crate::modsecurity::enable_fixture(&fixture.ops.fs);
            let policy = serde_json::from_value(json!({
                "mode": "on", "paranoia_level": 2, "exclusions": [],
                "log_id": "00112233445566778899aabbccddeeff",
            }))
            .unwrap();
            let mut rendered = crate::templates::render_vhost_with_saved_rules(
                &fixture.ops.fs,
                "alice",
                "example.com",
                SiteAttachments {
                    aliases: &["www.example.com".to_owned()],
                    pointers: &["parked.example.com".to_owned()],
                },
                false,
                crate::templates::VhostRules {
                    waf: Some(&policy),
                    ..Default::default()
                },
            )
            .unwrap();
            crate::traffic::enable_logging(
                &mut rendered.contents,
                "example.com",
                "0123456789abcdef0123456789abcdef",
            )
            .unwrap();
            fs::write(fixture.path(VHOST), rendered.contents).unwrap();
            assert!(
                crate::site::waf::audit_sites(&fixture.ops.fs)
                    .unwrap()
                    .values()
                    .any(Option::is_some)
            );
        }
        for _ in 0..2 {
            let reading = crate::account_quota::dispatch_with_usage(
                &fixture.ops,
                quota_request().as_object().unwrap(),
                Instant::now() + CONFIG_TIMEOUT,
                fake_quota_usage,
            )
            .await
            .unwrap();
            assert_eq!(reading["bandwidth_bytes"], 0);
        }
        assert!(fixture.path(QUOTA_POLICY).is_file());
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
        assert!(fixture.runner.calls().is_empty());
    }
}

#[tokio::test]
async fn failed_resource_reconciliation_preserves_committed_quota_results() {
    for (limits, expected_error) in [
        (json!({"io_read_mib_s": 5}), "unsupported"),
        (json!({"tasks_max": 1}), "invalid account resource limits"),
    ] {
        let fixture = Fixture::new([]);
        let pool = crate::templates::render_php_pool("alice", "8.3").unwrap();
        fs::write(
            fixture.path("/etc/php/8.3/fpm/pool.d/lp-alice.conf"),
            pool.contents,
        )
        .unwrap();
        let mut request = quota_request();
        request["resource_limits"] = limits;
        let reading = crate::account_quota::dispatch_with_usage(
            &fixture.ops,
            request.as_object().unwrap(),
            Instant::now() + CONFIG_TIMEOUT,
            fake_quota_usage,
        )
        .await
        .unwrap();

        assert_eq!(reading["filesystem_enforced"], true);
        assert_eq!(reading["bandwidth_bytes"], 0);
        assert!(
            reading["resource_errors"]["limits"]
                .as_str()
                .unwrap()
                .contains(expected_error)
        );
        assert!(fixture.path(QUOTA_POLICY).is_file());
        assert!(
            !fixture
                .path("/etc/systemd/system/lpanel-acct-alice.slice")
                .exists()
        );
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn unlimited_quota_refresh_keeps_pools_usable_by_the_rollback_target() {
    let fixture = Fixture::new([]);
    let previous = "/opt/lpanel/releases/1.2.3";
    let scripts = fixture.path(&format!("{previous}/scripts"));
    std::fs::create_dir_all(&scripts).unwrap();
    std::fs::write(scripts.join("lpanel-activate"), "#!/bin/bash\n").unwrap();
    symlink(previous, fixture.path("/opt/lpanel/previous")).unwrap();
    let controllers = fixture.path("/sys/fs/cgroup/cgroup.controllers");
    std::fs::create_dir_all(controllers.parent().unwrap()).unwrap();
    std::fs::write(controllers, "cpu memory io pids").unwrap();
    let legacy = crate::templates::render_php_pool("alice", "8.3").unwrap();
    let legacy_path = fixture.path("/etc/php/8.3/fpm/pool.d/lp-alice.conf");
    std::fs::write(&legacy_path, &legacy.contents).unwrap();

    let reading = crate::account_quota::dispatch_with_usage(
        &fixture.ops,
        quota_request().as_object().unwrap(),
        Instant::now() + CONFIG_TIMEOUT,
        fake_quota_usage,
    )
    .await
    .unwrap();
    assert_eq!(reading["filesystem_enforced"], true);
    assert_eq!(reading["resource_errors"], json!({}));
    assert_eq!(
        std::fs::read_to_string(legacy_path).unwrap(),
        legacy.contents
    );
    assert!(
        !fixture
            .path("/etc/systemd/system/lpanel-acct-alice.slice")
            .exists()
    );
    assert!(
        !fixture
            .path("/etc/php/8.3/fpm/lpanel-pool-alice.conf")
            .exists()
    );
    assert!(fixture.runner.calls().is_empty());

    std::fs::write(
        scripts.join("lpanel-activate"),
        "#!/bin/bash\n# lpanel-account-slices-v1\n",
    )
    .unwrap();
}

#[tokio::test]
async fn retiring_limits_moves_a_stopped_pool_back_to_its_shared_master() {
    let inactive = Output {
        status: ExitStatus::from_raw(0),
        stdout: b"Job=\nActiveState=inactive\nLoadState=loaded\n".to_vec(),
        stderr: Vec::new(),
    };
    let fixture = Fixture::with_outputs([
        inactive.clone(), // slice snapshot
        output(0),        // stop the dedicated instance
        inactive.clone(), // verify it stopped
        output(0),        // validate the new shared config
        output(0),        // daemon-reload
        inactive,         // dedicated instance remains stopped
    ]);
    let fs = &fixture.ops.fs;
    std::fs::create_dir_all(fixture.path("/etc/systemd/system")).unwrap();
    let user = "alice";
    let version = "8.3";
    let dedicated = account_php::pool_path(user, version);
    let shared = crate::templates::render_php_pool(user, version).unwrap();
    let prepend = "php_admin_value[auto_prepend_file] = /guard.php";
    fs.write_atomic(
        &dedicated,
        format!(
            "{}{prepend}\n",
            account_php::config(&shared.contents).unwrap()
        )
        .as_bytes(),
        0o644,
        agent_owner(),
    )
    .unwrap();
    let unit = crate::config_txn::queue::unit_path(&account_php::unit(user, version));
    fs.ensure_public_directory(unit.parent().unwrap()).unwrap();
    fs.write_atomic(&unit, b"# managed-by: lpanel\n", 0o644, agent_owner())
        .unwrap();
    let slice = crate::config_txn::queue::unit_path(&crate::account_slice::name(user));
    fs.write_atomic(
        &slice,
        b"# managed-by: lpanel\n[Slice]\nMemoryMax=128M\n",
        0o644,
        agent_owner(),
    )
    .unwrap();
    fs.write_atomic(
        account_php::stop_marker(version),
        b"stopped\n",
        0o600,
        agent_owner(),
    )
    .unwrap();

    account_php::retire_all(&fixture.ops).await.unwrap();

    let restored = std::fs::read_to_string(fixture.path(shared.path.to_str().unwrap())).unwrap();
    assert!(restored.lines().any(|line| line == prepend));
    assert!(!restored.contains("ping.path"));
    for path in [dedicated, unit, slice] {
        assert!(!fs.path_exists(&path).unwrap(), "{}", path.display());
    }
    assert!(fixture.runner.calls().iter().all(|command| {
        !command
            .args
            .iter()
            .any(|arg| arg == "start" || arg == "restart")
    }));
}

#[tokio::test]
async fn quota_sync_validates_saved_vhosts_without_reloading_nginx() {
    let fixture = Fixture::new([0]);
    let saved = fixture.path(VHOST).with_extension("off");
    fs::write(&saved, LEGACY_VHOST).unwrap();
    let mut request = quota_request();
    request["disk_mb"] = Value::Null;
    let reading = crate::account_quota::dispatch_with_usage(
        &fixture.ops,
        request.as_object().unwrap(),
        Instant::now() + CONFIG_TIMEOUT,
        fake_quota_usage,
    )
    .await
    .unwrap();
    assert_eq!(reading["filesystem_enforced"], false);
    assert_eq!(reading["bandwidth_bytes"], 0);
    assert!(fixture.path(QUOTA_POLICY).is_file());
    assert_ne!(fs::read_to_string(saved).unwrap(), LEGACY_VHOST);
    let calls = fixture.runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].program, "/usr/sbin/nginx");
    assert_eq!(&calls[0].args[..2], ["-t", "-c"]);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn a_second_invalid_saved_vhost_rolls_back_a_mixed_quota_batch() {
    let fixture = Fixture::new([0, 0, 1, 0]);
    let suspended = LEGACY_VHOST.replace("server {", "# lpanel-suspended\nserver {");
    let active = fixture.path(VHOST);
    let saved = active.with_extension("off");
    let other = fixture.path("etc/nginx/lpanel/sites/other.example.com.off");
    let other_contents = LEGACY_VHOST.replace("example.com", "other.example.com");
    fs::write(&active, &suspended).unwrap();
    fs::write(&saved, LEGACY_VHOST).unwrap();
    fs::write(&other, &other_contents).unwrap();
    let reading = crate::account_quota::dispatch(
        &fixture.ops,
        quota_request().as_object().unwrap(),
        Instant::now() + CONFIG_TIMEOUT,
    )
    .await
    .unwrap();
    assert!(reading["resource_errors"]["dedicated_ip"].is_string());
    assert_eq!(reading["bandwidth_bytes"], 0);
    assert!(reading["resource_errors"].get("bandwidth").is_none());
    assert_eq!(fs::read_to_string(active).unwrap(), suspended);
    assert_eq!(fs::read_to_string(saved).unwrap(), LEGACY_VHOST);
    assert_eq!(fs::read_to_string(other).unwrap(), other_contents);
    assert!(!fixture.path(QUOTA_POLICY).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    let calls = fixture.runner.calls();
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.args.get(1).is_some_and(|arg| arg == "-c"))
            .count(),
        2
    );
    assert!(calls.iter().all(|call| call.program == "/usr/sbin/nginx"));
}

#[tokio::test]
async fn expired_quota_request_never_publishes_policy() {
    let fixture = Fixture::new([]);
    let mut request = quota_request();
    request["dispatch_deadline_ns"] = json!(1);
    let error = crate::account_quota::dispatch(
        &fixture.ops,
        request.as_object().unwrap(),
        Instant::now() + CONFIG_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation));
    assert!(!fixture.path(QUOTA_POLICY).exists());
    assert!(fixture.runner.calls().is_empty());
}

#[tokio::test]
async fn cpanel_access_rules_are_in_the_vhost_from_the_first_reload() {
    let fixture = Fixture::with_outputs(successful_change());
    let hash = format!("$2y$10${}", "A".repeat(53));
    let request = json!({
        "user": "alice", "domain": "example.com", "php": "8.3",
        "request_id": "1".repeat(32),
        "initial_tools": {
            "revision": 1, "redirects": [], "errors": [], "denied": ["/blocked"],
            "protection": [{"path": "/private", "username": "reader", "hash": hash}],
            "credential_generation": "2".repeat(32),
        }
    });
    assert_eq!(
        fixture.site(Action::Create, request.clone()).await.unwrap()["docroot"],
        DOCROOT
    );
    let configured = fs::read_to_string(fixture.path(VHOST)).unwrap();
    assert!(configured.contains(r"~^/blocked(?:/|\z)"));
    assert!(configured.contains(r"~^/private(?:/|\z)"));
    assert!(configured.contains("return 403 \"Forbidden\";"));
    assert!(configured.contains("auth_basic_user_file"));
    let saved = hosting_tools::read(&fixture.ops.fs, "alice", "example.com").unwrap();
    assert_eq!(saved.denied, ["/blocked"]);
    assert_eq!(saved.protection[0].hash, hash);
    assert_eq!(
        fixture.site(Action::Create, request).await.unwrap()["docroot"],
        DOCROOT
    );
}
