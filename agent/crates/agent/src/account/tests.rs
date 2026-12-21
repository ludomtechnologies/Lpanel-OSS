use std::{
    fs,
    future::Future,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    pin::Pin,
    process::{ExitStatus, Output},
    sync::{Arc, Mutex},
};

use super::*;
use crate::{
    command::{CommandRunner, test_support::FakeRunner},
    config_txn::RecoveryHealth,
    dispatch_with_context,
};

const SITE: &str = "/etc/nginx/lpanel/sites/example.com.conf";
const DISABLED: &str = "/etc/nginx/lpanel/sites/example.com.off";
const OTHER: &str = "/etc/nginx/lpanel/sites/other.com.conf";
const POOL: &str = "/etc/php/8.3/fpm/pool.d/lp-alice.conf";
const SAVED_POOL: &str = "/etc/php/8.3/fpm/pool.d/lp-alice.off";
const POOL_SOCKET: &str = "/run/php/lp-alice.sock";
const PHP_84_POOLS: &str = "/etc/php/8.4/fpm/pool.d";
const RECORD: &str = "/var/lib/lpanel-agent/accounts/alice.json";
const HOME: &str = "/home/alice";
const QUARANTINE: &str = "/home/.lpanel-deleting/alice";
const USER_CONFIG: &[u8] =
    b"# managed-by: lpanel\n# lpanel-account: alice\nserver { server_name example.com; }\n";
const OTHER_CONFIG: &[u8] = b"# lpanel-account: alice2\nserver { server_name other.com; }\n";
const PASSWD: &str = "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nmallory:x:1555:1555::/home/mallory:/bin/bash\n";

fn account_owner() -> Owner {
    Owner {
        uid: if geteuid().is_root() {
            23001
        } else {
            geteuid().as_raw()
        },
        gid: if geteuid().is_root() {
            23001
        } else {
            getegid().as_raw()
        },
    }
}

fn web_gid() -> u32 {
    if account_owner().gid == 33 { 34 } else { 33 }
}

type CommandHook = (&'static str, fn(&Path) -> io::Result<()>);
type InterruptCommand = (&'static str, &'static [&'static str]);

struct ShadowRunner {
    fake: FakeRunner,
    services: crate::command::test_support::HostedServices,
    root: PathBuf,
    interrupt_after: Mutex<Option<InterruptCommand>>,
    after_command: Mutex<Option<CommandHook>>,
    worker_probe_status: Mutex<i32>,
    worker_calls: Mutex<Vec<(String, String, String)>>,
    worker_running: Mutex<bool>,
    mysql_ingress: Mutex<Vec<u8>>,
}

impl CommandRunner for ShadowRunner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            if command.program == "/usr/sbin/nft" {
                let mut rules = self.mysql_ingress.lock().unwrap();
                let stdout = match command.args[0].to_str().unwrap() {
                    "--check" => Vec::new(),
                    "--file" => {
                        *rules = command.stdin_bytes().unwrap().to_vec();
                        Vec::new()
                    }
                    "list" => rules.clone(),
                    other => panic!("unexpected nft operation {other}"),
                };
                return Ok(Output {
                    status: ExitStatus::from_raw(0),
                    stdout,
                    stderr: Vec::new(),
                });
            }
            if matches!(
                command.program.to_str(),
                Some("/usr/bin/pgrep" | "/usr/bin/pkill")
            ) {
                if command.args.last() == Some(&account_owner().uid.to_string().into()) {
                    assert!(
                        !self
                            .root
                            .join("etc/php/8.3/fpm/pool.d/lp-alice.conf")
                            .exists()
                    );
                }
                let program = command.program.to_string_lossy().into_owned();
                let shadow = fs::read_to_string(self.root.join("etc/shadow"))?;
                let passwd = fs::read_to_string(self.root.join("etc/passwd"))?;
                self.worker_calls
                    .lock()
                    .unwrap()
                    .push((program, shadow, passwd));
                let mut running = self.worker_running.lock().unwrap();
                let status = if command.program == "/usr/bin/pkill" {
                    assert_eq!(
                        command.args,
                        [
                            "--signal",
                            "TERM",
                            "--uid",
                            &account_owner().uid.to_string()
                        ]
                    );
                    *running = false;
                    0
                } else if *running {
                    0
                } else {
                    *self.worker_probe_status.lock().unwrap()
                };
                return Ok(Output {
                    status: ExitStatus::from_raw(status << 8),
                    stdout: vec![],
                    stderr: vec![],
                });
            }
            let mut output = self.fake.run(command).await?;
            if command.program == "/usr/sbin/php-fpm8.4"
                && command.args == ["-t"]
                && !fs::read_dir(self.root.join(PHP_84_POOLS.trim_start_matches('/')))?.any(
                    |entry| {
                        entry
                            .unwrap()
                            .path()
                            .extension()
                            .is_some_and(|ext| ext == "conf")
                    },
                )
            {
                output.status = ExitStatus::from_raw(78 << 8);
            }
            self.services.applied(command, &output)?;
            if command.program == "/usr/bin/systemctl" && command.args[0] == "show" {
                let properties: &[u8] = match output.status.code() {
                    Some(0) => b"ActiveState=active\nJob=\n",
                    Some(2) => b"ActiveState=inactive\nJob=\n",
                    _ => b"ActiveState=deactivating\nJob=123\n",
                };
                output.status = ExitStatus::from_raw(0);
                output.stdout = properties.to_vec();
                output
                    .stdout
                    .extend_from_slice(b"Type=notify\nNotifyAccess=main\n");
                return Ok(output);
            }
            let passwd = self.root.join("etc/passwd");
            let shadow = self.root.join("etc/shadow");
            let group = self.root.join("etc/group");
            let base_group = format!("www-data:x:{}:\n", web_gid());
            match command.program.to_str().unwrap() {
                "/usr/sbin/useradd" if matches!(output.status.code(), Some(0..=4)) => {
                    assert_eq!(command.args[2], "--uid");
                    let uid = command.args[3].to_str().unwrap().parse::<u32>().unwrap();
                    let gid = command.args[5]
                        .to_str()
                        .unwrap()
                        .strip_prefix("GID_MIN=")
                        .unwrap()
                        .parse::<u32>()
                        .unwrap();
                    assert_eq!(command.args[7], format!("GID_MAX={gid}").as_str());
                    let user = command.args.last().unwrap().to_str().unwrap();
                    if matches!(output.status.code(), Some(0 | 1 | 3)) {
                        fs::write(
                            &passwd,
                            format!(
                                "{PASSWD}{user}:x:{uid}:{gid}:{ACCOUNT_COMMENT}:/home/{user}:{NOLOGIN}\n"
                            ),
                        )?;
                    }
                    if matches!(output.status.code(), Some(0 | 2)) {
                        fs::write(
                            shadow,
                            shadow_line("").replacen("alice:", &format!("{user}:"), 1),
                        )?;
                    }
                    if matches!(output.status.code(), Some(0 | 2 | 3 | 4)) {
                        fs::write(group, format!("{base_group}{user}:x:{gid}:\n"))?;
                    }
                }
                _ => {}
            }
            let hook = {
                let mut hook = self.after_command.lock().unwrap();
                if hook.is_some_and(|(program, _)| command.program == program) {
                    hook.take()
                } else {
                    None
                }
            };
            if let Some((_, hook)) = hook {
                hook(&self.root)?;
            }
            let interrupt = {
                let mut interrupt_after = self.interrupt_after.lock().unwrap();
                if interrupt_after.is_some_and(|(program, args)| {
                    command.program == program && command.args == args
                }) {
                    interrupt_after.take()
                } else {
                    None
                }
            };
            if let Some((program, _)) = interrupt {
                panic!("simulated interruption after {program}");
            }
            Ok(output)
        })
    }
}

fn shadow_line(expiry: &str) -> String {
    format!("alice:!:20000:0:99999:7::{expiry}:\n")
}

struct Fixture {
    root: tempfile::TempDir,
    ops: Operations,
    runner: Arc<ShadowRunner>,
}

impl Fixture {
    fn new(codes: impl IntoIterator<Item = i32>) -> Self {
        let root = tempfile::tempdir().unwrap();
        let file = |path| root.path().join(path);
        for path in [
            "home",
            "proc/self",
            "etc/nginx/lpanel/sites",
            "etc/php/8.3/fpm/pool.d",
            "var/lib/lpanel/backups",
        ] {
            fs::create_dir_all(file(path)).unwrap();
        }
        fs::set_permissions(
            file("var/lib/lpanel/backups"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::write(
            file("proc/self/mountinfo"),
            "1 0 8:1 / / rw - ext4 /dev/test rw\n",
        )
        .unwrap();
        let passwd = file("etc/passwd");
        fs::write(&passwd, PASSWD).unwrap();
        fs::write(
            file("etc/login.defs"),
            format!(
                "UID_MIN {}\nGID_MIN {}\n",
                account_owner().uid,
                account_owner().gid,
            ),
        )
        .unwrap();
        fs::write(file("etc/group"), format!("www-data:x:{}:\n", web_gid())).unwrap();
        fs::write(file("etc/shadow"), []).unwrap();
        fs::set_permissions(file("etc/shadow"), fs::Permissions::from_mode(0o640)).unwrap();
        let runner = Arc::new(ShadowRunner {
            root: root.path().to_owned(),
            services: crate::command::test_support::HostedServices::new(root.path()),
            interrupt_after: Mutex::new(None),
            after_command: Mutex::new(None),
            worker_probe_status: Mutex::new(1),
            worker_calls: Mutex::new(Vec::new()),
            worker_running: Mutex::new(false),
            mysql_ingress: Mutex::new(Vec::new()),
            fake: FakeRunner::new(codes.into_iter().map(|code| {
                Ok(Output {
                    status: ExitStatus::from_raw(code << 8),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            })),
        });
        let mut ops = Operations::new(
            FsRoot::new(root.path()).unwrap(),
            runner.clone(),
            RecoveryHealth::default(),
        );
        ops.database_session = Some(Arc::default());
        ops.account_quota = Some(|_, _, _, _| Ok(false));
        // Keep the synthetic Unix identities distinct, while using IDs the
        // runner can assign to real directories in the temporary filesystem.
        if !geteuid().is_root() {
            ops.account_home_ownership = Some((account_owner(), getegid().as_raw()));
        }
        Self { ops, root, runner }
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.path().join(path.trim_start_matches('/'))
    }

    fn site(&self) {
        fs::write(self.path(SITE), USER_CONFIG).unwrap();
        fs::set_permissions(self.path(SITE), fs::Permissions::from_mode(0o640)).unwrap();
        fs::write(self.path(OTHER), OTHER_CONFIG).unwrap();
    }

    fn start_pool(&self) -> Vec<u8> {
        fs::create_dir_all(self.path("/usr/sbin")).unwrap();
        fs::write(self.path("/usr/sbin/php-fpm8.3"), []).unwrap();
        let pool = crate::templates::render_php_pool("alice", "8.3")
            .unwrap()
            .contents
            .into_bytes();
        fs::write(self.path(POOL), &pool).unwrap();
        self.runner
            .services
            .applied(
                &Command::new("/usr/bin/systemctl", CONFIG_TIMEOUT)
                    .args(["restart", "php8.3-fpm.service"]),
                &Output {
                    status: ExitStatus::from_raw(0),
                    stdout: vec![],
                    stderr: vec![],
                },
            )
            .unwrap();
        pool
    }

    fn legacy_suspension(&self) -> Vec<u8> {
        self.site();
        fs::rename(self.path(SITE), self.path(DISABLED)).unwrap();
        let pool = self.start_pool();
        let record_path = self.path(RECORD);
        let mut record: Value = serde_json::from_slice(&fs::read(&record_path).unwrap()).unwrap();
        record["state"]["suspended"] = json!(true);
        record["state"]["pre_suspend_expiry"] = json!({"day": null});
        fs::write(record_path, serde_json::to_vec(&record).unwrap()).unwrap();
        fs::write(self.path("/etc/shadow"), shadow_line("1")).unwrap();
        pool
    }

    async fn call(&self, op: &str, params: Value) -> Value {
        let request =
            serde_json::to_vec(&json!({"id": "test", "op": op, "params": params})).unwrap();
        serde_json::to_value(
            dispatch_with_context(&request, Instant::now() + CONFIG_TIMEOUT, &self.ops).await,
        )
        .unwrap()
    }

    async fn create(&self) {
        assert_eq!(
            dispatch_with_quota(
                &self.ops,
                Action::Create,
                json!({"user": "alice"}).as_object().unwrap(),
                Instant::now() + CONFIG_TIMEOUT,
                |_, _, blocks, inodes| {
                    assert_eq!(blocks, 0);
                    assert_eq!(inodes, None);
                    Ok(true)
                }
            )
            .await
            .unwrap(),
            json!({"user": "alice", "home": "/home/alice", "disk_mb": null, "quota_enforced": false}),
        );
    }

    fn interrupt_after(&self, program: &'static str) {
        *self.runner.interrupt_after.lock().unwrap() = Some((program, &["-t"]));
    }

    fn after_database_write(
        &self,
        path: &'static str,
        hook: impl FnOnce(&Path) -> io::Result<()> + Send + 'static,
    ) {
        let root = self.root.path().to_owned();
        self.ops
            .fs
            .on_account_database_write(path, move || hook(&root));
    }

    fn interrupt_deletion_after(&self, path: &'static str) {
        self.after_database_write(path, |_| panic!("interrupted account database write"));
    }

    fn fail_deletion_after(&self, path: &'static str) {
        self.after_database_write(path, |_| {
            Err(io::Error::other("account database write failed"))
        });
    }

    fn expiry(&self) -> String {
        fs::read_to_string(self.path("/etc/shadow")).unwrap()
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.runner
            .fake
            .calls()
            .into_iter()
            .map(|command| {
                let mut args = command.args.into_iter();
                if command.program == "/usr/sbin/useradd" {
                    assert_eq!(args.next().unwrap(), "--prefix");
                    assert_eq!(
                        PathBuf::from(args.next().unwrap()),
                        self.ops.fs.shadow_prefix().unwrap().unwrap()
                    );
                }
                std::iter::once(command.program)
                    .chain(args)
                    .map(|part| part.into_string().unwrap())
                    .collect()
            })
            .collect()
    }
}

#[tokio::test]
async fn creates_nologin_account_with_expected_modes_and_quota_metadata() {
    let fixture = Fixture::new([0]);
    let user = json!({"user": "alice", "disk_mb": 128, "inode_limit": 7200});
    let fake_quota = |file: &File, uid, blocks, inodes| {
        assert_eq!(uid, account_owner().uid);
        assert_eq!(file.metadata()?.uid(), uid);
        assert_eq!(blocks, 128 * 1024);
        assert_eq!(inodes, Some(7200));
        Ok(false)
    };
    let result = dispatch_with_quota(
        &fixture.ops,
        Action::Create,
        user.as_object().unwrap(),
        Instant::now() + CONFIG_TIMEOUT,
        fake_quota,
    )
    .await
    .unwrap();
    assert_eq!(
        result,
        json!({"user": "alice", "home": "/home/alice", "disk_mb": 128, "quota_enforced": false})
    );
    let (home_owner, home_web_gid) = fixture
        .ops
        .account_home_ownership
        .unwrap_or((account_owner(), web_gid()));
    for (path, uid, gid, mode) in [
        ("/home/alice", home_owner.uid, home_owner.gid, 0o711),
        ("/home/alice/web", home_owner.uid, home_web_gid, 0o750),
        (RECORD, geteuid().as_raw(), getegid().as_raw(), 0o600),
    ] {
        let attrs = fs::metadata(fixture.path(path)).unwrap();
        assert_eq!(
            (attrs.uid(), attrs.gid(), attrs.mode() & 0o7777),
            (uid, gid, mode)
        );
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreviousAccount {
        disk_mb: Option<u32>,
        state: State,
        #[serde(default)]
        pending_owner: Option<Owner>,
        #[serde(default)]
        database_cleanup_lock: Option<String>,
        #[serde(default)]
        database_cleanup_progress: mariadb::CleanupProgress,
    }
    let previous: PreviousAccount =
        serde_json::from_slice(&fs::read(fixture.path(RECORD)).unwrap()).unwrap();
    assert_eq!(previous.disk_mb, Some(128));
    assert!(matches!(previous.state, State::Ready { .. }));
    assert!(previous.pending_owner.is_none());
    assert!(previous.database_cleanup_lock.is_none());
    assert!(previous.database_cleanup_progress.is_pending());
    assert_eq!(
        crate::account_quota::create_inode_limit(&fixture.ops.fs, "alice").unwrap(),
        Some(7200)
    );
    let record = read_account(&fixture.ops.fs, Path::new(RECORD))
        .unwrap()
        .unwrap();
    assert_eq!(record.disk_mb, Some(128));
    assert!(matches!(
        record.state,
        State::Ready {
            quota_enforced: false,
            ..
        }
    ));
    assert_eq!(fixture.call("account.create", user).await["result"], result);
    let uid = account_owner().uid.to_string();
    let gid = account_owner().gid;
    assert_eq!(
        fixture.calls(),
        [[
            "/usr/sbin/useradd",
            "--uid",
            &uid,
            "--key",
            &format!("GID_MIN={gid}"),
            "--key",
            &format!("GID_MAX={gid}"),
            "--key",
            "SUB_UID_COUNT=0",
            "--key",
            "SUB_GID_COUNT=0",
            "--no-create-home",
            "--user-group",
            "--home-dir",
            "/home/alice",
            "--shell",
            NOLOGIN,
            "--comment",
            ACCOUNT_COMMENT,
            "--",
            "alice",
        ]]
    );
}

#[tokio::test]
async fn rejects_unmanaged_users_unknown_parameters_and_existing_home_symlinks() {
    let fixture = Fixture::new([]);
    for (op, params, code) in [
        ("account.create", json!({"user": "../alice"}), "validation"),
        ("account.create", json!({"user": "daemon"}), "validation"),
        (
            "account.create",
            json!({"user": "alice", "disk_mb": 0}),
            "validation",
        ),
        (
            "account.create",
            json!({"user": "alice", "disk_mb": 4294967296u64}),
            "validation",
        ),
        (
            "account.suspend",
            json!({"user": "alice", "force": true}),
            "validation",
        ),
        (
            "account.delete",
            json!({"user": "alice", "force": "true"}),
            "validation",
        ),
        (
            "account.delete",
            json!({"user": "mallory", "force": true}),
            "not_found",
        ),
        ("account.create", json!({"user": "mallory"}), "conflict"),
    ] {
        assert_eq!(fixture.call(op, params).await["error"]["code"], code);
    }
    symlink(fixture.path("/etc"), fixture.path("/home/alice")).unwrap();
    assert_eq!(
        fixture
            .call("account.create", json!({"user": "alice"}))
            .await["error"]["code"],
        "conflict"
    );
    assert!(fixture.calls().is_empty());
    assert!(!fixture.path(RECORD).exists());
}

#[tokio::test]
async fn create_retry_repairs_partial_passwd() {
    let fixture = Fixture::new([1, 0]);
    let user = json!({"user": "alice"});
    assert_eq!(
        fixture.call("account.create", user.clone()).await["error"]["code"],
        "command_failed"
    );
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_some());
    fixture.create().await;
    assert_eq!(fixture.calls()[1][0], "/usr/sbin/useradd");
    assert_eq!(fixture.calls().len(), 2);
    assert!(fixture.path("/home/alice/web").is_dir());
    identity::verify(&fixture.ops.fs, "alice", account_owner()).unwrap();
    fixture.create().await;
    assert_eq!(fixture.calls().len(), 2);
}

#[tokio::test]
async fn account_status_waits_for_suspension_blocked_on_a_database_operation() {
    let fixture = Fixture::new([0; 30]);
    fixture.create().await;
    let database = fixture
        .ops
        .lock_account_database("alice", Instant::now() + CONFIG_TIMEOUT)
        .await
        .unwrap();
    let user = json!({"user": "alice"});
    let suspend = fixture.call("account.suspend", user.clone());
    tokio::pin!(suspend);
    tokio::select! {
        biased;
        result = &mut suspend => panic!("suspension finished while the database lock was held: {result}"),
        _ = tokio::task::yield_now() => {}
    }
    let status = fixture.call("account.status", user);
    tokio::pin!(status);
    tokio::select! {
        biased;
        result = &mut status => panic!("status returned during the suspension: {result}"),
        _ = tokio::task::yield_now() => {}
    }
    drop(database);
    let (suspended, read) = tokio::join!(suspend, status);
    assert_eq!(suspended["result"]["suspended"], true, "{suspended}");
    assert_eq!(read["result"]["suspended"], true, "{read}");
}

#[tokio::test]
async fn suspends_and_restores_only_owned_sites_and_refuses_nonforced_delete() {
    let fixture = Fixture::new([0; 30]);
    fixture.create().await;
    fixture.site();
    let pool = fixture.start_pool();
    let legacy = fixture.path("/etc/nginx/lpanel/sites/legacy.com.conf");
    let legacy_config =
        b"# lpanel-account: alice\nserver { server_name legacy.com www.legacy.com; }\n";
    fs::write(&legacy, legacy_config).unwrap();
    let unmanaged = fixture.path("/etc/nginx/lpanel/sites/admin.com.conf");
    let unmanaged_config = b"# Admin comment: \xff\nserver { server_name admin.com; }\n";
    fs::write(&unmanaged, unmanaged_config).unwrap();
    let user = json!({"user": "alice"});

    assert_eq!(
        fixture.call("account.status", user.clone()).await["result"]["suspended"],
        false
    );
    assert_eq!(
        fixture.call("account.suspend", user.clone()).await["result"]["suspended"],
        true
    );
    assert_eq!(
        fixture.call("account.status", user.clone()).await["result"]["suspended"],
        true
    );
    assert_eq!(
        fixture.calls()[6],
        ["/usr/bin/systemctl", "restart", "nginx.service"]
    );
    assert_suspended_vhost(&fixture.path(SITE), "example.com");
    assert_suspended_vhost(&legacy, "legacy.com www.legacy.com");
    assert_eq!(fs::read(fixture.path(DISABLED)).unwrap(), USER_CONFIG);
    assert_eq!(
        fs::read(legacy.with_extension("off")).unwrap(),
        legacy_config
    );
    assert_eq!(fs::read(fixture.path(SAVED_POOL)).unwrap(), pool);
    assert!(!fixture.path(POOL).exists());
    assert!(!fixture.path(POOL_SOCKET).exists());
    assert_eq!(fs::read(fixture.path(OTHER)).unwrap(), OTHER_CONFIG);
    assert_eq!(fs::read(&unmanaged).unwrap(), unmanaged_config);
    let calls = fixture.calls();
    assert_eq!(
        fixture.call("account.suspend", user.clone()).await["result"]["suspended"],
        true
    );
    assert_eq!(fixture.calls(), calls);
    assert_eq!(fixture.expiry(), shadow_line("1"));
    assert_eq!(
        fixture.call("account.delete", user.clone()).await["error"]["code"],
        "account_delete_refused"
    );
    assert_eq!(fixture.calls(), calls);
    assert_eq!(
        fixture.call("account.unsuspend", user.clone()).await["result"]["suspended"],
        false
    );
    assert!(!fixture.path(DISABLED).exists());
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert_eq!(fs::read(&legacy).unwrap(), legacy_config);
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    assert!(fixture.path(POOL_SOCKET).exists());
    assert!(!fixture.path(SAVED_POOL).exists());
    assert_eq!(
        fs::metadata(fixture.path(SITE)).unwrap().mode() & 0o7777,
        0o640
    );
    assert_eq!(fs::read(fixture.path(OTHER)).unwrap(), OTHER_CONFIG);
    assert_eq!(fs::read(&unmanaged).unwrap(), unmanaged_config);
    assert_eq!(fixture.expiry(), shadow_line(""));
    let calls = fixture.calls();
    assert_eq!(
        fixture.call("account.unsuspend", user).await["result"]["suspended"],
        false
    );
    assert_eq!(fixture.calls(), calls);
}

#[tokio::test]
async fn startup_converts_legacy_suspension_after_activation_releases_the_lock() {
    let fixture = Fixture::new([0; 20]);
    fixture.create().await;
    let pool = fixture.legacy_suspension();
    let record = fs::read(fixture.path(RECORD)).unwrap();
    let activation = fixture.ops.fs.lock_configuration().unwrap();
    let fs = fixture.ops.fs.clone();
    let runner = fixture.runner.clone();
    let mut startup =
        tokio::spawn(async move { RecoveryHealth::recover_at_startup(&fs, runner.as_ref()).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(30), &mut startup)
            .await
            .is_err()
    );
    assert!(!fixture.path(SITE).exists());
    assert!(fixture.path(POOL_SOCKET).exists());
    drop(activation);

    assert!(!startup.await.unwrap().is_degraded().await);
    assert_suspended_vhost(&fixture.path(SITE), "example.com");
    assert_eq!(fs::read(fixture.path(DISABLED)).unwrap(), USER_CONFIG);
    assert_eq!(fs::read(fixture.path(SAVED_POOL)).unwrap(), pool);
    assert!(!fixture.path(POOL).exists());
    assert!(!fixture.path(POOL_SOCKET).exists());
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    assert_eq!(fixture.expiry(), shadow_line("1"));
    assert!(fixture.ops.fs.journals().unwrap().is_empty());

    let calls = fixture.calls();
    assert!(
        !RecoveryHealth::recover_at_startup(&fixture.ops.fs, fixture.runner.as_ref())
            .await
            .is_degraded()
            .await
    );
    assert_eq!(fixture.calls(), calls);
}

#[tokio::test]
async fn author_start_handoff_defers_suspension_recovery_until_the_render_releases_its_lock() {
    use nix::fcntl::{Flock, FlockArg};
    use tokio::time::{sleep, timeout};

    let mut fixture = Fixture::new([0; 20]);
    fixture.create().await;
    fixture.legacy_suspension();
    let configuration = fixture.ops.fs.lock_configuration().unwrap();
    let journal = fixture.path("/var/lib/lpanel-agent/transactions/system-nginx.restart");
    fs::create_dir(&journal).unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o700)).unwrap();
    let marker = journal.join("author-agent-start");
    fs::write(&marker, b"").unwrap();
    let fs = fixture.ops.fs.clone();
    let runner = fixture.runner.clone();
    let mut startup =
        tokio::spawn(async move { RecoveryHealth::recover_at_startup(&fs, runner.as_ref()).await });
    assert!(
        timeout(Duration::from_millis(30), &mut startup)
            .await
            .is_err()
    );

    let handoff = Flock::lock(fs::File::open(&marker).unwrap(), FlockArg::LockExclusive).unwrap();
    fixture.ops.recovery = timeout(Duration::from_secs(3), startup)
        .await
        .unwrap()
        .unwrap();
    assert!(!fixture.ops.recovery.is_degraded().await);
    let ping = fixture.call("system.ping", json!({})).await;
    assert_eq!(ping["result"]["pong"], true);
    let write = fixture
        .call("account.unsuspend", json!({"user": "alice"}))
        .await;
    assert_eq!(write["ok"], false, "{write}");
    assert!(!fixture.path(SITE).exists());
    assert!(fixture.path(POOL_SOCKET).exists());

    drop(handoff);
    fs::remove_dir_all(journal).unwrap();
    drop(configuration);
    let recovery = fixture.ops.recovery.clone();
    let fs = fixture.ops.fs.clone();
    let runner = fixture.runner.clone();
    let retry = tokio::spawn(async move { recovery.retry_services(&fs, runner.as_ref()).await });
    timeout(Duration::from_secs(5), async {
        while !fixture.path(SAVED_POOL).exists() || fixture.path(POOL_SOCKET).exists() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_suspended_vhost(&fixture.path(SITE), "example.com");
    retry.abort();
}

#[tokio::test]
async fn failed_startup_conversion_rolls_back_and_other_accounts_can_write() {
    // Account creation, nginx baseline, failed candidate validation, then successful rollback.
    let mut fixture = Fixture::new([0, 0, 1].into_iter().chain([0; 20]));
    fixture.create().await;
    let pool = fixture.legacy_suspension();

    let bob = "alice2";
    let owner = account_owner();
    let passwd = fixture.path("/etc/passwd");
    let mut contents = fs::read_to_string(&passwd).unwrap();
    contents.push_str(&format!(
        "{bob}:x:{}:{}:{ACCOUNT_COMMENT}:/home/{bob}:{NOLOGIN}\n",
        owner.uid + 1,
        owner.gid + 1
    ));
    fs::write(passwd, contents).unwrap();
    fs::write(
        fixture.path("/etc/shadow"),
        format!(
            "{}{}",
            shadow_line("1"),
            shadow_line("").replace("alice:", "alice2:")
        ),
    )
    .unwrap();
    let bob_record = json!({"disk_mb":null,"state":{
        "phase":"ready","owner":{"uid":owner.uid + 1,"gid":owner.gid + 1},
        "suspended":false,"quota_enforced":false
    }});
    let bob_record_path = fixture.path("/var/lib/lpanel-agent/accounts/alice2.json");
    fs::write(&bob_record_path, serde_json::to_vec(&bob_record).unwrap()).unwrap();
    fs::set_permissions(&bob_record_path, fs::Permissions::from_mode(0o600)).unwrap();

    fixture.ops.recovery =
        RecoveryHealth::recover_at_startup(&fixture.ops.fs, fixture.runner.as_ref()).await;
    assert!(fixture.ops.recovery.is_degraded().await);
    assert!(!fixture.path(SITE).exists());
    assert!(!fixture.path(SAVED_POOL).exists());
    assert_eq!(fs::read(fixture.path(DISABLED)).unwrap(), USER_CONFIG);
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    assert!(fixture.path(POOL_SOCKET).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());

    let reply = fixture.call("account.suspend", json!({"user": bob})).await;
    assert_eq!(reply["result"]["suspended"], true, "{reply}");
    assert_suspended_vhost(&fixture.path(OTHER), "other.com");
    let info = fixture.call("system.info", json!({})).await;
    let health = &info["result"]["health"];
    assert_eq!(health["status"], "degraded", "{info}");
    let errors = health["recovery_errors"].as_array().unwrap();
    assert!(
        errors
            .iter()
            .any(|error| error["service"] == "suspension conversion: alice"
                && error["message"].as_str().unwrap().contains("config test")),
        "{info}"
    );
}

fn assert_suspended_vhost(path: &Path, names: &str) {
    let page = fs::read_to_string(path).unwrap();
    assert!(page.contains(&format!("server_name {names};")));
    assert!(page.contains("return 503 \"This site is suspended.\\n\";"));
    assert!(!page.contains("fastcgi_pass"));
}

#[tokio::test]
async fn failed_nginx_apply_restores_all_normal_vhosts_pool_and_account() {
    let fixture = Fixture::new([0; 6].into_iter().chain([1]).chain([0; 10]));
    fixture.create().await;
    fixture.site();
    let pool = fixture.start_pool();
    let second = fixture.path("/etc/nginx/lpanel/sites/example.org.conf");
    let second_config =
        b"# managed-by: lpanel\n# lpanel-account: alice\nserver { server_name example.org; }\n";
    fs::write(&second, second_config).unwrap();
    let record = fs::read(fixture.path(RECORD)).unwrap();

    let user = "`alice_app`@'198.51.100.8'";
    let database = fixture.ops.database_session.as_ref().unwrap();
    {
        let mut session = database.lock().await;
        *session = mariadb::tests::FakeSession::provisioned();
        session.remote_auth = Some(("*0123456789ABCDEF0123456789ABCDEF01234567", "6"));
        session.remote_logins.insert(user.to_owned(), false);
    }
    let remote = json!({
        "enabled": true,
        "bind": "203.0.113.8",
        "grants": [{"name": "alice_store", "db_user": "alice_app", "source": "198.51.100.8"}],
        "partitioned": ["alice_app"]
    });
    let remote_dir = Path::new("/var/lib/lpanel-agent/remote-mysql");
    fixture
        .ops
        .fs
        .durable_private_directory(remote_dir)
        .unwrap();
    fs::create_dir_all(fixture.path("/etc/mysql")).unwrap();
    let registry = remote_dir.join("state.json");
    fixture
        .ops
        .fs
        .write_atomic(
            &registry,
            &serde_json::to_vec(&remote).unwrap(),
            0o600,
            agent_owner(),
        )
        .unwrap();

    let reply = fixture
        .call("account.suspend", json!({"user": "alice"}))
        .await;

    assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    assert_eq!(fixture.expiry(), shadow_line(""));
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert_eq!(fs::read(&second).unwrap(), second_config);
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    assert!(fixture.path(POOL_SOCKET).exists());
    assert!(!fixture.path(DISABLED).exists());
    assert!(!second.with_extension("off").exists());
    assert!(!fixture.path(SAVED_POOL).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    let session = database.lock().await;
    assert!(
        session
            .statements
            .contains(&format!("ALTER USER IF EXISTS {user} ACCOUNT LOCK"))
    );
    assert_eq!(session.remote_logins.get(user), Some(&false));
    assert!(
        session
            .statements
            .contains(&format!("ALTER USER {user} ACCOUNT UNLOCK"))
    );
    assert_eq!(
        fs::read(fixture.path(registry.to_str().unwrap())).unwrap(),
        serde_json::to_vec(&remote).unwrap()
    );
    assert!(
        !fixture
            .path("/var/lib/lpanel-agent/remote-mysql/pending.json")
            .exists()
    );
}

#[tokio::test]
async fn failed_unsuspend_stops_the_restored_pool_and_keeps_the_suspended_page() {
    let fixture = Fixture::new([0; 19].into_iter().chain([1]).chain([0; 15]));
    fixture.create().await;
    fixture.site();
    let pool = fixture.start_pool();
    let user = json!({"user": "alice"});
    assert_eq!(
        fixture.call("account.suspend", user.clone()).await["result"]["suspended"],
        true
    );
    let record = fs::read(fixture.path(RECORD)).unwrap();

    let reply = fixture.call("account.unsuspend", user).await;

    assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    assert_eq!(fixture.expiry(), shadow_line("1"));
    assert_suspended_vhost(&fixture.path(SITE), "example.com");
    assert_eq!(fs::read(fixture.path(DISABLED)).unwrap(), USER_CONFIG);
    assert_eq!(fs::read(fixture.path(SAVED_POOL)).unwrap(), pool);
    assert!(!fixture.path(POOL).exists());
    assert!(!fixture.path(POOL_SOCKET).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn unsuspend_starts_inactive_php_before_applying_nginx() {
    for legacy in [false, true] {
        assert_unsuspend_starts_inactive_php(legacy).await;
    }
}

async fn assert_unsuspend_starts_inactive_php(legacy: bool) {
    let fixture = Fixture::new([0; 11].into_iter().chain([
        3, 0, // PHP-FPM is inactive and nginx is active before unsuspend.
        0, 0, // Validators.
        2, 0, 0, // PHP-FPM is inactive, starts, and becomes ready.
        0, 0, 0, // nginx restart.
    ]));
    fixture.create().await;
    fixture.site();
    let pool = fixture.start_pool();
    let user = json!({"user": "alice"});
    assert_eq!(
        fixture.call("account.suspend", user.clone()).await["ok"],
        true
    );
    if legacy {
        fs::remove_file(fixture.path(SITE)).unwrap();
        fs::rename(fixture.path(SAVED_POOL), fixture.path(POOL)).unwrap();
    }

    let reply = fixture.call("account.unsuspend", user).await;

    assert_eq!(reply["result"]["suspended"], false, "{reply}");
    let calls = fixture.calls();
    assert_eq!(
        calls[16],
        ["/usr/bin/systemctl", "start", "--", "php8.3-fpm.service"]
    );
    assert_eq!(
        calls[19],
        ["/usr/bin/systemctl", "restart", "nginx.service"]
    );
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    assert!(fixture.path(POOL_SOCKET).exists());
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert!(!fixture.path(SAVED_POOL).exists());
    assert!(!fixture.path(DISABLED).exists());
    assert_eq!(fixture.expiry(), shadow_line(""));
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn unsuspend_rolls_back_if_php_start_or_nginx_restart_fails() {
    for (php_start, remaining) in [
        (1, vec![2]), // Confirm PHP-FPM is still inactive.
        (
            0,
            vec![
                0, 0, 1, // PHP-FPM becomes ready, then nginx restart fails.
                0, 0, 2, // PHP-FPM is active, so stop it and verify it is inactive.
                0, // Validate restored nginx config.
                0, 0, 0, // Restart nginx with the suspension page.
            ],
        ),
    ] {
        let fixture = Fixture::new(
            [0; 11]
                .into_iter()
                .chain([3, 0, 0, 0, 2, php_start])
                .chain(remaining),
        );
        fixture.create().await;
        fixture.site();
        let pool = fixture.start_pool();
        let user = json!({"user": "alice"});
        assert_eq!(
            fixture.call("account.suspend", user.clone()).await["ok"],
            true
        );
        let record = fs::read(fixture.path(RECORD)).unwrap();

        let reply = fixture.call("account.unsuspend", user).await;

        assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
        assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
        assert_eq!(fixture.expiry(), shadow_line("1"));
        assert_suspended_vhost(&fixture.path(SITE), "example.com");
        assert_eq!(fs::read(fixture.path(DISABLED)).unwrap(), USER_CONFIG);
        assert_eq!(fs::read(fixture.path(SAVED_POOL)).unwrap(), pool);
        assert!(!fixture.path(POOL).exists());
        assert!(!fixture.path(POOL_SOCKET).exists());
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
        let calls = fixture.calls();
        assert_eq!(
            calls[16],
            ["/usr/bin/systemctl", "start", "--", "php8.3-fpm.service"]
        );
        assert_eq!(
            calls[11..]
                .iter()
                .any(|call| call == &["/usr/bin/systemctl", "stop", "php8.3-fpm.service"]),
            php_start == 0
        );
    }
}

#[tokio::test]
async fn unsuspend_rollback_stops_php_when_the_restored_version_has_no_live_pools() {
    for (interrupted, nginx_validation) in [(false, 0), (false, 1), (true, 0)] {
        let nginx_restart = i32::from(!interrupted);
        let fixture = Fixture::new(
            [0; 11]
                .into_iter()
                .chain([
                    3,
                    0, // PHP-FPM 8.4 is inactive and nginx is active.
                    0,
                    0, // Candidate validators.
                    2,
                    0,
                    0, // Start PHP-FPM and confirm readiness.
                    0,
                    nginx_restart, // nginx apply fails or is interrupted.
                    0,
                    0,
                    2, // Stop the running PHP-FPM unit and confirm it stopped.
                    nginx_validation,
                    0,
                    0,
                    0, // Reapply the suspended nginx configuration.
                ])
                .chain([0; 8]),
        );
        fixture.create().await;
        fixture.site();
        fixture.start_pool();
        let user = json!({"user": "alice"});
        assert_eq!(
            fixture.call("account.suspend", user.clone()).await["result"]["suspended"],
            true
        );
        let suspended_generation = crate::config_txn::nginx_generation(&fixture.ops.fs).unwrap();
        let record = fs::read(fixture.path(RECORD)).unwrap();

        // Seed a saved pool on an otherwise empty PHP installation, as after
        // a suspended account switches versions.
        let pool_dir = fixture.path(PHP_84_POOLS);
        fs::create_dir_all(&pool_dir).unwrap();
        fs::write(fixture.path("/usr/sbin/php-fpm8.4"), []).unwrap();
        fs::remove_file(fixture.path(SAVED_POOL)).unwrap();
        let saved = pool_dir.join("lp-alice.off");
        let pool = crate::templates::render_php_pool("alice", "8.4")
            .unwrap()
            .contents;
        fs::write(&saved, &pool).unwrap();

        if interrupted {
            *fixture.runner.interrupt_after.lock().unwrap() =
                Some(("/usr/bin/systemctl", &["restart", "nginx.service"]));
        }
        let reply = fixture.call("account.unsuspend", user).await;
        let report = if interrupted {
            assert_eq!(reply["error"]["code"], "internal", "{reply}");
            assert_eq!(
                fixture.runner.services.php_version().as_deref(),
                Some("8.4")
            );
            assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
            crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await
        } else {
            let expected = if nginx_validation == 0 {
                "command_failed"
            } else {
                "internal"
            };
            assert_eq!(reply["error"]["code"], expected, "{reply}");
            fixture.ops.recovery.report().await
        };

        assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
        assert_eq!(fixture.expiry(), shadow_line("1"));
        assert_suspended_vhost(&fixture.path(SITE), "example.com");
        assert_eq!(fs::read(fixture.path(DISABLED)).unwrap(), USER_CONFIG);
        assert_eq!(fs::read_to_string(&saved).unwrap(), pool);
        assert_eq!(fs::read_dir(pool_dir).unwrap().count(), 1);
        assert!(!fixture.path(POOL_SOCKET).exists());
        assert!(fixture.runner.services.php_version().is_none());

        let calls = fixture.calls();
        let rollback = &calls[20..];
        assert_eq!(
            rollback[1],
            ["/usr/bin/systemctl", "stop", "php8.4-fpm.service"]
        );
        assert_eq!(rollback[3], ["/usr/sbin/nginx", "-t"]);
        assert_eq!(
            rollback
                .iter()
                .any(|call| call == &["/usr/bin/systemctl", "restart", "nginx.service"]),
            nginx_validation == 0
        );
        assert_eq!(report.service_errors.is_empty(), nginx_validation == 0);
        assert_eq!(
            fixture.ops.fs.journals().unwrap().is_empty(),
            nginx_validation == 0
        );
        if nginx_validation == 0 {
            assert_eq!(
                fixture.runner.services.served_generations().last(),
                Some(&suspended_generation)
            );
        }
    }
}

#[tokio::test]
async fn suspend_saves_a_pool_without_its_binary_only_after_the_socket_is_inactive() {
    let fixture = Fixture::new([0; 6]);
    fixture.create().await;
    fixture.site();
    let pool = fixture.start_pool();
    fs::remove_file(fixture.path("/usr/sbin/php-fpm8.3")).unwrap();
    let user = json!({"user": "alice"});
    let record = fs::read(fixture.path(RECORD)).unwrap();
    let calls = fixture.calls();

    let reply = fixture.call("account.suspend", user.clone()).await;

    assert_eq!(
        reply["error"]["message"], "PHP 8.3 is uninstalled but still running",
        "{reply}"
    );
    assert_eq!(fixture.calls(), calls);
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    assert!(!fixture.path(DISABLED).exists());
    assert!(!fixture.path(SAVED_POOL).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());

    fs::remove_file(fixture.path(POOL_SOCKET)).unwrap();
    let reply = fixture.call("account.suspend", user.clone()).await;

    assert_eq!(reply["result"]["suspended"], true, "{reply}");
    assert_suspended_vhost(&fixture.path(SITE), "example.com");
    assert_eq!(fs::read(fixture.path(DISABLED)).unwrap(), USER_CONFIG);
    assert_eq!(fs::read(fixture.path(SAVED_POOL)).unwrap(), pool);
    assert!(!fixture.path(POOL).exists());
    assert_eq!(fixture.expiry(), shadow_line("1"));
    assert!(fixture.calls()[calls.len()..].iter().all(|call| {
        call[0] != "/usr/sbin/php-fpm8.3" && !call.iter().any(|arg| arg == "php8.3-fpm.service")
    }));
    let reply = fixture.call("account.unsuspend", user).await;
    assert_eq!(reply["error"]["code"], "conflict", "{reply}");
    assert_eq!(fixture.expiry(), shadow_line("1"));
    assert_suspended_vhost(&fixture.path(SITE), "example.com");
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn bad_config_restores_the_vhost_record_and_account_expiry() {
    let fixture = Fixture::new([0, 0, 1, 0, 0, 0, 0]);
    fixture.create().await;
    fixture.site();
    let original_record = fs::read(fixture.path(RECORD)).unwrap();
    let previous_expiry = shadow_line("19000");
    fs::write(fixture.path("/etc/shadow"), &previous_expiry).unwrap();
    let reply = fixture
        .call("account.suspend", json!({"user": "alice"}))
        .await;

    assert_eq!(reply["error"]["code"], "config_test_failed", "{reply}");
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert!(!fixture.path(DISABLED).exists());
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), original_record);
    let calls = fixture.calls();
    assert_eq!(calls[2], ["/usr/sbin/nginx", "-t"]);
    assert_eq!(calls[3], ["/usr/sbin/nginx", "-t"]);
    assert_eq!(calls.len(), 4);
    assert_eq!(fixture.expiry(), previous_expiry);
}

#[tokio::test]
async fn suspension_and_deletion_lock_login_before_signalling_account_workers() {
    for op in ["account.suspend", "account.delete"] {
        let fixture = Fixture::new([0]);
        fixture.create().await;
        *fixture.runner.worker_running.lock().unwrap() = true;

        let reply = fixture.call(op, json!({"user": "alice"})).await;
        assert_eq!(reply["ok"], true, "{reply}");
        let calls = fixture.runner.worker_calls.lock().unwrap();
        let (program, shadow, passwd) = calls
            .iter()
            .find(|call| call.0 == "/usr/bin/pkill")
            .unwrap();
        assert_eq!(program, "/usr/bin/pkill");
        assert_eq!(*shadow, shadow_line("1"));
        assert!(passwd.lines().any(|line| line.starts_with("alice:")));
        let (program, shadow, passwd) = calls.last().unwrap();
        assert_eq!(program, "/usr/bin/pgrep");
        if op == "account.delete" {
            assert!(shadow.is_empty());
            assert!(!passwd.lines().any(|line| line.starts_with("alice:")));
        } else {
            assert_eq!(*shadow, shadow_line("1"));
            assert!(passwd.lines().any(|line| line.starts_with("alice:")));
        }
    }
}

#[tokio::test]
async fn suspension_requires_a_settled_active_nginx_after_restart() {
    for unconfirmed in [1, 2] {
        let fixture = Fixture::new([0, 0, 0, 0, 0, unconfirmed, 0, 0, 0, 0]);
        fixture.create().await;
        fixture.site();
        let record = fs::read(fixture.path(RECORD)).unwrap();

        let reply = fixture
            .call("account.suspend", json!({"user": "alice"}))
            .await;

        assert_eq!(
            reply["error"]["message"], "service nginx.service has no confirmed restart completion",
            "{reply}"
        );
        let calls = fixture.calls();
        assert_eq!(calls[4], ["/usr/bin/systemctl", "restart", "nginx.service"]);
        assert_eq!(calls[5][1], "show");
        assert_eq!(calls[7][1], "show");
        assert_eq!(calls[8], ["/usr/bin/systemctl", "restart", "nginx.service"]);
        assert_eq!(calls[9][1], "show");
        assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
        assert!(!fixture.path(DISABLED).exists());
        assert_eq!(fixture.expiry(), shadow_line(""));
        assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn rollback_waits_for_an_outstanding_nginx_restart_and_reapplies_in_the_same_call() {
    let fixture = Fixture::new([0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0]);
    fixture.create().await;
    fixture.site();
    let reply = fixture
        .call("account.suspend", json!({"user": "alice"}))
        .await;

    assert!(reply["error"].is_object(), "{reply}");
    assert_eq!(fixture.calls().len(), 11);
    assert_eq!(fixture.calls()[7][1], "show");
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert_eq!(fixture.expiry(), shadow_line(""));
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert_eq!(fixture.calls()[8][1], "show");
    assert_eq!(
        fixture.calls()[9],
        ["/usr/bin/systemctl", "restart", "nginx.service"]
    );
    assert_eq!(fixture.calls()[10][1], "show");
}

#[tokio::test]
async fn suspension_keeps_nginx_off_if_it_was_inactive() {
    let fixture = Fixture::new([0, 3, 0, 2]);
    fixture.create().await;
    fixture.site();
    let reply = fixture
        .call("account.suspend", json!({"user": "alice"}))
        .await;

    assert_eq!(reply["result"]["suspended"], true, "{reply}");
    let calls = fixture.calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[3][1], "show");
    assert!(fixture.path(DISABLED).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn expiry_changes_only_on_state_transitions_and_restores_host_policy() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    let user = json!({"user": "alice"});
    fs::write(fixture.path("/etc/shadow"), shadow_line("19000")).unwrap();

    assert_eq!(
        fixture.call("account.unsuspend", user.clone()).await["result"]["suspended"],
        false
    );
    assert_eq!(fixture.expiry(), shadow_line("19000"));
    assert_eq!(fixture.calls().len(), 1);
    for _ in 0..2 {
        assert_eq!(
            fixture.call("account.suspend", user.clone()).await["result"]["suspended"],
            true
        );
        assert_eq!(fixture.expiry(), shadow_line("1"));
    }
    assert_eq!(fixture.calls().len(), 1);
    let record = fs::read(fixture.path(RECORD)).unwrap();
    fs::write(fixture.path("/etc/shadow"), shadow_line("18000")).unwrap();
    assert_eq!(
        fixture.call("account.unsuspend", user.clone()).await["error"]["code"],
        "conflict"
    );
    assert_eq!(fixture.expiry(), shadow_line("18000"));
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    fs::write(fixture.path("/etc/shadow"), shadow_line("1")).unwrap();
    for _ in 0..2 {
        assert_eq!(
            fixture.call("account.unsuspend", user.clone()).await["result"]["suspended"],
            false
        );
        assert_eq!(fixture.expiry(), shadow_line("19000"));
    }
    assert_eq!(fixture.calls().len(), 1);
}

#[tokio::test]
async fn suspension_drains_only_its_ssh_connections_and_requires_them_to_stop() {
    let fixture = Fixture::new([0, 0, 0]);
    fixture.create().await;
    let alice = "lpanel-ssh@0-127.0.0.1:2222-127.0.0.1:40001.service";
    let bob = "lpanel-ssh@1-127.0.0.1:2222-127.0.0.1:40002.service";
    for (unit, owner) in [(alice, "alice"), (bob, "bob")] {
        let marker = fixture
            .path("/run/lpanel-ssh-sessions")
            .join(unit)
            .join("account");
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&marker, owner).unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cgroup = fixture.path("/sys/fs/cgroup/lpanel.slice/lpanel-ssh.slice");
    let events = |unit| cgroup.join(unit).join("cgroup.events");
    for unit in [alice, bob] {
        fs::create_dir_all(events(unit).parent().unwrap()).unwrap();
        fs::write(events(unit), "populated 1\nfrozen 0\n").unwrap();
    }
    let before = fs::read(fixture.path(RECORD)).unwrap();
    let user = json!({"user": "alice"});
    let reply = fixture.call("account.suspend", user.clone()).await;
    assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), before);

    fs::write(events(alice), "populated 0\nfrozen 0\n").unwrap();
    let reply = fixture.call("account.suspend", user).await;
    assert_eq!(reply["result"]["suspended"], true, "{reply}");
    assert_eq!(
        fs::read_to_string(events(bob)).unwrap(),
        "populated 1\nfrozen 0\n"
    );
    let calls = fixture.calls();
    assert_eq!(calls.len(), 3);
    for call in &calls[1..] {
        assert_eq!(call, &["/usr/bin/systemctl", "stop", "--", alice]);
    }
}

#[tokio::test]
async fn repeated_suspend_reasserts_login_lock_and_preserves_saved_expiry() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    let user = json!({"user": "alice"});
    fs::write(fixture.path("/etc/shadow"), shadow_line("19000")).unwrap();
    assert_eq!(
        fixture.call("account.suspend", user.clone()).await["result"]["suspended"],
        true
    );
    let record = fs::read(fixture.path(RECORD)).unwrap();
    fs::write(fixture.path("/etc/shadow"), shadow_line("")).unwrap();

    assert_eq!(
        fixture.call("account.suspend", user.clone()).await["result"]["suspended"],
        true
    );
    assert_eq!(fixture.expiry(), shadow_line("1"));
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    assert_eq!(
        fixture.call("account.unsuspend", user).await["result"]["suspended"],
        false
    );
    assert_eq!(fixture.expiry(), shadow_line("19000"));
}

#[tokio::test]
async fn legacy_suspension_without_saved_expiry_cannot_enable_login() {
    let fixture = Fixture::new([0, 0]);
    fixture.create().await;
    fixture.site();
    fs::rename(fixture.path(SITE), fixture.path(DISABLED)).unwrap();
    fs::write(fixture.path("/etc/shadow"), shadow_line("1")).unwrap();
    let mut record: Value =
        serde_json::from_slice(&fs::read(fixture.path(RECORD)).unwrap()).unwrap();
    record["state"]["suspended"] = json!(true);
    fs::write(fixture.path(RECORD), serde_json::to_vec(&record).unwrap()).unwrap();

    let reply = fixture
        .call("account.unsuspend", json!({"user": "alice"}))
        .await;
    assert_eq!(reply["error"]["code"], "conflict");
    assert_eq!(fixture.expiry(), shadow_line("1"));
    assert!(fixture.path(DISABLED).exists());
    assert!(!fixture.path(SITE).exists());
    assert_eq!(fixture.calls().len(), 1);
}

#[tokio::test]
async fn startup_recovers_interrupted_suspend_with_a_site() {
    let fixture = Fixture::new([0; 20]);
    fixture.create().await;
    fixture.site();
    let pool = fixture.start_pool();
    let record = fs::read(fixture.path(RECORD)).unwrap();
    fixture.interrupt_after("/usr/sbin/nginx");

    assert_eq!(
        fixture
            .call("account.suspend", json!({"user": "alice"}))
            .await["error"]["code"],
        "internal"
    );
    assert_eq!(fixture.expiry(), shadow_line("1"));
    assert!(fixture.path(DISABLED).exists());
    assert_suspended_vhost(&fixture.path(SITE), "example.com");
    assert_eq!(fs::read(fixture.path(SAVED_POOL)).unwrap(), pool);
    assert!(!fixture.path(POOL).exists());

    let recovery = crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
    assert!(recovery.service_errors.is_empty());
    assert_eq!(fixture.expiry(), shadow_line(""));
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    assert!(fixture.path(POOL_SOCKET).exists());
    assert!(!fixture.path(DISABLED).exists());
    assert!(!fixture.path(SAVED_POOL).exists());
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn suspend_does_not_overwrite_an_expiry_changed_during_config_staging() {
    let fixture = Fixture::new([0; 6]);
    fixture.create().await;
    fixture.site();
    *fixture.runner.after_command.lock().unwrap() = Some(("/usr/bin/systemctl", |root| {
        fs::write(root.join("etc/shadow"), shadow_line("19000"))
    }));

    let reply = fixture
        .call("account.suspend", json!({"user": "alice"}))
        .await;
    assert_eq!(reply["error"]["code"], "conflict", "{reply}");
    assert_eq!(fixture.expiry(), shadow_line("19000"));
    assert!(fixture.path(SITE).exists());
    assert!(!fixture.path(DISABLED).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn startup_does_not_undo_an_expiry_without_a_matching_write_receipt() {
    for progress in ["pending", "applying", "legacy", "prepared"] {
        let fixture = Fixture::new([0; 10]);
        fixture.create().await;
        fixture.site();
        fixture.interrupt_after("/usr/sbin/nginx");
        assert_eq!(
            fixture
                .call("account.suspend", json!({"user": "alice"}))
                .await["error"]["code"],
            "internal"
        );
        let path = fixture.ops.fs.journals().unwrap().pop().unwrap();
        let mut journal: Value =
            serde_json::from_slice(&fixture.ops.fs.read_journal(&path).unwrap()).unwrap();
        assert_eq!(journal["phase"], "applied");
        match progress {
            "legacy" => {
                journal["version"] = json!(4);
                journal.as_object_mut().unwrap().remove("expiry_write");
            }
            "prepared" => assert!(journal["expiry_write"]["prepared"].is_object()),
            _ => journal["expiry_write"] = json!(progress),
        }
        fixture
            .ops
            .fs
            .store_journal(&path, &serde_json::to_vec(&journal).unwrap())
            .unwrap();
        // The administrator chooses the exact same value as suspension.
        fixture
            .ops
            .fs
            .write_atomic(
                "/etc/shadow",
                shadow_line("1").as_bytes(),
                0o640,
                agent_owner(),
            )
            .unwrap();

        let recover = || crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone());
        let result = recover().await;
        assert_eq!(
            result.service_errors.is_empty(),
            progress == "pending",
            "{progress}: {result:?}"
        );
        assert_eq!(fixture.expiry(), shadow_line("1"), "{progress}");
        assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
        if progress != "pending" {
            assert_eq!(fixture.ops.fs.journals().unwrap(), [path]);
            fs::write(fixture.path("/etc/shadow"), shadow_line("")).unwrap();
            assert!(recover().await.service_errors.is_empty());
        }
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn interrupted_unsuspend_keeps_journal_until_expiry_recovers() {
    let fixture = Fixture::new([0; 7]);
    fixture.create().await;
    let user = json!({"user": "alice"});
    assert_eq!(
        fixture.call("account.suspend", user.clone()).await["result"]["suspended"],
        true
    );
    assert_eq!(fixture.expiry(), shadow_line("1"));
    let record = fs::read(fixture.path(RECORD)).unwrap();
    fixture.site();
    fs::rename(fixture.path(SITE), fixture.path(DISABLED)).unwrap();
    fixture.interrupt_after("/usr/sbin/nginx");

    assert_eq!(
        fixture.call("account.unsuspend", user).await["error"]["code"],
        "internal"
    );
    assert_eq!(fixture.expiry(), shadow_line(""));
    let path = fixture.ops.fs.journals().unwrap().pop().unwrap();
    let journal: Value =
        serde_json::from_slice(&fixture.ops.fs.read_journal(&path).unwrap()).unwrap();
    assert!(journal["expiry_write"]["prepared"].is_object());

    let recover = || crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone());
    let database_lock = fixture.path("/etc/shadow.lock");
    fs::write(&database_lock, format!("{}\0", std::process::id())).unwrap();
    assert!(!recover().await.service_errors.is_empty());
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);
    fs::remove_file(database_lock).unwrap();

    assert!(recover().await.service_errors.is_empty());
    assert_eq!(fixture.expiry(), shadow_line("1"));
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn unsuspend_never_publishes_shadow_before_its_receipt_is_durable() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    let user = json!({"user": "alice"});
    assert_eq!(
        fixture.call("account.suspend", user).await["result"]["suspended"],
        true
    );
    let transition = LoginExpiry::transition(
        &fixture.ops.fs,
        "alice",
        account_owner(),
        false,
        Some(SavedExpiry { day: None }),
    )
    .unwrap();
    let mut receipt = None;
    let result = transition.apply(
        &fixture.ops.fs,
        Instant::now() + CONFIG_TIMEOUT,
        |progress| {
            assert!(matches!(progress, ExpiryWrite::Prepared(_)));
            assert_eq!(fixture.expiry(), shadow_line("1"));
            receipt = Some(progress);
            Err(ConfigError::TimedOut)
        },
    );

    assert!(matches!(result, Err(ConfigError::TimedOut)));
    assert_eq!(fixture.expiry(), shadow_line("1"));
    transition.restore(&fixture.ops.fs, receipt).unwrap();
    assert_eq!(fixture.expiry(), shadow_line("1"));
}

#[tokio::test]
async fn account_create_refuses_to_reuse_a_legacy_database_namespace() {
    use crate::database::tests::FakeSession;

    let fixture = Fixture::new([0; 1]);
    let database = fixture.ops.database_session.as_ref().unwrap();
    *database.lock().await = FakeSession::provisioned();

    let user = json!({"user": "alice"});
    let reply = fixture.call("account.create", user.clone()).await;
    assert_eq!(reply["error"]["code"], "conflict", "{reply}");
    assert!(!fixture.path(RECORD).exists());
    assert!(!fixture.path(HOME).exists());
    assert!(fixture.calls().is_empty());
    assert_eq!(
        fixture.call("db.list", user.clone()).await["error"]["code"],
        "not_found"
    );
    assert_eq!(
        fixture
            .call(
                "db.set_password",
                json!({
                    "user": "alice",
                    "name": "alice_store",
                    "db_user": "alice_app",
                    "password": "another safe password"
                })
            )
            .await["error"]["code"],
        "not_found"
    );
    let mut session = database.lock().await;
    assert!(session.schema && session.login && session.statements.is_empty());
    *session = FakeSession::default();
    drop(session);

    assert_eq!(fixture.call("account.create", user).await["ok"], true);
}

#[tokio::test]
async fn account_create_requires_a_successful_database_namespace_check() {
    let mut fixture = Fixture::new([0; 1]);
    fixture.ops.database_session = None;

    let reply = fixture
        .call("account.create", json!({"user": "alice"}))
        .await;
    assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
    assert!(!fixture.path(RECORD).exists());
    assert!(!fixture.path(HOME).exists());
    assert!(fixture.calls().is_empty());
}

#[tokio::test]
async fn account_delete_retries_mariadb_cleanup_after_the_unix_deletion_commits() {
    use crate::database::tests::FakeSession;

    let fixture = Fixture::new([0; 29]);
    fixture.create().await;
    fixture.site();
    let database = fixture.ops.database_session.as_ref().unwrap();
    {
        let mut session = database.lock().await;
        *session = FakeSession::provisioned();
        session.rejected = Some(("DROP DATABASE IF EXISTS `alice_store`", 1205));
    }
    let user = json!({"user": "alice"});
    let record = fs::read(fixture.path(RECORD)).unwrap();
    let calls = fixture.calls();
    assert_eq!(
        fixture.call("account.delete", user.clone()).await["error"]["code"],
        "account_delete_refused"
    );
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    assert_eq!(fixture.calls(), calls);
    assert!(database.lock().await.name_queries.is_empty());

    let forced = json!({"user": "alice", "force": true});
    let reply = fixture.call("account.delete", forced.clone()).await;
    assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
    assert!(!fixture.path(HOME).exists());
    assert!(!fixture.path(SITE).exists());
    assert!(fixture.path(OTHER).exists());
    let state: Value = serde_json::from_slice(&fs::read(fixture.path(RECORD)).unwrap()).unwrap();
    assert_eq!(state["state"]["phase"], "deleting");
    assert!(state["database_cleanup_lock"].is_string());
    {
        let session = database.lock().await;
        assert!(session.schema);
        assert!(!session.login);
    }
    assert_eq!(
        fixture.call("account.create", user).await["error"]["code"],
        "conflict"
    );
    assert_eq!(
        fixture
            .call(
                "db.create",
                json!({
                    "user": "alice",
                    "name": "alice_store",
                    "db_user": "alice_app",
                    "password": "another safe password"
                }),
            )
            .await["error"]["code"],
        "conflict"
    );
    assert_eq!(
        fixture.call("account.delete", forced).await["result"]["deleted"],
        true
    );
    assert!(!fixture.path(RECORD).exists());
    let session = database.lock().await;
    assert!(!session.schema && !session.login);
    assert_eq!(session.operation_locks.len(), 3);
    assert!(
        session
            .operation_locks
            .iter()
            .all(|lock| *lock == session.operation_locks[0])
    );
    assert_eq!(
        session
            .statements
            .iter()
            .filter(|sql| sql.starts_with("DROP USER"))
            .count(),
        1
    );
}

#[tokio::test]
async fn remote_recovery_cannot_precede_local_login_revocation_after_account_delete() {
    use crate::database::tests::FakeSession;

    for deleting_account_has_remote_access in [false, true] {
        let fixture = Fixture::new([0; 29]);
        fixture.create().await;
        let database = fixture.ops.database_session.as_ref().unwrap();
        {
            let mut session = database.lock().await;
            *session = FakeSession::provisioned();
            session.unavailable = deleting_account_has_remote_access;
        }
        if deleting_account_has_remote_access {
            let reply = fixture
                .call("account.delete", json!({"user": "alice", "force": true}))
                .await;
            assert!(reply.get("error").is_some(), "{reply}");
            assert!(
                crate::account::passwd_entry(&fixture.ops.fs, "alice")
                    .unwrap()
                    .is_none()
            );
            let mut session = database.lock().await;
            session.unavailable = false;
            // The first advisory lock belongs to local revocation.
            session.busy_operation_lock = Some(2);
        }
        let configure = |grants| json!({"enabled": true, "bind": "203.0.113.8", "grants": grants});
        let alice =
            json!({"name": "alice_store", "db_user": "alice_app", "source": "198.51.100.8"});
        let bob = json!({"name": "bob_store", "db_user": "bob_app", "source": "198.51.100.9"});
        let mut grants = Vec::new();
        if deleting_account_has_remote_access {
            grants.push(alice);
        }
        let previous = configure(grants.clone());
        grants.push(bob);
        let pending = json!({"previous": previous, "next": configure(grants)});
        let dir = Path::new("/var/lib/lpanel-agent/remote-mysql");
        fixture.ops.fs.durable_private_directory(dir).unwrap();
        for (name, value) in [("state.json", previous), ("pending.json", pending)] {
            fixture
                .ops
                .fs
                .write_atomic(
                    dir.join(name),
                    &serde_json::to_vec(&value).unwrap(),
                    0o600,
                    agent_owner(),
                )
                .unwrap();
        }

        let reply = fixture
            .call("account.delete", json!({"user": "alice", "force": true}))
            .await;
        let session = database.lock().await;
        if deleting_account_has_remote_access {
            assert_eq!(reply["error"]["code"], "conflict", "{reply}");
            assert!(session.login && session.locked);
            let record = read_account(&fixture.ops.fs, Path::new(RECORD))
                .unwrap()
                .unwrap();
            assert!(matches!(
                record.database_cleanup_progress,
                mariadb::CleanupProgress::Revoked
            ));
        } else {
            assert_eq!(reply["result"]["deleted"], true, "{reply}");
            assert!(!session.login);
        }
        assert!(
            fixture
                .path("/var/lib/lpanel-agent/remote-mysql/pending.json")
                .exists()
        );
        assert!(
            crate::account::passwd_entry(&fixture.ops.fs, "alice")
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn login_revocation_resumes_from_disk_even_when_the_home_deadline_has_expired() {
    use crate::database::tests::FakeSession;

    let fixture = Fixture::new([0]);
    fixture.create().await;
    let database = fixture.ops.database_session.as_ref().unwrap();
    let lock_extra = "ALTER USER IF EXISTS `alice_extra`@'localhost' ACCOUNT LOCK";
    {
        let mut session = database.lock().await;
        *session = FakeSession::provisioned();
        session.inventory_rows.push(("login", "alice_extra"));
        session.rejected = Some((lock_extra, 1205));
    }
    let params = json!({"user": "alice"});
    assert_eq!(
        fixture.call("account.delete", params.clone()).await["error"]["code"],
        "command_failed"
    );
    assert!(fixture.path(QUARANTINE).exists());
    let path = Path::new(RECORD);
    let account = read_account(&fixture.ops.fs, path).unwrap().unwrap();
    assert!(
        matches!(account.database_cleanup_progress, mariadb::CleanupProgress::RevokedThrough(ref user) if user == "alice_app")
    );
    {
        let mut session = database.lock().await;
        assert!(session.locked && !session.extra_locked);
        session.statements.clear();
    }

    let _account = fixture
        .ops
        .lock_account_database("alice", Instant::now() + CONFIG_TIMEOUT)
        .await
        .unwrap();
    let error = finish_deletion(
        &fixture.ops,
        "alice",
        path,
        account.database_cleanup_lock.as_deref().unwrap(),
        Instant::now(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.message, "request timed out");
    assert!(fixture.path(QUARANTINE).exists());
    {
        let session = database.lock().await;
        assert!(session.locked && session.extra_locked && session.schema);
        assert_eq!(
            session.statements,
            [lock_extra, "KILL USER `alice_extra`@'localhost'"]
        );
    }
    drop(_account);
    assert_eq!(
        fixture.call("account.delete", params).await["result"]["deleted"],
        true
    );
}

#[tokio::test]
async fn blocked_database_cleanup_and_queued_restart_leave_configuration_available() {
    use crate::database::tests::FakeSession;
    use tokio::{sync::oneshot, time::timeout};

    let fixture = Fixture::new([0; 10]);
    fixture.create().await;
    let alice = json!({"user": "alice"});
    let (started, dropping_schema) = oneshot::channel();
    let (resume, finish_drop) = oneshot::channel();
    {
        let mut session = fixture.ops.database_session.as_ref().unwrap().lock().await;
        *session = FakeSession::provisioned();
        session.before_schema_drop = Some((started, finish_drop));
    }

    let delete = fixture.call("account.delete", alice.clone());
    tokio::pin!(delete);
    tokio::select! {
        started = dropping_schema => started.unwrap(),
        reply = &mut delete => panic!("deletion finished before the schema drop: {reply}"),
    }
    assert!(!fixture.path(HOME).exists());
    timeout(Duration::from_secs(3), async {
        while fixture.path(QUARANTINE).exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    {
        let restart = fixture
            .call(
                "service.restart",
                json!({"service": "mariadb", "confirmed": true, "operation_id": 1}),
            )
            .await;
        assert_eq!(restart["result"]["status"], "running");
        let reserved = timeout(
            Duration::from_secs(3),
            fixture.call("account.create", alice),
        )
        .await
        .unwrap();
        assert_eq!(reserved["error"]["code"], "conflict", "{reserved}");

        // The separate fake session represents the independent MariaDB
        // connection that account.create uses for its read-only check.
        let mut other_ops = fixture.ops.clone();
        other_ops.database_session = Some(Arc::default());
        let request = json!({"id": "test", "op": "account.create", "params": {"user": "bravo"}});
        let reply = dispatch_with_context(
            request.to_string().as_bytes(),
            Instant::now() + Duration::from_secs(3),
            &other_ops,
        )
        .await;
        assert!(reply.ok, "{reply:?}");
    }
    resume.send(()).unwrap();
    assert_eq!(delete.await["result"]["deleted"], true);
}

#[tokio::test]
async fn stale_cleanup_cannot_delete_a_recreated_accounts_database() {
    use crate::database::tests::FakeSession;

    let fixture = Fixture::new([0; 10]);
    fixture.create().await;
    let alice = json!({"user": "alice"});
    let database = fixture.ops.database_session.as_ref().unwrap();
    {
        let mut session = database.lock().await;
        *session = FakeSession::provisioned();
        session.rejected = Some(("DROP DATABASE IF EXISTS `alice_store`", 1205));
    }
    assert_eq!(
        fixture.call("account.delete", alice.clone()).await["error"]["code"],
        "command_failed"
    );
    let path = Path::new(RECORD);
    let lock = read_account(&fixture.ops.fs, path)
        .unwrap()
        .unwrap()
        .database_cleanup_lock
        .unwrap();
    assert_eq!(fixture.call("account.delete", alice).await["ok"], true);
    fixture.create().await;
    *database.lock().await = FakeSession::provisioned();

    let _account = fixture
        .ops
        .lock_account_database("alice", Instant::now() + CONFIG_TIMEOUT)
        .await
        .unwrap();
    finish_deletion(
        &fixture.ops,
        "alice",
        path,
        &lock,
        Instant::now() + CONFIG_TIMEOUT,
    )
    .await
    .unwrap();
    assert!(fixture.path(RECORD).exists());
    let session = database.lock().await;
    assert!(session.login && session.schema && session.statements.is_empty());
}

#[tokio::test]
async fn forced_delete_removes_owned_configs_and_resumes_after_database_failure() {
    let fixture = Fixture::new([0; 29]);
    fixture.create().await;
    fixture.site();
    fs::rename(fixture.path(SITE), fixture.path(DISABLED)).unwrap();
    let tls = fixture.path("/etc/lpanel/ssl/example.com");
    fs::create_dir_all(&tls).unwrap();
    let cert = tls.join("fullchain.pem");
    let key = tls.join("privkey.pem");
    fs::write(&cert, b"certificate").unwrap();
    fs::write(&key, b"private key").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(fixture.path(POOL), b"[alice]\n").unwrap();
    let outside = fixture.path("/etc/group");
    symlink(&outside, fixture.path("/home/alice/web/linked-group")).unwrap();
    let user = json!({"user": "alice", "force": true});
    let record = fs::read(fixture.path(RECORD)).unwrap();

    fixture.fail_deletion_after("/etc/passwd");
    let reply = fixture.call("account.delete", user.clone()).await;
    assert_eq!(reply["error"]["code"], "internal", "{reply}");
    assert!(fixture.path(HOME).is_dir());
    assert!(!fixture.path(QUARANTINE).exists());
    assert_eq!(fs::read(fixture.path(DISABLED)).unwrap(), USER_CONFIG);
    assert_eq!(fs::read(&cert).unwrap(), b"certificate");
    assert_eq!(fs::read(&key).unwrap(), b"private key");
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), b"[alice]\n");
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert!(fixture.path(OTHER).exists());

    assert_eq!(
        fixture.call("account.delete", user).await["result"]["deleted"],
        true
    );
    assert!(!fixture.path("/home/alice").exists());
    assert!(!fixture.path(QUARANTINE).exists());
    assert!(!fixture.path(RECORD).exists());
    assert!(!fixture.path(DISABLED).exists());
    assert!(!cert.exists());
    assert!(!key.exists());
    assert!(!fixture.path(POOL).exists());
    assert!(outside.is_file());
    let calls = fixture.calls();
    assert_eq!(calls[4], ["/usr/sbin/php-fpm8.3", "-t"]);
    assert_eq!(calls[6], ["/usr/bin/systemctl", "reload", "nginx.service"]);
    assert_eq!(calls[7][1], "show");
    assert_eq!(
        calls[9],
        ["/usr/bin/systemctl", "restart", "--", "php8.3-fpm.service"]
    );
    assert_eq!(calls[10][1], "show");
    assert_eq!(calls[11], ["/usr/sbin/nginx", "-t"]);
    assert_eq!(calls[12], ["/usr/sbin/php-fpm8.3", "-t"]);
    assert_eq!(calls[13][1], "show");
    assert_eq!(calls[14], ["/usr/bin/systemctl", "reload", "nginx.service"]);
    assert_eq!(calls[15][1], "show");
    assert_eq!(
        calls[17],
        ["/usr/bin/systemctl", "reload", "php8.3-fpm.service"]
    );
    assert_eq!(calls.len(), 29);
    assert!(
        !calls
            .iter()
            .any(|call| call == &["/usr/bin/systemctl", "restart", "nginx.service"])
    );
}

#[tokio::test]
async fn pending_php_fpm_job_prevents_deletion_even_after_restart_returns() {
    let fixture = Fixture::new([0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    fixture.create().await;
    fs::write(fixture.path(POOL), b"[alice]\n").unwrap();

    let reply = fixture
        .call("account.delete", json!({"user": "alice"}))
        .await;
    assert_eq!(
        reply["error"]["message"],
        "service php8.3-fpm.service has no confirmed restart completion"
    );
    let calls = fixture.calls();
    assert_eq!(calls[4][1], "restart");
    assert_eq!(calls[5][1], "show");
    assert_eq!(calls[8][1], "reload");
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_some());
    assert!(fixture.path(HOME).is_dir());
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), b"[alice]\n");
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn failed_php_fpm_restart_keeps_recovery_pending_until_retry() {
    let fixture = Fixture::new([
        0, 0, 0, 0, 0, 0, // Create and apply the pool removal.
        0, 0, 0, 2, // Live rollback validates, reloads and finds PHP-FPM inactive.
        0, 2, // Fallback restart still leaves PHP-FPM inactive.
        0, 2, 1, // First startup finds PHP-FPM inactive, but restart fails.
        0, 2, 0, 0, // Next startup restarts PHP-FPM and verifies it.
    ]);
    fixture.create().await;
    fs::write(fixture.path(POOL), b"[alice]\n").unwrap();
    fixture.fail_deletion_after("/etc/passwd");
    let reply = fixture
        .call("account.delete", json!({"user": "alice"}))
        .await;
    assert!(reply["error"].is_object(), "{reply}");
    let journal = fixture.ops.fs.journals().unwrap().pop().unwrap();
    let live = fixture.call("system.info", json!({})).await;
    let health = &live["result"]["health"];
    assert_eq!(health["status"], "degraded");
    let errors = health["recovery_errors"].as_array().unwrap();
    assert!(errors.iter().any(|error| {
        error["service"] == "php8.3-fpm.service"
            && error["message"].as_str().unwrap().contains("inactive")
    }));

    let startup = crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
    assert_eq!(startup.service_errors[0].service, "php8.3-fpm.service");
    assert!(startup.service_errors[0].message.contains("service apply"));
    assert_eq!(
        fixture.calls().last().unwrap(),
        &["/usr/bin/systemctl", "restart", "php8.3-fpm.service"]
    );
    assert_eq!(fixture.ops.fs.journals().unwrap(), [journal]);
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), b"[alice]\n");

    let retry = crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
    assert!(retry.service_errors.is_empty());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn database_error_with_verified_removal_still_finishes_cleanup() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    fs::write(fixture.path("/home/alice/web/index.php"), b"tenant data").unwrap();
    fixture.fail_deletion_after("/etc/subgid");

    let reply = fixture
        .call("account.delete", json!({"user": "alice"}))
        .await;
    assert_eq!(reply["result"]["deleted"], true, "{reply}");
    assert!(!fixture.path(HOME).exists());
    assert!(!fixture.path(QUARANTINE).exists());
    assert!(!fixture.path(RECORD).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn large_committed_home_cleanup_resumes_without_replaying_deletion() {
    let fixture = Fixture::new([0, 0]);
    fixture.create().await;
    let database = fixture.ops.database_session.as_ref().unwrap();
    *database.lock().await = crate::database::tests::FakeSession::provisioned();
    for index in 0..HOME_CLEANUP_BATCH + 3 {
        fs::write(fixture.path(&format!("/home/alice/web/{index}")), []).unwrap();
    }

    let params = json!({"user": "alice"});
    let reply = fixture.call("account.delete", params.clone()).await;
    assert_eq!(reply["error"]["code"], "conflict", "{reply}");
    assert_eq!(
        fs::read_dir(fixture.path(&format!("{QUARANTINE}/web")))
            .unwrap()
            .count(),
        3
    );
    assert!(fixture.path(RECORD).exists());
    assert!(matches!(
        read_account(&fixture.ops.fs, Path::new(RECORD))
            .unwrap()
            .unwrap()
            .database_cleanup_progress,
        mariadb::CleanupProgress::GrantsVerified
    ));
    {
        let session = database.lock().await;
        assert!(session.locked && !session.login && !session.schema && session.grants.is_empty());
    }
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_none());
    assert!(!fixture.path(HOME).exists());
    assert!(
        fixture
            .call("account.create", json!({"user": "bobby"}))
            .await["result"]
            .is_object()
    );
    let calls = fixture.calls();
    let sql_calls = database.lock().await.statements.clone();
    database.lock().await.unavailable = true;

    let reply = fixture.call("account.delete", params).await;
    assert_eq!(reply["result"]["deleted"], true, "{reply}");
    assert_eq!(fixture.calls(), calls);
    assert_eq!(database.lock().await.statements, sql_calls);
    assert!(!fixture.path(QUARANTINE).exists());
    assert!(!fixture.path(RECORD).exists());
}

#[tokio::test]
async fn account_delete_rechecks_legacy_completion_for_residual_grants() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    let database = fixture.ops.database_session.as_ref().unwrap();
    let legacy_grant = ("reporting", "alice\\_store");
    database.lock().await.grants.insert(legacy_grant);
    let params = json!({"user": "alice"});
    let reply = fixture.call("account.delete", params.clone()).await;
    assert_eq!(reply["error"]["code"], "conflict", "{reply}");

    // Simulate an older agent recording completion despite the residual grant.
    let path = Path::new(RECORD);
    let mut account = read_account(&fixture.ops.fs, path).unwrap().unwrap();
    account.database_cleanup_progress = mariadb::CleanupProgress::Complete;
    fixture
        .ops
        .fs
        .write_atomic(path, &encode(&account).unwrap(), 0o600, agent_owner())
        .unwrap();
    let calls = fixture.calls();
    let sql_calls = database.lock().await.statements.clone();
    let reply = fixture.call("account.delete", params.clone()).await;
    assert_eq!(reply["error"]["code"], "conflict", "{reply}");
    assert_eq!(
        reply["error"]["message"],
        "username has unresolved databases, logins or grants"
    );
    assert!(fixture.path(RECORD).exists());
    assert_eq!(database.lock().await.statements, sql_calls);
    database.lock().await.grants.remove(&legacy_grant);

    let reply = fixture.call("account.delete", params).await;
    assert_eq!(reply["result"]["deleted"], true, "{reply}");
    assert_eq!(fixture.calls(), calls);
    assert_eq!(database.lock().await.statements, sql_calls);
    assert!(!fixture.path(QUARANTINE).exists());
    assert!(!fixture.path(RECORD).exists());
}

#[tokio::test]
async fn released_uid_has_no_accessible_home_even_if_deletion_is_interrupted() {
    let fixture = Fixture::new([0; 6]);
    fixture.create().await;
    fixture.site();
    fs::write(fixture.path("/home/alice/web/private.txt"), b"tenant data").unwrap();
    fixture.after_database_write("/etc/subgid", |root| {
        assert!(!root.join("home/alice").exists());
        let metadata = root.join("home/.lpanel-deleting").metadata()?;
        assert_eq!(metadata.uid(), geteuid().as_raw());
        assert_eq!(metadata.mode() & 0o777, 0o700);
        panic!("interrupted after removing all account records");
    });
    let params = json!({"user": "alice", "force": true});

    assert_eq!(
        fixture.call("account.delete", params.clone()).await["error"]["code"],
        "internal"
    );
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_none());
    assert!(!fixture.path(HOME).exists());
    assert!(
        fixture
            .path("/home/.lpanel-deleting/alice/web/private.txt")
            .exists()
    );
    assert!(fixture.path(RECORD).exists());
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);

    assert!(
        crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone())
            .await
            .service_errors
            .is_empty()
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert!(!fixture.path(SITE).exists());

    assert_eq!(
        fixture.call("account.delete", params).await["result"]["deleted"],
        true
    );
    assert!(!fixture.path(QUARANTINE).exists());
    assert!(!fixture.path(RECORD).exists());
    assert_eq!(fixture.calls().len(), 6);
}

#[tokio::test]
async fn startup_rolls_back_interrupted_deletion_after_partial_database_write() {
    let fixture = Fixture::new([0; 10]);
    fixture.create().await;
    fixture.site();
    let record = fs::read(fixture.path(RECORD)).unwrap();
    fixture.interrupt_deletion_after("/etc/passwd");

    let reply = fixture
        .call("account.delete", json!({"user": "alice", "force": true}))
        .await;
    assert_eq!(reply["error"]["code"], "internal");
    assert!(!fixture.path(HOME).exists());
    assert!(!fixture.path(SITE).exists());
    assert!(fixture.path(QUARANTINE).is_dir());

    assert!(
        crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone())
            .await
            .service_errors
            .is_empty()
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert_eq!(fs::read(fixture.path(RECORD)).unwrap(), record);
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert!(fixture.path(HOME).is_dir());
    assert!(!fixture.path(QUARANTINE).exists());
    assert_eq!(
        fixture.calls()[8],
        ["/usr/bin/systemctl", "reload", "nginx.service"]
    );
}

#[tokio::test]
async fn create_skips_ids_of_deleted_accounts_with_residual_ownership() {
    let fixture = Fixture::new([0, 1]);
    fixture.create().await;
    let old = account_owner();
    let residual = fixture.path("/home/residual.txt");
    fs::write(&residual, b"previous tenant data").unwrap();
    nix::unistd::chown(
        &residual,
        Some(nix::unistd::Uid::from_raw(old.uid)),
        Some(nix::unistd::Gid::from_raw(old.gid)),
    )
    .unwrap();
    fs::set_permissions(&residual, fs::Permissions::from_mode(0o660)).unwrap();
    assert_eq!(
        fixture
            .call("account.delete", json!({"user": "alice"}))
            .await["result"]["deleted"],
        true
    );
    assert!(!fixture.path(RECORD).exists());
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_none());

    // The second useradd writes passwd then fails, exposing just the allocator's result.
    let reply = fixture
        .call("account.create", json!({"user": "bobby"}))
        .await;
    assert_eq!(reply["error"]["code"], "command_failed");
    let replacement = owned_entry(
        passwd_entry(&fixture.ops.fs, "bobby").unwrap(),
        "/home/bobby",
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        (replacement.uid, replacement.gid),
        (old.uid + 1, old.gid + 1)
    );
    let attrs = fs::metadata(residual).unwrap();
    assert_eq!((attrs.uid(), attrs.gid()), (old.uid, old.gid));
}

#[tokio::test]
async fn create_uses_the_host_uid_and_gid_ranges_independently() {
    let fixture = Fixture::new([1]);
    fs::write(
        fixture.path("/etc/login.defs"),
        "UID_MIN 2000\nUID_MAX 2000\nGID_MIN 3000\nGID_MAX 3000\n",
    )
    .unwrap();
    let reply = fixture
        .call("account.create", json!({"user": "alice"}))
        .await;
    assert_eq!(reply["error"]["code"], "command_failed");
    assert_eq!(
        owned_entry(passwd_entry(&fixture.ops.fs, "alice").unwrap(), HOME).unwrap(),
        Some(Owner {
            uid: 2000,
            gid: 3000
        })
    );
}

#[tokio::test]
async fn create_skips_ids_in_a_legacy_deletion_record() {
    let fixture = Fixture::new([1]);
    let owner = account_owner();
    let record = fixture.path(RECORD);
    let directory = record.parent().unwrap();
    fs::create_dir_all(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        &record,
        serde_json::to_vec(&json!({
            "disk_mb": null,
            "state": {"phase": "deleting", "owner": owner, "quota_enforced": false}
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();

    let reply = fixture
        .call("account.create", json!({"user": "bobby"}))
        .await;
    assert_eq!(reply["error"]["code"], "command_failed");
    let replacement = owned_entry(
        passwd_entry(&fixture.ops.fs, "bobby").unwrap(),
        "/home/bobby",
    )
    .unwrap()
    .unwrap();
    assert_ne!(replacement.uid, owner.uid);
    assert_ne!(replacement.gid, owner.gid);
}

#[tokio::test]
async fn deletion_does_not_release_uid_when_home_cannot_be_quarantined() {
    let fixture = Fixture::new([0; 10]);
    fixture.create().await;
    fixture.site();
    symlink(fixture.path("/etc"), fixture.path("/home/.lpanel-deleting")).unwrap();

    let reply = fixture
        .call("account.delete", json!({"user": "alice", "force": true}))
        .await;
    assert_eq!(reply["error"]["code"], "internal");
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_some());
    assert!(fixture.path(HOME).is_dir());
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn failed_database_write_restores_all_unix_records_without_manual_repair() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    let snapshots: Vec<_> = ["/etc/passwd", "/etc/shadow", "/etc/group"]
        .into_iter()
        .map(|path| (path, fs::read(fixture.path(path)).unwrap()))
        .collect();
    fixture.fail_deletion_after("/etc/passwd");
    let params = json!({"user": "alice"});
    assert_eq!(
        fixture.call("account.delete", params.clone()).await["error"]["code"],
        "internal"
    );
    for (path, bytes) in snapshots {
        assert_eq!(fs::read(fixture.path(path)).unwrap(), bytes);
    }
    assert!(fixture.path(HOME).is_dir());
    assert!(!fixture.path(QUARANTINE).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert_eq!(
        fixture.call("account.delete", params).await["result"]["deleted"],
        true
    );
    assert!(!fixture.path(RECORD).exists());
    assert!(!fixture.path(QUARANTINE).exists());
    assert_eq!(fixture.calls().len(), 1);
}

#[tokio::test]
async fn quota_retry_and_deletion_preserve_quota_when_worker_state_is_unknown() {
    let fixture = Fixture::new([0]);
    let user = json!({"user": "alice", "disk_mb": 10});
    let deadline = || Instant::now() + CONFIG_TIMEOUT;
    let first = dispatch_with_quota(
        &fixture.ops,
        Action::Create,
        user.as_object().unwrap(),
        deadline(),
        |_, _, _, _| Err(io::Error::other("quota write failed")),
    )
    .await
    .unwrap_err();
    assert!(matches!(first.code, ErrorCode::CommandFailed));
    assert!(fixture.path("/home/alice/web").is_dir());

    let second = dispatch_with_quota(
        &fixture.ops,
        Action::Create,
        user.as_object().unwrap(),
        deadline(),
        |_, uid, blocks, _| {
            assert_eq!((uid, blocks), (account_owner().uid, 10 * 1024));
            Ok(true)
        },
    )
    .await
    .unwrap();
    assert_eq!(second["quota_enforced"], true);
    *fixture.runner.worker_probe_status.lock().unwrap() = 2;
    let probe_error = dispatch_with_quota(
        &fixture.ops,
        Action::Delete,
        json!({"user": "alice"}).as_object().unwrap(),
        deadline(),
        |_, _, _, _| panic!("deletion must preserve the account's quota"),
    )
    .await
    .unwrap_err();
    assert!(matches!(probe_error.code, ErrorCode::CommandFailed));
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_some());
    assert_eq!(fixture.expiry(), shadow_line(""));
    *fixture.runner.worker_probe_status.lock().unwrap() = 1;
    assert_eq!(
        dispatch_with_quota(
            &fixture.ops,
            Action::Delete,
            json!({"user": "alice"}).as_object().unwrap(),
            deadline(),
            |_, _, _, _| panic!("deletion must not change the quota of a released UID"),
        )
        .await
        .unwrap()["deleted"],
        true
    );
    assert_eq!(fixture.calls().len(), 1);
}

#[tokio::test]
async fn mount_points_at_or_below_home_refuse_delete_without_changes() {
    for mount in [
        HOME,
        "/home/alice/web/bind",
        "/home/alice/web/nested/deep",
        "/home/alice/web/with\\040space",
        QUARANTINE,
    ] {
        let fixture = Fixture::new([0]);
        fixture.create().await;
        fixture.site();
        fs::write(fixture.path(POOL), b"[alice]\n").unwrap();
        let paths = [
            RECORD,
            SITE,
            POOL,
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
        ];
        let before: Vec<_> = paths
            .map(|path| fs::read(fixture.path(path)).unwrap())
            .into();
        fs::write(fixture.path("/proc/self/mountinfo"), format!("1 0 8:1 / / rw - ext4 /dev/test rw\n2 1 8:1 /other {mount} rw - ext4 /dev/test rw\n")).unwrap();
        let reply = fixture
            .call("account.delete", json!({"user": "alice", "force": true}))
            .await;
        assert_eq!(reply["error"]["code"], "account_delete_refused", "{reply}");
        assert!(
            reply["error"]["message"]
                .as_str()
                .unwrap()
                .contains("mount point")
        );
        for (path, bytes) in paths.into_iter().zip(before) {
            assert_eq!(fs::read(fixture.path(path)).unwrap(), bytes);
        }
        assert!(fixture.path(HOME).is_dir());
        assert_eq!(fixture.calls().len(), 1);
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn deletion_unlinks_outside_symlinks_and_removes_only_its_subordinate_ids() {
    let fixture = Fixture::new([0, 0]);
    fixture.create().await;
    let outside = fixture.path("/outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("secret"), b"untouched outside bytes").unwrap();
    symlink(&outside, fixture.path("/home/alice/web/outside")).unwrap();
    let uid = account_owner().uid;
    for path in ["/etc/subuid", "/etc/subgid"] {
        fs::write(
            fixture.path(path),
            format!(
                "alice:100000:65536\nalice2:200000:65536\n{uid}:300000:4096\n{}:400000:4096\n",
                uid + 1
            ),
        )
        .unwrap();
    }
    // A similarly named account home is not a descendant.
    fs::write(
        fixture.path("/proc/self/mountinfo"),
        "1 0 8:1 / /home/alice2 rw - ext4 /dev/test rw\n",
    )
    .unwrap();
    assert_eq!(
        fixture
            .call("account.delete", json!({"user": "alice"}))
            .await["result"]["deleted"],
        true
    );
    assert!(!fixture.path(HOME).exists());
    assert!(!fixture.path(QUARANTINE).exists());
    assert_eq!(
        fs::read(outside.join("secret")).unwrap(),
        b"untouched outside bytes"
    );
    for path in ["/etc/subuid", "/etc/subgid"] {
        assert_eq!(
            fs::read(fixture.path(path)).unwrap(),
            format!("alice2:200000:65536\n{}:400000:4096\n", uid + 1).as_bytes()
        );
    }
}

#[tokio::test]
async fn create_repairs_reverse_and_missing_shadow_records() {
    for partial in [2, 3, 4] {
        let fixture = Fixture::new([partial, 0]);
        let reply = fixture
            .call("account.create", json!({"user": "alice"}))
            .await;
        assert_eq!(reply["error"]["code"], "command_failed");
        fixture.create().await;
        identity::verify(&fixture.ops.fs, "alice", account_owner()).unwrap();
        assert!(fixture.path("/home/alice/web").is_dir());
        let calls = fixture.calls();
        assert_eq!(calls.last().unwrap()[0], "/usr/sbin/useradd");
        assert_eq!(calls.len(), 2);
        fixture.create().await;
        assert_eq!(fixture.calls(), calls);
    }
}

#[tokio::test]
async fn delete_can_clean_a_creating_account_in_each_partial_state() {
    for partial in [1, 2, 3, 4] {
        let fixture = Fixture::new([partial]);
        assert_eq!(
            fixture
                .call("account.create", json!({"user": "alice"}))
                .await["error"]["code"],
            "command_failed"
        );
        assert_eq!(
            fixture
                .call("account.delete", json!({"user": "alice"}))
                .await["result"]["deleted"],
            true
        );
        database::check_removal(&fixture.ops.fs, "alice", Some(account_owner().uid)).unwrap();
        assert!(!fixture.path(RECORD).exists());
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn rollback_attempts_configs_pool_and_unix_identity_despite_a_failed_home_restore() {
    let fixture = Fixture::new([0; 11]);
    fixture.create().await;
    fixture.site();
    fs::write(fixture.path(POOL), b"[alice]\n").unwrap();
    for path in ["/etc/subuid", "/etc/subgid"] {
        fs::write(
            fixture.path(path),
            b"alice:100000:65536\nother:200000:65536\n",
        )
        .unwrap();
    }
    let snapshots: Vec<_> = [
        RECORD,
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/subuid",
        "/etc/subgid",
    ]
    .into_iter()
    .map(|path| (path, fs::read(fixture.path(path)).unwrap()))
    .collect();
    fixture.interrupt_deletion_after("/etc/passwd");
    assert_eq!(
        fixture
            .call("account.delete", json!({"user": "alice", "force": true}))
            .await["error"]["code"],
        "internal"
    );
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_none());
    // A replacement home blocks its restore; a missing independent pool
    // snapshot is a second error. Neither may prevent the other restorations.
    symlink(fixture.path("/etc"), fixture.path(HOME)).unwrap();
    let journal = fixture.ops.fs.journals().unwrap().pop().unwrap();
    let record: Value =
        serde_json::from_slice(&fixture.ops.fs.read_journal(&journal).unwrap()).unwrap();
    let pool_backup = record["backups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|backup| backup["path"] == POOL)
        .unwrap();
    fs::remove_file(fixture.path(pool_backup["previous"].as_str().unwrap())).unwrap();
    let old_calls = fixture.calls().len();
    // A new operation invokes the same recovery path and publishes errors to
    // the running agent's health before refusing further mutations.
    let reply = fixture
        .call("account.create", json!({"user": "bobby"}))
        .await;
    assert!(reply["error"].is_object());
    for (path, bytes) in snapshots {
        assert_eq!(fs::read(fixture.path(path)).unwrap(), bytes, "{path}");
    }
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert!(!fixture.path(POOL).exists());
    assert!(fixture.path(QUARANTINE).is_dir());
    assert_eq!(fixture.ops.fs.journals().unwrap(), [journal]);
    let errors = fixture.ops.recovery.report().await.service_errors;
    assert!(errors.iter().any(|error| error.message.contains(HOME)));
    assert!(errors.iter().any(|error| error.message.contains(POOL)));
    assert_eq!(fixture.calls().len(), old_calls);
}

#[tokio::test]
async fn live_rollback_restores_every_backup_and_blocks_reload_after_home_restore_fails() {
    let fixture = Fixture::new([0; 19]);
    fixture.create().await;
    fixture.site();
    fs::write(fixture.path(POOL), b"[alice]\n").unwrap();
    let snapshots: Vec<_> = [
        RECORD,
        SITE,
        POOL,
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
    ]
    .into_iter()
    .map(|path| (path, fs::read(fixture.path(path)).unwrap()))
    .collect();
    fixture.after_database_write("/etc/passwd", |root| {
        symlink(root.join("etc"), root.join("home/alice"))?;
        Err(io::Error::other("account database write failed"))
    });
    let reply = fixture
        .call("account.delete", json!({"user": "alice", "force": true}))
        .await;
    assert_eq!(reply["error"]["code"], "internal", "{reply}");
    for (path, bytes) in snapshots {
        assert_eq!(fs::read(fixture.path(path)).unwrap(), bytes, "{path}");
    }
    assert!(fixture.path(QUARANTINE).is_dir());
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);
    assert!(
        fixture
            .ops
            .recovery
            .report()
            .await
            .service_errors
            .iter()
            .any(|error| error.message.contains(HOME))
    );
    assert_eq!(fixture.calls().len(), 11);

    fs::remove_file(fixture.path(HOME)).unwrap();
    assert!(
        crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone())
            .await
            .service_errors
            .is_empty()
    );
    assert!(fixture.path(HOME).is_dir());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert_eq!(
        fixture.calls()[14],
        ["/usr/bin/systemctl", "reload", "nginx.service"]
    );
    assert_eq!(
        fixture.calls()[17],
        ["/usr/bin/systemctl", "restart", "php8.3-fpm.service"]
    );
}

#[tokio::test]
async fn creating_home_left_by_quota_failure_can_be_deleted() {
    let fixture = Fixture::new([0, 0]);
    let error = dispatch_with_quota(
        &fixture.ops,
        Action::Create,
        json!({"user": "alice", "disk_mb": 10}).as_object().unwrap(),
        Instant::now() + CONFIG_TIMEOUT,
        |_, _, _, _| Err(io::Error::other("quota failed")),
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed));
    assert!(fixture.path("/home/alice/web").is_dir());
    assert_eq!(
        fixture
            .call("account.delete", json!({"user": "alice"}))
            .await["result"]["deleted"],
        true
    );
    assert!(!fixture.path(HOME).exists());
    assert!(!fixture.path(RECORD).exists());
}

#[tokio::test]
async fn failed_config_validation_never_rewrites_unix_databases() {
    let fixture = Fixture::new([0, 0, 1, 0, 0, 0, 0]);
    fixture.create().await;
    fixture.site();
    *fixture.runner.after_command.lock().unwrap() = Some(("/usr/sbin/nginx", |root| {
        fs::write(
            root.join("etc/shadow"),
            format!("{}mallory:newhash\n", shadow_line("")),
        )?;
        fs::write(
            root.join("etc/subuid"),
            b"alice:100000:10\nmallory:200000:10\n",
        )
    }));

    let reply = fixture
        .call("account.delete", json!({"user": "alice", "force": true}))
        .await;
    assert_eq!(reply["error"]["code"], "config_test_failed", "{reply}");
    assert_eq!(
        fixture.expiry(),
        format!("{}mallory:newhash\n", shadow_line(""))
    );
    assert_eq!(
        fs::read(fixture.path("/etc/subuid")).unwrap(),
        b"alice:100000:10\nmallory:200000:10\n"
    );
    assert!(fixture.path(HOME).is_dir());
    assert!(fixture.path(SITE).is_file());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert_eq!(fixture.calls().len(), 4);
}

#[tokio::test]
async fn partial_database_write_restores_identity_without_granting_supplementary_memberships() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    let group = fixture.path("/etc/group");
    let base_group = fs::read_to_string(&group).unwrap();
    fs::write(&group, format!("{base_group}shared:x:234:alice,mallory\n")).unwrap();
    fs::write(
        fixture.path("/etc/gshadow"),
        b"shared:!:alice,mallory:alice,mallory\n",
    )
    .unwrap();
    fs::set_permissions(
        fixture.path("/etc/gshadow"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    fixture.after_database_write("/etc/passwd", |root| {
        let passwd = root.join("etc/passwd");
        let current = fs::read_to_string(&passwd)?;
        fs::write(passwd, current.replace("mallory:x:", "mallory:*:"))?;
        fs::write(
            root.join("etc/shadow"),
            format!("{}mallory:newhash\n", shadow_line("")),
        )?;
        let group = root.join("etc/group");
        let current = fs::read_to_string(&group)?;
        fs::write(
            group,
            current.replace("shared:x:234:alice,mallory", "shared:x:234:bobby"),
        )?;
        fs::write(root.join("etc/gshadow"), b"shared:newhash:bobby:bobby\n")?;
        Err(io::Error::other("account database write failed"))
    });

    let reply = fixture
        .call("account.delete", json!({"user": "alice"}))
        .await;
    assert_eq!(reply["error"]["code"], "internal", "{reply}");
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_some());
    assert!(
        fs::read_to_string(fixture.path("/etc/passwd"))
            .unwrap()
            .contains("mallory:*:")
    );
    assert!(fixture.expiry().contains("mallory:newhash"));
    assert_eq!(
        fs::read_to_string(group).unwrap(),
        format!("{base_group}shared:x:234:bobby\n")
    );
    assert_eq!(
        fs::read(fixture.path("/etc/gshadow")).unwrap(),
        b"shared:newhash:bobby:bobby\n"
    );
    let report = fixture.ops.recovery.report().await;
    assert!(
        report
            .service_errors
            .iter()
            .any(|error| error.message.contains("shared (gid 234)")
                && error.message.contains("not restored"))
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn busy_unix_database_retains_rollback_for_startup_to_replay() {
    let fixture = Fixture::new([0, 0]);
    fixture.create().await;
    fixture.interrupt_deletion_after("/etc/passwd");

    let reply = fixture
        .call("account.delete", json!({"user": "alice"}))
        .await;
    assert_eq!(reply["error"]["code"], "internal", "{reply}");
    assert!(!fixture.path(HOME).exists());
    assert!(fixture.path(QUARANTINE).is_dir());
    let journals = fixture.ops.fs.journals().unwrap();
    assert_eq!(journals.len(), 1);
    let journal: Value =
        serde_json::from_slice(&fixture.ops.fs.read_journal(&journals[0]).unwrap()).unwrap();
    assert_eq!(journal["phase"], "deleting_account");
    fs::write(
        fixture.path("/etc/group.lock"),
        format!("{}\0", std::process::id()),
    )
    .unwrap();
    assert!(
        crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone())
            .await
            .service_errors
            .iter()
            .any(|error| error.message.contains("check deleted account"))
    );
    assert_eq!(fixture.ops.fs.journals().unwrap(), journals);
    assert_eq!(
        fs::read(fixture.path("/etc/group.lock")).unwrap(),
        format!("{}\0", std::process::id()).as_bytes()
    );
    assert!(!fixture.path("/etc/passwd.lock").exists());

    fs::remove_file(fixture.path("/etc/group.lock")).unwrap();
    assert!(
        crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone())
            .await
            .service_errors
            .is_empty()
    );
    assert!(fixture.path(HOME).exists());
    assert!(!fixture.path(QUARANTINE).exists());
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_some());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn startup_detects_numeric_grants_after_partial_deletion() {
    let fixture = Fixture::new([0, 0]);
    fixture.create().await;
    let numeric_grant = format!("{}:100000:10\n", account_owner().uid);
    fs::write(fixture.path("/etc/subgid"), &numeric_grant).unwrap();
    fixture.interrupt_deletion_after("/etc/passwd");

    let reply = fixture
        .call("account.delete", json!({"user": "alice"}))
        .await;
    assert_eq!(reply["error"]["code"], "internal", "{reply}");
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_none());
    let report = crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
    assert_eq!(report.service_errors.len(), 1);
    assert_eq!(
        report.service_errors[0].service,
        "account rollback privileges"
    );
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_some());
    assert_eq!(
        fs::read_to_string(fixture.path("/etc/subgid")).unwrap(),
        numeric_grant
    );
    assert!(fixture.path(HOME).is_dir());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn allocation_skips_local_subordinate_uid_and_gid_ranges_independently() {
    let fixture = Fixture::new([3]);
    let base = account_owner().uid;
    fs::write(
        fixture.path("/etc/login.defs"),
        format!(
            "UID_MIN {base}\nGID_MIN {base}\nUID_MAX {}\nGID_MAX {}\n",
            base + 10,
            base + 10
        ),
    )
    .unwrap();
    fs::write(
        fixture.path("/etc/subuid"),
        format!("mallory:{base}:2\n1555:{}:1\n", base + 4),
    )
    .unwrap();
    fs::write(fixture.path("/etc/subgid"), format!("1555:{base}:4\n")).unwrap();
    let reply = fixture
        .call("account.create", json!({"user": "alice"}))
        .await;
    assert_eq!(reply["error"]["code"], "command_failed", "{reply}");
    assert_eq!(fixture.calls()[0][2], (base + 2).to_string());
    assert_eq!(fixture.calls()[0][4], format!("GID_MIN={}", base + 4));
}

#[tokio::test]
async fn deletion_permanently_reserves_named_and_numeric_subordinate_ranges() {
    let fixture = Fixture::new([0, 0]);
    fixture.create().await;
    let Owner { uid, gid } = account_owner();
    fs::write(
        fixture.path("/etc/subuid"),
        format!("alice:{}:2\n{uid}:{}:2\n", uid + 1, uid + 3),
    )
    .unwrap();
    fs::write(
        fixture.path("/etc/subgid"),
        format!("alice:{}:2\n{uid}:{}:3\n", gid + 1, gid + 3),
    )
    .unwrap();
    assert_eq!(
        fixture
            .call("account.delete", json!({"user": "alice"}))
            .await["result"]["deleted"],
        true
    );
    for path in ["/etc/subuid", "/etc/subgid"] {
        assert!(fs::read(fixture.path(path)).unwrap().is_empty());
    }
    let created = fixture
        .call("account.create", json!({"user": "bobby"}))
        .await;
    assert_eq!(created["result"]["user"], "bobby", "{created}");
    let calls = fixture.calls();
    assert_eq!(calls[1][2], (uid + 5).to_string());
    assert_eq!(calls[1][4], format!("GID_MIN={}", gid + 6));
}

#[tokio::test]
async fn deletion_removes_its_private_group_even_with_usergroups_disabled() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    fs::write(fixture.path("/etc/login.defs"), "USERGROUPS_ENAB no\n").unwrap();
    let group = fixture.path("/etc/group");
    let gshadow = fixture.path("/etc/gshadow");
    fs::write(&gshadow, "alice:!::\nshared:!:mallory:alice,mallory\n").unwrap();
    fs::set_permissions(&gshadow, fs::Permissions::from_mode(0o640)).unwrap();
    let original_group = fs::read_to_string(&group).unwrap();
    fs::write(
        &group,
        format!("{original_group}shared:x:234:alice,mallory\n"),
    )
    .unwrap();

    let reply = fixture
        .call("account.delete", json!({"user": "alice"}))
        .await;

    assert_eq!(reply["result"]["deleted"], true, "{reply}");
    assert_eq!(
        fs::read_to_string(&group).unwrap(),
        format!("www-data:x:{}:\nshared:x:234:mallory\n", web_gid())
    );
    assert_eq!(
        fs::read_to_string(&gshadow).unwrap(),
        "shared:!:mallory:mallory\n"
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn deletion_refuses_to_remove_a_private_group_with_other_members() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    let group = fixture.path("/etc/group");
    let groups = format!(
        "www-data:x:{}:\nalice:x:{}:mallory\n",
        web_gid(),
        account_owner().gid
    );
    fs::write(&group, &groups).unwrap();

    let reply = fixture
        .call("account.delete", json!({"user": "alice"}))
        .await;

    assert_eq!(reply["error"]["code"], "conflict", "{reply}");
    assert_eq!(fs::read_to_string(&group).unwrap(), groups);
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_some());
    assert!(fixture.path(HOME).is_dir());
}

#[tokio::test]
async fn deletion_retires_late_subordinate_grants_under_the_database_locks() {
    let fixture = Fixture::new([0; 7]);
    fixture.create().await;
    fixture.site();
    let start = account_owner().uid + 1;
    *fixture.runner.after_command.lock().unwrap() = Some(("/usr/sbin/nginx", |root| {
        let owner = account_owner();
        fs::write(
            root.join("etc/subuid"),
            format!("alice:{}:2\n", owner.uid + 1),
        )?;
        fs::write(
            root.join("etc/subgid"),
            format!("{}:{}:2\n", owner.uid, owner.gid + 1),
        )
    }));
    fixture.after_database_write("/etc/passwd", move |root| {
        for (file, kind, first) in [
            ("subuid", "uid", start),
            ("subgid", "gid", account_owner().gid + 1),
        ] {
            let grant = root.join("etc").join(file);
            assert!(!fs::read(&grant)?.is_empty());
            let reservations = root.join("var/lib/lpanel-agent/accounts/reserved-ids");
            assert!(
                reservations
                    .join(format!("{kind}-{first}-{}", first + 1))
                    .is_file()
            );
            let lock = grant.with_extension("lock");
            assert_eq!(
                fs::hard_link(&grant, lock).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        Ok(())
    });

    let reply = fixture
        .call("account.delete", json!({"user": "alice", "force": true}))
        .await;

    assert_eq!(reply["result"]["deleted"], true, "{reply}");
    for path in ["/etc/subuid", "/etc/subgid"] {
        assert!(fs::read(fixture.path(path)).unwrap().is_empty());
    }
    let reply = fixture
        .call("account.create", json!({"user": "bobby"}))
        .await;
    assert!(reply["result"].is_object(), "{reply}");
    let replacement = owned_entry(
        passwd_entry(&fixture.ops.fs, "bobby").unwrap(),
        "/home/bobby",
    )
    .unwrap()
    .unwrap();
    assert_eq!(replacement.uid, start + 2);
    assert_eq!(replacement.gid, account_owner().gid + 3);
}

#[tokio::test]
async fn deletion_cannot_remove_grants_when_their_reservation_fails() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    let start = account_owner().uid + 1;
    let grants = format!("alice:{start}:2\n");
    fs::write(fixture.path("/etc/subuid"), &grants).unwrap();
    fs::create_dir(fixture.path(&format!(
        "/var/lib/lpanel-agent/accounts/reserved-ids/uid-{start}-{}",
        start + 1
    )))
    .unwrap();

    let result = fixture
        .call("account.delete", json!({"user": "alice"}))
        .await;
    assert!(result["error"].is_object(), "{result}");
    assert_eq!(fixture.calls().len(), 1);
    assert_eq!(
        fs::read_to_string(fixture.path("/etc/subuid")).unwrap(),
        grants
    );
    assert!(fixture.path(HOME).is_dir());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn legacy_deletion_recovery_reserves_grants_from_the_journal_before_commit() {
    let fixture = Fixture::new([0, 0]);
    fixture.create().await;
    let start = account_owner().uid + 1;
    fs::write(fixture.path("/etc/subuid"), format!("alice:{start}:2\n")).unwrap();
    fixture.interrupt_deletion_after("/etc/subgid");
    let result = fixture
        .call("account.delete", json!({"user": "alice"}))
        .await;
    assert_eq!(result["error"]["code"], "internal");
    assert!(fs::read(fixture.path("/etc/subuid")).unwrap().is_empty());
    let reservation = fixture.path(&format!(
        "/var/lib/lpanel-agent/accounts/reserved-ids/uid-{start}-{}",
        start + 1
    ));
    // Simulate a version 6 deletion written before retired grants were reserved.
    fs::remove_file(&reservation).unwrap();
    assert_eq!(fixture.ops.fs.journals().unwrap().len(), 1);

    assert!(
        crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone())
            .await
            .service_errors
            .is_empty()
    );
    assert!(reservation.exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn allocation_refuses_unverifiable_or_fully_delegated_ranges() {
    for (file, bytes) in [
        ("/etc/nsswitch.conf", "subid: sss\n"),
        ("/etc/subuid", "mallory:1000:4294966296\n"),
        ("/etc/subgid", "mallory:4294967294:3\n"),
    ] {
        let fixture = Fixture::new([]);
        fs::write(
            fixture.path("/etc/login.defs"),
            b"UID_MIN 1000\nUID_MAX 4294967295\n",
        )
        .unwrap();
        fs::write(fixture.path(file), bytes).unwrap();
        let reply = fixture
            .call("account.create", json!({"user": "alice"}))
            .await;
        assert!(reply["error"].is_object(), "{reply}");
        assert!(fixture.calls().is_empty());
        assert!(!fixture.path(HOME).exists());
    }
}

#[tokio::test]
async fn delete_accepts_agent_owned_home_from_interrupted_provisioning() {
    for mode in [0o700, 0o711] {
        let fixture = Fixture::new([]);
        let uid = if geteuid().as_raw() == 32005 {
            32006
        } else {
            32005
        };
        let owner = Owner { uid, gid: uid };
        fixture
            .ops
            .fs
            .private_directory(Path::new(STATE_DIR))
            .unwrap();
        let record = Account {
            disk_mb: None,
            state: State::Creating,
            pending_owner: Some(owner),
            database_cleanup_lock: None,
            database_cleanup_progress: mariadb::CleanupProgress::Pending,
        };
        fixture
            .ops
            .fs
            .write_atomic(RECORD, &encode(&record).unwrap(), 0o600, agent_owner())
            .unwrap();
        fs::create_dir(fixture.path(HOME)).unwrap();
        fs::set_permissions(fixture.path(HOME), fs::Permissions::from_mode(mode)).unwrap();
        fs::write(fixture.path("/home/alice/partial"), b"unfinished").unwrap();

        let reply = fixture
            .call("account.delete", json!({"user": "alice"}))
            .await;
        assert_eq!(reply["result"]["deleted"], true, "{reply}");
        assert!(!fixture.path(HOME).exists());
        assert!(!fixture.path(QUARANTINE).exists());
        assert!(!fixture.path(RECORD).exists());
    }
}

#[tokio::test]
async fn failed_recovery_service_keeps_deletion_journal_until_retry_succeeds() {
    for (service, recovery_codes) in [
        ("php8.3-fpm.service", vec![0, 0, 0, 0, 0, 0, 1]),
        ("nginx.service", vec![0, 0, 0, 1, 0, 0, 0]),
    ] {
        let mut fixture = Fixture::new(
            [0; 11]
                .into_iter()
                .chain(recovery_codes.clone())
                .chain(recovery_codes)
                .chain([0; 8]),
        );
        fixture.create().await;
        fixture.site();
        fs::write(fixture.path(POOL), b"[alice]\n").unwrap();
        fixture.interrupt_deletion_after("/etc/passwd");
        assert_eq!(
            fixture
                .call("account.delete", json!({"user": "alice", "force": true}))
                .await["error"]["code"],
            "internal"
        );
        let journal = fixture.ops.fs.journals().unwrap().pop().unwrap();
        let startup =
            crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
        assert!(
            startup
                .service_errors
                .iter()
                .any(|error| error.service == service)
        );
        fixture.ops.recovery = RecoveryHealth::new(startup);
        let health = fixture.call("system.info", json!({})).await;
        assert_eq!(health["result"]["health"]["status"], "degraded");
        assert_eq!(
            fixture.ops.fs.journals().unwrap(),
            std::slice::from_ref(&journal)
        );
        assert!(
            fixture
                .call("account.create", json!({"user": "bobby"}))
                .await["error"]
                .is_object()
        );
        assert_eq!(fixture.ops.fs.journals().unwrap(), [journal]);
        assert!(
            fixture
                .ops
                .recovery
                .report()
                .await
                .service_errors
                .iter()
                .any(|error| error.service == service)
        );
        assert!(fixture.path(HOME).is_dir());
        assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
        assert_eq!(fs::read(fixture.path(POOL)).unwrap(), b"[alice]\n");
        // The other affected service was reconciled even if nginx failed first.
        assert!(
            fixture
                .calls()
                .iter()
                .any(|call| call == &["/usr/bin/systemctl", "restart", "php8.3-fpm.service"])
        );
        let report =
            crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
        assert!(report.service_errors.is_empty());
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
        assert_eq!(
            fixture.calls().last().unwrap(),
            &[
                "/usr/bin/systemctl",
                "show",
                "--all",
                "--property=Job",
                "--property=ActiveState",
                "--property=Type",
                "--property=NotifyAccess",
                "--",
                "php8.3-fpm.service"
            ]
        );
    }
}

#[tokio::test]
async fn missing_required_home_keeps_recovery_pending_without_reactivating_services() {
    let fixture = Fixture::new([0; 11]);
    fixture.create().await;
    fixture.site();
    fs::write(fixture.path(POOL), b"[alice]\n").unwrap();
    fixture.interrupt_deletion_after("/etc/passwd");
    assert_eq!(
        fixture
            .call("account.delete", json!({"user": "alice", "force": true}))
            .await["error"]["code"],
        "internal"
    );
    let journal = fixture.ops.fs.journals().unwrap().pop().unwrap();
    let record: Value =
        serde_json::from_slice(&fixture.ops.fs.read_journal(&journal).unwrap()).unwrap();
    assert_eq!(record["account_deletion"]["home_required"], true);
    fs::remove_dir_all(fixture.path(QUARANTINE)).unwrap();
    assert!(!fixture.path(HOME).exists());
    let previous_calls = fixture.calls();
    for _ in 0..2 {
        assert!(
            fixture
                .call("account.create", json!({"user": "bobby"}))
                .await["error"]
                .is_object()
        );
        assert_eq!(
            fixture.ops.fs.journals().unwrap(),
            std::slice::from_ref(&journal)
        );
        assert_eq!(
            fixture.calls(),
            previous_calls,
            "no nginx or PHP-FPM reactivation without the required home"
        );
        assert!(fixture.ops.recovery.report().await.service_errors.iter().any(|error| error.message.contains("both missing") && error.message.contains(HOME)));
    }
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_some());
}

#[tokio::test]
async fn deletion_rollback_clears_journal_for_ready_account_with_no_home() {
    let fixture = Fixture::new([0; 15]);
    fixture.create().await;
    fixture.site();
    fs::remove_dir_all(fixture.path(HOME)).unwrap();
    assert!(!fixture.path(QUARANTINE).exists());
    fixture.fail_deletion_after("/etc/passwd");

    let reply = fixture
        .call("account.delete", json!({"user": "alice", "force": true}))
        .await;
    assert!(reply["error"].is_object(), "{reply}");
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert!(!fixture.path(HOME).exists());
    assert!(passwd_entry(&fixture.ops.fs, "alice").unwrap().is_some());
    assert_eq!(fs::read(fixture.path(SITE)).unwrap(), USER_CONFIG);
    assert_eq!(
        fixture
            .call("account.suspend", json!({"user": "alice"}))
            .await["result"]["suspended"],
        true
    );
}

#[tokio::test]
async fn creating_account_without_a_home_can_roll_back_and_then_be_deleted() {
    let fixture = Fixture::new([1]);
    assert_eq!(
        fixture
            .call("account.create", json!({"user": "alice"}))
            .await["error"]["code"],
        "command_failed"
    );
    assert!(!fixture.path(HOME).exists());
    fixture.interrupt_deletion_after("/etc/passwd");
    assert_eq!(
        fixture
            .call("account.delete", json!({"user": "alice"}))
            .await["error"]["code"],
        "internal"
    );
    let journal = fixture.ops.fs.journals().unwrap().pop().unwrap();
    let record: Value =
        serde_json::from_slice(&fixture.ops.fs.read_journal(&journal).unwrap()).unwrap();
    assert_eq!(record["account_deletion"]["home_required"], false);
    let report = crate::config_txn::recover(fixture.ops.fs.clone(), fixture.runner.clone()).await;
    assert!(report.service_errors.is_empty());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert!(!fixture.path(HOME).exists());
    assert_eq!(
        fixture
            .call("account.delete", json!({"user": "alice"}))
            .await["result"]["deleted"],
        true
    );
    assert!(!fixture.path(RECORD).exists());
}

#[tokio::test]
async fn rollback_removes_surviving_supplementary_memberships_and_reports_them() {
    let fixture = Fixture::new([0]);
    fixture.create().await;
    let primary = fs::read_to_string(fixture.path("/etc/group")).unwrap();
    fs::write(
        fixture.path("/etc/group"),
        format!("{primary}extra:x:234:alice,mallory\n"),
    )
    .unwrap();
    fs::write(
        fixture.path("/etc/gshadow"),
        b"extra:!:alice,mallory:alice,mallory\n",
    )
    .unwrap();
    fs::set_permissions(
        fixture.path("/etc/gshadow"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    fixture.fail_deletion_after("/etc/passwd");
    assert_eq!(
        fixture
            .call("account.delete", json!({"user": "alice"}))
            .await["error"]["code"],
        "internal"
    );
    identity::verify(&fixture.ops.fs, "alice", account_owner()).unwrap();
    assert_eq!(
        fs::read_to_string(fixture.path("/etc/group")).unwrap(),
        format!("{primary}extra:x:234:mallory\n")
    );
    assert_eq!(
        fs::read(fixture.path("/etc/gshadow")).unwrap(),
        b"extra:!:mallory:mallory\n"
    );
    assert!(
        fixture
            .ops
            .recovery
            .report()
            .await
            .service_errors
            .iter()
            .any(|error| error.message.contains("extra (gid 234)")
                && error.message.contains("not restored"))
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}
