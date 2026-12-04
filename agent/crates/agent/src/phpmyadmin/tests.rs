use std::{
    fs,
    future::Future,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    pin::Pin,
    process::ExitStatus,
    sync::{Arc, Mutex as StdMutex},
};

use ring::digest::{SHA256, digest};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    task::JoinHandle,
};

use super::*;
use crate::{
    command::{Command, CommandRunner, RealRunner, test_support::FakeRunner},
    config_txn::RecoveryHealth,
    dispatch_with_context,
};

const VERSION: &str = "5.2.3";
const FILENAME: &str = "phpMyAdmin-5.2.3-all-languages.tar.gz";
const ARCHIVE: &[u8] = b"fake vendor archive";
const ACTIVE: &str = "Job=\nActiveState=active\nType=notify\nNotifyAccess=main\n";
static INSTALL_RPC_TEST: Mutex<()> = Mutex::const_new(());

fn root(runner: Arc<dyn CommandRunner>) -> (tempfile::TempDir, Operations) {
    let root = tempfile::tempdir().unwrap();
    for directory in [
        "opt/lpanel",
        "etc/php/8.3/fpm/pool.d",
        "usr/sbin",
        "run/php",
        "var/lib/lpanel/backups",
    ] {
        fs::create_dir_all(root.path().join(directory)).unwrap();
    }
    fs::set_permissions(
        root.path().join("var/lib/lpanel/backups"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    fs::write(root.path().join("usr/sbin/php-fpm8.3"), b"").unwrap();
    let ops = Operations::new(
        FsRoot::new(root.path()).unwrap(),
        runner,
        RecoveryHealth::default(),
    );
    (root, ops)
}

fn output(status: i32, stdout: impl Into<Vec<u8>>) -> Output {
    Output {
        status: ExitStatus::from_raw(status << 8),
        stdout: stdout.into(),
        stderr: Vec::new(),
    }
}

struct Vendor {
    archive: Vec<u8>,
    checksum: String,
    fingerprint: &'static str,
    commands: StdMutex<Vec<Command>>,
}

impl Vendor {
    fn new(sha256: &[u8]) -> Self {
        Self::with_fingerprint(sha256, RELEASE_FINGERPRINT)
    }

    fn with_fingerprint(sha256: &[u8], fingerprint: &'static str) -> Self {
        Self {
            archive: ARCHIVE.to_vec(),
            checksum: format!("{}  {FILENAME}\n", HEXLOWER.encode(sha256)),
            fingerprint,
            commands: StdMutex::default(),
        }
    }

    fn programs(&self) -> Vec<String> {
        self.commands
            .lock()
            .unwrap()
            .iter()
            .map(|command| command.program.to_str().unwrap().to_owned())
            .collect()
    }
}

impl CommandRunner for Vendor {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            self.commands.lock().unwrap().push(command.clone());
            let args = &command.args;
            let stdout = match command.program.to_str().unwrap() {
                "/usr/bin/getent" => match args[2].to_str().unwrap() {
                    "passwd" => format!(
                        "{PMA_USER}:x:{}:{}::/nonexistent:/usr/sbin/nologin\n",
                        worker().uid,
                        worker().gid,
                    )
                    .into_bytes(),
                    "group" => format!("{PMA_USER}:x:{}:\n", worker().gid).into_bytes(),
                    database => panic!("unexpected getent database {database}"),
                },
                "/usr/bin/prlimit" => {
                    assert_eq!(args[1..3], ["--", "/usr/bin/curl"]);
                    let limit = if args.last().unwrap().to_str().unwrap().ends_with(".sha256") {
                        1024
                    } else if args.last().unwrap().to_str().unwrap().ends_with(".asc") {
                        16 * 1024
                    } else {
                        MAX_ARCHIVE_SIZE
                    };
                    assert_eq!(args[0], format!("--fsize={limit}:{limit}").as_str());
                    let args = &args[3..];
                    assert_eq!(args[..3], ["--disable", "--proto", "=https"]);
                    let url =
                        format!("https://files.phpmyadmin.net/phpMyAdmin/{VERSION}/{FILENAME}");
                    let output = args.iter().position(|arg| arg == "--output").unwrap() + 1;
                    if args.last().unwrap() == format!("{url}.sha256").as_str() {
                        assert_eq!(args[output], "-");
                        self.checksum.clone().into_bytes()
                    } else if args.last().unwrap() == format!("{url}.asc").as_str() {
                        fs::write(&args[output], b"fixture signature")?;
                        Vec::new()
                    } else {
                        assert_eq!(args.last().unwrap(), url.as_str());
                        fs::write(&args[output], &self.archive)?;
                        Vec::new()
                    }
                }
                "/usr/bin/gpgv" => {
                    assert_eq!(fs::read(&args[3])?, RELEASE_KEY);
                    format!(
                        "[GNUPG:] VALIDSIG {0} 2025-10-08 1 0 4 0 1 10 00 {0}\n",
                        self.fingerprint
                    )
                    .into_bytes()
                }
                "/usr/bin/tar" => {
                    assert!(args.iter().any(|arg| arg == "--no-same-owner"));
                    assert!(args.iter().any(|arg| arg == "--keep-old-files"));
                    // Use the actual tar CLI on synthetic data to catch
                    // incompatible flags. All vendor and PHP calls are stubbed.
                    return RealRunner.run(command).await;
                }
                "/usr/bin/php" => {
                    assert_eq!(args[..2], ["-n", "-l"]);
                    assert!(Path::new(&args[2]).is_file());
                    Vec::new()
                }
                program => panic!("unexpected command {program}"),
            };
            Ok(output(0, stdout))
        })
    }
}

fn owner() -> Owner {
    Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    }
}

#[test]
fn reclaims_abandoned_stages_without_touching_live_or_unrelated_paths() {
    let (root, ops) = root(Arc::new(FakeRunner::new([])));
    let store = ops.fs.phpmyadmin_store().unwrap();
    let tools = root.path().join(PMA_ROOT.trim_start_matches('/'));
    let live = store.stage().unwrap();
    let abandoned = store.stage().unwrap().keep();
    fs::write(abandoned.join("archive"), b"unfinished download").unwrap();
    let release = tools.join(VERSION);
    fs::create_dir(&release).unwrap();
    let link = tools.join(".stage-Link");
    symlink(&release, &link).unwrap();
    fs::write(tools.join(".stage-file"), b"unrelated file").unwrap();
    store
        .reclaim_stages(Some(live.path()), Instant::now() + Duration::from_secs(5))
        .unwrap();
    assert!(!abandoned.exists());
    assert!(live.path().is_dir());
    assert!(release.is_dir());
    assert!(link.is_symlink());
    assert!(tools.join(".stage-file").is_file());
}

#[tokio::test]
async fn bad_checksum_leaves_the_active_release_and_skips_extraction() {
    let vendor = Arc::new(Vendor::new(&[0; 32]));
    let (root, ops) = root(vendor.clone());
    let store = ops.fs.phpmyadmin_store().unwrap();
    let tools = root.path().join(PMA_ROOT.trim_start_matches('/'));
    symlink("5.2.2", tools.join("current")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let err = stage_release(&ops, &store, VERSION, owner(), deadline)
        .await
        .unwrap_err();
    assert_eq!(err.message, "phpMyAdmin archive SHA-256 mismatch");
    assert_eq!(vendor.programs(), ["/usr/bin/prlimit", "/usr/bin/prlimit"]);
    assert_eq!(
        fs::read_link(tools.join("current")).unwrap(),
        Path::new("5.2.2")
    );
    assert_eq!(fs::read_dir(&tools).unwrap().count(), 1);
}

#[tokio::test]
async fn download_failures_identify_the_artifact_and_size_limit() {
    let mut killed = output(0, "");
    killed.status = ExitStatus::from_raw(Signal::SIGXFSZ as i32);
    let runner = Arc::new(FakeRunner::new([
        Ok(output(22, "")),
        Ok(output(63, "")),
        Ok(killed),
        Ok(output(0, vec![b'x'; 1025])),
    ]));
    let (_root, ops) = root(runner);
    let deadline = Instant::now() + Duration::from_secs(5);
    for expected in [
        "download phpMyAdmin checksum failed with exit status: 22",
        "phpMyAdmin checksum download exceeds the size limit",
        "phpMyAdmin checksum download exceeds the size limit",
        "phpMyAdmin checksum download exceeds the size limit",
    ] {
        let error = curl(
            &ops,
            "checksum",
            "https://files.phpmyadmin.net/test.sha256",
            1024,
            "-".as_ref(),
            deadline,
        )
        .await
        .unwrap_err();
        assert!(matches!(error.code, ErrorCode::CommandFailed));
        assert_eq!(error.message, expected);
    }
    assert_eq!(
        published_hash(b"invalid", FILENAME).unwrap_err().message,
        "invalid phpMyAdmin published SHA-256"
    );
}

#[tokio::test]
async fn mismatched_pgp_fingerprint_prevents_extraction() {
    let vendor = Arc::new(Vendor::with_fingerprint(
        digest(&SHA256, ARCHIVE).as_ref(),
        "0000000000000000000000000000000000000000",
    ));
    let (_root, ops) = root(vendor.clone());
    let store = ops.fs.phpmyadmin_store().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let err = stage_release(&ops, &store, VERSION, owner(), deadline)
        .await
        .unwrap_err();
    assert_eq!(
        err.message,
        "phpMyAdmin release signing fingerprint mismatch"
    );
    assert!(
        !vendor
            .programs()
            .iter()
            .any(|program| program == "/usr/bin/tar")
    );
}

#[tokio::test]
async fn verifies_primary_and_subkey_signatures_and_reports_safe_gpg_failures() {
    let subkey = "1234567890123456789012345678901234567890";
    let status = format!("[GNUPG:] VALIDSIG {subkey} 2025-10-07 1759869786 0 4 0 1 10 00");
    let cases = [
        (0, format!("{status} {RELEASE_FINGERPRINT}\n"), None),
        (0, status.replace(subkey, RELEASE_FINGERPRINT), None),
        (
            0,
            format!("{status} {subkey}\n"),
            Some("phpMyAdmin release signing fingerprint mismatch"),
        ),
        (
            0,
            status.clone(),
            Some("phpMyAdmin release signing fingerprint mismatch"),
        ),
        (
            0,
            format!("[GNUPG:] VALIDSIG {RELEASE_FINGERPRINT}"),
            Some("phpMyAdmin release signing fingerprint mismatch"),
        ),
        (
            2,
            format!("{status} {RELEASE_FINGERPRINT}\n[GNUPG:] NO_PUBKEY {subkey}"),
            Some("phpMyAdmin release signing key is missing from the pinned keyring"),
        ),
        (
            1,
            "[GNUPG:] BADSIG untrusted key identifier and user ID".into(),
            Some("phpMyAdmin release signature is invalid"),
        ),
        (
            2,
            "[GNUPG:] NODATA 1".into(),
            Some("phpMyAdmin release signature could not be read"),
        ),
    ];
    let (_root, ops) = root(Arc::new(FakeRunner::new(cases.iter().map(
        |(code, status, _)| {
            let mut output = output(*code, status.as_bytes());
            output.stderr = b"untrusted gpgv diagnostics".to_vec();
            Ok(output)
        },
    ))));
    let home = Path::new("/staged");
    for (_, _, expected) in cases {
        let result = verify_release_signature(
            &ops,
            home,
            &home.join("release.gpg"),
            &home.join("archive.asc"),
            &home.join(FILENAME),
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        match expected {
            Some(expected) => {
                let error = result.unwrap_err();
                assert!(matches!(error.code, ErrorCode::CommandFailed));
                assert_eq!(error.message, expected);
            }
            None => result.unwrap(),
        }
    }
}

#[tokio::test]
async fn failed_extraction_reaches_the_rpc_and_journal_without_logging_command_output() {
    let _install_test = INSTALL_RPC_TEST.lock().await;
    let vendor = Arc::new(Vendor::new(digest(&SHA256, ARCHIVE).as_ref()));
    let (root, ops) = root(vendor);
    let log_path = root.path().join("agent.log");
    let log = fs::File::create(&log_path).unwrap();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || log.try_clone().unwrap())
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    let request =
        br#"{"id":"private-request-id","op":"tools.phpmyadmin.install","params":{"version":"5.2.3"}}"#;
    // Use the same dispatcher as the Unix socket.
    let response =
        dispatch_with_context(request, Instant::now() + Duration::from_secs(5), &ops).await;
    let error = response.error.unwrap();
    assert!(matches!(error.code, ErrorCode::CommandFailed));
    assert_eq!(
        error.message,
        "extract phpMyAdmin release archive failed with exit status: 2"
    );
    let rebuild = br#"{"id":"rebuild","op":"system.rebuild","params":{"accounts":[{"user":"alice","suspended":"private-rebuild-value"}],"sites":[]}}"#;
    let response =
        dispatch_with_context(rebuild, Instant::now() + Duration::from_secs(5), &ops).await;
    assert!(matches!(
        response.error.unwrap().code,
        ErrorCode::Validation
    ));
    let log = fs::read_to_string(log_path).unwrap();
    assert!(log.contains("operation=\"tools.phpmyadmin.install\""));
    assert!(log.contains("code=\"command_failed\""));
    assert!(log.contains(&error.message));
    assert!(log.contains("operation=\"system.rebuild\" code=\"validation\""));
    assert!(log.contains("accounts: invalid rebuild entry"));
    assert!(!log.contains("private-request-id"));
    assert!(!log.contains("private-rebuild-value"));
    assert!(!log.contains("tar:"));
}

#[tokio::test]
async fn verified_release_is_staged_with_a_private_config_then_activated() {
    let fixture = tempfile::tempdir().unwrap();
    let name = "phpMyAdmin-5.2.3-all-languages";
    let package = fixture.path().join(name);
    fs::create_dir(&package).unwrap();
    fs::write(package.join("index.php"), b"<?php // fixture").unwrap();
    let archive = fixture.path().join(FILENAME);
    let command = Command::new("/usr/bin/tar", Duration::from_secs(5)).args([
        "-czf".as_ref(),
        archive.as_os_str(),
        "-C".as_ref(),
        fixture.path().as_os_str(),
        name.as_ref(),
    ]);
    assert!(RealRunner.run(&command).await.unwrap().status.success());
    let archive = fs::read(archive).unwrap();
    let vendor = Arc::new(Vendor {
        checksum: format!(
            "{}  {FILENAME}\n",
            HEXLOWER.encode(digest(&SHA256, &archive).as_ref())
        ),
        archive,
        ..Vendor::new(&[0; 32])
    });
    let (root, ops) = root(vendor.clone());
    let store = ops.fs.phpmyadmin_store().unwrap();
    let tools = root.path().join(PMA_ROOT.trim_start_matches('/'));
    fs::create_dir(tools.join("5.2.2")).unwrap();
    symlink("5.2.2", tools.join("current")).unwrap();
    let previous = store.current().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let (_work, package) = stage_release(&ops, &store, VERSION, owner(), deadline)
        .await
        .unwrap();
    assert_eq!(
        vendor.programs(),
        [
            "/usr/bin/prlimit",
            "/usr/bin/prlimit",
            "/usr/bin/prlimit",
            "/usr/bin/gpgv",
            "/usr/bin/tar",
            "/usr/bin/php"
        ]
    );
    let config = package.join("config.inc.php");
    assert_eq!(fs::metadata(&config).unwrap().mode() & 0o7777, 0o640);
    let config = fs::read_to_string(config).unwrap();
    let secret = config
        .split_once("hex2bin('")
        .unwrap()
        .1
        .split_once('\'')
        .unwrap()
        .0;
    assert_eq!(HEXLOWER.decode(secret.as_bytes()).unwrap().len(), 32);
    assert!(config.contains("'auth_type' => 'signon'"));
    assert!(config.contains("['AllowArbitraryServer'] = false"));
    assert!(config.contains("'path' => '/phpmyadmin'"));
    assert!(config.contains("['TempDir'] = '/var/lib/lpanel/pma-tmp'"));

    store.publish_release(VERSION, &package).unwrap();
    assert_eq!(store.current().unwrap(), previous);
    store
        .switch_current(previous.as_deref(), Some(VERSION))
        .unwrap();
    assert_eq!(store.current().unwrap().as_deref(), Some(VERSION));
    assert!(store.has_release(VERSION, owner()).unwrap());
    assert!(tools.join("5.2.2").is_dir());
}

#[test]
fn publishing_a_release_cannot_activate_a_dangling_current_link() {
    let (root, ops) = root(Arc::new(FakeRunner::new([])));
    let store = ops.fs.phpmyadmin_store().unwrap();
    let stage = store.stage().unwrap();
    let package = stage.path().join("package");
    fs::create_dir(&package).unwrap();
    store.switch_current(None, Some(VERSION)).unwrap();
    assert!(store.publish_release(VERSION, &package).is_err());
    assert!(package.is_dir());
    assert!(
        !root
            .path()
            .join(PMA_ROOT.trim_start_matches('/'))
            .join(VERSION)
            .exists()
    );
}

#[tokio::test]
async fn unsuccessful_pool_validation_preserves_acl_and_restores_previous_pool() {
    let runner = Arc::new(FakeRunner::new([
        Ok(output(0, ACTIVE)),
        Ok(output(0, "")),
        Ok(output(1, "")),
        Ok(output(0, "")),
    ]));
    let (root, ops) = root(runner.clone());
    let path = root.path().join("etc/php/8.3/fpm/pool.d/lpanel-pma.conf");
    let previous_pool = [POOL_MARKER, b"; previous configuration\n"].concat();
    fs::write(&path, &previous_pool).unwrap();
    let state = root.path().join("var/lib/lpanel");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut txn = pool_transaction(&ops, deadline).await.unwrap();
    let store = ops.fs.phpmyadmin_store().unwrap();
    txn.set_phpmyadmin_activation(capture(&ops.fs, &store));
    let err = txn
        .apply(runner.clone(), deadline, ops.recovery.clone())
        .await
        .map_err(config_error)
        .unwrap_err();
    assert!(matches!(err.code, ErrorCode::ConfigTestFailed));
    assert_eq!(
        err.message,
        "config test command \"/usr/sbin/php-fpm8.3\" failed with exit status: 1"
    );
    assert_eq!(fs::read(path).unwrap(), previous_pool);
    assert_eq!(fs::metadata(&state).unwrap().mode() & 0o777, 0o700);
    assert_eq!(
        rustix::fs::getxattr(&state, "system.posix_acl_access", &mut [0_u8; 128]),
        Err(rustix::io::Errno::NODATA)
    );
    assert!(!state.join("pma-tmp").exists());
    assert!(ops.fs.journals().unwrap().is_empty());
    assert_eq!(store.current().unwrap(), None);
    let calls = runner.calls();
    assert_eq!(calls.len(), 4);
    for call in &calls[2..] {
        assert_eq!(call.program, "/usr/sbin/php-fpm8.3");
        assert_eq!(call.args, ["-t"]);
    }
}

#[tokio::test]
async fn migrates_an_uninstalled_pool_and_verifies_the_replacement_over_fastcgi() {
    let runner = Arc::new(FakeRunner::new([
        Ok(output(
            1,
            "Job=\nActiveState=inactive\nLoadState=not-found\n",
        )),
        Ok(output(0, "8.5\n")),
        Ok(output(0, ACTIVE)),
        Ok(output(0, "")),
        Ok(output(0, "")),
        Ok(output(0, "")),
        Ok(output(0, ACTIVE)),
        Ok(output(0, "")),
        Ok(output(0, ACTIVE)),
    ]));
    let (root, ops) = root(runner.clone());
    fs::remove_dir_all(root.path().join("etc/php/8.3")).unwrap();
    fs::remove_file(root.path().join("usr/sbin/php-fpm8.3")).unwrap();
    fs::create_dir_all(root.path().join("etc/php/8.5/fpm/pool.d")).unwrap();
    fs::write(root.path().join("usr/sbin/php-fpm8.5"), b"").unwrap();
    let old_pool = root.path().join("etc/php/8.2/fpm/pool.d/lpanel-pma.conf");
    fs::create_dir_all(old_pool.parent().unwrap()).unwrap();
    fs::write(&old_pool, POOL).unwrap();
    let store = ops.fs.phpmyadmin_store().unwrap();
    let readiness = respond_to_probe(&ops.fs, VERSION, None);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut txn = pool_transaction(&ops, deadline).await.unwrap();
    txn.set_phpmyadmin_activation(capture(&ops.fs, &store));
    txn.apply(runner.clone(), deadline, ops.recovery.clone())
        .await
        .unwrap();
    readiness.await.unwrap();
    assert_eq!(store.current().unwrap().as_deref(), Some(VERSION));
    assert!(!old_pool.exists());
    assert_eq!(
        fs::read_to_string(root.path().join("etc/php/8.5/fpm/pool.d/lpanel-pma.conf")).unwrap(),
        POOL
    );
    let calls = runner.calls();
    assert_eq!(calls[0].args.last().unwrap(), "php8.2-fpm.service");
    assert_eq!(calls[1].program, "/usr/bin/php");
    assert_eq!(calls[5].args, ["start", STORAGE_UNIT]);
    assert_eq!(calls[4].program, "/usr/sbin/php-fpm8.5");
    assert_eq!(calls[7].args, ["reload", "--", "php8.5-fpm.service"]);
}

#[tokio::test]
async fn a_fresh_install_skips_a_site_default_older_than_phpmyadmin_requires() {
    let runner = Arc::new(FakeRunner::new([Ok(output(0, ACTIVE))]));
    let (root, ops) = root(runner.clone());
    fs::create_dir_all(root.path().join("etc/php/7.1/fpm/pool.d")).unwrap();
    fs::write(root.path().join("usr/sbin/php-fpm7.1"), b"").unwrap();
    let default = ops.fs.system_path(crate::php_versions::DEFAULT_PATH);
    fs::create_dir_all(default.parent().unwrap()).unwrap();
    fs::write(&default, b"7.1\n").unwrap();

    pool_transaction(&ops, Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();

    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].program, "/usr/bin/systemctl");
    assert_eq!(calls[0].args.last().unwrap(), "php8.3-fpm.service");
    assert_eq!(fs::read(&default).unwrap(), b"7.1\n");
}

#[tokio::test]
async fn reports_unavailable_default_php_fpm_and_an_unsettled_unit() {
    let runner = Arc::new(FakeRunner::new([
        Ok(output(0, "8.5")),
        Ok(output(0, "8.5")),
        Ok(output(0, ACTIVE.replace("Job=", "Job=42"))),
    ]));
    let (root, ops) = root(runner);
    fs::create_dir_all(root.path().join("etc/php/8.5/fpm/pool.d")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let error = default_fpm_version(&ops, deadline).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::NotFound));
    assert_eq!(
        error.message,
        "PHP-FPM binary for the default PHP 8.5 is missing"
    );

    fs::write(root.path().join("usr/sbin/php-fpm8.5"), b"").unwrap();
    let Err(error) = pool_transaction(&ops, deadline).await else {
        panic!("an unsettled systemd unit must not be modified");
    };
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert_eq!(
        error.message,
        "could not confirm settled state for php8.5-fpm.service"
    );
    assert!(
        !root
            .path()
            .join("etc/php/8.5/fpm/pool.d/lpanel-pma.conf")
            .exists()
    );
}

fn capture(fs: &FsRoot, store: &PhpMyAdminStore) -> Activation {
    Activation::capture(fs, store, VERSION.into(), worker(), None).unwrap()
}

pub(crate) fn worker() -> Owner {
    Owner {
        uid: 50_001 + geteuid().as_raw() % 2,
        gid: 50_003,
    }
}

pub(crate) fn respond_to_probe(
    fs: &FsRoot,
    response_version: &str,
    previous: Option<&str>,
) -> JoinHandle<()> {
    let socket = fs.system_path(SOCKET);
    let listener = UnixListener::bind(socket).unwrap();
    let current = fs.system_path(PMA_ROOT).join("current");
    let response_version = response_version.to_owned();
    let previous = previous.map(PathBuf::from);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0; 24];
            if stream.read_exact(&mut prefix).await.is_err() {
                // The existing pool and service apply can both check connectivity.
                continue;
            }
            assert_eq!(&prefix[..4], &[1, 1, 0, 1]);
            assert_eq!(&prefix[16..20], &[1, 4, 0, 1]);
            let len = u16::from_be_bytes([prefix[20], prefix[21]]) as usize;
            let mut params = vec![0; len + 16];
            stream.read_exact(&mut params).await.unwrap();
            let root = format!("DOCUMENT_ROOT{PMA_ROOT}/{VERSION}");
            assert!(
                params
                    .windows(root.len())
                    .any(|window| window == root.as_bytes())
            );
            let script = format!("SCRIPT_FILENAME{PMA_ROOT}/{VERSION}/index.php");
            assert!(
                params
                    .windows(script.len())
                    .any(|window| window == script.as_bytes())
            );
            assert_eq!(fs::read_link(&current).ok(), previous);
            let body = format!(
                "Status: 302 Found\r\nLocation: https://pma-{response_version}.invalid/phpmyadmin/lpanel-signon.php\r\n\r\n"
            );
            let mut response = vec![1, 6, 0, 1, 0, body.len() as u8, 0, 0];
            response.extend(body.bytes());
            response.extend([1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            stream.write_all(&response).await.unwrap();
            return;
        }
    })
}

#[tokio::test]
async fn wrong_release_response_rolls_back_acl_even_with_an_already_running_pool() {
    let runner = Arc::new(FakeRunner::new([
        Ok(output(0, ACTIVE)),
        Ok(output(0, "")),
        Ok(output(0, "")),
        Ok(output(0, "")),
    ]));
    let (root, ops) = root(runner.clone());
    let path = root.path().join("etc/php/8.3/fpm/pool.d/lpanel-pma.conf");
    fs::write(path, POOL).unwrap();
    let state = root.path().join("var/lib/lpanel");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let store = ops.fs.phpmyadmin_store().unwrap();
    store.switch_current(None, Some("5.2.2")).unwrap();
    let readiness = respond_to_probe(&ops.fs, "5.2.2", Some("5.2.2"));
    let lock_deadline = Instant::now() + Duration::from_secs(5);
    let guard = ConfigGuard::acquire(&ops.fs, runner.as_ref(), lock_deadline, &ops.recovery)
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut txn = pool_transaction(&ops, deadline).await.unwrap();
    txn.set_phpmyadmin_activation(capture(&ops.fs, &store));
    let error = txn
        .apply_locked(&guard, runner.as_ref(), deadline, &ops.recovery)
        .await
        .unwrap_err();
    assert!(
        matches!(error, ConfigError::PhpSocketState { .. }),
        "{error:?}"
    );
    readiness.await.unwrap();
    assert_eq!(store.current().unwrap().as_deref(), Some("5.2.2"));
    assert_eq!(fs::metadata(state).unwrap().mode() & 0o777, 0o700);
    assert!(ops.fs.journals().unwrap().is_empty());
    assert_eq!(runner.calls().len(), 4);
}

#[test]
fn readiness_requires_a_successful_signon_redirect_only() {
    let target = "https://pma-5.2.3.invalid/phpmyadmin/lpanel-signon.php";
    let valid = format!("Status: 302 Found\r\nLocation: {target}\r\n\r\n");
    assert!(is_signon_redirect(valid.as_bytes(), target));
    for invalid in [
        valid.replace("302 Found", "503 Unavailable"),
        valid.replace("lpanel-signon.php", "index.php"),
        format!("{valid}<h1>PHP error</h1>"),
        format!("Status: 302 Found\r\nLocation: {target}\r\nLocation: /other\r\n\r\n"),
    ] {
        assert!(!is_signon_redirect(invalid.as_bytes(), target));
    }
}

#[tokio::test]
async fn agent_dispatch_rejects_untrusted_install_parameters() {
    let runner = Arc::new(FakeRunner::new([]));
    let (_root, ops) = root(runner.clone());
    let request =
        br#"{"id":"pma","op":"tools.phpmyadmin.install","params":{"version":"../5.2.3"}}"#;
    let response =
        dispatch_with_context(request, Instant::now() + Duration::from_secs(5), &ops).await;
    assert_eq!(
        serde_json::to_value(response).unwrap()["error"]["code"],
        "validation"
    );
    assert!(runner.calls().is_empty());
}

#[tokio::test]
async fn status_only_reports_the_committed_version_after_installation_settles() {
    let _install_test = INSTALL_RPC_TEST.lock().await;
    let runner = Arc::new(FakeRunner::new([Ok(output(0, ""))]));
    let (_root, ops) = root(runner.clone());
    let deadline = || Instant::now() + Duration::from_secs(5);
    let request = br#"{"id":"pma","op":"tools.phpmyadmin.status","params":{}}"#;
    let response = dispatch_with_context(request, deadline(), &ops).await;
    assert_eq!(
        serde_json::to_value(response).unwrap()["result"],
        json!({"version": null})
    );
    let store = ops.fs.phpmyadmin_store().unwrap();
    store.switch_current(None, Some(VERSION)).unwrap();
    let lock = ops.fs.lock_configuration().unwrap();
    let response = dispatch_with_context(request, deadline(), &ops).await;
    assert_eq!(
        serde_json::to_value(response).unwrap()["error"]["code"],
        "conflict"
    );
    drop(lock);
    let journal = ops.fs.create_journal(b"{}", false).unwrap();
    assert!(matches!(
        status(&ops, &Map::new(), deadline()).await,
        Err(ResponseError {
            code: ErrorCode::Conflict,
            ..
        })
    ));
    ops.fs.remove_file(&journal).unwrap();
    let lock = INSTALL_LOCK.lock().await;
    assert!(matches!(
        status(&ops, &Map::new(), deadline()).await,
        Err(ResponseError {
            code: ErrorCode::Conflict,
            ..
        })
    ));
    drop(lock);
    let response = dispatch_with_context(request, deadline(), &ops).await;
    assert_eq!(
        serde_json::to_value(response).unwrap()["result"],
        json!({"version": VERSION})
    );
    let expired = json!({"version": VERSION, "dispatch_deadline_ns": 1});
    assert!(matches!(
        install(&ops, expired.as_object().unwrap(), deadline()).await,
        Err(error) if error.message.contains("timed out")
    ));
    assert_eq!(runner.calls().len(), 1);
    assert_eq!(runner.calls()[0].args, ["check-phpmyadmin"]);
}

#[tokio::test]
async fn failed_mount_restores_existing_directory_and_keeps_the_previous_pool_running() {
    let runner = Arc::new(FakeRunner::new([
        Ok(output(0, ACTIVE)),
        Ok(output(0, "")),
        Ok(output(0, "")),
        Ok(output(1, "")),
        Ok(output(0, "")),
        Ok(output(0, "")),
    ]));
    let (root, ops) = root(runner.clone());
    let state = root.path().join("var/lib/lpanel");
    let temp = state.join("pma-tmp");
    fs::create_dir(&temp).unwrap();
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o700)).unwrap();
    let previous_session = temp.join("sess_previous");
    fs::write(&previous_session, b"existing session").unwrap();
    if geteuid().is_root() {
        std::os::unix::fs::chown(&temp, Some(worker().uid), Some(worker().gid)).unwrap();
    }
    let before = fs::metadata(&temp).unwrap();
    let pool = root.path().join("etc/php/8.3/fpm/pool.d/lpanel-pma.conf");
    let previous_pool = [POOL_MARKER, b"; previous configuration\n"].concat();
    fs::write(&pool, &previous_pool).unwrap();
    let store = ops.fs.phpmyadmin_store().unwrap();
    store.switch_current(None, Some("5.2.2")).unwrap();
    let socket = ops.fs.system_path(SOCKET);
    let _previous_socket = UnixListener::bind(&socket).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut txn = pool_transaction(&ops, deadline).await.unwrap();
    txn.set_phpmyadmin_activation(capture(&ops.fs, &store));
    let err = txn
        .apply(runner.clone(), deadline, ops.recovery.clone())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ConfigError::CommandExit {
            phase: "mount phpMyAdmin storage",
            ..
        }
    ));
    let after = fs::metadata(&temp).unwrap();
    assert_eq!(
        (after.uid(), after.gid(), after.mode()),
        (before.uid(), before.gid(), before.mode())
    );
    assert_eq!(fs::read(previous_session).unwrap(), b"existing session");
    assert_eq!(fs::read(pool).unwrap(), previous_pool);
    assert_eq!(store.current().unwrap().as_deref(), Some("5.2.2"));
    assert!(ops.fs.journals().unwrap().is_empty());
    assert!(UnixStream::connect(socket).await.is_ok());
    let calls = runner.calls();
    assert_eq!(calls.len(), 6);
    assert_eq!(calls[3].args, ["start", STORAGE_UNIT]);
    assert_eq!(calls[4].args, ["start", UNMOUNT_UNIT]);
    assert_eq!(calls[5].args, ["-t"]);
}

#[test]
fn only_the_capped_storage_is_used_for_php_temporary_files() {
    for setting in [
        "php_admin_value[session.save_handler] = files".to_owned(),
        format!("php_admin_value[open_basedir] = {PMA_ROOT}:{PMA_STATE}/pma-tmp"),
        format!("php_admin_value[session.save_path] = {PMA_STATE}/pma-tmp"),
        format!("php_admin_value[upload_tmp_dir] = {PMA_STATE}/pma-tmp"),
        format!("php_admin_value[sys_temp_dir] = {PMA_STATE}/pma-tmp"),
        "listen.backlog = 16".to_owned(),
        "pm.max_children = 16".to_owned(),
        "request_terminate_timeout = 60s".to_owned(),
        "request_terminate_timeout_track_finished = yes".to_owned(),
    ] {
        assert!(
            POOL.lines().any(|line| line == setting),
            "missing {setting}"
        );
    }
}
