use std::{
    fmt::Write as _,
    future::Future,
    os::unix::process::ExitStatusExt,
    pin::Pin,
    process::ExitStatus,
    sync::{Arc, Mutex},
};

use tempfile::TempDir;

use super::repository::{LEGACY_PREFERENCES, ONDREJ_PPA, SURY_KEY};
use super::*;
use crate::{
    command::{CommandRunner, MAX_CAPTURE_BYTES, test_support::FakeRunner},
    config_txn::RecoveryHealth,
    fs_root::{COMMIT_GUARD_EXTENSION, JOURNAL_DIR, TransactionWrite},
};
use std::collections::BTreeSet;

const POLICY: &str = "Package files:\n 500 http://security.ubuntu.com/ubuntu resolute-security/main amd64 Packages\n     release o=Ubuntu,a=resolute-security,n=resolute,c=main,b=amd64\n 500 https://example.net/ubuntu resolute/main amd64 Packages\n     release o=Example,a=resolute,n=resolute,c=main,b=amd64\n";
const NAMES: &str = "php8.5-fpm - PHP FPM\nphp8.4-fpm - PHP FPM\nphp8.1-fpm - PHP FPM\n";
const OFFERS: &str = " php8.5-fpm | 8.5.9-1+ubuntu3 | https://ppa.launchpadcontent.net/ondrej/php/ubuntu resolute/main amd64 Packages\n php8.5-fpm | 8.5.4-1ubuntu1 | http://security.ubuntu.com/ubuntu resolute-security/main amd64 Packages\n php8.4-fpm | 8.4.1-1 | https://ppa.launchpadcontent.net/ondrej/php/ubuntu resolute/main amd64 Packages\n php8.1-fpm | 8.1.1-1 | https://example.net/ubuntu resolute/main amd64 Packages\n";

fn output(code: i32, stdout: &str) -> io::Result<Output> {
    Ok(Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    })
}

fn write(root: &Path, path: &str, contents: &str) {
    let path = root.join(path.trim_start_matches('/'));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

fn fpm(root: &Path, version: &str) {
    write(root, &format!("usr/sbin/php-fpm{version}"), "");
    write(
        root,
        &format!("etc/php/{version}/fpm/php-fpm.conf"),
        "[global]\n",
    );
    write(
        root,
        &format!("etc/php/{version}/fpm/pool.d/www.conf"),
        "[www]\n",
    );
}

fn setup(runner: Arc<dyn CommandRunner>) -> (TempDir, Operations) {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "etc/os-release",
        "ID=ubuntu\nVERSION_CODENAME=resolute\n",
    );
    for path in ["etc/apt/sources.list.d", "etc/apt/preferences.d"] {
        fs::create_dir_all(dir.path().join(path)).unwrap();
    }
    let fs = FsRoot::new(dir.path()).unwrap();
    let ops = Operations::new(fs, runner, RecoveryHealth::default());
    (dir, ops)
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

#[tokio::test]
async fn package_run_returns_and_logs_the_sanitized_apt_error_tail() {
    let (_root, ops) = setup(Arc::new(FakeRunner::new([Ok(Output {
        status: ExitStatus::from_raw(100 << 8),
        stdout: b"Reading package lists...\n".to_vec(),
        stderr: b"Mirror https://user:secret@mirror.example/repo?token=secret\r\n\x1b[31mE: Unable to locate package pdns-server\x1b[0m\n".to_vec(),
    })])));
    let host = PhpHost {
        package_unit: Some("lpanel-install-dns.service"),
        ..PhpHost::from(&ops)
    };
    let job = 1;
    let sink = ops.package_logs.start(&ops.fs, job);
    let error = crate::package_log::scope(
        sink,
        package_run(
            &host,
            &["install", "pdns-server"],
            deadline(),
            "Install distribution packages",
        ),
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed));
    assert_eq!(
        error.message,
        "Install distribution packages failed.\nReading package lists...\nMirror https://mirror.example\nE: Unable to locate package pdns-server"
    );
    let log = ops.package_logs.snapshot(job);
    assert_eq!(
        log["lines"].as_array().unwrap().last().unwrap(),
        &json!({"kind": "output", "text": "E: Unable to locate package pdns-server"})
    );
    assert!(!log.to_string().contains("secret"));
}

fn params(version: &str) -> Map<String, Value> {
    Map::from_iter([("version".to_owned(), json!(version))])
}

fn policy_with_pins(count: usize) -> String {
    let mut policy = format!(
        "{POLICY}  -1 https://ppa.launchpadcontent.net/ondrej/php/ubuntu resolute/main amd64 Packages\n     release o=LP-PPA-ondrej-php,a=resolute,n=resolute,c=main,b=amd64\n     origin ppa.launchpadcontent.net\nPinned packages:\n"
    );
    for i in 0..count {
        writeln!(
            policy,
            "     php7.4-extension-{i:04}-dbgsym -> 7.4.33-1+ubuntu26.04.1 with priority 501"
        )
        .unwrap();
    }
    policy
}

fn previous_preferences(origin: &str) -> String {
    format!(
        "Package: php[0-9]* php-common php-*-common\nPin: release o={origin}\nPin-Priority: 501\n\nPackage: *:any\nPin: release o={origin}\nPin-Priority: -1\n"
    )
}

fn expected_preferences(origin: &str) -> String {
    format!(
        "Package: php[0-9]* php-common php-*-common\nPin: release o={origin}\nPin-Priority: 501\n\nPackage: php:any /^php-/:any\nPin: release o={origin}\nPin-Priority: -1\n\nPackage: *:any\nPin: release o={origin}\nPin-Priority: -1\n"
    )
}

#[test]
fn php_metapackage_pin_precedes_approved_libraries_and_vendor_default() {
    let (_dir, ops) = setup(Arc::new(FakeRunner::default()));
    let approved = BTreeSet::from(["libpcre2-8-0".to_owned()]);
    for (repo, origin) in [
        (Repository::Sury, "deb.sury.org"),
        (Repository::Ppa, "LP-PPA-ondrej-php"),
    ] {
        let active = ManagedRepository {
            repository: repo,
            pin_format: PinFormat::Current,
            approved: approved.clone(),
        };
        let simulated = repository::SimulationPreferences::new(&ops.fs).unwrap();
        for (relaxed, priority) in [(false, -1), (true, 501)] {
            let option = simulated.write(&active, &approved, relaxed).unwrap();
            let dir = option.strip_prefix("Dir::Etc::preferencesparts=").unwrap();
            let actual = fs::read_to_string(Path::new(dir).join("lpanel-php")).unwrap();
            let expected = expected_preferences(origin).replace(
                "Package: *:any\n",
                &format!(
                    "Explanation: System libraries approved by a LUDOM PANEL administrator\nPackage: libpcre2-8-0:any\nPin: release o={origin}\nPin-Priority: 501\n\nPackage: *:any\n"
                ),
            );
            let (prefix, _) = expected.rsplit_once("-1\n").unwrap();
            assert_eq!(actual, format!("{prefix}{priority}\n"));
            if !relaxed {
                assert_eq!(actual, repo.preferences(&approved));
            }
        }
    }
}

#[tokio::test]
async fn catalog_reports_sources_without_simulating_installs() {
    let policy = policy_with_pins(2234);
    assert!(policy.len() > MAX_CAPTURE_BYTES);
    let runner = Arc::new(FakeRunner::new([
        output(0, POLICY),
        output(0, NAMES),
        output(0, OFFERS),
        output(0, &policy),
        output(0, NAMES),
        output(0, OFFERS),
    ]));
    let (dir, ops) = setup(runner.clone());
    fpm(dir.path(), "8.5");
    write(dir.path(), "etc/php/8.4/fpm/pool.d/www.conf", "");
    let before = list(&ops, &Map::new(), deadline()).await.unwrap();
    assert_eq!(
        before,
        json!({
            "os": "Ubuntu (resolute)", "default_version": "8.5", "third_party_enabled": false,
            "third_party_name": null, "third_party_needs_update": false,
            "versions": [{"version": "8.5", "installed": true, "distribution": true, "third_party": false}],
        })
    );
    let platform = distribution(&ops.fs).unwrap();
    write(dir.path(), SOURCE_PATH, &Repository::Ppa.source(&platform));
    write(
        dir.path(),
        PREFERENCES_PATH,
        &Repository::Ppa.preferences(&BTreeSet::new()),
    );
    let after = list(&ops, &Map::new(), deadline()).await.unwrap();
    let calls = runner.calls();
    assert_eq!(calls.len(), 6);
    assert!(
        calls
            .iter()
            .all(|call| call.args.iter().any(|arg| arg == APT_CACHE))
    );
    assert!(calls[3].test_stdout_limit() >= policy.len());
    assert_eq!(after["third_party_enabled"], true);
    assert_eq!(
        after["versions"],
        json!([
            {"version": "8.4", "installed": false, "distribution": false, "third_party": true},
            {"version": "8.5", "installed": true, "distribution": true, "third_party": true}
        ])
    );
}

#[tokio::test]
async fn catalog_rejects_source_policy_above_the_capture_limit() {
    let mut policy = policy_with_pins(60_000);
    assert!(policy.len() > APT_OUTPUT_LIMIT);
    // Model the runner retaining only the bounded prefix of stdout.
    policy.truncate(APT_OUTPUT_LIMIT + 1);
    let runner = Arc::new(FakeRunner::new([output(0, &policy)]));
    let (_dir, ops) = setup(runner.clone());
    let error = list(&ops, &Map::new(), deadline()).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed));
    assert_eq!(
        error.message,
        "Read APT source policy failed because command output exceeded 4 MiB."
    );
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].test_stdout_limit(), policy.len());
}

#[tokio::test]
async fn empty_resolute_ppa_does_not_offer_stale_ubuntu_sury_packages() {
    let runner = Arc::new(FakeRunner::new([
        output(0, POLICY),
        output(0, NAMES),
        output(
            0,
            "php8.4-fpm | 8.4.28-5 | https://packages.sury.org/php resolute/main amd64 Packages\n",
        ),
    ]));
    let (dir, ops) = setup(runner);
    fpm(dir.path(), "8.5");
    let platform = distribution(&ops.fs).unwrap();
    write(dir.path(), SOURCE_PATH, &Repository::Ppa.source(&platform));
    write(
        dir.path(),
        PREFERENCES_PATH,
        &Repository::Ppa.preferences(&BTreeSet::new()),
    );

    let catalog = list(&ops, &Map::new(), deadline()).await.unwrap();
    assert_eq!(catalog["third_party_enabled"], true);
    assert_eq!(
        catalog["versions"],
        json!([
            {"version": "8.5", "installed": true, "distribution": false, "third_party": false}
        ])
    );
}

#[tokio::test]
async fn package_commands_accept_large_madison_and_update_output() {
    let mut offers = String::new();
    let mut update = String::new();
    for i in 0..800 {
        writeln!(
            offers,
            " php8.4-fpm | 8.4.1-{i} | https://mirror.example.net/ubuntu resolute-updates/main amd64 Packages"
        )
        .unwrap();
        writeln!(
            update,
            "Get:{i} https://mirror.example.net/repo-{i:03}/ubuntu resolute-updates/main amd64 Packages [425 kB]"
        )
        .unwrap();
    }
    update.push_str("Reading package lists...\n");
    let runner = Arc::new(FakeRunner::new([output(0, &offers), output(0, &update)]));
    let (_dir, ops) = setup(runner.clone());
    let host = PhpHost::from(&ops);
    for (program, args, expected) in [
        (APT_CACHE, ["madison", "php8.4-fpm"], offers),
        (APT_GET, ["--error-on=any", "update"], update),
    ] {
        assert!(expected.len() > MAX_CAPTURE_BYTES);
        let actual = apt_output(&host, program, &args, deadline(), "Read APT output")
            .await
            .unwrap();
        assert_eq!(actual, expected);
        assert!(runner.calls().last().unwrap().test_stdout_limit() >= actual.len());
    }
}

fn probe_offers(offers: &str) -> Vec<io::Result<Output>> {
    vec![
        output(0, ""),
        output(0, "amd64\n"),
        output(0, NAMES),
        output(0, offers),
    ]
}

fn empty_ppa() -> Vec<io::Result<Output>> {
    vec![output(0, ""), output(0, "amd64\n"), output(0, "")]
}

#[tokio::test]
async fn opt_in_rolls_back_on_index_validation_failure_and_can_be_retried() {
    let runner = Arc::new(FakeRunner::new(
        probe_offers(OFFERS)
            .into_iter()
            .chain([output(0, POLICY), output(100, "")])
            .chain(probe_offers(OFFERS))
            .chain([output(0, POLICY), output(0, "")]),
    ));
    let (dir, ops) = setup(runner.clone());
    let source = dir.path().join(SOURCE_PATH.trim_start_matches('/'));
    let preferences = dir.path().join(PREFERENCES_PATH.trim_start_matches('/'));
    let enable = || manage(&ops, Action::EnableSource, &EMPTY_PARAMS, deadline());
    assert!(enable().await.is_err());
    assert!(!source.exists() && !preferences.exists());
    assert!(ops.fs.journals().unwrap().is_empty());
    assert_eq!(enable().await.unwrap(), json!({"applied": true}));
    let source = fs::read_to_string(source).unwrap();
    assert!(source.contains("Suites: resolute\n"));
    assert!(source.contains("Signed-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----"));
    assert!(source.contains(ONDREJ_PPA));
    assert_eq!(
        fs::read_to_string(preferences).unwrap(),
        expected_preferences("LP-PPA-ondrej-php")
    );
    let calls = runner.calls();
    assert_eq!(calls.len(), 12);
    assert!(
        calls[0]
            .args
            .iter()
            .any(|arg| arg.to_string_lossy().starts_with("Dir::State::lists="))
    );
    assert_eq!(calls[4].args.last().unwrap(), "policy");
    assert!(calls[5].args.iter().any(|arg| arg == "--error-on=any"));
    assert_eq!(calls[5].args.last().unwrap(), "update");
    assert!(
        calls[5]
            .args
            .iter()
            .any(|arg| arg == format!("Dir::Etc::sourcelist={SOURCE_PATH}").as_str())
    );
    assert!(
        calls[5]
            .args
            .iter()
            .any(|arg| arg == "Dir::Etc::sourceparts=-")
    );
    assert!(
        calls[5]
            .args
            .iter()
            .any(|arg| arg == "APT::Get::List-Cleanup=false")
    );
}

static EMPTY_PARAMS: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);

#[tokio::test]
async fn opt_in_checks_existing_sources_for_signed_by_conflicts() {
    struct SourceRunner(std::path::PathBuf);
    impl CommandRunner for SourceRunner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                let staged = self.0.join(SOURCE_PATH.trim_start_matches('/')).exists();
                let conflicts = self.0.join("etc/apt/sources.list.d/ondrej.list").exists();
                let reads_all_sources = !command
                    .args
                    .iter()
                    .any(|arg| arg.to_string_lossy().starts_with("Dir::Etc::source"));
                output(
                    if staged && conflicts && reads_all_sources {
                        100
                    } else {
                        0
                    },
                    "",
                )
            })
        }
    }
    let (dir, mut ops) = setup(Arc::new(FakeRunner::default()));
    let existing_path = "etc/apt/sources.list.d/ondrej.list";
    let existing = "deb [signed-by=/usr/share/keyrings/ondrej.gpg] https://ppa.launchpadcontent.net/ondrej/php/ubuntu/ resolute main\n";
    write(dir.path(), existing_path, existing);
    ops.runner = Arc::new(SourceRunner(dir.path().to_owned()));
    assert!(
        manage(&ops, Action::EnableSource, &EMPTY_PARAMS, deadline())
            .await
            .is_err()
    );
    assert!(read_file(&ops.fs, SOURCE_PATH, 8192).unwrap().is_none());
    assert!(
        read_file(&ops.fs, PREFERENCES_PATH, 8192)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fs::read_to_string(dir.path().join(existing_path)).unwrap(),
        existing
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn startup_keeps_sury_when_ppa_is_empty_and_switches_after_ppa_publishes() {
    let runner = Arc::new(FakeRunner::new(
        empty_ppa()
            .into_iter()
            .chain([output(0, POLICY), output(0, "")])
            .chain(probe_offers(OFFERS))
            .chain([output(0, POLICY), output(100, "")])
            .chain(probe_offers(OFFERS))
            .chain([output(0, POLICY), output(0, "")]),
    ));
    let (dir, ops) = setup(runner);
    let platform = distribution(&ops.fs).unwrap();
    let legacy = Repository::Sury.source(&platform);
    write(dir.path(), SOURCE_PATH, &legacy);
    write(
        dir.path(),
        PREFERENCES_PATH,
        std::str::from_utf8(LEGACY_PREFERENCES).unwrap(),
    );

    for _ in 0..2 {
        migrate_repository(&ops).await;
        let active = platform.managed_source(&ops.fs).unwrap().unwrap();
        assert_eq!(active.repository, Repository::Sury);
        assert_eq!(active.pin_format, PinFormat::Current);
        assert_eq!(
            read_file(&ops.fs, SOURCE_PATH, 8192).unwrap().unwrap(),
            legacy.as_bytes()
        );
        assert_eq!(
            read_file(&ops.fs, PREFERENCES_PATH, 8192).unwrap().unwrap(),
            expected_preferences("deb.sury.org").as_bytes()
        );
        assert!(ops.fs.journals().unwrap().is_empty());
    }
    write(
        dir.path(),
        PREFERENCES_PATH,
        &previous_preferences("deb.sury.org").replace("Package: *:any\n", "Package: *\n"),
    );
    assert_eq!(
        platform
            .managed_source(&ops.fs)
            .unwrap()
            .unwrap()
            .pin_format,
        PinFormat::Legacy
    );
    migrate_repository(&ops).await;
    assert_eq!(
        platform
            .managed_source(&ops.fs)
            .unwrap()
            .unwrap()
            .repository,
        Repository::Ppa
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn startup_upgrades_deployed_pins_and_preserves_approvals_after_retry() {
    let runner = Arc::new(FakeRunner::new(
        [output(100, "broken preferences"), output(0, POLICY)]
            .into_iter()
            .chain(empty_ppa()),
    ));
    let (root, ops) = setup(runner);
    let platform = distribution(&ops.fs).unwrap();
    let source = Repository::Sury.source(&platform);
    let old = previous_preferences("deb.sury.org").replace(
        "Package: *:any\n",
        "Explanation: System libraries approved by a LUDOM PANEL administrator\nPackage: libpcre2-8-0:any\nPin: release o=deb.sury.org\nPin-Priority: 501\n\nPackage: *:any\n",
    );
    write(root.path(), SOURCE_PATH, &source);
    write(root.path(), PREFERENCES_PATH, &old);
    let read_pins = || fs::read_to_string(ops.fs.system_path(PREFERENCES_PATH)).unwrap();
    assert_eq!(
        platform
            .managed_source(&ops.fs)
            .unwrap()
            .unwrap()
            .pin_format,
        PinFormat::BeforeMetapackagePin
    );

    migrate_repository(&ops).await;
    assert_eq!(read_pins(), old);
    assert!(ops.fs.journals().unwrap().is_empty());

    migrate_repository(&ops).await;
    let active = platform.managed_source(&ops.fs).unwrap().unwrap();
    assert_eq!(active.pin_format, PinFormat::Current);
    assert_eq!(active.approved, BTreeSet::from(["libpcre2-8-0".to_owned()]));
    assert_eq!(read_pins(), Repository::Sury.preferences(&active.approved));
    assert_eq!(
        fs::read_to_string(ops.fs.system_path(SOURCE_PATH)).unwrap(),
        source
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn enabling_php_source_falls_back_when_ppa_has_no_php_for_native_architecture() {
    let foreign = OFFERS.replace("amd64 Packages", "arm64 Packages");
    let runner = Arc::new(FakeRunner::new(
        probe_offers(&foreign)
            .into_iter()
            .chain([output(0, POLICY), output(0, "")]),
    ));
    let (_dir, ops) = setup(runner);
    assert_eq!(
        manage(&ops, Action::EnableSource, &EMPTY_PARAMS, deadline())
            .await
            .unwrap(),
        json!({"applied": true})
    );
    let platform = distribution(&ops.fs).unwrap();
    assert_eq!(
        platform
            .managed_source(&ops.fs)
            .unwrap()
            .unwrap()
            .repository,
        Repository::Sury
    );
}

#[tokio::test]
async fn debian_keeps_sury_and_reports_a_blocked_library_in_the_install() {
    const DEBIAN_OFFER: &str = "php8.4-fpm | 8.4.28-5+debsuryorg | https://packages.sury.org/php trixie/main amd64 Packages\n";
    const DEBIAN_POLICY: &str = "Package files:\n -1 https://packages.sury.org/php trixie/main amd64 Packages\n     release o=deb.sury.org,a=trixie,n=trixie,c=main,b=amd64\n";
    const FAILURE: &str =
        " php8.4-fpm : Depends: libpcre2-8-0 (>= 10.47) but 10.46-1 is to be installed\n";
    const REASON: &str = "PHP 8.4 needs libpcre2-8-0 >= 10.47, which APT could not install from the allowed sources.";
    let runner = Arc::new(FakeRunner::new([
        output(0, DEBIAN_POLICY),
        output(0, NAMES),
        output(0, DEBIAN_OFFER),
        output(0, &unit_properties("inactive", "")),
        output(0, ""),
        output(0, DEBIAN_POLICY),
        output(0, NAMES),
        output(0, DEBIAN_OFFER),
        output(0, ""),
        output(0, "libpcre2-8-0\tamd64\t10.46-1\tii \n"),
        output(0, ""),
        output(100, FAILURE),
        output(100, FAILURE),
    ]));
    let (dir, ops) = setup(runner.clone());
    write(
        dir.path(),
        "etc/os-release",
        "ID=debian\nVERSION_CODENAME=trixie\n",
    );
    let platform = distribution(&ops.fs).unwrap();
    let source = Repository::Sury.source(&platform);
    assert!(
        source.starts_with("Types: deb\nURIs: https://packages.sury.org/php/\nSuites: trixie\n")
    );
    assert!(source.contains(SURY_KEY.lines().nth(2).unwrap()));
    let preferences = Repository::Sury.preferences(&BTreeSet::new());
    assert_eq!(preferences, expected_preferences("deb.sury.org"));
    write(dir.path(), SOURCE_PATH, &source);
    write(dir.path(), PREFERENCES_PATH, &preferences);

    let catalog = list(&ops, &Map::new(), deadline()).await.unwrap();
    assert_eq!(
        catalog["versions"],
        json!([
            {"version": "8.4", "installed": false, "distribution": false, "third_party": true}
        ])
    );
    let error = manage(&ops, Action::Install, &params("8.4"), deadline())
        .await
        .unwrap_err();
    assert_eq!(error.message, REASON);
    assert!(ops.fs.journals().unwrap().is_empty());
    assert_eq!(
        read_file(&ops.fs, SOURCE_PATH, 8192).unwrap().unwrap(),
        source.as_bytes()
    );
    let calls = runner.calls();
    let installs: Vec<_> = calls
        .iter()
        .filter(|call| call.args.iter().any(|arg| arg == "install"))
        .collect();
    assert_eq!(installs.len(), 2);
    assert!(
        installs
            .iter()
            .all(|call| call.args.iter().any(|arg| arg == "--simulate"))
    );
}

const CANDIDATE: &str = "8.5.4-1ubuntu1";
const DEPENDENCY: &str = "libheif-plugin-aomdec";
const DEPENDENCY_VERSION: &str = "1.21.2-4ubuntu1";
const LIBRARY: &str = "libpcre2-8-0";
const NEW_LIBRARY: &str = "liblpanel-fixture1";
const SURY_INDEX: &str = "https://packages.sury.org/php resolute/main amd64 Packages";
const ARCHIVE: &str = "var/cache/apt/lpanel-php/php8.5-fpm_8.5.4-1ubuntu1_amd64.deb";
const NEW_CANDIDATE: &str = "8.5.5-1ubuntu1";
const DISTRO_INDEX: &str =
    "http://security.ubuntu.com/ubuntu resolute-security/main amd64 Packages";

#[derive(Default)]
struct PackageScenario {
    vendor_libraries: bool,
    removes_dependency: bool,
    downgrades_dependency: bool,
    nginx_fails: bool,
    validation_fails: bool,
    reinstall_validation_fails: bool,
    partial_install: bool,
    purge_leaves_dependency: bool,
    upgrades_dependency: bool,
    start_fails: bool,
    removal_fails: bool,
    removal_times_out: bool,
    pending_removal_job: usize,
    archive_unavailable: bool,
    duplicate_source: bool,
}

struct PackageRunner {
    root: std::path::PathBuf,
    scenario: PackageScenario,
    host: Mutex<Host>,
}

#[derive(Default)]
struct Host {
    calls: Vec<Command>,
    packages: BTreeMap<String, (String, &'static str)>,
    units: BTreeMap<String, (&'static str, &'static str)>,
    auto_fpm: bool,
    updated_indexes: bool,
    pending_service_job: usize,
    fail_recovery_reload: bool,
    fail_once: Option<&'static str>,
}

impl Host {
    fn installed(&mut self, name: &str, version: &str) {
        self.packages
            .insert(name.to_owned(), (version.to_owned(), "ii "));
    }

    fn fails(&mut self, step: &str) -> bool {
        if self.fail_once == Some(step) {
            self.fail_once = None;
            return true;
        }
        false
    }

    fn unit(&self, version: &str) -> (&'static str, &'static str) {
        self.units.get(version).copied().unwrap_or(("inactive", ""))
    }
}

impl PackageRunner {
    fn unit_command(&self, host: &mut Host, args: &[&str]) -> io::Result<Output> {
        if args == ["daemon-reload"] {
            return output(
                i32::from(host.fail_recovery_reload || host.fails("reload")),
                "",
            );
        }
        if args[0] == "show" && args[1].starts_with("--property=TimeoutStopUSec,") {
            let timeout = if host.fails("policy") { 120 } else { 10 };
            return output(
                0,
                &format!(
                    "TimeoutStopUSec={timeout}s\nKillMode=control-group\nSendSIGKILL=yes\nFinalKillSignal=9\n"
                ),
            );
        }
        let version = args
            .last()
            .unwrap()
            .trim_start_matches("php")
            .trim_end_matches("-fpm.service");
        let (active, boot) = host.unit(version);
        match args[0] {
            "show" if host.pending_service_job > 0 && version == "8.5" => {
                host.pending_service_job -= 1;
                output(0, &unit_properties(active, boot).replace("Job=", "Job=42"))
            }
            "show" => {
                let after_start = host
                    .calls
                    .iter()
                    .any(|call| call.args.first().is_some_and(|action| action == "start"));
                let removed = host
                    .packages
                    .get("php8.5-fpm")
                    .is_some_and(|(_, state)| *state == "rc ");
                let failed = after_start && host.fails("verify-start")
                    || removed && host.fails("verify-stop");
                output(i32::from(failed), &unit_properties(active, boot))
            }
            "is-active" => output(
                if active == "active" { 0 } else { 3 },
                &format!("{active}\n"),
            ),
            "enable" => {
                host.units.insert(version.into(), (active, "enabled"));
                output(i32::from(host.fails("enable")), "")
            }
            "disable" => {
                host.units.insert(version.into(), (active, "disabled"));
                output(0, "")
            }
            "start" if self.scenario.start_fails => {
                assert!(
                    self.root
                        .join(JOURNAL_DIR.trim_start_matches('/'))
                        .read_dir()
                        .unwrap()
                        .any(|entry| entry
                            .unwrap()
                            .path()
                            .extension()
                            .is_some_and(|ext| ext == "json"))
                );
                host.units.insert(version.into(), ("failed", boot));
                output(1, "")
            }
            "start" => {
                host.units.insert(version.into(), ("active", boot));
                output(0, "")
            }
            "reload" => output(0, ""),
            "stop" | "reset-failed" => {
                host.units.insert(version.into(), ("inactive", boot));
                output(0, "")
            }
            _ => panic!("unexpected systemctl command {args:?}"),
        }
    }

    fn apt(&self, host: &mut Host, args: &[&str]) -> io::Result<Output> {
        if args.contains(&"update") {
            return output(0, "");
        }
        let simulate = args.contains(&"--simulate");
        let separator = args.iter().position(|arg| *arg == "--").unwrap();
        let (command, requests) = (&args[..separator], &args[separator + 1..]);
        let mut plan = String::new();
        if command.contains(&"install") {
            if command.contains(&"--reinstall") {
                for request in requests {
                    let (key, version) = request.split_once('=').unwrap();
                    let (name, arch) = key.split_once(':').unwrap();
                    assert!(name.starts_with("php8.5-") || name == "php-fpm");
                    if host.updated_indexes {
                        return output(100, "previous revisions have left the indexes");
                    }
                    let archive = format!("var/cache/apt/lpanel-php/{name}_{version}_{arch}.deb");
                    if simulate {
                        plan.push_str(&format!("Inst {name} ({version} Ubuntu [{arch}])\n"));
                    } else {
                        assert!(command.contains(&"--download-only"));
                        if !self.scenario.archive_unavailable {
                            write(&self.root, &archive, "fake cached archive");
                        }
                    }
                }
                return output(0, &plan);
            }
            if command.contains(&"--no-download") {
                assert!(command.contains(&"Dir::Etc::sourcelist=/dev/null"));
                for request in requests {
                    if let Some(key) = request.strip_suffix('-') {
                        let (name, _) = key.split_once(':').unwrap();
                        if simulate {
                            plan.push_str(&format!("Remv {name} [{}]\n", host.packages[name].0));
                        } else {
                            host.packages.get_mut(name).unwrap().1 = "rc ";
                        }
                        continue;
                    }
                    let archive = Path::new(request);
                    assert!(archive.starts_with(self.root.join("var/cache/apt/lpanel-php")));
                    assert!(archive.exists());
                    let mut fields = archive.file_stem().unwrap().to_str().unwrap().split('_');
                    let (name, version, arch) = (
                        fields.next().unwrap(),
                        fields.next().unwrap(),
                        fields.next().unwrap(),
                    );
                    if simulate {
                        plan.push_str(&format!("Inst {name} ({version} local-deb [{arch}])\n"));
                    } else {
                        host.installed(name, version);
                        if name == "php8.5-fpm" {
                            host.units.insert("8.5".into(), ("active", "enabled"));
                            fpm(&self.root, "8.5");
                        }
                    }
                }
                return output(0, &plan);
            }
            let mut packages: Vec<_> = requests
                .iter()
                .map(|request| request.split_once('=').unwrap())
                .collect();
            if !matches!(host.packages.get(DEPENDENCY), Some((_, "ii "))) {
                packages.push((DEPENDENCY, DEPENDENCY_VERSION));
            }
            if self.scenario.vendor_libraries {
                let preferences = args
                    .iter()
                    .find_map(|arg| arg.strip_prefix("Dir::Etc::preferencesparts="))
                    .map_or_else(
                        || self.root.join("etc/apt/preferences.d"),
                        std::path::PathBuf::from,
                    )
                    .join("lpanel-php");
                let pins = fs::read_to_string(preferences).unwrap();
                let candidate = if self.scenario.downgrades_dependency {
                    "10.45"
                } else {
                    "10.49"
                };
                if host.packages[LIBRARY].0 != candidate {
                    if !pins.contains("libpcre2-8-0:any") && !pins.ends_with("501\n") {
                        return output(
                            100,
                            "php8.5-fpm : Depends: libpcre2-8-0 (>= 10.47) but 10.46 is to be installed",
                        );
                    }
                    packages.extend([(LIBRARY, candidate), (NEW_LIBRARY, "1.0")]);
                }
            }
            if simulate {
                for (name, version) in packages {
                    let previous = match host.packages.get(name) {
                        Some((previous, "ii ")) => format!("[{previous}] "),
                        _ => String::new(),
                    };
                    if name == DEPENDENCY {
                        plan.push_str(&format!(
                            "Inst libheif-plugin-aomdec ({DEPENDENCY_VERSION} Ubuntu:26.04/resolute [amd64]) []\n"
                        ));
                    } else {
                        plan.push_str(&format!(
                            "Inst {name} {previous}({version} Ubuntu [amd64])\n"
                        ));
                    }
                    plan.push_str(&format!("Conf {name} ({version} Ubuntu [amd64])\n"));
                }
                if self.scenario.removes_dependency {
                    plan.push_str("Remv libkeep [1.0]\n");
                }
                if self.scenario.upgrades_dependency {
                    plan.push_str("Inst libalready [1.0] (2.0 Ubuntu [amd64])\n");
                }
            } else {
                for (name, version) in packages {
                    if !self.scenario.partial_install
                        || matches!(name, "php8.5-fpm" | "php8.5-cli" | DEPENDENCY)
                    {
                        host.installed(name, version);
                    }
                }
                fpm(&self.root, "8.5");
                host.units.insert("8.5".into(), ("active", "enabled"));
                if self.scenario.partial_install {
                    return output(100, "");
                }
            }
        } else {
            let purge = command.contains(&"purge");
            assert!(purge || command.contains(&"remove"));
            if simulate
                && !purge
                && requests == ["php8.5-fpm:amd64"]
                && let Some((version, "ii ")) = host.packages.get("php-fpm")
            {
                plan.push_str(&format!("Remv php-fpm [{version}]\n"));
            }
            for request in requests {
                let name = request.split(':').next().unwrap();
                let (version, _) = &host.packages[name];
                if simulate {
                    let operation = if purge { "Purg" } else { "Remv" };
                    plan.push_str(&format!("{operation} {name} [{version}]\n"));
                    continue;
                }
                if purge {
                    if self.scenario.purge_leaves_dependency && name == DEPENDENCY {
                        continue;
                    }
                    host.packages.remove(name);
                } else {
                    host.packages.get_mut(name).unwrap().1 = "rc ";
                }
                if name == "php8.5-fpm" {
                    let binary = self.root.join("usr/sbin/php-fpm8.5");
                    if binary.exists() {
                        fs::remove_file(binary).unwrap();
                    }
                    host.units.remove("8.5");
                    host.auto_fpm = false;
                    if !purge && self.scenario.removal_times_out && !host.updated_indexes {
                        host.pending_service_job = self.scenario.pending_removal_job;
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "APT timed out"));
                    }
                }
            }
            if !simulate && !purge && self.scenario.removal_fails {
                return output(100, "");
            }
        }
        output(0, &plan)
    }
}

impl CommandRunner for PackageRunner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            let mut host = self.host.lock().unwrap();
            host.calls.push(command.clone());
            let args: Vec<_> = command
                .args
                .iter()
                .map(|arg| arg.to_str().unwrap())
                .collect();
            if command.program == "/usr/bin/systemctl" {
                if args == ["is-active", "nginx.service"] {
                    return output(0, "active\n");
                }
                if args == ["stop", "--", LIBRARY_INSTALL_UNIT] {
                    return output(0, "");
                }
                return self.unit_command(&mut host, &args);
            }
            if command.program == "/usr/sbin/nginx" {
                assert_eq!(args, ["-t"]);
                return output(i32::from(self.scenario.nginx_fails), "");
            }
            if command.program == "/usr/sbin/php-fpm8.5" {
                return output(
                    if self.scenario.validation_fails
                        || host.updated_indexes && self.scenario.reinstall_validation_fails
                    {
                        78
                    } else {
                        0
                    },
                    "",
                );
            }
            if command.program == "/usr/bin/systemd-run" {
                assert!(args.contains(&format!("--unit={LIBRARY_INSTALL_UNIT}").as_str()));
                assert!(args.contains(&"NEEDRESTART_MODE=l"));
                assert!(
                    args.iter()
                        .any(|arg| arg.contains("/usr/bin/true:/usr/bin/systemctl"))
                );
                let program = args.iter().position(|arg| *arg == APT_GET).unwrap();
                return self.apt(&mut host, &args[program + 1..]);
            }
            assert_eq!(command.program, "/usr/bin/env");
            match args[4] {
                APT_GET => self.apt(&mut host, &args),
                APT_CACHE if args.contains(&"policy") => output(0, POLICY),
                APT_CACHE if args.contains(&"search") => output(0, NAMES),
                APT_CACHE if args.contains(&"madison") => {
                    let revision = if host.updated_indexes {
                        NEW_CANDIDATE
                    } else {
                        CANDIDATE
                    };
                    let requests = &args[6..];
                    if self.scenario.vendor_libraries {
                        if !requests[0].contains(':') {
                            return output(0, &format!("php8.5-fpm | {revision} | {SURY_INDEX}\n"));
                        }
                        let offers = requests
                            .iter()
                            .map(|request| {
                                let (name, _) = request.split_once(':').unwrap();
                                let (version, index) = match name {
                                    LIBRARY => (
                                        if self.scenario.downgrades_dependency {
                                            "10.45"
                                        } else {
                                            "10.49"
                                        },
                                        SURY_INDEX,
                                    ),
                                    NEW_LIBRARY => ("1.0", SURY_INDEX),
                                    DEPENDENCY => (DEPENDENCY_VERSION, DISTRO_INDEX),
                                    _ => (revision, SURY_INDEX),
                                };
                                format!("{name} | {version} | {index}\n")
                            })
                            .collect::<String>();
                        return output(0, &offers);
                    }
                    if requests[0].contains(':') {
                        let mut offers = String::new();
                        for request in requests {
                            let (name, _) = request.split_once(':').unwrap();
                            let version = if name == DEPENDENCY {
                                DEPENDENCY_VERSION
                            } else {
                                revision
                            };
                            offers.push_str(&format!("{name} | {version} | {DISTRO_INDEX}\n"));
                            if self.scenario.duplicate_source && name == "php8.5-fpm" {
                                offers.push_str(&format!("{name} | {version} | https://example.net/ubuntu resolute/main amd64 Packages\n"));
                            }
                        }
                        output(0, &offers)
                    } else {
                        output(0, &OFFERS.replace(CANDIDATE, revision))
                    }
                }
                "/usr/bin/dpkg" if args.contains(&"--compare-versions") => output(
                    i32::from(
                        !(self.scenario.downgrades_dependency && args[5..].contains(&"10.45")),
                    ),
                    "",
                ),
                "/usr/bin/dpkg" => {
                    let changed = host
                        .packages
                        .get("php8.5-fpm")
                        .is_some_and(|(_, state)| *state == "rc ")
                        || host.packages.contains_key(DEPENDENCY);
                    output(
                        0,
                        if changed && host.fails("verify-packages") {
                            "partial package database"
                        } else {
                            ""
                        },
                    )
                }
                "/usr/bin/dpkg-query" => {
                    let inventory: String = host
                        .packages
                        .iter()
                        .map(|(name, (version, status))| {
                            let arch = if name == "php-fpm" { "all" } else { "amd64" };
                            format!("{name}\t{arch}\t{version}\t{status}\n")
                        })
                        .collect();
                    output(
                        0,
                        &inventory[..inventory.len().min(command.test_stdout_limit())],
                    )
                }
                "/usr/bin/apt-mark" if args.contains(&"showauto") => {
                    output(0, if host.auto_fpm { "php8.5-fpm\n" } else { "" })
                }
                "/usr/bin/apt-mark" if args.contains(&"auto") => {
                    host.auto_fpm = true;
                    output(0, "")
                }
                _ => panic!("unexpected package command {args:?}"),
            }
        })
    }
}

fn unit_properties(active: &str, boot: &str) -> String {
    let load = if boot.is_empty() {
        "not-found"
    } else {
        "loaded"
    };
    format!("LoadState={load}\nActiveState={active}\nUnitFileState={boot}\nJob=\n")
}

fn package_setup(scenario: PackageScenario) -> (TempDir, Operations, Arc<PackageRunner>) {
    let (root, mut ops) = setup(Arc::new(FakeRunner::default()));
    fs::create_dir_all(root.path().join("var/cache/apt")).unwrap();
    fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
    fpm(root.path(), "8.4");
    let mut host = Host::default();
    host.installed("php8.4-fpm", "8.4.1-1");
    host.installed("libalready", "1.0");
    host.units.insert("8.4".into(), ("active", "enabled"));
    let runner = Arc::new(PackageRunner {
        root: root.path().to_owned(),
        scenario,
        host: Mutex::new(host),
    });
    ops.runner = runner.clone();
    (root, ops, runner)
}

fn existing_target(runner: &PackageRunner, active: &'static str, boot: &'static str) {
    fpm(&runner.root, "8.5");
    let mut host = runner.host.lock().unwrap();
    host.installed("php8.5-fpm", CANDIDATE);
    host.units.insert("8.5".into(), (active, boot));
}

#[tokio::test]
async fn packages_install_and_remove_with_distro_preference_and_preserve_the_active_default() {
    let (root, ops, runner) = package_setup(PackageScenario::default());
    fpm(root.path(), "8.6");
    {
        let mut host = runner.host.lock().unwrap();
        host.installed("php8.6-fpm", "8.6.1-1");
        host.units.insert("8.6".into(), ("inactive", "enabled"));
    }
    let platform = distribution(&ops.fs).unwrap();
    write(root.path(), SOURCE_PATH, &Repository::Ppa.source(&platform));
    write(
        root.path(),
        PREFERENCES_PATH,
        &Repository::Ppa.preferences(&BTreeSet::new()),
    );
    manage(&ops, Action::Install, &params("8.5"), deadline())
        .await
        .unwrap();
    assert_eq!(installed(&ops.fs).unwrap(), ["8.4", "8.5", "8.6"]);
    assert_eq!(configured_default(&ops.fs).unwrap().as_deref(), Some("8.4"));
    assert!(runner.host.lock().unwrap().calls.iter().any(|call| {
        call.args
            .iter()
            .any(|arg| arg == "php8.5-fpm=8.5.4-1ubuntu1")
            && call.args.iter().any(|arg| arg == "--no-remove")
            && !call.args.iter().any(|arg| arg == "--simulate")
    }));
    manage(&ops, Action::Remove, &params("8.5"), deadline())
        .await
        .unwrap();
    assert_eq!(installed(&ops.fs).unwrap(), ["8.4", "8.6"]);
    assert!(root.path().join("etc/php/8.5/fpm/php-fpm.conf").is_file());
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn an_identical_revision_from_another_repository_blocks_install() {
    let (_root, ops, runner) = package_setup(PackageScenario {
        duplicate_source: true,
        ..Default::default()
    });
    let error = manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains("also offered by another repository"));
    assert_eq!(installed(&ops.fs).unwrap(), ["8.4"]);
    assert!(ops.fs.journals().unwrap().is_empty());
    assert!(!runner.host.lock().unwrap().calls.iter().any(|call| {
        call.args.iter().any(|arg| arg == "install")
            && !call.args.iter().any(|arg| arg == "--simulate")
    }));
}

#[tokio::test]
async fn reinstall_after_an_index_update_upgrades_retained_php_companions() {
    let (_root, ops, runner) = package_setup(PackageScenario::default());
    manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap();
    manage(&ops, Action::Remove, &TARGET, deadline())
        .await
        .unwrap();
    {
        let mut host = runner.host.lock().unwrap();
        assert_eq!(host.packages["php8.5-fpm"], (CANDIDATE.to_owned(), "rc "));
        assert_eq!(host.packages["php8.5-cli"], (CANDIDATE.to_owned(), "ii "));
        host.updated_indexes = true;
    }
    assert!(runner.root.join(ARCHIVE).is_file());
    manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap();
    let host = runner.host.lock().unwrap();
    assert_eq!(
        host.packages["php8.5-fpm"],
        (NEW_CANDIDATE.to_owned(), "ii ")
    );
    assert_eq!(
        host.packages["php8.5-cli"],
        (NEW_CANDIDATE.to_owned(), "ii ")
    );
    assert_eq!(host.packages["libalready"], ("1.0".to_owned(), "ii "));
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn a_failed_reinstall_restores_retained_revisions_from_local_archives() {
    let (_root, ops, runner) = package_setup(PackageScenario {
        reinstall_validation_fails: true,
        ..Default::default()
    });
    manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap();
    manage(&ops, Action::Remove, &TARGET, deadline())
        .await
        .unwrap();
    let before = {
        let mut host = runner.host.lock().unwrap();
        // A new dependency is pulled in during reinstallation and must be purged.
        host.packages.remove(DEPENDENCY);
        host.updated_indexes = true;
        host.packages.clone()
    };
    let error = manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("Validate the PHP-FPM configuration"));
    assert_eq!(runner.host.lock().unwrap().packages, before);
    assert_eq!(installed(&ops.fs).unwrap(), ["8.4"]);
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn a_legacy_reinstall_without_previous_archives_refuses_to_mutate_packages() {
    let (_root, ops, runner) = package_setup(PackageScenario::default());
    let before = {
        let mut host = runner.host.lock().unwrap();
        host.packages
            .insert("php8.5-fpm".into(), (CANDIDATE.to_owned(), "rc "));
        host.installed("php8.5-cli", CANDIDATE);
        host.updated_indexes = true;
        host.packages.clone()
    };
    assert!(
        manage(&ops, Action::Install, &TARGET, deadline())
            .await
            .is_err()
    );
    assert_eq!(runner.host.lock().unwrap().packages, before);
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn set_default_and_guard_phpmyadmin_active_and_suspended_pools() {
    let runner = Arc::new(FakeRunner::new([output(
        0,
        &unit_properties("active", "enabled"),
    )]));
    let (dir, ops) = setup(runner.clone());
    fpm(dir.path(), "8.4");
    fpm(dir.path(), "8.5");
    manage(&ops, Action::SetDefault, &params("8.4"), deadline())
        .await
        .unwrap();
    assert_eq!(
        default_version(&ops.fs, &installed(&ops.fs).unwrap())
            .unwrap()
            .as_deref(),
        Some("8.4")
    );
    let default = manage(&ops, Action::Remove, &params("8.4"), deadline())
        .await
        .unwrap_err();
    assert!(default.message.contains("server default"));
    for (file, expected) in [
        (phpmyadmin::pool_config_path("8.5"), "phpMyAdmin"),
        (
            Path::new("etc/php/8.5/fpm/pool.d/lp-alice.conf").to_owned(),
            "active or saved pool",
        ),
        (
            Path::new("etc/php/8.5/fpm/pool.d/lp-alice.off").to_owned(),
            "active or saved pool",
        ),
    ] {
        let relative = file.to_str().unwrap().trim_start_matches('/');
        write(dir.path(), relative, "[pool]\n");
        let error = manage(&ops, Action::Remove, &params("8.5"), deadline())
            .await
            .unwrap_err();
        assert!(error.message.contains(expected));
        fs::remove_file(dir.path().join(relative)).unwrap();
    }
    assert!(
        manage(&ops, Action::Install, &params("../../nginx"), deadline())
            .await
            .is_err()
    );
    assert_eq!(runner.calls().len(), 1);
}

#[tokio::test]
async fn a_failed_default_write_after_rename_restores_the_previous_state() {
    for previous in [None, Some("8.5\n")] {
        let runner = Arc::new(FakeRunner::new([
            output(0, &unit_properties("active", "enabled")),
            output(0, &unit_properties("active", "enabled")),
            output(0, &unit_properties("active", "enabled")),
        ]));
        let (dir, ops) = setup(runner);
        fpm(dir.path(), "8.4");
        fpm(dir.path(), "8.5");
        if let Some(previous) = previous {
            write(dir.path(), DEFAULT_PATH, previous);
        }
        let default = ops.fs.system_path(DEFAULT_PATH);
        ops.fs.on_transaction_write(move |path, write| {
            if path == Path::new(DEFAULT_PATH) && matches!(write, TransactionWrite::SyncFile) {
                assert_eq!(fs::read(&default).unwrap(), b"8.4\n");
                return Err(io::Error::other("injected failure after rename"));
            }
            Ok(())
        });

        assert!(
            manage(&ops, Action::SetDefault, &params("8.4"), deadline())
                .await
                .is_err()
        );
        assert_eq!(
            configured_default(&ops.fs).unwrap().as_deref(),
            previous.map(str::trim)
        );
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn removal_accepts_only_the_exact_managed_probe() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    const PROBE: &str = "; managed-by: lpanel\n[global]\nprocess_control_timeout = 5s\n[lpanel-probe]\nuser = nobody\ngroup = nogroup\nlisten = /var/lib/lpanel-agent/php-probes/8.5.sock\nlisten.owner = root\nlisten.group = root\nlisten.mode = 0600\npm = static\npm.max_children = 1\nping.path = /lpanel-ping\nping.response = lpanel-ready\n";
    const PATH: &str = "etc/php/8.5/fpm/pool.d/lpanel-probe.conf";
    let (root, ops, runner) = package_setup(PackageScenario::default());
    existing_target(&runner, "active", "enabled");
    write(root.path(), DEFAULT_PATH, "8.4\n");

    let probe = root.path().join(PATH);
    write(root.path(), PATH, &PROBE.replace("8.5.sock", "8.4.sock"));
    let remove = || manage(&ops, Action::Remove, &TARGET, deadline());
    assert!(
        remove()
            .await
            .unwrap_err()
            .message
            .contains("active or saved pool")
    );
    write(root.path(), PATH, PROBE);
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(
        remove()
            .await
            .unwrap_err()
            .message
            .contains("active or saved pool")
    );
    fs::remove_file(&probe).unwrap();
    write(root.path(), "probe.conf", PROBE);
    symlink(root.path().join("probe.conf"), &probe).unwrap();
    assert!(
        remove()
            .await
            .unwrap_err()
            .message
            .contains("active or saved pool")
    );
    assert!(runner.host.lock().unwrap().calls.is_empty());
    fs::remove_file(&probe).unwrap();
    write(root.path(), PATH, PROBE);
    remove().await.unwrap();
    assert_eq!(installed(&ops.fs).unwrap(), ["8.4"]);
}

static TARGET: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(|| params("8.5"));

#[tokio::test]
async fn failed_fpm_validation_rolls_back_every_added_package_and_the_default() {
    let (_root, ops, runner) = package_setup(PackageScenario {
        validation_fails: true,
        ..Default::default()
    });
    let error = manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("Validate the PHP-FPM configuration"));
    assert_eq!(installed(&ops.fs).unwrap(), ["8.4"]);
    assert_eq!(configured_default(&ops.fs).unwrap(), None);
    assert!(ops.fs.journals().unwrap().is_empty());
    let host = runner.host.lock().unwrap();
    assert_eq!(
        host.packages.keys().map(String::as_str).collect::<Vec<_>>(),
        ["libalready", "php8.4-fpm"]
    );
    assert_eq!(host.unit("8.5"), ("inactive", ""));
}

#[tokio::test]
async fn a_completed_apt_error_rolls_back_partial_package_changes() {
    let (_root, ops, runner) = package_setup(PackageScenario {
        partial_install: true,
        ..Default::default()
    });
    let error = manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("Install PHP-FPM"));
    assert_eq!(runner.host.lock().unwrap().packages.len(), 2);
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn an_install_plan_with_a_dependency_upgrade_is_refused_before_writing() {
    let (_root, ops, runner) = package_setup(PackageScenario {
        upgrades_dependency: true,
        ..Default::default()
    });
    let error = manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(
        error
            .message
            .contains("outside the reversible PHP package plan")
    );
    let host = runner.host.lock().unwrap();
    assert!(
        host.calls
            .iter()
            .filter(|call| call.args.iter().any(|arg| arg == "install"))
            .all(|call| call.args.iter().any(|arg| arg == "--simulate"))
    );
    assert_eq!(host.packages["libalready"].0, "1.0");
    assert_eq!(configured_default(&ops.fs).unwrap(), None);
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn a_failed_start_of_an_existing_version_restores_boot_and_runtime_state() {
    let (_root, ops, runner) = package_setup(PackageScenario {
        start_fails: true,
        ..Default::default()
    });
    existing_target(&runner, "inactive", "disabled");
    let error = manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("start PHP-FPM"));
    assert_eq!(
        runner.host.lock().unwrap().unit("8.5"),
        ("inactive", "disabled")
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn a_failed_removal_restores_the_exact_package_and_unit_state() {
    let (root, ops, runner) = package_setup(PackageScenario {
        removal_fails: true,
        ..Default::default()
    });
    existing_target(&runner, "inactive", "disabled");
    {
        let mut host = runner.host.lock().unwrap();
        host.auto_fpm = true;
        host.installed("php-fpm", "1.1");
    }
    write(root.path(), DEFAULT_PATH, "8.4\n");
    let error = manage(&ops, Action::Remove, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("Remove PHP-FPM"));
    let host = runner.host.lock().unwrap();
    assert_eq!(host.packages["php8.5-fpm"], (CANDIDATE.to_owned(), "ii "));
    assert_eq!(host.unit("8.5"), ("inactive", "disabled"));
    assert_eq!(host.packages["php-fpm"], ("1.1".to_owned(), "ii "));
    assert!(host.auto_fpm);
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn removal_requires_a_cached_rollback_archive() {
    let (root, ops, runner) = package_setup(PackageScenario {
        archive_unavailable: true,
        ..Default::default()
    });
    existing_target(&runner, "active", "enabled");
    write(root.path(), DEFAULT_PATH, "8.4\n");
    let error = manage(&ops, Action::Remove, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("could not be cached for rollback"));
    assert_eq!(installed(&ops.fs).unwrap(), ["8.4", "8.5"]);
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn a_clean_dpkg_audit_cannot_clear_an_incomplete_install_rollback() {
    let (_root, ops, runner) = package_setup(PackageScenario {
        validation_fails: true,
        purge_leaves_dependency: true,
        ..Default::default()
    });
    let error = manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("recovery is pending"));
    assert!(runner.host.lock().unwrap().packages.len() > 2);
    assert_eq!(configured_default(&ops.fs).unwrap(), None);
    let journals = ops.fs.journals().unwrap();
    assert_eq!(journals.len(), 1);
    assert_eq!(journals[0].extension().unwrap(), "json");
}

#[tokio::test(start_paused = true)]
async fn uncertain_package_change_retains_a_guard_against_following_mutations() {
    let (root, ops, runner) = package_setup(PackageScenario {
        removal_times_out: true,
        pending_removal_job: usize::MAX,
        ..Default::default()
    });
    existing_target(&runner, "active", "enabled");
    write(root.path(), DEFAULT_PATH, "8.4\n");
    let error = manage(&ops, Action::Remove, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("recovery is pending"));
    assert_eq!(
        runner.host.lock().unwrap().packages["php8.5-fpm"],
        (CANDIDATE.to_owned(), "rc ")
    );
    let journals = ops.fs.journals().unwrap();
    assert_eq!(journals.len(), 1);
    assert_eq!(journals[0].extension().unwrap(), "json");
    let error = manage(&ops, Action::SetDefault, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains("recovery is pending"));

    let restarted = FsRoot::new(root.path()).unwrap();
    let health = RecoveryHealth::recover_at_startup(&restarted, runner.as_ref()).await;
    assert!(health.is_degraded().await);
    runner.host.lock().unwrap().pending_service_job = 1;
    let retry = {
        let health = health.clone();
        let restarted = restarted.clone();
        let runner = runner.clone();
        tokio::spawn(async move { health.retry_services(&restarted, runner.as_ref()).await })
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        while health.is_degraded().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    retry.abort();
    assert_eq!(
        runner.host.lock().unwrap().packages["php8.5-fpm"],
        (CANDIDATE.to_owned(), "ii ")
    );
    assert_eq!(
        runner.host.lock().unwrap().unit("8.5"),
        ("active", "enabled")
    );
    assert!(restarted.journals().unwrap().is_empty());
}

#[tokio::test]
async fn a_timed_out_removal_rolls_back_before_releasing_the_guard() {
    let (root, ops, runner) = package_setup(PackageScenario {
        removal_times_out: true,
        pending_removal_job: 2,
        ..Default::default()
    });
    existing_target(&runner, "active", "enabled");
    write(root.path(), DEFAULT_PATH, "8.4\n");
    let error = manage(&ops, Action::Remove, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("previous state restored"));
    let host = runner.host.lock().unwrap();
    assert_eq!(host.packages["php8.5-fpm"], (CANDIDATE.to_owned(), "ii "));
    assert_eq!(host.unit("8.5"), ("active", "enabled"));
    assert!(
        host.calls
            .iter()
            .any(|call| call.args == ["reload", "--", "php8.5-fpm.service"])
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn guard_clear_failure_restores_the_default_drop_in_pools_packages_and_unit() {
    let (root, ops, runner) = package_setup(PackageScenario::default());
    let drop_in = "etc/systemd/system/php8.5-fpm.service.d/50-lpanel.conf";
    let saved_pool = "etc/php/8.5/fpm/pool.d/www.conf";
    write(root.path(), drop_in, "[Service]\nTimeoutStopSec=80s\n");
    write(root.path(), saved_pool, "[www]\n; custom settings\n");
    let live = root.path().join(drop_in);
    let recorded = fs::read(&live).unwrap();
    let expected = recorded.clone();
    let mut injected = false;
    ops.fs.on_transaction_write(move |path, step| {
        if !injected
            && step == TransactionWrite::Remove
            && path
                .extension()
                .is_some_and(|extension| extension == COMMIT_GUARD_EXTENSION)
        {
            injected = true;
            assert_ne!(fs::read(&live).unwrap(), expected);
            return Err(io::Error::other("injected guard unlink sync failure"));
        }
        Ok(())
    });
    let before = runner.host.lock().unwrap().packages.clone();
    assert!(
        manage(&ops, Action::Install, &TARGET, deadline())
            .await
            .is_err()
    );
    let host = runner.host.lock().unwrap();
    assert_eq!(host.packages, before);
    assert_eq!(host.unit("8.5"), ("inactive", ""));
    assert_eq!(configured_default(&ops.fs).unwrap(), None);
    assert_eq!(fs::read(root.path().join(drop_in)).unwrap(), recorded);
    assert_eq!(
        fs::read_to_string(root.path().join(saved_pool)).unwrap(),
        "[www]\n; custom settings\n"
    );
    assert!(!root.path().join("etc/php/8.5/fpm/php-fpm.conf").exists());
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn startup_finishes_rollback_after_packages_were_restored() {
    let (root, ops, runner) = package_setup(PackageScenario {
        removal_fails: true,
        ..Default::default()
    });
    existing_target(&runner, "inactive", "disabled");
    write(root.path(), DEFAULT_PATH, "8.4\n");
    let probe = "etc/php/8.5/fpm/pool.d/www.conf";
    write(root.path(), probe, "[www]\n; original\n");
    // Interrupt recovery after the rollback package action. The journal and
    // its original snapshots must still be valid in a fresh FsRoot.
    let probe_path = root.path().join(probe);
    let fs = ops.fs.clone();
    runner.host.lock().unwrap().fail_recovery_reload = true;
    let error = manage(&ops, Action::Remove, &TARGET, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("recovery is pending"));
    assert_eq!(
        runner.host.lock().unwrap().packages["php8.5-fpm"],
        (CANDIDATE.to_owned(), "ii ")
    );
    assert_eq!(
        runner.host.lock().unwrap().unit("8.5"),
        ("active", "enabled")
    );
    assert_eq!(fs.journals().unwrap().len(), 1);
    assert_eq!(
        std::fs::read_to_string(&probe_path).unwrap(),
        "[www]\n; original\n"
    );

    runner.host.lock().unwrap().fail_recovery_reload = false;
    let restarted = FsRoot::new(root.path()).unwrap();
    let health = RecoveryHealth::recover_at_startup(&restarted, runner.as_ref()).await;
    assert!(!health.is_degraded().await);
    assert_eq!(
        runner.host.lock().unwrap().unit("8.5"),
        ("inactive", "disabled")
    );
    assert_eq!(
        configured_default(&restarted).unwrap().as_deref(),
        Some("8.4")
    );
    assert_eq!(
        std::fs::read_to_string(&probe_path).unwrap(),
        "[www]\n; original\n"
    );
    assert!(restarted.journals().unwrap().is_empty());
}

#[tokio::test]
async fn unrelated_packages_do_not_truncate_the_package_inventory() {
    let (_root, ops, runner) = package_setup(PackageScenario::default());
    {
        let mut host = runner.host.lock().unwrap();
        for i in 0..4000 {
            host.installed(&format!("unrelated-package-{i:04}"), "1.0-1");
        }
    }
    manage(&ops, Action::Install, &TARGET, deadline())
        .await
        .unwrap();
    let host = runner.host.lock().unwrap();
    assert_eq!(host.packages.len(), 4013);
    assert_eq!(host.packages["unrelated-package-3999"].0, "1.0-1");
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn restores_host_state_when_install_or_remove_verification_fails() {
    for (action, step) in [
        (Action::Install, "reload"),
        (Action::Install, "policy"),
        (Action::Install, "enable"),
        (Action::Install, "verify-start"),
        (Action::Install, "verify-packages"),
        (Action::Remove, "verify-packages"),
        (Action::Remove, "verify-stop"),
    ] {
        let (root, ops, runner) = package_setup(PackageScenario::default());
        if matches!(action, Action::Remove) {
            existing_target(&runner, "active", "enabled");
            write(root.path(), DEFAULT_PATH, "8.4\n");
        }
        let before = {
            let mut host = runner.host.lock().unwrap();
            host.fail_once = Some(step);
            (host.packages.clone(), host.units.clone())
        };
        let default = fs::read(ops.fs.system_path(DEFAULT_PATH)).ok();
        assert!(
            manage(&ops, action, &TARGET, deadline()).await.is_err(),
            "{step}"
        );
        let host = runner.host.lock().unwrap();
        assert!(host.fail_once.is_none(), "{step}");
        assert_eq!(host.packages, before.0, "{step}");
        assert_eq!(host.units, before.1, "{step}");
        assert_eq!(
            fs::read(ops.fs.system_path(DEFAULT_PATH)).ok(),
            default,
            "{step}"
        );
        assert!(
            !root
                .path()
                .join("etc/systemd/system/php8.5-fpm.service.d/50-lpanel.conf")
                .exists(),
            "{step}"
        );
        assert!(ops.fs.journals().unwrap().is_empty(), "{step}");
    }
}

#[tokio::test]
async fn a_failed_install_file_write_restores_the_host_even_after_rename() {
    for path in [
        DEFAULT_PATH,
        "/etc/systemd/system/php8.5-fpm.service.d/50-lpanel.conf",
    ] {
        let (_root, ops, runner) = package_setup(PackageScenario::default());
        let mut injected = false;
        ops.fs.on_transaction_write(move |target, stage| {
            if !injected && target == Path::new(path) && stage == TransactionWrite::SyncFile {
                injected = true;
                return Err(io::Error::other("injected PHP file write failure"));
            }
            Ok(())
        });
        let before = runner.host.lock().unwrap().packages.clone();
        let error = manage(&ops, Action::Install, &TARGET, deadline())
            .await
            .unwrap_err();
        assert!(error.message.contains("injected PHP file write failure"));
        assert_eq!(runner.host.lock().unwrap().packages, before);
        assert!(!ops.fs.system_path(path).exists());
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn failed_commit_restores_remove_and_set_default() {
    for action in [Action::Remove, Action::SetDefault] {
        let (root, ops, runner) = package_setup(PackageScenario::default());
        existing_target(&runner, "active", "enabled");
        write(root.path(), DEFAULT_PATH, "8.4\n");
        let before = runner.host.lock().unwrap().packages.clone();
        let mut injected = false;
        ops.fs.on_transaction_write(move |path, step| {
            if !injected
                && step == TransactionWrite::Remove
                && path
                    .extension()
                    .is_some_and(|extension| extension == "json")
            {
                injected = true;
                return Err(io::Error::other("injected PHP journal unlink failure"));
            }
            Ok(())
        });
        let error = manage(&ops, action, &TARGET, deadline()).await.unwrap_err();
        assert!(
            error
                .message
                .contains("injected PHP journal unlink failure")
        );
        assert_eq!(runner.host.lock().unwrap().packages, before);
        assert_eq!(
            runner.host.lock().unwrap().unit("8.5"),
            ("active", "enabled")
        );
        assert_eq!(configured_default(&ops.fs).unwrap().as_deref(), Some("8.4"));
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}

fn sury_install_fixture(scenario: PackageScenario) -> (TempDir, Operations, Arc<PackageRunner>) {
    let (root, ops, runner) = package_setup(PackageScenario {
        vendor_libraries: true,
        ..scenario
    });
    let platform = distribution(&ops.fs).unwrap();
    write(
        root.path(),
        SOURCE_PATH,
        &Repository::Sury.source(&platform),
    );
    write(
        root.path(),
        PREFERENCES_PATH,
        &Repository::Sury.preferences(&BTreeSet::new()),
    );
    runner.host.lock().unwrap().installed(LIBRARY, "10.46");
    (root, ops, runner)
}

#[tokio::test]
async fn php86_proposal_lists_pcre2_upgrades_when_sury_keeps_ubuntu_metapackages() {
    const REVISION: &str = "8.6.0-8+debsuryorg26.04.1+1";
    const UBUNTU_META: &str = "2:8.5+99ubuntu1";
    const SURY_META: &str = "2:8.6+108+debsuryorg26.04.1+1";
    let libraries = ["libpcre2-32-0", "libpcre2-8-0", "libpcre2-posix3"];
    let php_packages = BASE_PACKAGES.iter().copied().chain(["common"]);
    let mut inventory = String::from("php-common\tall\t2:99ubuntu1\tii \n");
    let mut fixed = String::from("Inst php-common [2:99ubuntu1] (2:108 Sury [all])\n");
    let mut sources = format!("php-common | 2:108 | {SURY_INDEX}\n");
    for library in libraries {
        writeln!(inventory, "{library}\tamd64\t10.46\tii ").unwrap();
        writeln!(fixed, "Inst {library} [10.46] (10.49 Sury [amd64])").unwrap();
        writeln!(sources, "{library} | 10.49 | {SURY_INDEX}").unwrap();
    }
    for suffix in php_packages {
        writeln!(fixed, "Inst php8.6-{suffix} ({REVISION} Sury [amd64])").unwrap();
        writeln!(sources, "php8.6-{suffix} | {REVISION} | {SURY_INDEX}").unwrap();
    }
    let mut previous = fixed.clone();
    for suffix in BASE_PACKAGES {
        writeln!(inventory, "php-{suffix}\tall\t{UBUNTU_META}\tii ").unwrap();
        writeln!(
            previous,
            "Inst php-{suffix} [{UBUNTU_META}] ({SURY_META} Sury [all])"
        )
        .unwrap();
    }
    for (simulation, selects_metapackages) in [(&previous, true), (&fixed, false)] {
        let mut commands = vec![
            output(0, &unit_properties("inactive", "")),
            output(0, POLICY), // Validate the pin migration before refreshing indexes.
            output(0, ""),
            output(0, POLICY),
            output(0, "php8.6-fpm - PHP FPM\n"),
            output(0, &format!("php8.6-fpm | {REVISION} | {SURY_INDEX}\n")),
            output(0, ""),
            output(0, &inventory),
            output(0, ""),
            output(100, "php8.6-fpm : Depends: libpcre2-8-0 (>= 10.47)"),
            output(0, simulation),
        ];
        commands.extend((0..4).map(|_| output(1, ""))); // None of the upgrades is a downgrade.
        if !selects_metapackages {
            commands.extend([output(0, &sources), output(0, &fixed)]);
            commands.extend((0..4).map(|_| output(1, "")));
        }
        let runner = Arc::new(FakeRunner::new(commands));
        let (root, ops) = setup(runner.clone());
        let platform = distribution(&ops.fs).unwrap();
        write(
            root.path(),
            SOURCE_PATH,
            &Repository::Sury.source(&platform),
        );
        write(
            root.path(),
            PREFERENCES_PATH,
            &previous_preferences("deb.sury.org"),
        );
        let result = manage(&ops, Action::Install, &params("8.6"), deadline()).await;
        if selects_metapackages {
            let error = result.unwrap_err();
            assert!(matches!(error.code, ErrorCode::Conflict));
            assert_eq!(
                error.message,
                format!(
                    "APT would change packages outside the reversible PHP package plan. APT selected php-bcmath {SURY_META}."
                )
            );
        } else {
            let proposal = result.unwrap();
            assert_eq!(proposal["status"], "needs_confirmation");
            assert_eq!(proposal["version"], "8.6");
            assert_eq!(proposal["packages"], json!(libraries.map(|name| json!({
                "name": name, "architecture": "amd64", "current_version": "10.46", "new_version": "10.49"
            }))));
            assert_eq!(proposal["digest"].as_str().unwrap().len(), 64);
        }
        assert!(runner.calls().iter().all(|command| {
            !command.args.iter().any(|arg| arg == "install")
                || command.args.iter().any(|arg| arg == "--simulate")
        }));
        let active = platform.managed_source(&ops.fs).unwrap().unwrap();
        assert_eq!(active.pin_format, PinFormat::Current);
        assert!(active.approved.is_empty());
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn proposes_exact_library_changes_reasks_and_applies_only_a_matching_digest() {
    let (_root, ops, runner) = sury_install_fixture(PackageScenario::default());
    let catalog = list(&ops, &Map::new(), deadline()).await.unwrap();
    assert_eq!(catalog["third_party_name"], "packages.sury.org");
    assert_eq!(catalog["versions"][1]["third_party"], true);
    let mut request = params("8.5");
    let proposal = manage(&ops, Action::Install, &request, deadline())
        .await
        .unwrap();
    assert_eq!(proposal["status"], "needs_confirmation");
    assert_eq!(
        proposal["packages"],
        json!([
            {"name": NEW_LIBRARY, "architecture": "amd64", "current_version": null, "new_version": "1.0"},
            {"name": LIBRARY, "architecture": "amd64", "current_version": "10.46", "new_version": "10.49"},
        ])
    );
    assert_eq!(proposal["digest"].as_str().unwrap().len(), 64);
    assert_eq!(runner.host.lock().unwrap().packages[LIBRARY].0, "10.46");
    assert!(ops.fs.journals().unwrap().is_empty());

    runner.host.lock().unwrap().installed(LIBRARY, "10.46-1");
    request.insert("confirmation_digest".to_owned(), proposal["digest"].clone());
    let revised = manage(&ops, Action::Install, &request, deadline())
        .await
        .unwrap();
    assert_eq!(revised["status"], "needs_confirmation");
    assert_ne!(proposal["digest"], revised["digest"]);
    assert_eq!(revised["packages"][1]["current_version"], "10.46-1");
    assert_eq!(runner.host.lock().unwrap().packages[LIBRARY].0, "10.46-1");
    let platform = distribution(&ops.fs).unwrap();
    assert!(
        platform
            .managed_source(&ops.fs)
            .unwrap()
            .unwrap()
            .approved
            .is_empty()
    );

    request.insert("confirmation_digest".to_owned(), revised["digest"].clone());
    assert_eq!(
        manage(&ops, Action::Install, &request, deadline())
            .await
            .unwrap(),
        json!({"applied": true})
    );
    let active = platform.managed_source(&ops.fs).unwrap().unwrap();
    assert_eq!(
        active.approved,
        BTreeSet::from([LIBRARY.to_owned(), NEW_LIBRARY.to_owned()])
    );
    let pins = fs::read_to_string(ops.fs.system_path(PREFERENCES_PATH)).unwrap();
    assert!(
        pins.contains("Explanation: System libraries approved by a LUDOM PANEL administrator\n")
    );
    assert!(pins.ends_with("Package: *:any\nPin: release o=deb.sury.org\nPin-Priority: -1\n"));
    assert_eq!(runner.host.lock().unwrap().packages[LIBRARY].0, "10.49");
    assert!(ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn php_install_refuses_removals_and_downgrades_without_pin_changes() {
    for (scenario, reason) in [
        (
            PackageScenario {
                removes_dependency: true,
                ..Default::default()
            },
            "APT would remove libkeep",
        ),
        (
            PackageScenario {
                downgrades_dependency: true,
                ..Default::default()
            },
            "APT would downgrade libpcre2-8-0:amd64 from 10.46 to 10.45",
        ),
    ] {
        let (_root, ops, runner) = sury_install_fixture(scenario);
        let error = manage(&ops, Action::Install, &params("8.5"), deadline())
            .await
            .unwrap_err();
        assert!(error.message.starts_with(reason), "{}", error.message);
        assert_eq!(runner.host.lock().unwrap().packages[LIBRARY].0, "10.46");
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn nginx_validation_failure_rolls_back_php_and_the_pins_and_keeps_libraries() {
    let (_root, ops, runner) = sury_install_fixture(PackageScenario {
        nginx_fails: true,
        ..Default::default()
    });
    let mut request = params("8.5");
    let proposal = manage(&ops, Action::Install, &request, deadline())
        .await
        .unwrap();
    request.insert("confirmation_digest".to_owned(), proposal["digest"].clone());
    let error = manage(&ops, Action::Install, &request, deadline())
        .await
        .unwrap_err();
    assert!(
        error.message.contains("Validate nginx (nginx -t) failed"),
        "{}",
        error.message
    );
    assert!(error.message.contains("were kept"), "{}", error.message);
    assert_eq!(installed(&ops.fs).unwrap(), ["8.4"]);
    assert!(ops.fs.journals().unwrap().is_empty());
    let host = runner.host.lock().unwrap();
    assert_eq!(host.packages[LIBRARY].0, "10.49");
    assert_eq!(host.packages[NEW_LIBRARY].0, "1.0");
    assert!(
        !host
            .calls
            .iter()
            .any(|call| call.args.contains(&"nginx.service".into()))
    );
    let platform = distribution(&ops.fs).unwrap();
    assert!(
        platform
            .managed_source(&ops.fs)
            .unwrap()
            .unwrap()
            .approved
            .is_empty()
    );
}
