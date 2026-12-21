use std::{
    future::Future, os::unix::process::ExitStatusExt, pin::Pin, process::Output, sync::Mutex,
};

use crate::{
    command::{
        Command, CommandRunner,
        test_support::{HostedServices, INITIAL_GENERATION},
    },
    config_txn::{BOOT_ID_PATH, NGINX_PROBE_CONFIG, recover},
    fs_root::JOURNAL_DIR,
};

use super::*;

const NEW_POOL: &str = "/etc/php/8.4/fpm/pool.d/lp-alice.conf";
const NEW_VHOST: &str = "/etc/nginx/lpanel/sites/new.example.com.conf";
const STALE_VHOST: &str = "/etc/nginx/lpanel/sites/stale.example.com.off";
const PHP_PROBE: &str = "/etc/php/8.3/fpm/pool.d/lpanel-probe.conf";
const STALE_POOL: &str = "/etc/php/8.2/fpm/pool.d/lp-alice.conf";
const INVALID_POOL: &[u8] = b"; managed-by: lpanel\ninvalid configuration";

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    Validation,
    Reload,
    ReloadThenPhpStart,
    ReloadThenPhpProgressWrite,
    Interrupt,
    RestoredNginxValidation,
    RestoredPhpStart,
    RestoredPhpProgressWrite,
    StaleUnitPending,
    FirstPhpStop,
    FirstPhpStopWithRestoreFailure,
    InterruptFirstPhpStop,
    DisabledDestination,
    RuntimeEnabledDestination,
}

struct Runner {
    services: HostedServices,
    active: Mutex<HashSet<String>>,
    fault: Mutex<Fault>,
    calls: Mutex<Vec<Command>>,
    new_pool: PathBuf,
    old_pool_dir: PathBuf,
    journal_dir: PathBuf,
}

impl Runner {
    fn new(fixture: &Fixture, fault: Fault) -> Self {
        let services = HostedServices::new(fixture.root.path());
        services
            .applied(&php_command("start", "8.3"), &output(0))
            .unwrap();
        Self {
            services,
            active: Mutex::new(HashSet::from([
                "nginx.service".into(),
                "php8.3-fpm.service".into(),
            ])),
            fault: Mutex::new(fault),
            calls: Mutex::default(),
            new_pool: fixture.path(NEW_POOL),
            old_pool_dir: fixture.path(POOL).parent().unwrap().to_owned(),
            journal_dir: fixture.path(JOURNAL_DIR),
        }
    }

    fn php_actions(&self) -> Vec<(String, String)> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter_map(|command| {
                let unit = command.args.last()?.to_str()?;
                let operation = command.args.first()?.to_str()?;
                (unit.starts_with("php") && matches!(operation, "stop" | "start"))
                    .then(|| (unit.to_owned(), operation.to_owned()))
            })
            .collect()
    }
}

impl CommandRunner for Runner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(command.clone());
            let fault = *self.fault.lock().unwrap();
            if command.program == "/usr/sbin/nginx" && command.args == ["-t"] {
                let mut fault = self.fault.lock().unwrap();
                if *fault == Fault::Validation {
                    *fault = Fault::None;
                    return Ok(output(1));
                }
                if *fault == Fault::RestoredNginxValidation {
                    return Ok(output(1));
                }
                if *fault == Fault::RestoredPhpProgressWrite {
                    fs::set_permissions(&self.journal_dir, fs::Permissions::from_mode(0o700))?;
                    *fault = Fault::None;
                }
            }
            if command.program == "/usr/sbin/php-fpm8.4"
                && fs::read(&self.new_pool).is_ok_and(|data| data == INVALID_POOL)
            {
                return Ok(output(1));
            }
            if command.program != "/usr/bin/systemctl" {
                return Ok(output(0));
            }
            let unit = command.args.last().unwrap().to_str().unwrap();
            let operation = command.args[0].to_str().unwrap();
            if unit == "php8.3-fpm.service" && operation == "stop" {
                match fault {
                    Fault::FirstPhpStop => return Ok(output(1)),
                    Fault::FirstPhpStopWithRestoreFailure => {
                        fs::set_permissions(&self.old_pool_dir, fs::Permissions::from_mode(0o777))?;
                        return Ok(output(1));
                    }
                    Fault::InterruptFirstPhpStop => {
                        panic!("simulate the agent stopping during the first PHP stop")
                    }
                    _ => {}
                }
            }
            if unit == "php8.3-fpm.service" && operation == "start" {
                match fault {
                    Fault::RestoredPhpStart => return Ok(output(1)),
                    Fault::RestoredPhpProgressWrite => {
                        // Reject the next journal write, after the restored
                        // PHP master has started and its listeners are verified.
                        fs::set_permissions(&self.journal_dir, fs::Permissions::from_mode(0o755))?;
                    }
                    _ => {}
                }
            }
            if unit == "nginx.service"
                && operation == "reload"
                && matches!(
                    fault,
                    Fault::Reload
                        | Fault::Interrupt
                        | Fault::ReloadThenPhpStart
                        | Fault::ReloadThenPhpProgressWrite
                )
            {
                *self.fault.lock().unwrap() = match fault {
                    Fault::ReloadThenPhpStart => Fault::RestoredPhpStart,
                    Fault::ReloadThenPhpProgressWrite => Fault::RestoredPhpProgressWrite,
                    _ => Fault::None,
                };
                assert_eq!(self.services.php_version().as_deref(), Some("8.4"));
                if fault == Fault::Interrupt {
                    panic!("simulate the agent stopping before nginx apply");
                }
                if matches!(
                    fault,
                    Fault::ReloadThenPhpStart | Fault::ReloadThenPhpProgressWrite
                ) {
                    // The command reports failure after the candidate has loaded.
                    self.services.applied(command, &output(0))?;
                }
                return Ok(output(1));
            }
            let mut active = self.active.lock().unwrap();
            let is_active = active.contains(unit);
            match operation {
                "is-active" => return Ok(output(if is_active { 0 } else { 3 })),
                "is-enabled" => {
                    let (state, code) = match (unit, fault) {
                        ("php8.4-fpm.service", Fault::DisabledDestination) => ("disabled", 1),
                        ("php8.4-fpm.service", Fault::RuntimeEnabledDestination) => {
                            ("enabled-runtime", 0)
                        }
                        _ => ("enabled", 0),
                    };
                    return Ok(Output {
                        stdout: format!("{state}\n").into_bytes(),
                        ..output(code)
                    });
                }
                "show" => {
                    let (state, pid) = if is_active {
                        ("active", std::process::id())
                    } else {
                        ("inactive", 0)
                    };
                    let job = if unit == "php8.2-fpm.service"
                        && *self.fault.lock().unwrap() == Fault::StaleUnitPending
                    {
                        "77"
                    } else {
                        ""
                    };
                    return Ok(unit_state(state, pid, job));
                }
                "stop" => {
                    active.remove(unit);
                }
                "start" | "restart" | "reload" | "reload-or-restart" => {
                    active.insert(unit.to_owned());
                }
                _ => panic!("unexpected command {command:?}"),
            }
            self.services.applied(command, &output(0))?;
            Ok(output(0))
        })
    }
}

fn output(code: i32) -> Output {
    Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

fn unit_state(state: &str, pid: u32, job: &str) -> Output {
    Output {
        stdout: format!(
            "ActiveState={state}\nJob={job}\nMainPID={pid}\nType=notify\nNotifyAccess=main\n"
        )
        .into_bytes(),
        ..output(0)
    }
}

fn setup(fault: Fault) -> (Fixture, Arc<Runner>, Operations, Value) {
    let fixture = Fixture::new(false);
    fixture.write(BOOT_ID_PATH, b"b66b4bd0-60ce-4faf-ad43-d364c421a621\n");
    fixture
        .fs
        .private_directory(Path::new("/var/lib/lpanel/backups"))
        .unwrap();
    fixture.seed_current_configs(false);
    for version in ["8.3", "8.4"] {
        fixture.write(&format!("/usr/sbin/php-fpm{version}"), []);
    }
    fixture.write(VHOST, MANAGED_MARKER);
    fixture.write(STALE_VHOST, MANAGED_MARKER);
    fs::set_permissions(fixture.path(STALE_VHOST), fs::Permissions::from_mode(0o640)).unwrap();
    let runner = Arc::new(Runner::new(&fixture, fault));
    let ops = Operations::new(
        fixture.fs.clone(),
        runner.clone(),
        RecoveryHealth::default(),
    );
    let mut input = desired(false);
    input.as_object_mut().unwrap().remove("dry_run");
    input["sites"][0]["php"] = json!("8.4");
    input["sites"].as_array_mut().unwrap().push(json!({
        "user": "alice", "domain": "new.example.com", "php": "8.4",
    }));
    (fixture, runner, ops, input)
}

async fn run(ops: &Operations, input: &Value) -> Result<Value, ResponseError> {
    dispatch_with_env(ops, input.as_object().unwrap(), deadline(), system_domains).await
}

const TRAFFIC_ID: &str = "1234567890abcdef1234567890abcdef";

fn enable_traffic(fixture: &Fixture, path: &str, id: &str) -> String {
    let mut config = fs::read_to_string(fixture.path(path)).unwrap();
    crate::traffic::enable_logging(&mut config, "example.com", id).unwrap();
    config
}

#[tokio::test]
async fn rebuild_keeps_traffic_history_when_reconciling_suspension() {
    for suspended in [true, false] {
        let fixture = Fixture::new(suspended);
        fixture.seed_current_configs(!suspended);
        fixture.write(BOOT_ID_PATH, b"b66b4bd0-60ce-4faf-ad43-d364c421a621\n");
        fixture.write("/usr/sbin/php-fpm8.3", []);
        let (source, destination) = if suspended {
            (VHOST, SAVED_VHOST)
        } else {
            (SAVED_VHOST, VHOST)
        };
        let config = enable_traffic(&fixture, source, TRAFFIC_ID);
        fixture.write(source, &config);

        let runner = Arc::new(Runner::new(&fixture, Fault::None));
        let ops = Operations::new(fixture.fs.clone(), runner, RecoveryHealth::default());
        let mut input = desired(suspended);
        input["dry_run"] = json!(false);
        run(&ops, &input).await.unwrap();

        assert_eq!(
            fs::read_to_string(fixture.path(destination)).unwrap(),
            config
        );
        assert_eq!(
            crate::site::traffic_identity(&fixture.fs, "alice", "example.com")
                .unwrap()
                .as_deref(),
            Some(TRAFFIC_ID)
        );
        assert_eq!(
            run(&ops, &input).await.unwrap(),
            json!({"create": [], "change": [], "delete": [], "unmanaged": []})
        );
    }
}

#[test]
fn rebuild_ignores_traffic_ids_from_other_owners_or_primary_domains() {
    let fixture = Fixture::new(true);
    fixture.seed_current_configs(false);
    let config = enable_traffic(&fixture, VHOST, TRAFFIC_ID);
    for (original, replacement) in [
        ("# lpanel-account: alice\n", "# lpanel-account: bob\n"),
        (
            "server_name example.com ",
            "server_name other.example.com example.com ",
        ),
    ] {
        let mismatched = config.replace(original, replacement);
        assert_ne!(mismatched, config);
        fixture.write(VHOST, mismatched);
        let input = desired(true);
        let (_, RebuildInput::Inline(input)) =
            validate::rebuild_input_params(input.as_object().unwrap()).unwrap()
        else {
            unreachable!()
        };
        let plan = plan(&fixture.fs, &input, deadline(), system_domains).unwrap();
        let saved = plan.create[Path::new(SAVED_VHOST)]
            .render(&fixture.fs)
            .unwrap();
        assert_eq!(crate::traffic::logging_id(saved.as_bytes()), None);
    }
}

#[test]
fn rebuild_refuses_conflicting_traffic_ids_for_the_same_site() {
    let fixture = Fixture::new(false);
    fixture.seed_current_configs(false);
    let live = enable_traffic(&fixture, VHOST, TRAFFIC_ID);
    let saved = enable_traffic(&fixture, VHOST, "fedcba0987654321fedcba0987654321");
    fixture.write(VHOST, &live);
    fixture.write(SAVED_VHOST, &saved);

    let error = fixture.plan(desired(false)).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(
        error
            .message
            .contains("conflicting traffic log identifiers")
    );
    assert_eq!(fs::read_to_string(fixture.path(VHOST)).unwrap(), live);
    assert_eq!(
        fs::read_to_string(fixture.path(SAVED_VHOST)).unwrap(),
        saved
    );
}

#[tokio::test]
async fn applies_inline_and_complete_sessions_with_the_preview_paths() {
    for session in [false, true] {
        let (fixture, runner, ops, mut input) = setup(Fault::None);
        let mut preview = input.clone();
        preview["dry_run"] = json!(true);
        let expected = run(&ops, &preview).await.unwrap();
        if session {
            let mut client = connect(Arc::new(ops.clone()));
            let id = begin(&mut client, 1).await;
            input["session_id"] = json!(id);
            input["index"] = json!(0);
            assert_eq!(
                result(rpc(&mut client, "system.rebuild_append", input).await),
                json!({"next_index": 1})
            );
            input = json!({"session_id": id, "dry_run": false});
        }
        assert_eq!(run(&ops, &input).await.unwrap(), expected);
        assert_eq!(
            expected,
            json!({
                "create": [NEW_VHOST, NEW_POOL], "change": [VHOST], "delete": [STALE_VHOST, POOL], "unmanaged": [],
            })
        );
        assert!(fixture.path(NEW_VHOST).exists() && fixture.path(NEW_POOL).exists());
        assert_ne!(fs::read(fixture.path(VHOST)).unwrap(), MANAGED_MARKER);
        assert!(!fixture.path(STALE_VHOST).exists() && !fixture.path(POOL).exists());
        assert_eq!(runner.services.php_version().as_deref(), Some("8.4"));
        assert!(fixture.fs.journals().unwrap().is_empty());
        assert!(
            runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|command| { command.args == ["reload", "nginx.service"] })
        );
        assert!(
            !runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|command| { command.args == ["restart", "nginx.service"] })
        );
        assert!(
            run(&ops, &input).await.unwrap()["create"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn rollback_restores_all_files_after_validation_or_reload_failure() {
    for fault in [Fault::Validation, Fault::Reload] {
        let (fixture, runner, ops, input) = setup(fault);
        let pool = fs::read(fixture.path(POOL)).unwrap();
        let probe = fs::read(fixture.path(NGINX_PROBE_CONFIG)).unwrap();
        let error = run(&ops, &input).await.unwrap_err();
        assert!(
            matches!(
                (fault, error.code),
                (Fault::Validation, ErrorCode::ConfigTestFailed)
                    | (Fault::Reload, ErrorCode::CommandFailed)
            ),
            "{}",
            error.message
        );
        assert_restored(&fixture, &runner, &pool, &probe);
    }
}

#[tokio::test]
async fn early_php_stop_failure_preserves_unreached_master_in_live_and_startup_rollback() {
    for fault in [Fault::FirstPhpStop, Fault::InterruptFirstPhpStop] {
        let (fixture, runner, ops, input) = setup(fault);
        runner
            .active
            .lock()
            .unwrap()
            .insert("php8.4-fpm.service".into());
        fixture.write(NEW_POOL, INVALID_POOL);

        let error = run(&ops, &input).await.unwrap_err();
        if fault == Fault::InterruptFirstPhpStop {
            assert!(matches!(error.code, ErrorCode::Internal), "{error:?}");
            let report = recover(fixture.fs.clone(), runner.clone()).await;
            assert!(report.service_errors.is_empty(), "{report:?}");
        } else {
            assert!(matches!(error.code, ErrorCode::CommandFailed), "{error:?}");
        }
        assert_eq!(
            runner.php_actions(),
            [("php8.3-fpm.service".into(), "stop".into())]
        );
        assert!(runner.active.lock().unwrap().contains("php8.4-fpm.service"));
        assert_eq!(fs::read(fixture.path(NEW_POOL)).unwrap(), INVALID_POOL);
        assert!(fixture.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn rebuild_requires_a_persistently_enabled_destination_before_changing_files() {
    for (fault, already_staged) in [
        (Fault::DisabledDestination, false),
        (Fault::RuntimeEnabledDestination, false),
        (Fault::DisabledDestination, true),
    ] {
        let (fixture, runner, ops, input) = setup(fault);
        if already_staged {
            fixture.write(NEW_POOL, render_php_pool("alice", "8.4").unwrap().contents);
        }
        let pool = fs::read(fixture.path(POOL)).unwrap();
        let probe = fs::read(fixture.path(NGINX_PROBE_CONFIG)).unwrap();
        let error = run(&ops, &input).await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
        assert!(
            error
                .message
                .contains("must be persistently enabled at boot")
        );
        assert!(runner.php_actions().is_empty());
        if already_staged {
            assert!(fixture.path(NEW_POOL).exists());
            fs::remove_file(fixture.path(NEW_POOL)).unwrap();
        }
        assert_restored(&fixture, &runner, &pool, &probe);
    }
}

#[tokio::test]
async fn rebuild_moves_the_listener_to_an_already_rendered_destination() {
    let (fixture, runner, ops, input) = setup(Fault::None);
    fixture.write(NEW_POOL, render_php_pool("alice", "8.4").unwrap().contents);
    let result = run(&ops, &input).await.unwrap();
    assert_eq!(result["create"], json!([NEW_VHOST]));
    assert!(!fixture.path(POOL).exists());
    assert_eq!(runner.services.php_version().as_deref(), Some("8.4"));
    assert!(fixture.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn rebuild_does_not_start_a_disabled_unit_for_an_in_place_pool_repair() {
    let (fixture, runner, ops, input) = setup(Fault::DisabledDestination);
    fs::remove_file(fixture.path(POOL)).unwrap();
    fixture.write(NEW_POOL, INVALID_POOL);

    let error = run(&ops, &input).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert!(
        error
            .message
            .contains("must be persistently enabled at boot")
    );
    assert_eq!(fs::read(fixture.path(NEW_POOL)).unwrap(), INVALID_POOL);
    assert!(runner.php_actions().is_empty());
    assert!(fixture.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn startup_recovers_an_unreached_unit_that_loaded_candidate_files_during_boot() {
    let (fixture, runner, ops, input) = setup(Fault::InterruptFirstPhpStop);
    let pool = fs::read(fixture.path(POOL)).unwrap();
    let probe = fs::read(fixture.path(NGINX_PROBE_CONFIG)).unwrap();
    assert!(run(&ops, &input).await.is_err());
    assert!(!fixture.path(POOL).exists() && fixture.path(NEW_POOL).exists());
    fixture.write(BOOT_ID_PATH, b"aa85e534-a199-48f8-a84f-20be0d7bafd2\n");
    runner
        .services
        .applied(&php_command("stop", "8.3"), &output(0))
        .unwrap();
    runner
        .services
        .applied(&php_command("start", "8.4"), &output(0))
        .unwrap();
    *runner.active.lock().unwrap() =
        HashSet::from(["nginx.service".into(), "php8.4-fpm.service".into()]);
    *runner.fault.lock().unwrap() = Fault::None;

    let report = recover(fixture.fs.clone(), runner.clone()).await;
    assert!(report.service_errors.is_empty(), "{report:?}");
    assert_restored(&fixture, &runner, &pool, &probe);
}

#[tokio::test]
async fn boot_rechecks_a_master_preserved_while_restoring_its_files_failed() {
    let (fixture, runner, ops, input) = setup(Fault::FirstPhpStopWithRestoreFailure);
    let pool = fs::read(fixture.path(POOL)).unwrap();
    let probe = fs::read(fixture.path(NGINX_PROBE_CONFIG)).unwrap();
    let permissions = fs::metadata(&runner.old_pool_dir).unwrap().permissions();
    let error = run(&ops, &input).await.unwrap_err();
    assert!(error.message.contains("rollback"), "{error:?}");
    assert_eq!(runner.services.php_version().as_deref(), Some("8.3"));
    assert!(!fixture.path(POOL).exists());
    assert_eq!(fixture.fs.journals().unwrap().len(), 1);

    fs::set_permissions(&runner.old_pool_dir, permissions).unwrap();
    fixture.write(BOOT_ID_PATH, b"aa85e534-a199-48f8-a84f-20be0d7bafd2\n");
    runner
        .services
        .applied(&php_command("stop", "8.3"), &output(0))
        .unwrap();
    runner
        .services
        .applied(&php_command("start", "8.3"), &output(0))
        .unwrap();
    assert_eq!(runner.services.php_version(), None);
    *runner.fault.lock().unwrap() = Fault::None;

    let report = recover(fixture.fs.clone(), runner.clone()).await;
    assert!(report.service_errors.is_empty(), "{report:?}");
    assert_restored(&fixture, &runner, &pool, &probe);
}

#[tokio::test]
async fn startup_restores_an_interrupted_rebuild_after_php_started() {
    let (fixture, runner, ops, input) = setup(Fault::Interrupt);
    let pool = fs::read(fixture.path(POOL)).unwrap();
    let probe = fs::read(fixture.path(NGINX_PROBE_CONFIG)).unwrap();
    let error = run(&ops, &input).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Internal), "{error:?}");
    assert!(!fixture.path(POOL).exists() && fixture.path(NEW_POOL).exists());
    assert_eq!(fixture.fs.journals().unwrap().len(), 1);

    let report = recover(fixture.fs.clone(), runner.clone()).await;
    assert!(report.service_errors.is_empty(), "{report:?}");
    assert_restored(&fixture, &runner, &pool, &probe);
}

#[tokio::test]
async fn rebuild_page_cache_quota_is_restored_on_reload_failure_and_startup() {
    for fault in [Fault::Reload, Fault::Interrupt] {
        let (mut fixture, runner, mut ops, mut input) = setup(fault);
        let quotas = Arc::new(page_cache::FakeQuotas::default());
        fixture.fs.page_cache_quotas = Some(quotas.clone());
        ops.fs = fixture.fs.clone();
        let id = page_cache::cache_id("alice", "example.com");
        let new_site = page_cache::cache_id("alice", "new.example.com");
        quotas.set(&id, 32);
        input["sites"][0]["page_cache_mb"] = json!(10);
        input["sites"][1]["page_cache_mb"] = json!(20);
        let original = fs::read(fixture.path(VHOST)).unwrap();

        run(&ops, &input).await.unwrap_err();
        if fault == Fault::Interrupt {
            assert!(quotas.has_size(&id, 10));
            assert!(quotas.has_size(&new_site, 20));
            assert_eq!(fixture.fs.journals().unwrap().len(), 1);
            let report = recover(fixture.fs.clone(), runner).await;
            assert!(report.service_errors.is_empty(), "{report:?}");
        }
        assert!(quotas.has_size(&id, 32));
        assert!(quotas.has_size(&new_site, 1));
        assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), original);
        assert!(fixture.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn startup_restores_php_even_when_restored_nginx_config_is_invalid() {
    for candidate_loaded in [false, true] {
        let (fixture, runner, ops, input) = setup(Fault::Interrupt);
        assert!(run(&ops, &input).await.is_err());
        assert_eq!(runner.services.php_version().as_deref(), Some("8.4"));
        if candidate_loaded {
            runner
                .services
                .applied(&nginx_command("restart"), &output(0))
                .unwrap();
        }
        *runner.fault.lock().unwrap() = Fault::RestoredNginxValidation;

        let report = recover(fixture.fs.clone(), runner.clone()).await;
        assert!(
            report
                .service_errors
                .iter()
                .any(|error| error.service == "nginx.service")
        );
        assert!(fixture.path(POOL).exists() && !fixture.path(NEW_POOL).exists());
        assert_eq!(runner.services.php_version().as_deref(), Some("8.3"));
        {
            let active = runner.active.lock().unwrap();
            assert!(!active.contains("php8.4-fpm.service"));
            assert_eq!(active.contains("nginx.service"), !candidate_loaded);
        }
        assert_eq!(fixture.fs.journals().unwrap().len(), 1);
        let php_actions = runner.php_actions();
        let retry = recover(fixture.fs.clone(), runner.clone()).await;
        assert!(!retry.service_errors.is_empty());
        assert_eq!(runner.php_actions(), php_actions);
    }
}

#[tokio::test]
async fn live_rollback_restores_nginx_even_when_php_cannot_restart() {
    let (fixture, runner, ops, input) = setup(Fault::ReloadThenPhpStart);
    let error = run(&ops, &input).await.unwrap_err();
    assert!(error.message.contains("rollback"), "{error:?}");
    assert_eq!(runner.services.served_generations(), [INITIAL_GENERATION]);
    assert_eq!(runner.services.php_version(), None);
    assert!(!runner.active.lock().unwrap().contains("php8.4-fpm.service"));
    assert!(fixture.path(POOL).exists() && !fixture.path(NEW_POOL).exists());
    assert_eq!(fixture.fs.journals().unwrap().len(), 1);
}

#[tokio::test]
async fn php_progress_write_failure_keeps_rebuild_replayable_and_recovers_nginx() {
    for startup in [false, true] {
        let fault = if startup {
            Fault::Interrupt
        } else {
            Fault::ReloadThenPhpProgressWrite
        };
        let (fixture, runner, ops, input) = setup(fault);
        let pool = fs::read(fixture.path(POOL)).unwrap();
        let probe = fs::read(fixture.path(NGINX_PROBE_CONFIG)).unwrap();
        let error = run(&ops, &input).await.unwrap_err();
        let health = if startup {
            runner
                .services
                .applied(&nginx_command("reload"), &output(0))
                .unwrap();
            *runner.fault.lock().unwrap() = Fault::RestoredPhpProgressWrite;
            RecoveryHealth::recover_at_startup(&fixture.fs, runner.as_ref()).await
        } else {
            assert!(error.message.contains("rollback"), "{error:?}");
            ops.recovery.clone()
        };
        assert_eq!(runner.services.served_generations(), [INITIAL_GENERATION]);
        assert_eq!(runner.services.php_version().as_deref(), Some("8.3"));
        assert_eq!(fixture.fs.journals().unwrap().len(), 1);
        let report = health.report().await;
        assert!(
            report.service_errors.iter().any(|error| {
                error.service == "php8.3-fpm.service" && error.message.contains(JOURNAL_DIR)
            }),
            "{report:?}"
        );

        let php_actions = runner.php_actions();
        let retry_fs = fixture.fs.clone();
        let retry_runner = runner.clone();
        let retry_health = health.clone();
        let retry = tokio::spawn(async move {
            retry_health
                .retry_services(&retry_fs, retry_runner.as_ref())
                .await;
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !health.report().await.service_errors.is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("background retry should clear recovery health");
        retry.abort();
        assert_eq!(runner.php_actions(), php_actions);
        assert_restored(&fixture, &runner, &pool, &probe);
    }
}

#[tokio::test]
async fn stale_pool_cleanup_checks_the_uninstalled_unit_with_a_shared_live_socket() {
    for fault in [Fault::None, Fault::StaleUnitPending] {
        let (fixture, runner, ops, _) = setup(fault);
        fixture.seed_current_configs(false);
        fs::remove_file(fixture.path(STALE_VHOST)).unwrap();
        fixture.write(STALE_POOL, POOL_MARKER);
        let mut input = desired(false);
        input["dry_run"] = json!(false);

        let result = run(&ops, &input).await;
        if fault == Fault::None {
            assert_eq!(result.unwrap()["delete"], json!([STALE_POOL]));
            assert!(!fixture.path(STALE_POOL).exists());
            fixture.write(STALE_POOL, POOL_MARKER);
            runner
                .active
                .lock()
                .unwrap()
                .insert("php8.2-fpm.service".into());
            let error = run(&ops, &input).await.unwrap_err();
            assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
            assert!(error.message.contains("uninstalled but still running"));
        } else {
            let error = result.unwrap_err();
            assert!(
                error.message.contains("no confirmed restart completion"),
                "{error:?}"
            );
        }
        assert_eq!(fs::read(fixture.path(STALE_POOL)).unwrap(), POOL_MARKER);
        assert_eq!(runner.services.php_version().as_deref(), Some("8.3"));
        assert!(fixture.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn rebuilds_saved_pools_without_activating_a_suspended_account() {
    let fixture = Fixture::new(true);
    fixture.seed_current_configs(true);
    fixture
        .fs
        .private_directory(Path::new("/var/lib/lpanel/backups"))
        .unwrap();
    fixture.write("/usr/sbin/php-fpm8.4", []);
    let stale = "/etc/php/8.2/fpm/pool.d/lp-olduser.conf";
    fixture.write(stale, POOL_MARKER);
    let runner = Arc::new(FakeRunner::new([
        Ok(output(0)),
        Ok(unit_state("inactive", 0, "")),
    ]));
    let ops = Operations::new(
        fixture.fs.clone(),
        runner.clone(),
        RecoveryHealth::default(),
    );
    let mut input = desired(true);
    input["dry_run"] = json!(false);
    input["sites"][0]["php"] = json!("8.4");

    let saved = "/etc/php/8.4/fpm/pool.d/lp-alice.off";
    let result = run(&ops, &input).await.unwrap();
    assert_eq!(result["create"], json!([saved]));
    assert_eq!(result["delete"], json!([stale, SAVED_POOL]));
    assert!(fixture.path(saved).exists());
    for path in [SAVED_POOL, NEW_POOL, stale] {
        assert!(!fixture.path(path).exists(), "{path}");
    }
    assert!(fixture.fs.journals().unwrap().is_empty());
    let calls = runner.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].program, "/usr/sbin/php-fpm8.4");
    assert_eq!(calls[0].args[..2], ["-t", "-y"]);
    assert_eq!(calls[1].args[0], "show");
    assert_eq!(calls[1].args.last().unwrap(), "php8.2-fpm.service");
}

#[tokio::test]
async fn rebuilding_only_a_saved_vhost_does_not_apply_nginx() {
    let fixture = Fixture::new(true);
    fixture.seed_current_configs(true);
    let live = fs::read(fixture.path(VHOST)).unwrap();
    fixture
        .fs
        .private_directory(Path::new("/var/lib/lpanel/backups"))
        .unwrap();
    fixture.write(SAVED_VHOST, MANAGED_MARKER);
    let runner = Arc::new(FakeRunner::new([Ok(output(0))]));
    let ops = Operations::new(
        fixture.fs.clone(),
        runner.clone(),
        RecoveryHealth::default(),
    );
    let mut input = desired(true);
    input["dry_run"] = json!(false);

    assert_eq!(
        run(&ops, &input).await.unwrap()["change"],
        json!([SAVED_VHOST])
    );
    assert_ne!(fs::read(fixture.path(SAVED_VHOST)).unwrap(), MANAGED_MARKER);
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), live);
    assert!(!fixture.path(NGINX_PROBE_CONFIG).exists());
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].program, "/usr/sbin/nginx");
    assert_eq!(calls[0].args[..2], ["-t", "-c"]);
    assert!(fixture.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn rebuild_validates_and_recreates_a_missing_saved_waf_vhost_without_runtime_storage() {
    struct AuditValidator;

    impl CommandRunner for AuditValidator {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                assert_eq!(command.program, "/usr/sbin/nginx");
                assert_eq!(command.args[..2], ["-t", "-c"]);
                let config = Path::new(&command.args[2]);
                let candidate = fs::read_to_string(config)?;
                assert!(candidate.contains("# lpanel-waf: "));
                assert!(!candidate.contains("/etc/nginx/lpanel/waf-enabled/"));
                assert!(!candidate.contains("modsecurity"));
                Ok(output(0))
            })
        }
    }

    let fixture = Fixture::new(true);
    crate::modsecurity::enable_fixture(&fixture.fs);
    fixture.seed_current_configs(true);
    fs::remove_file(fixture.path(SAVED_VHOST)).unwrap();
    let live = fs::read(fixture.path(VHOST)).unwrap();
    fixture
        .fs
        .private_directory(Path::new("/var/lib/lpanel/backups"))
        .unwrap();
    let ops = Operations::new(
        fixture.fs.clone(),
        Arc::new(AuditValidator),
        RecoveryHealth::default(),
    );
    let mut input = desired(true);
    input["dry_run"] = json!(false);
    input["sites"][0]["waf"] = json!({
        "mode": "on",
        "paranoia_level": 1,
        "exclusions": [],
        "log_id": "00112233445566778899aabbccddeeff",
    });

    let result = run(&ops, &input).await.unwrap();
    assert_eq!(result["create"], json!([SAVED_VHOST]));
    let saved = fs::read_to_string(fixture.path(SAVED_VHOST)).unwrap();
    assert!(saved.contains("include /etc/nginx/lpanel/waf-enabled/"));
    assert!(!saved.contains("SecAuditLogStorageDir"));
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), live);
    assert!(!fixture.path(crate::modsecurity::audit::AUDIT_DIR).exists());
    assert!(fixture.fs.journals().unwrap().is_empty());
}

fn assert_restored(fixture: &Fixture, runner: &Runner, pool: &[u8], probe: &[u8]) {
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), MANAGED_MARKER);
    assert_eq!(fs::read(fixture.path(STALE_VHOST)).unwrap(), MANAGED_MARKER);
    assert_eq!(
        fs::metadata(fixture.path(STALE_VHOST))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(fs::read(fixture.path(POOL)).unwrap(), pool);
    assert_eq!(fs::read(fixture.path(NGINX_PROBE_CONFIG)).unwrap(), probe);
    for path in [NEW_VHOST, NEW_POOL, PHP_PROBE] {
        assert!(!fixture.path(path).exists(), "{path}");
    }
    assert_eq!(runner.services.php_version().as_deref(), Some("8.3"));
    assert!(!runner.active.lock().unwrap().contains("php8.4-fpm.service"));
    assert!(fixture.fs.journals().unwrap().is_empty());
}
