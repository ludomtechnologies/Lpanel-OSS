use std::{
    fs,
    future::Future,
    os::unix::process::ExitStatusExt,
    pin::Pin,
    process::{ExitStatus, Output},
    sync::Arc,
};

use super::*;
use crate::{command::test_support::HostedRunner, config_txn::RecoveryHealth};

const LIBRARY_ROW: &str = "libmodsecurity3t64\tamd64\t3.0.14-1\tii \n";
const INVENTORY: &str = concat!(
    "nginx\tamd64\t1.22.1-1\tii \n",
    "libmodsecurity3t64\tamd64\t3.0.14-1\tii \n",
);
const ADDED: &str = concat!(
    "nginx\tamd64\t1.22.1-1\tii \n",
    "libmodsecurity3t64\tamd64\t3.0.14-1\tii \n",
    "libnginx-mod-http-modsecurity\tamd64\t1.0.3-1\tii \n",
    "modsecurity-crs\tall\t3.3.7-1\tii \n",
);
const PARTIAL: &str = concat!(
    "nginx\tamd64\t1.22.1-1\tii \n",
    "libmodsecurity3t64\tamd64\t3.0.14-1\tii \n",
    "libnginx-mod-http-modsecurity\tamd64\t1.0.3-1\tiHR\n",
);
const INDEX: &str = "http://deb.debian.org/debian bookworm/main amd64 Packages";
const PLAN: &str = concat!(
    "Inst libnginx-mod-http-modsecurity (1.0.3-1 Debian:12 [amd64])\n",
    "Inst modsecurity-crs (3.3.7-1 Debian:12 [all])\n",
    "Conf libnginx-mod-http-modsecurity (1.0.3-1 Debian:12 [amd64])\n",
    "Conf modsecurity-crs (3.3.7-1 Debian:12 [all])\n",
);
const AUDIT_TIMER_START: [&str; 3] = ["start", "--", AUDIT_TIMER];
const AUDIT_TIMER_STATUS: [&str; 3] = ["is-active", "--quiet", AUDIT_TIMER];
const ACTIVE: &str = "ActiveState=active\nJob=\nMainPID=123\nType=forking\n";

fn assert_service_control_is_blocked(command: &Command) {
    assert_eq!(command.program, "/usr/bin/systemd-run");
    let bindings = command
        .args
        .iter()
        .find_map(|arg| arg.to_str()?.strip_prefix("--property=BindReadOnlyPaths="))
        .unwrap();
    for path in [
        "/usr/sbin/invoke-rc.d",
        "/usr/bin/deb-systemd-invoke",
        "/usr/bin/systemctl",
    ] {
        assert!(
            bindings
                .split_whitespace()
                .any(|binding| binding == format!("/usr/bin/true:{path}"))
        );
    }
}

fn output(code: i32, stdout: &str) -> Output {
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

fn success(stdout: &str) -> Output {
    output(0, stdout)
}

fn setup(
    outputs: impl IntoIterator<Item = Output>,
) -> (tempfile::TempDir, Operations, Arc<HostedRunner>) {
    let tmp = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(tmp.path()).unwrap();
    for path in ["etc/nginx/lpanel", "var/log"] {
        fs::create_dir_all(tmp.path().join(path)).unwrap();
    }
    fs::write(
        tmp.path().join("etc/os-release"),
        "ID=debian\nVERSION_CODENAME=bookworm\n",
    )
    .unwrap();
    let runner = Arc::new(HostedRunner::new(tmp.path(), outputs));
    let ops = Operations::new(fs, runner.clone(), RecoveryHealth::default());
    (tmp, ops, runner)
}

fn install_steps(plan: &str) -> impl Iterator<Item = Output> {
    let offers = format!(
        " libnginx-mod-http-modsecurity | 1.0.3-1 | {INDEX}\n modsecurity-crs | 3.3.7-1 | {INDEX}\n"
    );
    [
        success("active\n"),
        success(""),
        success(INVENTORY),
        success(""),
        success(""),
        success(&format!("Package files:\n 500 {INDEX}\n     release o=Debian,a=oldstable,n=bookworm,c=main,b=amd64\n")),
        success(&offers),
        success(plan),
        success(&offers),
        success(plan), // revalidate the pinned plan before installation
        success(""),
        success(ADDED),
        success(""),
        success(""),
    ].into_iter()
}

#[tokio::test]
async fn connector_audit_directory_is_available_to_nginx() {
    struct Validator(FsRoot);

    impl CommandRunner for Validator {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                assert_eq!(command.args, ["-t", "-c", VALIDATION_CONFIG]);
                let config = fs::read_to_string(self.0.system_path(VALIDATION_CONFIG))?;
                let audit = config
                    .lines()
                    .find_map(|line| line.strip_prefix("SecAuditLogStorageDir "))
                    .unwrap();
                assert!(audit.starts_with("/var/lib/lpanel-agent/.waf-connector-"));
                assert!(self.0.trusted_directory(Path::new(audit)).is_ok());
                Ok(success(""))
            })
        }
    }

    let (_root, ops, _runner) = setup([]);
    ops.fs
        .private_directory(Path::new("/var/lib/lpanel-agent"))
        .unwrap();
    validate_connector(
        &ops.fs,
        &Validator(ops.fs.clone()),
        Instant::now() + Duration::from_secs(5),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn inactive_retention_timer_restores_marker_packages_and_nginx() {
    let publish_and_restore = [
        success(""),   // connector validator
        output(3, ""), // timer was inactive
        success(ACTIVE),
        success(""),   // audit storage preparation
        success(""),   // nginx validates the new generation
        success(""),   // systemd accepts the timer start
        output(3, ""), // timer does not become active
        success(""),   // stop the timer during rollback
        success(""),   // validate restored nginx before undoing APT
        success(""),   // settle APT
        success(""),   // dpkg --audit
        success(ADDED),
        success(""),
        success("Purg libnginx-mod-http-modsecurity [1.0.3-1]\nPurg modsecurity-crs [3.3.7-1]\n"),
        success(""),
        success(INVENTORY),
        success(""),
        success(INVENTORY),
        success(""),
        success(""),
        success(""),
        success(""),
    ];
    let (_tmp, ops, runner) = setup(install_steps(PLAN).chain(publish_and_restore));
    let result = enable(&ops, &Map::new(), Instant::now() + Duration::from_secs(15)).await;
    assert!(result.unwrap_err().message.contains(AUDIT_TIMER));
    assert!(!enabled(&ops.fs).unwrap());
    assert!(ops.fs.journals().unwrap().is_empty());
    let calls = runner.calls();
    let timer = calls
        .iter()
        .position(|call| call.args == AUDIT_TIMER_START)
        .unwrap();
    let purge = calls
        .iter()
        .position(|call| call.args.iter().any(|arg| arg == "purge"))
        .unwrap();
    let restart = calls
        .iter()
        .position(|call| call.args == ["restart", "nginx.service"])
        .unwrap();
    assert!(timer < purge && purge < restart);
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.args == ["stop", AUDIT_TIMER])
            .count(),
        1
    );
}

#[tokio::test]
async fn test_failure_restores_the_original_distribution_package_inventory() {
    let rollback = [
        output(1, ""), // nginx validator rejects the installed connector or CRS
        output(5, ""), // the completed package unit has already been collected
        output(1, "LoadState=not-found\n"),
        success(""), // dpkg --audit
        success(ADDED),
        success(""),
        success("Purg libnginx-mod-http-modsecurity [1.0.3-1]\nPurg modsecurity-crs [3.3.7-1]\n"),
        success(""),
        success(INVENTORY),
        success(""),
        success(INVENTORY),
        success(""),
        success(""),
        success(""),
        success(""),
    ];
    let (_tmp, ops, runner) = setup(install_steps(PLAN).chain(rollback));
    let result = enable(&ops, &Map::new(), Instant::now() + Duration::from_secs(15)).await;
    assert!(matches!(
        result.unwrap_err().code,
        ErrorCode::ConfigTestFailed
    ));
    assert!(!enabled(&ops.fs).unwrap());
    assert!(ops.fs.journals().unwrap().is_empty());
    let commands = runner.calls();
    for action in ["install", "purge"] {
        let mutation = commands
            .iter()
            .find(|command| {
                !command.args.iter().any(|arg| arg == "--simulate")
                    && command.args.iter().any(|arg| arg == action)
            })
            .unwrap();
        assert_service_control_is_blocked(mutation);
    }
    assert!(
        commands
            .iter()
            .any(|command| command.args == ["-t", "-c", VALIDATION_CONFIG])
    );
    assert!(
        commands
            .iter()
            .any(|command| command.args.iter().any(|arg| arg == "purge"))
    );
    assert!(
        commands
            .iter()
            .any(|command| command.args == ["restart", "nginx.service"])
    );
}

#[tokio::test]
async fn enables_only_after_the_grouped_nginx_validation_and_is_idempotent() {
    let apply = [
        success(""), // connector validator
        success(""), // timer activity snapshot
        success(ACTIVE),
        success(""), // audit storage unit
        success(""), // validate live config
        success(""), // start the timer
        success(""), // verify timer activity
        success(ACTIVE),
        success(""),
        success(ACTIVE),
    ];
    let (_tmp, ops, runner) = setup(install_steps(PLAN).chain(apply));
    let deadline = Instant::now() + Duration::from_secs(15);
    let expected = json!({"enabled": true});
    assert_eq!(enable(&ops, &Map::new(), deadline).await.unwrap(), expected);
    assert!(ops.fs.journals().unwrap().is_empty());
    let calls = runner.calls();
    let storage = calls
        .iter()
        .position(|call| call.args == ["start", "--", AUDIT_UNIT])
        .unwrap();
    let timer = calls
        .iter()
        .position(|call| call.args == AUDIT_TIMER_START)
        .unwrap();
    let verified = calls[timer + 1..]
        .iter()
        .position(|call| call.args == AUDIT_TIMER_STATUS)
        .unwrap()
        + timer
        + 1;
    let restart = calls
        .iter()
        .position(|call| call.args == ["restart", "nginx.service"])
        .unwrap();
    let install = calls
        .iter()
        .position(|call| call.program == "/usr/bin/systemd-run")
        .unwrap();
    let connector = calls
        .iter()
        .position(|call| call.args == ["-t", "-c", VALIDATION_CONFIG])
        .unwrap();
    let validator = calls
        .iter()
        .position(|call| call.program == "/usr/sbin/nginx" && call.args == ["-t"])
        .unwrap();
    assert_service_control_is_blocked(&calls[install]);
    assert!(
        install < connector
            && connector < storage
            && storage < validator
            && validator < timer
            && timer < verified
            && verified < restart
    );
    let before = runner.calls().len();
    assert_eq!(enable(&ops, &Map::new(), deadline).await.unwrap(), expected);
    assert_eq!(runner.calls().len(), before);
}

#[tokio::test]
async fn unavailable_audit_storage_rolls_back_enablement() {
    let (_tmp, ops, runner) = setup([
        success("active\n"),
        success(""),
        success(ADDED), // packages were installed before this request
        success(""),
        success(""), // separate connector and CRS validation
        success(""), // timer activity snapshot
        success(ACTIVE),
        output(1, ""), // systemd cannot prepare a capped mount
        success(""),   // validate the restored nginx configuration
    ]);
    let result = enable(&ops, &Map::new(), Instant::now() + Duration::from_secs(15)).await;
    assert!(matches!(
        result.unwrap_err().code,
        ErrorCode::ConfigTestFailed
    ));
    assert!(!enabled(&ops.fs).unwrap());
    assert!(ops.fs.journals().unwrap().is_empty());
    assert!(
        !runner
            .calls()
            .iter()
            .any(|call| call.args == ["restart", "nginx.service"])
    );
}

struct InterruptedInstall {
    inner: Arc<HostedRunner>,
    update: std::path::PathBuf,
}

impl CommandRunner for InterruptedInstall {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            let result = self.inner.run(command).await?;
            if command.program == "/usr/bin/systemd-run" {
                if command.args.iter().any(|arg| arg == "install")
                    && !command.args.iter().any(|arg| arg == "--reinstall")
                {
                    fs::write(&self.update, b"uncommitted dpkg status")?;
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
                if command.args.iter().any(|arg| arg == "--configure") {
                    fs::remove_file(&self.update)?;
                }
            }
            if command.args.iter().any(|arg| arg == "--simulate")
                && command.args.iter().any(|arg| arg == "purge")
            {
                assert!(!self.update.exists(), "APT refuses a dirty dpkg journal");
            }
            Ok(result)
        })
    }
}

#[tokio::test]
async fn install_timeout_drains_the_package_unit_and_repairs_dpkg_before_rollback() {
    let rollback = [
        success(""),   // synchronously stop APT and its detached dpkg writer
        output(1, ""), // replay the journal even if a package cannot be configured
        success(""),   // drain the repair unit before using APT
        success(PARTIAL),
        success(""),
        success(PLAN), // APT proposes reinstalling only planned revisions
        success(""),
        success(ADDED),
        success(""),
        success("Purg libnginx-mod-http-modsecurity [1.0.3-1]\nPurg modsecurity-crs [3.3.7-1]\n"),
        success(""),
        success(INVENTORY),
        success(""),
        success(INVENTORY),
        success(""),
        success(""),
        success(""),
        success(""),
    ];
    let (tmp, mut ops, runner) = setup(install_steps(PLAN).take(11).chain(rollback));
    let update = tmp.path().join("var/lib/dpkg/updates/0001");
    fs::create_dir_all(update.parent().unwrap()).unwrap();
    ops.runner = Arc::new(InterruptedInstall {
        inner: runner.clone(),
        update: update.clone(),
    });
    let error = enable(&ops, &Map::new(), Instant::now() + Duration::from_secs(15))
        .await
        .unwrap_err();
    assert!(
        error
            .message
            .contains("package change could not be verified"),
        "{error:?}"
    );
    assert!(!enabled(&ops.fs).unwrap());
    assert!(!update.exists());
    assert!(ops.fs.journals().unwrap().is_empty());
    let calls = runner.calls();
    assert_service_control_is_blocked(&calls[10]);
    assert!(
        calls[10]
            .args
            .iter()
            .any(|arg| arg == "--property=KillMode=control-group")
    );
    assert_eq!(calls[11].args, ["stop", "--", PACKAGE_UNIT]);
    assert_service_control_is_blocked(&calls[12]);
    assert!(calls[12].args.ends_with(&[
        "--force-confold".into(),
        "--configure".into(),
        "--pending".into()
    ]));
    assert_eq!(calls[13].args, ["stop", "--", PACKAGE_UNIT]);
    assert_service_control_is_blocked(&calls[17]);
    assert!(calls[17].args.iter().any(|arg| arg == "--no-download"));
    assert!(
        calls[17]
            .args
            .iter()
            .any(|arg| arg == "libnginx-mod-http-modsecurity:amd64=1.0.3-1")
    );
}

#[test]
fn rejects_unbounded_audit_storage_and_never_creates_logs_on_the_backing_directory() {
    assert!(valid_audit_capacity(AUDIT_CAPACITY, AUDIT_INODES));
    assert!(!valid_audit_capacity(AUDIT_CAPACITY + 1, AUDIT_INODES));
    assert!(!valid_audit_capacity(AUDIT_CAPACITY, AUDIT_INODES + 1));
    assert!(!valid_audit_capacity(0, AUDIT_INODES));
    assert!(!valid_audit_capacity(AUDIT_CAPACITY, 0));

    let tmp = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(tmp.path()).unwrap();
    let path = Path::new(audit::AUDIT_DIR).join("a".repeat(64));
    fs::create_dir(tmp.path().join("run")).unwrap();
    let parent = audit::ensure_parent(&fs).unwrap();
    fs.ensure_public_directory(&path).unwrap();
    fs.private_directory(&path.join("unexpected")).unwrap();
    let error =
        prepare_site_audit_storage(&fs, &path, parent.metadata().unwrap().dev()).unwrap_err();
    assert!(error.to_string().contains("mount point is not empty"));
}

#[test]
fn full_audit_filesystem_cannot_consume_another_sites_budget() {
    use std::io::Write;

    const PRIVATE_MOUNTS: &str = "LPANEL_TEST_WAF_PRIVATE_MOUNTS";
    if std::env::var_os(PRIVATE_MOUNTS).is_none() {
        let executable = std::env::current_exe().unwrap();
        let result = std::process::Command::new("/usr/bin/unshare")
            .args(["--mount", "--propagation", "private", "--"])
            .arg(executable)
            .args([
                "--exact",
                "modsecurity::tests::full_audit_filesystem_cannot_consume_another_sites_budget",
            ])
            .env(PRIVATE_MOUNTS, "1")
            .env("LC_ALL", "C")
            .output();
        let output = match result {
            Ok(output)
                if output
                    .stderr
                    .starts_with(b"unshare: unshare failed: Operation not permitted") =>
            {
                return;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            result => result.unwrap(),
        };
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(tmp.path()).unwrap();
    let parent = Path::new(audit::AUDIT_DIR);
    fs::create_dir(tmp.path().join("run")).unwrap();
    let parent_device = audit::ensure_parent(&fs).unwrap().metadata().unwrap().dev();
    let first = parent.join("a".repeat(64));
    let second = parent.join("b".repeat(64));
    let first_device = prepare_site_audit_storage(&fs, &first, parent_device).unwrap();
    let second_device = prepare_site_audit_storage(&fs, &second, parent_device).unwrap();
    assert_ne!(first_device, second_device);

    let open = |directory: &Path| {
        let file = directory.join("fixture");
        fs::File::create(tmp.path().join(file.strip_prefix("/").unwrap())).unwrap()
    };
    let mut first_log = open(&first);
    first_log
        .write_all(&vec![0; AUDIT_CAPACITY as usize])
        .unwrap();
    assert_eq!(
        first_log.write_all(b"full").unwrap_err().raw_os_error(),
        Some(nix::libc::ENOSPC)
    );
    open(&second).write_all(b"independent site").unwrap();

    // Neither mount has a vhost reference. A new site can reclaim both
    // even while an old worker still holds the first log open.
    prune_audit_storage(&fs).unwrap();
    assert!(fs.protected_names(parent).unwrap().is_empty());
}

#[tokio::test]
async fn enables_with_the_stock_debian_12_and_ubuntu_24_04_libraries() {
    for (distro, package) in [
        (
            "ID=debian\nVERSION_CODENAME=bookworm\n",
            "libmodsecurity3\tamd64\t3.0.9-1+deb12u2\tii \n",
        ),
        (
            "ID=ubuntu\nVERSION_CODENAME=noble\n",
            "libmodsecurity3t64\tamd64\t3.0.12-1.1build2\tii \n",
        ),
    ] {
        let installed = ADDED.replace(LIBRARY_ROW, package);
        let (tmp, ops, runner) = setup([
            success(""),
            success(&installed),
            success(""), // automatic package selections for the status probe
            success("active\n"),
            success(""),
            success(&installed),
            success(""),
            success(""),
            success(""), // timer activity snapshot
            success(ACTIVE),
            success(""), // prepare audit storage
            success(""), // validate live config
            success(""), // start the timer
            success(""), // verify timer state
            success(ACTIVE),
            success(""),
            success(ACTIVE),
        ]);
        fs::write(tmp.path().join("etc/os-release"), distro).unwrap();
        assert_eq!(
            status(&ops, &Map::new(), Instant::now() + Duration::from_secs(15))
                .await
                .unwrap(),
            json!({"enabled": false, "unavailable_reason": null})
        );
        let result = enable(&ops, &Map::new(), Instant::now() + Duration::from_secs(15))
            .await
            .unwrap();
        assert_eq!(result, json!({"enabled": true}));
        assert!(ops.fs.journals().unwrap().is_empty());
        let calls = runner.calls();
        assert!(
            calls
                .iter()
                .any(|call| call.args == ["-t", "-c", VALIDATION_CONFIG])
        );
    }
}

#[tokio::test]
async fn unsupported_library_is_unavailable_in_status_and_rejected_on_enable() {
    let installed = ADDED.replace(LIBRARY_ROW, "libmodsecurity3\tamd64\t3.0.8-1\tii \n");
    let (_tmp, ops, runner) = setup([
        success(""),
        success(&installed),
        success(""), // automatic package selections for the status probe
        success("active\n"),
        success(""),
        success(&installed),
        success(""), // automatic package selections for the enable probe
    ]);
    let deadline = Instant::now() + Duration::from_secs(15);
    assert_eq!(
        status(&ops, &Map::new(), deadline).await.unwrap(),
        json!({"enabled": false, "unavailable_reason": LIBRARY.missing_or_unsupported})
    );
    let error = enable(&ops, &Map::new(), deadline).await.unwrap_err();
    assert_eq!(error.message, LIBRARY.missing_or_unsupported);
    assert!(!enabled(&ops.fs).unwrap());
    assert!(
        !runner
            .calls()
            .iter()
            .any(|call| call.program == "/usr/bin/systemd-run")
    );
}

#[tokio::test]
async fn missing_boot_storage_hides_all_waf_directives_until_storage_is_ready() {
    use crate::templates::{VhostRules, render_vhost_with_root_and_rules};
    use lpanel_proto::validate::waf::{Mode, Policy};

    let (tmp, ops, _) = setup([]);
    let fs = &ops.fs;
    let fixture_path = |path: &Path| tmp.path().join(path.strip_prefix("/").unwrap());
    enable_fixture(fs);
    let domain = "customer.example";
    let policy = Policy {
        mode: Mode::On,
        paranoia_level: 1,
        exclusions: vec![920350],
        log_id: "1".repeat(32),
    };
    let vhost = render_vhost_with_root_and_rules(
        "alice",
        domain,
        crate::templates::SiteAttachments::default(),
        false,
        false,
        "/var/www",
        VhostRules {
            waf: Some(&policy),
            waf_enabled: true,
            ..Default::default()
        },
    )
    .unwrap()
    .contents;
    let includes: Vec<_> = vhost
        .lines()
        .filter_map(|line| {
            let path = line
                .trim()
                .strip_prefix("include /etc/nginx/lpanel/waf-enabled/")?;
            let name = path.strip_suffix(".con[f];").unwrap();
            Some(Path::new(audit::AUDIT_DIR).join(format!("{name}.conf")))
        })
        .collect();
    assert_eq!(includes.len(), 2);
    assert!(includes.iter().all(|path| !fixture_path(path).exists()));
    assert!(!vhost.contains("SecAuditLog") && !vhost.contains("modsecurity"));
    assert!(vhost.contains(".error.log crit;"));

    let site = includes[0].parent().unwrap();
    // Model a prepared site mount without requiring mount privileges.
    std::fs::create_dir_all(fixture_path(&site.join(audit::EVENTS))).unwrap();
    publish_site_fragments(fs, site, &policy).unwrap();
    let fragment = std::fs::read_to_string(fixture_path(&includes[0])).unwrap();
    assert!(fragment.contains("SecAuditLogType Concurrent"));
    assert!(fragment.contains("SecAuditLogParts AHZ"));
    assert!(fragment.contains("SecAuditLogRelevantStatus \"^$\""));
    assert!(!fragment.contains("SecAuditLog ") && !fragment.contains("SecAuditLog2 "));
    assert!(fragment.contains(&format!("SecAuditLogStorageDir {}/events", site.display())));
    assert_eq!(
        std::fs::read_to_string(fixture_path(&includes[1])).unwrap(),
        "modsecurity off;\n"
    );
    std::fs::remove_dir_all(tmp.path().join("run")).unwrap();
    assert!(enabled(fs).unwrap());
    assert!(includes.iter().all(|path| !fixture_path(path).exists()));
}

#[tokio::test]
async fn nginx_start_refuses_an_unsupported_library_after_enablement() {
    let installed = ADDED.replace(LIBRARY_ROW, "libmodsecurity3\tamd64\t3.0.8-1\tii \n");
    let (tmp, ops, runner) = setup([success(&installed), success("")]);
    enable_fixture(&ops.fs);
    let error = prepare_audit_storage(&ops.fs, runner.as_ref())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("3.0.9"));
    assert!(
        !tmp.path()
            .join(audit::AUDIT_DIR.trim_start_matches('/'))
            .exists()
    );
}

#[test]
fn checks_the_upstream_library_version_independently_of_the_distro_revision() {
    assert!(supported_library("1:3.0.12-1.1build2"));
    assert!(!supported_library("3.0.9~rc1-1"));
    assert!(supported_library("3.0.9+20260101-1"));
    assert!(supported_library("3.0.14-1+deb13u1"));
    assert!(!supported_library("3.0.8-1"));
}

#[tokio::test]
async fn refuses_apt_plans_that_upgrade_nginx() {
    let plan = format!("Inst nginx [1.22.1-1] (1.22.1-2 Debian:12 [amd64])\n{PLAN}");
    let (_tmp, ops, runner) = setup(install_steps(&plan).take(8));
    let error = enable(&ops, &Map::new(), Instant::now() + Duration::from_secs(15))
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(!enabled(&ops.fs).unwrap());
    assert!(ops.fs.journals().unwrap().is_empty());
    assert_eq!(runner.calls().len(), 8);
}
