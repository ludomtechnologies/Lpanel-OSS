use super::*;

pub(crate) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/redis-package.json";
const MARKER: &str = "/var/lib/lpanel-agent/hosted-runtime/redis-installed";
const UNIT: &str = "redis-server.service";
const PROBE_UNIT: &str = "lpanel-verify-redis.service";
const PACKAGE_UNIT: &str = "lpanel-install-redis.service";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Install {
    plan: DistributionInstall,
}

pub(crate) async fn version(
    host: &PhpHost<'_>,
    deadline: Instant,
) -> Result<Option<String>, ResponseError> {
    if !crate::hosted_runtime::redis_available(host.fs) {
        return Ok(None);
    }
    let output = run_checked(
        host,
        Command::new("/usr/bin/redis-server", Duration::from_secs(3))
            .clear_environment()
            .args(["--version"]),
        deadline,
        "Read Redis version",
    )
    .await?;
    let version = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|text| {
            text.split_ascii_whitespace()
                .find_map(|field| field.strip_prefix("v="))
        })
        .filter(|version| lpanel_proto::validate::hosted_runtime::runtime_version(version))
        .ok_or_else(|| conflict("Redis did not report a supported version"))?;
    Ok(Some(version.to_owned()))
}

fn command(args: &[&str]) -> Command {
    Command::new("/usr/bin/systemctl", Duration::from_secs(15))
        .clear_environment()
        .args(args.iter().copied())
        .wait_for_exit_on_failure()
}

async fn unit(
    host: &PhpHost<'_>,
    action: &str,
    name: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    run_checked(
        host,
        command(&[action, "--", name]),
        deadline,
        "Set Redis service state",
    )
    .await
    .map(drop)
}

async fn unit_state(
    host: &PhpHost<'_>,
    deadline: Instant,
) -> Result<(String, String), ResponseError> {
    let output = run_checked(
        host,
        command(&["show", "--property=LoadState,ActiveState", "--", UNIT]),
        deadline,
        "Read distribution Redis service state",
    )
    .await?;
    let text = String::from_utf8_lossy(&output.stdout);
    let read = |key| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::to_owned)
    };
    match (read("LoadState="), read("ActiveState=")) {
        (Some(load), Some(active)) => Ok((load, active)),
        _ => Err(package_failed("Read Redis unit state")),
    }
}

async fn disable_vendor_links(host: &PhpHost<'_>, deadline: Instant) -> Result<(), ResponseError> {
    // systemctl disable ignores a masked unit. Remove links tracked by the
    // distro helper while keeping the mask in place across crashes and reboot.
    run_checked(
        host,
        Command::new("/usr/bin/env", Duration::from_secs(15))
            .clear_environment()
            .args([
                "DPKG_MAINTSCRIPT_PACKAGE=redis-server",
                "/usr/bin/deb-systemd-helper",
                "disable",
                UNIT,
            ])
            .wait_for_exit_on_failure(),
        deadline,
        "Disable Redis distribution unit links",
    )
    .await?;
    for link in [
        "/etc/systemd/system/multi-user.target.wants/redis-server.service",
        "/etc/systemd/system/redis.service",
    ] {
        match fs::symlink_metadata(host.fs.system_path(link)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => {
                return Err(package_failed(
                    "Verify removal of default Redis enablement links",
                ));
            }
        }
    }
    Ok(())
}

async fn verify(host: &PhpHost<'_>, deadline: Instant) -> Result<(), ResponseError> {
    if !version(host, deadline).await?.is_some_and(|version| {
        version
            .split('.')
            .next()
            .and_then(|major| major.parse::<u32>().ok())
            .is_some_and(|major| major >= 6)
    }) {
        return Err(conflict("Redis 6 or newer with ACL support is required"));
    }
    // Type=notify requires Redis to signal systemd readiness. Parsing the
    // ACL directives and opening the private socket must both succeed first.
    let probe = Command::new("/usr/bin/systemd-run", Duration::from_secs(15))
        .clear_environment()
        .args([
            "--quiet",
            "--collect",
            "--no-ask-password",
            "--unit=lpanel-verify-redis",
            "--property=Type=notify",
            "--property=DynamicUser=yes",
            "--property=RuntimeMaxSec=20s",
            "--property=TimeoutStartSec=8s",
            "--property=TimeoutStopSec=4s",
            "--property=RuntimeDirectory=lpanel-verify-redis",
            "--property=RuntimeDirectoryMode=0700",
            "--property=PrivateNetwork=yes",
            "--property=RestrictAddressFamilies=AF_UNIX",
            "--",
            "/usr/bin/redis-server",
            "--port",
            "0",
            "--daemonize",
            "no",
            "--unixsocket",
            "/run/lpanel-verify-redis/redis.sock",
            "--unixsocketperm",
            "700",
            "--supervised",
            "systemd",
            "--save",
            "",
            "--appendonly",
            "no",
            "--user",
            "default",
            "off",
        ])
        .wait_for_exit_on_failure();
    let result = run_checked(
        host,
        probe,
        deadline,
        "Verify Redis ACL and systemd readiness",
    )
    .await;
    stop_probe(host, Instant::now() + Duration::from_secs(15)).await?;
    result.map(drop)
}

async fn stop_probe(host: &PhpHost<'_>, deadline: Instant) -> Result<(), ResponseError> {
    crate::config_txn::stop_transient_unit(host.runner, PROBE_UNIT, deadline)
        .await
        .map_err(crate::account::config_error)
}

fn committed(fs: &FsRoot) -> Result<bool, ResponseError> {
    match read_file(fs, MARKER, 32)?.as_deref() {
        Some(b"1\n") => Ok(true),
        None | Some(b"pending\n") => Ok(false),
        Some(_) => Err(conflict("Invalid Redis installation marker")),
    }
}

pub(crate) async fn recover(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let Some(bytes) = read_file(fs, JOURNAL, 4 * 1024 * 1024)? else {
        return Ok(());
    };
    if !committed(fs)? {
        let change: Install = serde_json::from_slice(&bytes)
            .map_err(|_| conflict("Invalid Redis package recovery record"))?;
        let apt = repository::RuntimeApt::new(fs)?;
        let host = apt.host(fs, runner, PACKAGE_UNIT);
        stop_probe(&host, deadline).await?;
        change.plan.restore(&host, deadline).await?;
        if unit_state(&host, deadline).await?.0 == "masked" {
            unit(&host, "unmask", UNIT, deadline).await?;
        }
        if unit_state(&host, deadline).await? != ("not-found".into(), "inactive".into()) {
            return Err(package_failed(
                "Verify rollback of Redis package installation",
            ));
        }
        fs.remove_file(Path::new(MARKER)).map_err(fs_error)?;
    }
    fs.remove_file(Path::new(JOURNAL)).map_err(fs_error)
}

pub(crate) async fn install(ops: &Operations, deadline: Instant) -> Result<(), ResponseError> {
    *ops.runtime_install_progress.lock().await = Some("apt_plan");
    crate::package_log::phase("Checking the distribution package plan");
    let host = PhpHost::from(ops);
    if committed(host.fs)? {
        if unit_state(&host, deadline).await? != ("masked".into(), "inactive".into()) {
            return Err(conflict(
                "Restore the mask on the distribution Redis service",
            ));
        }
        return verify(&host, deadline).await;
    }
    if unit_state(&host, deadline).await? != ("not-found".into(), "inactive".into()) {
        return Err(conflict("A distribution Redis service already exists"));
    }
    let apt = repository::RuntimeApt::new(&ops.fs)?;
    let host = apt.host(&ops.fs, ops.runner.as_ref(), PACKAGE_UNIT);
    let dependency = DistributionDependency {
        names: &["redis-server"],
        supported: |_| true,
        missing_or_unsupported: "The distribution Redis package is unavailable",
    };
    let plan = prepare_distribution_install(&host, &["redis-server"], &dependency, deadline)
        .await?
        .ok_or_else(|| conflict("Redis is already installed outside LUDOM PANEL"))?;
    let change = Install { plan };
    host.fs
        .durable_private_directory(Path::new(MARKER).parent().ok_or_else(interrupted)?)
        .map_err(fs_error)?;
    // Reserve the marker inode before package changes so publication can
    // restore the pending decision if its directory sync fails.
    host.fs
        .write_atomic(MARKER, b"pending\n", 0o600, agent_owner())
        .map_err(fs_error)?;
    host.fs
        .write_atomic(
            JOURNAL,
            &serde_json::to_vec(&change).map_err(|_| interrupted())?,
            0o600,
            agent_owner(),
        )
        .map_err(fs_error)?;
    let result = async {
        unit(&host, "mask", UNIT, deadline).await?;
        if unit_state(&host, deadline).await? != ("masked".into(), "inactive".into()) {
            return Err(package_failed(
                "Mask the default Redis service before installation",
            ));
        }
        *ops.runtime_install_progress.lock().await = Some("apt_install");
        crate::package_log::phase("Installing Redis with the default service disabled");
        change.plan.apply(&host, deadline).await?;
        unit(&host, "stop", UNIT, deadline).await?;
        disable_vendor_links(&host, deadline).await?;
        if unit_state(&host, deadline).await? != ("masked".into(), "inactive".into()) {
            return Err(package_failed(
                "Verify the default Redis service is stopped and disabled",
            ));
        }
        *ops.runtime_install_progress.lock().await = Some("redis_verify");
        crate::package_log::phase("Checking Redis ACLs and systemd readiness");
        verify(&host, deadline).await?;
        host.fs
            .replace_atomic_with_rollback(Path::new(MARKER), b"1\n", 0o600, agent_owner())
            .map_err(fs_error)
    }
    .await;
    let recovered = recover(
        host.fs,
        host.runner,
        Instant::now() + Duration::from_secs(120),
    )
    .await;
    if let Err(error) = recovered {
        ops.recovery
            .record_issue("Redis package transaction", error.message.clone())
            .await;
        return Err(error);
    }
    ops.recovery.clear_issue("Redis package transaction").await;
    result
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        os::unix::process::ExitStatusExt,
        pin::Pin,
        process::{ExitStatus, Output},
        sync::{Arc, Mutex},
    };

    use super::*;
    use crate::config_txn::RecoveryHealth;
    use repository::test_support::{assert_runtime_apt, configure_php_repository};

    const INDEX: &str = "http://deb.debian.org/debian bookworm/main amd64 Packages";
    const VERSION: &str = "7.0.15-1";
    const PLAN: &str = "Inst redis-tools (7.0.15-1 Debian [amd64])\nInst redis-server (7.0.15-1 Debian [amd64])\nConf redis-tools (7.0.15-1 Debian [amd64])\nConf redis-server (7.0.15-1 Debian [amd64])\n";

    #[derive(Debug, Default)]
    struct State {
        masked: bool,
        installed: bool,
        disabled: bool,
        simulated: usize,
        probed: bool,
        reported_version: bool,
    }

    struct Runner {
        fs: FsRoot,
        state: Mutex<State>,
        third_party: bool,
        reject_probe: bool,
    }

    impl CommandRunner for Runner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                let mut state = self.state.lock().unwrap();
                let args: Vec<_> = command
                    .args
                    .iter()
                    .map(|arg| arg.to_str().unwrap())
                    .collect();
                assert_runtime_apt(&self.fs, &args);
                let output = |stdout: &str, status| {
                    Ok(Output {
                        stdout: stdout.as_bytes().to_vec(),
                        stderr: Vec::new(),
                        status: ExitStatus::from_raw(status << 8),
                    })
                };
                if command.program == "/usr/bin/systemctl" {
                    let unit = args.last().copied().unwrap();
                    if unit != UNIT {
                        if unit == PACKAGE_UNIT && args.contains(&"stop") {
                            return output("", 0);
                        }
                        assert_eq!(unit, PROBE_UNIT);
                        return output("LoadState=not-found\nActiveState=inactive\nJob=\n", 0);
                    }
                    return match args[0] {
                        "show" => output(
                            if state.masked {
                                "LoadState=masked\nActiveState=inactive\n"
                            } else {
                                "LoadState=not-found\nActiveState=inactive\n"
                            },
                            0,
                        ),
                        "mask" => {
                            assert!(self.fs.system_path(JOURNAL).is_file());
                            state.masked = true;
                            output("", 0)
                        }
                        "unmask" => {
                            state.masked = false;
                            output("", 0)
                        }
                        "stop" => {
                            assert!(state.masked);
                            output("", 0)
                        }
                        _ => panic!("unexpected systemctl {args:?}"),
                    };
                }
                if args.contains(&"/usr/bin/deb-systemd-helper") {
                    assert!(args.ends_with(&["disable", UNIT]));
                    assert!(state.masked && state.installed);
                    state.disabled = true;
                    return output("", 0);
                }
                if command.program == "/usr/bin/redis-server" {
                    assert!(state.installed);
                    state.reported_version = true;
                    return output("Redis server v=7.0.15", 0);
                }
                if args.contains(&"--unit=lpanel-verify-redis") {
                    assert!(state.masked && state.disabled);
                    assert!(args.contains(&"--property=Type=notify"));
                    assert!(
                        args.windows(3)
                            .any(|window| window == ["--user", "default", "off"])
                    );
                    state.probed = true;
                    return output("", i32::from(self.reject_probe));
                }
                if args.contains(&"/usr/bin/dpkg-query") {
                    return output(
                        if state.installed {
                            "redis-server\tamd64\t7.0.15-1\tii \nredis-tools\tamd64\t7.0.15-1\tii \n"
                        } else {
                            ""
                        },
                        0,
                    );
                }
                if args.contains(&"/usr/bin/dpkg")
                    || args.contains(&"/usr/bin/apt-mark")
                    || args.contains(&"update")
                {
                    return output("", 0);
                }
                if args.contains(&"policy") {
                    return output(
                        &format!(
                            "Package files:\n 500 {INDEX}\n     release o=Debian,a=oldstable,n=bookworm,c=main,b=amd64\n"
                        ),
                        0,
                    );
                }
                if args.contains(&"madison") {
                    let mut offers = format!(
                        "redis-server | {VERSION} | {INDEX}\nredis-tools | {VERSION} | {INDEX}\n"
                    );
                    if self.third_party {
                        offers.push_str(&format!(
                            "redis-tools | {VERSION} | https://packages.sury.org/php bookworm/main amd64 Packages\n"
                        ));
                    }
                    return output(&offers, 0);
                }
                if args.contains(&"purge") {
                    assert!(state.installed && state.masked);
                    if args.contains(&"--simulate") {
                        return output(
                            "Purg redis-server [7.0.15-1]\nPurg redis-tools [7.0.15-1]\n",
                            0,
                        );
                    }
                    self.fs.remove_file(Path::new("/usr/bin/redis-server"))?;
                    state.installed = false;
                    return output("", 0);
                }
                assert!(
                    args.contains(&"install")
                        && args.contains(&"--no-remove")
                        && args.contains(&"--no-install-recommends"),
                    "{args:?}"
                );
                if args.contains(&"--simulate") {
                    state.simulated += 1;
                    return output(PLAN, 0);
                }
                assert!(state.masked && state.simulated >= 2);
                assert!(args.contains(&"--unit=lpanel-install-redis.service"));
                assert!(args.contains(&"redis-server=7.0.15-1"));
                self.fs
                    .write_atomic("/usr/bin/redis-server", b"fake", 0o755, agent_owner())?;
                state.installed = true;
                output("", 0)
            })
        }
    }

    #[tokio::test]
    async fn distro_redis_install_simulates_masks_disables_and_verifies() {
        for (third_party, reject_probe) in [(false, false), (true, false), (false, true)] {
            let root = tempfile::tempdir().unwrap();
            for directory in ["etc/apt/sources.list.d", "etc/apt/preferences.d", "usr/bin"] {
                fs::create_dir_all(root.path().join(directory)).unwrap();
            }
            fs::write(
                root.path().join("etc/os-release"),
                "ID=debian\nVERSION_CODENAME=bookworm\n",
            )
            .unwrap();
            let fs = FsRoot::new(root.path()).unwrap();
            configure_php_repository(&fs);
            let runner = Arc::new(Runner {
                fs: fs.clone(),
                state: Mutex::default(),
                third_party,
                reject_probe,
            });
            let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
            let result = crate::hosted_runtime::dispatch(
                &ops,
                json!({"action": "redis_install"}).as_object().unwrap(),
                Instant::now() + Duration::from_secs(30),
                |_| Err(std::env::VarError::NotPresent),
            )
            .await;
            let state = runner.state.lock().unwrap();
            assert_eq!(
                result.is_ok(),
                !third_party && !reject_probe,
                "{result:?} {state:?}"
            );
            assert_eq!(state.installed, !third_party && !reject_probe);
            assert_eq!(state.masked, !third_party && !reject_probe);
            assert_eq!(state.disabled, !third_party);
            assert_eq!(state.probed, !third_party);
            assert_eq!(state.reported_version, !third_party);
            assert_eq!(fs.system_path(MARKER).is_file(), state.installed);
            assert!(!fs.system_path(JOURNAL).exists());
            assert!(fs.system_path(SOURCE_PATH).is_file());
            assert!(fs.system_path(PREFERENCES_PATH).is_file());
        }
    }
}
