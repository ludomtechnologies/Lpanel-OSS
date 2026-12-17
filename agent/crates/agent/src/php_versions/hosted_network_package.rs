use super::*;
use crate::hosted_runtime::network;

pub(crate) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/hosted-network-package.json";
const MARKER: &str = "/var/lib/lpanel-agent/hosted-runtime/slirp4netns-installed";
const PACKAGE_UNIT: &str = "lpanel-install-slirp4netns.service";
const RECOVERY: &str = "Hosted app network package transaction";
const DEPENDENCY: DistributionDependency<'_> = DistributionDependency {
    names: &["slirp4netns"],
    supported: |_| true,
    missing_or_unsupported: "Port-mode networking requires the distribution slirp4netns package",
};

pub(crate) async fn recover(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let Some(bytes) = read_file(fs, JOURNAL, 4 * 1024 * 1024)? else {
        return Ok(());
    };
    match read_file(fs, MARKER, 32)?.as_deref() {
        Some(b"installed\n") => (),
        Some(b"pending\n") | None => {
            let change: DistributionInstall =
                serde_json::from_slice(&bytes).map_err(|_| interrupted())?;
            let apt = repository::RuntimeApt::new(fs)?;
            let host = apt.host(fs, runner, PACKAGE_UNIT);
            change.restore(&host, deadline).await?;
            fs.remove_file(Path::new(MARKER)).map_err(fs_error)?;
        }
        Some(_) => return Err(conflict("Invalid hosted app network installation marker")),
    }
    fs.remove_file(Path::new(JOURNAL)).map_err(fs_error)
}

// The caller holds the runtime install and global configuration locks.
pub(crate) async fn install(ops: &Operations, deadline: Instant) -> Result<(), ResponseError> {
    if network::available(&ops.fs) {
        return Ok(());
    }
    if !network::tool_available(&ops.fs, network::NFT) {
        return Err(conflict(
            "Restore the panel's nftables executable before installing port-mode networking",
        ));
    }
    *ops.runtime_install_progress.lock().await = Some("apt_plan");
    crate::package_log::phase("Checking the distribution package plan");
    let apt = repository::RuntimeApt::new(&ops.fs)?;
    let host = apt.host(&ops.fs, ops.runner.as_ref(), PACKAGE_UNIT);
    let Some(change) =
        prepare_distribution_install(&host, &["slirp4netns", "iproute2"], &DEPENDENCY, deadline)
            .await?
    else {
        return Err(conflict(
            "The installed networking packages have missing or untrusted executables",
        ));
    };
    host.fs
        .durable_private_directory(Path::new(MARKER).parent().ok_or_else(interrupted)?)
        .map_err(fs_error)?;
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
    *ops.runtime_install_progress.lock().await = Some("network_install");
    crate::package_log::phase("Installing the distribution slirp4netns package");
    let result = async {
        change.apply(&host, deadline).await?;
        if !network::available(host.fs) {
            return Err(package_failed("Verify distribution slirp4netns executable"));
        }
        host.fs
            .replace_atomic_with_rollback(Path::new(MARKER), b"installed\n", 0o600, agent_owner())
            .map_err(fs_error)
    }
    .await;
    if let Err(error) = recover(
        host.fs,
        host.runner,
        Instant::now() + Duration::from_secs(120),
    )
    .await
    {
        ops.recovery
            .record_issue(RECOVERY, error.message.clone())
            .await;
        return Err(error);
    }
    ops.recovery.clear_issue(RECOVERY).await;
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
    use repository::test_support::{assert_runtime_apt, configure_php_repository};

    const INDEX: &str = "http://deb.debian.org/debian bookworm/main amd64 Packages";
    const ALREADY_INSTALLED: &str =
        "iproute2\tamd64\t6.1.0-1\tii \nnftables\tamd64\t1.0.6-2\tii \n";
    const SLIRP: &str = "slirp4netns\tamd64\t1.2.0-1\tii \n";
    const PLAN: &str =
        "Inst slirp4netns (1.2.0-1 Debian [amd64])\nConf slirp4netns (1.2.0-1 Debian [amd64])\n";

    struct Runner {
        fs: FsRoot,
        installed: Mutex<bool>,
        simulations: Mutex<usize>,
        third_party: bool,
        missing_executable: bool,
    }

    impl CommandRunner for Runner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                let mut installed = self.installed.lock().unwrap();
                let args: Vec<_> = command
                    .args
                    .iter()
                    .map(|arg| arg.to_str().unwrap())
                    .collect();
                assert_runtime_apt(&self.fs, &args);
                let output = |stdout: &str| {
                    Ok(Output {
                        stdout: stdout.as_bytes().to_vec(),
                        stderr: Vec::new(),
                        status: ExitStatus::from_raw(0),
                    })
                };
                if args.contains(&"/usr/bin/dpkg-query") {
                    return output(&format!(
                        "{ALREADY_INSTALLED}{}",
                        if *installed { SLIRP } else { "" }
                    ));
                }
                if args.contains(&"/usr/bin/dpkg")
                    || args.contains(&"/usr/bin/apt-mark")
                    || args.contains(&"update")
                    || args == ["stop", "--", PACKAGE_UNIT]
                {
                    return output("");
                }
                if args.contains(&"policy") {
                    return output(&format!(
                        "Package files:\n 500 {INDEX}\n     release o=Debian,a=oldstable,n=bookworm,c=main,b=amd64\n"
                    ));
                }
                if args.contains(&"madison") {
                    let mut offers = format!("slirp4netns | 1.2.0-1 | {INDEX}\n");
                    // A duplicate candidate may appear after planning, before apply.
                    if self.third_party && *self.simulations.lock().unwrap() >= 2 {
                        offers.push_str("slirp4netns | 1.2.0-1 | https://packages.sury.org/php bookworm/main amd64 Packages\n");
                    }
                    return output(&offers);
                }
                if args.contains(&"purge") {
                    assert!(*installed);
                    if args.contains(&"--simulate") {
                        return output("Purg slirp4netns [1.2.0-1]\n");
                    }
                    *installed = false;
                    return output("");
                }
                assert!(
                    args.contains(&"install") && args.contains(&"slirp4netns=1.2.0-1"),
                    "{args:?}"
                );
                assert!(args.contains(&"--no-remove") && args.contains(&"--no-install-recommends"));
                if args.contains(&"--simulate") {
                    *self.simulations.lock().unwrap() += 1;
                    return output(PLAN);
                }
                assert!(args.contains(&"--unit=lpanel-install-slirp4netns.service"));
                assert!(self.fs.system_path(JOURNAL).is_file());
                assert_eq!(*self.simulations.lock().unwrap(), 2);
                *installed = true;
                if !self.missing_executable {
                    self.fs
                        .write_atomic(network::SLIRP, b"fixture", 0o755, agent_owner())?;
                }
                output("")
            })
        }
    }

    #[tokio::test]
    async fn port_network_package_requires_distro_source_and_recovers_failed_verification() {
        for (third_party, missing_executable) in [(false, false), (true, false), (false, true)] {
            let root = tempfile::tempdir().unwrap();
            for dir in [
                "etc/apt/sources.list.d",
                "etc/apt/preferences.d",
                "usr/bin",
                "usr/sbin",
            ] {
                fs::create_dir_all(root.path().join(dir)).unwrap();
            }
            fs::write(
                root.path().join("etc/os-release"),
                "ID=debian\nVERSION_CODENAME=bookworm\n",
            )
            .unwrap();
            let fs = FsRoot::new(root.path()).unwrap();
            configure_php_repository(&fs);
            for program in [network::IP, network::NFT] {
                fs.write_atomic(program, b"fixture", 0o755, agent_owner())
                    .unwrap();
            }
            let runner = Arc::new(Runner {
                fs: fs.clone(),
                installed: Mutex::new(false),
                simulations: Mutex::new(0),
                third_party,
                missing_executable,
            });
            let ops = Operations::new(fs.clone(), runner.clone(), Default::default());
            let result = crate::hosted_runtime::dispatch(
                &ops,
                serde_json::json!({"action": "network_install"})
                    .as_object()
                    .unwrap(),
                Instant::now() + Duration::from_secs(10),
                |_| Err(std::env::VarError::NotPresent),
            )
            .await;
            let success = !third_party && !missing_executable;
            assert_eq!(result.is_ok(), success, "{result:?}");
            assert_eq!(*runner.installed.lock().unwrap(), success);
            assert_eq!(network::available(&fs), success);
            assert_eq!(fs.system_path(MARKER).exists(), success);
            assert!(!fs.system_path(JOURNAL).exists());
            assert!(fs.system_path(SOURCE_PATH).is_file());
            assert!(fs.system_path(PREFERENCES_PATH).is_file());
        }
    }
}
