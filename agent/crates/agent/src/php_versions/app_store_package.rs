use std::os::unix::fs::MetadataExt;

use super::*;

pub(crate) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/app-store-package.json";
pub(crate) const GROUP: &str = "lpanel-store-run";
const MARKER: &str = "/var/lib/lpanel-agent/app-store/enabled";
const PACKAGE_UNIT: &str = "lpanel-install-app-store.service";
const PODMAN: &str = "/usr/bin/podman";
const API_UNITS: [&str; 2] = ["podman.socket", "podman.service"];
const PACKAGES: &[&str] = &["podman", "uidmap", "slirp4netns", "crun"];
const DEPENDENCY: DistributionDependency<'_> = DistributionDependency {
    names: &["podman"],
    supported: |version| version_key(version.rsplit(':').next().unwrap_or_default()).0 >= 4,
    missing_or_unsupported: "App store requires distribution Podman 4 or newer.",
};

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Install {
    phase: Phase,
    masks: [bool; 2],
    policy: Option<String>,
    group: Option<u32>,
    marker: Option<Vec<u8>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Planning(PackageState),
    Applying(DistributionInstall),
    Committed,
}

impl Install {
    fn write(&self, fs: &FsRoot) -> Result<(), ResponseError> {
        fs.write_atomic(
            JOURNAL,
            &serde_json::to_vec(self).map_err(|_| interrupted())?,
            0o600,
            agent_owner(),
        )
        .map_err(fs_error)
    }

    fn commit(mut self, fs: &FsRoot) -> Result<(), ResponseError> {
        self.phase = Phase::Committed;
        fs.replace_atomic_with_rollback(
            Path::new(JOURNAL),
            &serde_json::to_vec(&self).map_err(|_| interrupted())?,
            0o600,
            agent_owner(),
        )
        .map_err(fs_error)
    }
}

pub(crate) fn enabled(fs: &FsRoot) -> Result<bool, ResponseError> {
    match read_file(fs, MARKER, 32)?.as_deref() {
        Some(b"enabled\n") => {
            Ok(load(fs)?.is_none_or(|install| matches!(install.phase, Phase::Committed)))
        }
        None => Ok(false),
        Some(_) => Err(conflict("Invalid app store enablement marker.")),
    }
}

fn load(fs: &FsRoot) -> Result<Option<Install>, ResponseError> {
    read_file(fs, JOURNAL, 4 * 1024 * 1024)?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| interrupted()))
        .transpose()
}

fn mask_present(fs: &FsRoot, unit: &str) -> Result<bool, ResponseError> {
    let path = Path::new("/etc/systemd/system").join(unit);
    match fs.read_trusted_symlink(&path).map_err(fs_error)? {
        Some(target) if target == Path::new("/dev/null") => Ok(true),
        Some(_) => Err(conflict(
            "A local Podman service configuration already exists.",
        )),
        None => Ok(false),
    }
}

fn control(program: &str, args: &[&str]) -> Command {
    Command::new(program, Duration::from_secs(20))
        .clear_environment()
        .args(args.iter().copied())
        .wait_for_exit_on_failure()
}

async fn policy(host: &PhpHost<'_>, deadline: Instant) -> Result<Option<String>, ResponseError> {
    let output = run_command(
        host,
        control("/usr/bin/dpkg-statoverride", &["--list", PODMAN]),
        deadline,
    )
    .await
    .ok_or_else(|| package_failed("Read Podman executable permissions policy"))?;
    match (output.status.code(), output.stdout.is_empty()) {
        (Some(1), true) => Ok(None),
        (Some(0), false) => Ok(Some(
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        )),
        _ => Err(package_failed("Read Podman executable permissions policy")),
    }
}

fn policy_entry() -> String {
    format!("root {GROUP} 750 {PODMAN}")
}

pub(crate) async fn recover(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let Some(install) = load(fs)? else {
        return Ok(());
    };
    if let Phase::Applying(change) = install.phase {
        let apt = repository::RuntimeApt::new(fs)?;
        let host = apt.host(fs, runner, PACKAGE_UNIT);
        change.restore(&host, deadline).await?;
        let current = policy(&host, deadline).await?;
        if current != install.policy {
            // Enablement admits only an unset override.
            if install.policy.is_some() || current.as_deref() != Some(&policy_entry()) {
                return Err(conflict(
                    "Podman permission policy changed during enablement.",
                ));
            }
            run_checked(
                &host,
                control("/usr/bin/dpkg-statoverride", &["--remove", PODMAN]),
                deadline,
                "Restore Podman executable permissions policy",
            )
            .await?;
            if policy(&host, deadline).await? != install.policy {
                return Err(conflict(
                    "Could not verify the prior Podman permissions policy.",
                ));
            }
        }
        for (unit, already_masked) in API_UNITS.into_iter().zip(install.masks) {
            if !already_masked && mask_present(fs, unit)? {
                run_checked(
                    &host,
                    control("/usr/bin/systemctl", &["unmask", "--", unit]),
                    deadline,
                    "Restore Podman service configuration",
                )
                .await?;
            }
            if mask_present(fs, unit)? != already_masked {
                return Err(conflict("Could not verify the prior Podman service mask."));
            }
        }
        restore_group(&host, install.group, deadline).await?;
        match install.marker {
            Some(marker) => fs
                .write_atomic(MARKER, &marker, 0o600, agent_owner())
                .map_err(fs_error)?,
            None => match fs.remove_file(Path::new(MARKER)) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(fs_error(error)),
            },
        }
    }
    fs.remove_file(Path::new(JOURNAL)).map_err(fs_error)
}

fn group(fs: &FsRoot) -> Result<Option<u32>, ResponseError> {
    let bytes = read_file(fs, "/etc/group", 1024 * 1024)?
        .ok_or_else(|| conflict("Local group database is missing."))?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| conflict("Invalid local group database."))?;
    let mut records = text
        .lines()
        .filter_map(|line| line.strip_prefix(GROUP)?.strip_prefix(':'));
    let Some(record) = records.next() else {
        return Ok(None);
    };
    let (gid, members) = record
        .strip_prefix("x:")
        .and_then(|record| record.split_once(':'))
        .ok_or_else(|| conflict("Invalid app store group."))?;
    let gid = gid
        .parse::<u32>()
        .ok()
        .filter(|gid| (1..1000).contains(gid))
        .ok_or_else(|| conflict("Invalid app store group."))?;
    if !members.is_empty() || records.next().is_some() {
        return Err(conflict("The app store group is already in use."));
    }
    Ok(Some(gid))
}

async fn restore_group(
    host: &PhpHost<'_>,
    prior: Option<u32>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if prior.is_none() && group(host.fs)?.is_some() {
        run_checked(
            host,
            control("/usr/sbin/groupdel", &["--", GROUP]),
            deadline,
            "Restore the local group database",
        )
        .await?;
    }
    if group(host.fs)? == prior {
        Ok(())
    } else {
        Err(conflict("Could not verify the prior app store group."))
    }
}

async fn install_group(host: &PhpHost<'_>, deadline: Instant) -> Result<u32, ResponseError> {
    run_checked(
        host,
        control("/usr/sbin/groupadd", &["--system", GROUP]),
        deadline,
        "Create the dedicated Podman execution group",
    )
    .await?;
    group(host.fs)?.ok_or_else(|| conflict("Could not verify the app store group."))
}

// The caller holds the global configuration lock, which also serializes APT.
pub(crate) async fn enable(ops: &Operations, deadline: Instant) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    if enabled(fs)? {
        return Ok(());
    }
    fs.open_trusted_file(Path::new("/sys/fs/cgroup/cgroup.controllers"), 0o022)
        .map_err(|_| conflict("App store requires cgroups v2."))?;
    let host = PhpHost {
        fs,
        runner: ops.runner.as_ref(),
        package_unit: None,
        apt_options: &[],
    };
    let prior_policy = policy(&host, deadline).await?;
    let before = PackageState::read(&host, deadline).await?;
    if before.is_installed("podman") || prior_policy.is_some() {
        return Err(conflict("Podman is already managed outside the app store."));
    }
    let mut journal = Install {
        phase: Phase::Planning(before),
        masks: [
            mask_present(fs, API_UNITS[0])?,
            mask_present(fs, API_UNITS[1])?,
        ],
        policy: prior_policy,
        group: group(fs)?,
        marker: read_file(fs, MARKER, 32)?,
    };
    journal.write(fs)?;
    let result = async {
        let apt = repository::RuntimeApt::new(fs)?;
        let host = apt.host(fs, ops.runner.as_ref(), PACKAGE_UNIT);
        let change = prepare_distribution_install(&host, PACKAGES, &DEPENDENCY, deadline)
            .await?
            .ok_or_else(|| conflict("Could not prepare the distribution Podman installation."))?;
        journal.phase = Phase::Applying(change);
        journal.write(fs)?;
        let Phase::Applying(change) = &journal.phase else {
            return Err(interrupted());
        };
        let gid = match journal.group {
            Some(gid) => gid,
            None => install_group(&host, deadline).await?,
        };
        // Set the permission override and mask both API entry points before
        // dpkg can unpack the executable or run vendor service hooks.
        run_checked(
            &host,
            control(
                "/usr/bin/dpkg-statoverride",
                &["--add", "root", GROUP, "0750", PODMAN],
            ),
            deadline,
            "Restrict access to the Podman executable",
        )
        .await?;
        if policy(&host, deadline).await?.as_deref() != Some(&policy_entry()) {
            return Err(conflict("Could not verify the Podman permissions policy."));
        }
        for unit in API_UNITS {
            run_checked(
                &host,
                control("/usr/bin/systemctl", &["mask", "--now", "--", unit]),
                deadline,
                "Disable the system-wide Podman API",
            )
            .await?;
            if !mask_present(fs, unit)? {
                return Err(conflict(
                    "Could not verify the system-wide Podman API is masked.",
                ));
            }
        }
        change.apply(&host, deadline).await?;
        for executable in [
            PODMAN,
            "/usr/bin/newuidmap",
            "/usr/bin/newgidmap",
            "/usr/bin/crun",
            "/usr/bin/slirp4netns",
        ] {
            let file = fs
                .open_trusted_file(Path::new(executable), 0o022)
                .map_err(fs_error)?;
            let metadata = file.metadata().map_err(fs_error)?;
            if metadata.mode() & 0o111 == 0
                || (executable == PODMAN
                    && (metadata.gid() != gid || metadata.mode() & 0o7777 != 0o750))
            {
                return Err(conflict(
                    "An app store executable is missing or has unexpected permissions.",
                ));
            }
        }
        fs.durable_private_directory(Path::new("/var/lib/lpanel-agent/app-store"))
            .map_err(fs_error)?;
        fs.write_atomic(MARKER, b"enabled\n", 0o600, agent_owner())
            .map_err(fs_error)?;
        journal.commit(fs)
    }
    .await;
    if let Err(error) = recover(
        fs,
        ops.runner.as_ref(),
        Instant::now() + Duration::from_secs(150),
    )
    .await
    {
        ops.recovery
            .record_issue("App store package transaction", error.message.clone())
            .await;
        return Err(error);
    }
    ops.recovery
        .clear_issue("App store package transaction")
        .await;
    result
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        os::unix::process::ExitStatusExt,
        path::PathBuf,
        pin::Pin,
        process::ExitStatus,
        sync::{Arc, Mutex},
    };

    use super::*;
    use crate::{
        config_txn::RecoveryHealth,
        fs_root::{AtomicWriteStep, Owner},
    };

    const BEFORE: &[u8] = b"www-data:x:33:\n";
    const CREATED: &[u8] = b"www-data:x:33:\nlpanel-store-run:x:990:\n";
    const INDEX: &str = "http://deb.debian.org/debian bookworm/main amd64 Packages";
    const EXECUTABLES: [&str; 5] = [
        PODMAN,
        "/usr/bin/newuidmap",
        "/usr/bin/newgidmap",
        "/usr/bin/crun",
        "/usr/bin/slirp4netns",
    ];

    #[derive(Default)]
    struct State {
        installed: bool,
        override_set: bool,
        refuse_group_removal: bool,
    }

    struct Runner {
        fs: FsRoot,
        state: Mutex<State>,
        fail: &'static str,
    }

    impl Runner {
        fn mask(&self, unit: &str) -> PathBuf {
            self.fs.system_path("/etc/systemd/system").join(unit)
        }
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
                let reply = |stdout: String, status| {
                    Ok(Output {
                        status: ExitStatus::from_raw(status << 8),
                        stdout: stdout.into_bytes(),
                        stderr: vec![],
                    })
                };
                let changed = |step| {
                    let journal = load(&self.fs).unwrap().unwrap();
                    assert!(matches!(journal.phase, Phase::Applying(_)));
                    assert_eq!(journal.policy, None);
                    assert_eq!(journal.marker, None);
                    reply(String::new(), i32::from(self.fail == step))
                };
                match command.program.to_str().unwrap() {
                    "/usr/sbin/groupadd" => {
                        assert_eq!(load(&self.fs).unwrap().unwrap().group, None);
                        self.fs
                            .write_atomic("/etc/group", CREATED, 0o644, agent_owner())?;
                        return changed("group");
                    }
                    "/usr/sbin/groupdel" => {
                        if state.refuse_group_removal {
                            return reply(String::new(), 1);
                        }
                        self.fs
                            .write_atomic("/etc/group", BEFORE, 0o644, agent_owner())?;
                    }
                    "/usr/bin/dpkg-statoverride" => match args[0] {
                        "--list" => {
                            return if state.override_set {
                                reply(format!("{}\n", policy_entry()), 0)
                            } else {
                                reply(String::new(), 1)
                            };
                        }
                        "--add" => {
                            state.override_set = true;
                            return changed("policy");
                        }
                        "--remove" => state.override_set = false,
                        _ => panic!("unexpected statoverride {args:?}"),
                    },
                    "/usr/bin/systemctl" => match args[0] {
                        "mask" => {
                            let name = args.last().unwrap();
                            let path = self.mask(name);
                            if !path.is_symlink() {
                                std::os::unix::fs::symlink("/dev/null", &path)?;
                            }
                            return changed(name);
                        }
                        "unmask" => fs::remove_file(self.mask(args.last().unwrap()))?,
                        "stop" => assert_eq!(args.last(), Some(&PACKAGE_UNIT)),
                        _ => panic!("unexpected systemctl {args:?}"),
                    },
                    _ if args.contains(&"/usr/bin/dpkg-query") => {
                        let inventory = if state.installed {
                            PACKAGES
                                .iter()
                                .map(|name| format!("{name}\tamd64\t4.3.1\tii \n"))
                                .collect()
                        } else {
                            String::new()
                        };
                        return reply(inventory, 0);
                    }
                    _ if args.contains(&"/usr/bin/dpkg") || args.contains(&"/usr/bin/apt-mark") => {
                    }
                    _ if args.contains(&"update") => {
                        assert!(matches!(
                            load(&self.fs).unwrap().unwrap().phase,
                            Phase::Planning(_)
                        ));
                        return reply(String::new(), i32::from(self.fail == "planning"));
                    }
                    _ if args.contains(&"policy") => {
                        return reply(
                            format!(
                                "Package files:\n 500 {INDEX}\n     release o=Debian,a=oldstable,n=bookworm,c=main,b=amd64\n"
                            ),
                            0,
                        );
                    }
                    _ if args.contains(&"madison") => {
                        return reply(
                            PACKAGES
                                .iter()
                                .map(|name| format!("{name} | 4.3.1 | {INDEX}\n"))
                                .collect(),
                            0,
                        );
                    }
                    _ if args.contains(&"purge") => {
                        if args.contains(&"--simulate") {
                            return reply(
                                PACKAGES
                                    .iter()
                                    .map(|name| format!("Purg {name} [4.3.1]\n"))
                                    .collect(),
                                0,
                            );
                        }
                        assert!(state.installed);
                        state.installed = false;
                        for name in EXECUTABLES {
                            self.fs.remove_file(Path::new(name))?;
                        }
                    }
                    _ if args.contains(&"install") => {
                        if args.contains(&"--simulate") {
                            return reply(PACKAGES.iter().map(|name| format!("Inst {name} (4.3.1 Debian [amd64])\nConf {name} (4.3.1 Debian [amd64])\n")).collect(), 0);
                        }
                        assert!(
                            state.override_set
                                && API_UNITS.iter().all(|unit| self.mask(unit).is_symlink())
                        );
                        assert!(args.contains(&"--unit=lpanel-install-app-store.service"));
                        let podman_owner = Owner {
                            gid: 990,
                            ..agent_owner()
                        };
                        for name in EXECUTABLES {
                            let (owner, mode) = match name {
                                PODMAN if self.fail != "verify" => (podman_owner, 0o750),
                                _ => (agent_owner(), 0o755),
                            };
                            self.fs.write_atomic(name, b"fake", mode, owner)?;
                        }
                        state.installed = true;
                        return changed("install");
                    }
                    program => panic!("unexpected package command {program} {args:?}"),
                }
                reply(String::new(), 0)
            })
        }
    }

    fn fixture(
        fail: &'static str,
        retain_prior: bool,
    ) -> (tempfile::TempDir, Operations, Arc<Runner>) {
        let root = tempfile::tempdir().unwrap();
        for directory in [
            "etc/systemd/system",
            "etc/apt/sources.list.d",
            "etc/apt/preferences.d",
            "sys/fs/cgroup",
            "usr/bin",
            "var/cache/apt",
        ] {
            fs::create_dir_all(root.path().join(directory)).unwrap();
        }
        let fs = FsRoot::new(root.path()).unwrap();
        // The global configuration lock prepares this directory in production.
        fs.durable_private_directory(Path::new(JOURNAL).parent().unwrap())
            .unwrap();
        for (path, contents) in [
            (
                "/etc/os-release",
                b"ID=debian\nVERSION_CODENAME=bookworm\n".as_slice(),
            ),
            ("/etc/group", if retain_prior { CREATED } else { BEFORE }),
            ("/sys/fs/cgroup/cgroup.controllers", b"cpu memory\n"),
        ] {
            fs.write_atomic(path, contents, 0o644, agent_owner())
                .unwrap();
        }
        repository::test_support::configure_php_repository(&fs);
        let runner = Arc::new(Runner {
            fs: fs.clone(),
            state: Mutex::default(),
            fail,
        });
        if retain_prior {
            std::os::unix::fs::symlink("/dev/null", runner.mask(API_UNITS[0])).unwrap();
        }
        let ops = Operations::new(fs, runner.clone(), RecoveryHealth::default());
        (root, ops, runner)
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    #[tokio::test]
    async fn first_enable_commits_an_absent_marker() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let (_root, ops, runner) = fixture("", false);
        assert!(!enabled(&ops.fs).unwrap());
        enable(&ops, deadline()).await.unwrap();
        assert!(enabled(&ops.fs).unwrap());
        assert!(load(&ops.fs).unwrap().is_none());
        assert!(runner.state.lock().unwrap().installed);
        assert_eq!(group(&ops.fs).unwrap(), Some(990));
        enable(&ops, deadline()).await.unwrap();
    }

    #[tokio::test]
    async fn each_enable_failure_restores_the_prior_state() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        for fail in [
            "planning",
            "group",
            "policy",
            API_UNITS[0],
            API_UNITS[1],
            "install",
            "verify",
            "marker",
            "commit",
        ] {
            let (_root, ops, runner) = fixture(fail, false);
            if fail == "marker" {
                ops.fs
                    .fail_next_protected_directory_parent_sync("app-store");
            }
            if fail == "commit" {
                ops.fs
                    .fail_next_atomic_replacement(AtomicWriteStep::SyncDirectory);
            }
            let result = enable(&ops, deadline()).await;
            assert!(result.is_err(), "{fail}: {result:?}");
            let state = runner.state.lock().unwrap();
            assert!(
                !state.installed && !state.override_set,
                "{fail}: {result:?}"
            );
            assert!(!enabled(&ops.fs).unwrap(), "{fail}");
            assert!(!ops.fs.system_path(MARKER).exists(), "{fail}");
            assert!(load(&ops.fs).unwrap().is_none(), "{fail}: {result:?}");
            assert_eq!(group(&ops.fs).unwrap(), None);
            assert!(API_UNITS.iter().all(|unit| !runner.mask(unit).is_symlink()));
        }
    }

    #[tokio::test]
    async fn recovery_retries_and_preserves_prior_group_and_masks() {
        let (_root, ops, runner) = fixture("policy", true);
        assert!(enable(&ops, deadline()).await.is_err());
        assert_eq!(group(&ops.fs).unwrap(), Some(990));
        assert!(runner.mask(API_UNITS[0]).is_symlink());
        assert!(!runner.mask(API_UNITS[1]).is_symlink());
        assert!(load(&ops.fs).unwrap().is_none());

        let (_root, ops, runner) = fixture("group", false);
        runner.state.lock().unwrap().refuse_group_removal = true;
        assert!(enable(&ops, deadline()).await.is_err());
        assert!(load(&ops.fs).unwrap().is_some());
        assert_eq!(group(&ops.fs).unwrap(), Some(990));

        // A crash after writing the marker and before committing must remove it.
        ops.fs
            .durable_private_directory(Path::new(MARKER).parent().unwrap())
            .unwrap();
        ops.fs
            .write_atomic(MARKER, b"enabled\n", 0o600, agent_owner())
            .unwrap();
        assert!(!enabled(&ops.fs).unwrap());
        runner.state.lock().unwrap().refuse_group_removal = false;
        recover(&ops.fs, runner.as_ref(), deadline()).await.unwrap();
        assert_eq!(group(&ops.fs).unwrap(), None);
        assert!(!ops.fs.system_path(MARKER).exists());
        assert!(load(&ops.fs).unwrap().is_none());
    }
}
