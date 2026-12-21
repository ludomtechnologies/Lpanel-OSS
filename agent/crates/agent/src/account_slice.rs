use std::{
    fmt::Write as _,
    fs,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use lpanel_proto::{ErrorCode, ResponseError, validate::AccountResourceLimits};
use nix::sys::stat::{major, minor};
use tokio::time::{Instant, sleep};

use crate::{
    command::{Command, CommandRunner},
    config_txn::{ConfigError, ConfigTxn, queue, run_before_deadline},
    fs_root::FsRoot,
};

pub(crate) const CGROUP_ROOT: &str = "/sys/fs/cgroup";

pub(crate) fn name(user: &str) -> String {
    format!("lpanel-acct-{user}.slice")
}

pub(crate) fn user(unit: &str) -> Option<&str> {
    let user = unit.strip_prefix("lpanel-acct-")?.strip_suffix(".slice")?;
    lpanel_proto::validate::account_name(user)
        .ok()
        .map(|_| user)
}

pub(crate) fn cgroup(user: &str) -> PathBuf {
    Path::new(CGROUP_ROOT)
        .join("lpanel.slice/lpanel-acct.slice")
        .join(name(user))
}

fn render(user: &str, limits: AccountResourceLimits) -> String {
    let mut unit = String::from(
        "# managed-by: lpanel\n[Slice]\nCPUAccounting=yes\nMemoryAccounting=yes\nIOAccounting=yes\nTasksAccounting=yes\n",
    );
    for (property, value, suffix) in [
        ("CPUQuota", limits.cpu_percent, "%"),
        ("MemoryMax", limits.memory_max_mb, "M"),
        ("MemoryHigh", limits.memory_high_mb, "M"),
        ("IOWeight", limits.io_weight, ""),
        ("TasksMax", limits.tasks_max, ""),
    ] {
        match value {
            Some(value) => {
                let _ = writeln!(unit, "{property}={value}{suffix}");
            }
            None if matches!(property, "MemoryMax" | "MemoryHigh" | "TasksMax") => {
                let _ = writeln!(unit, "{property}=infinity");
            }
            None => (),
        }
    }
    for (property, value) in [
        ("IOReadBandwidthMax", limits.io_read_mib_s),
        ("IOWriteBandwidthMax", limits.io_write_mib_s),
    ] {
        // An active cgroup retains the previous io.max entry when the
        // directive disappears. Explicitly write the unlimited value.
        let rate = value.map_or_else(
            || "infinity".to_owned(),
            |n| (u64::from(n) << 20).to_string(),
        );
        let _ = writeln!(unit, "{property}=/home/{user} {rate}");
    }
    unit
}

fn refresh_drop_in(unit: &str) -> PathBuf {
    Path::new("/etc/systemd/system.control")
        .join(format!("{unit}.d"))
        .join("50-MemoryAccounting.conf")
}

pub(crate) async fn apply_live(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    user: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let unit = name(user);
    let contents = installed(fs, &unit).map_err(|source| ConfigError::File {
        action: "read account slice settings",
        path: queue::unit_path(&unit),
        source,
    })?;
    let path = cgroup(user);
    match fs.trusted_directory(&path) {
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound && contents.is_none() => {
            return Ok(());
        }
        Err(source) => {
            return Err(ConfigError::File {
                action: "open live account slice",
                path,
                source,
            });
        }
    }
    let contents = contents.unwrap_or_else(|| render(user, AccountResourceLimits::default()));
    if kernel_limits_match(fs, user, &path, &contents) {
        return Ok(());
    }
    // Older systemd versions can retain the old kernel settings after
    // daemon-reload. Reapplying this unchanged property realizes the entire
    // cgroup with the newly loaded settings without stopping its workloads.
    let command = Command::new("/usr/bin/systemctl", std::time::Duration::from_secs(5)).args([
        "set-property",
        "--",
        &unit,
        "MemoryAccounting=yes",
    ]);
    let applied =
        run_before_deadline(runner, &command, "apply account slice limits", deadline).await;
    let drop_in = refresh_drop_in(&unit);
    fs.remove_file(&drop_in)
        .map_err(|source| ConfigError::File {
            action: "remove temporary account slice drop-in",
            path: drop_in,
            source,
        })?;
    applied?;
    let until = deadline.min(Instant::now() + std::time::Duration::from_secs(2));
    loop {
        if kernel_limits_match(fs, user, &path, &contents) {
            return Ok(());
        }
        if Instant::now() >= until {
            let rates = io_rates(&contents);
            let message =
                if rates != ("max", "max") && !kernel_bandwidth_matches(fs, user, &path, rates) {
                    "IO bandwidth limits are unsupported or unenforced on the account home device"
                } else {
                    "configured limits did not take effect"
                };
            return Err(ConfigError::File {
                action: "verify live account slice limits",
                path,
                source: io::Error::other(message),
            });
        }
        sleep(std::time::Duration::from_millis(30)).await;
    }
}

fn kernel_limits_match(fs: &FsRoot, user: &str, path: &Path, contents: &str) -> bool {
    let setting = |key| {
        contents.lines().find_map(|line| {
            let (name, value) = line.split_once('=')?;
            (name == key).then_some(value)
        })
    };
    let read = |name| {
        let mut value = String::new();
        fs.open_trusted_file(&path.join(name), 0o022)
            .ok()?
            .take(16 * 1024 + 1)
            .read_to_string(&mut value)
            .ok()?;
        (value.len() <= 16 * 1024).then_some(value)
    };
    let limit = |key| {
        setting(key).and_then(|value| {
            if let Some(mib) = value.strip_suffix('M') {
                mib.parse::<u64>().ok().map(|n| (n << 20).to_string())
            } else if value == "infinity" {
                Some("max".to_owned())
            } else {
                Some(value.to_owned())
            }
        })
    };
    for (property, file) in [
        ("MemoryMax", "memory.max"),
        ("MemoryHigh", "memory.high"),
        ("TasksMax", "pids.max"),
    ] {
        if !limit(property)
            .zip(read(file))
            .is_some_and(|(expected, actual)| actual.trim() == expected)
        {
            return false;
        }
    }
    let percent =
        setting("CPUQuota").and_then(|value| value.strip_suffix('%')?.parse::<u64>().ok());
    let cpu_ok = read("cpu.max").map_or(percent.is_none(), |cpu| {
        let mut fields = cpu.split_ascii_whitespace();
        let quota = fields.next();
        let period = fields.next().and_then(|value| value.parse::<u64>().ok());
        match percent {
            Some(percent) => quota
                .and_then(|value| value.parse::<u64>().ok())
                .zip(period)
                .is_some_and(|(quota, period)| quota == period.saturating_mul(percent) / 100),
            None => quota == Some("max"),
        }
    });
    if !cpu_ok {
        return false;
    }
    let configured_weight = setting("IOWeight").and_then(|value| value.parse::<u64>().ok());
    let io_weight = read("io.weight");
    let bfq_weight = read("io.bfq.weight");
    if configured_weight.is_some() || io_weight.is_some() || bfq_weight.is_some() {
        let weight = configured_weight.unwrap_or(100);
        let default = format!("default {weight}");
        // Older systemd versions scale the upper part of the range for BFQ.
        let bfq = (if weight <= 100 {
            weight
        } else {
            100 + (weight - 100) * 900 / 9900
        })
        .to_string();
        let bfq_default = format!("default {bfq}");
        if !io_weight.is_some_and(|value| value.lines().any(|line| line == default))
            && !bfq_weight.is_some_and(|value| {
                value.trim() == bfq || value.lines().any(|line| line == bfq_default)
            })
        {
            return false;
        }
    }
    kernel_bandwidth_matches(fs, user, path, io_rates(contents))
}

fn io_rates(contents: &str) -> (&str, &str) {
    let rate = |property| {
        contents
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once('=')?;
                let (_, rate) = value.split_once(' ')?;
                (name == property && rate != "infinity").then_some(rate)
            })
            .unwrap_or("max")
    };
    (rate("IOReadBandwidthMax"), rate("IOWriteBandwidthMax"))
}

fn kernel_bandwidth_matches(
    fs: &FsRoot,
    user: &str,
    path: &Path,
    (read_rate, write_rate): (&str, &str),
) -> bool {
    let io_max = match fs.open_trusted_file(&path.join("io.max"), 0o022) {
        Ok(file) => file,
        Err(error) => {
            return error.kind() == io::ErrorKind::NotFound
                && read_rate == "max"
                && write_rate == "max";
        }
    };
    let mut rows = String::new();
    if io_max
        .take(16 * 1024 + 1)
        .read_to_string(&mut rows)
        .is_err()
        || rows.len() > 16 * 1024
    {
        return false;
    }
    if read_rate == "max" && write_rate == "max" {
        // The kernel may omit rows with unlimited bandwidth. Reject stale
        // finite limits, including entries left behind after a mount change.
        return rows.lines().all(|line| {
            line.split_ascii_whitespace()
                .skip(1)
                .filter(|field| field.starts_with("rbps=") || field.starts_with("wbps="))
                .all(|field| matches!(field, "rbps=max" | "wbps=max"))
        });
    }
    home_block_device(fs, user)
        .is_some_and(|device| bandwidth_matches(&rows, &device, read_rate, write_rate))
}

fn bandwidth_matches(rows: &str, device: &str, read_rate: &str, write_rate: &str) -> bool {
    let expected = (format!("rbps={read_rate}"), format!("wbps={write_rate}"));
    rows.lines().any(|line| {
        let mut fields = line.split_ascii_whitespace();
        fields.next() == Some(device)
            && fields.clone().any(|field| field == expected.0)
            && fields.any(|field| field == expected.1)
    })
}

fn home_block_device(fs: &FsRoot, user: &str) -> Option<String> {
    let owner = crate::account::ready_account(fs, user).ok()?.0;
    // st_dev is the mount containing this account home, including separate
    // and bind-mounted homes. Resolve it to the disk systemd configures.
    let parent = fs.trusted_directory(Path::new("/home")).ok()?;
    let fd = nix::fcntl::openat(
        &parent,
        user,
        nix::fcntl::OFlag::O_PATH
            | nix::fcntl::OFlag::O_DIRECTORY
            | nix::fcntl::OFlag::O_NOFOLLOW
            | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .ok()?;
    let metadata = std::fs::File::from(fd).metadata().ok()?;
    if metadata.uid() != owner.uid || metadata.gid() != owner.gid {
        return None;
    }
    let dev = metadata.dev();
    if major(dev) == 0 {
        return None;
    }
    let sys = fs.system_path("/sys");
    let device = sys
        .join("dev/block")
        .join(format!("{}:{}", major(dev), minor(dev)));
    backing_disk(&sys.join("devices"), &device)
}

fn backing_disk(devices: &Path, device: &Path) -> Option<String> {
    let devices = devices.canonicalize().ok()?;
    let mut device = device.canonicalize().ok()?;
    // systemd follows the backing block device and applies io.max to the
    // whole disk. Require one unambiguous backing path.
    for _ in 0..16 {
        if !device.starts_with(&devices) {
            return None;
        }
        if device.join("partition").try_exists().ok()? {
            device = device.parent()?.to_path_buf();
            continue;
        }
        let mut slaves = device.join("slaves").read_dir().ok()?;
        if let Some(slave) = slaves.next() {
            if slaves.next().is_some() {
                return None;
            }
            device = slave.ok()?.path().canonicalize().ok()?;
            continue;
        }
        let number = fs::read_to_string(device.join("dev")).ok()?;
        let (major, minor) = number.trim().split_once(':')?;
        let (major, minor) = (major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?);
        return (major != 0).then(|| format!("{major}:{minor}"));
    }
    None
}

pub(crate) fn installed(fs: &FsRoot, unit: &str) -> io::Result<Option<String>> {
    match fs.open_trusted_file(&queue::unit_path(unit), 0o022) {
        Ok(file) => {
            let mut current = String::new();
            file.take(16 * 1024 + 1).read_to_string(&mut current)?;
            if current.len() > 16 * 1024 {
                return Err(io::Error::other("managed unit exceeds size limit"));
            }
            Ok(Some(current))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

const RETIRED: &str = "/var/lib/lpanel-agent/account-limits.retired";

pub(crate) fn set_retired(fs: &FsRoot, retired: bool) -> Result<(), ResponseError> {
    let path = Path::new(RETIRED);
    if retired {
        fs.durable_private_directory(Path::new("/var/lib/lpanel-agent"))
            .map_err(config_error)?;
        fs.write_atomic(path, b"retired\n", 0o600, crate::site::agent_owner())
    } else {
        fs.remove_file(path)
    }
    .or_else(|error| {
        if error.kind() == io::ErrorKind::NotFound && !retired {
            Ok(())
        } else {
            Err(error)
        }
    })
    .map_err(config_error)
}

pub(crate) fn stage(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    limits: AccountResourceLimits,
) -> Result<(), ResponseError> {
    let unit = name(user);
    let current = installed(fs, &unit).map_err(config_error)?;
    if current
        .as_deref()
        .is_some_and(|text| !text.starts_with("# managed-by: lpanel\n"))
    {
        return Err(config_error("account slice is unmanaged"));
    }
    if limits == AccountResourceLimits::default() {
        if current.is_some() {
            stage_refresh_cleanup(fs, txn, &unit)?;
            txn.stage_implicit_slice(unit).map_err(config_error)?;
        }
        return Ok(());
    }
    match fs.open_trusted_file(Path::new(RETIRED), 0o077) {
        Ok(_) => {
            return Err(config_error(
                "resource limits are paused for release rollback",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(config_error(error)),
    }
    if (limits.io_read_mib_s.is_some() || limits.io_write_mib_s.is_some())
        && home_block_device(fs, user).is_none()
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "IO bandwidth limits are unsupported without an identifiable backing block device for the account home",
        ));
    }
    let mut controllers = String::new();
    match fs.open_trusted_file(&Path::new(CGROUP_ROOT).join("cgroup.controllers"), 0o022) {
        Ok(file) => {
            file.take(4096)
                .read_to_string(&mut controllers)
                .map_err(config_error)?;
        }
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && limits == AccountResourceLimits::default() =>
        {
            return Ok(());
        }
        Err(error) => return Err(config_error(error)),
    }
    for controller in ["cpu", "memory", "io", "pids"] {
        if !controllers
            .split_ascii_whitespace()
            .any(|name| name == controller)
        {
            if limits == AccountResourceLimits::default() && current.is_none() {
                return Ok(());
            }
            return Err(config_error(format!(
                "cgroup v2 controller unavailable: {controller}"
            )));
        }
    }
    let desired = render(user, limits);
    let path = cgroup(user);
    let drifted =
        fs.trusted_directory(&path).is_ok() && !kernel_limits_match(fs, user, &path, &desired);
    if current.as_deref() != Some(&desired) || drifted {
        stage_refresh_cleanup(fs, txn, &unit)?;
        txn.stage_managed_unit(unit, Some(desired))
            .map_err(config_error)?;
    }
    Ok(())
}

fn stage_refresh_cleanup(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    unit: &str,
) -> Result<(), ResponseError> {
    // Journal removal of the file systemd writes when realizing live settings.
    let drop_in = refresh_drop_in(unit);
    fs.ensure_public_directory(Path::new("/etc/systemd/system.control"))
        .map_err(config_error)?;
    fs.ensure_public_directory(
        drop_in
            .parent()
            .ok_or_else(|| config_error("invalid drop-in path"))?,
    )
    .map_err(config_error)?;
    match fs.open_trusted_file(&drop_in, 0o022) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(config_error(error)),
        Ok(_) => return Err(config_error("existing systemd memory accounting drop-in")),
    }
    txn.stage_removal(drop_in).map_err(config_error)
}

pub(crate) fn stage_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
) -> Result<(), ResponseError> {
    let unit = name(user);
    let managed = installed(fs, &unit).map_err(config_error)?;
    if managed
        .as_deref()
        .is_some_and(|text| !text.starts_with("# managed-by: lpanel\n"))
    {
        return Err(config_error("account slice is unmanaged"));
    }
    let active = match fs.trusted_directory(&cgroup(user)) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(config_error(error)),
    };
    if managed.is_some() || active {
        txn.stage_managed_unit(unit, None).map_err(config_error)?;
    }
    Ok(())
}

pub(crate) fn verify_removed(fs: &FsRoot, user: &str) -> Result<(), ConfigError> {
    // Reusing a username must create a new cgroup with fresh counters.
    let path = cgroup(user);
    let source = match fs.trusted_directory(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => error,
        Ok(_) => io::Error::other("account cgroup is still present"),
    };
    Err(ConfigError::File {
        action: "verify account slice removal",
        path,
        source,
    })
}

fn config_error(error: impl std::fmt::Display) -> ResponseError {
    ResponseError::new(
        ErrorCode::ConfigTestFailed,
        format!("account slice: {error}"),
    )
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::symlink,
        os::unix::process::ExitStatusExt,
        process::{ExitStatus, Output},
        time::Duration,
    };

    #[test]
    fn bandwidth_verification_uses_the_disk_backing_home() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let devices = fs.system_path("/sys").join("devices");
        let disk = devices.join("sda");
        let partition = disk.join("sda1");
        let mapped = devices.join("dm-0");
        fs::create_dir_all(&partition).unwrap();
        fs::create_dir_all(disk.join("slaves")).unwrap();
        fs::create_dir_all(mapped.join("slaves")).unwrap();
        fs::write(partition.join("partition"), "1\n").unwrap();
        fs::write(disk.join("dev"), "8:0\n").unwrap();
        symlink("../../sda/sda1", mapped.join("slaves/sda1")).unwrap();
        let device = backing_disk(&devices, &mapped).unwrap();
        assert_eq!(device, "8:0");

        let wrong_device = "8:16 rbps=12582912 wbps=max\n8:0 rbps=max wbps=max\n";
        assert!(!bandwidth_matches(wrong_device, &device, "12582912", "max"));
        let wrong_write_limit = "8:0 rbps=12582912 wbps=5242880\n8:16 rbps=12582912 wbps=max\n";
        assert!(!bandwidth_matches(
            wrong_write_limit,
            &device,
            "12582912",
            "max"
        ));
        let correct_device =
            "8:0 rbps=12582912 wbps=max riops=max wiops=max\n8:16 rbps=max wbps=max\n";
        assert!(bandwidth_matches(
            correct_device,
            &device,
            "12582912",
            "max"
        ));

        symlink("../../sdb", mapped.join("slaves/sdb")).unwrap();
        assert!(backing_disk(&devices, &mapped).is_none());
    }

    use super::*;
    use crate::{
        command::test_support::FakeRunner,
        config_txn::{ConfigGuard, RecoveryHealth},
        site::agent_owner,
    };

    #[test]
    fn renders_only_validated_limits_and_unlimited_defaults() {
        let defaults = render("alice", AccountResourceLimits::default());
        assert!(defaults.contains("MemoryMax=infinity\nMemoryHigh=infinity\nTasksMax=infinity\n"));
        assert!(!defaults.contains("CPUQuota"));
        assert!(defaults.contains(
            "IOReadBandwidthMax=/home/alice infinity\nIOWriteBandwidthMax=/home/alice infinity\n"
        ));
        let unit = render(
            "alice",
            AccountResourceLimits {
                cpu_percent: Some(150),
                memory_max_mb: Some(512),
                memory_high_mb: Some(384),
                io_weight: Some(250),
                io_read_mib_s: Some(12),
                io_write_mib_s: Some(5),
                tasks_max: Some(96),
            },
        );
        for line in [
            "CPUQuota=150%",
            "MemoryMax=512M",
            "MemoryHigh=384M",
            "IOWeight=250",
            "IOReadBandwidthMax=/home/alice 12582912",
            "IOWriteBandwidthMax=/home/alice 5242880",
            "TasksMax=96",
        ] {
            assert!(unit.lines().any(|actual| actual == line));
        }
        assert_eq!(user(&name("alice")), Some("alice"));
        assert_eq!(user("lpanel-acct-../alice.slice"), None);
    }

    #[test]
    fn unlimited_plans_stage_no_account_unit_or_drop_in() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let mut txn = ConfigTxn::new(fs.clone());
        stage(&fs, &mut txn, "alice", AccountResourceLimits::default()).unwrap();
        assert!(txn.is_empty());
        assert!(!fs.system_path("/etc/systemd/system.control").exists());
    }

    #[tokio::test]
    async fn failed_live_slice_update_restores_prior_limits_without_stopping_workloads() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let unit = name("alice");
        let unit_path = queue::unit_path(&unit);
        fs::create_dir_all(fs.system_path("/etc/systemd/system")).unwrap();
        let path = root.path().join(cgroup("alice").strip_prefix("/").unwrap());
        fs::create_dir_all(&path).unwrap();
        fs::write(
            fs.system_path("/sys/fs/cgroup/cgroup.controllers"),
            "cpu memory io pids",
        )
        .unwrap();
        let prior = render("alice", AccountResourceLimits::default());
        fs.write_atomic(&unit_path, prior.as_bytes(), 0o644, agent_owner())
            .unwrap();
        for (file, value) in [
            ("memory.max", "max"),
            ("memory.high", "max"),
            ("pids.max", "max"),
            ("cpu.max", "max 100000"),
            ("io.max", ""),
        ] {
            fs::write(path.join(file), value).unwrap();
        }
        fs::write(path.join("io.weight"), "default 250\n").unwrap();
        assert!(!kernel_limits_match(&fs, "alice", &cgroup("alice"), &prior));
        fs::remove_file(path.join("io.weight")).unwrap();
        fs::write(path.join("io.bfq.weight"), "default 100\n8:0 200\n").unwrap();
        assert!(kernel_limits_match(&fs, "alice", &cgroup("alice"), &prior));
        let active = "Job=\nActiveState=active\nLoadState=loaded\n";
        let runner = FakeRunner::new([active, "", "", active, "", "", "", active].map(|stdout| {
            Ok(Output {
                status: ExitStatus::from_raw(0),
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
            })
        }));
        let deadline = Instant::now() + Duration::from_secs(15);
        let recovery = RecoveryHealth::default();
        let guard = ConfigGuard::acquire(&fs, &runner, deadline, &recovery)
            .await
            .unwrap();
        let mut txn = ConfigTxn::new(fs.clone());
        stage(
            &fs,
            &mut txn,
            "alice",
            AccountResourceLimits {
                memory_max_mb: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        let error = txn
            .apply_locked(&guard, &runner, deadline, &recovery)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("configured limits did not take effect"),
            "{error}"
        );
        assert_eq!(
            installed(&fs, &unit).unwrap().as_deref(),
            Some(prior.as_str())
        );
        assert!(fs.journals().unwrap().is_empty());
        assert!(
            runner
                .calls()
                .iter()
                .any(|command| command.args[0] == "set-property")
        );
        assert!(
            runner
                .calls()
                .iter()
                .all(|command| command.args[0] != "stop")
        );
    }
}
