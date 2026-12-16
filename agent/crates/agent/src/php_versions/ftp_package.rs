use super::*;

const DIR: &str = "/var/lib/lpanel-agent/ftp";
const MARKER: &str = "/var/lib/lpanel-agent/ftp/package-installed";
pub(crate) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/ftp-package.json";
const UNIT: &str = "pure-ftpd.service";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Install {
    before: PackageState,
    plan: PackageChange,
}

pub(crate) fn installed(fs: &FsRoot) -> io::Result<bool> {
    match fs.open_trusted_file(Path::new(MARKER), 0o077) {
        Ok(_) => Ok(fs.system_path("/usr/sbin/pure-ftpd").is_file()
            && fs.system_path("/usr/bin/pure-pw").is_file()
            && fs.system_path("/usr/sbin/pure-quotacheck").is_file()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

async fn unit(host: &PhpHost<'_>, action: &str, deadline: Instant) -> Result<(), ResponseError> {
    run_checked(
        host,
        Command::new("/usr/bin/systemctl", Duration::from_secs(10))
            .args([action, "--", UNIT])
            .wait_for_exit_on_failure(),
        deadline,
        "Set the distribution FTP service mask",
    )
    .await?;
    Ok(())
}

async fn masked(host: &PhpHost<'_>, deadline: Instant) -> Result<bool, ResponseError> {
    let command = Command::new("/usr/bin/systemctl", Duration::from_secs(10)).args([
        "show",
        "--property=LoadState,ActiveState",
        "--",
        UNIT,
    ]);
    let output = run_checked(
        host,
        command,
        deadline,
        "Read the distribution FTP service state",
    )
    .await?;
    let text = String::from_utf8_lossy(&output.stdout);
    if !text.lines().any(|line| line == "ActiveState=inactive") {
        return Err(conflict(
            "The distribution FTP service is active or unsettled.",
        ));
    }
    if text.lines().any(|line| line == "LoadState=masked") {
        return Ok(true);
    }
    if text.lines().any(|line| line == "LoadState=not-found") {
        return Ok(false);
    }
    Err(conflict("A distribution FTP service already exists."))
}

pub(crate) async fn recover(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let host = PhpHost {
        fs,
        runner,
        package_unit: None,
        apt_options: &[],
    };
    let Some(bytes) = read_file(host.fs, JOURNAL, 4 * 1024 * 1024)? else {
        return Ok(());
    };
    // The marker is the durable commit decision. If cleanup was interrupted
    // after commit, leave the verified installation and its vendor unit mask.
    let committed = match host.fs.open_trusted_file(Path::new(MARKER), 0o077) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(fs_error(error)),
    };
    if !committed {
        let change: Install = serde_json::from_slice(&bytes)
            .map_err(|_| conflict("Invalid FTPS package recovery record."))?;
        change.plan.validate(&change.before).map_err(fs_error)?;
        change
            .plan
            .rollback(&host, &change.before, deadline)
            .await?;
        change.before.verify_restored(&host, deadline).await?;
        if masked(&host, deadline).await? {
            unit(&host, "unmask", deadline).await?;
        }
        if masked(&host, deadline).await? {
            return Err(package_failed(
                "Verify rollback of the distribution FTP service mask",
            ));
        }
    }
    host.fs.remove_file(Path::new(JOURNAL)).map_err(fs_error)
}

pub(crate) async fn install(ops: &Operations, deadline: Instant) -> Result<(), ResponseError> {
    let host = PhpHost::from(ops);
    if installed(host.fs).map_err(fs_error)? {
        if !masked(&host, deadline).await? {
            return Err(conflict(
                "Restore the managed mask for the distribution FTP service.",
            ));
        }
        return Ok(());
    }
    if masked(&host, deadline).await? {
        return Err(conflict(
            "The distribution FTP service is already masked outside LUDOM PANEL.",
        ));
    }
    let platform = distribution(host.fs)
        .ok_or_else(|| conflict("FTPS packages are unavailable for this distribution."))?;
    apt_output(
        &host,
        APT_GET,
        &["--error-on=any", "update"],
        deadline,
        "Refresh APT package indexes",
    )
    .await?;
    let policy = source_policy(&host, deadline).await?;
    let official = official_indexes(&policy, &platform);
    check_package_database(&host, deadline).await?;
    let before = PackageState::read(&host, deadline).await?;
    let plan = packages::plan_additions(&host, &before, "pure-ftpd", deadline).await?;
    plan.verify_sources(&host, deadline, |_, index| official.contains(index))
        .await?;
    let change = Install {
        before,
        plan: PackageChange::Install(plan),
    };
    host.fs
        .durable_private_directory(Path::new(DIR))
        .map_err(fs_error)?;
    let bytes = serde_json::to_vec(&change)
        .map_err(|_| conflict("Could not encode the FTPS package snapshot."))?;
    host.fs
        .write_atomic(JOURNAL, &bytes, 0o600, agent_owner())
        .map_err(fs_error)?;
    let result = async {
        unit(&host, "mask", deadline).await?;
        if !masked(&host, deadline).await? {
            return Err(package_failed(
                "Mask the distribution FTP service before installation",
            ));
        }
        let PackageChange::Install(plan) = &change.plan else {
            return Err(conflict("Invalid FTPS installation plan."));
        };
        package_run(
            &host,
            &install_args(&plan.requests),
            deadline,
            "Install Pure-FTPd",
        )
        .await?;
        plan.verify(&host, &change.before, deadline).await?;
        if !masked(&host, deadline).await?
            || !host.fs.system_path("/usr/sbin/pure-ftpd").is_file()
            || !host.fs.system_path("/usr/bin/pure-pw").is_file()
            || !host.fs.system_path("/usr/sbin/pure-quotacheck").is_file()
        {
            return Err(package_failed(
                "Verify the installed Pure-FTPd binaries and service mask",
            ));
        }
        host.fs
            .replace_atomic_with_rollback(Path::new(MARKER), b"1\n", 0o600, agent_owner())
            .map_err(fs_error)?;
        Ok(())
    }
    .await;
    let recovered = recover(
        &ops.fs,
        ops.runner.as_ref(),
        Instant::now() + Duration::from_secs(90),
    )
    .await;
    if let Err(error) = recovered {
        ops.recovery
            .record_issue("FTPS package transaction", error.message.clone())
            .await;
        return Err(error);
    }
    ops.recovery.clear_issue("FTPS package transaction").await;
    result
}
