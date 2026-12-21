use super::*;

pub(crate) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/webmail-package.json";
const MARKER: &str = "/var/lib/lpanel-agent/webmail-package";
const UNIT: &str = "lpanel-install-webmail.service";
const RECOVERY: &str = "Roundcube package transaction";

pub(crate) fn php(fs: &FsRoot) -> Result<&'static str, ResponseError> {
    match distribution(fs).map(|platform| platform.suite) {
        Some("bookworm") => Ok("8.2"),
        Some("noble") => Ok("8.3"),
        Some("trixie") => Ok("8.4"),
        Some("resolute") => Ok("8.5"),
        _ => Err(conflict("Roundcube is unavailable on this distribution.")),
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
    match read_file(fs, MARKER, 32)?.as_deref() {
        Some(b"installed\n") => (),
        Some(b"pending\n") | None => {
            let change: DistributionInstall =
                serde_json::from_slice(&bytes).map_err(|_| interrupted())?;
            let apt = repository::RuntimeApt::new(fs)?;
            change
                .restore(&apt.host(fs, runner, UNIT), deadline)
                .await?;
            fs.remove_file(Path::new(MARKER)).map_err(fs_error)?;
        }
        Some(_) => return Err(conflict("Invalid Roundcube installation marker.")),
    }
    fs.remove_file(Path::new(JOURNAL)).map_err(fs_error)
}

pub(crate) async fn install(
    ops: &Operations,
    php: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let sqlite = format!("php{php}-sqlite3");
    let dependency = DistributionDependency {
        names: &["roundcube-core"],
        supported: |version| {
            version
                .split_once(':')
                .map_or(version, |(_, upstream)| upstream)
                .starts_with("1.6.")
        },
        missing_or_unsupported: "Webmail requires the distribution's Roundcube 1.6 packages.",
    };
    let apt = repository::RuntimeApt::new(&ops.fs)?;
    let host = apt.host(&ops.fs, ops.runner.as_ref(), UNIT);
    let Some(change) = prepare_distribution_install(
        &host,
        &["roundcube-core", "roundcube-sqlite3", &sqlite],
        &dependency,
        deadline,
    )
    .await?
    else {
        return super::super::webmail::check_package(host.fs).map_err(fs_error);
    };
    let bytes = serde_json::to_vec(&change).map_err(|_| interrupted())?;
    host.fs
        .write_atomic(MARKER, b"pending\n", 0o600, agent_owner())
        .map_err(fs_error)?;
    host.fs
        .write_atomic(JOURNAL, &bytes, 0o600, agent_owner())
        .map_err(fs_error)?;
    let result = async {
        change.apply(&host, deadline).await?;
        super::super::webmail::check_package(host.fs).map_err(fs_error)?;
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
