use std::os::unix::fs::PermissionsExt;

use super::*;

pub(crate) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/image-package.json";
pub(crate) const RECOVERY: &str = "Image optimizer package transaction";
const MARKER: &str = "/var/lib/lpanel-agent/hosted-runtime/image-tools-installed";
const UNIT: &str = "lpanel-install-image-tools.service";
const PACKAGES: &[&str] = &["jpegoptim", "optipng", "webp"];
pub(crate) const BINARIES: &[&str] = &["/usr/bin/jpegoptim", "/usr/bin/optipng", "/usr/bin/cwebp"];

pub(crate) fn available(fs: &FsRoot) -> bool {
    BINARIES.iter().all(|path| {
        fs.open_trusted_file(Path::new(path), 0o022)
            .and_then(|file| file.metadata())
            .is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
    })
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
        Some(_) => return Err(conflict("Invalid image optimizer installation marker")),
    }
    fs.remove_file(Path::new(JOURNAL)).map_err(fs_error)
}

// Called with the runtime package and configuration locks held.
pub(crate) async fn install(ops: &Operations, deadline: Instant) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    if available(fs) {
        return Ok(());
    }
    *ops.runtime_install_progress.lock().await = Some("apt_plan");
    crate::package_log::phase("Checking the distribution image optimizer packages");
    let apt = repository::RuntimeApt::new(fs)?;
    let host = apt.host(fs, ops.runner.as_ref(), UNIT);
    let requirement = DistributionDependency {
        names: PACKAGES,
        supported: |_| true,
        missing_or_unsupported: "Image optimization requires the distribution jpegoptim, optipng and webp packages",
    };
    let Some(change) =
        prepare_distribution_install(&host, PACKAGES, &requirement, deadline).await?
    else {
        return Err(conflict(
            "The installed image optimizer packages have missing or untrusted executables",
        ));
    };
    fs.durable_private_directory(Path::new(MARKER).parent().ok_or_else(interrupted)?)
        .map_err(fs_error)?;
    fs.write_atomic(MARKER, b"pending\n", 0o600, agent_owner())
        .map_err(fs_error)?;
    fs.write_atomic(
        JOURNAL,
        &serde_json::to_vec(&change).map_err(|_| interrupted())?,
        0o600,
        agent_owner(),
    )
    .map_err(fs_error)?;
    *ops.runtime_install_progress.lock().await = Some("image_install");
    crate::package_log::phase("Installing the distribution image optimizer packages");
    let result = async {
        change.apply(&host, deadline).await?;
        if !available(fs) {
            return Err(package_failed(
                "Verify distribution image optimizer executables",
            ));
        }
        fs.replace_atomic_with_rollback(Path::new(MARKER), b"installed\n", 0o600, agent_owner())
            .map_err(fs_error)
    }
    .await;
    if let Err(error) = recover(fs, host.runner, Instant::now() + Duration::from_secs(120)).await {
        ops.recovery
            .record_issue(RECOVERY, error.message.clone())
            .await;
        return Err(error);
    }
    ops.recovery.clear_issue(RECOVERY).await;
    result
}
