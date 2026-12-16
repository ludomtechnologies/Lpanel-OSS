use std::{
    collections::BTreeSet,
    ffi::CString,
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::waf::{Policy, component_params},
};
use nix::sys::{
    statfs::{TMPFS_MAGIC, fstatfs},
    statvfs::{FsFlags, fstatvfs},
};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::{
    account::config_error,
    command::{Command, CommandRunner},
    config_txn::{
        ConfigGuard, ConfigTxn, ServiceRecoveryError, recover_locked_configuration,
        verify_current_nginx_generation,
    },
    fs_root::{FsRoot, directory_path},
    operations::Operations,
    php_versions::{
        DistributionDependency, DistributionInstall, PhpHost, check_distribution_install,
        prepare_distribution_install,
    },
    site::{
        agent_owner, nginx_command, test_nginx,
        waf::{
            ACME_FRAGMENT, STORAGE_MISSING, audit_sites, fragment_name, nginx_fragment, ruleset,
        },
    },
};

pub(crate) mod audit;

pub(crate) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/waf-package.json";
pub(crate) const ENABLED: &str = "/etc/nginx/lpanel/waf-enabled";
const VALIDATION_CONFIG: &str = "/var/lib/lpanel-agent/waf-validation.conf";
const AUDIT_CAPACITY: u64 = 8 * 1024 * 1024;
const AUDIT_INODES: u64 = 512;
const AUDIT_UNIT: &str = "lpanel-waf-audit.service";
const AUDIT_STORAGE_PROGRAM: &str = "/usr/bin/systemctl";
const AUDIT_STORAGE_ARGS: [&str; 3] = ["start", "--", AUDIT_UNIT];
pub(crate) const AUDIT_TIMER: &str = "lpanel-waf-audit-retention.timer";
const PACKAGE_UNIT: &str = "lpanel-waf-packages.service";
const PACKAGES: &[&str] = &["libnginx-mod-http-modsecurity", "modsecurity-crs"];
const LIBRARY: DistributionDependency<'_> = DistributionDependency {
    names: &["libmodsecurity3", "libmodsecurity3t64"],
    supported: supported_library,
    missing_or_unsupported: "ModSecurity requires a distribution build of libModSecurity v3 (3.0.9 or later).",
};

fn supported_library(version: &str) -> bool {
    // Compare the upstream version, ignoring the Debian epoch and revision.
    // Indexless concurrent logging also works on the older distribution builds.
    let version = version
        .rsplit_once(':')
        .map_or(version, |(_, version)| version);
    let upstream = version
        .rsplit_once('-')
        .map_or(version, |(upstream, _)| upstream);
    let release = upstream
        .split_once('+')
        .map_or(upstream, |(release, _)| release);
    let numbers = release
        .split('.')
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>();
    matches!(numbers.as_deref(), Ok([3, minor, patch]) if (*minor, *patch) >= (0, 9))
        && !upstream.contains('~')
}

pub(crate) fn enabled(fs: &FsRoot) -> Result<bool, ResponseError> {
    match fs.read_trusted_symlink(Path::new(ENABLED)) {
        Ok(Some(target)) if target == Path::new(audit::AUDIT_DIR) => Ok(true),
        Ok(None) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Ok(Some(_)) => Err(fs_error(io::Error::other("invalid WAF include target"))),
        Err(error) => Err(fs_error(error)),
    }
}

pub(crate) fn audit_storage_ready(fs: &FsRoot, path: &Path, policy: &Policy) -> bool {
    let check = || -> io::Result<()> {
        let parent = fs.trusted_directory(Path::new(audit::AUDIT_DIR))?;
        let storage = fs.trusted_directory(path)?;
        verify_audit_mount(&storage, parent.metadata()?.dev())?;
        fs.open_trusted_file(&path.join(fragment_name(policy)), 0o077)?;
        Ok(())
    };
    check().is_ok()
}

pub(crate) fn health(fs: &FsRoot) -> Vec<ServiceRecoveryError> {
    let check = || -> Result<Vec<_>, String> {
        if !enabled(fs).map_err(|error| error.message)? {
            return Ok(Vec::new());
        }
        let inventory = audit_sites(fs).map_err(|error| error.to_string())?;
        Ok(inventory
            .into_iter()
            .filter_map(|(path, site)| {
                let site = site?;
                (!audit_storage_ready(fs, &path, &site.policy)).then(|| ServiceRecoveryError {
                    service: site.domain,
                    message: STORAGE_MISSING.into(),
                })
            })
            .collect())
    };
    check().unwrap_or_else(|_| {
        vec![ServiceRecoveryError {
            service: "ModSecurity".into(),
            message: "Could not inspect managed WAF audit storage.".into(),
        }]
    })
}

pub(crate) async fn status(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    component_params(params)?;
    let _guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let enabled = enabled(&ops.fs)?;
    let unavailable_reason = if enabled {
        None
    } else {
        match check_distribution_install(&PhpHost::from(ops), PACKAGES, &LIBRARY, deadline).await {
            Ok(()) => None,
            Err(error) if matches!(error.code, ErrorCode::Conflict) => Some(error.message),
            Err(error) => return Err(error),
        }
    };
    Ok(json!({"enabled": enabled, "unavailable_reason": unavailable_reason}))
}

pub(crate) async fn enable(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    component_params(params)?;
    let ops = ops.clone();
    // Hold the configuration lock through interrupted clients and APT rollback.
    tokio::spawn(async move {
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        let fs = &ops.fs;
        if !enabled(fs)? {
            let mut active = nginx_command("is-active");
            active.timeout = active
                .timeout
                .min(deadline.saturating_duration_since(Instant::now()));
            if active.timeout.is_zero()
                || !ops
                    .runner
                    .run(&active)
                    .await
                    .is_ok_and(|output| output.status.success() && output.stdout == b"active\n")
            {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "nginx must be active before enabling ModSecurity.",
                ));
            }
            verify_current_nginx_generation(fs, deadline)
                .await
                .map_err(config_error)?;
            let host = PhpHost {
                package_unit: Some(PACKAGE_UNIT),
                ..PhpHost::from(&ops)
            };
            let installation =
                prepare_distribution_install(&host, PACKAGES, &LIBRARY, deadline).await?;
            let result = publish(&ops, &guard, &host, installation.as_ref(), deadline).await;
            if installation.is_some() {
                // Replay any unresolved nginx transaction before deciding whether
                // to keep the newly installed packages.
                recover_locked_configuration(fs, ops.runner.as_ref(), &ops.recovery)
                    .await
                    .map_err(config_error)?;
            }
            result?;
        }
        Ok(json!({"enabled": true}))
    })
    .await
    .map_err(|_| fs_error(io::Error::other("ModSecurity install worker failed")))?
}

async fn publish(
    ops: &Operations,
    guard: &ConfigGuard,
    host: &PhpHost<'_>,
    installation: Option<&DistributionInstall>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    if let Some(installation) = installation {
        let bytes = serde_json::to_vec(installation)
            .map_err(io::Error::other)
            .map_err(fs_error)?;
        fs.store_journal(Path::new(JOURNAL), &bytes)
            .map_err(fs_error)?;
        installation.apply(host, deadline).await?;
    }
    validate_connector(fs, host.runner, deadline).await?;
    let mut txn = ConfigTxn::new(fs.clone());
    txn.stage_waf_include_link().map_err(fs_error)?;
    txn.require_active_nginx();
    require_audit_storage(&mut txn);
    test_nginx(&mut txn);
    // Track the timer's original activity and start it before replacing nginx.
    txn.reload_for(
        Command::new(AUDIT_STORAGE_PROGRAM, Duration::from_secs(5)).args([
            "start",
            "--",
            AUDIT_TIMER,
        ]),
        [ENABLED],
    )
    .map_err(fs_error)?;
    // Replace the master so it loads the verified distribution connector.
    txn.reload_for(nginx_command("restart"), [ENABLED])
        .map_err(fs_error)?;
    txn.apply_locked(guard, host.runner, deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

pub(crate) fn is_audit_preflight(command: &Command) -> bool {
    command.program == AUDIT_STORAGE_PROGRAM && command.args == AUDIT_STORAGE_ARGS
}

pub(crate) fn require_audit_storage(txn: &mut ConfigTxn) {
    txn.test(audit_storage_command());
}

pub(crate) fn audit_storage_command() -> Command {
    Command::new(AUDIT_STORAGE_PROGRAM, Duration::from_secs(16)).args(AUDIT_STORAGE_ARGS)
}

/// Called in the host mount namespace before validating nginx configuration.
pub async fn prepare_audit_storage(fs: &FsRoot, runner: &dyn CommandRunner) -> io::Result<()> {
    if !enabled(fs).map_err(|error| io::Error::other(error.message))? {
        return Ok(());
    }
    // Packages can change independently of Lpanel between nginx starts.
    let host = PhpHost {
        fs,
        runner,
        package_unit: None,
        apt_options: &[],
    };
    LIBRARY
        .check_installed(&host, Instant::now() + Duration::from_secs(5))
        .await
        .map_err(|error| io::Error::other(error.message))?;
    let directories = audit_sites(fs)?;
    let parent = audit::ensure_parent(fs)?;
    let parent_device = parent.metadata()?.dev();
    let uid = audit::worker_uid(fs)?;
    let mut devices = BTreeSet::from([parent_device]);
    for (path, policy) in directories {
        if let Some(site) = policy {
            let device = prepare_site_audit_storage(fs, &path, parent_device)?;
            if !devices.insert(device) {
                return Err(io::Error::other("WAF sites share an audit filesystem"));
            }
            audit::prepare_events(fs, &path, uid)?;
            publish_site_fragments(fs, &path, &site.policy)?;
        }
    }
    write_fragment(
        fs,
        &Path::new(audit::AUDIT_DIR).join("off.conf"),
        "modsecurity off;\n",
    )
}

fn publish_site_fragments(
    fs: &FsRoot,
    path: &Path,
    policy: &lpanel_proto::validate::waf::Policy,
) -> io::Result<()> {
    write_fragment(fs, &path.join(ACME_FRAGMENT), "modsecurity off;\n")?;
    write_fragment(
        fs,
        &path.join(fragment_name(policy)),
        &nginx_fragment(policy, path),
    )
}

fn write_fragment(fs: &FsRoot, path: &Path, contents: &str) -> io::Result<()> {
    use std::io::Read;

    match fs.open_trusted_file(path, 0o077) {
        Ok(file) => {
            let mut previous = Vec::new();
            file.take(contents.len() as u64 + 1)
                .read_to_end(&mut previous)?;
            if previous == contents.as_bytes() {
                return Ok(());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    fs.write_atomic(path, contents.as_bytes(), 0o600, agent_owner())
}

fn prepare_site_audit_storage(fs: &FsRoot, path: &Path, parent_device: u64) -> io::Result<u64> {
    fs.ensure_public_directory(path)?;
    let backing = fs.trusted_directory(path)?;
    if backing.metadata()?.dev() == parent_device {
        if !fs.protected_names(path)?.is_empty() {
            return Err(io::Error::other("WAF audit mount point is not empty"));
        }
        backing.set_permissions(fs::Permissions::from_mode(0o711))?;
        let options = CString::new(format!(
            "size={AUDIT_CAPACITY},nr_inodes={AUDIT_INODES},mode=0711,uid=0,gid=0"
        ))
        .map_err(io::Error::other)?;
        mount(
            "lpanel-waf",
            directory_path(&backing).as_path(),
            "tmpfs",
            MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC,
            options.as_c_str(),
        )?;
    }
    let storage = fs.trusted_directory(path)?;
    verify_audit_mount(&storage, parent_device)
}

fn verify_audit_mount(storage: &fs::File, parent_device: u64) -> io::Result<u64> {
    let stats = fstatvfs(storage)?;
    let bytes = stats.blocks().saturating_mul(stats.fragment_size());
    let metadata = storage.metadata()?;
    let device = metadata.dev();
    if device == parent_device
        || metadata.mode() & 0o777 != 0o711
        || fstatfs(storage)?.filesystem_type() != TMPFS_MAGIC
        || !valid_audit_capacity(bytes, stats.files())
        || !stats
            .flags()
            .contains(FsFlags::ST_NODEV | FsFlags::ST_NOSUID | FsFlags::ST_NOEXEC)
        || stats.flags().contains(FsFlags::ST_RDONLY)
    {
        return Err(io::Error::other(
            "WAF audit storage is not a capped writable tmpfs",
        ));
    }
    Ok(device)
}

pub fn prune_audit_storage(fs: &FsRoot) -> io::Result<()> {
    let directories = audit_sites(fs)?;
    let path = Path::new(audit::AUDIT_DIR);
    let parent = audit::ensure_parent(fs)?;
    let device = parent.metadata()?.dev();
    for name in fs.protected_names(path)? {
        if !audit::site_directory_name(&name) {
            continue;
        }
        let site = path.join(&name);
        if let Some(active) = directories.get(&site) {
            // Keep the committed fragment until the next policy transaction.
            // Rollback can then reuse it even if the audit mount is full.
            let keep = active.as_ref().map(|site| fragment_name(&site.policy));
            for old in fs.protected_names(&site)? {
                let candidate = old.as_encoded_bytes();
                if keep.as_deref().map(std::ffi::OsStr::new) != Some(old.as_os_str())
                    && candidate.starts_with(b"server-")
                    && candidate.ends_with(b".conf")
                {
                    fs.remove_file(&site.join(old))?;
                }
            }
            continue;
        }
        let target = directory_path(&parent).join(name);
        let directory = fs.trusted_directory(&site)?;
        if directory.metadata()?.dev() != device {
            // An old worker may still have the file open after a verified reload.
            if fstatfs(&directory)?.filesystem_type() != TMPFS_MAGIC {
                return Err(io::Error::other(
                    "unexpected filesystem at WAF audit mount point",
                ));
            }
            unmount(&target, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW)?;
        }
        fs::remove_dir(target)?;
    }
    Ok(())
}

pub(crate) fn audit_prune_command() -> Command {
    Command::new("/usr/bin/nsenter", Duration::from_secs(10)).args([
        "--mount=/proc/1/ns/mnt",
        "--",
        "/opt/lpanel/current/bin/lpanel-agent",
        "prune-waf-audit-storage",
    ])
}

fn valid_audit_capacity(bytes: u64, inodes: u64) -> bool {
    (1..=AUDIT_CAPACITY).contains(&bytes) && (1..=AUDIT_INODES).contains(&inodes)
}

async fn validate_connector(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let path = Path::new(VALIDATION_CONFIG);
    const PARENT: &str = "/var/lib/lpanel-agent";
    let parent = Path::new(PARENT);
    fs.trusted_directory(parent).map_err(fs_error)?;
    let scratch = tempfile::Builder::new()
        .prefix(".waf-connector-")
        .tempdir_in(fs.system_path(PARENT))
        .map_err(fs_error)?;
    let scratch_dir = parent.join(scratch.path().file_name().ok_or_else(|| {
        fs_error(io::Error::other(
            "missing ModSecurity validation directory name",
        ))
    })?);
    let config = format!(
        "include /etc/nginx/modules-enabled/*.conf;\nerror_log stderr;\n\
         pid /run/lpanel/waf-validation.pid;\nevents {{}}\n\
         http {{\n    access_log off;\n    modsecurity on;\n    modsecurity_rules '\n{}';\n}}\n",
        ruleset("DetectionOnly", &scratch_dir, 1),
    );
    let timeout = Duration::from_secs(15).min(deadline.saturating_duration_since(Instant::now()));
    if timeout.is_zero() {
        return Err(crate::operations::timed_out());
    }
    fs.write_atomic(path, config.as_bytes(), 0o600, agent_owner())
        .map_err(fs_error)?;
    let result = runner
        .run(&Command::new("/usr/sbin/nginx", timeout).args(["-t", "-c", VALIDATION_CONFIG]))
        .await;
    fs.remove_file(path).map_err(fs_error)?;
    if result.is_ok_and(|output| output.status.success()) {
        Ok(())
    } else {
        Err(ResponseError::new(
            ErrorCode::ConfigTestFailed,
            "nginx rejected the distribution ModSecurity connector or CRS ruleset.",
        ))
    }
}

pub(crate) async fn recover(fs: &FsRoot, runner: &dyn CommandRunner) -> Result<(), ResponseError> {
    let path = Path::new(JOURNAL);
    let bytes = fs.read_journal(path).map_err(fs_error)?;
    let installation: DistributionInstall = serde_json::from_slice(&bytes)
        .map_err(io::Error::other)
        .map_err(fs_error)?;
    if !enabled(fs)? {
        let deadline = Instant::now() + Duration::from_secs(90);
        installation
            .restore(
                &PhpHost {
                    fs,
                    runner,
                    package_unit: Some(PACKAGE_UNIT),
                    apt_options: &[],
                },
                deadline,
            )
            .await?;
        let validator = Command::new("/usr/sbin/nginx", Duration::from_secs(10)).args(["-t"]);
        for command in [validator, nginx_command("restart")] {
            if !runner
                .run(&command)
                .await
                .is_ok_and(|output| output.status.success())
            {
                return Err(ResponseError::new(
                    ErrorCode::CommandFailed,
                    "Could not restore nginx after the ModSecurity package rollback.",
                ));
            }
        }
        verify_current_nginx_generation(fs, deadline)
            .await
            .map_err(config_error)?;
    }
    fs.remove_file(path).map_err(fs_error)
}

fn fs_error(error: io::Error) -> ResponseError {
    tracing::error!(%error, "ModSecurity filesystem operation failed");
    ResponseError::new(ErrorCode::Internal, "Could not access ModSecurity state.")
}

#[cfg(test)]
pub(crate) fn enable_fixture(fs: &FsRoot) {
    std::os::unix::fs::symlink(audit::AUDIT_DIR, fs.system_path(ENABLED)).unwrap();
}

#[cfg(test)]
mod tests;
