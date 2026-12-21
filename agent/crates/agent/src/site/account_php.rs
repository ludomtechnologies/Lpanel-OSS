use std::{
    collections::BTreeSet,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use tokio::time::{Instant, sleep};

use super::{account_pool, agent_owner, fs_error, php_binary_exists};
use crate::{
    account::{self, config_error},
    account_slice,
    command::{Command, CommandRunner},
    config_txn::{ConfigError, ConfigGuard, ConfigTxn, queue, run_before_deadline},
    fs_root::FsRoot,
    operations::Operations,
    templates::POOL_MARKER,
};

const TIMEOUT: Duration = Duration::from_secs(15);
const LEGACY_LOG_CONFIG: &str = "[global]\nerror_log = /proc/self/fd/2\n";
const LOG_CONFIG: &str = "[global]\nerror_log = syslog\n";
const PING_CONFIG: &str = "\nping.path = /lpanel-ping\nping.response = lpanel-ready\n";

pub(crate) fn unit(user: &str, version: &str) -> String {
    format!("lpanel-php-fpm@{user}-{version}.service")
}

pub(crate) fn unit_identity(unit: &str) -> Option<(&str, &str)> {
    let (user, version) = unit
        .strip_prefix("lpanel-php-fpm@")?
        .strip_suffix(".service")?
        .split_once('-')?;
    validate::account_name(user).ok()?;
    validate::php_version_name(version).ok()?;
    Some((user, version))
}

pub(crate) fn version_units(fs: &FsRoot, version: &str) -> Result<Vec<String>, ResponseError> {
    let directory = directory(version);
    let names = match fs.protected_names(&directory) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(fs_error(error)),
    };
    let mut units: Vec<_> = names
        .into_iter()
        .filter_map(|name| {
            let path = directory.join(name);
            let (_, user) = pool_identity(&path)?;
            (path.extension()? == "conf").then(|| unit(user, version))
        })
        .collect();
    units.sort_unstable();
    Ok(units)
}

pub(crate) fn pool_path(user: &str, version: &str) -> PathBuf {
    directory(version).join(format!("lpanel-pool-{user}.conf"))
}

pub(crate) fn directory(version: &str) -> PathBuf {
    Path::new("/etc/php").join(version).join("fpm")
}

fn service(user: &str, php: &str) -> String {
    let slice = account_slice::name(user);
    let path = pool_path(user, php);
    let command = format!("/usr/sbin/php-fpm{php} -F -O -y {}", path.display());
    format!(
        "# managed-by: lpanel\n[Service]\nSlice={slice}\nExecStartPre={command} -t\nExecStart=\nExecStart={command}\n"
    )
}

pub(crate) fn config(contents: &str) -> Result<String, ResponseError> {
    let header =
        std::str::from_utf8(POOL_MARKER).map_err(|error| fs_error(io::Error::other(error)))?;
    let pool = contents
        .strip_prefix(header)
        .ok_or_else(|| super::conflict("PHP-FPM pool is unmanaged"))?;
    // PHP-FPM opens error_log even with -O. The syslog setting does not
    // try to reopen systemd's journal socket through /proc/self/fd/2.
    Ok(format!("{header}{LOG_CONFIG}{pool}{PING_CONFIG}"))
}

pub(crate) fn pool_identity(path: &Path) -> Option<(&str, &str)> {
    let version = path.parent()?.parent()?.file_name()?.to_str()?;
    let (name, extension) = path.file_name()?.to_str()?.rsplit_once('.')?;
    let user = name.strip_prefix("lpanel-pool-")?;
    (validate::account_name(user).is_ok()
        && validate::php_version_name(version).is_ok()
        && matches!(extension, "conf" | "off")
        && path.parent()? == directory(version))
    .then_some((version, user))
}

pub(crate) fn enabled(fs: &FsRoot, user: &str) -> Result<bool, ResponseError> {
    // The quota transaction installs the account slice before a dedicated pool
    // can be published. Older releases and hosts without cgroup v2 keep their
    // distro service until reconciliation.
    account_slice::installed(fs, &account_slice::name(user))
        .map(|contents| contents.is_some_and(|text| text.starts_with("# managed-by: lpanel\n")))
        .map_err(fs_error)
}

pub(crate) fn rebuild_uses_dedicated_pool(fs: &FsRoot, user: &str) -> Result<bool, ResponseError> {
    if !enabled(fs, user)? {
        return Ok(false);
    }
    // Keep a shared pool in the distro service until the migration can
    // drain it. Rebuild can repair duplicate managed pools across versions.
    for version in
        validate::installed_php_versions(&fs.system_path(super::PHP_ROOT)).map_err(fs_error)?
    {
        let path = super::pool_path(user, &version);
        for path in [path.with_extension("off"), path] {
            match fs.path_exists(&path) {
                Ok(true) => return Ok(false),
                Ok(false) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(fs_error(error)),
            }
        }
    }
    Ok(true)
}

pub(crate) fn configured_users(fs: &FsRoot) -> Result<BTreeSet<String>, ResponseError> {
    let mut users = BTreeSet::new();
    let versions =
        validate::installed_php_versions(&fs.system_path(super::PHP_ROOT)).map_err(fs_error)?;
    for version in versions {
        let directory = directory(&version);
        let names = match fs.protected_names(&directory) {
            Ok(names) => names,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(fs_error(error)),
        };
        for name in names {
            if let Some((_, user)) = pool_identity(&directory.join(name)) {
                users.insert(user.to_owned());
            }
        }
    }
    Ok(users)
}

pub(crate) fn stage_unit(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    version: &str,
    live: bool,
) -> Result<(), ResponseError> {
    let unit = unit(user, version);
    let path = queue::unit_path(&unit);
    fs.ensure_public_directory(
        path.parent()
            .ok_or_else(|| fs_error(io::Error::other("missing unit directory")))?,
    )
    .map_err(fs_error)?;
    if let Some(existing) = account_slice::installed(fs, &unit).map_err(fs_error)?
        && !existing.starts_with("# managed-by: lpanel\n")
    {
        return Err(super::conflict("dedicated PHP-FPM unit is unmanaged"));
    }
    txn.stage_managed_unit(unit, live.then(|| service(user, version)))
        .map_err(fs_error)
}

pub(crate) fn unit_matches(fs: &FsRoot, user: &str, version: &str) -> Result<bool, ResponseError> {
    Ok(account_slice::installed(fs, &unit(user, version))
        .map_err(fs_error)?
        .is_some_and(|text| text == service(user, version)))
}

pub(crate) fn intentionally_stopped(fs: &FsRoot, version: &str) -> Result<bool, ConfigError> {
    let path = stop_marker(version);
    match fs.open_trusted_file(&path, 0o077) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(ConfigError::File {
            action: "read PHP-FPM stop state",
            path,
            source,
        }),
    }
}

async fn shared_master_running(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    version: &str,
    deadline: Instant,
) -> Result<bool, ConfigError> {
    if intentionally_stopped(fs, version)? {
        return Ok(false);
    }
    Ok(
        queue::state(runner, &format!("php{version}-fpm.service"), deadline).await?
            == crate::operations::ServiceState::Active,
    )
}

pub(crate) fn stop_marker(version: &str) -> PathBuf {
    Path::new("/var/lib/lpanel-agent").join(format!("php{version}-fpm.stopped"))
}

pub(super) fn stage_pool(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    version: &str,
    contents: &str,
    suspended: bool,
) -> Result<PathBuf, ResponseError> {
    let path = pool_path(user, version);
    let path = if suspended {
        path.with_extension("off")
    } else {
        path
    };
    txn.stage(&path, config(contents)?, 0o644, agent_owner())
        .map_err(fs_error)?;
    stage_unit(fs, txn, user, version, !suspended)?;
    Ok(path)
}

pub(crate) async fn validate_config(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    user: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let pool = account_pool(fs, user)
        .map_err(|error| ConfigError::File {
            action: "inspect dedicated PHP-FPM pool",
            path: PathBuf::from("/etc/php"),
            source: io::Error::other(error.message),
        })?
        .filter(|pool| pool.dedicated && !pool.disabled())
        .ok_or(ConfigError::MissingCommand("dedicated PHP-FPM config"))?;
    let command = Command::new(format!("/usr/sbin/php-fpm{}", pool.version), TIMEOUT)
        .args(["-F", "-O", "-y"])
        .args([pool.path])
        .args(["-t"]);
    run_before_deadline(
        runner,
        &command,
        "validate dedicated PHP-FPM pool",
        deadline,
    )
    .await?;
    Ok(())
}

pub(crate) fn stage_account_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
) -> Result<(), ResponseError> {
    if let Some(pool) = super::find_account_pool(fs, user, false)? {
        txn.stage_removal(pool.path).map_err(fs_error)?;
        stage_unit(fs, txn, user, &pool.version, false)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum Reconcile {
    Startup,
    PackageUpdate,
    Plan(validate::AccountResourceLimits),
}

pub(crate) async fn reconcile(
    ops: &Operations,
    guard: &ConfigGuard,
    user: &str,
    reason: Reconcile,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let (_, suspended) = account::ready_account(fs, user)?;
    let mut txn = ConfigTxn::new(fs.clone());
    if let Reconcile::Plan(limits) = reason {
        if !limits.valid() {
            return Err(ResponseError::new(
                ErrorCode::Validation,
                "invalid account resource limits",
            ));
        }
        account_slice::stage(fs, &mut txn, user, limits)?;
        if !suspended {
            crate::hosted_runtime::stage_account_slice_migration(
                fs,
                &mut txn,
                user,
                limits != Default::default(),
            )?;
        }
    }
    let limited = match reason {
        Reconcile::Plan(limits) => limits != Default::default(),
        _ => enabled(fs, user)?,
    };
    if limited {
        prepare_pool(
            ops,
            &mut txn,
            user,
            suspended,
            matches!(reason, Reconcile::PackageUpdate),
            deadline,
        )
        .await?;
    } else {
        retire_pool(ops, &mut txn, user, deadline).await?;
    }
    if txn.is_empty() {
        return Ok(());
    }
    txn.apply_locked(guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

async fn prepare_pool(
    ops: &Operations,
    txn: &mut ConfigTxn,
    user: &str,
    suspended: bool,
    package_update: bool,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let Some(pool) = account_pool(fs, user)? else {
        return Ok(());
    };
    if pool.disabled() != suspended {
        return Err(super::conflict(
            "PHP-FPM pool does not match the account suspension state",
        ));
    }
    if pool.dedicated {
        let contents = read_pool(fs, &pool.path)?;
        if !contents
            .lines()
            .any(|line| line == "ping.path = /lpanel-ping")
            || !contents
                .lines()
                .any(|line| line == "ping.response = lpanel-ready")
            || contents.contains(LEGACY_LOG_CONFIG)
        {
            let shared = shared_config(&contents)?;
            stage_pool(fs, txn, user, &pool.version, &shared, suspended)?;
        } else if !suspended {
            let unit = unit(user, &pool.version);
            if !unit_matches(fs, user, &pool.version)?
                || !intentionally_stopped(fs, &pool.version).map_err(config_error)?
                    && (package_update
                        || !running_binary_current(
                            fs,
                            ops.runner.as_ref(),
                            &unit,
                            &pool.version,
                            deadline,
                        )
                        .await
                        .map_err(config_error)?)
            {
                stage_unit(fs, txn, user, &pool.version, true)?;
            }
        }
        return Ok(());
    }
    if crate::appinstall::wordpress::core_update_pending(fs, user)?
        || crate::appinstall::wordpress_copy_gate_pending(fs, user)?
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "A WordPress recovery is pending.",
        ));
    }
    if !php_binary_exists(fs, &pool.version)? {
        return Err(super::conflict(
            "the account PHP-FPM pool has no installed validator",
        ));
    }
    if !suspended
        && !shared_master_running(fs, ops.runner.as_ref(), &pool.version, deadline)
            .await
            .map_err(config_error)?
    {
        return Ok(());
    }
    let contents = read_pool(fs, &pool.path)?;
    stage_pool(fs, txn, user, &pool.version, &contents, suspended)?;
    txn.stage_removal(&pool.path).map_err(fs_error)?;
    if !suspended {
        let probe = txn.stage_php_probe(&pool.version).map_err(fs_error)?;
        txn.test(super::php_test(&pool.version));
        // Restart drains forked workers in the old service and verifies that
        // the shared service released the Unix socket before the new master starts.
        super::apply_php_pool(txn, &pool.path, &pool.version, "restart", probe.as_deref())?;
    }
    Ok(())
}

async fn running_binary_current(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    unit: &str,
    version: &str,
    deadline: Instant,
) -> Result<bool, ConfigError> {
    let command = Command::new("/usr/bin/systemctl", TIMEOUT).args([
        "show",
        "--value",
        "--property=MainPID",
        "--",
        unit,
    ]);
    let output = run_before_deadline(
        runner,
        &command,
        "inspect dedicated PHP-FPM process",
        deadline,
    )
    .await?;
    let pid = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u32>()
        .ok();
    let Some(pid) = pid.filter(|pid| *pid > 1) else {
        return Ok(false);
    };
    let running = std::fs::metadata(fs.system_path("/proc").join(pid.to_string()).join("exe"));
    let installed = std::fs::metadata(
        fs.system_path("/usr/sbin")
            .join(format!("php-fpm{version}")),
    );
    Ok(running
        .ok()
        .zip(installed.ok())
        .is_some_and(|(left, right)| {
            let identity = |meta: &std::fs::Metadata| {
                (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
            };
            identity(&left) == identity(&right)
        }))
}

fn shared_config(contents: &str) -> Result<String, ResponseError> {
    let header =
        std::str::from_utf8(POOL_MARKER).map_err(|error| fs_error(io::Error::other(error)))?;
    let pool = contents
        .strip_prefix(header)
        .and_then(|body| {
            body.strip_prefix(LOG_CONFIG)
                .or_else(|| body.strip_prefix(LEGACY_LOG_CONFIG))
        })
        .ok_or_else(|| super::conflict("unexpected dedicated PHP-FPM config"))?;
    let mut shared = header.to_owned();
    for line in pool.lines() {
        let key = line.split_once('=').map(|(key, _)| key.trim());
        if !matches!(key, Some("ping.path" | "ping.response")) {
            shared.push_str(line);
            shared.push('\n');
        }
    }
    Ok(shared)
}

async fn retire_pool(
    ops: &Operations,
    txn: &mut ConfigTxn,
    user: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let Some(pool) = account_pool(fs, user)?.filter(|pool| pool.dedicated) else {
        return Ok(());
    };
    if crate::appinstall::wordpress::core_update_pending(fs, user)?
        || crate::appinstall::wordpress_copy_gate_pending(fs, user)?
    {
        return Err(super::conflict("A WordPress recovery is pending."));
    }
    let path = super::pool_path(user, &pool.version);
    let destination = if pool.disabled() {
        path.with_extension("off")
    } else {
        path.clone()
    };
    if fs.path_exists(&destination).map_err(fs_error)? {
        return Err(super::conflict("shared PHP-FPM pool already exists"));
    }
    txn.stage(
        &destination,
        shared_config(&read_pool(fs, &pool.path)?)?,
        0o644,
        agent_owner(),
    )
    .map_err(fs_error)?;
    txn.stage_removal(&pool.path).map_err(fs_error)?;
    stage_unit(fs, txn, user, &pool.version, false)?;
    if !pool.disabled() {
        txn.test(super::php_test(&pool.version));
        if shared_master_running(fs, ops.runner.as_ref(), &pool.version, deadline)
            .await
            .map_err(config_error)?
        {
            let probe = txn.stage_php_probe(&pool.version).map_err(fs_error)?;
            super::apply_php_pool(txn, &path, &pool.version, "restart", probe.as_deref())?;
        } else {
            txn.allow_offline_php_retirement();
        }
    }
    Ok(())
}

fn read_pool(fs: &FsRoot, path: &Path) -> Result<String, ResponseError> {
    let mut contents = String::new();
    fs.open_trusted_file(path, 0o022)
        .map_err(fs_error)?
        .take(64 * 1024 + 1)
        .read_to_string(&mut contents)
        .map_err(fs_error)?;
    if contents.len() > 64 * 1024 {
        return Err(super::conflict(
            "the account PHP-FPM pool exceeds the size limit",
        ));
    }
    Ok(contents)
}

pub(crate) async fn restore(ops: &Operations, reason: Reconcile) {
    let Ok(users) = configured_users(&ops.fs) else {
        return;
    };
    for user in users {
        let result = async {
            let guard = loop {
                let deadline = Instant::now() + TIMEOUT;
                match ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                {
                    Ok(guard) => break guard,
                    Err(ConfigError::ActivationInProgress | ConfigError::TimedOut) => {
                        sleep(Duration::from_secs(2)).await;
                    }
                    Err(error) => return Err(config_error(error)),
                }
            };
            if super::find_account_pool(&ops.fs, &user, false)?.is_some() {
                let deadline = Instant::now() + queue::LIFECYCLE_TIMEOUT;
                reconcile(ops, &guard, &user, reason, deadline).await?;
            }
            Ok::<(), ResponseError>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%user, message = %error.message, "cannot restore dedicated PHP-FPM pool");
        }
    }
}

pub(crate) async fn retire_all(ops: &Operations) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let deadline = Instant::now() + Duration::from_secs(300);
    let guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let mut users = configured_users(fs)?;
    for entry in fs
        .protected_names(Path::new("/etc/systemd/system"))
        .map_err(fs_error)?
    {
        if let Some(user) = entry.to_str().and_then(account_slice::user) {
            users.insert(user.to_owned());
        }
    }
    // Keep a failed or interrupted retirement from re-enabling limits
    // through the periodic quota job before the operator retries rollback.
    account_slice::set_retired(fs, true)?;
    for user in users {
        reconcile(
            ops,
            &guard,
            &user,
            Reconcile::Plan(Default::default()),
            deadline,
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::{
        os::unix::process::ExitStatusExt,
        process::{ExitStatus, Output},
        sync::Arc,
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
    };

    use crate::{
        command::test_support::FakeRunner,
        config_txn::{PHP_PROBE_REQUEST, RecoveryHealth},
    };

    #[tokio::test]
    async fn dedicated_pool_cutover_requires_a_worker_response() {
        for responsive in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let fs = FsRoot::new(root.path()).unwrap();
            for dir in ["/run/php", "/etc/php/8.4/fpm", "/etc/systemd/system"] {
                std::fs::create_dir_all(root.path().join(dir.trim_start_matches('/'))).unwrap();
            }
            let socket = fs.system_path("/run/php").join("lp-alice.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let worker = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; PHP_PROBE_REQUEST.len()];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request, PHP_PROBE_REQUEST);
                if responsive {
                    let body = b"Content-Type: text/plain\r\n\r\nlpanel-ready";
                    let mut record = vec![1, 6, 0, 1, 0, u8::try_from(body.len()).unwrap(), 0, 0];
                    record.extend_from_slice(body);
                    record.extend_from_slice(&[1, 3, 0, 1, 0, 8, 0, 0]);
                    record.extend_from_slice(&[0; 8]);
                    stream.write_all(&record).await.unwrap();
                } else {
                    // A listening master has no worker available to respond.
                    assert_eq!(
                        stream.read_u8().await.unwrap_err().kind(),
                        io::ErrorKind::UnexpectedEof
                    );
                }
            });
            let inactive = "Job=\nActiveState=inactive\nLoadState=loaded\n";
            let active = format!(
                "Job=\nActiveState=active\nLoadState=loaded\nMainPID={}\nType=notify\nNotifyAccess=main\n",
                std::process::id(),
            );
            let mut outputs = vec![
                inactive, "", inactive, "", "", "", inactive, "", &active, &active,
            ];
            if responsive {
                outputs.push(&active);
            } else {
                outputs.extend(["", inactive, "", inactive]);
            }
            let runner = Arc::new(FakeRunner::new(outputs.into_iter().map(|stdout| {
                Ok(Output {
                    status: ExitStatus::from_raw(0),
                    stdout: stdout.as_bytes().to_vec(),
                    stderr: Vec::new(),
                })
            })));
            let mut txn = ConfigTxn::new(fs.clone());
            let pool = crate::templates::render_php_pool("alice", "8.4").unwrap();
            let pool = stage_pool(&fs, &mut txn, "alice", "8.4", &pool.contents, false).unwrap();
            let result = txn
                .apply(
                    runner,
                    Instant::now() + Duration::from_secs(2),
                    RecoveryHealth::default(),
                )
                .await;
            if responsive {
                result.unwrap();
            } else {
                let error = result.unwrap_err();
                assert!(
                    error.to_string().contains("serving FastCGI pings"),
                    "{error}"
                );
            }
            assert_eq!(fs.path_exists(&pool).unwrap(), responsive);
            assert_eq!(
                fs.path_exists(&queue::unit_path(&unit("alice", "8.4")))
                    .unwrap(),
                responsive
            );
            assert!(fs.journals().unwrap().is_empty());
            worker.await.unwrap();
        }
    }

    #[tokio::test]
    async fn detects_replaced_binary_and_respects_an_intentional_stop() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        for dir in ["/usr/sbin", "/proc/123", "/var/lib/lpanel-agent"] {
            std::fs::create_dir_all(root.path().join(dir.trim_start_matches('/'))).unwrap();
        }
        let binary = fs.system_path("/usr/sbin").join("php-fpm8.4");
        let running = fs.system_path("/proc").join("123/exe");
        std::fs::write(&binary, "old").unwrap();
        std::fs::hard_link(&binary, &running).unwrap();
        let runner = FakeRunner::new(["123\n", "123\n"].map(|stdout| {
            Ok(Output {
                status: ExitStatus::from_raw(0),
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
            })
        }));
        let deadline = Instant::now() + TIMEOUT;
        let unit = unit("alice", "8.4");
        assert!(
            running_binary_current(&fs, &runner, &unit, "8.4", deadline)
                .await
                .unwrap()
        );
        fs.write_atomic("/usr/sbin/php-fpm8.4", b"updated", 0o755, agent_owner())
            .unwrap();
        assert!(
            !running_binary_current(&fs, &runner, &unit, "8.4", deadline)
                .await
                .unwrap()
        );
        fs.write_atomic(stop_marker("8.4"), b"stopped", 0o600, agent_owner())
            .unwrap();
        assert!(intentionally_stopped(&fs, "8.4").unwrap());
        assert_eq!(runner.calls().len(), 2);
    }

    #[test]
    fn dedicated_master_inherits_account_slice_and_single_pool() {
        let unit = service("alice", "8.4");
        assert!(unit.contains("Slice=lpanel-acct-alice.slice\n"));
        let template =
            include_str!("../../../../../packaging/systemd/panel/lpanel-php-fpm@.service");
        assert!(template.contains("ProtectControlGroups=yes\n"));
        assert!(!template.contains("PartOf="));
        assert!(!unit.contains("PartOf="));
        let command = "/usr/sbin/php-fpm8.4 -F -O -y /etc/php/8.4/fpm/lpanel-pool-alice.conf";
        assert!(unit.contains(&format!("ExecStartPre={command} -t\n")));
        assert!(unit.contains(&format!("ExecStart={command}\n")));
        let pool = crate::templates::render_php_pool("alice", "8.4").unwrap();
        let pool = config(&pool.contents).unwrap();
        assert!(pool.starts_with("; managed-by: lpanel\n[global]"));
        assert_eq!(
            pool.lines().find(|line| line.starts_with("error_log")),
            Some("error_log = syslog")
        );
        assert!(pool.contains("[lp-alice]\nuser = alice\n"));
        assert!(pool.contains("listen = /run/php/lp-alice.sock\n"));
        assert!(pool.ends_with(PING_CONFIG));
        assert!(!pool.contains("include"));
        let prepend = "php_admin_value[auto_prepend_file] = /guard.php";
        let pool = format!("{pool}{prepend}\n");
        let shared = shared_config(&pool).unwrap();
        assert!(shared.lines().any(|line| line == prepend));
        assert!(!shared.contains("ping.path"));
        assert!(!shared.contains("[global]"));
    }
}
