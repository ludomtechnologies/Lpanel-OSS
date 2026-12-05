use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use tokio::time::Instant;

use super::{
    Backup, ConfigError, FsRoot, check_deadline, php_service_version, run_before_deadline,
    with_rollback,
};
use crate::{
    command::{Command, CommandRunner},
    site::agent_owner,
};

const UNIT_DIR: &str = "/etc/systemd/system";
const DROP_IN: &str = "50-lpanel.conf";
const CONTENTS: &[u8] = include_bytes!("../../templates/php-fpm-stop.conf");
const PROPERTIES: &str = "--property=TimeoutStopUSec,KillMode,SendSIGKILL,FinalKillSignal";
pub(crate) const PHP_SERVICE_TIMEOUT: Duration = Duration::from_secs(25);

pub(super) fn stop_policy_path(version: &str) -> PathBuf {
    Path::new(UNIT_DIR)
        .join(format!("php{version}-fpm.service.d"))
        .join(DROP_IN)
}

pub(super) async fn apply_journaled_stop_policy(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    backup: &Backup,
    version: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    check_deadline(deadline)?;
    let path = backup.path();
    let file_error = |source| ConfigError::File {
        action: "configure PHP-FPM stop policy",
        path: path.to_owned(),
        source,
    };
    fs.ensure_public_directory(
        path.parent()
            .ok_or_else(|| file_error(io::Error::other("missing PHP-FPM drop-in directory")))?,
    )
    .map_err(file_error)?;
    fs.write_php_host_file(backup, CONTENTS, 0o644, agent_owner())
        .map_err(file_error)?;
    reload(runner, deadline).await?;
    verify(runner, &format!("php{version}-fpm.service"), deadline).await
}

pub(crate) async fn ensure_php_stop_policy(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let Some(version) = php_service_version(unit) else {
        return Ok(());
    };
    // The fake filesystem only emulates unit configuration in tests that provide it.
    #[cfg(test)]
    if !fs.system_path(UNIT_DIR).is_dir() {
        return Ok(());
    }
    let unit = format!("php{version}-fpm.service");
    let path = stop_policy_path(version);
    let directory = path.parent().unwrap_or_else(|| Path::new(UNIT_DIR));
    let file_error = |source| ConfigError::File {
        action: "configure PHP-FPM stop policy",
        path: path.clone(),
        source,
    };
    check_deadline(deadline)?;
    fs.ensure_public_directory(directory).map_err(file_error)?;
    let mut installed = Vec::new();
    match fs.open_trusted_file(&path, 0o022) {
        Ok(file) => {
            file.take(4096)
                .read_to_end(&mut installed)
                .map_err(file_error)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(file_error(error)),
    }
    if installed == CONTENTS && verify(runner, &unit, deadline).await.is_ok() {
        return Ok(());
    }
    let backup = if installed != CONTENTS {
        Some(fs.backup(&path).map_err(file_error)?)
    } else {
        None
    };
    let applied = async {
        if let Some(backup) = &backup {
            fs.write_backed_up(backup, CONTENTS, 0o644, agent_owner())
                .map_err(file_error)?;
        }
        reload(runner, deadline).await?;
        verify(runner, &unit, deadline).await
    }
    .await;
    match (applied, backup) {
        (Err(cause), Some(backup)) => {
            tracing::warn!(%unit, %cause, "restoring PHP-FPM stop policy");
            let rollback = async {
                fs.restore_backup(&backup).map_err(file_error)?;
                reload(runner, Instant::now() + PHP_SERVICE_TIMEOUT).await
            }
            .await;
            Err(with_rollback(cause, rollback.err().into_iter().collect()))
        }
        (result, _) => result,
    }
}

pub(super) async fn reload(
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let command = Command::new("/usr/bin/systemctl", PHP_SERVICE_TIMEOUT).args(["daemon-reload"]);
    run_before_deadline(runner, &command, "load PHP-FPM stop policy", deadline).await?;
    Ok(())
}

pub(crate) async fn verify_php_stop_policy(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    if php_service_version(unit).is_some() {
        verify(runner, unit, deadline).await?;
    }
    Ok(())
}

async fn verify(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let command = Command::new("/usr/bin/systemctl", PHP_SERVICE_TIMEOUT)
        .args(["show", PROPERTIES, "--", unit]);
    let output =
        run_before_deadline(runner, &command, "verify PHP-FPM stop policy", deadline).await?;
    let properties = String::from_utf8_lossy(&output.stdout);
    if [
        "TimeoutStopUSec=10s",
        "KillMode=control-group",
        "SendSIGKILL=yes",
    ]
    .iter()
    .all(|property| properties.lines().any(|line| line == *property))
        && properties
            .lines()
            .any(|line| matches!(line, "FinalKillSignal=9" | "FinalKillSignal=SIGKILL"))
    {
        Ok(())
    } else {
        Err(ConfigError::PhpStopPolicy(unit.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::process::ExitStatusExt,
        process::{ExitStatus, Output},
    };

    use super::*;
    use crate::{command::test_support::FakeRunner, site::php_command};

    fn output(stdout: &[u8]) -> io::Result<Output> {
        Ok(Output {
            status: ExitStatus::from_raw(0),
            stdout: stdout.to_vec(),
            stderr: vec![],
        })
    }

    #[tokio::test]
    async fn php_stop_policy_is_reloaded_and_verified_before_using_the_unit() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let runner = FakeRunner::new([
            output(b""),
            output(b"TimeoutStopUSec=10s\nKillMode=control-group\nSendSIGKILL=yes\nFinalKillSignal=9\n"),
        ]);
        let unit = "php8.3-fpm.service";
        ensure_php_stop_policy(&fs, &runner, unit, Instant::now() + PHP_SERVICE_TIMEOUT)
            .await
            .unwrap();
        let installed = std::fs::read_to_string(
            root.path()
                .join("etc/systemd/system/php8.3-fpm.service.d/50-lpanel.conf"),
        )
        .unwrap();
        assert_eq!(installed.as_bytes(), CONTENTS);
        assert!(installed.lines().any(|line| line == "Slice=system.slice"));
        let calls = runner.calls();
        assert_eq!(calls[0].args, ["daemon-reload"]);
        assert_eq!(calls[1].args, ["show", PROPERTIES, "--", unit]);

        let stop = installed
            .lines()
            .find_map(|line| {
                line.strip_prefix("TimeoutStopSec=")?
                    .strip_suffix('s')?
                    .parse()
                    .ok()
            })
            .unwrap();
        for operation in ["restart", "stop"] {
            assert!(php_command(operation, "8.3").timeout > Duration::from_secs(stop));
        }
    }

    #[tokio::test]
    async fn effective_policy_mismatch_restores_the_previous_drop_in() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("etc/systemd/system/php8.4-fpm.service.d");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(DROP_IN);
        let old = b"[Service]\nTimeoutStopSec=90s\n";
        fs::write(&path, old).unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let runner = FakeRunner::new([output(b""), output(b"TimeoutStopUSec=90s\n"), output(b"")]);
        let error = ensure_php_stop_policy(
            &fs,
            &runner,
            "php8.4-fpm.service",
            Instant::now() + PHP_SERVICE_TIMEOUT,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, ConfigError::PhpStopPolicy(_)));
        assert_eq!(std::fs::read(path).unwrap(), old);
        assert_eq!(runner.calls().last().unwrap().args, ["daemon-reload"]);
    }
}
