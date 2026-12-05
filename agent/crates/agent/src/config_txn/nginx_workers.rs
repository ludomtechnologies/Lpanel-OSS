use std::{
    fs, io,
    path::{Component, Path, PathBuf},
    time::Duration,
};

use tokio::time::Instant;

use super::{ConfigError, FsRoot, run_before_deadline, wait_for_service};
use crate::{command::CommandRunner, site};

pub(crate) fn marker(generation: &str) -> PathBuf {
    Path::new("/run/lpanel-nginx").join(format!("wordpress-{generation}.log"))
}

pub(crate) async fn wait_retired(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    id: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let deadline = deadline.min(Instant::now() + Duration::from_secs(3));
    let processes = control_group(fs, runner, deadline).await?;
    let marker = marker_path(fs, id)?;
    let mut deleted = marker.as_os_str().to_owned();
    deleted.push(" (deleted)");
    let proc = fs.system_path("/proc");
    loop {
        let remaining = has_marker(&proc, &processes, deadline, |fd| {
            let target = fs::read_link(fd)?;
            Ok(target == marker || target.as_os_str() == deleted)
        })
        .map_err(|_| unconfirmed())?;
        if !remaining {
            return Ok(());
        }
        if !wait_for_service(deadline).await {
            return Err(unconfirmed());
        }
    }
}

fn marker_path(fs: &FsRoot, id: &str) -> Result<PathBuf, ConfigError> {
    let directory =
        fs::canonicalize(fs.system_path("/run/lpanel-nginx")).map_err(|_| unconfirmed())?;
    let marker = marker(id);
    let name = marker.file_name().ok_or_else(unconfirmed)?;
    Ok(directory.join(name))
}

async fn control_group(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<PathBuf, ConfigError> {
    let command = site::nginx_command("show").args(["--property=ControlGroup", "--value"]);
    let output =
        run_before_deadline(runner, &command, "read nginx control group", deadline).await?;
    let group = Path::new(std::str::from_utf8(&output.stdout).map_or("", str::trim));
    let component = |part| matches!(part, Component::Normal(_));
    let group = group
        .strip_prefix("/")
        .ok()
        .filter(|path| path.file_name() == Some("nginx.service".as_ref()))
        .filter(|path| path.components().all(component))
        .ok_or_else(unconfirmed)?;
    Ok(fs
        .system_path("/sys/fs/cgroup")
        .join(group)
        .join("cgroup.procs"))
}

fn has_marker(
    proc: &Path,
    processes: &Path,
    deadline: Instant,
    matches: impl Fn(&Path) -> io::Result<bool>,
) -> io::Result<bool> {
    for process in fs::read_to_string(processes)?.split_ascii_whitespace() {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let pid = process
            .parse::<u32>()
            .ok()
            .filter(|pid| *pid > 0)
            .ok_or_else(|| io::Error::other("invalid nginx process ID"))?;
        let descriptors = proc.join(pid.to_string()).join("fd");
        let entries = match fs::read_dir(descriptors) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for entry in entries {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match matches(&entry?.path()) {
                Ok(true) => return Ok(true),
                Ok(false) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
    }
    Ok(false)
}

fn unconfirmed() -> ConfigError {
    ConfigError::WordPressCopyVerification(
        "Could not confirm that nginx WordPress maintenance workers retired.".into(),
    )
}
