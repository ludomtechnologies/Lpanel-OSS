use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    time::Duration,
};

use tokio::time::Instant;

use super::{ConfigError, FsRoot, run_before_deadline, wait_for_service};
use crate::{command::CommandRunner, site};

pub(crate) fn marker(generation: &str) -> PathBuf {
    Path::new("/run/lpanel-nginx").join(format!("wordpress-{generation}.log"))
}

pub(super) async fn wait(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    generation: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let deadline = deadline.min(Instant::now() + Duration::from_secs(3));
    let processes = control_group(fs, runner, deadline).await?;
    let path = marker_path(fs, generation)?;
    let marker = fs
        .open_trusted_file(&marker(generation), 0o022)
        .and_then(|file| file.metadata())
        .map_err(|_| unconfirmed())?;
    let proc = fs.system_path("/proc");
    loop {
        // Require the master and at least one worker, with no old process
        // left serving connections from before the reload.
        let (current, total) = count(&proc, &processes, deadline, |fd| {
            if fs::read_link(fd)? != path {
                return Ok(false);
            }
            let file = fs::metadata(fd)?;
            Ok(file.dev() == marker.dev() && file.ino() == marker.ino())
        })
        .map_err(|_| unconfirmed())?;
        if current >= 2 && current == total {
            return Ok(());
        }
        if !wait_for_service(deadline).await {
            return Err(unconfirmed());
        }
    }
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
        let (remaining, _) = count(&proc, &processes, deadline, |fd| {
            let target = fs::read_link(fd)?;
            Ok(target == marker || target.as_os_str() == deleted)
        })
        .map_err(|_| unconfirmed())?;
        if remaining == 0 {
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

fn count(
    proc: &Path,
    processes: &Path,
    deadline: Instant,
    matches: impl Fn(&Path) -> io::Result<bool>,
) -> io::Result<(usize, usize)> {
    let mut matching = 0;
    let mut total = 0;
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
        total += 1;
        for entry in entries {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match matches(&entry?.path()) {
                Ok(true) => {
                    matching += 1;
                    break;
                }
                Ok(false) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
    }
    Ok((matching, total))
}

fn unconfirmed() -> ConfigError {
    ConfigError::WordPressCopyVerification(
        "nginx workers from before the WordPress maintenance reload did not drain.".into(),
    )
}
