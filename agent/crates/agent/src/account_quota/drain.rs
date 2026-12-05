use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError};
use tokio::{
    task::spawn_blocking,
    time::{Instant, sleep_until, timeout_at},
};

use crate::fs_root::FsRoot;

// scripts/lpanel-system configures worker_shutdown_timeout 30s.
const SHUTDOWN_WITH_MARGIN: Duration = Duration::from_secs(32);
const POLL_INTERVAL: Duration = Duration::from_millis(250);

type Process = (PathBuf, u64);

pub(super) fn retry() -> ResponseError {
    ResponseError::new(
        ErrorCode::BandwidthDrainPending,
        "account bandwidth finalization needs more time",
    )
}

pub(super) async fn wait(fs: &FsRoot, log: &Path, deadline: Instant) -> Result<(), ResponseError> {
    let fallback = Instant::now() + SHUTDOWN_WITH_MARGIN;
    let until = fallback.min(deadline);
    let proc = fs.system_path("/proc");
    let mut workers = None;
    while Instant::now() < until {
        let proc = proc.clone();
        let log = log.to_owned();
        let scan = spawn_blocking(move || match workers {
            None => log_writers(&proc, &log, until),
            Some(workers) => live_workers(workers, until),
        });
        workers = match timeout_at(until, scan).await {
            Ok(Ok(Ok(active))) if active.is_empty() && Instant::now() < deadline => return Ok(()),
            Ok(Ok(Ok(active))) => Some(active),
            _ => None,
        };
        sleep_until(until.min(Instant::now() + POLL_INTERVAL)).await;
    }
    if Instant::now() >= deadline {
        return Err(retry());
    }
    Ok(())
}

fn log_writers(proc: &Path, log: &Path, deadline: Instant) -> io::Result<Vec<Process>> {
    let rotated = log.with_extension("log.1");
    let mut workers = Vec::new();
    for entry in fs::read_dir(proc)? {
        check_deadline(deadline)?;
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let process = entry.path();
        let Some(start) = nginx_start(&process)? else {
            continue;
        };
        let Some(exe) = present(fs::read_link(process.join("exe")))? else {
            continue;
        };
        if !matches!(
            exe.as_os_str().as_encoded_bytes(),
            b"/usr/sbin/nginx" | b"/usr/sbin/nginx (deleted)"
        ) {
            continue;
        }
        let Some(fds) = present(fs::read_dir(process.join("fd")))? else {
            continue;
        };
        // New workers cannot inherit this log after the verified vhost removal.
        // An old worker can retain it while finishing requests or flushing logs.
        let mut changed = false;
        for fd in fds {
            check_deadline(deadline)?;
            if let Some(target) = present(fs::read_link(fd?.path()))? {
                let path = target.as_os_str().as_encoded_bytes();
                let path = path.strip_suffix(b" (deleted)").unwrap_or(path);
                if [log, &rotated]
                    .iter()
                    .any(|log| log.as_os_str().as_encoded_bytes() == path)
                {
                    workers.push((process.clone(), start));
                    changed = false;
                    break;
                }
            } else {
                // A reopen can move the log to a new descriptor during enumeration.
                changed = true;
            }
        }
        if changed && nginx_start(&process)? == Some(start) {
            return Err(io::Error::other(
                "nginx file descriptors changed during scan",
            ));
        }
    }
    Ok(workers)
}

fn live_workers(workers: Vec<Process>, deadline: Instant) -> io::Result<Vec<Process>> {
    let mut active = Vec::new();
    for (process, start) in workers {
        check_deadline(deadline)?;
        // A recycled PID belongs to a different process.
        if nginx_start(&process)? == Some(start) {
            active.push((process, start));
        }
    }
    Ok(active)
}

fn nginx_start(process: &Path) -> io::Result<Option<u64>> {
    let Some(stat) = present(fs::read(process.join("stat")))? else {
        return Ok(None);
    };
    // The comm field is parenthesized and can contain spaces and parentheses.
    let end = stat.iter().rposition(|&byte| byte == b')');
    let Some(end) = end else {
        return Err(io::Error::other("invalid process stat"));
    };
    if !stat[..end].ends_with(b" (nginx") {
        return Ok(None);
    }
    let fields = std::str::from_utf8(&stat[end + 1..]).map_err(io::Error::other)?;
    // starttime is field 22, and the fields after comm begin at field 3.
    fields
        .split_ascii_whitespace()
        .nth(19)
        .and_then(|value| value.parse().ok())
        .map(Some)
        .ok_or_else(|| io::Error::other("invalid nginx process start time"))
}

fn present<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(nix::libc::ESRCH) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn unavailable_proc_uses_shutdown_timeout_or_request_deadline() {
        let temp = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(temp.path()).unwrap();
        let log = Path::new("/var/log/nginx/domains/.lpanel-quota-1000.log");
        let start = Instant::now();
        let deadline = start + Duration::from_secs(5);
        assert!(matches!(
            wait(&fs, log, deadline).await.unwrap_err().code,
            ErrorCode::BandwidthDrainPending
        ));
        assert_eq!(Instant::now(), deadline);

        let start = Instant::now();
        wait(&fs, log, start + super::super::FINALIZE_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(Instant::now(), start + SHUTDOWN_WITH_MARGIN);
    }
}
