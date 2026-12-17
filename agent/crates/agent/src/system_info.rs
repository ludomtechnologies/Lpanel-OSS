use std::{fs, io};

use serde_json::{Value, json};

use crate::{fs_root::FsRoot, php_versions};

pub(crate) const PHP_ROOT: &str = "/etc/php";

pub(crate) fn collect(fs: &FsRoot) -> Value {
    let distro = read(fs, "/etc/os-release")
        .or_else(|_| read(fs, "/usr/lib/os-release"))
        .ok();
    let kernel = read(fs, "/proc/sys/kernel/osrelease").ok();
    let uptime = read(fs, "/proc/uptime").ok();
    let load = read(fs, "/proc/loadavg").ok();
    let memory = read(fs, "/proc/meminfo").ok();
    let disk = fs.root_disk_space().ok();
    let php_versions = php_versions::installed(fs).ok();
    let php_default = php_versions
        .as_ref()
        .and_then(|versions| php_versions::default_version(fs, versions).ok().flatten());
    let php_cli_versions = php_versions.as_ref().map(|versions| {
        versions
            .iter()
            .filter(|version| {
                crate::ssh::php::executable(
                    fs,
                    std::path::Path::new(&format!("/usr/bin/php{version}")),
                )
                .is_some()
            })
            .collect::<Vec<_>>()
    });
    let version = match read(fs, "/opt/lpanel/current/VERSION") {
        Ok(version) => Some(version.trim_end_matches('\n').to_owned()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Some("dev".to_owned()),
        Err(_) => None,
    };

    json!({
        "distro": distro.as_deref().and_then(distro_name),
        "kernel": kernel.as_deref().map(str::trim),
        "uptime_seconds": uptime.as_deref().and_then(|value| value.split_whitespace().next()?.parse::<f64>().ok()),
        "load": load.as_deref().and_then(load_averages),
        "memory": memory.as_deref().and_then(memory_usage),
        "disk": disk.map(|(total, available)| capacity(total, available)),
        "php_versions": php_versions,
        "php_default": php_default,
        "php_cli_versions": php_cli_versions,
        "version": version,
    })
}

fn read(fs: &FsRoot, path: &'static str) -> io::Result<String> {
    fs::read_to_string(fs.system_path(path))
}

fn distro_name(release: &str) -> Option<&str> {
    let value = release
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .or_else(|| release.lines().find_map(|line| line.strip_prefix("NAME=")))?;
    Some(value.trim_matches(['"', '\'']))
}

pub(crate) fn load_averages(load: &str) -> Option<[f64; 3]> {
    let mut values = load.split_whitespace();
    Some([
        values.next()?.parse().ok()?,
        values.next()?.parse().ok()?,
        values.next()?.parse().ok()?,
    ])
}

fn memory_usage(memory: &str) -> Option<Value> {
    Some(capacity(
        memory_bytes(memory, "MemTotal:")?,
        memory_bytes(memory, "MemAvailable:")?,
    ))
}

pub(crate) fn memory_bytes(memory: &str, field: &str) -> Option<u64> {
    let line = memory.lines().find_map(|line| line.strip_prefix(field))?;
    line.split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

fn capacity(total: u64, available: u64) -> Value {
    json!({"total_bytes": total, "available_bytes": available})
}
