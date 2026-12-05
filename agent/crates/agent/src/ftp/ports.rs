use std::{
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener},
    time::Duration,
};

use lpanel_proto::validate::ftp::{FTP_PASSIVE_FIRST, FTP_PASSIVE_LAST, FTP_PORT};
use nix::errno::Errno;

use super::AGENT;
use crate::{
    command::{Command, CommandRunner},
    config_txn,
    fs_root::FsRoot,
};

const RESERVED_PORTS: &str = "/proc/sys/net/ipv4/ip_local_reserved_ports";
const TENANT_SLICES: [&str; 3] = ["system.slice", "user.slice", "lpanel.slice"];

fn merged_reservations(existing: &str) -> io::Result<String> {
    let mut ranges = vec![(FTP_PORT, FTP_PORT), (FTP_PASSIVE_FIRST, FTP_PASSIVE_LAST)];
    for range in existing.trim().split(',').filter(|value| !value.is_empty()) {
        let (start, end) = range.split_once('-').unwrap_or((range, range));
        let start: u16 = start.parse().map_err(io::Error::other)?;
        let end: u16 = end.parse().map_err(io::Error::other)?;
        if start > end {
            return Err(io::Error::other("invalid automatic port reservation"));
        }
        ranges.push((start, end));
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    Ok(merged
        .iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect::<Vec<_>>()
        .join(","))
}

// SocketBindDeny covers explicit binds. Linux uses this reservation list for
// automatic IPv4 and IPv6 allocation, including bind(0) and implicit listen.
pub fn reserve_ftp_ports(fs: &FsRoot) -> io::Result<()> {
    let path = fs.system_path(RESERVED_PORTS);
    let current = fs::read_to_string(&path)?;
    let desired = merged_reservations(&current)?;
    if current.trim() != desired {
        fs::write(&path, format!("{desired}\n"))?;
        if fs::read_to_string(path)?.trim() != desired {
            return Err(io::Error::other(
                "could not verify the FTPS port reservation",
            ));
        }
    }
    Ok(())
}

pub(crate) async fn verify_tenant_policy(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
) -> io::Result<()> {
    let reserved = fs::read_to_string(fs.system_path(RESERVED_PORTS))?;
    if reserved.trim() != merged_reservations(&reserved)? {
        return Err(io::Error::other(
            "FTPS ports are available for automatic local allocation",
        ));
    }
    for slice in TENANT_SLICES {
        config_txn::run(
            runner,
            &Command::new("/usr/bin/systemd-run", Duration::from_secs(5)).args([
                "--quiet",
                "--collect",
                "--wait",
                "--slice",
                slice,
                AGENT,
                "ftp-check-tenant-bind",
            ]),
            "verify tenant FTPS port restrictions",
        )
        .await
        .map_err(io::Error::other)?;
    }
    Ok(())
}

pub fn check_tenant_bind() -> io::Result<()> {
    for address in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        for port in std::iter::once(FTP_PORT).chain(FTP_PASSIVE_FIRST..=FTP_PASSIVE_LAST) {
            match TcpListener::bind((address, port)) {
                Err(error) if error.raw_os_error() == Some(Errno::EPERM as i32) => (),
                Err(error)
                    if address.is_ipv6()
                        && error.raw_os_error() == Some(Errno::EAFNOSUPPORT as i32) =>
                {
                    break;
                }
                result => {
                    return Err(io::Error::other(format!(
                        "FTPS port {port} is not bind-restricted on {address}: {result:?}"
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_and_merges_reservations_without_losing_other_ports() {
        assert_eq!(
            merged_reservations("9999,49999-50001,50128,65535\n").unwrap(),
            "21,9999,49999-50128,65535"
        );
        assert_eq!(
            merged_reservations("21,50000-50127\n").unwrap(),
            "21,50000-50127"
        );
        assert!(merged_reservations("8080-22").is_err());
    }

    #[test]
    fn slice_policy_denies_both_reserved_tcp_port_ranges() {
        let policy = include_str!("../../../../../packaging/ftp-bind-policy.conf");
        let settings: Vec<_> = policy
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(
            settings,
            [
                "[Slice]",
                &format!("SocketBindDeny=tcp:{FTP_PORT}"),
                &format!("SocketBindDeny=tcp:{FTP_PASSIVE_FIRST}-{FTP_PASSIVE_LAST}")
            ]
        );
        assert!(!TENANT_SLICES.contains(&super::super::SLICE));
    }
}
