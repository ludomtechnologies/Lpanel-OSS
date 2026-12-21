use std::{fs, io, net::IpAddr};

use nix::{ifaddrs::getifaddrs, libc};

use super::{FsRoot, ResponseError, conflict, storage_error};

pub(crate) type InterfaceAddresses = Vec<(String, IpAddr)>;

pub(crate) fn interfaces() -> io::Result<InterfaceAddresses> {
    Ok(getifaddrs()?
        .filter_map(|interface| {
            let socket = interface.address?;
            let address = if let Some(ipv4) = socket.as_sockaddr_in() {
                ipv4.ip().into()
            } else {
                socket.as_sockaddr_in6()?.ip().into()
            };
            Some((interface.interface_name, address))
        })
        .collect())
}

pub(crate) fn usable(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && match address {
            IpAddr::V4(ip) => !ip.is_broadcast(),
            // A link-local IPv6 listener needs a scope ID. PowerDNS's managed
            // listener and the firewall both use plain IP addresses.
            IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
        }
}

pub(crate) fn select(
    fs: &FsRoot,
    public: IpAddr,
    explicit: Option<&str>,
    setting: &str,
    interfaces: &[(String, IpAddr)],
) -> Result<IpAddr, ResponseError> {
    let is_local = |ip| interfaces.iter().any(|(_, address)| *address == ip);
    if let Some(value) = explicit {
        let address =
            value.parse().ok().filter(|ip| usable(*ip)).ok_or_else(|| {
                conflict(&format!("{setting} must be a usable unicast IP address."))
            })?;
        return if is_local(address) {
            Ok(address)
        } else {
            Err(conflict(&format!(
                "{setting} must be assigned to a local interface."
            )))
        };
    }
    if usable(public) && is_local(public) {
        return Ok(public);
    }

    let ipv4 = public.is_ipv4();
    let path = if ipv4 {
        "/proc/net/route"
    } else {
        "/proc/net/ipv6_route"
    };
    let routes = match fs::read_to_string(fs.system_path(path)) {
        Ok(routes) => routes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(storage_error(error)),
    };
    routes
        .lines()
        .filter_map(|line| default_route(line, ipv4))
        .filter_map(|(name, metric)| {
            let (_, address) = interfaces.iter().find(|(iface, address)| {
                iface == name && address.is_ipv4() == ipv4 && usable(*address)
            })?;
            Some((metric, *address))
        })
        .min_by_key(|&(metric, _)| metric)
        .map(|(_, address)| address)
        .ok_or_else(|| {
            conflict(&format!("No usable local address on a default route for the panel IP's address family. Set {setting} to a local IP address."))
        })
}

fn default_route(line: &str, ipv4: bool) -> Option<(&str, u32)> {
    let fields: Vec<_> = line.split_ascii_whitespace().collect();
    let (name, metric, flags) = if ipv4 {
        let [name, "00000000", _, flags, _, _, metric, "00000000", ..] = fields[..] else {
            return None;
        };
        (name, metric.parse().ok()?, flags)
    } else {
        const ZERO: &str = "00000000000000000000000000000000";
        let [ZERO, "00", ZERO, "00", _, metric, _, _, flags, name] = fields[..] else {
            return None;
        };
        (name, u32::from_str_radix(metric, 16).ok()?, flags)
    };
    let flags = u32::from_str_radix(flags, 16).ok()?;
    let up = u32::from(libc::RTF_UP);
    let reject = u32::from(libc::RTF_REJECT);
    (flags & (up | reject) == up).then_some((name, metric))
}
