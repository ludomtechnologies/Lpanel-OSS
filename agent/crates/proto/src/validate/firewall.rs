use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ResponseError;

use super::{empty_params, invalid};

pub const MAX_FIREWALL_NETWORKS: usize = 128;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallPolicy {
    pub enabled: bool,
    pub default_drop: bool,
    pub tcp_ports: BTreeSet<u16>,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub brute_force: bool,
}

impl Default for FirewallPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            default_drop: true,
            tcp_ports: BTreeSet::from([22, 25, 80, 110, 143, 443, 465, 587, 993, 995]),
            allow: Vec::new(),
            deny: Vec::new(),
            brute_force: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallAccess {
    pub client_ip: IpAddr,
    pub ingress_ip: IpAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    policy: FirewallPolicy,
    revision: u32,
    access: FirewallAccess,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    revision: u32,
    access: FirewallAccess,
}

pub fn firewall_status_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "firewall.status requires an empty params object")
}

pub fn firewall_change_params(
    params: &Map<String, Value>,
) -> Result<(FirewallPolicy, u32, FirewallAccess), ResponseError> {
    let mut input: Change = decode(params)?;
    normalize_firewall_policy(&mut input.policy)?;
    Ok((
        input.policy,
        input.revision,
        normalize_access(input.access)?,
    ))
}

pub fn firewall_decision_params(
    params: &Map<String, Value>,
) -> Result<(u32, FirewallAccess), ResponseError> {
    let input: Decision = decode(params)?;
    Ok((input.revision, normalize_access(input.access)?))
}

pub fn firewall_unban_params(params: &Map<String, Value>) -> Result<IpAddr, ResponseError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Unban {
        ip: IpAddr,
    }
    let input: Unban = decode(params)?;
    firewall_host(input.ip)
}

fn decode<T: serde::de::DeserializeOwned>(params: &Map<String, Value>) -> Result<T, ResponseError> {
    serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid firewall parameters"))
}

pub fn firewall_host(ip: IpAddr) -> Result<IpAddr, ResponseError> {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
    {
        return Err(invalid("expected a unicast host IP address"));
    }
    Ok(ip)
}

fn normalize_access(access: FirewallAccess) -> Result<FirewallAccess, ResponseError> {
    Ok(FirewallAccess {
        client_ip: firewall_host(access.client_ip)?,
        ingress_ip: firewall_host(access.ingress_ip)?,
    })
}

pub fn firewall_network(input: &str) -> Result<String, ResponseError> {
    let fail = || invalid("firewall lists must contain valid IPv4 or IPv6 addresses or CIDRs");
    let Some((host, prefix)) = input.split_once('/') else {
        return input
            .parse::<IpAddr>()
            .map(|ip| ip.to_canonical().to_string())
            .map_err(|_| fail());
    };
    let prefix = prefix.parse::<u8>().map_err(|_| fail())?;
    let ip: IpAddr = host.parse().map_err(|_| fail())?;
    let (ip, prefix) = match ip {
        IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some() => (
            IpAddr::V6(ip).to_canonical(),
            prefix.checked_sub(96).ok_or_else(fail)?,
        ),
        ip => (ip, prefix),
    };
    match ip {
        IpAddr::V4(ip) if prefix <= 32 => Ok(format!(
            "{}/{prefix}",
            ip & Ipv4Addr::from((!0u32).checked_shl(u32::from(32 - prefix)).unwrap_or(0))
        )),
        IpAddr::V6(ip) if prefix <= 128 => Ok(format!(
            "{}/{prefix}",
            ip & Ipv6Addr::from((!0u128).checked_shl(u32::from(128 - prefix)).unwrap_or(0))
        )),
        _ => Err(fail()),
    }
}

pub fn normalize_firewall_policy(policy: &mut FirewallPolicy) -> Result<(), ResponseError> {
    if policy.tcp_ports.len() > 64 || policy.tcp_ports.contains(&0) {
        return Err(invalid("specify up to 64 TCP ports between 1 and 65535"));
    }
    for list in [&mut policy.allow, &mut policy.deny] {
        if list.len() > MAX_FIREWALL_NETWORKS {
            return Err(invalid("specify up to 128 IP addresses or CIDRs per list"));
        }
        *list = list
            .iter()
            .map(|entry| firewall_network(entry))
            .collect::<Result<_, _>>()?;
        list.sort_unstable();
        list.dedup();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_networks_and_rejects_nft_syntax() {
        assert_eq!(firewall_network("192.0.2.19/24").unwrap(), "192.0.2.0/24");
        assert_eq!(
            firewall_network("::ffff:192.0.2.19/120").unwrap(),
            "192.0.2.0/24"
        );
        assert_eq!(firewall_network("2001:db8::7/32").unwrap(), "2001:db8::/32");
        assert_eq!(firewall_network("2001:db8::7/0").unwrap(), "::/0");
        for invalid in [
            "192.0.2.5; flush ruleset",
            "fe80::1%eth0",
            "::1/129",
            "192.0.2.5/33",
            "::ffff:192.0.2.19/64",
        ] {
            assert!(firewall_network(invalid).is_err());
        }
    }
}
