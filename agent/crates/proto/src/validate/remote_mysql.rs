use std::{
    net::{IpAddr, Ipv4Addr},
    path::Path,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{DbIdentity, db_identity, firewall_host, firewall_network, invalid};
use crate::ResponseError;

pub const MAX_SOURCES: usize = 32;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Source {
    address: IpAddr,
    prefix: Option<u8>,
}

impl Source {
    pub fn address(self) -> IpAddr {
        self.address
    }

    pub fn mysql_host(self) -> String {
        match self.prefix {
            Some(bits) => {
                let mask = Ipv4Addr::from(u32::MAX << (32 - bits));
                format!("{}/{mask}", self.address)
            }
            None => self.address.to_string(),
        }
    }

    pub fn contains(self, other: IpAddr) -> bool {
        let other = other.to_canonical();
        if let (Some(bits), IpAddr::V4(address), IpAddr::V4(other)) =
            (self.prefix, self.address, other)
        {
            let mask = u32::MAX << (32 - bits);
            return u32::from(address) == u32::from(other) & mask;
        }
        self.address == other
    }
}

impl From<Source> for String {
    fn from(source: Source) -> Self {
        match source.prefix {
            Some(prefix) => format!("{}/{prefix}", source.address),
            None => source.address.to_string(),
        }
    }
}

impl TryFrom<String> for Source {
    type Error = &'static str;

    fn try_from(input: String) -> Result<Self, Self::Error> {
        let invalid = "Enter a unicast IP address or IPv4 CIDR with a nonzero prefix.";
        let raw_host = input.split('/').next().unwrap_or("");
        let raw_ip = raw_host.parse::<IpAddr>().map_err(|_| invalid)?;
        firewall_host(raw_ip).map_err(|_| invalid)?;
        let network = firewall_network(&input).map_err(|_| invalid)?;
        let (host, prefix) = network
            .split_once('/')
            .map_or((network.as_str(), None), |(host, prefix)| {
                (host, Some(prefix))
            });
        let address = host.parse::<IpAddr>().map_err(|_| invalid)?;
        let prefix = match (address, prefix) {
            (_, None) | (IpAddr::V4(_), Some("32")) | (IpAddr::V6(_), Some("128")) => None,
            (IpAddr::V4(_), Some(bits)) => {
                let bits = bits.parse::<u8>().map_err(|_| invalid)?;
                // Exclude addresses that could match a socket/loopback login,
                // or a network that contains the entire multicast block.
                let mask = u32::MAX.checked_shl(u32::from(32 - bits)).unwrap_or(0);
                let IpAddr::V4(address) = address else {
                    return Err(invalid);
                };
                if bits == 0
                    || [0, 0x7f00_0001, 0xe000_0000]
                        .into_iter()
                        .any(|reserved| reserved & mask == u32::from(address))
                {
                    return Err(invalid);
                }
                Some(bits)
            }
            (IpAddr::V6(_), Some(_)) => return Err(invalid),
        };
        firewall_host(address).map_err(|_| invalid)?;
        if address.is_loopback() {
            return Err(invalid);
        }
        Ok(Self { address, prefix })
    }
}

pub fn status_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    super::empty_params(params, "remote MySQL status takes no parameters")
}

pub fn enabled_param(params: &Map<String, Value>) -> Result<bool, ResponseError> {
    if params.len() != 1 {
        return Err(invalid("expected only the enabled parameter"));
    }
    params
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid("expected a boolean enabled parameter"))
}

pub fn database_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<DbIdentity<'a>, ResponseError> {
    if params.len() != 3 {
        return Err(invalid("expected only user, name and db_user"));
    }
    db_identity(params, passwd_path)
}

pub fn change_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<SourceChange<'a>, ResponseError> {
    if params.len() != 7 {
        return Err(invalid(
            "expected user, name, db_user, source, add, expected_revision and max_sources",
        ));
    }
    let max = params
        .get("max_sources")
        .and_then(Value::as_u64)
        .filter(|&max| max <= MAX_SOURCES as u64)
        .ok_or_else(|| invalid("expected max_sources between 0 and 32"))?;
    let source = params
        .get("source")
        .and_then(Value::as_str)
        .filter(|value| value.len() <= 49)
        .ok_or_else(|| invalid("expected an IP address or CIDR"))?;
    Ok(SourceChange {
        database: db_identity(params, passwd_path)?,
        source: Source::try_from(source.to_owned()).map_err(invalid)?,
        add: params
            .get("add")
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("expected a boolean add parameter"))?,
        expected_revision: params
            .get("expected_revision")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("expected a nonnegative revision"))?,
        max_sources: max as usize,
    })
}

pub struct SourceChange<'a> {
    pub database: DbIdentity<'a>,
    pub source: Source,
    pub add: bool,
    pub expected_revision: u64,
    pub max_sources: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_renders_mariadb_host_syntax_for_valid_sources() {
        let host = |value: &str| Source::try_from(value.to_owned()).map(Source::mysql_host);
        assert_eq!(
            host("198.51.100.7/24").unwrap(),
            "198.51.100.0/255.255.255.0"
        );
        assert_eq!(host("::ffff:198.51.100.7/128").unwrap(), "198.51.100.7");
        assert_eq!(host("2001:db8::1/128").unwrap(), "2001:db8::1");
        for value in [
            "%",
            "example.org",
            "127.0.0.1",
            "::1",
            "10.0.0.1/0",
            "126.0.0.1/7",
            "198.51.100.1'@'localhost",
            "2001:db8::/64",
            "fe80::1%eth0",
            "224.0.0.1",
        ] {
            assert!(host(value).is_err(), "{value}");
        }
    }
}
