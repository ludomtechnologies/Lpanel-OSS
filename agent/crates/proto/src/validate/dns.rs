use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{invalid, normalize_domain, take_dispatch_deadline};
use crate::{ErrorCode, ResponseError};

pub const MAX_RECORDS: usize = 100;
pub const MAX_REPLICA_BYTES: usize = 1024 * 1024;
// Leave room for headers and authority records within a DNS TCP message.
const MAX_OWNER_TXT_WIRE_BYTES: usize = 60 * 1024;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
pub enum RecordType {
    A,
    #[serde(rename = "AAAA")]
    Aaaa,
    #[serde(rename = "CNAME")]
    Cname,
    #[serde(rename = "MX")]
    Mx,
    #[serde(rename = "TXT")]
    Txt,
    #[serde(rename = "SRV")]
    Srv,
    #[serde(rename = "CAA")]
    Caa,
}

impl RecordType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Srv => "SRV",
            Self::Caa => "CAA",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    name: String,
    #[serde(rename = "type")]
    kind: RecordType,
    ttl: u32,
    value: String,
}

#[derive(Debug)]
pub struct Zone {
    pub domain: String,
    pub nameservers: Vec<String>,
    // Canonical owner, TTL, type and escaped RDATA, ready for a zone file.
    pub records: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    domain: String,
    nameservers: Vec<String>,
    records: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enable {
    nameservers: Vec<String>,
}

pub fn enable_params(params: &Map<String, Value>) -> Result<Vec<String>, ResponseError> {
    let request: Enable = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("expected DNS nameservers"))?;
    if !(1..=8).contains(&request.nameservers.len()) {
        return Err(invalid("configure between 1 and 8 nameservers"));
    }
    let names: Vec<_> = request
        .nameservers
        .iter()
        .map(|name| normalize_domain(name.strip_suffix('.').unwrap_or(name)))
        .collect::<Result<_, _>>()?;
    if names.iter().collect::<HashSet<_>>().len() != names.len() {
        return Err(invalid("nameservers must be distinct"));
    }
    Ok(names)
}

pub fn component_empty_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    super::empty_params(params, "expected no DNS component parameters")
}

pub fn zone_domain(value: &str) -> Result<String, ResponseError> {
    let normalized = normalize_domain(value)?;
    if value != normalized {
        return Err(invalid("zone must use its canonical DNS name"));
    }
    Ok(normalized)
}

pub fn replica_owner(value: &str, domain: &str) -> Option<String> {
    if value == format!("{domain}.") {
        return Some(value.to_owned());
    }
    let relative = value
        .strip_suffix('.')?
        .strip_suffix(domain)?
        .strip_suffix('.')?;
    owner(relative, domain)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplicaFields {
    node_id: String,
    generation: u64,
    serial: Option<u32>,
    lease_until: Option<u64>,
    #[serde(default)]
    signatures: Vec<SignatureRecord>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureRecord {
    pub owner: String,
    pub ttl: u32,
    pub kind: u16,
    pub hex: String,
}

pub struct Replica {
    pub domain: String,
    pub node_id: String,
    pub generation: u64,
    pub zone: Option<(Zone, u32)>,
    pub lease_until: Option<u64>,
    pub signatures: Vec<SignatureRecord>,
}

pub fn replica(params: &Map<String, Value>) -> Result<Replica, ResponseError> {
    let mut fields = params.clone();
    let mut input = Map::new();
    for field in [
        "node_id",
        "generation",
        "serial",
        "lease_until",
        "signatures",
    ] {
        if let Some(value) = fields.remove(field) {
            input.insert(field.to_owned(), value);
        }
    }
    let ReplicaFields {
        node_id,
        generation,
        serial,
        lease_until,
        signatures,
    } = serde_json::from_value(Value::Object(input))
        .map_err(|_| invalid("invalid DNS replica fields"))?;
    let (domain, zone, deadline) = self::params(&fields)?;
    if deadline.is_some()
        || generation == 0
        || generation > i64::MAX as u64
        || !node_id.strip_prefix("nd_").is_some_and(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        || serial.is_some() != zone.is_some()
        || serial.is_some() != lease_until.is_some()
        || lease_until.is_some_and(|until| until == 0 || until > u64::from(u32::MAX))
        || (serial.is_none() && !signatures.is_empty())
        || signatures.len() > MAX_RECORDS * 4 + 64
        || signatures.iter().any(|record| {
            !matches!(record.kind, 46 | 48)
                || record.ttl > 86_400
                || record.hex.len() > 700
                || record.hex.len() % 2 != 0
                || !record.hex.bytes().all(|b| b.is_ascii_hexdigit())
                || replica_owner(&record.owner, &domain).as_deref() != Some(record.owner.as_str())
                || (record.kind == 48 && record.owner != format!("{domain}."))
        })
    {
        return Err(invalid("invalid DNS replica snapshot"));
    }
    Ok(Replica {
        domain,
        node_id,
        generation,
        zone: zone.zip(serial),
        lease_until,
        signatures,
    })
}

pub fn replica_export(params: &Map<String, Value>) -> Result<(String, u32), ResponseError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Export {
        domain: String,
        serial: u32,
    }
    let Export { domain, serial } = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("expected DNS export domain and serial"))?;
    Ok((zone_domain(&domain)?, serial))
}

pub fn take_ownership_generation(params: &mut Map<String, Value>) -> Result<String, ResponseError> {
    match params.remove("ownership_generation") {
        Some(Value::String(value))
            if value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
        {
            Ok(value)
        }
        _ => Err(invalid("invalid DNS ownership generation")),
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Dnssec {
    Enable {},
    Disable { after: u64 },
    CompleteRollover { rollover_id: String },
}

pub fn take_dnssec(params: &mut Map<String, Value>) -> Result<Option<Dnssec>, ResponseError> {
    params
        .remove("dnssec")
        .map(|value| {
            let request =
                serde_json::from_value(value).map_err(|_| invalid("invalid DNSSEC action"))?;
            match &request {
                Dnssec::Disable { after } if *after == 0 || *after > (1 << 53) - 1 => {
                    return Err(invalid("invalid DNSSEC withdrawal time"));
                }
                Dnssec::CompleteRollover { rollover_id }
                    if rollover_id.len() != 64
                        || !rollover_id
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
                {
                    return Err(invalid("invalid DNSSEC rollover ID"));
                }
                _ => {}
            }
            Ok(request)
        })
        .transpose()
}

pub fn params(
    params: &Map<String, Value>,
) -> Result<(String, Option<Zone>, Option<u64>), ResponseError> {
    let mut params = params.clone();
    let deadline = take_dispatch_deadline(&mut params)?;
    // Requiring the records field makes deletion an explicit null.
    let request: Request = serde_json::from_value(Value::Object(params))
        .map_err(|_| invalid("expected domain, nameservers and records"))?;
    let domain = zone_domain(&request.domain)?;
    if request.records.is_null() {
        if !request.nameservers.is_empty() {
            return Err(invalid("deletion must use an empty nameserver list"));
        }
        return Ok((domain, None, deadline));
    }
    let records = request
        .records
        .as_array()
        .filter(|records| records.len() <= MAX_RECORDS)
        .ok_or_else(|| invalid("a zone may contain at most 100 editable records"))?;
    let mut nameservers = Vec::new();
    if !(1..=8).contains(&request.nameservers.len()) {
        return Err(invalid("configure between 1 and 8 nameservers"));
    }
    for name in &request.nameservers {
        let name = target(name, &domain)?;
        let bare = name.trim_end_matches('.');
        if bare == domain || bare.ends_with(&format!(".{domain}")) || nameservers.contains(&name) {
            return Err(invalid(
                "nameservers must be distinct and outside the hosted zone",
            ));
        }
        nameservers.push(name);
    }
    let mut lines = Vec::new();
    let mut rrsets = HashMap::new();
    let mut names = HashSet::new();
    let mut aliases = HashSet::new();
    let mut address_targets = Vec::new();
    let mut txt_sizes = HashMap::<String, usize>::new();
    for (index, input) in records.iter().enumerate() {
        let record: Record = serde_json::from_value(input.clone()).map_err(|_| {
            ResponseError::new(
                ErrorCode::Validation,
                format!("record {} has invalid fields", index + 1),
            )
        })?;
        let error = |message| {
            ResponseError::new(
                ErrorCode::Validation,
                format!("record {}: {message}", index + 1),
            )
        };
        let name = owner(&record.name, &domain).ok_or_else(|| error("invalid relative name"))?;
        if !(60..=86_400).contains(&record.ttl) {
            return Err(error("TTL must be between 60 and 86400 seconds"));
        }
        let data = rdata(&record, &domain).map_err(|_| error("invalid record value"))?;
        if record.kind == RecordType::Txt {
            let size = txt_sizes.entry(name.clone()).or_default();
            // Count the uncompressed owner, fixed RR fields and length octets.
            *size +=
                name.len() + 1 + 10 + record.value.len() + record.value.len().div_ceil(255).max(1);
            if *size > MAX_OWNER_TXT_WIRE_BYTES {
                return Err(error(
                    "TXT records at this name exceed the DNS response size limit",
                ));
            }
        }
        if record.kind == RecordType::Cname
            && (name == format!("{domain}.") || name == data || !aliases.insert(name.clone()))
        {
            return Err(error(
                "CNAME requires a unique non-apex name and a different target",
            ));
        }
        if matches!(record.kind, RecordType::Mx | RecordType::Srv) {
            address_targets.extend(data.split_ascii_whitespace().last().map(str::to_owned));
        }
        if record.kind != RecordType::Cname {
            names.insert(name.clone());
        }
        let (ttl, values) = rrsets
            .entry((name.clone(), record.kind))
            .or_insert_with(|| (record.ttl, HashSet::new()));
        if *ttl != record.ttl || !values.insert(data.clone()) {
            return Err(error(
                "records in an RRset need a common TTL and unique values",
            ));
        }
        if record.kind == RecordType::Mx && values.len() > 1 && values.contains("0 .") {
            return Err(error("a null MX must be the only MX record at its name"));
        }
        if record.kind == RecordType::Srv {
            let mut labels = name.split('.');
            if !labels.next().is_some_and(|label| label.starts_with('_'))
                || !matches!(labels.next(), Some("_tcp" | "_udp" | "_sctp"))
            {
                return Err(error(
                    "SRV name must start with _service._tcp, _udp or _sctp",
                ));
            }
        }
        lines.push(format!(
            "{name} {} IN {} {data}",
            record.ttl,
            record.kind.as_str()
        ));
    }
    if !aliases.is_disjoint(&names) || address_targets.iter().any(|name| aliases.contains(name)) {
        return Err(invalid(
            "CNAME cannot share an owner or be an MX or SRV target",
        ));
    }
    lines.sort_unstable();
    Ok((
        domain.clone(),
        Some(Zone {
            domain,
            nameservers,
            records: lines,
        }),
        deadline,
    ))
}

fn owner(name: &str, domain: &str) -> Option<String> {
    if name == "@" {
        return Some(format!("{domain}."));
    }
    if name.len() + domain.len() + 1 > 253 {
        return None;
    }
    for (index, label) in name.split('.').enumerate() {
        if label == "*" && index == 0 {
            continue;
        }
        let bytes = label.as_bytes();
        if bytes.len() > 63
            || !bytes
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            || !bytes
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'))
        {
            return None;
        }
    }
    Some(format!("{}.{domain}.", name.to_ascii_lowercase()))
}

fn target(value: &str, domain: &str) -> Result<String, ResponseError> {
    if value == "@" {
        return Ok(format!("{domain}."));
    }
    let value = value.strip_suffix('.').unwrap_or(value);
    if !value.is_ascii() {
        return Err(invalid("expected an ASCII DNS target"));
    }
    Ok(format!("{}.", normalize_domain(value)?))
}

fn rdata(record: &Record, domain: &str) -> Result<String, ResponseError> {
    let value = record.value.as_str();
    let error = || invalid("invalid DNS record value");
    let fields = || value.split_ascii_whitespace().collect::<Vec<_>>();
    let number = |field: &str| {
        if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
            return Err(error());
        }
        field.parse::<u16>().map_err(|_| error())
    };
    let service_target = |host| {
        if host == "." {
            Ok(".".to_owned())
        } else {
            target(host, domain)
        }
    };
    if value.len() > 1020 || value.chars().any(char::is_control) {
        return Err(error());
    }
    match record.kind {
        RecordType::A => value
            .parse::<Ipv4Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| error()),
        RecordType::Aaaa => value
            .parse::<Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| error()),
        RecordType::Cname => target(value, domain),
        RecordType::Mx => match fields().as_slice() {
            [preference, host] if *host != "." || *preference == "0" => Ok(format!(
                "{} {}",
                number(preference)?,
                service_target(*host)?
            )),
            _ => Err(error()),
        },
        RecordType::Srv => match fields().as_slice() {
            [priority, weight, port, host] => Ok(format!(
                "{} {} {} {}",
                number(priority)?,
                number(weight)?,
                number(port)?,
                service_target(*host)?
            )),
            _ => Err(error()),
        },
        RecordType::Txt => {
            if value.is_empty() {
                return Ok("\"\"".to_owned());
            }
            Ok(value
                .as_bytes()
                .chunks(255)
                .map(quoted)
                .collect::<Vec<_>>()
                .join(" "))
        }
        RecordType::Caa => {
            let mut fields = value.splitn(3, ' ');
            let (Some(flags), Some(tag), Some(content)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(error());
            };
            let flags = number(flags)?;
            if !matches!(flags, 0 | 128)
                || tag.is_empty()
                || tag.len() > 15
                || !tag.bytes().all(|b| b.is_ascii_alphanumeric())
                || content.len() > 255
            {
                return Err(error());
            }
            Ok(format!(
                "{flags} {} {}",
                tag.to_ascii_lowercase(),
                quoted(content.as_bytes())
            ))
        }
    }
}

fn quoted(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::from("\"");
    for &byte in bytes {
        match byte {
            b'"' | b'\\' => {
                result.push('\\');
                result.push(char::from(byte));
            }
            32..=126 => result.push(char::from(byte)),
            _ => {
                let _ = write!(result, "\\{byte:03}");
            }
        }
    }
    result.push('"');
    result
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn check(records: Value) -> Result<Vec<String>, ResponseError> {
        let request = json!({
            "domain": "shop.example",
            "nameservers": ["ns1.example.net.", "ns2.example.net"],
            "records": records,
        });
        Ok(params(request.as_object().unwrap())?.1.unwrap().records)
    }

    fn record(name: &str, kind: &str, value: &str) -> Value {
        json!({"name": name, "type": kind, "ttl": 300, "value": value})
    }

    #[test]
    fn dnssec_rejects_fields_outside_the_requested_action() {
        let mut params = Map::from_iter([("dnssec".into(), json!({"action": "enable"}))]);
        assert!(matches!(
            take_dnssec(&mut params),
            Ok(Some(Dnssec::Enable {}))
        ));

        let mut params =
            Map::from_iter([("dnssec".into(), json!({"action": "disable", "after": 123}))]);
        assert!(matches!(
            take_dnssec(&mut params),
            Ok(Some(Dnssec::Disable { after: 123 }))
        ));

        let id = "a".repeat(64);
        let mut params = Map::from_iter([(
            "dnssec".into(),
            json!({"action": "complete_rollover", "rollover_id": id}),
        )]);
        assert!(matches!(
            take_dnssec(&mut params),
            Ok(Some(Dnssec::CompleteRollover { rollover_id })) if rollover_id == id
        ));

        for request in [
            json!({"action": "enable", "after": 123}),
            json!({"action": "enable", "rollover_id": id}),
            json!({"action": "enable", "extra": true}),
            json!({"action": "disable", "after": 123, "extra": true}),
            json!({"action": "complete_rollover"}),
            json!({"action": "complete_rollover", "rollover_id": "A".repeat(64)}),
        ] {
            let mut params = Map::from_iter([("dnssec".into(), request)]);
            assert!(matches!(
                take_dnssec(&mut params).unwrap_err().code,
                ErrorCode::Validation
            ));
        }
    }

    #[test]
    fn canonicalizes_all_editor_types_and_escapes_txt() {
        let lines = check(json!([
            record("@", "A", "192.0.2.5"),
            record("@", "AAAA", "2001:0db8:0::5"),
            record("www", "CNAME", "@"),
            record("@", "MX", "00010 mail.example.net."),
            record("_sip._TCP", "SRV", "0 5 5060 voice.example.net"),
            record("@", "CAA", "0 issue letsencrypt.org; account=123"),
            record("_proof", "TXT", "a\"; \\ ü"),
        ]))
        .unwrap();
        assert_eq!(
            lines,
            [
                r#"_proof.shop.example. 300 IN TXT "a\"; \\ \195\188""#,
                "_sip._tcp.shop.example. 300 IN SRV 0 5 5060 voice.example.net.",
                "shop.example. 300 IN A 192.0.2.5",
                "shop.example. 300 IN AAAA 2001:db8::5",
                r#"shop.example. 300 IN CAA 0 issue "letsencrypt.org; account=123""#,
                "shop.example. 300 IN MX 10 mail.example.net.",
                "www.shop.example. 300 IN CNAME shop.example.",
            ]
        );
        let long = check(json!([record("key", "TXT", &"a".repeat(256))])).unwrap();
        assert_eq!(
            long[0],
            format!("key.shop.example. 300 IN TXT \"{}\" \"a\"", "a".repeat(255))
        );
    }

    #[test]
    fn rejects_zone_escape_controls_and_invalid_rrsets() {
        let invalid = [
            json!([record("other.example.", "A", "192.0.2.1")]),
            json!([record("@", "TXT", "test\n$INCLUDE /etc/shadow")]),
            json!([record("nested.*", "A", "192.0.2.1")]),
            json!([record(";", "A", "192.0.2.1")]),
            json!([record("@", "A", "999.0.0.0")]),
            json!([record("@", "AAAA", "::1%ifname")]),
            json!([record("@", "NS", "ns.example.net.")]),
            json!([record("@", "MX", "65536 mail.example.net")]),
            json!([
                record("@", "MX", "0 ."),
                record("@", "MX", "10 mail.example.net")
            ]),
            json!([record("srv", "SRV", "1 0 443 host.example.net")]),
            json!([record("@", "CAA", "1 issue ca.example.net")]),
            json!([record("@", "CNAME", "target.example.net.")]),
            json!([record("www", "CNAME", "www.shop.example.")]),
            json!([
                record("www", "CNAME", "target.example.net."),
                record("WWW", "TXT", "conflict"),
            ]),
            json!([
                record("mx", "CNAME", "target.example.net."),
                record("@", "MX", "10 mx.shop.example."),
            ]),
            json!([
                record("@", "A", "192.0.2.1"),
                {"name":"@", "type":"A", "ttl":600, "value":"192.0.2.2"},
            ]),
            json!([record("@", "A", "192.0.2.1"), record("@", "A", "192.0.2.1")]),
            json!([{"name":"@", "type":"A", "ttl":60, "value":"192.0.2.1", "path":"/tmp"}]),
        ];
        for records in invalid {
            assert!(check(records.clone()).is_err(), "{records}");
        }
        let at_limit: Vec<_> = (0..MAX_RECORDS)
            .map(|n| record("@", "TXT", &n.to_string()))
            .collect();
        assert!(check(json!(at_limit)).is_ok());
        assert!(check(json!(vec![record("@", "A", "192.0.2.1"); MAX_RECORDS + 1])).is_err());
    }

    #[test]
    fn limits_txt_response_size_per_owner() {
        let records = |name: &str, count| {
            (0..count)
                .map(|n| record(name, "TXT", &format!("{n:02}{}", "x".repeat(1018))))
                .collect::<Vec<_>>()
        };
        assert!(check(json!(records("@", 50))).is_ok());
        assert!(check(json!(records("@", 60))).is_err());
        let distinct_owners = [records("@", 50), records("other", 50)].concat();
        assert!(check(json!(distinct_owners)).is_ok());
    }
}
