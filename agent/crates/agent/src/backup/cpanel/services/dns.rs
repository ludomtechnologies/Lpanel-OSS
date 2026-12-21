use std::collections::BTreeSet;

use lpanel_proto::validate;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Serialize)]
pub(super) struct Zone {
    pub(super) domain: String,
    pub(super) records: Vec<Value>,
    pub(super) manual_review: bool,
}

pub(super) fn parse(domain: &str, text: &str, skipped: &mut BTreeSet<String>) -> Zone {
    let mut records = Vec::new();
    let mut manual_review = false;
    let apex = format!("{domain}.");
    let mut ttl = None;
    let mut owner = None;
    let mut origin = Some(apex.clone());
    let mut pending = None::<(usize, bool, Vec<String>)>;
    for (index, line) in text.lines().enumerate() {
        if index >= 2048 || records.len() >= validate::dns::MAX_RECORDS {
            skipped.insert(format!(
                "{domain}: remaining DNS records exceed the zone import limit"
            ));
            manual_review = true;
            break;
        }
        let mut number = index + 1;
        let mut inherits_owner = line.starts_with(char::is_whitespace);
        let reason = if let Some((mut words, parens)) = tokens(line) {
            match (pending.take(), parens) {
                (None, 1) => {
                    pending = Some((number, inherits_owner, words));
                    continue;
                }
                (Some((start, inherits, mut content)), -1) => {
                    number = start;
                    inherits_owner = inherits;
                    content.append(&mut words);
                    words = content;
                }
                (Some((start, inherits, mut content)), 0) => {
                    content.append(&mut words);
                    pending = Some((start, inherits, content));
                    continue;
                }
                (None, 0) => (),
                _ => {
                    skip(skipped, domain, number, "invalid record grouping");
                    manual_review = true;
                    owner = None;
                    continue;
                }
            }
            if words.is_empty() {
                continue;
            }
            match words[0].to_ascii_uppercase().as_str() {
                "$ORIGIN" => {
                    origin = words.get(1).and_then(|name| {
                        let name = name.strip_suffix('.')?.to_ascii_lowercase();
                        if name == domain || name.ends_with(&format!(".{domain}")) {
                            Some(format!("{name}."))
                        } else {
                            None
                        }
                    });
                    owner = None;
                    if words.len() == 2 && origin.is_some() {
                        continue;
                    }
                    origin = None;
                    "unsupported origin"
                }
                "$TTL" => {
                    ttl = words.get(1).and_then(|value| seconds(value));
                    if words.len() == 2 && ttl.is_some() {
                        continue;
                    }
                    ttl = None;
                    "unsupported default TTL"
                }
                directive if directive.starts_with('$') => "unsupported zone directive",
                _ => {
                    let mut fields = words.as_slice();
                    if !inherits_owner {
                        owner = origin.as_deref().map(|origin| absolute(&fields[0], origin));
                        fields = &fields[1..];
                    }
                    let kind = fields
                        .iter()
                        .find(|field| !field.eq_ignore_ascii_case("IN") && seconds(field).is_none())
                        .map(|kind| kind.to_ascii_uppercase());
                    if matches!(kind.as_deref(), Some("SOA" | "NS"))
                        && owner.as_deref() == Some(apex.as_str())
                    {
                        skip(
                            skipped,
                            domain,
                            number,
                            "apex SOA and NS are managed by Lpanel",
                        );
                        continue;
                    } else if matches!(kind.as_deref(), Some("NS" | "TYPE2")) {
                        "possible child-zone delegation requires manual publication"
                    } else if let Some(record) = origin
                        .as_deref()
                        .and_then(|origin| record(domain, origin, owner.as_deref()?, ttl, fields))
                    {
                        let mut candidate = records.clone();
                        candidate.push(record);
                        let params = json!({
                            "domain": domain, "nameservers": ["ns.invalid"],
                            "records": candidate,
                        });
                        if params
                            .as_object()
                            .is_some_and(|params| validate::dns::params(params).is_ok())
                        {
                            records = candidate;
                            continue;
                        }
                        "record conflicts, invalid value or zone limit"
                    } else {
                        "unsupported DNS record"
                    }
                }
            }
        } else {
            if pending.take().is_some() || !inherits_owner {
                owner = None;
            }
            "unsupported zone syntax"
        };
        skip(skipped, domain, number, reason);
        manual_review = true;
    }
    if let Some((line, _, _)) = pending {
        skip(skipped, domain, line, "unfinished record grouping");
        manual_review = true;
    }
    Zone {
        domain: domain.into(),
        records,
        manual_review,
    }
}

fn skip(skipped: &mut BTreeSet<String>, domain: &str, line: usize, reason: &str) {
    if skipped.len() < 250 {
        skipped.insert(format!("{domain}: DNS line {line}: {reason}"));
    } else {
        skipped.insert("Additional unsupported DNS records".into());
    }
}

fn absolute(name: &str, origin: &str) -> String {
    match name {
        "@" => origin.to_owned(),
        name if name.ends_with('.') => name.to_ascii_lowercase(),
        _ => format!("{}.{origin}", name.to_ascii_lowercase()),
    }
}

fn seconds(value: &str) -> Option<u32> {
    let (number, multiplier) = match value.as_bytes().last()?.to_ascii_lowercase() {
        b's' => (&value[..value.len() - 1], 1),
        b'm' => (&value[..value.len() - 1], 60),
        b'h' => (&value[..value.len() - 1], 3600),
        b'd' => (&value[..value.len() - 1], 86400),
        _ => (value, 1),
    };
    number.parse::<u32>().ok()?.checked_mul(multiplier)
}

fn record(
    domain: &str,
    origin: &str,
    owner: &str,
    default_ttl: Option<u32>,
    mut fields: &[String],
) -> Option<Value> {
    let zone = format!("{domain}.");
    let name = if owner == zone {
        "@"
    } else {
        owner.strip_suffix(&format!(".{zone}"))?
    };
    let mut ttl = None;
    let mut class = false;
    while let Some((first, rest)) = fields.split_first() {
        if !class && first.eq_ignore_ascii_case("IN") {
            class = true;
        } else if ttl.is_none()
            && let Some(value) = seconds(first)
        {
            ttl = Some(value);
        } else {
            break;
        }
        fields = rest;
    }
    let (kind, data) = fields.split_first()?;
    let kind = kind.to_ascii_uppercase();
    let value = match (kind.as_str(), data) {
        ("A" | "AAAA", [ip]) => ip.clone(),
        ("CNAME", [name]) => absolute(name, origin),
        ("MX", [priority, name]) => format!("{priority} {}", absolute(name, origin)),
        ("SRV", [priority, weight, port, name]) => {
            format!("{priority} {weight} {port} {}", absolute(name, origin))
        }
        ("CAA", [flags, tag, value]) => format!("{flags} {tag} {value}"),
        ("TXT", data) if !data.is_empty() => data.concat(),
        _ => return None,
    };
    Some(json!({"name": name, "type": kind, "ttl": ttl.or(default_ttl)?, "value": value}))
}

// BIND master-file tokens with quoted text and escapes. The caller assembles
// parenthesized records and handles the supported directives.
fn tokens(line: &str) -> Option<(Vec<String>, i8)> {
    let mut words = Vec::new();
    let mut word = Vec::new();
    let mut started = false;
    let mut quoted = false;
    let mut parens = 0_i8;
    let mut bytes = line.bytes().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b';' if !quoted => break,
            b'(' | b')' if !quoted => {
                parens = parens.checked_add(if byte == b'(' { 1 } else { -1 })?;
                if started {
                    words.push(String::from_utf8(std::mem::take(&mut word)).ok()?);
                    started = false;
                }
            }
            b' ' | b'\t' if !quoted => {
                if started {
                    words.push(String::from_utf8(std::mem::take(&mut word)).ok()?);
                    started = false;
                }
            }
            b'"' => {
                quoted = !quoted;
                started = true;
            }
            b'\\' => {
                let next = bytes.next()?;
                if next.is_ascii_digit() {
                    let tens = bytes.next()?.checked_sub(b'0').filter(|n| *n < 10)?;
                    let ones = bytes.next()?.checked_sub(b'0').filter(|n| *n < 10)?;
                    word.push(
                        u8::try_from(
                            u16::from(next - b'0') * 100 + u16::from(tens) * 10 + u16::from(ones),
                        )
                        .ok()?,
                    );
                } else {
                    word.push(next);
                }
                started = true;
            }
            byte => {
                word.push(byte);
                started = true;
            }
        }
    }
    if quoted {
        return None;
    }
    if started {
        words.push(String::from_utf8(word).ok()?);
    }
    Some((words, parens))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_child_delegations_with_absolute_relative_and_inherited_owners() {
        let apex = "$TTL 300\n@ IN NS ns.example.net.\n@ IN A 192.0.2.1\n";
        let mut skipped = BTreeSet::new();
        assert!(!parse("example.net", apex, &mut skipped).manual_review);
        for record in [
            "child IN NS ns.child.example.net.",
            "CHILD.EXAMPLE.NET. IN NS ns.child.example.net.",
            "child IN A 192.0.2.2\n  IN NS ns.child.example.net.",
            "$ORIGIN child.example.net.\n@ IN NS ns.child.example.net.",
            "child IN TYPE2 \\# 1 00",
        ] {
            let mut skipped = BTreeSet::new();
            let zone = parse("example.net", &format!("{apex}{record}"), &mut skipped);
            assert!(zone.manual_review, "{record}");
            assert!(!zone.records.is_empty());
            assert!(
                skipped
                    .iter()
                    .any(|item| item.contains("child-zone delegation"))
            );
        }
        assert!(
            parse(
                "example.net",
                &format!("{apex}$INCLUDE child.db"),
                &mut skipped
            )
            .manual_review
        );
    }
}
