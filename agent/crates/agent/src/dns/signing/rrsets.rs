use data_encoding::HEXLOWER_PERMISSIVE;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

use super::{ALGORITHM, MAX_TTL, PublicKey, wire_owner};

const NS: u16 = 2;
const CNAME: u16 = 5;
const SOA: u16 = 6;
const RRSIG: u16 = 46;
const NSEC: u16 = 47;
const DNSKEY: u16 = 48;
const ABSENT_TYPE: u16 = 65534;

#[derive(Clone, Copy)]
pub(super) enum Probe {
    Dnskey,
    Soa,
    Denial,
}

impl Probe {
    pub(super) fn query(self) -> &'static str {
        match self {
            Self::Dnskey => "DNSKEY",
            Self::Soa => "SOA",
            Self::Denial => "TYPE65534",
        }
    }
}

struct Record {
    kind: u16,
    ttl: u32,
    rdata: Vec<u8>,
}

pub(super) fn verify(
    response: &str,
    domain: &str,
    keys: &[PublicKey],
    probe: Probe,
    serial: u32,
    current_time: Option<u32>,
) -> Option<u32> {
    if !super::super::authoritative_noerror(response)
        || response.lines().any(|line| {
            line.strip_prefix(";; flags: ")
                .and_then(|flags| flags.split(';').next())
                .is_some_and(|flags| flags.split_ascii_whitespace().any(|flag| flag == "tc"))
        })
    {
        return None;
    }
    let fqdn = format!("{domain}.");
    let owner = wire_owner(domain);

    let (mut answer, mut authority) = (Vec::new(), Vec::new());
    let mut records = &mut answer;
    for line in response
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        match line {
            ";; ANSWER SECTION:" => records = &mut answer,
            ";; AUTHORITY SECTION:" => records = &mut authority,
            comment if comment.starts_with(';') => {}
            line => records.push(parse_record(line, &fqdn)?),
        }
    }

    let Some((ksk, zsks)) = keys.split_first() else {
        return (answer.is_empty()
            && authority
                .iter()
                .all(|record| matches!(record.kind, SOA | NS))
            && soa_matches(&authority, serial))
        .then_some(u32::MAX);
    };
    match probe {
        Probe::Dnskey => {
            let mut served: Vec<_> = rdata(&answer, DNSKEY).collect();
            served.sort_unstable();
            let mut expected: Vec<_> = keys.iter().map(|key| key.wire.as_slice()).collect();
            expected.sort_unstable();
            if served != expected
                || !answer
                    .iter()
                    .all(|record| matches!(record.kind, DNSKEY | RRSIG))
            {
                return None;
            }
            verify_rrset(
                &answer,
                &owner,
                DNSKEY,
                std::slice::from_ref(ksk),
                current_time,
            )
        }
        Probe::Soa => {
            if !soa_matches(&answer, serial)
                || !answer
                    .iter()
                    .all(|record| matches!(record.kind, SOA | RRSIG))
            {
                return None;
            }
            verify_rrset(&answer, &owner, SOA, zsks, current_time)
        }
        Probe::Denial => {
            if !answer.is_empty()
                || !authority
                    .iter()
                    .all(|record| matches!(record.kind, SOA | NSEC | RRSIG))
                || !soa_matches(&authority, serial)
            {
                return None;
            }
            let [proof] = rdata(&authority, NSEC).collect::<Vec<_>>()[..] else {
                return None;
            };
            verify_denial(proof)?;
            let soa = verify_rrset(&authority, &owner, SOA, zsks, current_time)?;
            let nsec = verify_rrset(&authority, &owner, NSEC, zsks, current_time)?;
            Some(soa.min(nsec))
        }
    }
}

fn parse_record(line: &str, fqdn: &str) -> Option<Record> {
    let mut fields = line.split_ascii_whitespace();
    if !fields.next()?.eq_ignore_ascii_case(fqdn) {
        return None;
    }
    let ttl = fields.next()?.parse().ok().filter(|ttl| *ttl <= MAX_TTL)?;
    if fields.next()? != "CLASS1" {
        return None;
    }
    let kind = fields.next()?.strip_prefix("TYPE")?.parse().ok()?;
    if fields.next()? != r"\#" {
        return None;
    }
    let length = usize::from(fields.next()?.parse::<u16>().ok()?);
    let hex: String = fields.collect();
    let mut rdata = HEXLOWER_PERMISSIVE.decode(hex.as_bytes()).ok()?;
    if rdata.len() != length {
        return None;
    }
    if kind == SOA {
        // Canonicalize just the two uncompressed names in the SOA.
        let mut rest = rdata.as_slice();
        wire_name(&mut rest)?;
        wire_name(&mut rest)?;
        if rest.len() != 20 {
            return None;
        }
        let names_len = rdata.len() - rest.len();
        rdata[..names_len].make_ascii_lowercase();
    }
    Some(Record { kind, ttl, rdata })
}

fn wire_name<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let original = *rest;
    loop {
        let (&len, tail) = rest.split_first()?;
        if len > 63 {
            return None;
        }
        *rest = tail.get(usize::from(len)..)?;
        if len == 0 {
            let size = original.len() - rest.len();
            return (size <= 255).then_some(&original[..size]);
        }
    }
}

fn rdata(records: &[Record], kind: u16) -> impl Iterator<Item = &[u8]> {
    records
        .iter()
        .filter(move |record| record.kind == kind)
        .map(|record| record.rdata.as_slice())
}

fn soa_matches(records: &[Record], serial: u32) -> bool {
    let mut soa = rdata(records, SOA);
    soa.next()
        .and_then(|data| data.get(data.len().checked_sub(20)?..)?.first_chunk::<4>())
        .is_some_and(|bytes| u32::from_be_bytes(*bytes) == serial)
        && soa.next().is_none()
}

fn verify_denial(mut data: &[u8]) -> Option<()> {
    // The NSEC next name retains its wire case per RFC 6840 section 5.1.
    wire_name(&mut data)?;
    let mut last_window = None;
    let mut apex = false;
    while !data.is_empty() {
        let (&[window, length], rest) = data.split_first_chunk::<2>()?;
        if !(1..=32).contains(&length) || last_window.is_some_and(|last| window <= last) {
            return None;
        }
        let (bitmap, rest) = rest.split_at_checked(usize::from(length))?;
        if bitmap.last() == Some(&0) {
            return None;
        }
        let has = |kind: u16| {
            let bit = usize::from(kind % 256);
            bitmap
                .get(bit / 8)
                .is_some_and(|byte| byte & (0x80 >> (bit % 8)) != 0)
        };
        if window == 0 {
            apex = has(SOA) && has(DNSKEY) && !has(CNAME);
        }
        if u16::from(window) == ABSENT_TYPE / 256 && has(ABSENT_TYPE) {
            return None;
        }
        last_window = Some(window);
        data = rest;
    }
    apex.then_some(())
}

fn verify_rrset(
    records: &[Record],
    owner: &[u8],
    kind: u16,
    keys: &[PublicKey],
    current_time: Option<u32>,
) -> Option<u32> {
    let covered = kind.to_be_bytes();
    let mut rrset: Vec<_> = records
        .iter()
        .filter(|record| record.kind == kind)
        .collect();
    rrset.sort_unstable_by(|a, b| a.rdata.cmp(&b.rdata));
    if rrset.is_empty() || rrset.windows(2).any(|pair| pair[0].rdata == pair[1].rdata) {
        return None;
    }
    let signatures: Vec<_> = records
        .iter()
        .filter(|record| record.kind == RRSIG && record.rdata.starts_with(&covered))
        .collect();
    if signatures.len() != keys.len() {
        return None;
    }
    // Only the apex is queried, so a valid signature cannot use a wildcard.
    let mut labels = owner;
    let mut label_count = 0;
    while let [length @ 1..=63, rest @ ..] = labels {
        labels = rest.get(usize::from(*length)..)?;
        label_count += 1;
    }
    let mut earliest = u32::MAX;
    for key in keys {
        let tag = key.tag.to_be_bytes();
        let signature = signatures
            .iter()
            .find(|sig| sig.rdata.get(16..18) == Some(&tag))?;
        let (header, mut rest) = signature.rdata.split_first_chunk::<18>()?;
        let signer = wire_name(&mut rest)?;
        let ttl = u32::from_be_bytes(header[4..8].try_into().ok()?);
        let expires = u32::from_be_bytes(header[8..12].try_into().ok()?);
        earliest = earliest.min(expires);
        let starts = u32::from_be_bytes(header[12..16].try_into().ok()?);
        // DNSSEC timestamps use RFC 1982 serial arithmetic, including wraparound.
        let duration = expires.wrapping_sub(starts);
        if header[2] != ALGORITHM
            || header[3] != label_count
            || !signer.eq_ignore_ascii_case(owner)
            || ttl > MAX_TTL
            || signature.ttl > ttl
            || rrset.iter().any(|record| record.ttl > ttl)
            || duration >= (1 << 31)
            || current_time.is_some_and(|now| now.wrapping_sub(starts) > duration)
        {
            return None;
        }
        // RFC 4034 section 3.1.8.1 signs the RRSIG header and the sorted,
        // canonical RRset with the original TTL on each record.
        let mut signed = Vec::from(header.as_slice());
        signed.extend_from_slice(owner);
        for record in &rrset {
            signed.extend_from_slice(owner);
            signed.extend_from_slice(&covered);
            signed.extend_from_slice(&[0, 1]); // IN
            signed.extend_from_slice(&ttl.to_be_bytes());
            signed.extend_from_slice(&u16::try_from(record.rdata.len()).ok()?.to_be_bytes());
            signed.extend_from_slice(&record.rdata);
        }
        let mut point = [4; 65]; // SEC1 uncompressed point
        point[1..].copy_from_slice(&key.wire[4..]);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(&signed, rest)
            .ok()?;
    }
    Some(earliest)
}
