use std::{collections::BTreeSet, fmt::Write as _, net::IpAddr};

use lpanel_proto::validate::{
    FirewallPolicy,
    ftp::{FTP_PASSIVE_FIRST, FTP_PASSIVE_LAST, FTP_PORT},
    remote_mysql::Source,
};
use ring::digest::{SHA256, digest};

use super::{Ban, Configuration, State};
use crate::ftp::{CONNECTIONS_PER_SOURCE, SLICE};

pub(super) const TABLE: &str = "lpanel_firewall";
pub(super) const DNS: &str = "dns_listener";
pub(super) const FTPS: &str = "ftps_listener";
pub(super) const MYSQL: &str = "mysql_listener";
pub(super) const MYSQL_INGRESS: &str = "lpanel_remote_mysql";
const FTP_PORTS: &str = "ftp_ports";
const FTPS_ADMITTED: &str = "0x40000000";

pub(super) fn ftp_verdict_marker(open: bool) -> &'static str {
    if open {
        "Lpanel FTPS socket filter"
    } else {
        "Lpanel FTPS closed"
    }
}

// The dedicated top-level slice stays active across service restarts. nft
// resolves the slice to a cgroup ID when it installs the socket expression.
pub(super) fn ftp_rules(batch: &mut String, prefix: &str, open: bool) {
    if open {
        let socket = format!("socket cgroupv2 level 1 \"{SLICE}\"");
        // The final handshake ACK can look up a TCP request socket, which
        // has no usable socket cgroup. Carry the SYN admission decision in
        // conntrack through the handshake and transfer.
        let syn = "ct state new tcp flags & (fin | syn | rst | ack) == syn";
        let admit = format!("ct mark set ct mark | {FTPS_ADMITTED} accept");
        for rule in [
            format!("ct state established ct mark & {FTPS_ADMITTED} != 0 accept"),
            format!("tcp dport {FTP_PASSIVE_FIRST}-{FTP_PASSIVE_LAST} {syn} {socket} {admit}"),
            // The IPv4 loopback probe gets the daemon's own per-IP 421 reply
            // even when every connection from that address is in use.
            format!(
                "iifname \"lo\" ip saddr 127.0.0.1 tcp dport {FTP_PORT} {syn} {socket} {admit}"
            ),
            format!(
                "ip saddr 127.0.0.0/8 tcp dport {FTP_PORT} {syn} {socket} add @ftps4 {{ ip saddr & 255.0.0.0 ct count {CONNECTIONS_PER_SOURCE} }} {admit}"
            ),
            format!(
                "ip saddr != 127.0.0.0/8 tcp dport {FTP_PORT} {syn} {socket} add @ftps4 {{ ip saddr ct count {CONNECTIONS_PER_SOURCE} }} {admit}"
            ),
            format!(
                "tcp dport {FTP_PORT} {syn} {socket} add @ftps6 {{ ip6 saddr & ffff:ffff:ffff:ffff:: ct count {CONNECTIONS_PER_SOURCE} }} {admit}"
            ),
        ] {
            let _ = writeln!(batch, "{prefix}{rule}");
        }
    }
    let _ = writeln!(
        batch,
        "{prefix}drop comment \"{}\"",
        ftp_verdict_marker(open)
    );
}

pub(super) struct Rules {
    pub(super) batch: String,
    pub(super) marker: String,
}

pub(super) fn dns_rule(address: Option<IpAddr>) -> String {
    match address {
        Some(ip) => format!(
            "{} daddr {ip} meta l4proto {{ tcp, udp }} th dport 53 accept",
            family(ip)
        ),
        None => "return".to_owned(),
    }
}

pub(super) fn mysql_rules(sources: &BTreeSet<Source>) -> (Vec<String>, String) {
    // Separate rules allow overlapping CIDRs even on nftables versions
    // that reject overlapping elements in an anonymous interval set.
    let mut entries: Vec<_> = sources
        .iter()
        .copied()
        .map(|source| {
            format!(
                "{} saddr {} accept",
                family(source.address()),
                String::from(source)
            )
        })
        .collect();
    let marker = format!(
        "Lpanel MySQL {}",
        data_encoding::HEXLOWER.encode(digest(&SHA256, entries.join("\n").as_bytes()).as_ref())
    );
    entries.push(format!("drop comment \"{marker}\""));
    (entries, marker)
}

pub(super) fn mysql_ingress(bind: Option<IpAddr>, sources: &BTreeSet<Source>) -> Rules {
    let table = MYSQL_INGRESS;
    let mut batch = format!("add table inet {table}\ndelete table inet {table}\n");
    let (entries, mut marker) = mysql_rules(sources);
    if let Some(ip) = bind {
        let family = family(ip);
        marker = format!("{marker} on {ip}");
        let _ = writeln!(
            batch,
            "table inet {table} {{
  chain input {{
    type filter hook input priority -5; policy accept;
    iifname != \"lo\" {family} daddr {ip} tcp dport 3306 jump {MYSQL} comment \"{marker}\"
  }}
  chain {MYSQL} {{
    {}
  }}
}}",
            entries.join("\n    "),
        );
    }
    Rules { batch, marker }
}

pub(super) fn render(
    state: &State,
    now: u64,
    preview_seconds: Option<u64>,
    ftp: bool,
    dns: Option<IpAddr>,
    mysql: &BTreeSet<Source>,
) -> Rules {
    // Add then delete also works on the first apply, when the table is absent.
    let mut batch =
        format!("add table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n");
    let sets_start = batch.len();
    let _ = writeln!(
        batch,
        "  set {FTP_PORTS} {{\n    type inet_service\n    flags interval\n    elements = {{ {FTP_PORT}, {FTP_PASSIVE_FIRST}-{FTP_PASSIVE_LAST} }}\n  }}"
    );
    for (name, family) in [("ftps4", "ipv4_addr"), ("ftps6", "ipv6_addr")] {
        let _ = writeln!(
            batch,
            "  set {name} {{\n    type {family}\n    flags dynamic\n    size 16384\n  }}"
        );
    }
    let ftp_start = batch.len();
    if let (Some(pending), Some(seconds)) = (&state.pending, preview_seconds) {
        let _ = writeln!(
            batch,
            "  set preview_lease {{\n    typeof meta nfproto\n    flags timeout\n    elements = {{ ipv4 timeout {seconds}s, ipv6 timeout {seconds}s }}\n  }}"
        );
        policy(&mut batch, "preview", &pending.config);
    }
    policy(&mut batch, "confirmed", &state.config);
    // Each policy still sees inbound packets after a preview lease ends.
    batch.push_str("  chain input {\n    type filter hook input priority filter; policy accept;\n");
    let comment_start = batch.len();
    if state.pending.is_some() && preview_seconds.is_some() {
        batch.push_str("    meta nfproto @preview_lease jump preview\n");
    }
    batch.push_str("    jump confirmed\n");
    let mut fingerprint = batch.clone();
    for ban in state.bans.iter().filter(|ban| ban.expires_at > now) {
        let _ = writeln!(fingerprint, "{} {}", ban.ip, ban.expires_at);
    }
    let marker = format!(
        "lpanel firewall {}",
        data_encoding::HEXLOWER.encode(digest(&SHA256, fingerprint.as_bytes()).as_ref())
    );
    batch.insert_str(comment_start, &format!("    comment \"{marker}\";\n"));
    let mut ftp_chain = format!("  chain {FTPS} {{\n");
    ftp_rules(&mut ftp_chain, "    ", ftp);
    ftp_chain.push_str("  }\n");
    let _ = writeln!(ftp_chain, "  chain {DNS} {{\n    {}\n  }}", dns_rule(dns));
    let _ = writeln!(
        ftp_chain,
        "  chain {MYSQL} {{\n    {}\n  }}",
        mysql_rules(mysql).0.join("\n    ")
    );
    batch.insert_str(ftp_start, &ftp_chain);
    batch.push_str("  }\n}\n");
    let mut sets = String::new();
    ban_sets(&mut sets, &state.bans, now);
    batch.insert_str(sets_start, &sets);
    Rules { batch, marker }
}

fn family(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "ip" } else { "ip6" }
}

fn ban_sets(batch: &mut String, bans: &[Ban], now: u64) {
    for (suffix, address_type, ipv4) in [("4", "ipv4_addr", true), ("6", "ipv6_addr", false)] {
        let _ = writeln!(
            batch,
            "  set bans{suffix} {{\n    type {address_type}\n    flags timeout"
        );
        let elements = bans
            .iter()
            .filter(|ban| ban.ip.is_ipv4() == ipv4 && ban.expires_at > now)
            .map(|ban| format!("{} timeout {}s", ban.ip, ban.expires_at - now))
            .collect::<Vec<_>>();
        if !elements.is_empty() {
            let _ = writeln!(batch, "    elements = {{ {} }}", elements.join(", "));
        }
        batch.push_str("  }\n");
    }
}

fn policy(batch: &mut String, name: &str, config: &Configuration) {
    let FirewallPolicy {
        enabled,
        default_drop,
        tcp_ports,
        allow,
        deny,
        brute_force,
    } = &config.policy;
    for (list_name, networks) in [
        ("allow", allow),
        ("deny", deny),
        ("proxies", &config.proxy_networks),
    ] {
        for (suffix, address_type, ipv4) in [("4", "ipv4_addr", true), ("6", "ipv6_addr", false)] {
            let _ = writeln!(
                batch,
                "  set {name}_{list_name}{suffix} {{\n    type {address_type}\n    flags interval\n    auto-merge"
            );
            let elements = networks
                .iter()
                .filter(|address| address.contains(':') != ipv4)
                .cloned()
                .collect::<Vec<_>>();
            if !elements.is_empty() {
                let _ = writeln!(batch, "    elements = {{ {} }}", elements.join(", "));
            }
            batch.push_str("  }\n");
        }
    }
    let _ = writeln!(batch, "  chain {name} {{");
    if *enabled {
        let _ = writeln!(
            batch,
            "    ip saddr @{name}_deny4 drop\n    ip6 saddr @{name}_deny6 drop"
        );
    }
    // Only replies to locally initiated connections bypass inbound port rules.
    batch.push_str("    ct direction reply ct state established,related accept\n");
    if *enabled && *brute_force {
        let _ = writeln!(
            batch,
            "    tcp dport @{FTP_PORTS} ip saddr @bans4 drop\n    tcp dport @{FTP_PORTS} ip6 saddr @bans6 drop"
        );
    }
    let _ = writeln!(batch, "    tcp dport @{FTP_PORTS} jump {FTPS}");
    if *enabled {
        batch.push_str("    iifname \"lo\" accept\n    meta l4proto { icmp, ipv6-icmp } accept\n    udp sport 67 udp dport 68 accept\n    udp sport 547 udp dport 546 accept\n");
        // A general allowlist or an open default policy must never widen the
        // database allowlist. Keep the same gate during a policy preview.
        if *brute_force {
            batch.push_str("    tcp dport 3306 ip saddr @bans4 drop\n    tcp dport 3306 ip6 saddr @bans6 drop\n");
        }
        let _ = writeln!(batch, "    tcp dport 3306 jump {MYSQL}");
        if let Some(access) = config.access {
            let mut peers = vec![access.client_ip];
            if !config.uses_cloudflare() && access.ingress_ip != access.client_ip {
                peers.push(access.ingress_ip);
            }
            for ip in peers {
                let _ = writeln!(
                    batch,
                    "    {} saddr {ip} tcp dport {{ 80, 443 }} accept",
                    family(ip)
                );
            }
        }
        let web_ports = [80, 443]
            .into_iter()
            .filter(|port| tcp_ports.contains(port))
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        if !config.proxy_networks.is_empty() && !web_ports.is_empty() {
            let _ = writeln!(
                batch,
                "    ip saddr @{name}_proxies4 tcp dport {{ {web_ports} }} accept\n    ip6 saddr @{name}_proxies6 tcp dport {{ {web_ports} }} accept"
            );
        }
        let _ = writeln!(
            batch,
            "    ip saddr @{name}_allow4 accept\n    ip6 saddr @{name}_allow6 accept"
        );
        if *brute_force {
            batch.push_str("    ip saddr @bans4 drop\n    ip6 saddr @bans6 drop\n");
        }
        let _ = writeln!(batch, "    jump {DNS}");
        if !tcp_ports.is_empty() {
            let ports = tcp_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(batch, "    tcp dport {{ {ports} }} accept");
        }
    }
    let verdict = if *enabled && *default_drop {
        "drop"
    } else {
        "accept"
    };
    let _ = writeln!(batch, "    {verdict}\n  }}");
}
