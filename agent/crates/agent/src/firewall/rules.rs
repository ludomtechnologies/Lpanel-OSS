use std::{fmt::Write as _, net::IpAddr};

use lpanel_proto::validate::FirewallPolicy;
use ring::digest::{SHA256, digest};

use super::{Ban, Configuration, State};

pub(super) const TABLE: &str = "lpanel_firewall";

pub(super) struct Rules {
    pub(super) batch: String,
    pub(super) marker: String,
}

pub(super) fn render(state: &State, now: u64, preview_seconds: Option<u64>) -> Rules {
    // Add then delete also works on the first apply, when the table is absent.
    let mut batch =
        format!("add table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n");
    let sets_start = batch.len();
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
    let mut sets = String::new();
    ban_sets(&mut sets, &state.bans, now);
    batch.insert_str(sets_start, &sets);
    batch.push_str("  }\n}\n");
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
        // Only replies to locally initiated connections bypass inbound port rules.
        batch.push_str("    iifname \"lo\" accept\n    ct direction reply ct state established,related accept\n    meta l4proto { icmp, ipv6-icmp } accept\n    udp sport 67 udp dport 68 accept\n    udp sport 547 udp dport 546 accept\n");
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
