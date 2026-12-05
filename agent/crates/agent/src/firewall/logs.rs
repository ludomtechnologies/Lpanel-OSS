use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    net::IpAddr,
    os::unix::process::ExitStatusExt,
    time::Duration,
};

use lpanel_proto::validate;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::command::{Command, CommandRunner, MAX_CAPTURE_BYTES};

const WINDOW: Duration = Duration::from_secs(5 * 60);
const MAX_TRACKED: usize = 4096;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Source {
    Ssh,
    Nginx,
    Postfix,
    Dovecot,
    Panel,
}

impl Source {
    fn threshold(self) -> usize {
        match self {
            Self::Ssh => 6,
            Self::Postfix | Self::Dovecot => 8,
            Self::Nginx => 12,
            Self::Panel => 5,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Event {
    pub(super) ip: IpAddr,
    pub(super) source: Source,
    pub(super) count: usize,
}

type AttemptKey = (IpAddr, Source);

#[derive(Clone, Default)]
struct Recent {
    times: VecDeque<Instant>,
    sequence: u64,
}

#[derive(Clone, Default)]
pub(super) struct Attempts {
    entries: HashMap<AttemptKey, Recent>,
    seen: BTreeMap<u64, AttemptKey>,
    sequence: u64,
}

impl Attempts {
    pub(super) fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, recent| {
            while recent
                .times
                .front()
                .is_some_and(|time| now.duration_since(*time) >= WINDOW)
            {
                recent.times.pop_front();
            }
            if recent.times.is_empty() {
                self.seen.remove(&recent.sequence);
                return false;
            }
            true
        });
    }

    pub(super) fn record(&mut self, event: Event, now: Instant) -> bool {
        let Event { ip, source, count } = event;
        let key = (ip, source);
        if self.entries.len() == MAX_TRACKED
            && !self.entries.contains_key(&key)
            && let Some((_, oldest)) = self.seen.pop_first()
        {
            self.entries.remove(&oldest);
        }
        self.sequence += 1;
        let recent = self.entries.entry(key).or_default();
        self.seen.remove(&recent.sequence);
        recent
            .times
            .extend(std::iter::repeat_n(now, count.min(source.threshold())));
        if recent.times.len() >= source.threshold() {
            self.entries.remove(&key);
            return true;
        }
        recent.sequence = self.sequence;
        self.seen.insert(self.sequence, key);
        false
    }

    pub(super) fn clear(&mut self, ip: IpAddr) {
        self.entries.retain(|(other, _), recent| {
            if *other == ip {
                self.seen.remove(&recent.sequence);
                return false;
            }
            true
        });
    }
}

#[derive(Clone)]
pub(super) struct Logs {
    started_at: u64,
    cursor: Option<String>,
}

impl Logs {
    pub(super) fn new(started_at: u64) -> Self {
        Self {
            started_at,
            cursor: None,
        }
    }

    pub(super) async fn poll(
        &mut self,
        runner: &dyn CommandRunner,
        now: u64,
    ) -> (Vec<Event>, bool) {
        let start = match &self.cursor {
            // Seek inclusively and skip the exact cursor ourselves. If the old
            // entry was vacuumed, the closest remaining entry still gets read.
            Some(cursor) => format!("--cursor={cursor}"),
            None => format!(
                "--since=@{}",
                self.started_at.max(now.saturating_sub(WINDOW.as_secs()))
            ),
        };
        // Oldest first, including on systemd 252 where --lines=+N still tails.
        // The runner stops journalctl once it has a bounded prefix of stdout.
        let command = Command::new("/usr/bin/journalctl", Duration::from_secs(3))
            .clear_environment()
            .stop_after_stdout_limit()
            .args([
                "--quiet",
                "--no-pager",
                "--system",
                "--boot",
                "--output=json",
                "--lines=all",
                "--output-fields=_SYSTEMD_UNIT,_EXE,SYSLOG_IDENTIFIER,MESSAGE",
                "--unit=ssh.service",
                "--unit=sshd.service",
                "--unit=sshd@*.service",
                "--unit=nginx.service",
                "--unit=postfix.service",
                "--unit=postfix@*.service",
                "--unit=dovecot.service",
                &start,
            ]);
        let output = match runner.run(&command).await {
            Ok(output) => output,
            Err(error) => {
                tracing::warn!(%error, "could not read firewall authentication logs");
                return (Vec::new(), false);
            }
        };
        let full = output.stdout.len() == MAX_CAPTURE_BYTES;
        let reached_limit = full && output.status.signal() == Some(nix::libc::SIGKILL);
        if !(output.status.success() || reached_limit) {
            tracing::warn!(status = %output.status, "could not read firewall authentication logs");
            return (Vec::new(), false);
        }
        let mut events = Vec::new();
        for line in output.stdout.split_inclusive(|&byte| byte == b'\n') {
            if line.last() != Some(&b'\n') {
                break;
            }
            let Ok(position) = serde_json::from_slice::<Position>(line) else {
                tracing::warn!("could not read cursor from firewall authentication log");
                break;
            };
            if self.cursor.as_deref() == Some(&position.cursor) {
                continue;
            }
            self.cursor = Some(position.cursor);
            if position
                .realtime
                .parse::<u64>()
                .is_ok_and(|micros| now.saturating_sub(micros / 1_000_000) < WINDOW.as_secs())
                && let Some(event) = parse(line)
            {
                events.push(event);
            }
        }
        (events, full)
    }
}

#[derive(Deserialize)]
struct Position {
    #[serde(rename = "__CURSOR")]
    cursor: String,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    realtime: String,
}

#[derive(Deserialize)]
struct Entry<'a> {
    #[serde(rename = "_SYSTEMD_UNIT")]
    unit: &'a str,
    #[serde(rename = "_EXE")]
    executable: &'a str,
    #[serde(rename = "SYSLOG_IDENTIFIER")]
    identifier: &'a str,
    // Mail log messages can contain JSON-escaped text in account names.
    #[serde(rename = "MESSAGE")]
    message: String,
}

pub(super) fn parse(line: &[u8]) -> Option<Event> {
    let Entry {
        unit,
        executable,
        identifier,
        message,
    } = serde_json::from_slice(line).ok()?;
    let (address, source, count) = match (unit, executable, identifier) {
        ("nginx.service", "/usr/sbin/nginx", "lpanel_firewall") => {
            let (ip, source) = nginx(&message)?;
            (ip, source, 1)
        }
        (
            "dovecot.service",
            "/usr/sbin/dovecot" | "/usr/lib/dovecot/log" | "/usr/libexec/dovecot/log",
            "dovecot",
        ) => {
            let (ip, count) = dovecot(&message)?;
            (ip, Source::Dovecot, count)
        }
        (unit, executable, "sshd" | "sshd-session" | "sshd-auth")
            if (matches!(unit, "ssh.service" | "sshd.service") || instance(unit, "sshd@"))
                && ssh_executable(executable) =>
        {
            (ssh(&message)?, Source::Ssh, 1)
        }
        (unit, "/usr/lib/postfix/sbin/smtpd" | "/usr/libexec/postfix/smtpd", identifier)
            if (unit == "postfix.service" || instance(unit, "postfix@"))
                && identifier.starts_with("postfix/")
                && identifier.ends_with("/smtpd") =>
        {
            (postfix(&message)?, Source::Postfix, 1)
        }
        _ => return None,
    };
    let ip = validate::firewall_host(address.parse().ok()?).ok()?;
    (!ip.is_loopback()).then_some(Event { ip, source, count })
}

pub(crate) fn ssh_executable(path: &str) -> bool {
    path == "/usr/sbin/sshd"
        || path
            .strip_prefix("/usr/lib/openssh/")
            .or_else(|| path.strip_prefix("/usr/libexec/openssh/"))
            .is_some_and(|name| matches!(name, "sshd-session" | "sshd-auth"))
}

fn instance(unit: &str, prefix: &str) -> bool {
    unit.starts_with(prefix) && unit.ends_with(".service")
}

fn ssh(message: &str) -> Option<&str> {
    message
        .strip_prefix("Failed password for ")
        .or_else(|| message.strip_prefix("Failed keyboard-interactive/pam for "))?;
    let (_, peer) = message.rsplit_once(" from ")?;
    let (ip, rest) = peer.split_once(" port ")?;
    let mut fields = rest.split_ascii_whitespace();
    fields.next()?.parse::<u16>().ok()?;
    (fields.next() == Some("ssh2")).then_some(ip)
}

fn postfix(message: &str) -> Option<&str> {
    let (client, failure) = message.strip_prefix("warning: ")?.split_once("]: SASL ")?;
    let (name, address) = client.rsplit_once('[')?;
    if name
        .chars()
        .any(|ch| !ch.is_ascii_alphanumeric() && !matches!(ch, '-' | '.' | '_'))
        || !failure.contains(" authentication failed:")
    {
        return None;
    }
    Some(address)
}

fn dovecot(message: &str) -> Option<(&str, usize)> {
    let (service, result) = message.split_once(": ")?;
    if !matches!(service, "imap-login" | "pop3-login" | "submission-login") {
        return None;
    }
    let (result, _) = result.split_once(": user=<")?;
    let (_, reason) = result.rsplit_once("(auth failed")?;
    let count = if let Some(attempts) = reason.strip_prefix(", ") {
        let (count, _) = attempts.split_once(" attempt")?;
        count.parse::<usize>().ok()?.max(1)
    } else {
        1
    };
    let (_, peer) = message.rsplit_once("rip=")?;
    let (ip, local) = peer.split_once("lip=")?;
    local.split([',', ' ']).next()?.parse::<IpAddr>().ok()?;
    Some((ip.trim_end_matches([',', ' ']), count))
}

fn nginx(message: &str) -> Option<(&str, Source)> {
    let mut fields = message.strip_prefix("lpanel-auth ")?.split(' ');
    let ip = fields.next()?;
    let peer = fields.next()?;
    // nftables sees only the peer address. A shared proxy is not the offender.
    if ip.parse::<IpAddr>().ok()?.to_canonical() != peer.parse::<IpAddr>().ok()?.to_canonical() {
        return None;
    }
    let source = match fields.next()? {
        "panel" => Source::Panel,
        "nginx" => Source::Nginx,
        _ => return None,
    };
    fields.next().is_none().then_some((ip, source))
}

pub(super) fn matches_network(ip: IpAddr, network: &str) -> bool {
    let Some((address, prefix)) = network.split_once('/') else {
        return network.parse::<IpAddr>() == Ok(ip);
    };
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    match (ip, address.parse::<IpAddr>()) {
        (IpAddr::V4(ip), Ok(IpAddr::V4(net))) if prefix <= 32 => {
            (u32::from(ip) ^ u32::from(net)).leading_zeros() >= prefix
        }
        (IpAddr::V6(ip), Ok(IpAddr::V6(net))) if prefix <= 128 => {
            (u128::from(ip) ^ u128::from(net)).leading_zeros() >= prefix
        }
        _ => false,
    }
}
