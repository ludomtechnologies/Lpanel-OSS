use std::{
    net::IpAddr,
    os::unix::process::ExitStatusExt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::{
    command::{Command, MAX_CAPTURE_BYTES},
    operations::{Operations, timed_out},
};

const RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const EVENT_LIMIT: usize = 128;

#[derive(Deserialize)]
struct Position {
    #[serde(rename = "__CURSOR")]
    cursor: String,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    timestamp: String,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "_SYSTEMD_UNIT")]
    unit: String,
    #[serde(rename = "_EXE")]
    executable: Option<String>,
    #[serde(rename = "_COMM")]
    comm: Option<String>,
    #[serde(rename = "SYSLOG_IDENTIFIER")]
    identifier: String,
    #[serde(rename = "MESSAGE")]
    message: String,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    Ssh,
    Ftp,
    Mail,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct Event {
    cursor: String,
    timestamp_us: u64,
    source: Source,
    principal: Option<String>,
    ip: Option<IpAddr>,
    success: bool,
    attributable: bool,
}

pub(crate) async fn read(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let cursor = validate::login_event_params(params)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| journal_error())?;
    read_until(ops, cursor, deadline, now).await
}

async fn read_until(
    ops: &Operations,
    cursor: Option<&str>,
    deadline: Instant,
    until: Duration,
) -> Result<Value, ResponseError> {
    let until_us = u64::try_from(until.as_micros()).map_err(|_| journal_error())?;
    let oldest_us = until_us.saturating_sub(RETENTION.as_secs() * 1_000_000);
    let end = format!("--until=@{}.{:06}", until.as_secs(), until.subsec_micros());
    let start = match cursor {
        // Seek inclusively so rotation can leave us at the next available entry.
        Some(cursor) => format!("--cursor={cursor}"),
        None => format!("--since=@{}", oldest_us / 1_000_000),
    };
    let budget = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(3));
    if budget.is_zero() {
        return Err(timed_out());
    }
    // Pure-FTPd can log after changing UID, so include local per-user journals.
    let command = Command::new("/usr/bin/journalctl", budget)
        .clear_environment()
        .stop_after_stdout_limit()
        .args([
            "--quiet",
            "--no-pager",
            "--output=json",
            "--lines=all",
            "--output-fields=_SYSTEMD_UNIT,_EXE,_COMM,SYSLOG_IDENTIFIER,MESSAGE",
            "--unit=ssh.service",
            "--unit=ssh@*.service",
            "--unit=sshd.service",
            "--unit=sshd@*.service",
            "--unit=dovecot.service",
            "--unit=pure-ftpd.service",
            "--unit=pure-ftpd-*.service",
            &end,
            &start,
        ]);
    let output = ops.runner.run(&command).await.map_err(|error| {
        tracing::warn!(%error, "could not read login journal");
        journal_error()
    })?;
    let full = output.stdout.len() == MAX_CAPTURE_BYTES;
    if !(output.status.success() || full && output.status.signal() == Some(nix::libc::SIGKILL)) {
        tracing::warn!(status = %output.status, "could not read login journal");
        return Err(journal_error());
    }
    let mut next = None;
    let mut events = Vec::new();
    let mut partial = full;
    for line in output.stdout.split_inclusive(|&byte| byte == b'\n') {
        if line.last() != Some(&b'\n') {
            break;
        }
        let Ok(position) = serde_json::from_slice::<Position>(line) else {
            continue;
        };
        if !validate::journal_cursor(&position.cursor) || cursor == Some(position.cursor.as_str()) {
            continue;
        }
        let Ok(timestamp_us) = position.timestamp.parse::<u64>() else {
            break;
        };
        if timestamp_us > until_us {
            partial = false;
            break;
        }
        if timestamp_us >= oldest_us
            && let Some(login) = parse(line)
        {
            events.push(Event {
                cursor: position.cursor.clone(),
                timestamp_us,
                source: login.source,
                principal: login.principal,
                ip: login.ip,
                success: login.success,
                attributable: login.attributable,
            });
        }
        next = Some(position.cursor);
        if events.len() == EVENT_LIMIT {
            partial = true;
            break;
        }
    }
    let advanced = next.as_deref().is_some_and(|next| Some(next) != cursor);
    Ok(json!({
        "events": events,
        "cursor": next.as_deref().or(cursor),
        "more": partial && advanced,
        "until_us": until_us,
    }))
}

fn journal_error() -> ResponseError {
    ResponseError::new(ErrorCode::CommandFailed, "login journal is unavailable")
}

#[derive(Debug, PartialEq)]
struct Login<'a> {
    principal: Option<&'a str>,
    ip: Option<IpAddr>,
    success: bool,
    attributable: bool,
}

#[derive(Debug, PartialEq)]
struct JournalLogin {
    source: Source,
    principal: Option<String>,
    ip: Option<IpAddr>,
    success: bool,
    attributable: bool,
}

fn parse(line: &[u8]) -> Option<JournalLogin> {
    let entry: Entry = serde_json::from_slice(line).ok()?;
    let unit = entry.unit.as_str();
    let executable = entry.executable.as_deref();
    let (source, login) = match entry.identifier.as_str() {
        "sshd" | "sshd-session" | "sshd-auth"
            if (matches!(unit, "ssh.service" | "sshd.service")
                || unit.ends_with(".service")
                    && (unit.starts_with("ssh@") || unit.starts_with("sshd@")))
                && executable.is_some_and(crate::firewall::ssh_executable) =>
        {
            (Source::Ssh, ssh(&entry.message)?)
        }
        "dovecot"
            if unit == "dovecot.service"
                && matches!(
                    executable,
                    Some("/usr/sbin/dovecot" | "/usr/lib/dovecot/log" | "/usr/libexec/dovecot/log")
                ) =>
        {
            (Source::Mail, mail(&entry.message)?)
        }
        "pure-ftpd"
            if unit == "pure-ftpd.service"
                || unit.starts_with("pure-ftpd-") && unit.ends_with(".service") =>
        {
            // A chrooted daemon may only have its trusted process name in the journal.
            if !matches!(
                executable,
                Some(
                    "/usr/sbin/pure-ftpd"
                        | "/usr/sbin/pure-ftpd-mysql"
                        | "/usr/sbin/pure-ftpd-ldap"
                        | "/usr/sbin/pure-ftpd-postgresql"
                )
            ) && !(executable.is_none() && entry.comm.as_deref() == Some("pure-ftpd"))
            {
                return None;
            }
            (Source::Ftp, ftp(&entry.message)?)
        }
        _ => return None,
    };
    let principal = login.principal;
    if principal.is_some_and(|principal| {
        principal.is_empty()
            || principal.len() > 320
            || !principal.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'@' | b'_' | b'-' | b'.' | b'+')
            })
    }) {
        return None;
    }
    Some(JournalLogin {
        source,
        principal: principal.map(str::to_owned),
        ip: login.ip,
        success: login.success,
        attributable: login.attributable,
    })
}

fn ssh(message: &str) -> Option<Login<'_>> {
    let (result, details) = message.split_once(' ')?;
    let success = match result {
        "Accepted" => true,
        "Failed" => false,
        _ => return None,
    };
    let (method, identity) = details.split_once(" for ")?;
    if !matches!(
        method,
        "password" | "publickey" | "keyboard-interactive/pam" | "hostbased" | "gssapi-with-mic"
    ) {
        return None;
    }
    let (principal, peer) = identity.rsplit_once(" from ")?;
    let (address, details) = peer.split_once(" port ")?;
    let mut fields = details.split_ascii_whitespace();
    fields.next()?.parse::<u16>().ok()?;
    if !matches!(fields.next()?, "ssh2" | "ssh2:") {
        return None;
    }
    let invalid = principal.strip_prefix("invalid user ");
    Some(Login {
        principal: Some(invalid.unwrap_or(principal)),
        ip: Some(address.parse().ok()?),
        success,
        attributable: invalid.is_none(),
    })
}

fn mail(message: &str) -> Option<Login<'_>> {
    let (service, details) = message.split_once(": ")?;
    if !matches!(service, "imap-login" | "pop3-login" | "submission-login") {
        return None;
    }
    let details = details.strip_prefix("Info: ").unwrap_or(details);
    let (result, fields) = details.match_indices(": ").find_map(|(index, separator)| {
        let fields = &details[index + separator.len()..];
        ["user=", "method=", "rip="]
            .iter()
            .any(|prefix| fields.starts_with(prefix))
            .then_some((&details[..index], fields))
    })?;
    let success = result == "Login";
    if !success && !mail_failure(result) {
        return None;
    }
    let (principal, fields) = if let Some(user) = fields.strip_prefix("user=<") {
        let (user, rest) = user.split_once(">, ")?;
        ((!user.is_empty()).then_some(user), rest)
    } else {
        (None, fields)
    };
    let fields = if let Some(method) = fields.strip_prefix("method=") {
        let (method, rest) = method.split_once(", ")?;
        if method.is_empty()
            || !method
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
        rest
    } else {
        fields
    };
    let addresses = fields.strip_prefix("rip=")?;
    let (address, local) = addresses.split_once(", lip=")?;
    local.split([',', ' ']).next()?.parse::<IpAddr>().ok()?;
    if success && principal.is_none() {
        return None;
    }
    Some(Login {
        principal,
        ip: Some(address.parse().ok()?),
        success,
        attributable: principal.is_some(),
    })
}

fn mail_failure(result: &str) -> bool {
    let authentication_failure = |text: &str| {
        text == "Authentication failure" || text.starts_with("Authentication failure ")
    };
    if authentication_failure(result) {
        return true;
    }
    let heading = result
        .split([':', '('])
        .next()
        .unwrap_or_default()
        .trim_end();
    if !matches!(
        heading,
        "Login aborted"
            | "Aborted login"
            | "Disconnected"
            | "Remote closed connection"
            | "Client has quit the connection"
    ) {
        return false;
    }
    if result
        .split_once(": ")
        .is_some_and(|(_, reason)| authentication_failure(reason))
    {
        return true;
    }
    // Dovecot 2.4 can append a second, machine-readable reason in parentheses.
    result
        .split(" (")
        .skip(1)
        .filter_map(|part| part.split_once(')').map(|(reason, _)| reason))
        .any(|reason| {
            reason == "auth failed"
                || reason.starts_with("auth failed,")
                || reason.starts_with("tried to use disabled ")
                || reason.starts_with("tried to use disallowed ")
                || reason.starts_with("tried to use unsupported auth mechanism")
                || reason.split_once(' ').is_some_and(|(count, rest)| {
                    count.bytes().all(|byte| byte.is_ascii_digit())
                        && rest.starts_with("authentication attempts")
                })
        })
}

fn ftp(message: &str) -> Option<Login<'_>> {
    let (peer, result) = message.strip_prefix("(?@")?.split_once(") ")?;
    let (principal, success) = if let Some(principal) = result
        .strip_prefix("[INFO] ")
        .and_then(|result| result.strip_suffix(" is now logged in"))
    {
        (principal, true)
    } else {
        (
            result
                .strip_prefix("[WARNING] Authentication failed for user [")?
                .strip_suffix(']')?,
            false,
        )
    };
    Some(Login {
        principal: Some(principal),
        ip: peer.parse().ok(),
        success,
        // Pure-FTPd usernames can refer to virtual users. No account mapping
        // exists until Lpanel manages FTP accounts.
        attributable: false,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        process::{ExitStatus, Output},
        sync::Arc,
    };

    use super::*;
    use crate::{command::test_support::FakeRunner, fs_root::FsRoot};

    const FIXTURES: &str = include_str!("login_events/fixtures/journal.jsonl");
    const DOVECOT_FAILURES: &str = include_str!("login_events/fixtures/dovecot-failures.jsonl");

    #[test]
    fn parses_only_supported_authentication_messages_from_trusted_daemons() {
        let rows: Vec<_> = FIXTURES
            .lines()
            .map(|line| parse(line.as_bytes()))
            .collect();
        let expected = [
            (Source::Ssh, "alice", Some("192.0.2.10"), true, true),
            (Source::Ssh, "bob", Some("2001:db8::10"), false, true),
            (Source::Ssh, "root", Some("192.0.2.11"), false, false),
            (
                Source::Mail,
                "alice@example.test",
                Some("192.0.2.12"),
                true,
                true,
            ),
            (
                Source::Mail,
                "bob@example.test",
                Some("2001:db8::13"),
                false,
                true,
            ),
            (
                Source::Ftp,
                "upload@example.test",
                Some("192.0.2.14"),
                true,
                false,
            ),
            (Source::Ftp, "upload@example.test", None, false, false),
        ];
        for (actual, (source, principal, ip, success, attributable)) in rows.iter().zip(expected) {
            let expected = Some(JournalLogin {
                source,
                principal: Some(principal.to_owned()),
                ip: ip.map(|ip| ip.parse().unwrap()),
                success,
                attributable,
            });
            assert_eq!(actual, &expected);
        }
        assert!(rows[7..].iter().all(Option::is_none));
    }

    #[test]
    fn parses_dovecot_23_and_24_imap_and_pop3_failures() {
        let expected = [
            (Some("alice@example.test"), "192.0.2.20"),
            (None, "192.0.2.21"),
            (Some("bob@example.test"), "192.0.2.22"),
            (Some("carol@example.test"), "2001:db8::23"),
            (Some("dave@example.test"), "192.0.2.24"),
            (None, "192.0.2.25"),
        ];
        assert_eq!(DOVECOT_FAILURES.lines().count(), expected.len());
        for (line, (principal, ip)) in DOVECOT_FAILURES.lines().zip(expected) {
            assert_eq!(
                parse(line.as_bytes()),
                Some(JournalLogin {
                    source: Source::Mail,
                    principal: principal.map(str::to_owned),
                    ip: Some(ip.parse().unwrap()),
                    success: false,
                    attributable: principal.is_some(),
                })
            );
        }
    }

    #[tokio::test]
    async fn journal_read_resumes_at_an_entry_arriving_after_the_cutoff() {
        let until = Duration::from_secs(1_800_000_000) + Duration::from_micros(123_456);
        let fixture: Value = serde_json::from_str(FIXTURES.lines().next().unwrap()).unwrap();
        let output = |entries: &[(u64, u128)]| {
            let mut stdout = Vec::new();
            for (index, timestamp) in entries {
                let mut line = fixture.clone();
                line["__CURSOR"] = json!(format!("s={index}"));
                line["__REALTIME_TIMESTAMP"] = json!(timestamp.to_string());
                serde_json::to_writer(&mut stdout, &line).unwrap();
                stdout.push(b'\n');
            }
            Ok(Output {
                status: ExitStatus::from_raw(0),
                stdout,
                stderr: Vec::new(),
            })
        };
        let cutoff = until.as_micros();
        let runner = Arc::new(FakeRunner::new([
            output(&[(1, cutoff), (2, cutoff + 1)]),
            output(&[(1, cutoff), (2, cutoff + 1)]),
        ]));
        let root = tempfile::tempdir().unwrap();
        let ops = Operations::new(
            FsRoot::new(root.path()).unwrap(),
            runner.clone(),
            Default::default(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let first = read_until(&ops, None, deadline, until).await.unwrap();
        assert_eq!(first["until_us"], json!(cutoff));
        assert_eq!(first["cursor"], "s=1");
        assert_eq!(first["events"].as_array().unwrap().len(), 1);
        assert_eq!(first["events"][0]["cursor"], "s=1");
        assert!(
            runner.calls()[0]
                .args
                .iter()
                .any(|arg| arg == "--until=@1800000000.123456")
        );

        let second = read_until(
            &ops,
            first["cursor"].as_str(),
            deadline,
            until + Duration::from_micros(1),
        )
        .await
        .unwrap();
        assert_eq!(second["cursor"], "s=2");
        assert_eq!(second["events"].as_array().unwrap().len(), 1);
        assert_eq!(second["events"][0]["cursor"], "s=2");
        assert_eq!(runner.calls()[1].args.last().unwrap(), "--cursor=s=1");
    }

    #[tokio::test]
    async fn bounded_journal_read_advances_past_unrelated_events_and_resumes() {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros();
        let mut stdout = Vec::new();
        for (index, fixture) in FIXTURES.lines().enumerate() {
            let mut line: Value = serde_json::from_str(fixture).unwrap();
            line["__CURSOR"] = json!(format!("s={index}"));
            line["__REALTIME_TIMESTAMP"] = json!(timestamp.to_string());
            serde_json::to_writer(&mut stdout, &line).unwrap();
            stdout.push(b'\n');
        }
        let count = FIXTURES.lines().count();
        // Simulate journalctl killed after reaching the byte cap mid-record.
        stdout.resize(MAX_CAPTURE_BYTES, b'x');
        let runner = Arc::new(FakeRunner::new([Ok(Output {
            status: ExitStatus::from_raw(nix::libc::SIGKILL),
            stdout,
            stderr: Vec::new(),
        })]));
        let root = tempfile::tempdir().unwrap();
        let ops = Operations::new(
            FsRoot::new(root.path()).unwrap(),
            runner.clone(),
            Default::default(),
        );
        let params = json!({"cursor": "s=0"});
        let result = read(
            &ops,
            params.as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(result["events"].as_array().unwrap().len(), 6);
        assert_eq!(result["events"][0]["cursor"], "s=1");
        assert_eq!(
            result["events"][4],
            json!({
                "cursor": "s=5",
                "timestamp_us": timestamp,
                "source": "ftp",
                "principal": "upload@example.test",
                "ip": "192.0.2.14",
                "success": true,
                "attributable": false,
            })
        );
        assert_eq!(result["events"][5]["source"], "ftp");
        assert_eq!(result["events"][5]["success"], false);
        assert_eq!(result["cursor"], format!("s={}", count - 1));
        assert_eq!(result["more"], true);
        let calls = runner.calls();
        assert_eq!(calls[0].program, "/usr/bin/journalctl");
        assert_eq!(calls[0].args.last().unwrap(), "--cursor=s=0");
        assert!(
            calls[0]
                .args
                .iter()
                .any(|arg| arg == "--unit=pure-ftpd.service")
        );
        assert!(
            !calls[0]
                .args
                .iter()
                .any(|arg| matches!(arg.to_str(), Some("--system" | "--user" | "--merge")))
        );
        assert!(!calls[0].args.iter().any(|arg| arg == "--boot"));
    }
}
