use std::{
    collections::{BTreeMap, HashMap},
    env,
    io::{self, Read},
    num::NonZeroU64,
    os::unix::process::ExitStatusExt,
    path::Path,
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, MailTracking},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::{Instant, timeout_at};

use crate::{
    command::Command,
    fs_root::FsRoot,
    operations::{Operations, timed_out},
    site,
};

use super::{
    MAX_STATE_BYTES, conflict, file_error, hosting_enabled, internal, read_state, root_owner,
};

pub(crate) const TRACKING_STATE: &str = "/var/lib/lpanel-agent/mail-tracking.json";
const SEQUENCE: &str = "/var/lib/lpanel-agent/mail-tracking-sequence";
const TAG_PREFIX: &str = "postfix/lpanel-track-";

const OUTPUT_BYTES: usize = 256 * 1024;
const MAX_EVENTS: usize = 100;
const POSTFIX_UNITS: [&str; 2] = ["postfix.service", "postfix@-.service"];
const DELIVERY_EXECUTABLES: [&str; 4] = [
    "/usr/lib/postfix/sbin/lmtp",
    "/usr/lib/postfix/sbin/smtp",
    "/usr/libexec/postfix/lmtp",
    "/usr/libexec/postfix/smtp",
];
const CLEANUP_EXECUTABLES: [&str; 2] = [
    "/usr/lib/postfix/sbin/cleanup",
    "/usr/libexec/postfix/cleanup",
];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    #[serde(default)]
    ownership_generation: Option<NonZeroU64>,
    #[serde(default, rename = "site_id", skip_serializing)]
    _legacy_site_id: Option<u64>,
    queue_generation: u64,
}

fn read_ownership(fs: &FsRoot) -> Result<BTreeMap<String, Ownership>, ResponseError> {
    match super::read_file(fs, TRACKING_STATE, MAX_STATE_BYTES) {
        Ok(body) => {
            let mut owners: BTreeMap<String, Ownership> =
                serde_json::from_str(&body).map_err(|_| internal("invalid mail tracking state"))?;
            // Site IDs from older tracking state cannot establish ownership.
            owners.retain(|_, owner| owner.ownership_generation.is_some());
            Ok(owners)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(file_error(error)),
    }
}

pub(super) fn published_generation(
    fs: &FsRoot,
    domain: &str,
) -> Result<Option<NonZeroU64>, ResponseError> {
    Ok(read_ownership(fs)?
        .get(domain)
        .and_then(|owner| owner.ownership_generation))
}

pub(super) fn prepare(
    fs: &FsRoot,
    domain: &str,
    generation: Option<NonZeroU64>,
    has_mailboxes: bool,
) -> Result<(u64, Vec<u8>), ResponseError> {
    let mut owners = read_ownership(fs)?;
    let mut sequence = match fs.open_trusted_file(Path::new(SEQUENCE), 0o077) {
        Ok(file) => {
            let mut value = String::new();
            file.take(32)
                .read_to_string(&mut value)
                .map_err(file_error)?;
            value
                .trim_end()
                .parse::<u64>()
                .map_err(|_| internal("invalid mail tracking sequence"))?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => return Err(file_error(error)),
    };
    if owners
        .values()
        .any(|owner| owner.queue_generation > sequence)
    {
        return Err(internal("invalid mail tracking sequence"));
    }
    if let Some(generation) = generation {
        let mut owner = owners
            .remove(domain)
            .filter(|owner| owner.ownership_generation == Some(generation))
            .unwrap_or(Ownership {
                ownership_generation: Some(generation),
                _legacy_site_id: None,
                queue_generation: 0,
            });
        if has_mailboxes && owner.queue_generation == 0 {
            sequence = sequence
                .checked_add(1)
                .ok_or_else(|| internal("mail tracking sequence exhausted"))?;
            // Reserve before any Postfix reload. Never reuse a number if a
            // failed publication could already have logged mail under it.
            fs.write_atomic(
                Path::new(SEQUENCE),
                format!("{sequence}\n").as_bytes(),
                0o600,
                root_owner(),
            )
            .map_err(file_error)?;
            owner.queue_generation = sequence;
        }
        owners.insert(domain.to_owned(), owner);
    }
    let bytes = serde_json::to_vec(&owners)
        .map_err(|_| internal("could not encode mail tracking state"))?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(internal("mail tracking state is too large"));
    }
    Ok((sequence, bytes))
}

pub(super) fn syslog_name(sequence: u64) -> String {
    format!("{TAG_PREFIX}{sequence}")
}

fn long_queue_id(id: &str) -> bool {
    const DIGITS: &[u8] = b"0123456789BCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz";
    id.rsplit_once('z').is_some_and(|(time, inode)| {
        (10..=32).contains(&time.len())
            && !inode.is_empty()
            && time.bytes().all(|byte| DIGITS.contains(&byte))
            && inode.bytes().all(|byte| DIGITS[..51].contains(&byte))
    }) && validate::valid_postfix_id(id)
}

#[derive(Deserialize)]
struct JournalEntry {
    #[serde(rename = "_SYSTEMD_UNIT")]
    unit: String,
    #[serde(rename = "_EXE")]
    executable: String,
    #[serde(rename = "SYSLOG_IDENTIFIER")]
    identifier: String,
    #[serde(rename = "_BOOT_ID")]
    boot: String,
    #[serde(rename = "__MONOTONIC_TIMESTAMP")]
    monotonic: String,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    micros: String,
    #[serde(rename = "MESSAGE")]
    message: String,
}

#[derive(Serialize)]
struct Delivery<'a> {
    timestamp: u64,
    ownership_generation: u64,
    queue_id: &'a str,
    recipient: &'a str,
    status: &'a str,
    dsn: &'a str,
}

fn parse<'a>(entry: &'a JournalEntry, domain: &str, generation: u64) -> Option<Delivery<'a>> {
    // The executable and unit are assigned by journald. Syslog tags alone can
    // be set by any local process.
    if !POSTFIX_UNITS.contains(&entry.unit.as_str())
        || !DELIVERY_EXECUTABLES.contains(&entry.executable.as_str())
        || !entry.identifier.starts_with("postfix/")
        || !entry.identifier.ends_with("/lmtp")
    {
        return None;
    }
    let timestamp = entry.micros.parse::<u64>().ok()? / 1_000_000;
    let (queue_id, fields) = entry.message.split_once(": to=<")?;
    if !long_queue_id(queue_id) {
        return None;
    }
    let (recipient, mut fields) = fields.split_once(">, ")?;
    let (local, host) = recipient.rsplit_once('@')?;
    if !host.eq_ignore_ascii_case(domain)
        || recipient.len() > 254
        || local.is_empty()
        || !local
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&byte))
    {
        return None;
    }

    // Only return the local envelope recipient and the structured status.
    // orig_to, relay names and SMTP response text can mention other domains.
    if let Some(original) = fields.strip_prefix("orig_to=<") {
        fields = original.split_once(">, ")?.1;
    }
    let (relay, mut fields) = fields.strip_prefix("relay=")?.split_once(", ")?;
    if relay != "none" && !relay.ends_with("[private/lpanel-lmtp]") {
        return None;
    }
    if let Some(reuse) = fields.strip_prefix("conn_use=") {
        let (count, remaining) = reuse.split_once(", ")?;
        if count.is_empty() || !count.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        fields = remaining;
    }
    let (status, dsn) = delivery_status(fields)?;
    Some(Delivery {
        timestamp,
        ownership_generation: generation,
        queue_id,
        recipient,
        status,
        dsn,
    })
}

fn delivery_status(fields: &str) -> Option<(&str, &str)> {
    let (status_fields, _) = fields.strip_prefix("delay=")?.split_once(" (")?;
    let (_, status_fields) = status_fields.split_once(", dsn=")?;
    let (dsn, status) = status_fields.split_once(", status=")?;
    let expected_class = match status {
        "sent" => "2",
        "deferred" => "4",
        "bounced" => "5",
        _ => return None,
    };
    let mut parts = dsn.split('.');
    let component = |part: &str| {
        (1..=3).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
    };
    if parts.next() != Some(expected_class)
        || !parts.next().is_some_and(component)
        || !parts.next().is_some_and(component)
        || parts.next().is_some()
    {
        return None;
    }
    Some((status, dsn))
}

// A unique Message-ID links pickup/cleanup to an actual SMTP delivery, with
// journald's trusted executable/unit and boot/monotonic fields binding the ID.
pub(super) async fn relay_delivery(
    ops: &Operations,
    message_id: &str,
    to: &str,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let marker = format!(": message-id=<{message_id}>");
    let pattern = format!("{}$", marker.replace('.', "\\."));
    let mut queued: Option<(String, String, u64)> = None;
    while Instant::now() < deadline {
        if queued.is_none()
            && let Ok((logs, _)) = journal_query(
                ops,
                Some("1 minute ago"),
                &pattern,
                &CLEANUP_EXECUTABLES,
                deadline,
            )
            .await
        {
            queued = journal_entries(&logs).find_map(|entry| {
                if !POSTFIX_UNITS.contains(&entry.unit.as_str())
                    || !CLEANUP_EXECUTABLES.contains(&entry.executable.as_str())
                    || !entry.identifier.ends_with("/cleanup")
                {
                    return None;
                }
                let id = entry.message.strip_suffix(&marker)?;
                validate::valid_postfix_id(id).then_some((
                    id.to_owned(),
                    entry.boot,
                    entry.monotonic.parse().ok()?,
                ))
            });
        }
        if let Some((id, boot, queued_at)) = &queued {
            let pattern = format!("^{id}: to=<");
            if let Ok((logs, _)) = journal_query(
                ops,
                Some("1 minute ago"),
                &pattern,
                &DELIVERY_EXECUTABLES,
                deadline,
            )
            .await
                && let Some((status, dsn, description)) = journal_entries(&logs).find_map(|entry| {
                    if &entry.boot != boot || entry.monotonic.parse::<u64>().ok()? < *queued_at {
                        return None;
                    }
                    relay_outcome(&entry, id, to)
                })
            {
                return Ok(
                    json!({"queue_id": id, "status": status, "dsn": format!("{dsn} {description}")}),
                );
            }
        }
        tokio::time::sleep_until(deadline.min(Instant::now() + Duration::from_millis(500))).await;
    }
    Ok(json!({"queue_id": queued.map(|(id, _, _)| id), "status": "pending", "dsn": null}))
}

fn relay_outcome(
    entry: &JournalEntry,
    id: &str,
    to: &str,
) -> Option<(&'static str, String, &'static str)> {
    if !POSTFIX_UNITS.contains(&entry.unit.as_str())
        || !DELIVERY_EXECUTABLES.contains(&entry.executable.as_str())
    {
        return None;
    }
    let (reported_id, fields) = entry.message.split_once(": to=<")?;
    let (recipient, fields) = fields.split_once(">, ")?;
    if reported_id != id || !recipient.eq_ignore_ascii_case(to) {
        return None;
    }
    let (_, delay) = fields.split_once(", delay=")?;
    let fields = &fields[fields.len() - delay.len() - "delay=".len()..];
    let (status, dsn) = delivery_status(fields)?;
    // Remote SMTP replies are arbitrary and can echo authentication data.
    // Expose the structured DSN and use fixed descriptions for reply details.
    let reply = delay.split_once(" (").map_or("", |(_, reply)| reply);
    let lower = reply.to_ascii_lowercase();
    let (status, description) = match status {
        "sent" => ("sent", "Accepted by the next mail server"),
        "deferred" if lower.contains("authenticat") => ("deferred", "SMTP authentication failed"),
        "deferred" if lower.contains("tls") => ("deferred", "TLS negotiation failed"),
        "deferred" if lower.contains("timed out") => ("deferred", "Connection timed out"),
        "deferred" if lower.contains("connection refused") => ("deferred", "Connection refused"),
        "deferred" => ("deferred", "Delivery deferred"),
        "bounced" => ("bounced", "Delivery rejected"),
        _ => return None,
    };
    Some((status, dsn.into(), description))
}

fn journal_entries(bytes: &[u8]) -> impl Iterator<Item = JournalEntry> + '_ {
    bytes
        .split_inclusive(|&byte| byte == b'\n')
        .filter(|line| line.ends_with(b"\n"))
        .filter_map(|line| serde_json::from_slice(line).ok())
}

fn cleanup_record(entry: &JournalEntry) -> Option<(&str, u64, u64)> {
    if !POSTFIX_UNITS.contains(&entry.unit.as_str())
        || !CLEANUP_EXECUTABLES.contains(&entry.executable.as_str())
    {
        return None;
    }
    let generation = entry
        .identifier
        .strip_prefix(TAG_PREFIX)?
        .strip_suffix("/cleanup")?
        .parse::<u64>()
        .ok()?;
    let (id, _) = entry.message.split_once(": message-id=")?;
    long_queue_id(id).then_some((id, entry.monotonic.parse().ok()?, generation))
}

fn confirmed_history(
    deliveries: &[(&str, u64, Delivery<'_>)],
    cleanup: &[u8],
    min_generation: u64,
    mut truncated: bool,
) -> Value {
    let mut arrivals: HashMap<String, HashMap<_, _>> = HashMap::new();
    for record in journal_entries(cleanup) {
        if let Some((id, monotonic, generation)) = cleanup_record(&record) {
            // A cleanup worker labels its own enqueue; a later worker
            // handling a retry cannot relabel that message. If two queue
            // incarnations share the same ID, withhold both.
            arrivals
                .entry(record.boot.clone())
                .or_default()
                .entry(id.to_owned())
                .and_modify(|proof| *proof = None)
                .or_insert(Some((monotonic, generation)));
        }
    }
    let mut events = Vec::new();
    for (boot, monotonic, event) in deliveries {
        if arrivals
            .get(*boot)
            .and_then(|queued| queued.get(event.queue_id))
            .and_then(|proof| *proof)
            .is_some_and(|(queued, generation)| generation >= min_generation && queued < *monotonic)
        {
            if events.len() == MAX_EVENTS {
                truncated = true;
                break;
            }
            events.push(event);
        }
    }
    json!({"events": events, "truncated": truncated})
}

async fn require_scope(
    ops: &Operations,
    input: &MailTracking,
    deadline: Instant,
) -> Result<Option<u64>, ResponseError> {
    let _guard = timeout_at(deadline, ops.fs.lock_local_configuration())
        .await
        .map_err(|_| timed_out())?;
    if !read_state(&ops.fs)?
        .get(&input.domain)
        .is_some_and(|entry| {
            entry.settings.user == input.user
                && !entry.settings.mailboxes.is_empty()
                && !entry.credentials_pending
        })
    {
        return Err(ResponseError::new(
            ErrorCode::NotFound,
            "Published mail domain not found",
        ));
    }
    site::require_site_owner(&ops.fs, &input.user, &input.domain, deadline)?;
    Ok(read_ownership(&ops.fs)?
        .get(&input.domain)
        .filter(|owner| {
            owner.ownership_generation == Some(input.ownership_generation)
                && owner.queue_generation != 0
        })
        .map(|owner| owner.queue_generation))
}

pub(crate) async fn read(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let input =
        validate::mail_tracking_params(params, &ops.fs.system_path("/etc/passwd"), |key| {
            env::var(key)
        })?;
    if !hosting_enabled() {
        return Err(conflict("mail hosting is disabled on this server"));
    }
    read_history(ops, &input, deadline).await
}

async fn journal_query(
    ops: &Operations,
    since: Option<&str>,
    pattern: &str,
    executables: &[&str],
    deadline: Instant,
) -> Result<(Vec<u8>, bool), ResponseError> {
    let mut command = Command::new("/usr/bin/journalctl", Duration::from_secs(5))
        .clear_environment()
        .stdout_limit(OUTPUT_BYTES)
        .stop_after_stdout_limit()
        .args([
            "--system",
            "--no-pager",
            "--quiet",
            "--output=json",
            "--output-fields=_BOOT_ID,_SYSTEMD_UNIT,_EXE,SYSLOG_IDENTIFIER,MESSAGE",
            "--reverse",
            "--lines=all",
            "--case-sensitive=no",
            &format!("--grep={pattern}"),
        ]);
    if let Some(since) = since {
        command = command.args([format!("--since={since}")]);
    }
    // AND the trusted unit and executable fields before grep and the
    // output limit. journalctl ORs the values of each repeated field.
    let command = command
        .args(POSTFIX_UNITS.map(|unit| format!("_SYSTEMD_UNIT={unit}")))
        .args(executables.iter().map(|path| format!("_EXE={path}")));
    let error = || {
        ResponseError::new(
            ErrorCode::CommandFailed,
            "Could not read Postfix delivery logs",
        )
    };
    let output = timeout_at(deadline, ops.runner.run(&command))
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| error())?;
    let capped = output.stdout.len() == OUTPUT_BYTES;
    let no_matches =
        output.status.code() == Some(1) && output.stdout.is_empty() && output.stderr.is_empty();
    if !(output.status.success()
        || no_matches
        || capped && output.status.signal() == Some(nix::libc::SIGKILL))
    {
        return Err(error());
    }
    Ok((output.stdout, capped))
}

async fn read_history(
    ops: &Operations,
    input: &MailTracking,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let Some(generation) = require_scope(ops, input, deadline).await? else {
        return Ok(json!({"events": [], "truncated": false}));
    };
    let (logs, capped) = journal_query(
        ops,
        Some("7 days ago"),
        &format!(
            "^[A-Za-z0-9]+: to=<[^<>[:space:]]+@{}>, ",
            input.domain.replace('.', "[.]")
        ),
        &DELIVERY_EXECUTABLES,
        deadline,
    )
    .await?;
    let entries: Vec<_> = journal_entries(&logs).collect();
    let mut deliveries: Vec<_> = entries
        .iter()
        .filter_map(|entry| {
            Some((
                entry.boot.as_str(),
                entry.monotonic.parse::<u64>().ok()?,
                parse(entry, &input.domain, input.ownership_generation.get())?,
            ))
        })
        .collect();
    let truncated = capped || deliveries.len() > MAX_EVENTS;
    deliveries.truncate(MAX_EVENTS);
    if deliveries.is_empty() {
        return Ok(json!({"events": [], "truncated": truncated}));
    }
    let mut ids: Vec<_> = deliveries
        .iter()
        .map(|(_, _, event)| event.queue_id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    // Cleanup emits the enqueue record once. LMTP retries and qmgr's
    // repeated "(queue active)" records cannot establish ownership.
    let (cleanup, capped) = journal_query(
        ops,
        None,
        &format!("^({}): message-id=", ids.join("|")),
        &CLEANUP_EXECUTABLES,
        deadline,
    )
    .await?;
    if require_scope(ops, input, deadline).await? != Some(generation) {
        return Err(conflict(
            "Mail domain ownership changed during the journal read",
        ));
    }
    if capped {
        // A partial cleanup scan cannot rule out reused queue IDs.
        return Ok(json!({"events": [], "truncated": true}));
    }
    Ok(confirmed_history(
        &deliveries,
        &cleanup,
        generation,
        truncated,
    ))
}

#[cfg(test)]
mod tests {
    use std::{fs, process::Output, sync::Arc};

    use super::*;
    use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth, fs_root::FsRoot};

    const JOURNAL: &[u8] = include_bytes!("fixtures/tracking.journal.jsonl");
    const CLEANUP: &[u8] = include_bytes!("fixtures/tracking.cleanup.jsonl");

    fn history(generation: u64, logs: &[u8], cleanup: &[u8]) -> Value {
        let entries: Vec<_> = journal_entries(logs).collect();
        let deliveries: Vec<_> = entries
            .iter()
            .filter_map(|entry| {
                Some((
                    entry.boot.as_str(),
                    entry.monotonic.parse().ok()?,
                    parse(entry, "hosted.example", 8)?,
                ))
            })
            .collect();
        confirmed_history(&deliveries, cleanup, generation, false)
    }

    #[test]
    fn test_delivery_status_does_not_disclose_remote_reply_credentials() {
        let event = JournalEntry {
            unit: "postfix@-.service".into(),
            executable: "/usr/lib/postfix/sbin/smtp".into(),
            identifier: "postfix/smtp".into(),
            boot: "boot".into(),
            monotonic: "10".into(),
            micros: "10".into(),
            message: "ABC123: to=<owner@example.com>, relay=smtp.example.com, delay=1, delays=0/0/1/0, dsn=4.7.0, status=deferred (Authentication failed: user:secret)".into(),
        };
        assert_eq!(
            relay_outcome(&event, "ABC123", "owner@example.com"),
            Some(("deferred", "4.7.0".into(), "SMTP authentication failed"))
        );
        assert_eq!(relay_outcome(&event, "OTHER1", "owner@example.com"), None);
        assert_eq!(relay_outcome(&event, "ABC123", "other@example.com"), None);
    }

    #[test]
    fn reassignment_after_clock_rollback_excludes_the_previous_owner_and_their_queue_retries() {
        let previous = history(1, JOURNAL, CLEANUP);
        assert!(previous.to_string().contains("old@hosted.example"));
        assert_eq!(
            history(2, JOURNAL, CLEANUP),
            json!({
                "events": [
                    {"timestamp": 1_700_000_017_u64, "ownership_generation": 8, "queue_id": "4SVLCm0000zBCD", "recipient": "Hello+receipt@HOSTED.EXAMPLE", "dsn": "2.0.0", "status": "sent"},
                    {"timestamp": 1_700_000_016_u64, "ownership_generation": 8, "queue_id": "4SVLCr0000zBCD", "recipient": "hello@hosted.example", "dsn": "4.4.1", "status": "deferred"},
                    {"timestamp": 1_700_000_015_u64, "ownership_generation": 8, "queue_id": "4SVLCt0000zBCD", "recipient": "other@hosted.example", "dsn": "5.1.1", "status": "bounced"},
                ],
                "truncated": false
            })
        );
    }

    #[test]
    fn history_requires_complete_unambiguous_same_boot_enqueue_records_and_is_bounded() {
        let partial = CLEANUP.split(|&byte| byte == b'\n').next().unwrap();
        assert_eq!(
            history(2, JOURNAL, partial),
            json!({"events": [], "truncated": false})
        );
        let different_boot = std::str::from_utf8(CLEANUP)
            .unwrap()
            .replace("11111111222243338444555555555555", &"f".repeat(32));
        assert_eq!(
            history(2, JOURNAL, different_boot.as_bytes()),
            json!({"events": [], "truncated": false})
        );
        assert_eq!(
            history(2, JOURNAL, &CLEANUP.repeat(2)),
            json!({"events": [], "truncated": false})
        );
        let result = history(2, &JOURNAL.repeat(MAX_EVENTS), CLEANUP);
        assert_eq!(result["events"].as_array().unwrap().len(), MAX_EVENTS);
        assert_eq!(result["truncated"], true);
    }

    #[tokio::test]
    async fn journal_reads_require_the_current_site_and_published_mailbox() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("var/lib/lpanel-agent");
        let sites = root.path().join("etc/nginx/lpanel/sites");
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(&sites).unwrap();
        fs::write(
            state.join("mail.json"),
            json!({"hosted.example": {
                "settings": {
                    "user": "alice", "domain": "hosted.example", "site_id": 8, "revision": 1,
                    "mail_quota_mb": null, "forwarders": [], "catch_all": null,
                    "mailboxes": [{"local": "hello", "id": "fixture", "password_hash": "fixture",
                        "quota_mb": 100, "vacation": null}]
                },
                "retired": []
            }})
            .to_string(),
        )
        .unwrap();
        let tracking = state.join("mail-tracking.json");
        fs::write(
            &tracking,
            r#"{"hosted.example":{"site_id":8,"queue_generation":2}}"#,
        )
        .unwrap();
        let vhost = sites.join("hosted.example.conf");
        let set_owner = |owner| {
            fs::write(
                &vhost,
                format!("# managed-by: lpanel\n# lpanel-account: {owner}\nserver {{ server_name hosted.example; }}\n"),
            )
            .unwrap();
        };
        set_owner("alice");
        let runner = Arc::new(FakeRunner::new([JOURNAL, CLEANUP].map(|fixture| {
            Ok(Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: fixture.to_vec(),
                stderr: vec![],
            })
        })));
        let ops = Operations::new(
            FsRoot::new(root.path()).unwrap(),
            runner.clone(),
            RecoveryHealth::default(),
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut input = MailTracking {
            user: "bob".into(),
            domain: "hosted.example".into(),
            ownership_generation: NonZeroU64::new(8).unwrap(),
        };
        assert!(matches!(
            read_history(&ops, &input, deadline).await.unwrap_err().code,
            ErrorCode::NotFound
        ));
        input.user = "alice".into();
        let empty = json!({"events": [], "truncated": false});
        assert_eq!(read_history(&ops, &input, deadline).await.unwrap(), empty);
        fs::write(
            &tracking,
            r#"{"hosted.example":{"ownership_generation":8,"queue_generation":2}}"#,
        )
        .unwrap();
        input.ownership_generation = NonZeroU64::new(9).unwrap();
        assert_eq!(read_history(&ops, &input, deadline).await.unwrap(), empty);
        input.ownership_generation = NonZeroU64::new(8).unwrap();
        set_owner("bob");
        assert!(read_history(&ops, &input, deadline).await.is_err());
        assert!(runner.calls().is_empty());

        set_owner("alice");
        let result = read_history(&ops, &input, deadline).await.unwrap();
        assert_eq!(result, history(2, JOURNAL, CLEANUP));
        let calls = runner.calls();
        assert_eq!(calls[0].program, "/usr/bin/journalctl");
        assert!(calls[0].args.ends_with(&[
            "_SYSTEMD_UNIT=postfix.service".into(),
            "_SYSTEMD_UNIT=postfix@-.service".into(),
            "_EXE=/usr/lib/postfix/sbin/lmtp".into(),
            "_EXE=/usr/lib/postfix/sbin/smtp".into(),
            "_EXE=/usr/libexec/postfix/lmtp".into(),
            "_EXE=/usr/libexec/postfix/smtp".into(),
        ]));
        assert!(calls[0].args.contains(&"--since=7 days ago".into()));
        assert!(!calls[1].args.contains(&"--since=7 days ago".into()));
        assert!(calls[1].args.ends_with(&[
            "_SYSTEMD_UNIT=postfix.service".into(),
            "_SYSTEMD_UNIT=postfix@-.service".into(),
            "_EXE=/usr/lib/postfix/sbin/cleanup".into(),
            "_EXE=/usr/libexec/postfix/cleanup".into(),
        ]));
        assert!(
            calls[0]
                .args
                .iter()
                .any(|arg| arg.to_string_lossy().contains("@hosted[.]example>"))
        );
    }
}
