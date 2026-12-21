use std::{
    collections::BTreeMap,
    env,
    io::{self, BufRead, BufReader, Read},
    net::IpAddr,
    path::{Path, PathBuf},
};

use data_encoding::HEXLOWER;
use lpanel_proto::{
    ResponseError,
    validate::{
        self,
        hosting_tools::{SiteSelector, params},
        waf::{Mode, Policy},
    },
};
use ring::digest::{SHA256, digest};
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::{
    account::ready_account,
    config_txn::{ConfigGuard, ConfigTxn},
    fs_root::FsRoot,
    modsecurity::{
        self,
        audit::{AUDIT_DIR, EVENTS, recent_records},
    },
    operations::Operations,
    templates::{self, VhostRules, vhost_owned_by, vhost_path},
};

use super::{
    add_nginx_apply, agent_owner, append_create_marker, check_dispatch_deadline, config_error,
    conflict, fs_error, hosted_vhosts, hosting_tools, managed_vhost, test_nginx,
};

pub(crate) const POLICY_MARKER: &str = "# lpanel-waf: ";
pub(crate) const STORAGE_MISSING: &str = "WAF inactive: storage missing";

pub(crate) fn read_policy(
    fs: &FsRoot,
    user: &str,
    domain: &str,
) -> Result<Option<Policy>, ResponseError> {
    let live = vhost_path(domain);
    for path in [live.with_extension("off"), live] {
        match fs.open_trusted_file(&path, 0o022) {
            Ok(file) => {
                let mut reader = BufReader::new(file);
                let mut header = String::new();
                for _ in 0..2 {
                    reader
                        .by_ref()
                        .take(1024)
                        .read_line(&mut header)
                        .map_err(fs_error)?;
                }
                if !vhost_owned_by(header.as_bytes(), user) {
                    continue;
                }
                let line = read_policy_line(&mut reader, 1024).map_err(fs_error)?;
                if let Some(value) = line.strip_prefix(POLICY_MARKER) {
                    return parse_policy(value).map(Some);
                }
                return Ok(None);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(fs_error(error)),
        }
    }
    Ok(None)
}

pub(super) fn read_policy_line(reader: &mut impl BufRead, limit: u64) -> io::Result<String> {
    let mut line = String::new();
    reader.by_ref().take(limit).read_line(&mut line)?;
    if line.starts_with(crate::traffic::MARKER) {
        // Traffic logging inserts its generation and log format before the WAF policy.
        line.clear();
        reader.by_ref().take(1024).read_line(&mut line)?;
        if !line.starts_with("log_format lpanel_traffic_") || !line.ends_with('\n') {
            return Err(io::Error::other("invalid hosted traffic log header"));
        }
        line.clear();
        reader.by_ref().take(limit).read_line(&mut line)?;
    }
    Ok(line)
}

fn parse_policy(value: &str) -> Result<Policy, ResponseError> {
    let policy: Policy = serde_json::from_str(value)
        .map_err(|_| conflict("the managed site's WAF policy is invalid"))?;
    policy.validate()?;
    Ok(policy)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ActiveAuditSite {
    pub domain: String,
    pub policy: Policy,
}

pub(crate) fn audit_sites(fs: &FsRoot) -> io::Result<BTreeMap<PathBuf, Option<ActiveAuditSite>>> {
    let invalid = || io::Error::other("invalid managed WAF vhost identity");
    let mut directories = BTreeMap::new();
    for path in super::hosted_vhost_paths(fs).map_err(|error| io::Error::other(error.message))? {
        let file = fs.open_trusted_file(&path, 0o022)?;
        let mut reader = BufReader::new(file);
        if !reader.fill_buf()?.starts_with(templates::MANAGED_MARKER) {
            continue;
        }
        reader.consume(templates::MANAGED_MARKER.len());
        let mut line = String::new();
        reader.by_ref().take(1024).read_line(&mut line)?;
        let policy = read_policy_line(&mut reader, 1024)?;
        let Some(policy) = policy.strip_prefix(POLICY_MARKER) else {
            continue;
        };
        let user = line
            .strip_prefix("# lpanel-account: ")
            .and_then(|owner| owner.strip_suffix('\n'))
            .ok_or_else(invalid)?;
        let policy = parse_policy(policy).map_err(|error| io::Error::other(error.message))?;
        let mut contents = String::new();
        reader.read_to_string(&mut contents)?;
        let names = super::server_names(&contents);
        let domain = names.first().ok_or_else(invalid)?;
        if validate::username(user).is_err()
            || validate::normalize_domain(domain).as_ref().ok() != Some(domain)
            || vhost_path(domain).with_extension(path.extension().ok_or_else(invalid)?) != path
        {
            return Err(invalid());
        }
        let directory = audit_directory(user, domain, &policy);
        let active = path.extension().is_some_and(|ext| ext == "conf") && policy.mode != Mode::Off;
        let entry = directories.entry(directory).or_insert(None);
        if active {
            *entry = Some(ActiveAuditSite {
                domain: domain.clone(),
                policy,
            });
        }
    }
    Ok(directories)
}

pub(crate) const OFF_INCLUDE: &str = "/etc/nginx/lpanel/waf-enabled/off*.conf";
pub(crate) const ACME_FRAGMENT: &str = "acme.conf";

fn inactive_reason(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    policy: Option<&Policy>,
) -> Option<&'static str> {
    let policy = policy.filter(|policy| policy.mode != Mode::Off)?;
    let path = audit_directory(user, domain, policy);
    (!modsecurity::audit_storage_ready(fs, &path, policy)).then_some(STORAGE_MISSING)
}

pub(crate) fn fragment_name(policy: &Policy) -> String {
    // A candidate vhost cannot pick up fragments for a different policy while
    // its storage is being prepared or the previous vhost is being restored.
    let key = format!(
        "{:?}:{}:{:?}",
        policy.mode, policy.paranoia_level, policy.exclusions
    );
    format!(
        "server-{}.conf",
        HEXLOWER.encode(digest(&SHA256, key.as_bytes()).as_ref())
    )
}

pub(crate) fn nginx_includes(user: &str, domain: &str, policy: &Policy) -> (String, String) {
    let directory = format!(
        "{}/{}",
        modsecurity::ENABLED,
        audit_key(user, domain, policy)
    );
    let fragment = fragment_name(policy);
    // A bracket glob matches precisely one filename and accepts an absent mount.
    (
        format!("{directory}/{}[f]", fragment.trim_end_matches('f')),
        format!("{directory}/acme.con[f]"),
    )
}

pub(crate) fn nginx_fragment(policy: &Policy, path: &Path) -> String {
    let engine = match policy.mode {
        Mode::Off => return "modsecurity off;\n".into(),
        Mode::DetectionOnly => "DetectionOnly",
        Mode::On => "On",
    };
    let mut rules = ruleset(engine, &path.join(EVENTS), policy.paranoia_level);
    for id in &policy.exclusions {
        use std::fmt::Write;
        // Writing to a String cannot fail.
        let _ = writeln!(rules, "SecRuleRemoveById {id}");
    }
    format!(
        "modsecurity on;\nmodsecurity_transaction_id \"$request_id\";\nmodsecurity_rules '\n{rules}';\n"
    )
}

pub(crate) fn ruleset(engine: &str, audit: &Path, paranoia: u8) -> String {
    // Leaving the index paths unset bypasses the legacy shared-file logger.
    let log = format!(
        "SecAuditEngine RelevantOnly\nSecAuditLogRelevantStatus \"^$\"\n\
         SecAuditLogType Concurrent\nSecAuditLogFormat JSON\nSecAuditLogParts AHZ\n\
         SecAuditLogDirMode 0700\nSecAuditLogFileMode 0600\nSecAuditLogStorageDir {}\n",
        audit.display()
    );
    // CRS 3 and 4 use different names for the same policy setting.
    format!(
        r#"SecRuleEngine {engine}
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 1048576
SecRequestBodyLimitAction Reject
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html text/xml application/json
SecResponseBodyLimit 524288
SecResponseBodyLimitAction ProcessPartial
{log}SecRule REQUEST_HEADERS:Content-Type "^application/(?:[a-z0-9.+-]+[+])?json" "id:10010,phase:1,pass,nolog,t:lowercase,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "^(?:application|text)/(?:[a-z0-9.+-]+[+])?xml" "id:10011,phase:1,pass,nolog,t:lowercase,ctl:requestBodyProcessor=XML"
SecRule REQBODY_ERROR "!@eq 0" "id:10013,phase:2,deny,status:400,log,auditlog,t:none"
Include /etc/modsecurity/crs/crs-setup.conf
SecAction "id:10012,phase:1,pass,nolog,t:none,setvar:tx.paranoia_level={paranoia},setvar:tx.blocking_paranoia_level={paranoia},setvar:tx.detection_paranoia_level={paranoia}"
Include /usr/share/modsecurity-crs/rules/*.conf
"#
    )
}

fn audit_directory(user: &str, domain: &str, policy: &Policy) -> PathBuf {
    Path::new(AUDIT_DIR).join(audit_key(user, domain, policy))
}

fn audit_key(user: &str, domain: &str, policy: &Policy) -> String {
    HEXLOWER.encode(
        digest(
            &SHA256,
            format!("{user}\0{domain}\0{}", policy.log_id).as_bytes(),
        )
        .as_ref(),
    )
}

pub(crate) async fn inspect(
    ops: &Operations,
    input: &Map<String, Value>,
    deadline: Instant,
    audit: bool,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let mut selector: SiteSelector = params(input)?;
    selector.validate(&ops.fs.system_path("/etc/passwd"), read_env)?;
    let _guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let vhosts = hosted_vhosts(&ops.fs, deadline, Some(&selector.user))?;
    let (site, _) = managed_vhost(&vhosts, &selector.user, &selector.domain)?;
    let policy = read_policy(&ops.fs, &selector.user, &selector.domain)?;
    if audit {
        let entries = match policy {
            Some(policy) => recent_records(
                &ops.fs,
                &audit_directory(&selector.user, &selector.domain, &policy),
                audit_entry,
            )
            .map_err(fs_error)?,
            None => Vec::new(),
        };
        Ok(json!({"entries": entries}))
    } else {
        let enabled = modsecurity::enabled(&ops.fs)?;
        let reason = if enabled && site.path == vhost_path(&selector.domain) {
            inactive_reason(&ops.fs, &selector.user, &selector.domain, policy.as_ref())
        } else {
            None
        };
        Ok(json!({"enabled": enabled, "policy": policy, "inactive_reason": reason}))
    }
}

pub(crate) async fn set(
    ops: &Operations,
    input: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let request =
        validate::waf::update_params(input, &ops.fs.system_path("/etc/passwd"), read_env)?;
    let ops = ops.clone();
    tokio::spawn(async move {
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        check_dispatch_deadline(request.dispatch_deadline_ns.map(std::num::NonZeroU64::get))?;
        let fs = &ops.fs;
        let user = &request.user;
        let domain = &request.domain;
        let vhosts = hosted_vhosts(fs, deadline, Some(user))?;
        let (site, _) = managed_vhost(&vhosts, user, domain)?;
        let (_, suspended) = ready_account(fs, user)?;
        if suspended || site.path != vhost_path(domain) {
            return Err(conflict(
                "WAF settings can only be changed for an active site",
            ));
        }
        let policy = request.policy;
        let enabled = modsecurity::enabled(fs)?;
        if !enabled {
            return Err(conflict(
                "the server administrator must enable ModSecurity first",
            ));
        }
        let current = read_policy(fs, user, domain)?;
        if current
            .as_ref()
            .is_some_and(|current| current.log_id != policy.log_id)
        {
            return Err(conflict("the site audit log identifier has changed"));
        }
        let tools = hosting_tools::read(fs, user, domain)?;
        let mut rendered = templates::render_vhost_with_saved_rules(
            fs,
            user,
            domain,
            site.attachments(),
            false,
            VhostRules {
                tools: Some(&tools),
                waf: Some(&policy),
                ..Default::default()
            },
        )?;
        crate::traffic::preserve_logging(
            fs,
            &mut rendered.contents,
            domain,
            site.traffic_id.as_deref(),
        )?;
        append_create_marker(&mut rendered.contents, site.create_request.as_deref());
        let mut saved = Vec::new();
        fs.open_trusted_file(&site.path, 0o022)
            .and_then(|file| {
                file.take(rendered.contents.len() as u64 + 1)
                    .read_to_end(&mut saved)
            })
            .map_err(fs_error)?;
        if saved != rendered.contents.as_bytes() {
            let mut txn = ConfigTxn::new(fs.clone());
            txn.stage(&site.path, rendered.contents, 0o644, agent_owner())
                .map_err(fs_error)?;
            txn.require_active_nginx();
            if policy.mode != Mode::Off {
                // Prune against the committed configuration while holding its lock.
                let mut prune = modsecurity::audit_prune_command();
                prune.timeout = prune
                    .timeout
                    .min(deadline.saturating_duration_since(Instant::now()));
                if prune.timeout.is_zero()
                    || !ops
                        .runner
                        .run(&prune)
                        .await
                        .is_ok_and(|output| output.status.success())
                {
                    return Err(conflict("could not reclaim unused WAF audit storage"));
                }
                modsecurity::require_audit_storage(&mut txn);
            }
            test_nginx(&mut txn);
            add_nginx_apply(&mut txn, &site.path, "reload")?;
            txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                .await
                .map_err(config_error)?;
        }
        let reason = inactive_reason(fs, user, domain, Some(&policy));
        Ok(json!({"enabled": enabled, "policy": policy, "inactive_reason": reason}))
    })
    .await
    .map_err(|_| fs_error(io::Error::other("site WAF worker failed")))?
}

#[derive(Serialize)]
struct AuditEntry {
    time: String,
    client_ip: Option<IpAddr>,
    method: String,
    path: String,
    status: Option<u16>,
    rule_ids: Vec<u32>,
}

fn audit_entry(line: &[u8]) -> Option<AuditEntry> {
    let value: Value = serde_json::from_slice(line).ok()?;
    let tx = &value["transaction"];
    let request = &tx["request"];
    let uri = request["uri"].as_str().unwrap_or_default();
    let path = uri
        .split(['?', '#'])
        .next()
        .filter(|path| path.starts_with('/'));
    let mut rule_ids: Vec<_> = tx["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|message| {
            let id = &message["details"]["ruleId"];
            id.as_str()
                .and_then(|id| id.parse().ok())
                .or_else(|| id.as_u64().and_then(|id| u32::try_from(id).ok()))
        })
        .collect();
    rule_ids.sort_unstable();
    rule_ids.dedup();
    rule_ids.truncate(20);
    Some(AuditEntry {
        time: printable(
            tx["time_stamp"].as_str().or_else(|| tx["time"].as_str())?,
            80,
        ),
        client_ip: tx["client_ip"].as_str().and_then(|ip| ip.parse().ok()),
        method: printable(request["method"].as_str().unwrap_or_default(), 16),
        path: printable(path.unwrap_or_default(), 256),
        status: tx["response"]["http_code"]
            .as_u64()
            .and_then(|status| u16::try_from(status).ok()),
        rule_ids,
    })
}

fn printable(value: &str, max: usize) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

#[cfg(test)]
mod tests;
