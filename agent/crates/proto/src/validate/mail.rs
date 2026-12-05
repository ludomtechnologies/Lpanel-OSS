use std::{collections::BTreeSet, env, path::Path};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use super::{domain_with_env, empty_params, invalid, is_hex_id, normalize_domain, username_at};
use crate::ResponseError;

const MAX_ENTRIES: usize = 20;
const MAX_QUOTA_MB: u32 = 10_240;

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mailbox {
    pub local: String,
    pub id: String,
    pub password_hash: String,
    pub quota_mb: u32,
    pub vacation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spam: Option<MailboxSpam>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxSpam {
    pub threshold: u8,
    pub move_to_junk: bool,
    pub allow: Vec<String>,
    pub block: Vec<String>,
}

#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SpamPolicy {
    pub enabled: bool,
    pub require_helo: bool,
    pub check_sender: bool,
    pub check_recipient: bool,
    pub rbls: Vec<String>,
    pub account_rate: Option<u32>,
}

#[derive(Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SpamPolicyRevision {
    pub revision: u64,
    pub policy: SpamPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_id: Option<String>,
}

pub fn spam_status_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "mail.spam_status takes no parameters")
}

pub fn spam_policy_params(
    params: &Map<String, Value>,
) -> Result<SpamPolicyRevision, ResponseError> {
    let mut input: SpamPolicyRevision = decode(params)?;
    if (input.policy == SpamPolicy::default()) != input.reset_id.is_some()
        || input.reset_id.as_deref().is_some_and(|id| !is_hex_id(id))
    {
        return Err(invalid("SMTP policy resets require a unique reset ID"));
    }
    let policy = &mut input.policy;
    if input.revision == 0
        || policy.rbls.len() > 16
        || policy
            .account_rate
            .is_some_and(|rate| !(1..=60_000).contains(&rate))
        || !policy.enabled && policy.account_rate.is_some()
    {
        return Err(invalid("invalid SMTP policy limits"));
    }
    let mut seen = BTreeSet::new();
    for name in &mut policy.rbls {
        *name = normalize_domain(name)?;
        if !seen.insert(name.clone()) {
            return Err(invalid("duplicate DNS blocklist"));
        }
    }
    Ok(input)
}

impl MailboxSpam {
    fn validate(&mut self) -> Result<(), ResponseError> {
        if !(1..=100).contains(&self.threshold) || self.allow.len() > 5 || self.block.len() > 5 {
            return Err(invalid("invalid mailbox spam threshold or list length"));
        }
        let mut seen = BTreeSet::new();
        for address in self.allow.iter_mut().chain(&mut self.block) {
            *address = destination(address)?.to_ascii_lowercase();
            if !seen.insert(address.clone()) {
                return Err(invalid("a spam sender can appear only once"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Forwarder {
    pub local: String,
    pub destination: String,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MailDomain {
    pub user: String,
    pub domain: String,
    pub site_id: u64,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_quota_mb: Option<u32>,
    pub mailboxes: Vec<Mailbox>,
    pub forwarders: Vec<Forwarder>,
    pub catch_all: Option<String>,
}

impl MailDomain {
    pub fn is_empty(&self) -> bool {
        self.mailboxes.is_empty() && self.forwarders.is_empty() && self.catch_all.is_none()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailUsage {
    pub user: String,
    pub domain: String,
    pub site_id: u64,
    pub local: String,
}

pub const SMTP_PROBE_DOMAIN: &str = "lpanel-smtp-probe.invalid";

pub fn mail_apply_params(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<MailDomain, ResponseError> {
    let mut input: MailDomain = decode(params)?;
    username_at(&input.user, passwd)?;
    input.domain = normalize_domain(&input.domain)?;
    if !input.is_empty() {
        if input.domain == SMTP_PROBE_DOMAIN {
            return Err(invalid("domain is reserved for SMTP policy verification"));
        }
        domain_with_env(&input.domain, &read_env)?;
        for key in ["LPANEL_SMTP_FROM", "LPANEL_ADMIN_EMAIL"] {
            if let Ok(value) = read_env(key)
                && let Some((_, host)) = value.trim().rsplit_once('@')
                && normalize_domain(host.trim_end_matches('>'))
                    .is_ok_and(|host| host == input.domain)
            {
                return Err(invalid("domain is reserved for panel email"));
            }
        }
    }
    if input.site_id == 0
        || input.revision == 0
        || input.mail_quota_mb.is_some_and(|limit| limit > 1_048_576)
        || input.mailboxes.len() > MAX_ENTRIES
        || input.forwarders.len() > MAX_ENTRIES
    {
        return Err(invalid("invalid mail domain revision or entry count"));
    }

    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for mailbox in &mut input.mailboxes {
        local_part(&mailbox.local, false)?;
        if mailbox.local.len() + 1 + input.domain.len() > 254 {
            return Err(invalid("mailbox address is too long"));
        }
        if !names.insert(mailbox.local.clone())
            || !ids.insert(&mailbox.id)
            || !is_hex_id(&mailbox.id)
        {
            return Err(invalid("duplicate address or invalid mailbox ID"));
        }
        if !argon2id_hash(&mailbox.password_hash) || !(1..=MAX_QUOTA_MB).contains(&mailbox.quota_mb)
        {
            return Err(invalid("invalid mailbox password hash or quota"));
        }
        if let Some(spam) = &mut mailbox.spam {
            if !spam.allow.is_empty() {
                return Err(invalid(
                    "sender allow lists require trusted SMTP AUTH, which hosted mail does not configure",
                ));
            }
            spam.validate()?;
        }
        if let Some(message) = &mailbox.vacation
            && (message.trim().is_empty()
                || message.len() > 4096
                || message
                    .chars()
                    .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t')))
        {
            return Err(invalid("invalid vacation message"));
        }
    }
    let mailboxes = names.clone();
    let check_destination = |value: &mut String| {
        *value = destination(value)?;
        if let Some((local, domain)) = value.split_once('@')
            && domain == input.domain
        {
            let local = local.to_ascii_lowercase();
            let mailbox = local
                .split_once('+')
                .map_or(local.as_str(), |(name, _)| name);
            if !mailboxes.contains(mailbox) {
                return Err(invalid("a destination on this domain must be a mailbox"));
            }
            *value = format!("{local}@{domain}");
        }
        Ok(())
    };
    for forwarder in &mut input.forwarders {
        local_part(&forwarder.local, false)?;
        if forwarder.local.len() + 1 + input.domain.len() > 254 {
            return Err(invalid("forwarding address is too long"));
        }
        if !names.insert(forwarder.local.clone()) {
            return Err(invalid("duplicate mail address"));
        }
        check_destination(&mut forwarder.destination)?;
    }
    if let Some(value) = &mut input.catch_all {
        check_destination(value)?;
    }
    Ok(input)
}

pub fn mail_usage_params(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<MailUsage, ResponseError> {
    let mut input: MailUsage = decode(params)?;
    username_at(&input.user, passwd)?;
    input.domain = domain_with_env(&input.domain, read_env)?;
    local_part(&input.local, false)?;
    if input.site_id == 0 {
        return Err(invalid("invalid site ID"));
    }
    Ok(input)
}

fn decode<T: DeserializeOwned>(params: &Map<String, Value>) -> Result<T, ResponseError> {
    // Deserialization errors may contain values from secret fields.
    serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid mail parameters"))
}

fn local_part(value: &str, external: bool) -> Result<(), ResponseError> {
    if !value.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
        || value.len() > 64
        || value.ends_with('.')
        || value.contains("..")
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || b"._-".contains(&byte)
                || external && (byte.is_ascii_uppercase() || byte == b'+')
        })
    {
        return Err(invalid("invalid mail address local part"));
    }
    Ok(())
}

fn destination(value: &str) -> Result<String, ResponseError> {
    let (local, domain) = value
        .split_once('@')
        .ok_or_else(|| invalid("invalid destination address"))?;
    local_part(local, true)?;
    let domain = normalize_domain(domain)?;
    if local.len() + 1 + domain.len() > 254 {
        return Err(invalid("destination address is too long"));
    }
    Ok(format!("{local}@{domain}"))
}

fn argon2id_hash(value: &str) -> bool {
    let Some(encoded) = value.strip_prefix("$argon2id$v=19$m=65536,t=3,p=1$") else {
        return false;
    };
    let Some((salt, hash)) = encoded.split_once('$') else {
        return false;
    };
    salt.len() == 22
        && hash.len() == 43
        && salt
            .bytes()
            .chain(hash.bytes())
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn env(key: &str) -> Result<String, env::VarError> {
        Ok(format!(
            "{}.system.test",
            key.to_lowercase().replace('_', "-")
        ))
    }

    fn params() -> Map<String, Value> {
        json!({
            "user": "alice",
            "domain": "customer.example",
            "site_id": 1,
            "revision": 1,
            "mailboxes": [{
                "local": "hello",
                "id": "0123456789abcdef0123456789abcdef",
                "password_hash": format!("$argon2id$v=19$m=65536,t=3,p=1${}${}", "A".repeat(22), "A".repeat(43)),
                "vacation": "Away until next week",
                "quota_mb": 100,
            }],
            "forwarders": [{"local": "support", "destination": "hello@customer.example"}],
            "catch_all": "Archive+tag@bücher.example"
        }).as_object().unwrap().clone()
    }

    #[test]
    fn spam_policy_and_mailbox_rules_reject_untrusted_config_tokens() {
        let policy = |rbls| {
            json!({
                "revision": 1,
                "policy": { "enabled": true, "require_helo": true, "check_sender": true,
                    "check_recipient": true, "rbls": rbls, "account_rate": 60 },
            })
            .as_object()
            .unwrap()
            .clone()
        };
        assert!(spam_policy_params(&policy(json!(["zen.spamhaus.org"]))).is_ok());
        assert!(spam_policy_params(&policy(json!(["list.test, permit"]))).is_err());
        assert!(spam_policy_params(&policy(json!(["list.test", "LIST.TEST"]))).is_err());
        let passwd = tempfile::NamedTempFile::new().unwrap();
        let mut request = params();
        request["mailboxes"][0]["spam"] = json!({
            "threshold": 6, "move_to_junk": true,
            "allow": ["person@example.org"], "block": ["person@example.org"]
        });
        assert!(mail_apply_params(&request, passwd.path(), env).is_err());
        request["mailboxes"][0]["spam"]["allow"] = json!([]);
        request["mailboxes"][0]["spam"]["block"] = json!(["bad\"@example.org"]);
        assert!(mail_apply_params(&request, passwd.path(), env).is_err());
        request["mailboxes"][0]["spam"]["block"] = json!(["other@example.org"]);
        assert!(mail_apply_params(&request, passwd.path(), env).is_ok());
    }

    #[test]
    fn rejects_injections_duplicate_addresses_and_local_forwarding_loops() {
        let passwd = tempfile::NamedTempFile::new().unwrap();
        let valid = mail_apply_params(&params(), passwd.path(), env).unwrap();
        assert_eq!(
            valid.catch_all.as_deref(),
            Some("Archive+tag@xn--bcher-kva.example")
        );
        for (field, value) in [
            ("local", json!("../foo")),
            ("local", json!("bad\nmail")),
            ("local", json!("-anOption")),
            ("id", json!("../../../../etc/shadow")),
            ("password_hash", json!("hash:0:0")),
            ("vacation", json!("x\u{0}")),
            ("quota_mb", json!(0)),
        ] {
            let mut input = params();
            input["mailboxes"][0][field] = value;
            assert!(mail_apply_params(&input, passwd.path(), env).is_err());
        }
        let mut duplicate = params();
        duplicate["forwarders"][0]["local"] = json!("hello");
        assert!(mail_apply_params(&duplicate, passwd.path(), env).is_err());
        let mut loopback = params();
        loopback["catch_all"] = json!("support@customer.example");
        assert!(mail_apply_params(&loopback, passwd.path(), env).is_err());
        loopback["catch_all"] = json!("Hello+folder@customer.example");
        let valid = mail_apply_params(&loopback, passwd.path(), env).unwrap();
        assert_eq!(
            valid.catch_all.as_deref(),
            Some("hello+folder@customer.example")
        );
        let mut raw_path = params();
        raw_path.insert("path".into(), json!("/etc/shadow"));
        assert!(mail_apply_params(&raw_path, passwd.path(), env).is_err());
    }
}
