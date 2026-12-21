use std::{collections::HashSet, env, path::Path};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use crate::ResponseError;

use super::{domain_with_env, invalid, username_at};

pub const MAX_CRON_JOBS: usize = 20;
pub const MAX_SITE_RULES: usize = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteSelector {
    pub user: String,
    pub domain: String,
}

impl SiteSelector {
    pub fn validate(
        &mut self,
        passwd: &Path,
        read_env: impl Fn(&str) -> Result<String, env::VarError>,
    ) -> Result<(), ResponseError> {
        username_at(&self.user, passwd)?;
        self.domain = domain_with_env(&self.domain, read_env)?;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountSelector {
    pub user: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteUpdate {
    pub user: String,
    pub domain: String,
    pub revision: u64,
    pub redirects: Vec<Redirect>,
    pub errors: Vec<ErrorPage>,
    pub protection: Vec<ProtectionInput>,
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SiteRules {
    pub revision: u64,
    pub redirects: Vec<Redirect>,
    pub errors: Vec<ErrorPage>,
    pub protection: Vec<Protection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub import_hold: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_generation: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Protection {
    pub path: String,
    pub username: String,
    pub hash: String,
}

impl SiteRules {
    pub fn has_rules(&self) -> bool {
        !self.redirects.is_empty()
            || !self.errors.is_empty()
            || !self.protection.is_empty()
            || !self.denied.is_empty()
            || self.import_hold
    }

    pub fn validate(&self) -> Result<(), ResponseError> {
        if self
            .credential_generation
            .as_ref()
            .is_some_and(|generation| {
                generation.len() != 32
                    || !generation
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        {
            return Err(invalid("invalid credential generation"));
        }
        if self.denied.len() > MAX_SITE_RULES {
            return Err(invalid("too many denied directory paths"));
        }
        rebuild_protected_paths(&self.denied)?;
        let mut input = SiteUpdate {
            user: String::new(),
            domain: String::new(),
            revision: self.revision,
            redirects: self.redirects.clone(),
            errors: self.errors.clone(),
            protection: self
                .protection
                .iter()
                .map(|entry| ProtectionInput {
                    path: entry.path.clone(),
                    username: entry.username.clone(),
                    password: None,
                })
                .collect(),
        };
        site_rules(&mut input)?;
        if input.redirects != self.redirects
            || input
                .protection
                .iter()
                .zip(&self.protection)
                .any(|(normalized, entry)| {
                    normalized.path != entry.path || !credential_hash(&entry.hash)
                })
        {
            return Err(invalid("invalid saved site rules or directory credentials"));
        }
        Ok(())
    }
}

fn credential_hash(hash: &str) -> bool {
    let crypt_alphabet = |value: &str| {
        value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"./".contains(&b))
    };
    if let Some(data) = hash.strip_prefix("$6$") {
        let data = data.strip_prefix("rounds=5000$").unwrap_or(data);
        return data.split_once('$').is_some_and(|(salt, digest)| {
            (1..=16).contains(&salt.len())
                && digest.len() == 86
                && crypt_alphabet(salt)
                && crypt_alphabet(digest)
        });
    }
    ["$2y$10$", "$2b$10$", "$2a$10$"].iter().any(|prefix| {
        hash.strip_prefix(prefix)
            .is_some_and(|data| data.len() == 53 && crypt_alphabet(data))
    })
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    pub path: String,
    pub mode: RedirectMode,
    pub status: u16,
    pub target: String,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum RedirectMode {
    Exact,
    Prefix,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ErrorPage {
    pub status: u16,
    pub path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionInput {
    pub path: String,
    pub username: String,
    pub password: Option<String>,
}

pub fn params<T: DeserializeOwned>(value: &Map<String, Value>) -> Result<T, ResponseError> {
    // Deserializer errors may contain the password or other caller-supplied input.
    T::deserialize(Value::Object(value.clone()))
        .map_err(|_| invalid("invalid hosting tool parameters"))
}

pub fn site_rules(input: &mut SiteUpdate) -> Result<(), ResponseError> {
    if [
        input.redirects.len(),
        input.errors.len(),
        input.protection.len(),
    ]
    .into_iter()
    .any(|count| count > MAX_SITE_RULES)
    {
        return Err(invalid(
            "at most 10 rules of each type are allowed per site",
        ));
    }
    let mut redirects = HashSet::new();
    for rule in &mut input.redirects {
        site_path(&rule.path)?;
        if rule.mode == RedirectMode::Prefix {
            trim_trailing_slash(&mut rule.path);
        }
        if !matches!(rule.status, 301 | 302) || !redirect_target(&rule.target) {
            return Err(invalid(
                "use a 301 or 302 and a local path or HTTP(S) target without credentials",
            ));
        }
        if !redirects.insert((&rule.path, rule.mode)) {
            return Err(invalid("duplicate redirect path and match mode"));
        }
    }
    let mut errors = HashSet::new();
    for page in &input.errors {
        site_path(&page.path)?;
        if !(400..=599).contains(&page.status) || !errors.insert(page.status) {
            return Err(invalid("use a unique HTTP status from 400 to 599"));
        }
        if !static_error_page(&page.path) {
            return Err(invalid(
                "error page must be a .html, .htm or .txt URL path outside the PHP backup deny rule",
            ));
        }
    }
    let mut paths = HashSet::new();
    for rule in &mut input.protection {
        site_path(&rule.path)?;
        trim_trailing_slash(&mut rule.path);
        if !paths.insert(&rule.path) {
            return Err(invalid("duplicate protected directory"));
        }
        if rule.username.is_empty()
            || rule.username.len() > 32
            || !rule
                .username
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err(invalid(
                "use 1–32 letters, digits, dots, underscores or hyphens for the HTTP username",
            ));
        }
        if rule.password.as_ref().is_some_and(|password| {
            !(12..=72).contains(&password.len()) || password.chars().any(char::is_control)
        }) {
            return Err(invalid(
                "use a password of 12–72 UTF-8 bytes without control characters",
            ));
        }
    }
    Ok(())
}

pub(super) fn rebuild_protected_paths(paths: &[String]) -> Result<(), ResponseError> {
    // Legacy databases can still contain the old union of protected paths.
    let mut seen = HashSet::new();
    if paths.len() > 2 * MAX_SITE_RULES {
        return Err(invalid("too many protected directory paths"));
    }
    for path in paths {
        site_path(path)?;
        if (path.len() > 1 && path.ends_with('/')) || !seen.insert(path) {
            return Err(invalid(
                "protected directory paths must be unique and normalized",
            ));
        }
    }
    Ok(())
}

pub fn static_error_page(path: &str) -> bool {
    if site_path(path).is_err()
        || ![".html", ".htm", ".txt"]
            .iter()
            .any(|ext| path.ends_with(ext))
    {
        return false;
    }
    // Match the hosted nginx PHP backup guard on the final path component.
    let file = path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    !file.split('.').skip(1).any(|part| {
        let part = part.split('~').next().unwrap_or_default();
        matches!(part, "php" | "phar" | "phps" | "pht" | "phtm" | "phtml")
            || part.strip_prefix("php").is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
            })
    })
}

fn trim_trailing_slash(path: &mut String) {
    if path.len() > 1 && path.ends_with('/') {
        path.pop();
    }
}

fn site_path(path: &str) -> Result<(), ResponseError> {
    if path.len() > 200
        || !path.starts_with('/')
        || path.contains("//")
        || path.trim_matches('/').split('/').any(|part| {
            part.starts_with('.')
                || !part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
        })
    {
        return Err(invalid(
            "use a site URL path with letters, digits, hyphens, underscores, dots or tildes",
        ));
    }
    Ok(())
}

fn redirect_target(target: &str) -> bool {
    if target.len() > 512
        || !target
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~:/?&=+@%#!,()*[]".contains(&c))
    {
        return false;
    }
    if target.starts_with('/') {
        return !target.starts_with("//");
    }
    let Some(authority) = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
        .and_then(|rest| rest.split(['/', '?', '#']).next())
    else {
        return false;
    };
    !authority.is_empty()
        && !authority.contains('@')
        && url::Url::parse(target).is_ok_and(|parsed| parsed.has_host())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CronUpdate {
    pub user: String,
    pub revision: u64,
    pub limit: usize,
    pub recipient: Option<String>,
    pub jobs: Vec<CronJob>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CronJob {
    pub id: String,
    pub schedule: String,
    pub kind: CronKind,
    pub args: Vec<String>,
    pub mail_output: bool,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CronKind {
    Php { php_version: String, script: String },
    Script { path: String },
}

impl CronKind {
    pub fn path(&self) -> &str {
        match self {
            Self::Php { script, .. } => script,
            Self::Script { path } => path,
        }
    }

    pub fn validate(&self) -> Result<(), ResponseError> {
        if let Self::Php { php_version, .. } = self {
            super::php_version_name(php_version)?;
        }
        if !cron_relative_path(self.path()) {
            return Err(invalid("use a file path relative to the account home"));
        }
        if let Self::Script { path } = self
            && matches!(
                path.rsplit('/').next().unwrap_or_default(),
                "sh" | "bash" | "dash" | "zsh" | "ash" | "ksh" | "fish" | "env" | "busybox"
            )
        {
            return Err(invalid("choose an account-owned native executable"));
        }
        Ok(())
    }
}

fn cron_relative_path(path: &str) -> bool {
    path.len() <= 512
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && !part.chars().any(char::is_control)
                && !part.contains('\\')
        })
}

pub fn cron_args(args: &[String]) -> bool {
    args.len() <= 15
        && args.iter().map(String::len).sum::<usize>() <= 512
        && !args.iter().any(|arg| arg.chars().any(char::is_control))
}

impl CronUpdate {
    pub fn validate(&self, passwd: &Path) -> Result<(), ResponseError> {
        username_at(&self.user, passwd)?;
        if self.limit > MAX_CRON_JOBS || self.jobs.len() > MAX_CRON_JOBS {
            return Err(invalid("at most 20 cron jobs are allowed per account"));
        }
        if self
            .recipient
            .as_deref()
            .is_some_and(|value| !mailbox(value))
            || (self.recipient.is_none() && self.jobs.iter().any(|job| job.mail_output))
        {
            return Err(invalid(
                "cron output requires a verified ASCII email address",
            ));
        }
        let mut ids = HashSet::new();
        for job in &self.jobs {
            if job.id.len() != 32
                || !job
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                || !ids.insert(&job.id)
            {
                return Err(invalid(
                    "cron jobs require unique lowercase hexadecimal IDs",
                ));
            }
            job.kind.validate()?;
            if !cron_args(&job.args) {
                return Err(invalid("use up to 15 separate arguments (512 bytes total)"));
            }
            Schedule::parse(&job.schedule)?;
        }
        Ok(())
    }
}

fn mailbox(value: &str) -> bool {
    // Signup requires a canonical ASCII addr-spec and no whitespace.
    fn dot_atom(value: &str) -> bool {
        value.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte)
                })
        })
    }
    fn quoted_local(value: &str) -> bool {
        let Some(value) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
            return false;
        };
        let mut escaped = false;
        for byte in value.bytes() {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                return false;
            }
        }
        !value.is_empty() && !escaped
    }
    value.bytes().all(|byte| byte.is_ascii_graphic())
        && value.split_once('@').is_some_and(|(local, host)| {
            (dot_atom(local) || quoted_local(local))
                && (dot_atom(host)
                    || host
                        .strip_prefix('[')
                        .and_then(|value| value.strip_suffix(']'))
                        .is_some_and(|literal| {
                            !literal.is_empty()
                                && literal.bytes().all(|byte| {
                                    (b'!'..=b'Z').contains(&byte) || (b'^'..=b'~').contains(&byte)
                                })
                        }))
                && !host.contains('@')
        })
}

pub struct Schedule {
    fields: [u64; 5],
    wildcard_day: bool,
    wildcard_weekday: bool,
}

impl Schedule {
    pub fn parse(value: &str) -> Result<Self, ResponseError> {
        const INVALID: &str = "use five numeric cron fields with lists, ranges and steps";
        if value.len() > 96
            || !value
                .bytes()
                .all(|c| c.is_ascii_digit() || b" */,-".contains(&c))
        {
            return Err(invalid(INVALID));
        }
        let parts: Vec<_> = value.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = parts.as_slice() else {
            return Err(invalid(INVALID));
        };
        let mut fields = [0; 5];
        for (index, (part, min, max)) in [
            (*minute, 0, 59),
            (*hour, 0, 23),
            (*day, 1, 31),
            (*month, 1, 12),
            (*weekday, 0, 7),
        ]
        .into_iter()
        .enumerate()
        {
            fields[index] = parse_field(part, min, max).ok_or_else(|| invalid(INVALID))?;
        }
        if fields[4] & (1 << 7) != 0 {
            fields[4] |= 1;
        }
        Ok(Self {
            fields,
            wildcard_day: day.starts_with('*'),
            wildcard_weekday: weekday.starts_with('*'),
        })
    }

    pub fn matches(&self, [minute, hour, day, month, weekday]: [u8; 5]) -> bool {
        let matched =
            |index: usize, value: u8| value < 64 && self.fields[index] & (1 << value) != 0;
        matched(0, minute)
            && matched(1, hour)
            && matched(3, month)
            && if self.wildcard_day || self.wildcard_weekday {
                matched(2, day) && matched(4, weekday)
            } else {
                matched(2, day) || matched(4, weekday)
            }
    }
}

fn parse_field(source: &str, min: u8, max: u8) -> Option<u64> {
    let mut bits = 0;
    for item in source.split(',') {
        let (base, step) = match item.split_once('/') {
            Some((base, step)) => (base, step.parse::<usize>().ok()?),
            None => (item, 1),
        };
        if step == 0 || step > usize::from(max - min + 1) {
            return None;
        }
        let (first, last) = match base {
            "*" => (min, max),
            _ => match base.split_once('-') {
                Some((start, end)) => (start.parse().ok()?, end.parse().ok()?),
                None if !item.contains('/') => {
                    let value = base.parse().ok()?;
                    (value, value)
                }
                None => return None,
            },
        };
        if first < min || last > max || first > last {
            return None;
        }
        for value in (first..=last).step_by(step) {
            bits |= 1 << value;
        }
    }
    Some(bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_validates_field_ranges_and_uses_day_or_weekday() {
        let schedule = Schedule::parse("*/15 2-3 12 1,2 7").unwrap();
        assert!(schedule.matches([15, 2, 12, 1, 4]));
        assert!(schedule.matches([30, 3, 13, 2, 0]));
        assert!(!schedule.matches([30, 3, 13, 2, 1]));
        assert!(!schedule.matches([31, 3, 12, 2, 0]));
        assert!(
            !Schedule::parse("* * * * 1")
                .unwrap()
                .matches([0, 0, 1, 1, 2])
        );
        for invalid in [
            "@daily",
            "* * * * *\nMAILTO=x",
            "*/0 * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 8",
            "10-5 * * * *",
            "1,,2 * * * *",
            "* * * * * root",
        ] {
            assert!(Schedule::parse(invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn site_rules_reject_nginx_syntax_traversal_and_ambiguous_redirects() {
        for invalid in [
            "//other.example/",
            "https://name:secret@example.com",
            "https://@example.com",
            "https:///example.com",
            "https://?example.com",
            "https://example.com\\/",
            "https://example.com/$uri",
            "/ok; return 200",
            "/ok\"",
            "/ok\ninclude",
            "javascript:alert(1)",
        ] {
            assert!(!redirect_target(invalid), "accepted {invalid}");
        }
        for valid in [
            "/new?tab=a&x=b#details",
            "https://example.com:8443/new",
            "https://example.com?email=name@example.com",
            "http://[2001:db8::1]/",
        ] {
            assert!(redirect_target(valid), "rejected {valid}");
        }
        for invalid in [
            "/../private",
            "/secret//file",
            "/.hidden",
            "/x%2f..",
            "/x$uri",
            "/x;",
            "/x\\",
            "/x\n",
        ] {
            assert!(site_path(invalid).is_err(), "accepted {invalid}");
        }
        assert!(site_path("/").is_ok());
        assert!(site_path("/reports.v2/html/404.html").is_ok());
    }

    #[test]
    fn rejects_over_limit_rules_and_password_file_injection() {
        let mut input = SiteUpdate {
            user: "alice".into(),
            domain: "example.com".into(),
            revision: 0,
            redirects: Vec::new(),
            errors: vec![
                ErrorPage {
                    status: 404,
                    path: "/404.html".into()
                };
                11
            ],
            protection: Vec::new(),
        };
        assert!(site_rules(&mut input).is_err());
        input.errors.truncate(1);
        input.errors[0].path = "/danger.php".into();
        assert!(site_rules(&mut input).is_err());
        input.errors.clear();
        input.protection.push(ProtectionInput {
            path: "/private/".into(),
            username: "guest:x".into(),
            password: Some("long enough password".into()),
        });
        assert!(site_rules(&mut input).is_err());
        input.protection[0].username = "guest".into();
        input.protection[0].password = Some("あ".repeat(25));
        assert!(site_rules(&mut input).is_err());
        input.protection[0].password = Some("long enough password".into());
        site_rules(&mut input).unwrap();
        assert_eq!(input.protection[0].path, "/private");
    }

    #[test]
    fn custom_error_files_cannot_override_the_php_backup_guard() {
        for path in [
            "/errors/config.php.txt",
            "/index.PHp83~old.html",
            "/errors/data.PhAr.html",
            "/errors/admin.pHtMl~.txt",
            "/errors/.private.html",
        ] {
            assert!(!static_error_page(path), "{path}");
        }
        assert!(static_error_page("/manual.php/404.html"));
        assert!(static_error_page("/details~php.html"));
        assert!(static_error_page("/guide.phpinfo.txt"));
    }

    #[test]
    fn cron_paths_and_recipients() {
        for name in ["bin/backup", ".local/bin/task", "jobs/run php.php"] {
            assert!(cron_relative_path(name), "{name}");
        }
        for name in [
            "/usr/bin/php",
            "home//job",
            "../php",
            "jobs/../php",
            "./job",
            "",
        ] {
            assert!(!cron_relative_path(name), "{name}");
        }
        assert!(mailbox("o'connor+cron@example.com"));
        assert!(!mailbox("one,two@example.com"));
        assert!(!mailbox("name@example.com\nBcc:evil@example.com"));
    }
}
