pub mod app_store;
pub mod dns;
pub mod ftp;
pub mod hosted_runtime;

use std::{
    cell::OnceCell,
    env, fs,
    io::{self, BufRead, BufReader},
    path::Path,
};

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{ErrorCode, ResponseError};

pub mod cpanel;
pub mod files;
mod firewall;
pub mod git;
pub mod hosting_tools;
pub mod images;
pub mod page_cache;
pub mod remote_mysql;
pub mod site_copy;
pub mod waf;
pub mod webmail;
pub use firewall::*;
mod mail;
pub use mail::*;
mod backup;
pub use backup::*;

const RESERVED_USERS: &[&str] = &[
    "root",
    "admin",
    "www-data",
    "nginx",
    "mysql",
    "lpanel",
    "postfix",
    "lpanel-webmail",
];
const LANDING_DOMAIN: &str = "LPANEL_LANDING_DOMAIN";
// Older installs serve admin on the panel domain. Only author installs have an account portal.
const SYSTEM_DOMAIN_VARS: [(&str, bool); 6] = [
    ("LPANEL_PANEL_DOMAIN", true),
    ("LPANEL_MAIL_HOST", true),
    (LANDING_DOMAIN, true),
    ("LPANEL_ADMIN_DOMAIN", false),
    ("LPANEL_ACCOUNT_PORTAL_DOMAIN", false),
    ("LPANEL_AUTHOR_DOMAIN", false),
];

pub fn ping_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "system.ping requires an empty params object")
}

pub fn system_info_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "system.info requires an empty params object")
}

pub fn monitoring_sample_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "monitoring.sample requires an empty params object")
}

pub fn journal_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= 512
        && cursor
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'=' | b';' | b'-' | b'_'))
}

pub fn login_event_params(params: &Map<String, Value>) -> Result<Option<&str>, ResponseError> {
    match params.get("cursor") {
        None if params.is_empty() => Ok(None),
        Some(Value::String(cursor)) if params.len() == 1 && journal_cursor(cursor) => {
            Ok(Some(cursor))
        }
        _ => Err(invalid("expected only an optional journal cursor")),
    }
}

#[derive(Default, Serialize)]
pub struct RebuildState {
    pub accounts: Vec<RebuildAccount>,
    pub sites: Vec<RebuildSite>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RebuildAccount {
    pub user: String,
    pub suspended: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RebuildSite {
    pub user: String,
    pub domain: String,
    pub php: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_tools: Option<hosting_tools::SiteRules>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<waf::Policy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_cache_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub page_cache_wordpress: bool,
}

pub enum RebuildInput<'a> {
    Inline(RebuildState),
    Session(&'a str),
}

pub fn rebuild_input_params(
    params: &Map<String, Value>,
) -> Result<(bool, RebuildInput<'_>), ResponseError> {
    let dry_run = match params.get("dry_run") {
        Some(value) => value
            .as_bool()
            .ok_or_else(|| invalid("dry_run: expected a boolean"))?,
        None => false,
    };
    let fields = params.len() - usize::from(params.contains_key("dry_run"));
    if params.contains_key("session_id") {
        if fields != 1 {
            return Err(invalid("expected only session_id and optional dry_run"));
        }
        return Ok((dry_run, RebuildInput::Session(rebuild_session_id(params)?)));
    }
    if fields != 2 {
        return Err(invalid(
            "expected only accounts, sites and optional dry_run",
        ));
    }
    Ok((dry_run, RebuildInput::Inline(rebuild_state(params)?)))
}

pub fn rebuild_begin_params(params: &Map<String, Value>) -> Result<u32, ResponseError> {
    params
        .get("chunks")
        .filter(|_| params.len() == 1)
        .and_then(Value::as_u64)
        .and_then(|chunks| u32::try_from(chunks).ok())
        .filter(|&chunks| chunks > 0)
        .ok_or_else(|| invalid("expected only a positive integer chunks parameter"))
}

pub fn rebuild_append_params(
    params: &Map<String, Value>,
) -> Result<(&str, u32, RebuildState), ResponseError> {
    if params.len() != 4 {
        return Err(invalid(
            "expected only session_id, index, accounts and sites parameters",
        ));
    }
    let session_id = rebuild_session_id(params)?;
    let index = params
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|index| u32::try_from(index).ok())
        .ok_or_else(|| invalid("index: expected a nonnegative integer"))?;
    let state = rebuild_state(params)?;
    for account in &state.accounts {
        account_name(&account.user)?;
    }
    for site in &state.sites {
        account_name(&site.user)?;
        normalize_domain(&site.domain)?;
        for alias in site.aliases.iter().chain(&site.pointers) {
            normalize_domain(alias)?;
        }
        php_version_name(&site.php)?;
    }
    Ok((session_id, index, state))
}

fn rebuild_session_id(params: &Map<String, Value>) -> Result<&str, ResponseError> {
    hex_id(
        params.get("session_id"),
        "session_id: expected a 32-character lowercase hex string",
    )
}

fn hex_id<'a>(value: Option<&'a Value>, message: &'static str) -> Result<&'a str, ResponseError> {
    value
        .and_then(Value::as_str)
        .filter(|id| is_hex_id(id))
        .ok_or_else(|| invalid(message))
}

fn is_hex_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn rebuild_state(params: &Map<String, Value>) -> Result<RebuildState, ResponseError> {
    let sites: Vec<RebuildSite> = rebuild_entries(params, "sites")?;
    for site in &sites {
        hosting_tools::rebuild_protected_paths(&site.protected_paths)?;
        if let Some(policy) = &site.waf {
            policy.validate()?;
        }
    }
    Ok(RebuildState {
        accounts: rebuild_entries(params, "accounts")?,
        sites,
    })
}

fn rebuild_entries<'a, T: Deserialize<'a>>(
    params: &'a Map<String, Value>,
    key: &str,
) -> Result<Vec<T>, ResponseError> {
    let entries = params
        .get(key)
        // Serde also accepts positional arrays for structs.
        .filter(|value| {
            value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_object))
        })
        .ok_or_else(|| {
            ResponseError::new(
                ErrorCode::Validation,
                format!("{key}: expected an array of objects"),
            )
        })?;
    // Serde's error can contain values and field names from the request.
    Vec::deserialize(entries).map_err(|_| {
        ResponseError::new(
            ErrorCode::Validation,
            format!("{key}: invalid rebuild entry"),
        )
    })
}

pub fn update_check_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "update.check requires an empty params object")
}

pub fn update_apply_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "update.apply requires an empty params object")
}

pub fn license_store_token_params(params: &Map<String, Value>) -> Result<&Value, ResponseError> {
    let stats = params
        .get("stats")
        .filter(|_| params.len() == 1)
        .ok_or_else(|| invalid("expected only a stats object"))?;
    let counts = stats
        .as_object()
        .filter(|counts| counts.len() == 4)
        .ok_or_else(|| invalid("expected accounts, sites, apps and servers counts"))?;
    for name in ["accounts", "sites", "apps", "servers"] {
        if !counts
            .get(name)
            .and_then(Value::as_i64)
            .is_some_and(|count| count >= 0)
        {
            return Err(invalid("license statistics must be nonnegative integers"));
        }
    }
    Ok(stats)
}

pub fn license_token_shape(token: &str) -> Result<(), ResponseError> {
    if token.len() <= 16384 {
        let mut segments = token.split('.');
        let valid_segment = |segment: &str| {
            !segment.is_empty()
                && segment.len() % 4 != 1
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        };
        if segments.next().is_some_and(valid_segment)
            && segments.next().is_some_and(valid_segment)
            && segments
                .next()
                .is_some_and(|signature| signature.len() == 86 && valid_segment(signature))
            && segments.next().is_none()
        {
            return Ok(());
        }
    }
    Err(invalid("expected a compact Ed25519 JWS of at most 16 KiB"))
}

pub fn tools_ensure_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "tools.ensure requires an empty params object")
}

pub fn phpmyadmin_install_params(params: &Map<String, Value>) -> Result<&str, ResponseError> {
    let version = params
        .get("version")
        .filter(|_| params.len() == 1)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected only a string version parameter"))?;
    phpmyadmin_version(version)?;
    Ok(version)
}

pub fn phpmyadmin_status_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "tools.phpmyadmin.status takes no parameters")
}

pub fn php_list_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "php.list takes no parameters")
}

pub fn ssh_component_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "the SSH component operation takes no parameters")
}

pub fn php_enable_source_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "php.enable_source takes no parameters")
}

pub fn php_manage_version_params(params: &Map<String, Value>) -> Result<&str, ResponseError> {
    let Some(Value::String(version)) = params.get("version").filter(|_| params.len() == 1) else {
        return Err(invalid("expected only a string version parameter"));
    };
    php_manage_version(version)
}

pub fn php_install_params(
    params: &Map<String, Value>,
) -> Result<(&str, Option<&str>), ResponseError> {
    let Some(Value::String(version)) = params.get("version") else {
        return Err(invalid("expected a string version parameter"));
    };
    let digest = match params.get("confirmation_digest") {
        None if params.len() == 1 => None,
        Some(Value::String(digest))
            if params.len() == 2
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Some(digest.as_str())
        }
        _ => return Err(invalid("expected a SHA-256 confirmation digest")),
    };
    Ok((php_manage_version(version)?, digest))
}

fn php_manage_version(version: &str) -> Result<&str, ResponseError> {
    php_version_name(version)?;
    if version.len() > 7 {
        return Err(invalid("php: expected a major.minor version"));
    }
    Ok(version)
}

pub fn phpmyadmin_version(version: &str) -> Result<(), ResponseError> {
    stable_release_version(version)
}

pub fn stable_release_version(version: &str) -> Result<(), ResponseError> {
    let parts = version.split('.');
    if version.len() <= 32
        && parts.clone().count() == 3
        && parts.into_iter().all(|part| {
            !part.is_empty()
                && (part.len() == 1 || !part.starts_with('0'))
                && part.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        Ok(())
    } else {
        Err(invalid(
            "version: expected a stable major.minor.patch release",
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppInstallSite {
    pub user: String,
    pub domain: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppInstallParams {
    pub site_id: AppInstallSite,
    pub app: String,
    pub version: String,
    pub path: String,
    pub db_name: String,
    pub admin_user: String,
    pub admin_email: String,
    pub locale: String,
    #[serde(default = "default_db_user_connections")]
    pub max_user_connections: u16,
    #[serde(default)]
    pub load_balanced: bool,
    #[serde(default)]
    pub queue_worker: bool,
    pub queue_limits: Option<AppQueueLimits>,
    pub request_id: Option<String>,
    pub dispatch_deadline_ns: Option<std::num::NonZeroU64>,
    pub wordpress_extensions: Option<WordPressExtensions>,
    pub wordpress_copy: Option<WordPressCopy>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WordPressCopyMode {
    Clone,
    Staging,
    Push,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WordPressCopy {
    pub mode: WordPressCopyMode,
    pub source_domain: String,
    pub installation_id: String,
    #[serde(default)]
    pub backup_databases: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WordPressExtensions {
    pub plugins: Vec<String>,
    pub theme: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppQueueLimits {
    pub memory_mb: u32,
    pub cpu_percent: u32,
    pub tasks_max: u32,
}

impl AppQueueLimits {
    pub fn validate(self) -> Result<(), ResponseError> {
        if self.memory_mb == 0 || self.cpu_percent == 0 || self.tasks_max == 0 {
            return Err(invalid("queue_limits: all plan limits must be positive"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AppUpdateRecipe {
    WordPress,
    Joomla,
    Laravel,
}

pub fn appinstall_params(
    params: Map<String, Value>,
    passwd_path: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<AppInstallParams, ResponseError> {
    if !params.get("site_id").is_some_and(Value::is_object) {
        return Err(invalid(
            "site_id: expected an object containing user and domain",
        ));
    }
    let mut input: AppInstallParams = serde_json::from_value(Value::Object(params))
        .map_err(|_| invalid("invalid appinstall.run parameters"))?;
    validate_db_user_connections(u64::from(input.max_user_connections))?;
    validate_app_site(&mut input.site_id, &input.path, passwd_path, &read_env)?;
    if let Some(id) = &input.request_id {
        appinstall_request_id(id)?;
    }
    if !matches!(input.app.as_str(), "wordpress" | "laravel" | "joomla") {
        return Err(invalid("app: unknown quick app"));
    }
    match input.app.as_str() {
        "laravel" => {
            composer_constraint(&input.version)?;
            input
                .queue_limits
                .ok_or_else(|| invalid("queue_limits: Laravel requires hosting plan limits"))?
                .validate()?;
        }
        "wordpress" => {
            if input.version.split('.').count() == 2 {
                stable_release_version(&format!("{}.0", input.version))?;
            } else {
                stable_release_version(&input.version)?;
                if input.version.ends_with(".0") {
                    input.version.truncate(input.version.len() - 2);
                }
            }
        }
        _ => stable_release_version(&input.version)?,
    }
    if input.app != "laravel" {
        if input.queue_worker {
            return Err(invalid("queue_worker: only supported for Laravel"));
        }
        if input.queue_limits.is_some() {
            return Err(invalid("queue_limits: only supported for Laravel"));
        }
    }
    if input.app != "wordpress" && input.load_balanced {
        return Err(invalid("load_balanced: supported only for WordPress"));
    }
    if let Some(set) = &input.wordpress_extensions
        && (input.app != "wordpress"
            || set.plugins.len() > 5
            || set.plugins.is_empty() && set.theme.is_none()
            || set
                .plugins
                .iter()
                .enumerate()
                .any(|(index, slug)| !wordpress_slug(slug) || set.plugins[..index].contains(slug))
            || set
                .theme
                .as_deref()
                .is_some_and(|slug| !wordpress_slug(slug)))
    {
        return Err(invalid(
            "wordpress_extensions: invalid WordPress extension set",
        ));
    }
    if let Some(copy) = &mut input.wordpress_copy {
        let mut source = AppInstallSite {
            user: input.site_id.user.clone(),
            domain: copy.source_domain.clone(),
        };
        validate_app_site(&mut source, "/", passwd_path, &read_env)?;
        copy.source_domain = source.domain;
        wordpress_installation_id(&copy.installation_id)?;
        let destination = &input.site_id.domain;
        let subdomain = |child: &str, parent: &str| {
            child
                .strip_suffix(parent)
                .is_some_and(|prefix| prefix.ends_with('.'))
        };
        if input.app != "wordpress"
            || input.path != "/"
            || input.load_balanced
            || input.wordpress_extensions.is_some()
            || copy.source_domain == *destination
            || match copy.mode {
                WordPressCopyMode::Clone => !copy.backup_databases.is_empty(),
                WordPressCopyMode::Staging => {
                    !copy.backup_databases.is_empty()
                        || !subdomain(destination, &copy.source_domain)
                }
                WordPressCopyMode::Push => {
                    copy.backup_databases.is_empty()
                        || copy.backup_databases.len() > 256
                        || !subdomain(&copy.source_domain, destination)
                }
            }
        {
            return Err(invalid(
                "wordpress_copy: invalid WordPress copy destination or mode",
            ));
        }
        for name in &copy.backup_databases {
            db_identifier(&input.site_id.user, name)?;
        }
    }
    db_identifier(&input.site_id.user, &input.db_name)?;
    if !short_token(&input.admin_user, 60, b"_.-")
        || !input.admin_user.as_bytes()[0].is_ascii_alphanumeric()
    {
        return Err(invalid("admin_user: invalid account name"));
    }
    let (local, domain) = input.admin_email.split_once('@').unwrap_or_default();
    if input.admin_email.len() > 254
        || !short_token(local, 64, b"_.+-")
        || !local.as_bytes()[0].is_ascii_alphanumeric()
        || normalize_domain(domain).as_deref().ok() != Some(domain)
    {
        return Err(invalid("admin_email: invalid email address"));
    }
    appinstall_locale(&input.locale)?;
    Ok(input)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppInstallStatus {
    pub site_id: AppInstallSite,
    pub path: String,
    pub request_id: String,
}

pub fn appinstall_status(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<AppInstallStatus, ResponseError> {
    let mut input: AppInstallStatus = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid appinstall.status parameters"))?;
    validate_app_site(&mut input.site_id, &input.path, passwd, &read_env)?;
    appinstall_request_id(&input.request_id)?;
    Ok(input)
}

fn appinstall_request_id(id: &str) -> Result<(), ResponseError> {
    if is_hex_id(id) {
        Ok(())
    } else {
        Err(invalid("request_id: expected 32 lowercase hex digits"))
    }
}

pub fn appinstall_retained<'a>(
    params: &'a Map<String, Value>,
    passwd: &Path,
    delete: bool,
) -> Result<(&'a str, Option<&'a str>), ResponseError> {
    let user = account_user_param(params, passwd)?;
    if !delete && params.len() == 1 {
        return Ok((user, None));
    }
    if delete
        && params.len() == 2
        && let Some(id) = params.get("id").and_then(Value::as_str)
    {
        appinstall_request_id(id)?;
        return Ok((user, Some(id)));
    }
    Err(invalid("invalid retained application tree parameters"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppQueueWorkerParams {
    pub site_id: AppInstallSite,
    pub enabled: bool,
}

pub fn app_queue_worker_params(
    params: &Map<String, Value>,
    passwd_path: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<AppQueueWorkerParams, ResponseError> {
    if !params.get("site_id").is_some_and(Value::is_object) {
        return Err(invalid(
            "site_id: expected an object containing user and domain",
        ));
    }
    let mut input: AppQueueWorkerParams = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid appinstall.set_queue_worker parameters"))?;
    username_at(&input.site_id.user, passwd_path)?;
    input.site_id.domain = domain_with_env(&input.site_id.domain, read_env)?;
    Ok(input)
}

fn composer_constraint(value: &str) -> Result<(), ResponseError> {
    // Composer checks the constraint grammar. Keep the wire value limited
    // to numeric versions, wildcards and operators.
    if value.len() <= 128
        && value
            .bytes()
            .any(|byte| byte.is_ascii_digit() || b"*xX".contains(&byte))
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || b".*xX^~<>=!| ,-".contains(&byte))
    {
        Ok(())
    } else {
        Err(invalid("version: expected a Composer version constraint"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppInstallTarget {
    pub site_id: AppInstallSite,
    pub path: String,
    pub app: Option<AppUpdateRecipe>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppInstallSelection {
    pub site_id: AppInstallSite,
    pub path: Option<String>,
    pub installation_id: Option<String>,
}

pub fn appinstall_selection(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
    require_target: bool,
) -> Result<AppInstallSelection, ResponseError> {
    let mut input: AppInstallSelection = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid installed app selection"))?;
    let targets = usize::from(input.path.is_some()) + usize::from(input.installation_id.is_some());
    if targets != usize::from(require_target) {
        return Err(invalid("unexpected installed app target"));
    }
    if let Some(id) = &input.installation_id {
        wordpress_installation_id(id)?;
    }
    validate_app_site(
        &mut input.site_id,
        input.path.as_deref().unwrap_or("/"),
        passwd,
        &read_env,
    )?;
    Ok(input)
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WordPressSchedule {
    Daily,
    Weekly,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WordPressExtension {
    Plugin,
    Theme,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum WordPressAction {
    Prepare {},
    UpdateCore {
        #[serde(default)]
        minor_only: bool,
    },
    DisableNativeUpdates {},
    ObjectCacheEnable {},
    ObjectCacheDisable {},
    ObjectCacheFlush {},
    Install {
        kind: WordPressExtension,
        slug: String,
    },
    Update {
        kind: WordPressExtension,
        slug: String,
    },
    Activate {
        kind: WordPressExtension,
        slug: String,
    },
    Deactivate {
        slug: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WordPressTarget {
    pub site_id: AppInstallSite,
    pub installation_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WordPressManage {
    #[serde(default)]
    pub operation_id: Option<u64>,
    pub site_id: AppInstallSite,
    pub installation_id: String,
    pub change: WordPressAction,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WordPressJob {
    pub site_id: AppInstallSite,
    pub operation_id: u64,
}

pub fn wordpress_job(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<WordPressJob, ResponseError> {
    let mut input: WordPressJob = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid wordpress.status parameters"))?;
    validate_app_site(&mut input.site_id, "/", passwd, &read_env)?;
    Ok(input)
}

pub fn wordpress_target(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<WordPressTarget, ResponseError> {
    let mut input: WordPressTarget = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid wordpress.inspect parameters"))?;
    validate_app_site(&mut input.site_id, "/", passwd, &read_env)?;
    wordpress_installation_id(&input.installation_id)?;
    Ok(input)
}

fn wordpress_installation_id(id: &str) -> Result<(), ResponseError> {
    if id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(invalid(
            "installation_id: expected a WordPress installation identifier",
        ))
    }
}

pub fn wordpress_slug(slug: &str) -> bool {
    short_token(slug, 100, b"_-")
        && slug.as_bytes()[0].is_ascii_alphanumeric()
        && slug.bytes().all(|byte| !byte.is_ascii_uppercase())
}

pub fn wordpress_manage(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<WordPressManage, ResponseError> {
    let mut input: WordPressManage = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid wordpress.manage parameters"))?;
    validate_app_site(&mut input.site_id, "/", passwd, &read_env)?;
    wordpress_installation_id(&input.installation_id)?;
    match &input.change {
        WordPressAction::Install { slug, .. }
        | WordPressAction::Update { slug, .. }
        | WordPressAction::Activate { slug, .. }
        | WordPressAction::Deactivate { slug }
            if !wordpress_slug(slug) =>
        {
            Err(invalid("slug: expected a WordPress extension identifier"))
        }
        _ => Ok(input),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppInstallSchedule {
    pub site_id: AppInstallSite,
    pub path: String,
    pub schedule: Option<WordPressSchedule>,
}

pub fn appinstall_target(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<AppInstallTarget, ResponseError> {
    if !params.get("site_id").is_some_and(Value::is_object) {
        return Err(invalid(
            "site_id: expected an object containing user and domain",
        ));
    }
    let mut input: AppInstallTarget = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid appinstall.update parameters"))?;
    validate_app_site(&mut input.site_id, &input.path, passwd, &read_env)?;
    Ok(input)
}

pub fn appinstall_schedule(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<AppInstallSchedule, ResponseError> {
    if !params.contains_key("schedule") {
        return Err(invalid("schedule: expected daily, weekly, or null"));
    }
    let mut input: AppInstallSchedule = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid appinstall.set_schedule parameters"))?;
    validate_app_site(&mut input.site_id, &input.path, passwd, &read_env)?;
    Ok(input)
}

pub fn appinstall_private_ip(value: &str) -> Option<std::net::Ipv4Addr> {
    let ip = value.parse::<std::net::Ipv4Addr>().ok()?;
    let [first, second, ..] = ip.octets();
    // Match the installer, which also treats shared IPv4 address space as private.
    (ip.is_private() || (first == 100 && (64..=127).contains(&second))).then_some(ip)
}

fn validate_app_site(
    site: &mut AppInstallSite,
    path: &str,
    passwd: &Path,
    read_env: &impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<(), ResponseError> {
    username_at(&site.user, passwd)?;
    site.domain = domain_with_env(&site.domain, read_env)?;
    appinstall_path(path)
}

pub fn appinstall_locale(locale: &str) -> Result<(), ResponseError> {
    if short_token(locale, 32, b"_-") && locale.as_bytes()[0].is_ascii_alphabetic() {
        Ok(())
    } else {
        Err(invalid("locale: invalid locale"))
    }
}

pub fn appinstall_path(path: &str) -> Result<(), ResponseError> {
    if path == "/" {
        return Ok(());
    }
    let valid = path.strip_prefix('/').is_some_and(|relative| {
        relative.len() <= 200
            && relative.split('/').all(|part| {
                short_token(part, 64, b"_-") && part.as_bytes()[0].is_ascii_alphanumeric()
            })
    });
    if valid {
        Ok(())
    } else {
        Err(invalid("path: expected / or an absolute URL subfolder"))
    }
}

pub fn appinstall_password(app: &str, password: &str) -> Result<(), ResponseError> {
    let max = if app == "joomla" { 72 } else { 128 };
    if (12..=max).contains(&password.len()) && !password.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(ResponseError::new(
            ErrorCode::Validation,
            format!("admin password: expected 12–{max} bytes without control characters"),
        ))
    }
}

fn short_token(value: &str, max: usize, extra: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

pub fn ca_pin_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "pki.ca_pin requires an empty params object")
}

pub fn sign_node_csr_params(params: &Map<String, Value>) -> Result<(&str, &str), ResponseError> {
    let (Some(Value::String(name)), Some(Value::String(csr_pem))) =
        (params.get("name"), params.get("csr_pem"))
    else {
        return Err(invalid("expected string name and csr_pem parameters"));
    };
    if params.len() != 2 {
        return Err(invalid("expected only name and csr_pem parameters"));
    }
    node_name(name)?;
    if csr_pem.is_empty() || csr_pem.len() > 16 * 1024 {
        return Err(invalid("csr_pem: expected a PEM request of at most 16 KiB"));
    }
    Ok((name, csr_pem))
}

pub fn node_name(name: &str) -> Result<(), ResponseError> {
    // Match the name accepted by the installer before it generates the node CSR.
    let bytes = name.as_bytes();
    if !(1..=32).contains(&bytes.len())
        || !is_lowercase_alphanumeric(bytes[0])
        || !is_lowercase_alphanumeric(bytes[bytes.len() - 1])
        || !bytes
            .iter()
            .all(|&byte| is_lowercase_alphanumeric(byte) || byte == b'-')
    {
        return Err(invalid("name: invalid node name"));
    }
    Ok(())
}

fn empty_params(params: &Map<String, Value>, message: &'static str) -> Result<(), ResponseError> {
    if params.is_empty() {
        Ok(())
    } else {
        Err(invalid(message))
    }
}

/// Managed services and whether their controls require explicit confirmation.
pub const MANAGED_SERVICES: &[(&str, bool)] = &[
    ("nginx", true),
    ("mariadb", true),
    ("postfix", false),
    ("dovecot", false),
    ("pdns", false),
    ("clamav-daemon", false),
];

/// Accept only the named panel services and installed PHP-FPM versions.
pub fn service_params<'a>(
    params: &'a Map<String, Value>,
    php_root: &Path,
) -> Result<&'a str, ResponseError> {
    let service = params
        .get("service")
        .filter(|_| params.len() == 1)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected only a string service parameter"))?;

    service_requires_confirmation(service, php_root)?;
    Ok(service)
}

fn service_requires_confirmation(service: &str, php_root: &Path) -> Result<bool, ResponseError> {
    if let Some((_, critical)) = MANAGED_SERVICES.iter().find(|(name, _)| *name == service) {
        return Ok(*critical);
    }
    let version = service
        .strip_prefix("php")
        .and_then(|service| service.strip_suffix("-fpm"))
        .ok_or_else(|| invalid("service is not allowed"))?;
    php_version_at(version, php_root)?;
    Ok(true)
}

pub fn service_list_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "service.list takes no parameters")
}

pub fn service_control_params<'a>(
    params: &'a Map<String, Value>,
    php_root: &Path,
) -> Result<&'a str, ResponseError> {
    control_service(params, php_root, 0)
}

fn control_service<'a>(
    params: &'a Map<String, Value>,
    php_root: &Path,
    extra_fields: usize,
) -> Result<&'a str, ResponseError> {
    let expected = || invalid("expected a service name and optional boolean confirmation");
    let confirmation = params.get("confirmed");
    let service = params
        .get("service")
        .filter(|_| params.len() == 1 + usize::from(confirmation.is_some()) + extra_fields)
        .and_then(Value::as_str)
        .ok_or_else(expected)?;
    let confirmed = match confirmation {
        Some(value) => value.as_bool().ok_or_else(expected)?,
        None => false,
    };
    if service_requires_confirmation(service, php_root)? && !confirmed {
        return Err(invalid("confirmation is required for this service"));
    }
    Ok(service)
}

pub fn service_operation_params(params: &Map<String, Value>) -> Result<(&str, i64), ResponseError> {
    let service = params
        .get("service")
        .filter(|_| params.len() == 2)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected a service name and operation ID"))?;
    validate_operation_service(service)?;
    Ok((service, service_operation_id(params)?))
}

pub fn service_job_params<'a>(
    params: &'a Map<String, Value>,
    php_root: &Path,
) -> Result<(&'a str, i64), ResponseError> {
    let id = service_operation_id(params)?;
    Ok((control_service(params, php_root, 1)?, id))
}

fn service_operation_id(params: &Map<String, Value>) -> Result<i64, ResponseError> {
    params
        .get("operation_id")
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
        .ok_or_else(|| invalid("operation_id: expected a positive integer"))
}

fn validate_operation_service(service: &str) -> Result<(), ResponseError> {
    if MANAGED_SERVICES.iter().any(|(name, _)| *name == service) {
        return Ok(());
    }
    let version = service
        .strip_prefix("php")
        .and_then(|service| service.strip_suffix("-fpm"))
        .ok_or_else(|| invalid("service is not allowed"))?;
    php_version_name(version)
}

pub fn resource_usage_params(params: &Map<String, Value>) -> Result<(&str, i64), ResponseError> {
    if params.len() != 2 {
        return Err(invalid("expected only user and client_id parameters"));
    }
    let user = params
        .get("user")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected a string user parameter"))?;
    account_name(user)?;
    let client_id = params
        .get("client_id")
        .and_then(Value::as_i64)
        .filter(|&id| id > 0)
        .ok_or_else(|| invalid("client_id: expected a positive integer"))?;
    Ok((user, client_id))
}

fn invalid(message: &'static str) -> ResponseError {
    ResponseError::new(ErrorCode::Validation, message)
}

fn is_lowercase_alphanumeric(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

/// Validate the syntax and reserved names without consulting the system.
pub fn account_name(value: &str) -> Result<(), ResponseError> {
    if RESERVED_USERS.contains(&value) {
        return Err(invalid("username: reserved account name"));
    }
    if !(3..=32).contains(&value.len())
        || !value.as_bytes()[0].is_ascii_lowercase()
        || !value.bytes().all(is_lowercase_alphanumeric)
    {
        return Err(invalid(
            "username: expected 3–32 lowercase ASCII letters or digits, starting with a letter",
        ));
    }
    Ok(())
}

/// Validate a hosting account name against the local passwd file.
pub fn username(value: &str) -> Result<(), ResponseError> {
    username_at(value, Path::new("/etc/passwd"))
}

/// Preserve room for the full database login suffix under MySQL's 32-byte limit.
pub fn percona_account_name(user: &str) -> Result<(), ResponseError> {
    account_name(user)?;
    if user.len() > 15 {
        return Err(invalid(
            "username: Percona hosting accounts are limited to 15 characters",
        ));
    }
    Ok(())
}

pub struct AccountCreate<'a> {
    pub user: &'a str,
    pub disk_mb: Option<u32>,
    pub inode_limit: Option<u32>,
    pub resource_limits: AccountResourceLimits,
}

pub fn account_create_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<AccountCreate<'a>, ResponseError> {
    let user = account_user_param(params, passwd_path)?;
    // Legacy hosting accounts with this name must remain manageable.
    if user == "postgres" {
        return Err(invalid("username: reserved PostgreSQL system account"));
    }
    let disk_mb = optional_quota_limit(params, "disk_mb")?;
    let inode_limit = optional_quota_limit(params, "inode_limit")?;
    if params.keys().any(|key| {
        !matches!(
            key.as_str(),
            "user" | "disk_mb" | "inode_limit" | "resource_limits"
        )
    }) {
        return Err(invalid(
            "expected user and optional disk_mb, inode_limit and resource_limits parameters",
        ));
    }
    let resource_limits = match params.get("resource_limits") {
        None => AccountResourceLimits::default(),
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|_| invalid("invalid account resource limits"))?,
    };
    if !resource_limits.valid() {
        return Err(invalid("invalid account resource limits"));
    }
    Ok(AccountCreate {
        user,
        disk_mb,
        inode_limit,
        resource_limits,
    })
}

fn optional_quota_limit(
    params: &Map<String, Value>,
    name: &str,
) -> Result<Option<u32>, ResponseError> {
    match params.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|size| u32::try_from(size).ok())
            .filter(|&size| size > 0)
            .map(Some)
            .ok_or_else(|| {
                ResponseError::new(
                    ErrorCode::Validation,
                    format!("{name}: expected a positive integer"),
                )
            }),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountQuota {
    pub user: String,
    pub disk_mb: Option<u32>,
    pub inode_limit: Option<u32>,
    pub bandwidth_bytes: u64,
    pub dedicated_ip: Option<std::net::IpAddr>,
    #[serde(default)]
    pub defer_dedicated_ip: bool,
    #[serde(default)]
    pub resource_limits: AccountResourceLimits,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccountResourceLimits {
    pub cpu_percent: Option<u32>,
    pub memory_max_mb: Option<u32>,
    pub memory_high_mb: Option<u32>,
    pub io_weight: Option<u32>,
    pub io_read_mib_s: Option<u32>,
    pub io_write_mib_s: Option<u32>,
    pub tasks_max: Option<u32>,
}

impl AccountResourceLimits {
    pub fn valid(self) -> bool {
        type Bounds = std::collections::BTreeMap<String, [u32; 2]>;
        static LIMITS: std::sync::OnceLock<Option<Bounds>> = std::sync::OnceLock::new();
        let Some(bounds) = LIMITS.get_or_init(|| {
            serde_json::from_str(include_str!(
                "../../../../api/lpanel/account_resource_limits.json"
            ))
            .ok()
        }) else {
            return false;
        };
        [
            ("cpu_percent", self.cpu_percent),
            ("memory_max_mb", self.memory_max_mb),
            ("memory_high_mb", self.memory_high_mb),
            ("io_weight", self.io_weight),
            ("io_read_mib_s", self.io_read_mib_s),
            ("io_write_mib_s", self.io_write_mib_s),
            ("tasks_max", self.tasks_max),
        ]
        .into_iter()
        .all(|(key, value)| {
            bounds
                .get(key)
                .is_some_and(|&[min, max]| value.is_none_or(|n| (min..=max).contains(&n)))
        }) && self.memory_high_mb.unwrap_or(0) <= self.memory_max_mb.unwrap_or(u32::MAX)
    }
}

pub fn dedicated_ip(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_broadcast()
                && ip.octets()[0] != 0
        }
        std::net::IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_loopback()
                && !ip.is_unicast_link_local()
                && ip.to_ipv4_mapped().is_none()
        }
    }
}

pub fn account_quota_params(
    params: &Map<String, Value>,
    passwd_path: &Path,
) -> Result<AccountQuota, ResponseError> {
    let input: AccountQuota = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid account quota parameters"))?;
    username_at(&input.user, passwd_path)?;
    if !params.contains_key("disk_mb")
        || input.disk_mb == Some(0)
        || input.inode_limit == Some(0)
        || input.bandwidth_bytes > i64::MAX as u64
        || input.dedicated_ip.is_some_and(|ip| !dedicated_ip(ip))
    {
        return Err(invalid("invalid account quota limit or dedicated IP"));
    }
    Ok(input)
}

pub fn account_quota_batch_params(
    params: &Map<String, Value>,
    passwd_path: &Path,
) -> Result<Vec<AccountQuota>, ResponseError> {
    const MAX_QUOTA_BATCH: usize = 4;
    let accounts = params
        .get("accounts")
        .and_then(Value::as_array)
        .filter(|accounts| (1..=MAX_QUOTA_BATCH).contains(&accounts.len()) && params.len() == 1)
        .ok_or_else(|| invalid("expected one to four account quota policies"))?;
    let mut inputs = Vec::<AccountQuota>::with_capacity(accounts.len());
    for account in accounts {
        let input = account_quota_params(
            account
                .as_object()
                .ok_or_else(|| invalid("expected an account quota policy"))?,
            passwd_path,
        )?;
        if inputs.iter().any(|previous| {
            previous.user == input.user
                || (input.dedicated_ip.is_some() && previous.dedicated_ip == input.dedicated_ip)
        }) {
            return Err(invalid("duplicate account or dedicated IP in quota batch"));
        }
        inputs.push(input);
    }
    Ok(inputs)
}

pub fn account_state_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<&'a str, ResponseError> {
    if params.len() != 1 {
        return Err(invalid("expected only a user parameter"));
    }
    account_user_param(params, passwd_path)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardSeverity {
    Low,
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardListKind {
    Hash,
    Path,
}

#[derive(Clone, Copy)]
pub enum GuardAction {
    Scan,
    UploadPending,
    UploadAlertPending,
    UploadScan,
    Audit,
    List,
    Quarantine,
    Restore,
    Recover,
    Delete,
    Allow,
    Unallow,
    Prune,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuardParams {
    Scan {
        user: String,
        account_id: std::num::NonZeroU64,
        scan_id: String,
        start: bool,
        quarantine: Vec<GuardSeverity>,
    },
    UploadPending {
        enabled: bool,
    },
    UploadAlertPending {},
    UploadScan {
        user: String,
        account_id: std::num::NonZeroU64,
        incarnation: String,
        quarantine: Vec<GuardSeverity>,
        ack: Option<String>,
    },
    Audit {
        ack: Option<String>,
        user: Option<String>,
    },
    List {
        user: String,
        account_id: std::num::NonZeroU64,
        before: Option<String>,
        incarnation: Option<String>,
        #[serde(default)]
        quarantined: bool,
    },
    Quarantine {
        user: String,
        account_id: std::num::NonZeroU64,
        id: String,
    },
    Restore {
        user: String,
        account_id: std::num::NonZeroU64,
        id: String,
    },
    Recover {
        user: String,
        account_id: std::num::NonZeroU64,
        id: String,
    },
    Delete {
        user: String,
        account_id: std::num::NonZeroU64,
        id: String,
    },
    Allow {
        user: String,
        account_id: std::num::NonZeroU64,
        id: String,
        kind: GuardListKind,
    },
    Unallow {
        user: String,
        account_id: std::num::NonZeroU64,
        id: String,
    },
    Prune {
        retention_days: u16,
    },
}

pub fn guard_params(
    action: GuardAction,
    params: &Map<String, Value>,
    passwd_path: &Path,
) -> Result<GuardParams, ResponseError> {
    if params.contains_key("action") {
        return Err(invalid("unexpected Guard parameter"));
    }
    let action = match action {
        GuardAction::Scan => "scan",
        GuardAction::UploadPending => "upload_pending",
        GuardAction::UploadAlertPending => "upload_alert_pending",
        GuardAction::UploadScan => "upload_scan",
        GuardAction::Audit => "audit",
        GuardAction::List => "list",
        GuardAction::Quarantine => "quarantine",
        GuardAction::Restore => "restore",
        GuardAction::Recover => "recover",
        GuardAction::Delete => "delete",
        GuardAction::Allow => "allow",
        GuardAction::Unallow => "unallow",
        GuardAction::Prune => "prune",
    };
    let mut params = params.clone();
    params.insert("action".into(), Value::String(action.into()));
    let decoded = serde_json::from_value(Value::Object(params))
        .map_err(|_| invalid("invalid Guard parameters"))?;
    let (user, id) = match &decoded {
        GuardParams::Scan {
            user,
            scan_id,
            quarantine,
            ..
        } => {
            if quarantine.len() > 3 || !guard_id(scan_id) {
                return Err(invalid("invalid Guard scan policy or ID"));
            }
            (user, None)
        }
        GuardParams::UploadPending { .. } | GuardParams::UploadAlertPending {} => {
            return Ok(decoded);
        }
        GuardParams::Audit { ack, user } => {
            return if ack.as_deref().is_none_or(guard_id)
                && user
                    .as_deref()
                    .is_none_or(|user| ack.is_some() && account_name(user).is_ok())
            {
                Ok(decoded)
            } else {
                Err(invalid("invalid Guard audit ID"))
            };
        }
        GuardParams::UploadScan {
            user,
            incarnation,
            quarantine,
            ack,
            ..
        } => {
            if quarantine.len() > 3 || !guard_id(incarnation) {
                return Err(invalid("invalid Guard scan policy or home incarnation"));
            }
            (user, ack.as_deref())
        }
        GuardParams::List {
            user,
            before,
            incarnation,
            ..
        } => {
            if !incarnation.as_deref().is_none_or(guard_id) {
                return Err(invalid("invalid Guard home incarnation"));
            }
            (user, before.as_deref())
        }
        GuardParams::Quarantine { user, id, .. }
        | GuardParams::Restore { user, id, .. }
        | GuardParams::Recover { user, id, .. }
        | GuardParams::Delete { user, id, .. }
        | GuardParams::Allow { user, id, .. }
        | GuardParams::Unallow { user, id, .. } => (user, Some(id.as_str())),
        GuardParams::Prune { retention_days } => {
            return if (1..=365).contains(retention_days) {
                Ok(decoded)
            } else {
                Err(invalid("Guard retention must be between 1 and 365 days"))
            };
        }
    };
    username_at(user, passwd_path)?;
    if id.is_some_and(|id| !guard_id(id)) {
        return Err(invalid("invalid Guard finding, allow-list, or page ID"));
    }
    Ok(decoded)
}

pub fn guard_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn account_delete_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<(&'a str, bool), ResponseError> {
    let user = account_user_param(params, passwd_path)?;
    let force = match params.get("force") {
        None => false,
        Some(Value::Bool(force)) => *force,
        _ => return Err(invalid("force: expected a boolean")),
    };
    if params.len() != 1 + usize::from(params.contains_key("force")) {
        return Err(invalid("expected only user and optional force parameters"));
    }
    Ok((user, force))
}

pub fn account_user_param<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<&'a str, ResponseError> {
    let user = params
        .get("user")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected a string user parameter"))?;
    username_at(user, passwd_path)?;
    Ok(user)
}

pub struct SiteCreateParams<'a> {
    pub user: &'a str,
    pub domain: &'a str,
    pub aliases: Vec<String>,
    pub php: &'a str,
    pub request_id: Option<&'a str>,
    pub initial_tools: Option<hosting_tools::SiteRules>,
}

pub fn site_create_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<SiteCreateParams<'a>, ResponseError> {
    let (user, domain) = site_identity(params, passwd_path)?;
    let php = params
        .get("php")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected a string php parameter"))?;
    let request_id = params
        .get("request_id")
        .map(|value| {
            hex_id(
                Some(value),
                "request_id: expected a 32-character lowercase hex string",
            )
        })
        .transpose()?;
    let initial_tools = params
        .get("initial_tools")
        .map(|rules| {
            let rules: hosting_tools::SiteRules = serde_json::from_value(rules.clone())
                .map_err(|_| invalid("invalid initial site tools"))?;
            rules.validate()?;
            if request_id.is_none()
                || rules.revision != 1
                || !rules.has_rules()
                || !rules.redirects.is_empty()
                || !rules.errors.is_empty()
                || !rules.protection.is_empty() && rules.credential_generation.is_none()
            {
                return Err(invalid("invalid initial site tools"));
            }
            Ok(rules)
        })
        .transpose()?;
    if params.len()
        != 3 + usize::from(params.contains_key("aliases"))
            + usize::from(request_id.is_some())
            + usize::from(initial_tools.is_some())
    {
        return Err(invalid(
            "expected only user, domain, php and optional aliases, request_id and initial_tools",
        ));
    }
    let aliases = params
        .get("aliases")
        .map(alias_strings)
        .transpose()?
        .unwrap_or_default();
    Ok(SiteCreateParams {
        user,
        domain,
        aliases,
        php,
        request_id,
        initial_tools,
    })
}

pub fn site_set_php_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
    php_root: &Path,
) -> Result<(&'a str, String, &'a str), ResponseError> {
    let php = params
        .get("php")
        .filter(|_| params.len() == 3)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected only user, domain and a string php parameter"))?;
    let (user, domain) = site_identity(params, passwd_path)?;
    let domain = normalize_domain(domain)?;
    php_version_at(php, php_root)?;
    Ok((user, domain, php))
}

pub struct SiteSetAliasesParams<'a> {
    pub user: &'a str,
    pub domain: String,
    pub aliases: Vec<String>,
    pub pointers: Option<Vec<String>>,
    pub allow_reissue: bool,
}

pub fn site_set_aliases_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<SiteSetAliasesParams<'a>, ResponseError> {
    let pointers = params.get("pointers");
    let allow_reissue = params.get("allow_reissue");
    let aliases = params
        .get("aliases")
        .filter(|_| {
            params.len()
                == 3 + usize::from(pointers.is_some()) + usize::from(allow_reissue.is_some())
        })
        .ok_or_else(|| {
            invalid("expected only user, domain, aliases, optional pointers and allow_reissue")
        })?;
    let allow_reissue = match allow_reissue {
        Some(value) => value
            .as_bool()
            .ok_or_else(|| invalid("allow_reissue: expected a boolean"))?,
        None => true,
    };
    let (user, domain) = site_identity(params, passwd_path)?;
    let domain = domain_with_env(domain, &read_env)?;
    let names = |values: &Value| {
        alias_strings(values)?
            .into_iter()
            .map(|name| domain_with_env(&name, &read_env))
            .collect::<Result<_, _>>()
    };
    Ok(SiteSetAliasesParams {
        user,
        domain,
        aliases: names(aliases)?,
        pointers: pointers.map(names).transpose()?,
        allow_reissue,
    })
}

fn alias_strings(aliases: &Value) -> Result<Vec<String>, ResponseError> {
    let invalid_aliases = || invalid("aliases: expected an array of domain strings");
    aliases
        .as_array()
        .ok_or_else(invalid_aliases)?
        .iter()
        .map(|alias| {
            alias
                .as_str()
                .map(str::to_owned)
                .ok_or_else(invalid_aliases)
        })
        .collect()
}

pub fn site_delete_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<(&'a str, &'a str), ResponseError> {
    if params.len() != 2 {
        return Err(invalid("expected only user and domain parameters"));
    }
    site_identity(params, passwd_path)
}

pub const MAX_SITE_LOG_KIB: usize = 128;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteLogSource {
    Nginx,
    Php,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SiteLogLevel {
    Debug,
    Info,
    Notice,
    Warn,
    Error,
    Crit,
    Alert,
    Emerg,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteLogRead {
    pub user: String,
    pub domain: String,
    pub source: SiteLogSource,
    pub kib: usize,
    pub level: Option<SiteLogLevel>,
    pub search: String,
}

pub fn site_log_params(
    params: &Map<String, Value>,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<SiteLogRead, ResponseError> {
    let mut input: SiteLogRead = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid site error log parameters"))?;
    username(&input.user)?;
    input.domain = domain_with_env(&input.domain, read_env)?;
    if !(1..=MAX_SITE_LOG_KIB).contains(&input.kib)
        || input.search.len() > 256
        || input.search.chars().any(char::is_control)
    {
        return Err(invalid("invalid site error log budget or filter"));
    }
    Ok(input)
}

pub fn traffic_report_params(
    params: &Map<String, Value>,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<(&str, String, &str, Option<i64>), ResponseError> {
    if params.len() != 4 {
        return Err(invalid(
            "expected only user, domain, month and client_id parameters",
        ));
    }
    let client_id = match params.get("client_id") {
        Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_i64()
                .filter(|&id| id > 0)
                .ok_or_else(|| invalid("client_id: expected a positive integer or null"))?,
        ),
        None => return Err(invalid("missing client_id parameter")),
    };
    let user = params
        .get("user")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected a string user parameter"))?;
    let name = params
        .get("domain")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected a string domain parameter"))?;
    let month = params
        .get("month")
        .and_then(Value::as_str)
        .filter(|month| {
            let Some((year, month)) = month.split_once('-') else {
                return false;
            };
            year.len() == 4
                && !year.starts_with('0')
                && year.bytes().all(|byte| byte.is_ascii_digit())
                && matches!(month.as_bytes(), [b'0', b'1'..=b'9'] | [b'1', b'0'..=b'2'])
        })
        .ok_or_else(|| invalid("month: expected YYYY-MM"))?;
    Ok((user, domain_with_env(name, read_env)?, month, client_id))
}

pub fn ssl_site_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<(&'a str, String, Option<&'a str>), ResponseError> {
    let attempt = params
        .get("attempt_id")
        .map(|value| {
            value
                .as_str()
                .filter(|id| {
                    id.len() == 32
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                .ok_or_else(|| invalid("attempt_id: expected 32 lowercase hex digits"))
        })
        .transpose()?;
    if params.len() != 2 + usize::from(attempt.is_some()) {
        return Err(invalid(
            "expected only user, domain and optional attempt_id parameters",
        ));
    }
    let (user, name) = site_identity(params, passwd_path)?;
    Ok((user, domain_with_env(name, read_env)?, attempt))
}

pub fn ssl_renew_due_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "ssl.renew_due takes no parameters")
}

/// Extract the optional Linux CLOCK_MONOTONIC dispatch cutoff for a mutation.
pub fn take_dispatch_deadline(
    params: &mut Map<String, Value>,
) -> Result<Option<u64>, ResponseError> {
    params
        .remove("dispatch_deadline_ns")
        .map(|value| {
            value
                .as_u64()
                .filter(|deadline| *deadline != 0)
                .ok_or_else(|| invalid("dispatch_deadline_ns: expected a positive integer"))
        })
        .transpose()
}

/// Site mutations from the client API must leave account pool configuration alone.
pub fn take_preserve_php_pool(params: &mut Map<String, Value>) -> Result<bool, ResponseError> {
    let mut preserve = false;
    // Older panel code used reload_php_only. Keep those callers restricted too.
    for (key, error) in [
        ("preserve_php_pool", "preserve_php_pool: expected a boolean"),
        ("reload_php_only", "reload_php_only: expected a boolean"),
    ] {
        if let Some(value) = params.remove(key) {
            preserve |= value.as_bool().ok_or_else(|| invalid(error))?;
        }
    }
    Ok(preserve)
}

pub fn take_graceful_php(params: &mut Map<String, Value>) -> Result<bool, ResponseError> {
    params.remove("graceful_php").map_or(Ok(false), |value| {
        value
            .as_bool()
            .ok_or_else(|| invalid("graceful_php: expected a boolean"))
    })
}

fn site_identity<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<(&'a str, &'a str), ResponseError> {
    let user = account_user_param(params, passwd_path)?;
    let domain = params
        .get("domain")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected a string domain parameter"))?;
    Ok((user, domain))
}

/// Validate a hosting account name using the agent's local passwd path.
pub fn username_at(value: &str, passwd_path: &Path) -> Result<(), ResponseError> {
    account_name(value)?;
    let read_error = |_| ResponseError::new(ErrorCode::Internal, "cannot read local passwd file");
    let passwd = fs::File::open(passwd_path).map_err(read_error)?;
    for line in BufReader::new(passwd).split(b'\n') {
        let line = line.map_err(read_error)?;
        let mut fields = line.splitn(4, |&byte| byte == b':');
        if fields.next() != Some(value.as_bytes()) {
            continue;
        }
        let uid = fields
            .nth(1)
            .and_then(|field| std::str::from_utf8(field).ok())
            .and_then(|field| field.parse::<u32>().ok())
            .ok_or_else(|| ResponseError::new(ErrorCode::Internal, "invalid local passwd UID"))?;
        if uid < 1000 {
            return Err(invalid("username: reserved system account"));
        }
    }
    Ok(())
}

/// Return the canonical ASCII name to use in configuration, paths, and comparisons.
pub fn domain(value: &str) -> Result<String, ResponseError> {
    domain_with_env(value, |key| env::var(key))
}

/// Validate with a supplied reader for the server's system domain settings.
pub fn domain_with_env(
    value: &str,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<String, ResponseError> {
    DomainValidator::new(read_env).validate(value)
}

/// Reuse the normalized system domain settings within one validation batch.
pub struct DomainValidator<F> {
    read_env: F,
    system_domains: [OnceCell<Result<Option<String>, ()>>; SYSTEM_DOMAIN_VARS.len()],
}

impl<F: Fn(&str) -> Result<String, env::VarError>> DomainValidator<F> {
    pub fn new(read_env: F) -> Self {
        Self {
            read_env,
            system_domains: Default::default(),
        }
    }

    pub fn site_names(
        &self,
        domain: &str,
        aliases: &[String],
    ) -> Result<(String, Vec<String>), ResponseError> {
        let domain = self.validate(domain)?;
        let aliases = aliases
            .iter()
            .map(|alias| self.validate(alias))
            .collect::<Result<_, _>>()?;
        Ok((domain, aliases))
    }

    pub fn validate(&self, value: &str) -> Result<String, ResponseError> {
        let name = normalize_domain(value)?;
        for ((key, required), cached) in SYSTEM_DOMAIN_VARS.into_iter().zip(&self.system_domains) {
            let reserved = cached.get_or_init(|| match (self.read_env)(key) {
                Ok(value) if !value.is_empty() => {
                    normalize_system_domain(&value).map(Some).map_err(|_| ())
                }
                Ok(_) | Err(env::VarError::NotPresent) if !required => Ok(None),
                _ => Err(()),
            });
            let reserved = reserved.as_ref().map_err(|_| {
                ResponseError::new(
                    ErrorCode::Internal,
                    format!("missing or invalid system domain in {key}"),
                )
            })?;
            if let Some(reserved) = reserved.as_deref()
                && (name == reserved
                    || name
                        .strip_suffix(reserved)
                        .is_some_and(|prefix| prefix.ends_with('.')))
            {
                return Err(invalid("domain: reserved system domain"));
            }
        }
        Ok(name)
    }
}

fn normalize_system_domain(value: &str) -> Result<String, ResponseError> {
    let normalized = normalize_domain(value);
    // The installer accepts ASCII DNS names with this shape even if an xn-- label
    // fails IDNA. Reserve those configured names by their literal DNS spelling.
    if normalized.is_err()
        && value.len() <= 253
        && value
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.len() >= 2 && tld.as_bytes()[0].is_ascii_alphabetic())
        && value.split('.').all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
    {
        return Ok(value.to_ascii_lowercase());
    }
    normalized
}

/// Canonicalize DNS syntax without checking the current system domain settings.
pub fn normalize_domain(value: &str) -> Result<String, ResponseError> {
    let name = Uts46::new()
        .to_ascii(
            value.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::CheckFirstLast,
            DnsLength::Verify,
        )
        .map_err(|_| invalid("domain: invalid DNS name"))?;
    if !name.contains('.') {
        return Err(invalid("domain: expected at least two labels"));
    }
    if is_ipv4_literal(&name) {
        return Err(invalid("domain: IP addresses are not allowed"));
    }
    Ok(name.into_owned())
}

fn is_ipv4_literal(name: &str) -> bool {
    // Browsers also recognize shortened, octal, and hexadecimal IPv4 forms.
    let labels = name.rsplit('.');
    let count = labels.clone().count();
    if count > 4 {
        return false;
    }
    let last_max = u32::MAX >> (8 * (count - 1));
    labels.enumerate().all(|(index, label)| {
        let (digits, radix) = if let Some(hex) = label.strip_prefix("0x") {
            (if hex.is_empty() { "0" } else { hex }, 16)
        } else if label.starts_with('0') {
            (label, 8)
        } else {
            (label, 10)
        };
        let max = if index == 0 { last_max } else { 255 };
        u32::from_str_radix(digits, radix).is_ok_and(|number| number <= max)
    })
}

/// Validate a PHP major.minor version against the local FPM installations.
pub fn php_version(value: &str) -> Result<(), ResponseError> {
    php_version_at(value, Path::new("/etc/php"))
}

pub fn installed_php_versions(php_root: &Path) -> io::Result<Vec<String>> {
    let entries = match fs::read_dir(php_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut versions = Vec::new();
    for entry in entries {
        if let Ok(version) = entry?.file_name().into_string()
            && php_version_at(&version, php_root).is_ok()
        {
            versions.push(version);
        }
    }
    versions.sort_unstable();
    Ok(versions)
}

/// Validate the version component of a PHP installation path.
pub fn php_version_name(value: &str) -> Result<(), ResponseError> {
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if value.len() > 255
        || !value
            .split_once('.')
            .is_some_and(|(major, minor)| numeric(major) && numeric(minor))
    {
        return Err(invalid("php: expected a major.minor version"));
    }
    Ok(())
}

/// Validate a version using the agent's local PHP installation directory.
pub fn php_version_at(value: &str, php_root: &Path) -> Result<(), ResponseError> {
    php_version_name(value)?;
    match fs::metadata(php_root.join(value).join("fpm")) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(_) => Err(invalid("php: FPM version is not installed")),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Err(invalid("php: FPM version is not installed"))
        }
        Err(_) => Err(ResponseError::new(
            ErrorCode::Internal,
            "cannot inspect local PHP FPM installation",
        )),
    }
}

#[derive(Debug)]
pub struct DbIdentity<'a> {
    pub name: &'a str,
    pub db_user: &'a str,
}

pub const DEFAULT_DB_USER_CONNECTIONS: u16 = 20;

fn default_db_user_connections() -> u16 {
    DEFAULT_DB_USER_CONNECTIONS
}

fn validate_db_user_connections(limit: u64) -> Result<u16, ResponseError> {
    if (1..=100).contains(&limit) {
        Ok(limit as u16)
    } else {
        Err(invalid(
            "max_user_connections: expected an integer from 1 to 100",
        ))
    }
}

pub fn db_user_connections_param(
    params: &Map<String, Value>,
) -> Result<Option<u16>, ResponseError> {
    params
        .get("max_user_connections")
        .map(|value| validate_db_user_connections(value.as_u64().unwrap_or(0)))
        .transpose()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DbConnectionLimits {
    pub mariadb: std::collections::BTreeMap<String, u32>,
    pub postgresql: std::collections::BTreeMap<String, u16>,
}

pub enum DbConnectionLimitChange {
    Set { limit: u16, capture_previous: bool },
    Restore(DbConnectionLimits),
}

pub fn db_connection_limit_params(
    params: &Map<String, Value>,
    passwd_path: &Path,
) -> Result<DbConnectionLimitChange, ResponseError> {
    let user = account_user_param(params, passwd_path)?;
    if let Some(previous) = params.get("previous").filter(|_| params.len() == 2) {
        let previous: DbConnectionLimits = serde_json::from_value(previous.clone())
            .map_err(|_| invalid("invalid previous database connection limits"))?;
        for login in previous.mariadb.keys().chain(previous.postgresql.keys()) {
            db_identifier(user, login)?;
        }
        return Ok(DbConnectionLimitChange::Restore(previous));
    }
    let capture_previous = match params.get("capture_previous") {
        None if params.len() == 2 => false,
        Some(Value::Bool(value)) if params.len() == 3 => *value,
        _ => {
            return Err(invalid(
                "expected user, max_user_connections and optional capture_previous",
            ));
        }
    };
    let limit = db_user_connections_param(params)?
        .ok_or_else(|| invalid("expected a max_user_connections parameter"))?;
    Ok(DbConnectionLimitChange::Set {
        limit,
        capture_previous,
    })
}

pub fn postgresql_connection_budget<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<(Vec<&'a str>, u16), ResponseError> {
    let limit = db_user_connections_param(params)?
        .ok_or_else(|| invalid("expected a max_user_connections parameter"))?;
    let users = params
        .get("users")
        .and_then(Value::as_array)
        .filter(|users| !users.is_empty() && users.len() <= 4096 && params.len() == 2)
        .ok_or_else(|| invalid("expected PostgreSQL accounts and max_user_connections"))?;
    let mut names = Vec::with_capacity(users.len());
    for user in users {
        let name = user
            .as_str()
            .ok_or_else(|| invalid("expected a PostgreSQL account name"))?;
        username_at(name, passwd_path)?;
        names.push(name);
    }
    names.sort_unstable();
    names.dedup();
    Ok((names, limit))
}

pub fn postgresql_component(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "PostgreSQL component operations take no parameters")
}

pub fn postgresql_major(value: &str) -> bool {
    value.len() == 2
        && value.as_bytes().iter().all(u8::is_ascii_digit)
        && value.parse::<u8>().is_ok_and(|version| version >= 15)
}

pub fn db_create_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<(DbIdentity<'a>, &'a str, Option<&'a str>), ResponseError> {
    let request_id = db_request_id(params)?;
    if params.len() != 4 + usize::from(request_id.is_some()) {
        return Err(invalid(
            "expected only user, name, db_user, password and optional request_id parameters",
        ));
    }
    Ok((
        db_identity(params, passwd_path)?,
        db_password_param(params)?,
        request_id,
    ))
}

pub fn db_receipt_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<(DbIdentity<'a>, Option<&'a str>), ResponseError> {
    let request_id = db_request_id(params)?;
    if params.len() != 3 + usize::from(request_id.is_some()) {
        return Err(invalid(
            "expected only user, name, db_user and optional request_id parameters",
        ));
    }
    Ok((db_identity(params, passwd_path)?, request_id))
}

fn db_request_id(params: &Map<String, Value>) -> Result<Option<&str>, ResponseError> {
    params
        .get("request_id")
        .map(|value| {
            hex_id(
                Some(value),
                "request_id: expected a 32-character lowercase hex string",
            )
        })
        .transpose()
}

pub fn db_set_password_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<(DbIdentity<'a>, &'a str), ResponseError> {
    if params.len() != 4 {
        return Err(invalid(
            "expected only user, name, db_user and password parameters",
        ));
    }
    Ok((
        db_identity(params, passwd_path)?,
        db_password_param(params)?,
    ))
}

fn db_password_param(params: &Map<String, Value>) -> Result<&str, ResponseError> {
    let password = params
        .get("password")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected a string password parameter"))?;
    db_password(password)?;
    Ok(password)
}

pub fn db_list_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<&'a str, ResponseError> {
    account_state_params(params, passwd_path)
}

pub fn db_temp_user_params<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<(DbIdentity<'a>, &'a str, bool), ResponseError> {
    if params.len() != 5 {
        return Err(invalid("expected user, name, db_user, browser and admin"));
    }
    let browser = params
        .get("browser")
        .and_then(Value::as_str)
        .filter(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
        .ok_or_else(|| invalid("invalid phpMyAdmin browser binding"))?;
    let admin = params
        .get("admin")
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid("expected a boolean admin parameter"))?;
    Ok((db_identity(params, passwd_path)?, browser, admin))
}

fn db_identity<'a>(
    params: &'a Map<String, Value>,
    passwd_path: &Path,
) -> Result<DbIdentity<'a>, ResponseError> {
    let user = account_user_param(params, passwd_path)?;
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected a string name parameter"))?;
    let db_user = params
        .get("db_user")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("expected a string db_user parameter"))?;
    db_identifier(user, name)?;
    db_identifier(user, db_user)?;
    Ok(DbIdentity { name, db_user })
}

/// Validate a database name or database username for the owning hosting account.
pub fn db_identifier(account: &str, value: &str) -> Result<(), ResponseError> {
    account_name(account)?;
    let suffix = value
        .strip_prefix(account)
        .and_then(|s| s.strip_prefix('_'));
    if value.len() > 64
        || !suffix.is_some_and(|s| {
            (1..=16).contains(&s.len()) && s.bytes().all(is_lowercase_alphanumeric)
        })
    {
        return Err(invalid(
            "database identifier: expected account prefix and 1–16 lowercase ASCII letters or digits",
        ));
    }
    Ok(())
}

pub fn db_password(value: &str) -> Result<(), ResponseError> {
    if !(16..=128).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| (b' '..=b'~').contains(&byte) && !matches!(byte, b'\'' | b'"' | b'\\'))
    {
        return Err(invalid(
            "database password: expected 16–128 printable ASCII characters without quotes or backslashes",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

pub fn replacement_license_key(params: &Map<String, Value>) -> Result<String, ResponseError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        key: String,
    }
    let input: Input = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("Supply a valid license key."))?;
    if input.key.len() > 4096 {
        return Err(invalid("Supply a valid license key."));
    }
    let upper: String = input
        .key
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '\u{1c}'..='\u{1f}'))
        .flat_map(char::to_uppercase)
        .collect();
    let body: String = upper
        .strip_prefix("LPK")
        .unwrap_or(&upper)
        .chars()
        .map(|c| match c {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    const ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let error = || invalid("The license key format or checksum is invalid.");
    if body.len() != 20 || !body.is_ascii() {
        return Err(error());
    }
    let sum = body
        .chars()
        .rev()
        .enumerate()
        .try_fold(0, |sum, (index, c)| {
            let digit = ALPHABET.find(c).ok_or_else(error)?;
            let value = if index % 2 == 0 { digit } else { 2 * digit };
            Ok(sum + value / 32 + value % 32)
        })?;
    if sum % 32 != 0 {
        return Err(error());
    }
    Ok(format!(
        "LPK-{}-{}-{}-{}",
        &body[..5],
        &body[5..10],
        &body[10..15],
        &body[15..]
    ))
}

#[cfg(test)]
#[test]
fn replacement_license_key_matches_shared_normalization_fixtures() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../../docs/contract-fixtures/normalization.json"
    ))
    .unwrap();
    for case in fixtures["cases"].as_array().unwrap() {
        let params = Map::from_iter([("key".into(), case["input"].clone())]);
        let result = replacement_license_key(&params);
        if case["valid"] == true {
            assert_eq!(
                result.unwrap(),
                case["canonical"].as_str().unwrap(),
                "{}",
                case["id"]
            );
        } else {
            assert!(result.is_err(), "{}", case["id"]);
        }
    }
}

/// Package terminal logs are addressed by positive SQLite job IDs.
pub fn package_job_id(value: &str) -> Result<u64, ResponseError> {
    let id = value.parse::<i64>().ok().filter(|id| *id > 0);
    id.filter(|id| id.to_string() == value)
        .map(|id| id as u64)
        .ok_or_else(|| invalid("invalid package job ID"))
}

pub fn package_log_params(params: &Map<String, Value>) -> Result<u64, ResponseError> {
    if params.len() == 1
        && let Some(id) = params.get("job_id").and_then(Value::as_str)
    {
        package_job_id(id)
    } else {
        Err(invalid("expected a package job ID"))
    }
}
