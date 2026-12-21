use std::{
    env,
    ffi::OsStr,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, SiteLogLevel, SiteLogRead, SiteLogSource},
};
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value, json};
use time::{PrimitiveDateTime, macros::format_description};
use tokio::{
    sync::Semaphore,
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

use crate::{fs_root::FsRoot, operations::Operations, templates::legacy_error_log_path};

mod storage;
pub(crate) use storage::{ROOT as STORAGE_ROOT, configure_pool, pool_enabled, storage_command};
pub use storage::{detach, prepare, rotate};

const PREFIX: &str = "/var/log/nginx/domains/";
const MAX_LINES: usize = 1024;
const MAX_LINE_BYTES: usize = 8192;
const FASTCGI: &str = "        include fastcgi.conf;\n        fastcgi_pass ";
const PHP_STDERR: &str = r#"        fastcgi_param PHP_ADMIN_VALUE "log_errors=1\nerror_log=''";"#;
static SLOTS: Semaphore = Semaphore::const_new(4);
static SENSITIVE: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(
        r#"(?ix)
    \b(?:authorization|cookie|set-cookie|proxy-authorization)\s*["']?\s*[:=]
    | \b(?:basic|bearer)\s+\S+
    | \b[\w.-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|private[-_]?key|credential)[\w.-]*\s*["']?\s*[:=]
    | \b(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqps?)://
    | ://[^/\s"']+@
    | -----BEGIN\s+[^\r\n]*PRIVATE\s+KEY-----
    | \bmodsecurity\b
    | \?
    "#,
    )
});

fn name(source: SiteLogSource, id: &str) -> String {
    let source = match source {
        SiteLogSource::Nginx => "nginx",
        SiteLogSource::Php => "php",
    };
    format!("lpanel-site-{id}.{source}.error.log")
}

pub(crate) fn configured(config: &str, id: &str) -> bool {
    let nginx = format!(
        "    error_log {}/nginx.log",
        storage::nginx_directory(id).display()
    );
    let php = php_parameter(id);
    config
        .lines()
        .any(|line| matches!(line.strip_prefix(&nginx), Some(";" | " crit;")))
        && (!config.contains(FASTCGI) || config.lines().any(|line| line == php))
}

pub(crate) fn preserve_pool_logging(fs: &FsRoot, contents: &mut String, user: &str, live: PathBuf) {
    let previous = [live.with_extension("off"), live]
        .into_iter()
        .find_map(|path| {
            let file = fs.open_trusted_file(&path, 0o022).ok()?;
            let mut text = String::new();
            file.take(64 * 1024).read_to_string(&mut text).ok()?;
            text.contains("request_slowlog_timeout = 5s")
                .then_some(text)
        });
    if previous.is_none() && !fs.system_path(storage::ROOT).is_dir() {
        return;
    }
    // Rebuild has already verified the account database and local identities
    // in one pass. Avoid rescanning passwd for every pool in large rebuilds.
    let Ok(Some(uid)) = crate::account::quota_uid(fs, user) else {
        return;
    };
    if previous
        .as_ref()
        .is_some_and(|config| pool_enabled(config, uid))
        || fs
            .open_trusted_file(&storage::pool_path(uid).join("slow.log"), 0o077)
            .is_ok()
    {
        configure_pool(contents, user, uid);
    }
}

fn php_parameter(id: &str) -> String {
    format!(
        r#"        fastcgi_param PHP_ADMIN_VALUE "log_errors=1\nerror_log={}/php.log";"#,
        storage::site_path(id).display()
    )
}

pub(crate) fn preserve_legacy_nginx(config: &mut String, domain: &str, id: &str) {
    let legacy = legacy_error_log_path(domain);
    let nginx = name(SiteLogSource::Nginx, id);
    *config = config.replace(
        &format!("\n    error_log {legacy}"),
        &format!("\n    error_log {PREFIX}{nginx}"),
    );
}

pub(crate) fn configure(config: &mut String, domain: &str, id: &str) {
    preserve_legacy_nginx(config, domain, id);
    let nginx = name(SiteLogSource::Nginx, id);
    let php = name(SiteLogSource::Php, id);
    let active = storage::nginx_directory(id);
    let nginx_directive = format!("\n    error_log {}/nginx.log", active.display());
    *config = config
        .replace(
            &format!("\n    error_log {PREFIX}{nginx}"),
            &nginx_directive,
        )
        .replace(&format!("        error_log {PREFIX}{php};\n"), "")
        .replace(PHP_STDERR, &php_parameter(id));
    // Keep the server's severity (crit when ModSecurity is active) in the
    // PHP location. FPM writes PHP diagnostics directly, independently of
    // both nginx's severity and the lifetime of the FastCGI response.
    let parameter = php_parameter(id);
    if !config.contains(&parameter) {
        *config = config.replace(FASTCGI, &format!("{parameter}\n{FASTCGI}"));
    }
}

pub(crate) fn preserve_vhost_logging(
    fs: &FsRoot,
    config: &mut String,
    domain: &str,
    id: Option<&str>,
) -> io::Result<()> {
    let live = super::vhost_path(domain);
    let mut fallback = false;
    for path in [live.with_extension("off"), live] {
        let file = match fs.open_trusted_file(&path, 0o022) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let mut previous = String::new();
        file.take(1024 * 1024 + 1).read_to_string(&mut previous)?;
        if previous.len() > 1024 * 1024 {
            return Err(io::Error::other(
                "managed site configuration exceeds the logging limit",
            ));
        }
        if let Some(id) = id
            && configured(&previous, id)
        {
            configure(config, domain, id);
            return Ok(());
        }
        fallback |= previous.contains(PHP_STDERR);
    }
    if let Some(id) = id {
        preserve_legacy_nginx(config, domain, id);
    }
    if fallback {
        set_pool_log_fallback(config);
    }
    Ok(())
}

pub(crate) fn stage_pool_log_fallback(
    fs: &FsRoot,
    txn: &mut super::ConfigTxn,
    path: &Path,
    target: &Path,
) -> Result<bool, ResponseError> {
    let mut config = String::new();
    fs.open_trusted_file(path, 0o022)
        .and_then(|file| file.take(1024 * 1024 + 1).read_to_string(&mut config))
        .map_err(super::fs_error)?;
    if config.len() > 1024 * 1024 {
        return Err(super::conflict(
            "managed site configuration exceeds the logging limit",
        ));
    }
    if !set_pool_log_fallback(&mut config) {
        return Ok(false);
    }
    txn.stage(target, config, 0o644, super::agent_owner())
        .map_err(super::fs_error)?;
    Ok(true)
}

pub(crate) fn set_pool_log_fallback(config: &mut String) -> bool {
    if !config.contains(FASTCGI) || config.contains("        fastcgi_param PHP_ADMIN_VALUE ") {
        return false;
    }
    // PHP-FPM can reuse a worker for a sibling vhost on the same pool.
    // Every PHP request must explicitly select or clear the log pathname.
    *config = config.replace(FASTCGI, &format!("{PHP_STDERR}\n{FASTCGI}"));
    true
}

/// Instrument pools created by earlier releases or shared-pool callers.
pub(crate) async fn migrate_pools(
    ops: &Operations,
    sites: &[super::TrafficConfig],
) -> Result<(), ResponseError> {
    use std::collections::{BTreeMap, BTreeSet};

    let users: BTreeSet<_> = sites.iter().map(|site| site.user.clone()).collect();
    if users.is_empty() {
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let guard = super::ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(super::config_error)?;
    let fs = ops.fs.clone();
    let txn = spawn_blocking(move || -> Result<_, ResponseError> {
        let mut txn = super::ConfigTxn::new(fs.clone());
        let mut reloads = BTreeMap::<String, Vec<_>>::new();
        for user in users {
            if Instant::now() >= deadline {
                return Err(super::timed_out());
            }
            validate::account_name(&user)?;
            let Some(uid) = crate::account::quota_uid(&fs, &user)? else {
                continue;
            };
            let Some(pool) = super::account_pool(&fs, &user)? else {
                continue;
            };
            if !pool.disabled() && !super::php_binary_exists(&fs, &pool.version)? {
                continue;
            }
            let mut contents = String::new();
            fs.open_trusted_file(&pool.path, 0o022)
                .and_then(|file| file.take(64 * 1024 + 1).read_to_string(&mut contents))
                .map_err(super::fs_error)?;
            if contents.len() > 64 * 1024 || pool_enabled(&contents, uid) {
                continue;
            }
            configure_pool(&mut contents, &user, uid);
            txn.stage(&pool.path, contents, 0o644, super::agent_owner())
                .map_err(super::fs_error)?;
            if !pool.disabled() {
                if pool.dedicated {
                    super::account_php::stage_unit(&fs, &mut txn, &user, &pool.version, true)?;
                } else {
                    reloads.entry(pool.version).or_default().push(pool.path);
                }
            }
        }
        if txn.is_empty() {
            return Ok(None);
        }
        txn.test(storage_command());
        for (version, paths) in reloads {
            txn.test(super::php_test(&version));
            let probe = txn.stage_php_probe(&version).map_err(super::fs_error)?;
            if let Some((first, others)) = paths.split_first() {
                txn.apply_php_pool(
                    super::php_command("reload", &version),
                    first,
                    others
                        .iter()
                        .map(std::path::PathBuf::as_path)
                        .chain(probe.as_deref()),
                )
                .map_err(super::fs_error)?;
            }
        }
        Ok(Some(txn))
    })
    .await
    .map_err(|_| unavailable())??;
    if let Some(txn) = txn {
        txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(super::config_error)?;
    }
    Ok(())
}

#[derive(Serialize)]
struct Entry {
    level: SiteLogLevel,
    text: String,
    #[serde(skip)]
    at: PrimitiveDateTime,
}

pub(crate) async fn read(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let input = validate::site_log_params(params, read_env)?;
    let permit = SLOTS.try_acquire().map_err(|_| unavailable())?;
    let fs = ops.fs.clone();
    let work = spawn_blocking(move || {
        let _permit = permit;
        let _guard = fs
            .lock_configuration_for_read()
            .map_err(|_| unavailable())?;
        validate::username_at(&input.user, &fs.system_path("/etc/passwd"))?;
        let id = super::traffic_identity(&fs, &input.user, &input.domain).map_err(|error| {
            if matches!(error.code, ErrorCode::Conflict) {
                ResponseError::new(ErrorCode::NotFound, "Hosted site not found.")
            } else {
                error
            }
        })?;
        match id {
            Some(id) => {
                let (pool_uid, version) = if matches!(input.source, SiteLogSource::Php) {
                    let owner = super::ready_account(&fs, &input.user)
                        .ok()
                        .map(|(owner, _)| owner.uid);
                    let version = super::account_pool(&fs, &input.user)
                        .ok()
                        .flatten()
                        .map(|pool| pool.version);
                    (owner, version)
                } else {
                    (None, None)
                };
                read_tail(&fs, &id, &input, pool_uid, version.as_deref()).map_err(|_| unavailable())
            }
            None => Ok(json!({"entries": [], "limited": false})),
        }
    });
    timeout_at(deadline.min(Instant::now() + Duration::from_secs(3)), work)
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?
}

fn unavailable() -> ResponseError {
    ResponseError::new(ErrorCode::Internal, "Site error logs are unavailable.")
}

fn read_tail(
    fs: &FsRoot,
    id: &str,
    input: &SiteLogRead,
    pool_uid: Option<u32>,
    php_version: Option<&str>,
) -> io::Result<Value> {
    let directory = optional_directory(fs.trusted_directory(&storage::site_path(id)))?;
    let slow = pool_uid
        .filter(|_| directory.is_some())
        .map(|uid| optional_directory(fs.trusted_directory(&storage::pool_path(uid))))
        .transpose()?
        .flatten();
    let master = php_version.zip(pool_uid).map(|(version, uid)| {
        (
            format!("php{version}-fpm.log"),
            storage::pool_label(&input.user, uid),
        )
    });
    let budget = input.kib * 1024;
    let slow_budget = if slow.is_some() { budget / 4 } else { 0 };
    let master_budget = if master.is_some() { budget / 4 } else { 0 };
    let slow_lines = if slow.is_some() { MAX_LINES / 4 } else { 0 };
    let master_lines = if master.is_some() { MAX_LINES / 4 } else { 0 };
    let sensitive = SENSITIVE.as_ref().map_err(io::Error::other)?;
    let mut entries = Vec::new();
    let (mut remaining, mut lines) = (
        budget - slow_budget - master_budget,
        MAX_LINES - slow_lines - master_lines,
    );
    let mut limited = false;
    if let Some(directory) = directory {
        let name = match input.source {
            SiteLogSource::Nginx => "nginx.log",
            SiteLogSource::Php => "php.log",
        };
        let directory = if matches!(input.source, SiteLogSource::Nginx) {
            fs.trusted_directory(&storage::nginx_directory(id))?
        } else {
            directory
        };
        limited |= read_files(
            name,
            &mut remaining,
            &mut lines,
            |name| storage::open_log(fs, &directory, name),
            |line| entries.extend(entry(line, sensitive, input.source)),
        )?;
    } else if let Some(directory) = optional_directory(fs.hosted_log_directory())? {
        // Keep the previous generation-specific viewer usable while the
        // background migration is pending.
        limited |= read_files(
            &name(input.source, id),
            &mut remaining,
            &mut lines,
            |name| FsRoot::open_private_log_at(&directory, OsStr::new(name)),
            |line| entries.extend(entry(line, sensitive, input.source)),
        )?;
    }
    if let Some((directory, uid)) = slow.zip(pool_uid) {
        let site_root = format!("/home/{}/web/{}", input.user, input.domain);
        let pool = format!(" [pool {}] pid ", storage::pool_label(&input.user, uid));
        // The files are scanned backwards, so the script record precedes
        // its FPM header. Never emit unlabelled trace frames.
        let mut script: Option<String> = None;
        remaining += slow_budget;
        lines += slow_lines;
        limited |= read_files(
            "slow.log",
            &mut remaining,
            &mut lines,
            |name| storage::open_log(fs, &directory, name),
            |line| {
                let next = std::str::from_utf8(line).ok().and_then(|line| {
                    line.strip_prefix("script_filename = ")
                        .filter(|path| site_script(&site_root, path))
                });
                if let Some(path) = script.take() {
                    entries.extend(slow_entry(line, &pool, &path, sensitive));
                }
                script = next.map(str::to_owned);
            },
        )?;
    }
    if let Some((name, label)) = master {
        let pool = format!("[pool {label}] ");
        let directory = Path::new("/var/log");
        remaining += master_budget;
        lines += master_lines;
        limited |= read_files(
            &name,
            &mut remaining,
            &mut lines,
            |name| fs.open_trusted_file(&directory.join(name), 0o022),
            |line| entries.extend(master_entry(line, &pool, sensitive)),
        )?;
    }
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.at));
    let needle = input.search.to_lowercase();
    entries.retain(|entry| {
        input.level.is_none_or(|level| level == entry.level)
            && (needle.is_empty() || entry.text.to_lowercase().contains(&needle))
    });
    Ok(json!({"entries": entries, "limited": limited}))
}

fn optional_directory(result: io::Result<File>) -> io::Result<Option<File>> {
    match result {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_files(
    name: &str,
    remaining: &mut usize,
    lines: &mut usize,
    open: impl Fn(&str) -> io::Result<File>,
    mut visit: impl FnMut(&[u8]),
) -> io::Result<bool> {
    let mut limited = false;
    for file_name in [name, &format!("{name}.1")] {
        let mut file = match open(file_name) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let length = file.metadata()?.len();
        let start = length.saturating_sub(*remaining as u64);
        let count = (length - start) as usize;
        limited |= start != 0;
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::with_capacity(count);
        file.take(count as u64).read_to_end(&mut bytes)?;
        *remaining -= bytes.len();
        let mut records = bytes.split(|&byte| byte == b'\n');
        // Ignore incomplete records at either end of the window.
        records.next_back();
        if start != 0 {
            records.next();
        }
        for line in records.rev() {
            if *lines == 0 {
                return Ok(true);
            }
            *lines -= 1;
            visit(line);
        }
        // A caller may associate adjacent lines, never lines in separate files.
        visit(b"");
    }
    Ok(limited)
}

fn site_script(site_root: &str, script: &str) -> bool {
    Path::new(script)
        .strip_prefix(site_root)
        .is_ok_and(|relative| {
            relative
                .components()
                .all(|component| matches!(component, Component::Normal(_)))
        })
}

fn slow_entry(line: &[u8], pool: &str, script: &str, sensitive: &Regex) -> Option<Entry> {
    let header = std::str::from_utf8(line).ok()?;
    let (date, pid) = header.strip_prefix('[')?.split_once(']')?;
    let pid = pid.strip_prefix(pool)?;
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let at = php_date(date)?;
    redacted(
        SiteLogLevel::Warn,
        &format!("[{date}] PHP-FPM slow request: {script}"),
        at,
        sensitive,
    )
}

// The FPM master uses one distribution log per PHP version. Only expose
// pool lifecycle records attributed by the master, never worker stderr or
// file paths copied from requests. The slowlog adds the site-specific detail.
fn master_entry(line: &[u8], pool: &str, sensitive: &Regex) -> Option<Entry> {
    let text = std::str::from_utf8(line).ok()?;
    let (date, message) = text.strip_prefix('[')?.split_once("] ")?;
    let at = php_date(date)?;
    let (severity, message) = message.split_once(": ")?;
    let level = match severity {
        "NOTICE" => SiteLogLevel::Notice,
        "WARNING" => SiteLogLevel::Warn,
        "ERROR" => SiteLogLevel::Error,
        "ALERT" => SiteLogLevel::Alert,
        _ => return None,
    };
    let diagnostic = message.strip_prefix(pool)?;
    if let Some(children) = diagnostic.strip_prefix("server reached pm.max_children setting (") {
        let (count, _) = children.split_once(')')?;
        count.parse::<u32>().ok()?;
        return redacted(
            level,
            &format!("[{date}] PHP-FPM pool reached its {count}-worker limit"),
            at,
            sensitive,
        );
    }
    let child = diagnostic.strip_prefix("child ")?;
    let (pid, status) = child.split_once(' ')?;
    pid.parse::<u32>().ok()?;
    let action = if status == "started" {
        "started"
    } else if status.starts_with("exited with code ") {
        "exited"
    } else if status.starts_with("exited on signal ") {
        "exited after a signal"
    } else {
        return None;
    };
    redacted(
        level,
        &format!("[{date}] PHP-FPM pool worker {pid} {action}"),
        at,
        sensitive,
    )
}

fn php_date(date: &str) -> Option<PrimitiveDateTime> {
    PrimitiveDateTime::parse(
        date.get(..20)?,
        format_description!("[day]-[month repr:short]-[year] [hour]:[minute]:[second]"),
    )
    .ok()
}

fn entry(line: &[u8], sensitive: &Regex, source: SiteLogSource) -> Option<Entry> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    let text = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
    if has_control(text) {
        return None;
    }
    if matches!(source, SiteLogSource::Php)
        && let Some((date, message)) = text
            .strip_prefix('[')
            .and_then(|line| line.split_once("] "))
    {
        let at = php_date(date)?;
        let level = php_severity(message).unwrap_or(SiteLogLevel::Error);
        return redacted(level, text, at, sensitive);
    }

    let at = PrimitiveDateTime::parse(
        text.get(..19)?,
        format_description!("[year]/[month]/[day] [hour]:[minute]:[second]"),
    )
    .ok()?;
    let (severity, _) = text.get(19..)?.strip_prefix(" [")?.split_once(']')?;
    let level = match severity {
        "debug" => SiteLogLevel::Debug,
        "info" => SiteLogLevel::Info,
        "notice" => SiteLogLevel::Notice,
        "warn" => SiteLogLevel::Warn,
        "error" => SiteLogLevel::Error,
        "crit" => SiteLogLevel::Crit,
        "alert" => SiteLogLevel::Alert,
        "emerg" => SiteLogLevel::Emerg,
        _ => return None,
    };
    // Drop nginx's request context, which can contain arbitrary query values
    // and referrers. Replace the entire message on a credential match.
    let context = [
        ", client: ",
        ", server: ",
        ", request: ",
        ", upstream: ",
        ", host: ",
        ", referrer: ",
    ]
    .iter()
    .filter_map(|&separator| text.find(separator))
    .min();
    let level = if matches!(source, SiteLogSource::Php) {
        php_level(text).unwrap_or(level)
    } else {
        level
    };
    redacted(
        level,
        context.map_or(text, |start| &text[..start]),
        at,
        sensitive,
    )
}

fn redacted(
    level: SiteLogLevel,
    text: &str,
    at: PrimitiveDateTime,
    sensitive: &Regex,
) -> Option<Entry> {
    if text.len() > MAX_LINE_BYTES || has_control(text) {
        return None;
    }
    let text = if sensitive.is_match(text) {
        "[Log entry redacted]"
    } else {
        text
    };
    Some(Entry {
        level,
        text: text.to_owned(),
        at,
    })
}

fn has_control(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

fn php_level(text: &str) -> Option<SiteLogLevel> {
    let (_, message) = text.split_once("FastCGI sent in stderr: \"")?;
    php_severity(message.strip_prefix("PHP message: ").unwrap_or(message))
}

fn php_severity(message: &str) -> Option<SiteLogLevel> {
    let (level, _) = message.strip_prefix("PHP ")?.split_once(':')?;
    match level {
        "Warning" => Some(SiteLogLevel::Warn),
        "Notice" | "Deprecated" | "Strict Standards" => Some(SiteLogLevel::Notice),
        "Fatal error" | "Parse error" | "Recoverable fatal error" => Some(SiteLogLevel::Error),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
