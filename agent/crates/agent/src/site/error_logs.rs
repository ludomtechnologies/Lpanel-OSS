use std::{
    env,
    ffi::OsStr,
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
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
use tokio::{
    sync::Semaphore,
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

use crate::{fs_root::FsRoot, operations::Operations, templates::legacy_error_log_path};

const PREFIX: &str = "/var/log/nginx/domains/";
const MAX_LINES: usize = 1024;
const MAX_LINE_BYTES: usize = 8192;
const FASTCGI: &str = "        include fastcgi.conf;\n        fastcgi_pass ";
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
    let nginx = format!("    error_log {PREFIX}{}", name(SiteLogSource::Nginx, id));
    let php = format!(
        "        error_log {PREFIX}{};",
        name(SiteLogSource::Php, id)
    );
    config
        .lines()
        .any(|line| matches!(line.strip_prefix(&nginx), Some(";" | " crit;")))
        && (!config.contains(FASTCGI) || config.lines().any(|line| line == php))
}

pub(crate) fn configure(config: &mut String, domain: &str, id: &str) {
    let legacy = legacy_error_log_path(domain);
    let nginx = name(SiteLogSource::Nginx, id);
    let php = name(SiteLogSource::Php, id);
    *config = config.replace(
        &format!("\n    error_log {legacy}"),
        &format!("\n    error_log {PREFIX}{nginx}"),
    );
    if !config.contains(&format!("        error_log {PREFIX}{php};")) {
        // PHP-FPM sends request diagnostics over FastCGI when error_log is
        // empty. nginx writes them through its own descriptor. PHP workers
        // never need permission to traverse the log directory.
        *config = config.replace(
            FASTCGI,
            &format!("        error_log {PREFIX}{php};\n        fastcgi_param PHP_ADMIN_VALUE \"log_errors=1\\nerror_log=''\";\n{FASTCGI}"),
        );
    }
}

#[derive(Serialize)]
struct Entry<'a> {
    level: SiteLogLevel,
    text: &'a str,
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
            Some(id) => read_tail(&fs, &id, &input).map_err(|_| unavailable()),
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

fn read_tail(fs: &FsRoot, id: &str, input: &SiteLogRead) -> io::Result<Value> {
    let directory = match fs.hosted_log_directory() {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(json!({"entries": [], "limited": false}));
        }
        Err(error) => return Err(error),
    };
    let name = name(input.source, id);
    let mut buffers = Vec::with_capacity(2);
    let mut remaining = input.kib * 1024;
    let mut previous = None;
    let mut limited = false;
    for file_name in [&name, &format!("{name}.1")] {
        if remaining == 0 {
            limited = true;
            break;
        }
        let mut file = match FsRoot::open_private_log_at(&directory, OsStr::new(file_name)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        let identity = (metadata.dev(), metadata.ino());
        if previous == Some(identity) {
            continue;
        }
        previous = Some(identity);
        let start = metadata.len().saturating_sub(remaining as u64);
        let count = (metadata.len() - start) as usize;
        limited |= start != 0;
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::with_capacity(count);
        file.take(count as u64).read_to_end(&mut bytes)?;
        remaining -= bytes.len();
        buffers.push((bytes, start != 0));
    }

    let sensitive = SENSITIVE.as_ref().map_err(io::Error::other)?;
    let needle = input.search.to_lowercase();
    let mut entries = Vec::new();
    let mut scanned = 0;
    for (bytes, partial_start) in &buffers {
        let mut lines = bytes.split(|&byte| byte == b'\n');
        // The last slice is empty after a trailing newline, or an
        // unfinished record that could end in a credential.
        lines.next_back();
        if *partial_start {
            lines.next();
        }
        for line in lines.rev() {
            if scanned == MAX_LINES {
                limited = true;
                break;
            }
            scanned += 1;
            if let Some(entry) = entry(line, sensitive, input.source)
                && input.level.is_none_or(|level| level == entry.level)
                && (needle.is_empty() || entry.text.to_lowercase().contains(&needle))
            {
                entries.push(entry);
            }
        }
    }
    Ok(json!({"entries": entries, "limited": limited}))
}

fn entry<'a>(line: &'a [u8], sensitive: &Regex, source: SiteLogSource) -> Option<Entry<'a>> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    let text = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
    let timestamp = text.as_bytes().get(..20)?;
    // Accept only the timestamped records written by nginx. Continuation
    // lines and stack trace fragments can contain unlabelled values.
    if timestamp
        .iter()
        .enumerate()
        .any(|(index, byte)| match index {
            4 | 7 => *byte != b'/',
            10 | 19 => *byte != b' ',
            13 | 16 => *byte != b':',
            _ => !byte.is_ascii_digit(),
        })
    {
        return None;
    }
    let (severity, _) = text.get(20..)?.strip_prefix('[')?.split_once(']')?;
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
    if text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    {
        return None;
    }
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
    let text = context.map_or(text, |start| &text[..start]);
    let level = if matches!(source, SiteLogSource::Php) {
        php_level(text).unwrap_or(level)
    } else {
        level
    };
    let text = if sensitive.is_match(text) {
        "[Log entry redacted]"
    } else {
        text
    };
    Some(Entry { level, text })
}

fn php_level(text: &str) -> Option<SiteLogLevel> {
    let (_, message) = text.split_once("FastCGI sent in stderr: \"")?;
    let message = message.strip_prefix("PHP message: ").unwrap_or(message);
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
