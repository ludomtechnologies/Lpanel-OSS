use std::{
    fs::File,
    io::{self, Read, Write},
    ops::Range,
    path::{Path, PathBuf},
};

use lpanel_proto::validate::site_copy::{Database, Mode, Parts};
use serde::{Deserialize, Serialize};

use zeroize::Zeroizing;

use crate::fs_root::{Owner, appinstall::read_app_metadata};

const LIMIT: u64 = 64 * 1024;
const STAGING_CONSTANTS: &str =
    "\ndefine('WP_ENVIRONMENT_TYPE', 'staging');\ndefine('DISABLE_WP_CRON', true);\n";
const STAGING_PLUGIN_NAME: &str = "lpanel-staging.php";
const STAGING_PLUGIN_PATH: &str = "wp-content/mu-plugins/lpanel-staging.php";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Format {
    #[serde(rename = "wordpress")]
    WordPress,
    Laravel,
    Joomla,
}

impl Format {
    pub(super) fn filename(self) -> &'static str {
        match self {
            Self::WordPress => "wp-config.php",
            Self::Laravel => ".env",
            Self::Joomla => "configuration.php",
        }
    }

    pub(super) fn for_filename(name: &[u8]) -> Option<Self> {
        [Self::WordPress, Self::Laravel, Self::Joomla]
            .into_iter()
            .find(|format| format.filename().as_bytes() == name)
    }

    fn fields(self) -> [&'static str; 3] {
        match self {
            Self::WordPress => ["DB_NAME", "DB_USER", "DB_PASSWORD"],
            Self::Laravel => ["DB_DATABASE", "DB_USERNAME", "DB_PASSWORD"],
            Self::Joomla => ["db", "user", "password"],
        }
    }

    fn assignment<'a>(self, line: &'a str, field: &str) -> Option<&'a str> {
        let trimmed = line.trim_start();
        match self {
            Self::Laravel => trimmed
                .strip_prefix("export ")
                .unwrap_or(trimmed)
                .trim_start()
                .strip_prefix(field)?
                .trim_start()
                .strip_prefix('='),
            Self::Joomla => trimmed
                .strip_prefix("public ")?
                .trim_start()
                .strip_prefix('$')?
                .strip_prefix(field)?
                .trim_start()
                .strip_prefix('='),
            Self::WordPress => {
                let call = trimmed.strip_prefix('\\').unwrap_or(trimmed);
                if !call.get(..6)?.eq_ignore_ascii_case("define") {
                    return None;
                }
                let args = call[6..].trim_start().strip_prefix('(')?.trim_start();
                let (quoted, after) = quoted(args)?;
                if quoted != field {
                    return None;
                }
                after.trim_start().strip_prefix(',')
            }
        }
    }

    fn value(self, line: &str, field: &str) -> Option<Range<usize>> {
        let value = self.assignment(line, field)?;
        let value = value.trim_start();
        let (literal, offset) = if let Some((literal, trailing)) = quoted(value) {
            let trailing = trailing.trim_start();
            let trailing = match self {
                Self::Laravel => trailing,
                Self::Joomla => trailing.strip_prefix(';')?,
                Self::WordPress => trailing.strip_prefix(')')?.trim_start().strip_prefix(';')?,
            }
            .trim_start();
            if !(trailing.is_empty()
                || trailing.starts_with('#')
                || self != Self::Laravel && trailing.starts_with("//"))
            {
                return None;
            }
            (literal, 1)
        } else if self == Self::Laravel {
            (value.split('#').next()?.trim_end(), 0)
        } else {
            return None;
        };
        if literal.contains(['\n', '\r', '\\', '$', '\0']) {
            return None;
        }
        let start = value.as_ptr() as usize - line.as_ptr() as usize + offset;
        Some(start..start + literal.len())
    }
}

fn quoted(input: &str) -> Option<(&str, &str)> {
    let quote = *input.as_bytes().first()?;
    if !matches!(quote, b'\'' | b'"') {
        return None;
    }
    input[1..].split_once(char::from(quote))
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Application {
    pub path: PathBuf,
    pub format: Format,
    pub database: Option<String>,
    pub host: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    pub apps: Vec<Application>,
    pub error: Option<String>,
}

struct Config {
    pub format: Format,
    contents: Zeroizing<String>,
}

impl Config {
    fn read(root: &File, owner: Owner, format: Format) -> io::Result<Option<Self>> {
        let contents = match read_app_metadata(root, Path::new(format.filename()), owner, LIMIT) {
            Ok(contents) => Zeroizing::new(contents),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let config = Self { format, contents };
        if !match format {
            Format::WordPress => ![
                "wp-content/db.php",
                "wp-content/object-cache.php",
                "wp-content/advanced-cache.php",
                "wp-cli.yml",
                "wp-cli.local.yml",
            ]
            .into_iter()
            .try_fold(false, |found, path| {
                Ok::<_, io::Error>(found || root_has(root, path)?)
            })?,
            Format::Laravel => {
                root_has(root, "artisan")? && !root_has(root, "bootstrap/cache/config.php")?
            }
            Format::Joomla => config.contents.contains("class JConfig"),
        } {
            return Err(unsupported());
        }
        config.check_syntax()?;
        Ok(Some(config))
    }

    fn check_syntax(&self) -> io::Result<()> {
        use regex::Regex;
        use std::sync::LazyLock;

        static WP_DEFINE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
            r#"(?i)^\\?define\s*\(\s*(?:'[^'\\]*'|"[^"\\$]*")\s*,\s*(?:'[^'\\]*'|"[^"\\$]*"|true|false|[0-9]+)\s*\)\s*;$"#
        ).expect("WordPress literal grammar")
        });
        static WP_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"^\$table_prefix\s*=\s*['"][A-Za-z0-9_]+['"]\s*;$"#)
                .expect("WordPress table-prefix grammar")
        });
        static JOOMLA: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
            r#"^public\s+\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:'[^'\\]*'|"[^"\\$]*"|true|false|null|-?[0-9]+)\s*;$"#
        ).expect("Joomla literal grammar")
        });
        static ENV: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
            r##"^(?:export )?[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:'[^']*'|"[^"\\]*"|[^\s'"#]*)\s*(?:#.*)?$"##
        ).expect("dotenv assignment grammar")
        });

        if self.format != Format::Laravel && self.contents.contains("?>") {
            return Err(unsupported());
        }
        let mut in_comment = false;
        let mut in_abspath = false;
        let mut bootstrap = false;
        let mut class = false;
        let mut closed = false;
        let mut keys = std::collections::HashSet::new();
        for (index, raw) in self.contents.lines().enumerate() {
            let line = raw.trim();
            if self.format == Format::Laravel {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let key = line
                    .split_once('=')
                    .map(|(key, _)| key.trim())
                    .ok_or_else(unsupported)?
                    .trim_start_matches("export ");
                if !ENV.is_match(line)
                    || !keys.insert(key)
                    || matches!(key, "APP_CONFIG_CACHE" | "APP_ENV_FILE")
                    || (key.starts_with("DB_")
                        && ![
                            "DB_CONNECTION",
                            "DB_HOST",
                            "DB_PORT",
                            "DB_DATABASE",
                            "DB_USERNAME",
                            "DB_PASSWORD",
                            "DB_URL",
                            "DB_SOCKET",
                        ]
                        .contains(&key))
                {
                    return Err(unsupported());
                }
                continue;
            }
            if in_comment {
                if let Some((_, tail)) = line.split_once("*/") {
                    if !tail.trim().is_empty() {
                        return Err(unsupported());
                    }
                    in_comment = false;
                }
                continue;
            }
            if let Some(comment) = line.strip_prefix("/*") {
                if let Some((_, tail)) = comment.split_once("*/") {
                    if !tail.trim().is_empty() {
                        return Err(unsupported());
                    }
                } else {
                    in_comment = true;
                }
                continue;
            }
            if line.is_empty()
                || line.starts_with("//")
                || line.starts_with('#')
                || index == 0 && line == "<?php"
            {
                continue;
            }
            match self.format {
                Format::WordPress => {
                    // Normalize white space outside quoted literals only for
                    // these fixed ABSPATH and bootstrap statements.
                    let compact = line
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect::<String>();
                    if bootstrap {
                        return Err(unsupported());
                    }
                    if in_abspath {
                        if compact == "}" {
                            in_abspath = false;
                        } else if !matches!(
                            compact.as_str(),
                            "define('ABSPATH',__DIR__.'/');"
                                | "define('ABSPATH',dirname(__FILE__).'/');"
                        ) {
                            return Err(unsupported());
                        }
                    } else if matches!(
                        compact.as_str(),
                        "if(!defined('ABSPATH')){" | r#"if(!defined("ABSPATH")){"#
                    ) {
                        in_abspath = true;
                    } else if matches!(
                        compact.as_str(),
                        "require_onceABSPATH.'wp-settings.php';"
                            | "require_once__DIR__.'/wp-settings.php';"
                    ) {
                        bootstrap = true;
                    } else if !WP_PREFIX.is_match(line) && !WP_DEFINE.is_match(line) {
                        return Err(unsupported());
                    }
                }
                Format::Joomla => {
                    if matches!(line, "class JConfig {" | "class JConfig") && !class {
                        class = true;
                    } else if class && !closed && line == "}" {
                        closed = true;
                    } else if !(class && !closed && (line == "{" || JOOMLA.is_match(line))) {
                        return Err(unsupported());
                    }
                }
                Format::Laravel => unreachable!(),
            }
        }
        if in_comment
            || in_abspath
            || self.format == Format::WordPress
                && (!bootstrap || !self.contents.starts_with("<?php"))
            || self.format == Format::Joomla && !closed
        {
            return Err(unsupported());
        }
        Ok(())
    }

    fn field(&self, name: &str) -> io::Result<Option<Range<usize>>> {
        let mut offset = 0;
        let mut result = None;
        let mut comment = false;
        for line in self.contents.split_inclusive('\n') {
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if self.format != Format::Laravel && trimmed.trim_start().starts_with("/*") {
                comment = true;
            }
            if self.format.assignment(trimmed, name).is_some() {
                if comment || result.is_some() {
                    return Err(unsupported());
                }
                let value = self.format.value(trimmed, name).ok_or_else(unsupported)?;
                result = Some((offset + value.start)..(offset + value.end));
            }
            if trimmed.contains("*/") {
                comment = false;
            }
            offset += line.len();
        }
        Ok(result)
    }

    pub fn login(&self) -> io::Result<Option<[&str; 3]>> {
        if self.format == Format::Laravel
            && self
                .field("DB_CONNECTION")?
                .is_some_and(|range| &self.contents[range] == "sqlite")
        {
            // Laravel's default database/database.sqlite is within the copied
            // project. Custom paths can refer to a shared or live database.
            if self.field("DB_DATABASE")?.is_some_and(|range| {
                !matches!(&self.contents[range], "" | "database/database.sqlite")
            }) {
                return Err(unsupported());
            }
            return Ok(None);
        }
        let mut fields = [""; 3];
        for (index, name) in self.format.fields().into_iter().enumerate() {
            let range = self.field(name)?.ok_or_else(unsupported)?;
            fields[index] = &self.contents[range];
        }
        Ok(Some(fields))
    }

    pub fn local_engine(&self) -> io::Result<Option<lpanel_proto::validate::DatabaseEngine>> {
        use lpanel_proto::validate::DatabaseEngine;
        let (host, kind) = match self.format {
            Format::WordPress => ("DB_HOST", None),
            Format::Laravel => ("DB_HOST", Some("DB_CONNECTION")),
            Format::Joomla => ("host", Some("dbtype")),
        };
        let host_ok = self
            .field(host)?
            .is_some_and(|range| matches!(&self.contents[range], "localhost" | "127.0.0.1"));
        if !host_ok {
            return Ok(None);
        }
        let engine = match kind {
            None => Some(DatabaseEngine::Mariadb),
            Some(kind) => match self.field(kind)?.map(|range| &self.contents[range]) {
                Some("mysql" | "mysqli" | "mariadb" | "pdomysql") => Some(DatabaseEngine::Mariadb),
                Some("pgsql" | "postgresql") => Some(DatabaseEngine::Postgresql),
                _ => None,
            },
        };
        if self.format == Format::Laravel {
            let port = self.field("DB_PORT")?.map(|range| &self.contents[range]);
            let valid_port = match engine {
                Some(DatabaseEngine::Mariadb) => matches!(port, None | Some("3306")),
                Some(DatabaseEngine::Postgresql) => port == Some(crate::postgresql::PORT),
                None => false,
            };
            if !valid_port || self.has_custom_connection()? {
                return Ok(None);
            }
        }
        Ok(engine)
    }

    fn has_custom_connection(&self) -> io::Result<bool> {
        for field in ["DB_URL", "DATABASE_URL", "DB_SOCKET"] {
            if self.field(field)?.is_some_and(|range| !range.is_empty()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn write(self, payload: &File, request: &Request, login: Option<[&str; 3]>) -> io::Result<()> {
        let mut contents = self.contents.clone();
        if let Some(values) = login {
            let mut edits = Vec::new();
            for (field, value) in self.format.fields().into_iter().zip(values) {
                let existing = self.field(field)?.ok_or_else(unsupported)?;
                // Accept literal credentials that are safe in all three formats.
                if value.contains(['\r', '\n', '\'', '"', '\\', '$', '#', '\0']) {
                    return Err(unsupported());
                }
                edits.push((existing, value));
            }
            edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
            for (range, value) in edits {
                contents.replace_range(range, value);
            }
        }
        if request.origin != request.destination {
            contents = rewrite_urls(
                &contents,
                &request.origin,
                &request.destination,
                &request.scheme,
            );
        }
        if self.format == Format::Laravel {
            // A cached config can still point to the old database even after
            // .env has changed. Refuse a copy until the tenant clears it.
            if root_has(payload, "bootstrap/cache/config.php")? {
                return Err(io::Error::other(
                    "Clear Laravel's configuration cache before copying.",
                ));
            }
        }
        if self.format == Format::WordPress && request.parts != Parts::Database {
            apply_wordpress_staging(payload, &mut contents, request.mode)?;
        }
        if request.parts == Parts::Database || contents != self.contents {
            let temp = format!(".lpanel-copy-{}", request.request_id);
            let mut file = crate::files::create_site_config(payload, temp.as_ref())?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            rustix::fs::renameat(payload, &temp, payload, self.format.filename())?;
            payload.sync_all()?;
        }
        Ok(())
    }
}

fn apply_wordpress_staging(payload: &File, contents: &mut String, mode: Mode) -> io::Result<()> {
    use crate::appinstall::wordpress::copy::STAGING_PLUGIN;
    use crate::fs_root::appinstall::open_directory;

    if mode == Mode::Staging {
        for name in [
            "WP_ENVIRONMENT_TYPE",
            "DISABLE_WP_CRON",
            "WP_CONTENT_DIR",
            "WPMU_PLUGIN_DIR",
        ] {
            if contents.contains(name) {
                return Err(io::Error::other(
                    "Use standard WordPress staging and plugin settings.",
                ));
            }
        }
        if !contents.starts_with("<?php\n") && !contents.starts_with("<?php\r\n") {
            return Err(unsupported());
        }
        contents.insert_str(5, STAGING_CONSTANTS);
        let mut dir = payload.try_clone()?;
        for name in ["wp-content", "mu-plugins"] {
            match rustix::fs::mkdirat(&dir, name, rustix::fs::Mode::from_bits_truncate(0o755)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => (),
                Err(error) => return Err(error.into()),
            }
            dir = open_directory(&dir, Path::new(name))?;
        }
        let mut plugin = crate::files::create_site_config(&dir, STAGING_PLUGIN_NAME.as_ref())?;
        plugin.write_all(STAGING_PLUGIN)?;
        plugin.sync_all()?;
        dir.sync_all()?;
    } else if mode == Mode::Push {
        if contents
            .strip_prefix("<?php")
            .is_some_and(|php| php.starts_with(STAGING_CONSTANTS))
        {
            contents.replace_range(5..5 + STAGING_CONSTANTS.len(), "");
        }
        if root_has(payload, STAGING_PLUGIN_PATH)? {
            let dir = open_directory(payload, Path::new("wp-content/mu-plugins"))?;
            let plugin =
                crate::fs_root::appinstall::open_update_entry(&dir, STAGING_PLUGIN_NAME.as_ref())?
                    .ok_or_else(unsupported)?;
            if !plugin.metadata()?.is_file() {
                return Err(unsupported());
            }
            let mut bytes = Vec::new();
            File::open(crate::fs_root::directory_path(&plugin))?
                .take(STAGING_PLUGIN.len() as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes != STAGING_PLUGIN {
                return Err(unsupported());
            }
            rustix::fs::unlinkat(&dir, STAGING_PLUGIN_NAME, rustix::fs::AtFlags::empty())?;
            dir.sync_all()?;
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub(super) struct Rewrite<'a> {
    pub request_id: &'a str,
    pub mode: Mode,
    pub parts: Parts,
    pub databases: &'a [Database],
    pub destination: &'a str,
    pub origin: &'a str,
    pub scheme: &'a str,
    pub password: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    request_id: String,
    mode: Mode,
    parts: Parts,
    databases: Vec<Database>,
    destination: String,
    origin: String,
    scheme: String,
    #[serde(deserialize_with = "read_password")]
    password: Zeroizing<String>,
}

fn read_password<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(reader).map(Zeroizing::new)
}

pub(crate) const RUNTIME: &str = include_str!("runtime.php");
pub(super) const WP_GUARD: &str = include_str!("wp_guard.php");

pub(crate) fn verify_worker(stage: &File, args: &[String]) -> io::Result<()> {
    use landlock::AccessFs;
    use std::{os::unix::process::CommandExt, process::Command};

    let [
        filename,
        database,
        host,
        home,
        guard,
        env,
        scan,
        php,
        option,
        ini,
        wp_args @ ..,
    ] = args
    else {
        return Err(unsupported());
    };
    let format = Format::for_filename(filename.as_bytes()).ok_or_else(unsupported)?;
    if env != "/usr/bin/env"
        || !scan.starts_with("PHP_INI_SCAN_DIR=")
        || !php
            .strip_prefix("/usr/bin/php")
            .is_some_and(|version| lpanel_proto::validate::php_version_name(version).is_ok())
        || option != "-c"
    {
        return Err(unsupported());
    }
    let read = crate::files::ACCOUNT_FILE_READ;
    let system = [
        "/usr",
        "/etc/php",
        "/opt/lpanel/tools",
        "/dev/null",
        "/etc/ld.so.cache",
    ]
    .into_iter()
    .filter_map(|path| match File::open(path) {
        Ok(file) => Some(Ok((path, file))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => Some(Err(error)),
    })
    .collect::<io::Result<Vec<_>>>()?;
    let home = File::open(home)?;
    let guard_file = if format == Format::WordPress {
        Some(File::open(guard)?)
    } else {
        None
    };
    let mut rules = vec![(stage, read), (&home, crate::files::ACCOUNT_FILE_ACCESS)];
    for (path, file) in &system {
        rules.push((
            file,
            match *path {
                "/usr" => read | AccessFs::Execute,
                "/dev/null" => AccessFs::ReadFile | AccessFs::WriteFile,
                "/etc/ld.so.cache" => AccessFs::ReadFile.into(),
                _ => read,
            },
        ));
    }
    if let Some(file) = &guard_file {
        rules.push((file, AccessFs::ReadFile.into()));
    }
    crate::files::confine(rules)?;
    let mut command = Command::new(php);
    command
        .args(["-c", ini, "-d", "display_errors=0", "-d", "log_errors=0"])
        .env("PHP_INI_SCAN_DIR", &scan["PHP_INI_SCAN_DIR=".len()..]);
    if format == Format::WordPress {
        command
            .env("LPANEL_COPY_DATABASE", database)
            .env("LPANEL_COPY_HOST", host)
            .args(["/opt/lpanel/tools/bin/wp", &format!("--require={guard}")]);
        if wp_args.is_empty() {
            command.args([
                "eval",
                "echo 'verified';",
                "--skip-plugins",
                "--skip-themes",
                "--skip-packages",
            ]);
        } else {
            command.args(wp_args);
        }
    } else {
        let code = format!(
            "{}\n{}",
            RUNTIME.strip_prefix("<?php").ok_or_else(unsupported)?,
            "try { lpanel_copy_database($argv[1], getcwd(), $argv[2], $argv[3], false); echo 'verified'; } catch (Throwable $e) { exit(1); }",
        );
        command.args(["-r", &code, "--", filename, database, host]);
    }
    Err(command.exec())
}

pub(crate) fn worker(live: &File, stage: &File) -> io::Result<()> {
    let request = File::open("../site-copy-input")?;
    crate::files::confine([
        (live, crate::files::ACCOUNT_FILE_READ),
        (stage, crate::files::ACCOUNT_FILE_ACCESS),
    ])?;
    let owner = Owner {
        uid: nix::unistd::geteuid().as_raw(),
        gid: nix::unistd::getegid().as_raw(),
    };
    prepare(request, live, stage, owner, io::stdout().lock())
}

pub(in crate::appinstall) fn prepare(
    request: impl Read,
    live: &File,
    stage: &File,
    owner: Owner,
    mut output: impl Write,
) -> io::Result<()> {
    let request: Request = serde_json::from_reader(request.take(16 * 1024))?;
    if !crate::database::valid_operation_lock(&request.request_id) {
        return Err(unsupported());
    }
    let mut result = Prepared {
        apps: Vec::new(),
        error: None,
    };
    if let Err(error) = isolate(&request, live, stage, owner, &mut result.apps) {
        let message = error.to_string();
        result.error = Some(if error.kind() == io::ErrorKind::Other {
            message
        } else {
            "Could not read the application configuration safely.".into()
        });
        result.apps.clear();
    }
    serde_json::to_writer(&mut output, &result)?;
    Ok(())
}

fn isolate(
    request: &Request,
    live: &File,
    stage: &File,
    owner: Owner,
    apps: &mut Vec<Application>,
) -> io::Result<()> {
    use crate::fs_root::appinstall::open_directory;
    let input = request;
    let database_only = input.parts == Parts::Database;
    let tree = if database_only { live } else { stage };
    let configs = discover(tree, owner)?;
    if configs.is_empty() {
        if input.parts != Parts::Files || !input.databases.is_empty() {
            return Err(io::Error::other("Choose files only for a static site."));
        }
        return Ok(());
    }
    if input.parts == Parts::Files
        || database_only && (configs.len() != 1 || configs[0].0 != Path::new(""))
    {
        return Err(io::Error::other(
            "Choose files and databases for this application layout.",
        ));
    }
    let mut used = std::collections::HashSet::new();
    for (path, config) in configs {
        let filename = path.join(config.format.filename());
        let result = (|| {
            let format = config.format;
            let staged = if path.as_os_str().is_empty() {
                stage.try_clone()?
            } else {
                open_directory(stage, &path)?
            };
            let Some([name, user, _]) = config.login()? else {
                if input.parts != Parts::Both
                    || !root_has(&staged, "database/database.sqlite")?
                    || config.has_custom_connection()?
                {
                    return Err(unsupported());
                }
                config.write(&staged, request, None)?;
                apps.push(Application {
                    path,
                    format,
                    database: None,
                    host: None,
                });
                return Ok(());
            };
            let mapping = input
                .databases
                .iter()
                .find(|mapping| {
                    if database_only {
                        (Some(name), Some(user))
                            == (mapping.live.as_deref(), mapping.live_user.as_deref())
                    } else {
                        (name, user) == (mapping.source.as_str(), mapping.source_user.as_str())
                    }
                })
                .ok_or_else(unsupported)?;
            if config.local_engine()? != Some(mapping.engine) {
                return Err(unsupported());
            }
            let destination = mapping.destination.as_deref().ok_or_else(unsupported)?;
            let host_key = match format {
                Format::WordPress | Format::Laravel => "DB_HOST",
                Format::Joomla => "host",
            };
            let host = config.contents[config.field(host_key)?.ok_or_else(unsupported)?].to_owned();
            used.insert(mapping.source.as_str());
            config.write(
                &staged,
                request,
                Some([destination, destination, request.password.as_str()]),
            )?;
            apps.push(Application {
                path,
                format,
                database: Some(destination.to_owned()),
                host: Some(host),
            });
            Ok(())
        })();
        result.map_err(|_: io::Error| named(&filename))?;
    }
    if used.len() != input.databases.len() {
        return Err(io::Error::other(
            "Select precisely the databases used by the copied applications.",
        ));
    }
    Ok(())
}

fn discover(root: &File, owner: Owner) -> io::Result<Vec<(PathBuf, Config)>> {
    use crate::fs_root::appinstall::{open_directory, open_update_entry};
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    fn visit(
        dir: &File,
        path: &Path,
        owner: Owner,
        configs: &mut Vec<(PathBuf, Config)>,
        depth: usize,
        entries: &mut usize,
    ) -> io::Result<()> {
        for format in [Format::WordPress, Format::Laravel, Format::Joomla] {
            if let Some(config) = Config::read(dir, owner, format)
                .map_err(|_| named(&path.join(format.filename())))?
            {
                if configs.len() == 32
                    || !path.components().all(|part| {
                        part.as_os_str()
                            .as_bytes()
                            .iter()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(byte))
                    })
                {
                    return Err(named(&path.join(format.filename())));
                }
                configs.push((path.to_path_buf(), config));
            }
        }
        for entry in rustix::fs::Dir::read_from(dir)? {
            let entry = entry?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if matches!(name.as_bytes(), b"." | b"..") {
                continue;
            }
            *entries += 1;
            let next = path.join(name);
            if *entries > 200_000 || depth > 64 {
                return Err(named(&next));
            }
            let inode = File::from(rustix::fs::openat2(
                dir,
                name,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW,
                rustix::fs::Mode::empty(),
                rustix::fs::ResolveFlags::BENEATH | rustix::fs::ResolveFlags::NO_XDEV,
            )?);
            let kind = inode.metadata()?.file_type();
            if kind.is_dir() {
                visit(
                    &open_directory(dir, Path::new(name))?,
                    &next,
                    owner,
                    configs,
                    depth + 1,
                    entries,
                )?;
            } else if let Some(name) = name.to_str() {
                let lower_name = name.to_ascii_lowercase();
                let candidate = lower_name.starts_with(".env.")
                    || lower_name == ".user.ini"
                    || lower_name.starts_with("wp-cli")
                    || lower_name.split(['.', '-', '_']).any(|part| {
                        matches!(
                            part,
                            "settings"
                                | "config"
                                | "configuration"
                                | "database"
                                | "datasource"
                                | "connection"
                                | "credentials"
                                | "secrets"
                                | "db"
                        )
                    });
                let known = Format::for_filename(name.as_bytes()).is_some()
                    || name == "database.php"
                        && configs.iter().any(|(app, config)| {
                            config.format == Format::Laravel
                                && (app.join("config") == path
                                    || app.join("vendor/laravel/framework/config") == path)
                        });
                if candidate && !known {
                    if kind.is_symlink() {
                        return Err(named(&next));
                    }
                    if !kind.is_file() || open_update_entry(dir, name.as_ref())?.is_none() {
                        return Err(named(&next));
                    }
                    let text = read_app_metadata(dir, Path::new(name), owner, LIMIT)
                        .map_err(|_| named(&next))?;
                    let folded = text.to_ascii_lowercase();
                    let env_example = lower_name == ".env.example";
                    let example_password = env_example
                        && folded.lines().any(|line| {
                            line.split_once('=').is_some_and(|(key, value)| {
                                matches!(key.trim(), "db_password" | "database_url" | "db_url")
                                    && !matches!(value.trim(), "" | "''" | "\"\"" | "null")
                            })
                        });
                    if lower_name == ".user.ini"
                        || lower_name.starts_with(".env.") && !env_example
                        || lower_name.starts_with("wp-cli")
                        || example_password
                        || [
                            "db_password",
                            "db_username",
                            "db_name",
                            "database_url",
                            "db_host",
                            "mysql:",
                            "pgsql:",
                            "new pdo",
                            "mysqli_connect",
                            "mongodb://",
                            "postgres://",
                            "postgresql://",
                            "sqlite:",
                        ]
                        .iter()
                        .any(|needle| folded.contains(needle))
                            && !env_example
                    {
                        return Err(named(&next));
                    }
                }
            }
        }
        Ok(())
    }

    let mut configs = Vec::new();
    visit(root, Path::new(""), owner, &mut configs, 0, &mut 0)?;
    Ok(configs)
}

fn named(path: &Path) -> io::Error {
    let path = format!("{path:?}");
    let path: String = path.chars().take(240).collect();
    io::Error::other(format!(
        "Unsupported or ambiguous application configuration in {path}."
    ))
}

fn root_has(root: &std::fs::File, path: &str) -> io::Result<bool> {
    use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
    match openat2(
        root,
        path,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_CLOEXEC)
            .resolve(
                ResolveFlag::RESOLVE_BENEATH
                    | ResolveFlag::RESOLVE_NO_XDEV
                    | ResolveFlag::RESOLVE_NO_SYMLINKS,
            ),
    ) {
        Ok(_) => Ok(true),
        Err(nix::errno::Errno::ENOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn unsupported() -> io::Error {
    io::Error::other("The application needs a standard, single-database configuration.")
}

fn rewrite_urls(input: &str, origin: &str, destination: &str, scheme: &str) -> Zeroizing<String> {
    let mut result = Zeroizing::new(String::with_capacity(input.len()));
    let mut from = 0;
    for (index, _) in input.match_indices("//") {
        let start = index + 2;
        let end = start + origin.len();
        if start < from
            || !input
                .get(start..end)
                .is_some_and(|host| host.eq_ignore_ascii_case(origin))
            || input.as_bytes().get(end).is_some_and(|byte| {
                !matches!(
                    byte,
                    b'/' | b'?' | b'#' | b'\'' | b'"' | b' ' | b'\r' | b'\n' | b'\t' | b';' | b')'
                )
            })
        {
            continue;
        }
        let protocol = ["https:", "http:"].into_iter().find_map(|protocol| {
            let begin = index.checked_sub(protocol.len())?;
            let matches = input.get(begin..index)?.eq_ignore_ascii_case(protocol);
            (matches && url_boundary(input, begin, from)).then_some(begin)
        });
        if let Some(begin) = protocol {
            result.push_str(&input[from..begin]);
            result.push_str(scheme);
            result.push_str("://");
        } else if url_boundary(input, index, from) {
            result.push_str(&input[from..start]);
        } else {
            continue;
        }
        result.push_str(destination);
        from = end;
    }
    result.push_str(&input[from..]);
    result
}

fn url_boundary(input: &str, index: usize, from: usize) -> bool {
    index >= from
        && index.checked_sub(1).is_none_or(|previous| {
            !matches!(
                input.as_bytes()[previous],
                b':' | b'.' | b'-' | b'/' | b'_' | b'+'
            ) && !input.as_bytes()[previous].is_ascii_alphanumeric()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_url_authorities_without_touching_related_domains() {
        assert_eq!(
            rewrite_urls(
                "APP_URL=HTTP://LIVE.example.net/shop\n//live.example.net?q\nhttps://live.example.net.evil\nhttps://live.example.net@evil\nftp://live.example.net",
                "live.example.net",
                "stage.live.example.net",
                "https",
            ).as_str(),
            "APP_URL=https://stage.live.example.net/shop\n//stage.live.example.net?q\nhttps://live.example.net.evil\nhttps://live.example.net@evil\nftp://live.example.net"
        );
    }

    #[test]
    fn reads_literal_values_without_executing_php() {
        let config = Config {
            format: Format::WordPress,
            contents: Zeroizing::new(
                "define( 'DB_NAME', 'alice_store' );\ndefine('DB_USER', 'alice_login');\ndefine('DB_PASSWORD', 'secret');\ndefine('DB_HOST', 'localhost');".into(),
            ),
        };
        assert_eq!(
            config.login().unwrap(),
            Some(["alice_store", "alice_login", "secret"])
        );
        assert_eq!(
            config.local_engine().unwrap(),
            Some(lpanel_proto::validate::DatabaseEngine::Mariadb)
        );
    }
    #[test]
    fn refuses_dynamic_overrides_even_if_a_literal_is_present() {
        let wp = Config {
            format: Format::WordPress,
            contents: Zeroizing::new(
                "define('DB_NAME', getenv('LIVE_DATABASE'));\ndefine('DB_NAME', 'alice_store');\n"
                    .into(),
            ),
        };
        assert!(wp.field("DB_NAME").is_err());
        let laravel = Config {
            format: Format::Laravel,
            contents: Zeroizing::new(
                "DB_CONNECTION=mysql\nDB_HOST=localhost\nexport DB_URL=\"${LIVE_URL}\"\n".into(),
            ),
        };
        assert!(laravel.local_engine().is_err());
    }

    #[test]
    fn wordpress_configuration_rejects_inactive_definitions_and_external_includes() {
        let bootstrap = "require_once __DIR__ . '/wp-settings.php';";
        for body in [
            "if (false) {\ndefine('DB_NAME', 'alice_live');\n}",
            "/*\ndefine('DB_NAME', 'alice_live');\n*/",
            "require __DIR__ . '/other-database.php';",
            "define('DB_NAME', getenv('DB_NAME'));",
            "define('DB_NAME', 'alice_live');\ndefine('DB_NAME', 'alice_other');",
        ] {
            let cfg = Config {
                format: Format::WordPress,
                contents: Zeroizing::new(format!("<?php\n{body}\n{bootstrap}")),
            };
            assert!(
                cfg.check_syntax()
                    .and_then(|()| cfg.field("DB_NAME"))
                    .is_err(),
                "{body}"
            );
        }
        let standard = Config {
            format: Format::WordPress,
            contents: Zeroizing::new(format!(
                "<?php\ndefine('DB_NAME', 'alice_live');\nif ( ! defined( 'ABSPATH' ) ) {{\n    define( 'ABSPATH', __DIR__ . '/' );\n}}\n{bootstrap}"
            )),
        };
        assert!(standard.check_syntax().is_ok());
    }

    #[test]
    fn wordpress_staging_blocks_cron_and_mail_and_push_removes_the_guards() {
        let staging = tempfile::tempdir().unwrap();
        let payload = File::open(staging.path()).unwrap();
        let original = "<?php\nrequire_once __DIR__ . '/wp-settings.php';\n";
        let mut config = original.to_owned();
        apply_wordpress_staging(&payload, &mut config, Mode::Staging).unwrap();
        assert!(config.contains("define('WP_ENVIRONMENT_TYPE', 'staging');"));
        assert!(config.contains("define('DISABLE_WP_CRON', true);"));
        assert!(config.find("DISABLE_WP_CRON").unwrap() < config.find("wp-settings.php").unwrap());
        let plugin = staging.path().join(STAGING_PLUGIN_PATH);
        let source = std::fs::read_to_string(&plugin).unwrap();
        assert!(source.contains("DOING_CRON"));
        assert!(source.contains("add_filter('pre_wp_mail', '__return_false', PHP_INT_MAX)"));
        apply_wordpress_staging(&payload, &mut config, Mode::Push).unwrap();
        assert_eq!(config, original);
        assert!(!plugin.exists());
    }
}
