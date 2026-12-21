use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, BufReader, Read, Seek},
    path::{Component, Path, PathBuf},
    time::Instant,
};

use flate2::read::MultiGzDecoder;
use lpanel_proto::validate;
use serde::Serialize;

use super::dump;

pub(super) const MAX_COMPRESSED: u64 = 2 * 1024 * 1024 * 1024;
const MAX_EXPANDED: u64 = 8 * 1024 * 1024 * 1024;
const MAX_RATIO: u64 = 200;
const MAX_ENTRIES: usize = 100_000;
pub(super) const MAX_SQL: u64 = 512 * 1024 * 1024;
const MAX_METADATA: u64 = 256 * 1024;
const MAX_METADATA_TOTAL: u64 = 8 * 1024 * 1024;
const MAX_PATH: usize = 2048;

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Budget<R> {
    reader: R,
    remaining: u64,
    deadline: Instant,
}

impl<R: Read> Read for Budget<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let limit = buffer.len().min(self.remaining.saturating_add(1) as usize);
        let count = self.reader.read(&mut buffer[..limit])?;
        self.remaining = self
            .remaining
            .checked_sub(count as u64)
            .ok_or_else(|| invalid("cPanel archive exceeds its expansion budget"))?;
        Ok(count)
    }
}

fn clean_path(value: &[u8]) -> io::Result<PathBuf> {
    let value = std::str::from_utf8(value).map_err(|_| invalid("invalid cPanel archive path"))?;
    let mut path = PathBuf::new();
    if value.len() > MAX_PATH || value.chars().any(char::is_control) {
        return Err(invalid("invalid cPanel archive path"));
    }
    for part in Path::new(value).components() {
        match part {
            Component::CurDir => (),
            Component::Normal(name) if name.len() <= 255 => path.push(name),
            _ => return Err(invalid("invalid cPanel archive path")),
        }
    }
    if path.components().count() > 64 {
        return Err(invalid("cPanel archive path is too deep"));
    }
    Ok(path)
}

fn text(input: &mut impl Read, size: u64, max: u64) -> io::Result<String> {
    if size > max {
        return Err(invalid("cPanel archive metadata exceeds its size limit"));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    input.read_to_end(&mut bytes)?;
    if bytes.len() as u64 != size {
        return Err(invalid("truncated cPanel metadata"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("invalid cPanel metadata encoding"))
}

pub(super) fn walk(
    mut file: &File,
    deadline: Instant,
    mut visit: impl FnMut(
        &Path,
        tar::EntryType,
        u64,
        u32,
        Option<&str>,
        &mut dyn Read,
    ) -> io::Result<()>,
) -> io::Result<()> {
    let length = file.metadata()?.len();
    if length == 0 || length > MAX_COMPRESSED {
        return Err(invalid("cPanel archive exceeds its compressed size limit"));
    }
    file.rewind()?;
    let mut tar = tar::Archive::new(Budget {
        reader: MultiGzDecoder::new(file),
        remaining: MAX_EXPANDED.min(length.saturating_mul(MAX_RATIO).max(1024 * 1024)),
        deadline,
    });
    let mut root = None;
    let mut long_path = None;
    let mut long_link = None;
    let mut pax_header = false;
    for (index, entry) in tar.entries()?.raw(true).enumerate() {
        if index >= MAX_ENTRIES {
            return Err(invalid("cPanel archive exceeds its entry limit"));
        }
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        let size = entry.size();
        if kind.is_pax_local_extensions() {
            if pax_header || size > MAX_METADATA {
                return Err(invalid("duplicate or oversized cPanel PAX header"));
            }
            pax_header = true;
            let extensions = entry
                .pax_extensions()?
                .ok_or_else(|| invalid("invalid cPanel PAX header"))?;
            for extension in extensions {
                let extension = extension?;
                let slot = match extension.key_bytes() {
                    b"path" => &mut long_path,
                    b"linkpath" => &mut long_link,
                    b"atime" | b"mtime" | b"ctime" | b"uid" | b"gid" | b"uname" | b"gname" => {
                        continue;
                    }
                    _ => return Err(invalid("unsupported cPanel PAX attribute")),
                };
                let value = extension
                    .value()
                    .map_err(|_| invalid("invalid cPanel PAX path encoding"))?;
                if slot.is_some() || value.len() > MAX_PATH {
                    return Err(invalid("duplicate or oversized cPanel PAX path"));
                }
                *slot = Some(value.to_owned());
            }
            continue;
        }
        if kind.is_gnu_longname() || kind.is_gnu_longlink() {
            let slot = if kind.is_gnu_longname() {
                &mut long_path
            } else {
                &mut long_link
            };
            if slot.is_some() {
                return Err(invalid("duplicate cPanel archive extension"));
            }
            let value = text(&mut entry, size, MAX_PATH as u64 + 1)?;
            *slot = Some(value.strip_suffix('\0').unwrap_or(&value).to_owned());
            continue;
        }
        if !(kind.is_file() || kind.is_dir() || kind.is_symlink() || kind.is_hard_link())
            || (!kind.is_file() && size != 0)
        {
            return Err(invalid("unsupported cPanel tar member type"));
        }
        pax_header = false;
        let path = match long_path.take() {
            Some(path) => clean_path(path.as_bytes())?,
            None => clean_path(&entry.path_bytes())?,
        };
        let mut parts = path.components();
        let Some(first) = parts.next() else {
            if kind.is_dir() {
                continue;
            }
            return Err(invalid("cPanel archive contains an empty member name"));
        };
        let top = first
            .as_os_str()
            .to_str()
            .ok_or_else(|| invalid("invalid cPanel archive root"))?;
        let wrapped = top.starts_with("cpmove-") || top.starts_with("backup-");
        let archive_root = if wrapped { top } else { "" };
        if root.get_or_insert_with(|| archive_root.to_owned()) != archive_root {
            return Err(invalid(
                "cPanel archive contains more than one account root",
            ));
        }
        let path = if wrapped { parts.as_path() } else { &path };
        if path.as_os_str().is_empty() {
            if !kind.is_dir() {
                return Err(invalid("invalid cPanel archive root"));
            }
            continue;
        }
        let raw_link = long_link.take();
        if raw_link.is_some() && !(kind.is_symlink() || kind.is_hard_link()) {
            return Err(invalid("unexpected cPanel link extension"));
        }
        let header_link = entry.link_name_bytes().map(|name| name.into_owned());
        let link = raw_link.as_deref().or_else(|| {
            header_link
                .as_deref()
                .and_then(|name| std::str::from_utf8(name).ok())
        });
        visit(path, kind, size, entry.header().mode()?, link, &mut entry)?;
    }
    if pax_header || long_path.is_some() || long_link.is_some() {
        return Err(invalid("unfinished cPanel archive extension"));
    }
    let mut reader = tar.into_inner();
    let mut padding = [0; 8192];
    let mut count = 0;
    loop {
        let bytes = reader.read(&mut padding)?;
        if bytes == 0 {
            break;
        }
        count += bytes;
        if padding[..bytes].iter().any(|&byte| byte != 0) {
            return Err(invalid("unexpected content after cPanel archive"));
        }
    }
    if count < 512 {
        return Err(invalid("missing cPanel archive terminator"));
    }
    Ok(())
}

#[derive(Serialize)]
pub(super) struct Site {
    pub domain: String,
    pub aliases: Vec<String>,
    pub docroot: String,
    pub php: Option<String>,
    pub access: super::access::Preview,
}

#[derive(Serialize)]
pub(super) struct Dump {
    pub source: String,
    pub local_grant: Option<LocalGrant>,
    pub unsupported: Option<String>,
}

#[derive(Serialize)]
pub(super) struct LocalGrant {
    pub user: String,
    pub privileges: BTreeSet<&'static str>,
}

#[derive(Serialize)]
pub(super) struct Inventory {
    pub source_user: String,
    pub sites: Vec<Site>,
    pub databases: Vec<Dump>,
    pub unsupported: BTreeSet<String>,
    pub file_bytes: u64,
    pub file_entries: usize,
    pub skipped_links: usize,
    pub services: super::services::Inventory,
    #[serde(skip)]
    pub members: BTreeMap<PathBuf, tar::EntryType>,
    #[serde(skip)]
    pub(super) home_prefix: String,
    #[serde(skip)]
    pub access_rules: BTreeMap<String, super::access::Access>,
}

fn field<'a>(metadata: &'a str, prefix: &str) -> Option<&'a str> {
    metadata.lines().find_map(|line| {
        line.strip_prefix(prefix)
            .map(|value| value.trim().trim_matches(['\'', '"']))
            .filter(|value| !value.is_empty())
    })
}

fn site(domain: &str, docroot: &str, php: Option<&str>) -> io::Result<Site> {
    // The confined worker receives no system configuration. The API preview
    // and site.create check whether the normalized name may be hosted.
    let domain =
        validate::normalize_domain(domain).map_err(|_| invalid("invalid cPanel hosted domain"))?;
    let path = clean_path(docroot.as_bytes())?;
    let Some(docroot) = path.to_str().filter(|value| !value.is_empty()) else {
        return Err(invalid("invalid cPanel document root"));
    };
    Ok(Site {
        domain,
        aliases: Vec::new(),
        docroot: docroot.into(),
        php: php_version(php),
        access: super::access::Preview::default(),
    })
}

fn php_version(php: Option<&str>) -> Option<String> {
    php.and_then(|value| {
        let value = value
            .strip_prefix("ea-php")
            .or_else(|| value.strip_prefix("alt-php"))
            .unwrap_or(value);
        let version = if value.len() == 2 && value.bytes().all(|byte| byte.is_ascii_digit()) {
            format!("{}.{}", &value[..1], &value[1..])
        } else {
            value.to_owned()
        };
        validate::php_version_name(&version).ok().map(|()| version)
    })
}

fn unquote(value: &str) -> Option<&str> {
    for quote in ['\'', '`'] {
        if let Some(value) = value.strip_prefix(quote) {
            return value
                .strip_suffix(quote)
                .filter(|value| !value.contains(quote));
        }
    }
    None
}

fn grant_target<'a>(scope: &str, principal: &'a str) -> Option<(String, &'a str)> {
    let schema = scope.strip_suffix(".*")?;
    let schema = unquote(schema).unwrap_or(schema);
    // Only exact schema grants are mapped. An unescaped wildcard could
    // match a different source database.
    let mut name = String::new();
    let mut chars = schema.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if chars.next() == Some('_') => name.push('_'),
            ch if ch.is_ascii_alphanumeric() => name.push(ch),
            _ => return None,
        }
    }
    let (user, host) = principal.split_once('@')?;
    let user = unquote(user)?;
    if unquote(host)? != "localhost"
        || !validate::cpanel::source_identifier(user)
        || !validate::cpanel::source_identifier(&name)
    {
        return None;
    }
    Some((name, user))
}

fn grant_options(options: &[&str]) -> Option<bool> {
    let (options, delegation) = match options {
        [options @ .., "WITH", "GRANT", "OPTION"] => (options, true),
        _ => (options, false),
    };
    match options {
        [] => Some(delegation),
        ["IDENTIFIED", "BY", password] | ["IDENTIFIED", "BY", "PASSWORD", password] => {
            unquote(password)
                .filter(|text| {
                    text.bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"*$./_-".contains(&byte))
                })
                .map(|_| delegation)
        }
        _ => None,
    }
}

fn local_grants(
    sql: &str,
    dumps: &BTreeMap<String, Option<String>>,
    skipped: &mut BTreeSet<String>,
) -> io::Result<BTreeMap<String, LocalGrant>> {
    use validate::cpanel::SCHEMA_PRIVILEGES;
    let mut grants: BTreeMap<String, LocalGrant> = BTreeMap::new();
    // Only recognize standalone declarations. Other statements, including
    // REVOKE and executable comments, can change what those declarations mean.
    let declarations_only = sql.lines().all(|line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("-- ") {
            return true;
        }
        let Some(statement) = line.strip_suffix(';').filter(|line| !line.contains(';')) else {
            return false;
        };
        let mut words = statement.split_ascii_whitespace();
        match words.next().map(str::to_ascii_uppercase).as_deref() {
            Some("GRANT") => true,
            Some("CREATE") => words
                .next()
                .is_some_and(|word| word.eq_ignore_ascii_case("USER")),
            Some("FLUSH") => statement.eq_ignore_ascii_case("FLUSH PRIVILEGES"),
            _ => false,
        }
    });
    let mut count = 0;
    for (index, line) in sql.lines().enumerate() {
        let mut words = line.trim().trim_end_matches(';').split_ascii_whitespace();
        if !words
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("GRANT"))
        {
            continue;
        }
        count += 1;
        if count > 512 {
            return Err(invalid("excess cPanel database grants"));
        }
        let number = index + 1;
        if !declarations_only {
            skipped.insert(format!(
                "mysql.sql line {number}: grant skipped because the file contains unsupported SQL"
            ));
            continue;
        }
        let words: Vec<_> = words.collect();
        let Some(on) = words
            .iter()
            .position(|word| word.eq_ignore_ascii_case("ON"))
        else {
            skipped.insert(format!(
                "mysql.sql line {number}: unsupported database grant"
            ));
            continue;
        };
        let [scope, to, principal, options @ ..] = &words[on + 1..] else {
            skipped.insert(format!(
                "mysql.sql line {number}: incomplete database grant"
            ));
            continue;
        };
        let Some((schema, user)) = grant_target(scope, principal)
            .filter(|_| to.eq_ignore_ascii_case("TO") && line.trim_end().ends_with(';'))
        else {
            skipped.insert(format!(
                "mysql.sql line {number}: grant needs an exact schema and one local login"
            ));
            continue;
        };
        let label = format!("mysql.sql line {number}: {user} on {schema}");
        let options: Vec<_> = options
            .iter()
            .map(|word| word.to_ascii_uppercase())
            .collect();
        let options: Vec<_> = options.iter().map(String::as_str).collect();
        let Some(delegation) = grant_options(&options) else {
            skipped.insert(format!("{label}: unsupported grant options"));
            continue;
        };
        if delegation {
            skipped.insert(format!("{label}: grant delegation was skipped"));
        }
        if !dumps.get(&schema).is_some_and(Option::is_none) {
            skipped.insert(format!("{label}: no restorable dump for this grant"));
            continue;
        }
        let requested = words[..on].join(" ").to_ascii_uppercase();
        let mut privileges = BTreeSet::new();
        if matches!(requested.as_str(), "ALL" | "ALL PRIVILEGES") {
            privileges.extend(SCHEMA_PRIVILEGES);
            skipped.insert(format!(
                "{label}: ALL is limited to supported schema privileges"
            ));
        } else {
            if !requested
                .bytes()
                .all(|byte| byte.is_ascii_alphabetic() || b" ,_".contains(&byte))
            {
                skipped.insert(format!("{label}: unsupported privilege scope or syntax"));
                continue;
            }
            for privilege in requested.split(',').map(str::trim) {
                if let Some(&supported) = SCHEMA_PRIVILEGES.iter().find(|&&name| name == privilege)
                {
                    privileges.insert(supported);
                }
            }
            if privileges.len() != requested.split(',').count() {
                skipped.insert(format!(
                    "{label}: unsupported or repeated privileges were skipped"
                ));
            }
        }
        if privileges.is_empty() {
            continue;
        }
        let entry = grants.entry(schema).or_insert_with(|| LocalGrant {
            user: user.to_owned(),
            privileges: BTreeSet::new(),
        });
        if entry.user == user {
            entry.privileges.extend(privileges);
        } else {
            skipped.insert(format!(
                "{label}: only one permanent login can be mapped per database"
            ));
        }
    }
    Ok(grants)
}

pub(super) fn inspect(file: &File, deadline: Instant, check_sql: bool) -> io::Result<Inventory> {
    let roots = rustls::RootCertStore::empty();
    inspect_with_services(file, deadline, check_sql, check_sql.then_some(&roots))
}

pub(super) fn inspect_with_services(
    file: &File,
    deadline: Instant,
    check_sql: bool,
    roots: Option<&rustls::RootCertStore>,
) -> io::Result<Inventory> {
    let check_services = roots.is_some();
    let mut members = BTreeMap::new();
    let mut metadata = BTreeMap::new();
    let mut dumps = BTreeMap::new();
    let mut metadata_left = MAX_METADATA_TOTAL;
    let mut links = BTreeMap::new();
    let mut sections = BTreeSet::new();
    let mut file_sizes = BTreeMap::new();
    let mut access = super::access::Files::new();
    let mut service_files = super::services::ArchiveFiles::default();
    walk(file, deadline, |path, kind, size, mode, link, data| {
        if members.insert(path.to_owned(), kind).is_some() {
            return Err(invalid("duplicate cPanel archive member"));
        }
        let mut parts = path.iter().filter_map(|part| part.to_str());
        let section = parts.next().unwrap_or_default();
        let name = parts.next();
        let direct = parts.next().is_none();
        if check_services && super::access::member(path) {
            access.read(path, kind, size, data)?;
            file_sizes.insert(path.to_owned(), size);
            return Ok(());
        }
        if check_services && super::services::section(path) {
            service_files.read(path, kind, size, data, &mut sections)?;
            return Ok(());
        }
        if check_services
            && path.starts_with("homedir")
            && kind.is_file()
            && mode & 0o100 != 0
            && size >= 4
        {
            let mut magic = [0; 4];
            data.read_exact(&mut magic)?;
            if magic == *b"\x7fELF" {
                service_files.executable.insert(path.to_owned());
            }
        }
        match section {
            "homedir" => {
                if kind.is_symlink() || kind.is_hard_link() {
                    links.insert(
                        path.to_owned(),
                        if kind.is_symlink() {
                            link.map(str::to_owned)
                        } else {
                            None
                        },
                    );
                }
                file_sizes.insert(path.to_owned(), size);
            }
            "userdata"
                if name.is_some_and(|name| name.ends_with(".cache") || name.ends_with("_SSL")) => {}
            "cp" | "userdata" | "homedir_paths" | "mysql.sql" if direct && kind.is_file() => {
                metadata_left = metadata_left
                    .checked_sub(size)
                    .ok_or_else(|| invalid("cPanel metadata exceeds its total size limit"))?;
                let content = text(&mut &mut *data, size, MAX_METADATA)?;
                metadata.insert(path.to_owned(), content);
            }
            "mysql" if direct && kind.is_file() => {
                if let Some(name) = name.and_then(|name| name.strip_suffix(".sql")) {
                    if dumps.len() >= 64 {
                        return Err(invalid("too many cPanel database dumps"));
                    }
                    let unsupported = if !validate::cpanel::source_identifier(name) {
                        Some("The source database name is unsupported".into())
                    } else if size == 0 || size > MAX_SQL {
                        Some("The SQL dump is empty or exceeds the size limit".into())
                    } else if check_sql {
                        let output = super::super::LimitedWriter {
                            inner: io::sink(),
                            quota: MAX_SQL,
                            scratch: MAX_SQL,
                        };
                        match dump::sanitize(BufReader::new(data), output) {
                            Ok(()) => None,
                            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                                Some(error.to_string())
                            }
                            Err(error) if error.kind() == io::ErrorKind::QuotaExceeded => {
                                Some("The validated SQL exceeds the staging size limit".into())
                            }
                            Err(error) => return Err(error),
                        }
                    } else {
                        None
                    };
                    if validate::cpanel::source_identifier(name) {
                        dumps.insert(name.to_owned(), unsupported);
                    } else {
                        sections.insert("MySQL dump with an unsupported source name".to_owned());
                    }
                } else {
                    sections.insert("MySQL files other than SQL dumps".to_owned());
                }
            }
            "cp" | "userdata" | "mysql" => (),
            _ => {
                sections.insert(
                    match section {
                        "cron" => "Scheduled tasks",
                        "dnszones" | "dnssec_keys" => "DNS",
                        "apache_tls" | "ssl" | "sslkeys" | "sslcerts" => "TLS certificates",
                        "va" | "vad" | "vf" | "mm" | "mma" | "mms" => "Mail settings",
                        "pds" => "Parked domains",
                        "psql" => "PostgreSQL",
                        _ => "Other cPanel settings and service data",
                    }
                    .to_owned(),
                );
            }
        }
        Ok(())
    })?;

    for path in members.keys() {
        if path
            .ancestors()
            .skip(1)
            .any(|parent| members.get(parent).is_some_and(|kind| !kind.is_dir()))
        {
            return Err(invalid("cPanel member has a non-directory ancestor"));
        }
    }
    let mut cp = metadata.iter().filter(|(path, _)| path.starts_with("cp"));
    let (cp_path, cp_user) = cp
        .next()
        .ok_or_else(|| invalid("cPanel account metadata is missing"))?;
    let source_user = cp_path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| validate::cpanel::source_identifier(name))
        .ok_or_else(|| invalid("invalid cPanel source account"))?;
    if cp.next().is_some() || field(cp_user, "USER=").is_some_and(|name| name != source_user) {
        return Err(invalid("inconsistent cPanel account metadata"));
    }
    let main = metadata
        .get(Path::new("userdata/main"))
        .map(String::as_str)
        .unwrap_or_default();
    let primary = field(main, "main_domain:")
        .or_else(|| field(cp_user, "DNS="))
        .ok_or_else(|| invalid("missing cPanel main domain"))?;
    let mut home_prefix = format!("/home/{source_user}");
    if let Some(paths) = metadata.get(Path::new("homedir_paths"))
        && let Some(path) = paths
            .lines()
            .map(str::trim)
            .find(|path| valid_home(path, source_user))
    {
        home_prefix = path.to_owned();
    }
    let mut sites = Vec::new();
    let mut names = BTreeSet::new();
    for (path, contents) in &metadata {
        if !path.starts_with("userdata") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name == "main" || name.ends_with("_SSL") || name.ends_with(".cache") {
            continue;
        }
        let Some(docroot) = field(contents, "documentroot:") else {
            sections.insert("Domain metadata without a document root".into());
            continue;
        };
        let source_home = field(contents, "homedir:")
            .filter(|path| valid_home(path, source_user))
            .unwrap_or(&home_prefix);
        let relative = docroot
            .strip_prefix(source_home)
            .and_then(|path| path.strip_prefix('/'))
            .ok_or_else(|| invalid("cPanel document root is outside the source account"))?;
        let candidate = site(
            name,
            relative,
            field(contents, "phpversion:").or_else(|| field(contents, "php_version:")),
        )?;
        if !names.insert(candidate.domain.clone()) || sites.len() >= 64 {
            return Err(invalid("duplicate or excess cPanel hosted domains"));
        }
        sites.push(candidate);
    }
    let primary =
        validate::normalize_domain(primary).map_err(|_| invalid("invalid cPanel main domain"))?;
    if let Some(index) = sites.iter().position(|site| site.domain == primary) {
        let mut main_site = sites.remove(index);
        if main_site.php.is_none() {
            main_site.php = php_version(field(cp_user, "PHPVERSION="));
        }
        sites.insert(0, main_site);
    } else {
        if sites.len() >= 64 {
            return Err(invalid("excess cPanel hosted domains"));
        }
        sites.insert(
            0,
            site(&primary, "public_html", field(cp_user, "PHPVERSION="))?,
        );
    }
    let mut mapped: Vec<Site> = Vec::new();
    for site in sites {
        let source_root = Path::new("homedir").join(&site.docroot);
        if source_root
            .ancestors()
            .any(|path| members.get(path).is_some_and(|kind| !kind.is_dir()))
        {
            return Err(invalid("cPanel document root is not a directory"));
        }
        if let Some(parent) = mapped
            .iter_mut()
            .find(|parent| parent.docroot == site.docroot)
        {
            parent.aliases.push(site.domain);
        } else {
            mapped.push(site);
        }
    }
    let grants = metadata.get(Path::new("mysql.sql"));
    let mut local_grants = if let Some(sql) = grants {
        sections.insert("Original SQL passwords are skipped".into());
        local_grants(sql, &dumps, &mut sections)?
    } else {
        BTreeMap::new()
    };
    let databases = dumps
        .into_iter()
        .map(|(source, unsupported)| {
            let local_grant = local_grants.remove(&source);
            let unsupported = unsupported.or_else(|| {
                (grants.is_some() && local_grant.is_none())
                    .then(|| "No supported local schema grant was found".into())
            });
            Dump {
                source,
                local_grant,
                unsupported,
            }
        })
        .collect();
    let mut inventory = Inventory {
        source_user: source_user.to_owned(),
        sites: mapped,
        databases,
        unsupported: sections,
        file_bytes: 0,
        file_entries: 0,
        skipped_links: 0,
        services: super::services::Inventory::default(),
        members,
        home_prefix,
        access_rules: BTreeMap::new(),
    };
    if let Some(roots) = roots {
        let linked = links.keys().cloned().collect();
        for index in 0..inventory.sites.len() {
            let site = &inventory.sites[index];
            let domain = site.domain.clone();
            let root = Path::new("homedir").join(&site.docroot);
            let rules = access.site(&inventory, &root, &linked);
            inventory.sites[index].access = rules.preview();
            inventory.access_rules.insert(domain, rules);
        }
        inventory.services = service_files.inventory(&inventory, roots);
        inventory
            .unsupported
            .append(&mut inventory.services.skipped);
    }
    let mut destinations = BTreeSet::new();
    for site in &inventory.sites {
        count_destination(
            &mut destinations,
            &Path::new("web").join(&site.domain).join("public_html"),
        )?;
    }
    for (path, size) in file_sizes {
        let Some((destination, _)) = inventory.destination(&path) else {
            if path != Path::new("homedir") {
                inventory.unsupported.insert(
                    "cPanel mail, TLS and account metadata under the home directory".into(),
                );
            }
            continue;
        };
        if let Some(link) = links.get(&path)
            && link
                .as_deref()
                .and_then(|link| inventory.link(&path, link))
                .is_none()
        {
            inventory.skipped_links += 1;
            continue;
        }
        count_destination(&mut destinations, &destination)?;
        inventory.file_bytes += size;
    }
    inventory.file_entries = destinations.len();
    Ok(inventory)
}

fn count_destination(destinations: &mut BTreeSet<PathBuf>, path: &Path) -> io::Result<()> {
    for entry in path.ancestors() {
        if entry.as_os_str().is_empty() || !destinations.insert(entry.to_owned()) {
            break;
        }
        if destinations.len() > MAX_ENTRIES {
            return Err(invalid("cPanel import exceeds its destination entry limit"));
        }
    }
    Ok(())
}

fn valid_home(path: &str, user: &str) -> bool {
    let Some((base, name)) = path.rsplit_once('/') else {
        return false;
    };
    let Some(num) = base.strip_prefix("/home") else {
        return false;
    };
    name == user && num.bytes().all(|byte| byte.is_ascii_digit())
}

impl Inventory {
    pub(super) fn control_file(&self, path: &str) -> Option<PathBuf> {
        let relative = path.strip_prefix(&self.home_prefix)?.strip_prefix('/')?;
        let path = Path::new("homedir").join(clean_path(relative.as_bytes()).ok()?);
        super::access::credentials(&path).then_some(path)
    }

    pub(super) fn destination(&self, path: &Path) -> Option<(PathBuf, PathBuf)> {
        if super::access::credentials(path) {
            return None;
        }
        let relative = path.strip_prefix("homedir").ok()?;
        let first = relative.iter().next()?.to_str()?;
        if matches!(
            first,
            "mail" | "etc" | "ssl" | ".autorespond" | ".cpanel" | ".ssh" | ".lpanel"
        ) {
            return None;
        }
        let site = self
            .sites
            .iter()
            .filter(|site| relative.starts_with(&site.docroot))
            .max_by_key(|site| site.docroot.len());
        if let Some(site) = site {
            let base = Path::new("web").join(&site.domain).join("public_html");
            let rest = relative.strip_prefix(&site.docroot).ok()?;
            return Some((base.join(rest), base));
        }
        let base = PathBuf::from("cpanel-home");
        Some((base.join(relative), base))
    }

    pub(super) fn link(&self, path: &Path, target: &str) -> Option<PathBuf> {
        if target.len() > MAX_PATH || target.chars().any(char::is_control) {
            return None;
        }
        let (destination, scope) = self.destination(path)?;
        let (mut original, target) = if target.starts_with('/') {
            (
                PathBuf::from("homedir"),
                target.strip_prefix(&self.home_prefix)?.strip_prefix('/')?,
            )
        } else {
            (path.parent()?.to_owned(), target)
        };
        for component in Path::new(target).components() {
            match component {
                Component::Normal(part) => original.push(part),
                Component::CurDir => (),
                Component::ParentDir if original != Path::new("homedir") => {
                    original.pop();
                }
                _ => return None,
            }
        }
        let kind = self.members.get(&original)?;
        if !kind.is_dir() && !kind.is_file() {
            return None;
        }
        let (target, target_scope) = self.destination(&original)?;
        if target_scope != scope {
            return None;
        }
        let parent = destination.parent()?;
        let common = parent
            .iter()
            .zip(target.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let relative: PathBuf =
            std::iter::repeat_n(std::ffi::OsStr::new(".."), parent.iter().count() - common)
                .chain(target.iter().skip(common))
                .collect();
        Some(if relative.as_os_str().is_empty() {
            ".".into()
        } else {
            relative
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    fn fixture(extra: Option<(&[u8], tar::EntryType, &[u8])>) -> File {
        let file = tempfile::tempfile().unwrap();
        let mut tar = tar::Builder::new(GzEncoder::new(&file, Compression::default()));
        for (path, data) in [
            (
                "cp/legacy",
                "USER=legacy\nDNS=primary.example.test\nPHPVERSION=ea-php83\n",
            ),
            ("userdata/main", "main_domain: primary.example.test\n"),
            (
                "userdata/primary.example.test",
                "documentroot: /home/legacy/public_html\n",
            ),
            (
                "userdata/addon.example.test",
                "documentroot: /home/legacy/addon\nphpversion: ea-php82\n",
            ),
            (
                "userdata/blog.primary.example.test",
                "documentroot: /home/legacy/public_html/blog\n",
            ),
            ("homedir/public_html/index.php", "main"),
            ("homedir/public_html/blog/index.php", "blog"),
            ("homedir/addon/index.php", "addon"),
            ("homedir/private.txt", "private"),
            ("homedir/mail/new/001", "mail"),
            (
                "mysql/legacy_blog.sql",
                "CREATE TABLE posts (id INT) ENGINE=InnoDB;\n",
            ),
            (
                "mysql/legacy_old.sql",
                "CREATE TABLE posts (id INT) ENGINE=MyISAM;\n",
            ),
            (
                "mysql/legacy_related.sql",
                "CREATE TABLE posts (id INT, group_id INT, FOREIGN KEY (group_id)\n/* parent table */ REFERENCES groups (id)) ENGINE=InnoDB;\n",
            ),
            (
                "mysql.sql",
                concat!(
                    "GRANT SELECT ON `legacy\\_blog`.* TO 'legacy_writer'@'localhost' IDENTIFIED BY PASSWORD '*dontdisclose';\n",
                    "GRANT INSERT ON `legacy\\_blog`.* TO 'legacy_writer'@'%';\n",
                    "GRANT UPDATE ON `legacy\\_blog`.* TO 'legacy_admin'@'localhost';\n",
                    "GRANT SELECT (title, DELETE, name) ON `legacy\\_blog`.* TO 'legacy_writer'@'localhost';\n",
                    "GRANT SELECT ON `legacy\\_related`.* TO 'legacy_writer'@'localhost';\n",
                ),
            ),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            tar.append_data(
                &mut header,
                format!("cpmove-legacy/{path}"),
                data.as_bytes(),
            )
            .unwrap();
        }
        if let Some((path, kind, data)) = extra {
            let mut header = tar::Header::new_gnu();
            header.as_mut_bytes()[..path.len()].copy_from_slice(path);
            header.set_entry_type(kind);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append(&header, data).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
        file
    }

    fn service_fixture(entries: &[(&str, u32, &[u8])]) -> Inventory {
        let source = tempfile::tempfile().unwrap();
        let mut tar = tar::Builder::new(GzEncoder::new(&source, Compression::default()));
        for &(path, mode, data) in [
            ("cp/legacy", 0o600, &b"DNS=primary.example.test\n"[..]),
            (
                "userdata/addon.example.test",
                0o600,
                &b"documentroot: /home/legacy/addon\n"[..],
            ),
        ]
        .iter()
        .chain(entries)
        {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(mode);
            tar.append_data(&mut header, path, data).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
        inspect(
            &source,
            Instant::now() + std::time::Duration::from_secs(10),
            true,
        )
        .unwrap()
    }

    #[test]
    fn previews_apache_denies_basic_auth_and_manual_review_per_site() {
        let hash = format!("reader:$2y$10${}", "A".repeat(53));
        let inventory = service_fixture(&[
            ("homedir/public_html/private/.htaccess", 0o600, b"AuthType Basic\nAuthName Private\nAuthUserFile /home/legacy/.htpasswds/private/passwd\nRequire valid-user\n"),
            ("homedir/.htpasswds/private/passwd", 0o600, hash.as_bytes()),
            ("homedir/public_html/secret/.htaccess", 0o600, b"Order Allow,Deny\nDeny from all\n"),
            ("homedir/addon/.htaccess", 0o600, b"<FilesMatch \"[.]ini$\">\n  Require all denied\n</FilesMatch>\nRewriteRule ^private - [F,L]\n"),
        ]);
        let summary = serde_json::to_value(&inventory).unwrap();
        let main = &summary["sites"][0]["access"];
        assert_eq!(main["manual_review"], false);
        assert_eq!(main["basic"], serde_json::json!(["/private"]));
        assert_eq!(main["denied"], serde_json::json!(["/secret"]));
        assert_eq!(summary["sites"][1]["access"]["manual_review"], true);
        assert!(!summary.to_string().contains(&hash));
        assert!(
            inventory
                .destination(Path::new("homedir/.htpasswds/private/passwd"))
                .is_none()
        );

        let controls = service_fixture(&[
            ("homedir/public_html/.htpasswd", 0o600, b"standalone file"),
            (
                "homedir/addon/.htaccess",
                0o600,
                b"RewriteRule ^private - [NC,F]\n",
            ),
        ]);
        for site in controls.access_rules.values() {
            assert!(site.manual_review);
        }
    }

    #[test]
    fn cron_environment_assignments_hold_subsequent_jobs_for_manual_migration() {
        let inventory = service_fixture(&[
            ("homedir/public_html/task.php", 0o600, b"<?php"),
            ("cron/legacy", 0o600, b"*/5 * * * * php /home/legacy/public_html/task.php\nCRON_TZ=Europe/Paris\nPATH=/custom/bin\n0 8 * * * php /home/legacy/public_html/task.php\n"),
        ]);
        let summary = serde_json::to_value(&inventory).unwrap();
        let jobs = summary["services"]["cron"].as_array().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0]["line"], 1);
        assert!(
            inventory
                .unsupported
                .iter()
                .any(|line| line.starts_with("Cron line 4: job depends"))
        );
        assert!(!summary.to_string().contains("/custom/bin"));
    }

    #[test]
    fn cron_preview_skips_arguments_and_scheduler_reserved_names_individually() {
        let inventory = service_fixture(&[
            ("homedir/public_html/task.php", 0o600, b"<?php"),
            ("homedir/public_html/bash", 0o700, b"\x7fELF"),
            ("homedir/public_html/worker", 0o700, b"\x7fELF"),
            (
                "cron/legacy",
                0o600,
                concat!(
                    "* * * * * php /home/legacy/public_html/task.php --token=fixture-secret\n",
                    "* * * * * /home/legacy/public_html/worker opaque-fixture-secret\n",
                    "* * * * * /home/legacy/public_html/bash\n",
                    "*/5 * * * * /home/legacy/public_html/worker\n",
                    "* * * * * php /home/legacy/public_html/task.php >/dev/null 2>&1\n",
                )
                .as_bytes(),
            ),
        ]);
        let summary = serde_json::to_value(&inventory).unwrap();
        let cron = summary["services"]["cron"].as_array().unwrap();
        assert_eq!(cron.len(), 2);
        assert_eq!(cron[0]["line"], 4);
        assert_eq!(cron[1]["line"], 5);
        for line in [1, 2] {
            assert!(inventory.unsupported.contains(&format!(
                "Cron line {line}: command arguments require manual migration"
            )));
        }
        assert!(
            inventory
                .unsupported
                .contains("Cron line 3: file is not supported by the scheduler")
        );
        assert!(!summary.to_string().contains("fixture-secret"));
    }

    #[test]
    fn catch_all_requires_complete_recipient_rules() {
        let catch_all = "*@primary.example.test: external@example.org\n";
        for alias in [
            "discard@primary.example.test: :blackhole:\n",
            "unknown@primary.example.test: :fail: unavailable\n",
            "pipe@primary.example.test: |/bin/example\n",
            "malformed entry\n",
        ] {
            let data = format!("{catch_all}{alias}hello@primary.example.test: hello@example.org\n");
            let inventory = service_fixture(&[("va/primary.example.test", 0o600, data.as_bytes())]);
            let summary = serde_json::to_value(&inventory).unwrap();
            let mail = &summary["services"]["mail"][0];
            assert_eq!(mail["catch_all"], serde_json::Value::Null);
            assert_eq!(mail["forwarders"].as_array().unwrap().len(), 1);
            assert!(
                inventory
                    .unsupported
                    .iter()
                    .any(|item| item.contains("catch-all withheld"))
            );
        }
        let inventory =
            service_fixture(&[("va/primary.example.test", 0o600, catch_all.as_bytes())]);
        assert_eq!(
            inventory.services.catch_all("primary.example.test"),
            Some("external@example.org")
        );
    }

    #[test]
    fn dnssec_keys_hold_only_the_matching_zone_for_review() {
        let zone = &b"$TTL 300\n@ IN A 192.0.2.10\n"[..];
        let inventory = service_fixture(&[
            ("dnszones/primary.example.test.db", 0o600, zone),
            ("dnszones/addon.example.test.db", 0o600, zone),
            (
                "dnssec_keys/primary.example.test/1234_ksk.key",
                0o600,
                b"PRIVATE DNSSEC KEY",
            ),
        ]);
        let summary = serde_json::to_value(&inventory).unwrap();
        let zones = summary["services"]["dns"].as_array().unwrap();
        assert_eq!(zones.len(), 2);
        assert_eq!(zones[0]["domain"], "addon.example.test");
        assert_eq!(zones[0]["manual_review"], false);
        assert_eq!(zones[1]["domain"], "primary.example.test");
        assert_eq!(zones[1]["manual_review"], true);
        assert_eq!(zones[1]["records"], zones[0]["records"]);
        assert!(
            inventory
                .unsupported
                .iter()
                .any(|item| item.contains("DNSSEC key material"))
        );
        assert!(!summary.to_string().contains("PRIVATE DNSSEC KEY"));
    }

    #[test]
    fn previews_service_sections_and_keeps_credentials_private() {
        let source = tempfile::tempfile().unwrap();
        let mut tar = tar::Builder::new(GzEncoder::new(&source, Compression::default()));
        let domain = "primary.example.test";
        let cert = rcgen::generate_simple_self_signed(vec![domain.into()]).unwrap();
        let bundle = format!("{}{}", cert.cert.pem(), cert.signing_key.serialize_pem());
        let hash = format!(
            "$argon2id$v=19$m=65536,t=3,p=1${}${}",
            "a".repeat(22),
            "b".repeat(43)
        );
        for (path, data) in [
            ("cp/legacy", format!("DNS={domain}\n")),
            ("homedir/public_html/task.php", String::from("<?php")),
            (
                "homedir/etc/primary.example.test/shadow",
                format!("support:{hash}:0\nother:incompatible:0\n"),
            ),
            (
                "homedir/etc/primary.example.test/quota",
                String::from("support:2097152\n"),
            ),
            (
                "homedir/.autorespond/support@primary.example.test",
                String::from("Subject: Away\nContent-Type: text/plain\n\nBack tomorrow."),
            ),
            (
                "homedir/.autorespond/support@primary.example.test.json",
                String::from(r#"{"start":null,"stop":null,"interval":3600}"#),
            ),
            (
                "homedir/mail/primary.example.test/support/.Sent/cur/123:2,S",
                String::from("Subject: test\n\nBody"),
            ),
            (
                "homedir/mail/other.example.test/support/new/456",
                String::from("other tenant"),
            ),
            (
                "va/primary.example.test",
                format!(
                    "hello@{domain}: support@{domain}\npipe@{domain}: |/bin/example\nsupport@{domain}: |/usr/local/cpanel/bin/autorespond support@{domain} /home/legacy/.autorespond\n"
                ),
            ),
            (
                "dnszones/primary.example.test.db",
                String::from(concat!(
                    "$TTL 1h\n@ IN SOA ns.example.test. host.example.test. (\n1 2 3 4 5 )\n",
                    "@ IN A 192.0.2.10\n IN MX 10 mail\nmail IN A 192.0.2.11\n",
                    "_dmarc IN TXT ( \"v=DMARC1; \"\n \"p=none\" )\n",
                    "foreign.example.test. IN A 192.0.2.12\n$INCLUDE /etc/shadow\n",
                )),
            ),
            (
                "cron/legacy",
                String::from(
                    "*/5 * * * * /usr/local/bin/php /home/legacy/public_html/task.php\n* * * * * /bin/sh /home/legacy/public_html/task.php\n",
                ),
            ),
            ("apache_tls/primary.example.test/combined", bundle.clone()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o600);
            tar.append_data(&mut header, path, data.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
        let inventory = inspect(
            &source,
            Instant::now() + std::time::Duration::from_secs(10),
            true,
        )
        .unwrap();
        let summary = serde_json::to_value(&inventory).unwrap();
        let services = &summary["services"];
        let mail = &services["mail"][0];
        assert_eq!(mail["mailboxes"][1]["messages"], 1);
        assert_eq!(mail["mailboxes"][1]["quota_mb"], 2);
        assert_eq!(mail["mailboxes"][1]["vacation"], "Back tomorrow.");
        assert_eq!(mail["mailboxes"][0]["reset_password"], true);
        assert_eq!(mail["mailboxes"][1]["reset_password"], false);
        assert_eq!(
            mail["forwarders"][0]["destination"],
            format!("support@{domain}")
        );
        assert_eq!(services["dns"][0]["records"].as_array().unwrap().len(), 4);
        assert_eq!(
            services["dns"][0]["records"][1]["value"],
            format!("10 mail.{domain}.")
        );
        assert_eq!(
            services["dns"][0]["records"][3]["value"],
            "v=DMARC1; p=none"
        );
        assert_eq!(services["cron"].as_array().unwrap().len(), 1);
        assert_eq!(
            services["cron"][0]["path"],
            format!("web/{domain}/public_html/task.php")
        );
        assert_eq!(services["needs_certificate"][0], domain);
        assert_eq!(services["certificates"], serde_json::json!([]));
        let rendered = summary.to_string();
        for secret in [
            hash.as_str(),
            "incompatible",
            "PRIVATE KEY",
            "/etc/shadow",
            "/bin/example",
        ] {
            assert!(!rendered.contains(secret), "{secret}");
        }
        assert!(
            inventory
                .unsupported
                .iter()
                .any(|item| item.contains("Cron line 2"))
        );
        assert!(
            inventory
                .unsupported
                .iter()
                .any(|item| item.contains("1 Maildir messages"))
        );
        assert!(
            inventory
                .unsupported
                .iter()
                .any(|item| item.contains("unsupported zone directive"))
        );

        use super::super::services::mail::{Target, cleanup, copy, publish, stage_name};
        let project = tempfile::tempdir().unwrap();
        let fd = File::open(project.path()).unwrap();
        let id = "a".repeat(32);
        let target = [Target {
            local: "support".into(),
            id: id.clone(),
            quota_mb: 2,
        }];
        let digest = "c".repeat(64);
        let timeout = std::time::Duration::from_secs(10);
        let foreign = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(foreign.path(), project.path().join(&id)).unwrap();
        copy(&source, &fd, domain, &digest, &target, timeout).unwrap();
        assert!(publish(&fd, &digest, std::slice::from_ref(&id)).is_err());
        assert!(cleanup(&fd, std::slice::from_ref(&id), timeout).is_err());
        assert!(foreign.path().read_dir().unwrap().next().is_none());
        std::fs::remove_file(project.path().join(&id)).unwrap();
        let folder = project.path().join(&id).join("Maildir/.Sent/cur");
        for _ in 0..2 {
            copy(&source, &fd, domain, &digest, &target, timeout).unwrap();
            assert!(!folder.exists());
            assert!(project.path().join(stage_name(&id)).exists());
            publish(&fd, &digest, std::slice::from_ref(&id)).unwrap();
            let messages = folder
                .read_dir()
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(messages.len(), 1);
            assert_eq!(
                std::fs::read_to_string(messages[0].path()).unwrap(),
                "Subject: test\n\nBody"
            );
            cleanup(&fd, std::slice::from_ref(&id), timeout).unwrap();
            assert!(!project.path().join(&id).exists());
        }
        let mismatched = rcgen::KeyPair::generate().unwrap().serialize_pem();
        assert!(
            super::super::services::tls::validate(
                &format!("{}{mismatched}", cert.cert.pem()),
                [&domain.to_owned()],
                &rustls::RootCertStore::empty()
            )
            .is_err()
        );
        assert!(
            super::super::services::tls::validate(
                &bundle,
                [&"other.example.test".into()],
                &rustls::RootCertStore::empty()
            )
            .is_err()
        );
    }

    #[test]
    fn maps_primary_addon_subdomain_files_php_and_local_database_grants() {
        let file = fixture(None);
        let inventory = inspect(
            &file,
            Instant::now() + std::time::Duration::from_secs(10),
            true,
        )
        .unwrap();
        assert_eq!(inventory.source_user, "legacy");
        assert_eq!(inventory.file_entries, 12);
        assert_eq!(
            inventory
                .sites
                .iter()
                .map(|site| (&*site.domain, site.php.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("primary.example.test", Some("8.3")),
                ("addon.example.test", Some("8.2")),
                ("blog.primary.example.test", None),
            ]
        );
        assert_eq!(
            inventory
                .destination(Path::new("homedir/public_html/blog/index.php"))
                .unwrap()
                .0,
            Path::new("web/blog.primary.example.test/public_html/index.php")
        );
        assert_eq!(
            inventory
                .destination(Path::new("homedir/private.txt"))
                .unwrap()
                .0,
            Path::new("cpanel-home/private.txt")
        );
        assert!(
            inventory
                .destination(Path::new("homedir/mail/new/001"))
                .is_none()
        );
        let grant = inventory.databases[0].local_grant.as_ref().unwrap();
        assert_eq!(grant.user, "legacy_writer");
        assert_eq!(grant.privileges, BTreeSet::from(["SELECT"]));
        assert!(inventory.databases[0].unsupported.is_none());
        assert!(inventory.databases[1].unsupported.is_some());
        assert_eq!(inventory.databases[2].source, "legacy_related");
        assert_eq!(
            inventory.databases[2].unsupported.as_deref(),
            Some("the dump contains foreign keys")
        );
        for line in 2..=5 {
            assert!(
                inventory
                    .unsupported
                    .iter()
                    .any(|item| item.starts_with(&format!("mysql.sql line {line}:")))
            );
        }
        assert!(
            !serde_json::to_string(&inventory)
                .unwrap()
                .contains("dontdisclose")
        );
    }

    #[test]
    fn grants_ignore_unverified_sql_and_report_delegation_individually() {
        let dumps = BTreeMap::from([("legacy_blog".into(), None)]);
        let select = "GRANT SELECT ON `legacy\\_blog`.* TO 'reader'@'localhost';\n";
        let mut skipped = BTreeSet::new();
        let revoked =
            format!("{select}REVOKE SELECT ON `legacy\\_blog`.* FROM 'reader'@'localhost';\n");
        assert!(
            local_grants(&revoked, &dumps, &mut skipped)
                .unwrap()
                .is_empty()
        );
        assert_eq!(skipped.len(), 1);
        skipped.clear();
        let sql = format!(
            "{select}GRANT UPDATE ON `legacy\\_blog`.* TO 'reader'@'localhost' WITH GRANT OPTION;\n"
        );
        let grants = local_grants(&sql, &dumps, &mut skipped).unwrap();
        assert_eq!(
            grants["legacy_blog"].privileges,
            BTreeSet::from(["SELECT", "UPDATE"])
        );
        assert!(
            skipped
                .iter()
                .any(|item| item.contains("grant delegation was skipped"))
        );
    }

    #[test]
    fn preview_reports_a_database_with_unsupported_session_settings() {
        let file = fixture(Some((
            b"cpmove-legacy/mysql/legacy_session.sql",
            tar::EntryType::Regular,
            b"SET SESSION default_storage_engine = MEMORY;\n",
        )));
        let inventory = inspect(
            &file,
            Instant::now() + std::time::Duration::from_secs(10),
            true,
        )
        .unwrap();
        let database = inventory
            .databases
            .iter()
            .find(|database| database.source == "legacy_session")
            .unwrap();
        assert!(
            database
                .unsupported
                .as_deref()
                .unwrap()
                .contains("literal row format")
        );
    }

    #[test]
    fn rejects_unsafe_paths_devices_duplicate_members_and_over_expansion() {
        let payload = vec![b'x'; 2 * 1024 * 1024];
        for extra in [
            (&b"/absolute"[..], tar::EntryType::Regular, &b"x"[..]),
            (
                &b"cpmove-legacy/homedir/../outside"[..],
                tar::EntryType::Regular,
                &b"x"[..],
            ),
            (
                &b"cpmove-legacy/homedir/device"[..],
                tar::EntryType::Char,
                &b""[..],
            ),
            (
                &b"cpmove-legacy/homedir/private.txt"[..],
                tar::EntryType::Regular,
                &b"x"[..],
            ),
            (
                &b"cpmove-legacy/homedir/expanded"[..],
                tar::EntryType::Regular,
                payload.as_slice(),
            ),
        ] {
            let file = fixture(Some(extra));
            assert!(
                inspect(
                    &file,
                    Instant::now() + std::time::Duration::from_secs(10),
                    false
                )
                .is_err()
            );
        }
    }
}
