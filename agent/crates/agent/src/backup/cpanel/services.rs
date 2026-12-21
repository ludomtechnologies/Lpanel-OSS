mod dns;
pub(in crate::backup) mod mail;
pub(crate) mod tls;

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    path::{Path, PathBuf},
};

use lpanel_proto::validate::hosting_tools::{CronKind, Schedule};
use serde::Serialize;
use zeroize::Zeroizing;

use super::archive::{self, invalid};

#[derive(Default, Serialize)]
pub(super) struct Inventory {
    mail: Vec<mail::Domain>,
    dns: Vec<dns::Zone>,
    cron: Vec<Cron>,
    certificates: Vec<String>,
    needs_certificate: Vec<String>,
    #[serde(skip)]
    pub skipped: BTreeSet<String>,
}

impl Inventory {
    pub(super) fn catch_all(&self, domain: &str) -> Option<&str> {
        self.mail
            .iter()
            .find(|item| item.domain == domain)?
            .catch_all
            .as_deref()
    }
}

#[derive(Serialize)]
struct Cron {
    line: usize,
    schedule: String,
    php: bool,
    path: String,
    args: Vec<String>,
}

#[derive(Default)]
pub(super) struct ArchiveFiles {
    text: BTreeMap<PathBuf, Zeroizing<String>>,
    messages: BTreeMap<(String, String), (u64, usize)>,
    unread_mail: BTreeSet<PathBuf>,
    unread_dns: BTreeSet<String>,
    unread_tls: BTreeSet<PathBuf>,
    dnssec_domains: BTreeSet<String>,
    unknown_dnssec_domain: bool,
    pub executable: BTreeSet<PathBuf>,
    bytes: u64,
}

pub(super) fn section(path: &Path) -> bool {
    [
        "cron",
        "dnszones",
        "dnssec_keys",
        "va",
        "vad",
        "apache_tls",
        "sslcerts",
        "sslkeys",
        "homedir/mail",
        "homedir/etc",
        "homedir/.autorespond",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

impl ArchiveFiles {
    pub(super) fn read(
        &mut self,
        path: &Path,
        kind: tar::EntryType,
        size: u64,
        data: &mut dyn Read,
        skipped: &mut BTreeSet<String>,
    ) -> io::Result<()> {
        if path.starts_with("dnssec_keys") {
            // The directory itself can be empty. Its children identify zones,
            // including when the key file cannot be read as service metadata.
            match path.iter().nth(1) {
                Some(name) => {
                    if let Some(domain) = name
                        .to_str()
                        .and_then(|name| lpanel_proto::validate::normalize_domain(name).ok())
                    {
                        self.dnssec_domains.insert(domain);
                    } else {
                        self.unknown_dnssec_domain = true;
                    }
                }
                None if !kind.is_dir() => self.unknown_dnssec_domain = true,
                None => (),
            }
            return Ok(());
        }
        if kind.is_dir() {
            self.unread_metadata(path);
            return Ok(());
        }
        if path.starts_with("homedir/mail") {
            if let Some((domain, local, _)) = mail::message(path).filter(|_| kind.is_file()) {
                let totals = self
                    .messages
                    .entry((domain.to_owned(), local.to_owned()))
                    .or_default();
                totals.0 += size;
                totals.1 += 1;
            } else {
                skipped.insert(
                    "Maildir indexes, temporary files, links and unsupported mail paths".into(),
                );
            }
            return Ok(());
        }
        if !kind.is_file()
            || size > 256 * 1024
            || self.bytes + size > 8 * 1024 * 1024
            || self.text.len() >= 512
        {
            self.unread_metadata(path);
            skipped.insert(
                "Service metadata with an unsupported type or outside the size or entry limit"
                    .into(),
            );
            return Ok(());
        }
        self.bytes += size;
        let mut contents = Zeroizing::new(Vec::with_capacity(size as usize));
        data.read_to_end(&mut contents)?;
        if contents.len() as u64 != size {
            return Err(invalid("truncated cPanel service metadata"));
        }
        if let Ok(contents) = std::str::from_utf8(&contents) {
            self.text
                .insert(path.to_owned(), Zeroizing::new(contents.to_owned()));
        } else {
            self.unread_metadata(path);
            skipped.insert("Service metadata with unsupported text encoding".into());
        }
        Ok(())
    }

    fn unread_metadata(&mut self, path: &Path) {
        if path.parent() == Some(Path::new("dnszones"))
            && let Some(zone) = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".db"))
        {
            self.unread_dns.insert(zone.to_owned());
        }
        if ["apache_tls", "sslkeys", "sslcerts"]
            .iter()
            .any(|section| path.starts_with(section))
        {
            self.unread_tls.insert(path.to_owned());
        }
        if path.starts_with("va") && path.iter().count() > 1
            || path.starts_with("homedir/etc")
                && path
                    .file_name()
                    .is_some_and(|name| matches!(name.to_str(), Some("passwd" | "shadow")))
        {
            self.unread_mail.insert(path.to_owned());
        }
    }

    pub(super) fn inventory(
        mut self,
        archive: &archive::Inventory,
        roots: &rustls::RootCertStore,
    ) -> Inventory {
        let mut inventory = Inventory::default();
        let domains: BTreeSet<_> = archive
            .sites
            .iter()
            .flat_map(|site| {
                std::iter::once(site.domain.as_str()).chain(site.aliases.iter().map(String::as_str))
            })
            .collect();
        inventory.mail = mail::parse(
            &self.text,
            std::mem::take(&mut self.messages),
            &domains,
            &self.unread_mail,
            &archive.home_prefix,
            &mut inventory.skipped,
        );
        for (path, text) in &self.text {
            let parts = path.iter().filter_map(|p| p.to_str()).collect::<Vec<_>>();
            match parts.as_slice() {
                ["dnszones", name] => {
                    if let Some(domain) = name
                        .strip_suffix(".db")
                        .filter(|name| domains.contains(name))
                    {
                        inventory
                            .dns
                            .push(dns::parse(domain, text, &mut inventory.skipped));
                    } else {
                        inventory
                            .skipped
                            .insert("DNS zones without a matching imported domain".into());
                    }
                }
                ["cron", user] if *user == archive.source_user => {
                    let mut source_environment = false;
                    for (index, source) in text.lines().enumerate() {
                        let source = source.trim();
                        if source.is_empty() || source.starts_with('#') {
                            continue;
                        }
                        let line = index + 1;
                        let assignment = source.split_once('=').is_some_and(|(name, _)| {
                            let name = name.trim_end();
                            !name.is_empty()
                                && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                        });
                        source_environment |= assignment;
                        let parsed = if assignment {
                            Err("environment assignment requires manual migration")
                        } else if source_environment {
                            Err(
                                "job depends on the source crontab environment and requires manual migration",
                            )
                        } else {
                            self.cron(archive, line, source)
                        };
                        match parsed {
                            Ok(job) if inventory.cron.len() < 20 => inventory.cron.push(job),
                            result if inventory.skipped.len() < 100 => {
                                let reason = result.err().unwrap_or("job limit reached");
                                inventory
                                    .skipped
                                    .insert(format!("Cron line {line}: {reason}"));
                            }
                            _ => {
                                inventory
                                    .skipped
                                    .insert("Additional unsupported cron lines".into());
                            }
                        }
                    }
                }
                ["cron", ..] => {
                    inventory
                        .skipped
                        .insert("Crontab for a different source account".into());
                }
                ["apache_tls", domain, "combined"] if domains.contains(domain) => {}
                ["sslkeys" | "sslcerts", name]
                    if domains.iter().any(|domain| {
                        name.rsplit_once('.').is_some_and(|(stem, extension)| {
                            stem == *domain && matches!(extension, "crt" | "key" | "cabundle")
                        })
                    }) => {}
                ["apache_tls" | "sslkeys" | "sslcerts", ..] => {
                    inventory.skipped.insert(
                        "Other TLS files, indexes or certificates without matching sites".into(),
                    );
                }
                _ => {}
            }
        }
        for domain in &domains {
            let dnssec = self.unknown_dnssec_domain || self.dnssec_domains.contains(*domain);
            if dnssec {
                inventory.skipped.insert(format!(
                    "{domain}: DNSSEC key material requires manual review before DNS cutover"
                ));
            }
            if self.unread_dns.contains(*domain) {
                inventory
                    .skipped
                    .insert(format!("{domain}: the archived DNS zone could not be read"));
            }
            if dnssec || self.unread_dns.contains(*domain) {
                if let Some(zone) = inventory.dns.iter_mut().find(|zone| zone.domain == *domain) {
                    zone.manual_review = true;
                } else {
                    inventory.dns.push(dns::Zone {
                        domain: (*domain).to_owned(),
                        records: vec![],
                        manual_review: true,
                    });
                }
            }
        }
        inventory
            .dns
            .sort_by(|left, right| left.domain.cmp(&right.domain));
        let has_tls = |domain: &String| {
            tls::paths(domain)
                .iter()
                .any(|path| self.text.contains_key(path) || self.unread_tls.contains(path))
        };
        for site in &archive.sites {
            if let Some(bundle) = tls::bundle(&self.text, &site.domain) {
                if tls::validate(
                    &bundle,
                    std::iter::once(&site.domain).chain(&site.aliases),
                    roots,
                )
                .is_ok()
                {
                    inventory.certificates.push(site.domain.clone());
                } else {
                    inventory.needs_certificate.push(site.domain.clone());
                    inventory.skipped.insert(format!(
                        "{}: Needs certificate. The archived key, names, validity or chain to a system trust root could not be verified.",
                        site.domain
                    ));
                }
            } else if has_tls(&site.domain) || site.aliases.iter().any(&has_tls) {
                inventory.needs_certificate.push(site.domain.clone());
                inventory.skipped.insert(format!(
                    "{}: Needs certificate. The archived TLS certificate or key is incomplete.",
                    site.domain
                ));
            }
            if site.aliases.iter().any(&has_tls) {
                inventory.skipped.insert(format!(
                    "{}: separate TLS bundles for site aliases",
                    site.domain
                ));
            }
        }
        inventory
    }

    fn cron(
        &self,
        archive: &archive::Inventory,
        line: usize,
        source: &str,
    ) -> Result<Cron, &'static str> {
        const UNSUPPORTED: &str = "unsupported schedule, command or file";
        let source = source
            .strip_suffix(" >/dev/null 2>&1")
            .or_else(|| source.strip_suffix(" > /dev/null 2>&1"))
            .unwrap_or(source);
        if !source
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" */,-._:+@=\t".contains(&c))
        {
            return Err(UNSUPPORTED);
        }
        let fields = source.split_ascii_whitespace().collect::<Vec<_>>();
        let (timing, command) = fields.split_at_checked(5).ok_or(UNSUPPORTED)?;
        let schedule = timing.join(" ");
        Schedule::parse(&schedule).map_err(|_| UNSUPPORTED)?;
        let (program, args) = command.split_first().ok_or(UNSUPPORTED)?;
        let versioned_php = program
            .strip_prefix("/opt/cpanel/ea-php")
            .and_then(|value| value.strip_suffix("/root/usr/bin/php"))
            .is_some_and(|value| value.len() == 2 && value.bytes().all(|c| c.is_ascii_digit()));
        let php =
            versioned_php || matches!(*program, "/usr/bin/php" | "/usr/local/bin/php" | "php");
        let (script, args) = if php {
            args.split_first().ok_or(UNSUPPORTED)?
        } else {
            (program, args)
        };
        if !args.is_empty() {
            return Err("command arguments require manual migration");
        }
        let script = script
            .strip_prefix(&archive.home_prefix)
            .and_then(|path| path.strip_prefix('/'))
            .ok_or(UNSUPPORTED)?;
        if !script
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
            || script.contains('*')
        {
            return Err(UNSUPPORTED);
        }
        let archived = Path::new("homedir").join(script);
        let (path, _) = archive.destination(&archived).ok_or(UNSUPPORTED)?;
        let path = path.to_str().ok_or(UNSUPPORTED)?;
        let kind = if php {
            // The importer supplies the destination PHP version at apply time.
            CronKind::Php {
                php_version: "8.3".into(),
                script: path.into(),
            }
        } else {
            CronKind::Script { path: path.into() }
        };
        kind.validate()
            .map_err(|_| "file is not supported by the scheduler")?;
        if !archive
            .members
            .get(&archived)
            .is_some_and(|kind| kind.is_file())
            || (php && !path.ends_with(".php"))
            || (!php && !self.executable.contains(&archived))
        {
            return Err(UNSUPPORTED);
        }
        Ok(Cron {
            line,
            schedule,
            php,
            path: path.into(),
            args: Vec::new(),
        })
    }
}
