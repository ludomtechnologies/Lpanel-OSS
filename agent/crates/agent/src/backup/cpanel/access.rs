use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    path::{Path, PathBuf},
};

use lpanel_proto::validate::hosting_tools::{MAX_SITE_RULES, Protection, SiteRules};
use serde::Serialize;
use zeroize::Zeroizing;

use super::archive::Inventory;

pub(super) fn member(path: &Path) -> bool {
    credentials(path)
        || path.starts_with("homedir")
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case(".htaccess"))
}

pub(super) fn credentials(path: &Path) -> bool {
    path.starts_with("homedir/.htpasswds")
        || path.starts_with("homedir")
            && path
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case(".htpasswd"))
}

#[derive(Default)]
pub(super) struct Files {
    entries: BTreeMap<PathBuf, Option<Zeroizing<String>>>,
    remaining: usize,
}

impl Files {
    pub(super) fn new() -> Self {
        Self {
            remaining: 4 * 1024 * 1024,
            ..Self::default()
        }
    }

    pub(super) fn read(
        &mut self,
        path: &Path,
        kind: tar::EntryType,
        size: u64,
        data: &mut dyn Read,
    ) -> io::Result<()> {
        let contents = if kind.is_file() && size <= 64 * 1024 && size <= self.remaining as u64 {
            let mut value = Zeroizing::new(Vec::new());
            data.read_to_end(&mut value)?;
            self.remaining -= size as usize;
            std::str::from_utf8(&value)
                .ok()
                .map(|text| Zeroizing::new(text.to_owned()))
        } else {
            None
        };
        self.entries.insert(path.to_owned(), contents);
        Ok(())
    }

    pub(super) fn site(
        &self,
        archive: &Inventory,
        root: &Path,
        links: &BTreeSet<PathBuf>,
    ) -> Access {
        let mut access = Access::default();
        let mut referenced = BTreeSet::new();
        let mut passwords = Vec::new();
        for (path, text) in &self.entries {
            let Some(parent) = path.parent() else {
                continue;
            };
            let relative = if let Ok(relative) = parent.strip_prefix(root) {
                relative
            } else if root.starts_with(parent) {
                Path::new("")
            } else {
                continue;
            };
            if credentials(path) {
                passwords.push(path);
                continue;
            }
            let Some(text) = text else {
                access.manual_review = true;
                continue;
            };
            let normalized = text.replace("\\\r\n", " ").replace("\\\n", " ");
            let directives: Vec<_> = normalized
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(|line| {
                    line.split_ascii_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .to_ascii_lowercase()
                })
                .collect();
            if !directives.iter().any(|line| restricts(line)) {
                continue;
            }

            let url = format!("/{}", relative.display());
            let deny = matches!(directives.as_slice(), [rule] if rule == "require all denied" || rule == "deny from all")
                || matches!(directives.as_slice(), [order, deny]
                    if (order == "order allow,deny" || order == "order deny,allow") && deny == "deny from all");
            let basic = basic_path(&normalized, &directives).and_then(|source| {
                let path = archive.control_file(source)?;
                let (username, hash) = self
                    .entries
                    .get(&path)?
                    .as_ref()?
                    .trim_end()
                    .split_once(':')?;
                referenced.insert(path);
                Some(Protection {
                    path: url.clone(),
                    username: username.to_owned(),
                    hash: hash.to_owned(),
                })
            });
            if deny {
                access.rules.denied.push(url);
            } else if let Some(rule) = basic {
                access.rules.protection.push(rule);
            } else {
                access.manual_review = true;
            }
        }
        access.manual_review |= passwords.iter().any(|path| !referenced.contains(*path));
        if access.rules.has_rules() {
            access.manual_review |= links
                .range(root.to_owned()..)
                .next()
                .is_some_and(|path| path.starts_with(root));
            access.rules.revision = 1;
            if !access.rules.protection.is_empty() {
                // Generation 1 belongs to the initial create transaction.
                access.rules.credential_generation =
                    Some("00000000000000000000000000000001".into());
            }
            if access.rules.denied.len() + access.rules.protection.len() > MAX_SITE_RULES
                || access.rules.validate().is_err()
            {
                access.manual_review = true;
                access.rules = SiteRules::default();
            }
        }
        access
    }
}

fn restricts(line: &str) -> bool {
    let mut words = line.split_ascii_whitespace();
    match words.next() {
        Some("require" | "deny" | "allow" | "order" | "satisfy") => true,
        Some("rewriterule") => line.rsplit_once('[').is_some_and(|(_, flags)| {
            flags
                .split(']')
                .next()
                .unwrap_or_default()
                .split(',')
                .any(|flag| matches!(flag.trim(), "f" | "forbidden"))
        }),
        Some(directive) => directive.starts_with("auth") || directive.starts_with("<require"),
        None => false,
    }
}

fn basic_path<'a>(text: &'a str, directives: &[String]) -> Option<&'a str> {
    if directives.len() != 4
        || !directives.iter().any(|line| line == "authtype basic")
        || !directives.iter().any(|line| line.starts_with("authname "))
        || !directives.iter().any(|line| line == "require valid-user")
    {
        return None;
    }
    let value = text.lines().find_map(|line| {
        let (key, value) = line.trim().split_once(char::is_whitespace)?;
        key.eq_ignore_ascii_case("authuserfile")
            .then_some(value.trim())
    })?;
    Some(
        value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(value),
    )
}

#[derive(Default)]
pub(super) struct Access {
    pub rules: SiteRules,
    pub manual_review: bool,
}

#[derive(Default, Serialize)]
pub(super) struct Preview {
    manual_review: bool,
    denied: Vec<String>,
    basic: Vec<String>,
}

impl Access {
    pub(super) fn preview(&self) -> Preview {
        Preview {
            manual_review: self.manual_review,
            denied: self.rules.denied.clone(),
            basic: self
                .rules
                .protection
                .iter()
                .map(|rule| rule.path.clone())
                .collect(),
        }
    }
}
