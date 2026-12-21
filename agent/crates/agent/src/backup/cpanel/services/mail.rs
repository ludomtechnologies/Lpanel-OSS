use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use lpanel_proto::validate;
use rustix::fs::{Mode, OFlags, RenameFlags, ResolveFlags, mkdirat, openat2, renameat_with};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::super::archive::{invalid, walk};

const MIB: u64 = 1024 * 1024;
const MAX_QUOTA_MB: u64 = 10_240;

#[derive(Serialize)]
pub(super) struct Domain {
    pub domain: String,
    pub mailboxes: Vec<Mailbox>,
    forwarders: Vec<Forwarder>,
    pub(super) catch_all: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Mailbox {
    pub local: String,
    quota_mb: u64,
    messages: usize,
    bytes: u64,
    reset_password: bool,
    vacation: Option<String>,
    autoresponder: Option<Autoresponder>,
}

#[derive(Serialize)]
struct Autoresponder {
    source_rule: bool,
    schedule_known: bool,
    start: Option<u64>,
    stop: Option<u64>,
}

fn schedule(text: Option<&str>) -> Option<(Option<u64>, Option<u64>)> {
    let metadata: serde_json::Value = serde_json::from_str(text?).ok()?;
    let bound = |name| match metadata.get(name)? {
        serde_json::Value::Null => Some(None),
        value => value
            .as_u64()
            .filter(|seconds| *seconds <= 253_402_300_799)
            .map(Some),
    };
    let (start, stop) = (bound("start")?, bound("stop")?);
    if matches!((start, stop), (Some(start), Some(stop)) if start >= stop) {
        return None;
    }
    Some((start, stop))
}

fn autoresponder_rule(destination: &str, address: &str, home: &str) -> bool {
    let command = destination.trim().trim_matches('"');
    let Some(command) = command.strip_prefix('|') else {
        return false;
    };
    let fields: Vec<_> = command
        .split_ascii_whitespace()
        .map(|field| field.trim_matches('"'))
        .collect();
    matches!(fields.as_slice(), ["/usr/local/cpanel/bin/autorespond", mailbox, directory]
        if *mailbox == address && *directory == format!("{home}/.autorespond"))
}

#[derive(Serialize)]
struct Forwarder {
    local: String,
    destination: String,
}

pub(super) fn message(path: &Path) -> Option<(&str, &str, PathBuf)> {
    let parts = path
        .iter()
        .map(|part| part.to_str())
        .collect::<Option<Vec<_>>>()?;
    let (domain, local, folder, box_dir, name) = match parts.as_slice() {
        [
            "homedir",
            "mail",
            domain,
            local,
            box_dir @ ("cur" | "new"),
            name,
        ] => (*domain, *local, None, *box_dir, *name),
        [
            "homedir",
            "mail",
            domain,
            local,
            folder,
            box_dir @ ("cur" | "new"),
            name,
        ] if folder.starts_with('.')
            && folder.len() <= 128
            && folder[1..].split('.').all(|label| {
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b" _-&".contains(&byte))
            }) =>
        {
            (*domain, *local, Some(*folder), *box_dir, *name)
        }
        _ => return None,
    };
    if validate::normalize_domain(domain).as_deref().ok() != Some(domain)
        || validate::local_part(local, false).is_err()
        || name.len() > 255
    {
        return None;
    }
    let mut relative = PathBuf::new();
    if let Some(folder) = folder {
        relative.push(folder);
    }
    relative.push(box_dir);
    Some((domain, local, relative))
}

pub(super) fn parse(
    text: &BTreeMap<PathBuf, Zeroizing<String>>,
    mut messages: BTreeMap<(String, String), (u64, usize)>,
    domains: &BTreeSet<&str>,
    unread_mail: &BTreeSet<PathBuf>,
    home: &str,
    skipped: &mut BTreeSet<String>,
) -> Vec<Domain> {
    let mut result = Vec::new();
    let mut vacations = BTreeSet::new();
    for domain in domains {
        let etc = Path::new("homedir/etc").join(domain);
        let aliases = Path::new("va").join(domain);
        let mut incomplete = unread_mail.contains(&aliases)
            || unread_mail.contains(&etc.join("passwd"))
            || unread_mail.contains(&etc.join("shadow"));
        let mut entries = BTreeMap::new();
        for file in ["passwd", "shadow"] {
            if let Some(contents) = text.get(&etc.join(file)) {
                for (index, line) in contents.lines().enumerate() {
                    let Some((local, fields)) = line.split_once(':') else {
                        incomplete |= !line.trim().is_empty();
                        continue;
                    };
                    if validate::local_part(local, false).is_err()
                        || local.len() + domain.len() >= 254
                    {
                        incomplete = true;
                        notice(
                            skipped,
                            format!("{domain}: invalid mailbox in {file} line {}", index + 1),
                        );
                        continue;
                    }
                    let hash = fields.split(':').next().unwrap_or_default();
                    let hash = hash.strip_prefix("{ARGON2ID}").unwrap_or(hash);
                    let entry = entries.entry(local).or_insert(None);
                    if file == "shadow" && validate::argon2id_hash(hash) {
                        *entry = Some(());
                    }
                }
            }
        }
        let mut quotas = BTreeMap::new();
        if let Some(contents) = text.get(&etc.join("quota")) {
            for (index, line) in contents.lines().enumerate() {
                if let Some((local, raw)) = line.split_once(':')
                    && let Ok(bytes) = raw.trim().parse::<u64>()
                {
                    quotas.insert(local, bytes);
                } else if !line.trim().is_empty() {
                    notice(
                        skipped,
                        format!("{domain}: unsupported mailbox quota on line {}", index + 1),
                    );
                }
            }
        }
        let mut mailboxes = Vec::new();
        for (local, hash) in entries {
            let (bytes, count) = messages
                .remove(&(domain.to_string(), local.to_owned()))
                .unwrap_or_default();
            let address = format!("{local}@{domain}");
            let quota = quotas.get(local).copied().unwrap_or(0);
            let quota_mb = if quota == 0 {
                1.max(bytes.div_ceil(MIB))
            } else {
                quota.div_ceil(MIB)
            };
            if quota_mb > MAX_QUOTA_MB || bytes > quota_mb * MIB || mailboxes.len() >= 20 {
                incomplete = true;
                notice(
                    skipped,
                    format!(
                        "{address}: mailbox and {count} messages exceed the import quota or mailbox limit"
                    ),
                );
                continue;
            }
            if quota == 0 {
                notice(
                    skipped,
                    format!(
                        "{address}: missing or unlimited source quota mapped to {quota_mb} MiB"
                    ),
                );
            }
            let vacation_path = Path::new("homedir/.autorespond").join(&address);
            let metadata_path = vacation_path.with_file_name(format!("{address}.json"));
            let mut vacation = text.get(&vacation_path).and_then(|value| vacation(value));
            let autoresponder = if text.contains_key(&vacation_path)
                || text.contains_key(&metadata_path)
            {
                vacations.insert(vacation_path);
                vacations.insert(metadata_path.clone());
                let window = schedule(text.get(&metadata_path).map(|value| value.as_str()));
                let source_rule = text.get(&aliases).is_some_and(|rules| {
                    rules.lines().filter_map(|line| line.split_once(':'))
                        .filter(|(from, _)| matches!(from.trim(), from if from == local || from == address))
                        .filter(|(_, destination)| autoresponder_rule(destination, &address, home))
                        .count() == 1
                });
                let (start, stop) = window.unwrap_or_default();
                if !source_rule || window.is_none() || vacation.is_none() {
                    vacation = None;
                    notice(
                        skipped,
                        format!(
                            "{address}: autoresponder requires manual review of the source rule, schedule or message."
                        ),
                    );
                }
                Some(Autoresponder {
                    source_rule,
                    schedule_known: window.is_some(),
                    start,
                    stop,
                })
            } else {
                None
            };
            mailboxes.push(Mailbox {
                local: local.into(),
                quota_mb,
                messages: count,
                bytes,
                reset_password: hash.is_none(),
                vacation,
                autoresponder,
            });
        }
        let locals: BTreeSet<_> = mailboxes.iter().map(|item| item.local.as_str()).collect();
        let mut forwarders = BTreeMap::new();
        let mut catch_all = None;
        if let Some(contents) = text.get(&aliases) {
            for (index, line) in contents.lines().enumerate() {
                if line.trim().is_empty() || line.trim_start().starts_with('#') {
                    continue;
                }
                if let Some((from, destination)) = line.split_once(':') {
                    let local = from
                        .trim()
                        .strip_suffix(&format!("@{domain}"))
                        .unwrap_or(from.trim());
                    let destination = destination.trim();
                    if locals.contains(local)
                        && autoresponder_rule(destination, &format!("{local}@{domain}"), home)
                    {
                        continue;
                    }
                    if let Ok(destination) = validate::destination(destination)
                        && destination.rsplit_once('@').is_some_and(|(target, host)| {
                            host != *domain
                                || locals.contains(
                                    target
                                        .split('+')
                                        .next()
                                        .unwrap_or_default()
                                        .to_ascii_lowercase()
                                        .as_str(),
                                )
                        })
                    {
                        if local == "*" && catch_all.is_none() {
                            catch_all = Some(destination);
                            continue;
                        }
                        if validate::local_part(local, false).is_ok()
                            && local.len() + domain.len() < 254
                            && !locals.contains(local)
                            && forwarders.len() < 20
                            && !forwarders.contains_key(local)
                        {
                            forwarders.insert(local.to_owned(), destination);
                            continue;
                        }
                    }
                }
                incomplete = true;
                notice(
                    skipped,
                    format!(
                        "{domain}: unsupported or conflicting mail alias on line {}",
                        index + 1
                    ),
                );
            }
        }
        if catch_all.is_some() && (incomplete || messages.keys().any(|(host, _)| host == domain)) {
            catch_all = None;
            skipped.insert(format!(
                "{domain}: catch-all withheld pending review of skipped recipient rules"
            ));
        }
        if !mailboxes.is_empty() || !forwarders.is_empty() || catch_all.is_some() {
            result.push(Domain {
                domain: (*domain).into(),
                mailboxes,
                catch_all,
                forwarders: forwarders
                    .into_iter()
                    .map(|(local, destination)| Forwarder { local, destination })
                    .collect(),
            });
        }
    }
    for ((domain, local), (_, count)) in messages {
        notice(
            skipped,
            format!("{local}@{domain}: {count} Maildir messages without a matching mailbox"),
        );
    }
    for path in text.keys() {
        if path.starts_with("vad") {
            skipped.insert("Whole-domain mail aliases require manual configuration".into());
        } else if path.starts_with("homedir/.autorespond") && !vacations.contains(path) {
            skipped.insert("Autoresponder schedules, metadata and messages without a supported mailbox or plain-text body".into());
        } else if path.starts_with("va")
            && !path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| domains.contains(name))
        {
            skipped.insert("Forwarders without a matching imported domain".into());
        } else if path.starts_with("homedir/etc") {
            let parts = path
                .iter()
                .filter_map(|part| part.to_str())
                .collect::<Vec<_>>();
            if !matches!(parts.as_slice(), ["homedir", "etc", domain, "passwd" | "shadow" | "quota"] if domains.contains(domain))
            {
                skipped.insert("Other cPanel mail account metadata".into());
            }
        }
    }
    result
}

fn notice(skipped: &mut BTreeSet<String>, message: String) {
    if skipped.len() < 250 {
        skipped.insert(message);
    } else {
        skipped.insert("Additional unsupported mail settings or messages".into());
    }
}

fn vacation(text: &str) -> Option<String> {
    let text = text.replace("\r\n", "\n");
    let (headers, body) = text.split_once("\n\n")?;
    if headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(header, value)| {
            (header.eq_ignore_ascii_case("content-type")
                && !value
                    .trim_start()
                    .to_ascii_lowercase()
                    .starts_with("text/plain"))
                || header.eq_ignore_ascii_case("content-transfer-encoding")
        })
    }) || body.contains('%')
        || body.len() > 4096
        || body.trim().is_empty()
        || body
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t'))
    {
        return None;
    }
    Some(body.to_owned())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::backup) struct Target {
    pub local: String,
    pub id: String,
    pub quota_mb: u32,
}

fn open(parent: &File, path: &Path, flags: OFlags) -> io::Result<File> {
    openat2(
        parent,
        path,
        flags | OFlags::CLOEXEC,
        Mode::from_raw_mode(if flags.contains(OFlags::CREATE) {
            0o600
        } else {
            0
        }),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map(File::from)
    .map_err(io::Error::from)
}

fn directories(root: &File, path: &Path) -> io::Result<File> {
    let mut directory = root.try_clone()?;
    for name in path.iter() {
        match mkdirat(&directory, name, Mode::from_raw_mode(0o700)) {
            Ok(()) => directory.sync_all()?,
            Err(rustix::io::Errno::EXIST) => (),
            Err(error) => return Err(error.into()),
        }
        directory = open(
            &directory,
            Path::new(name),
            OFlags::RDONLY | OFlags::DIRECTORY,
        )?;
    }
    Ok(directory)
}

pub(in crate::backup) fn copy(
    source: &File,
    project: &File,
    domain: &str,
    digest: &str,
    targets: &[Target],
    timeout: Duration,
) -> io::Result<()> {
    if validate::normalize_domain(domain).as_deref().ok() != Some(domain)
        || !validate::cpanel::valid_digest(digest)
    {
        return Err(invalid("invalid cPanel Maildir selection"));
    }
    let deadline = Instant::now() + timeout;
    let mut staged = BTreeMap::new();
    validate_targets(targets)?;
    for target in targets {
        let name = stage_name(&target.id);
        mkdirat(project, name.as_str(), Mode::from_raw_mode(0o700))?;
        project.sync_all()?;
        let directory = open(
            project,
            Path::new(&name),
            OFlags::RDONLY | OFlags::DIRECTORY,
        )?;
        let maildir = directories(&directory, Path::new("Maildir"))?;
        for part in ["cur", "new", "tmp"] {
            directories(&maildir, Path::new(part))?;
        }
        staged.insert(target.local.as_str(), (target, directory, maildir, 0_u64));
    }
    if staged.is_empty() {
        return Ok(());
    }
    walk(source, deadline, |path, kind, size, _, _, data| {
        let Some((host, local, location)) = message(path).filter(|_| kind.is_file()) else {
            return Ok(());
        };
        if host != domain {
            return Ok(());
        }
        let Some((target, _, maildir, bytes)) = staged.get_mut(local) else {
            return Ok(());
        };
        *bytes += size;
        if *bytes > u64::from(target.quota_mb) * MIB {
            return Err(invalid("cPanel messages exceed the mailbox quota"));
        }
        if let Some(folder) = location
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
        {
            for part in ["cur", "new", "tmp"] {
                directories(maildir, &folder.join(part))?;
            }
        }
        let destination = directories(maildir, &location)?;
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        let flags = name.split_once(":2,").map_or("", |(_, flags)| flags);
        let flags = "DFPRST"
            .chars()
            .filter(|ch| flags.contains(*ch))
            .collect::<String>();
        let identity =
            ring::digest::digest(&ring::digest::SHA256, path.as_os_str().as_encoded_bytes());
        let identity = data_encoding::HEXLOWER.encode(identity.as_ref());
        let name = if location.ends_with("cur") {
            format!("cpanel-{identity},S={size}:2,{flags}")
        } else {
            format!("cpanel-{identity},S={size}")
        };
        let mut output = open(
            &destination,
            Path::new(&name),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        )?;
        if io::copy(data, &mut output)? != size {
            return Err(invalid("truncated cPanel mail message"));
        }
        output.sync_all()?;
        destination.sync_all()
    })?;
    for (_, directory, _, _) in staged.values() {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut receipt = open(
            directory,
            Path::new(".cpanel-import"),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        )?;
        receipt.write_all(digest.as_bytes())?;
        receipt.sync_all()?;
        directory.sync_all()?;
    }
    Ok(())
}

fn validate_targets(targets: &[Target]) -> io::Result<()> {
    let mut ids = BTreeSet::new();
    let mut locals = BTreeSet::new();
    if targets.len() > 20
        || targets.iter().any(|target| {
            !validate::hosted_runtime::valid_id(&target.id)
                || validate::local_part(&target.local, false).is_err()
                || !ids.insert(&target.id)
                || !locals.insert(&target.local)
                || !(1..=MAX_QUOTA_MB as u32).contains(&target.quota_mb)
        })
    {
        return Err(invalid("invalid cPanel mailbox target"));
    }
    Ok(())
}

pub(crate) fn stage_name(id: &str) -> String {
    format!(".cpanel-{id}")
}

pub(in crate::backup) fn publish(project: &File, digest: &str, ids: &[String]) -> io::Result<()> {
    validate_ids(ids)?;
    if !validate::cpanel::valid_digest(digest) {
        return Err(invalid("invalid cPanel archive digest"));
    }
    for id in ids {
        let directory = open(
            project,
            Path::new(&stage_name(id)),
            OFlags::RDONLY | OFlags::DIRECTORY,
        )?;
        let mut receipt = String::new();
        open(
            &directory,
            Path::new(".cpanel-import"),
            OFlags::RDONLY | OFlags::NONBLOCK,
        )?
        .take(65)
        .read_to_string(&mut receipt)?;
        if receipt != digest {
            return Err(invalid("cPanel mailbox staging is incomplete"));
        }
    }
    for id in ids {
        renameat_with(
            project,
            stage_name(id).as_str(),
            project,
            id.as_str(),
            RenameFlags::NOREPLACE,
        )?;
    }
    project.sync_all()
}

fn validate_ids(ids: &[String]) -> io::Result<()> {
    if ids.len() > 20 || ids.iter().any(|id| !validate::hosted_runtime::valid_id(id)) {
        return Err(invalid("invalid cPanel mailbox IDs"));
    }
    Ok(())
}

pub(in crate::backup) fn cleanup(
    project: &File,
    ids: &[String],
    timeout: Duration,
) -> io::Result<()> {
    use rustix::fs::{AtFlags, unlinkat};
    use std::os::unix::fs::MetadataExt;

    validate_ids(ids)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let device = project.metadata()?.dev();
    for id in ids {
        for name in [stage_name(id), id.clone()] {
            let directory = match open(
                project,
                Path::new(&name),
                OFlags::RDONLY | OFlags::DIRECTORY,
            ) {
                Ok(directory) => directory,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            while !crate::fs_root::remove_account_tree_batch(&directory, device, deadline, 4096)? {}
            unlinkat(project, name.as_str(), AtFlags::REMOVEDIR)?;
        }
    }
    project.sync_all()
}
