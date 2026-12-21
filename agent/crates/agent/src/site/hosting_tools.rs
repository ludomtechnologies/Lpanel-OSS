use std::{
    collections::HashSet,
    env, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use data_encoding::HEXLOWER;
use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::hosting_tools::{
        self, ErrorPage, Protection, Redirect, RedirectMode, SiteSelector, SiteUpdate,
    },
};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::{
    sync::Mutex,
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

use super::{
    ConfigGuard, ConfigTxn, FsRoot, Operations, agent_owner, append_create_marker,
    check_dispatch_deadline, config_error, conflict, fs_error, hosted_vhosts, managed_vhost,
    nginx_command, ready_account, test_nginx,
};
use crate::{fs_root::Owner, operations::timed_out, templates};

const STATE: &str = "/var/lib/lpanel-agent/site-tools";
const CREDENTIALS: &str = "/etc/nginx/lpanel/htpasswd";
static PASSWORD_HASH_LOCK: Mutex<()> = Mutex::const_new(());

pub(crate) use lpanel_proto::validate::hosting_tools::SiteRules as Rules;

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Get,
    Prepare,
    Apply,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyRules {
    user: String,
    domain: String,
    previous_revision: u64,
    rules: Rules,
}

struct HashedSiteUpdate {
    revision: u64,
    redirects: Vec<Redirect>,
    errors: Vec<ErrorPage>,
    protection: Vec<ProtectionChange>,
}

struct ProtectionChange {
    path: String,
    username: String,
    hash: Option<String>,
}

#[cfg(test)]
fn view(rules: &Rules) -> Value {
    let protection: Vec<_> = rules
        .protection
        .iter()
        .map(|rule| json!({"path": rule.path, "username": rule.username}))
        .collect();
    json!({"revision": rules.revision, "redirects": rules.redirects, "errors": rules.errors, "protection": protection})
}

fn hash_key(value: &str) -> String {
    HEXLOWER.encode(digest(&SHA256, value.as_bytes()).as_ref())
}

fn site_key(user: &str, domain: &str) -> String {
    hash_key(&format!("{user}/{domain}"))
}

fn account_state(user: &str) -> PathBuf {
    Path::new(STATE).join(user)
}

fn credential_path(key: &str, path: &str, generation: Option<&str>) -> PathBuf {
    let path_hash = hash_key(path);
    Path::new(CREDENTIALS).join(match generation {
        Some(generation) => format!("{key}-{path_hash}-{generation}"),
        None => format!("{key}-{path_hash}"),
    })
}

fn state_at(fs: &FsRoot, path: &Path) -> Result<Option<Rules>, ResponseError> {
    match fs.open_trusted_file(path, 0o077) {
        Ok(file) => {
            let rules: Rules = serde_json::from_reader(file).map_err(|err| fs_error(err.into()))?;
            if rules
                .credential_generation
                .as_deref()
                .is_some_and(|value| !hex(value, 32))
            {
                return Err(fs_error(io::Error::other("invalid credential generation")));
            }
            Ok(Some(rules))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(fs_error(error)),
    }
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub(crate) fn read(fs: &FsRoot, user: &str, domain: &str) -> Result<Rules, ResponseError> {
    match state_at(fs, &account_state(user).join(site_key(user, domain)))? {
        Some(rules) => Ok(rules),
        None if vhost_has_rules(fs, user, domain)? => Err(missing_rules(domain)),
        None => Ok(Rules::default()),
    }
}

fn missing_rules(domain: &str) -> ResponseError {
    conflict(&format!(
        "site tools for {domain} are missing or inconsistent; restore the saved rules before rebuilding"
    ))
}

pub(crate) fn has_saved_state(fs: &FsRoot) -> Result<bool, ResponseError> {
    match fs.trusted_directory(Path::new(STATE)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(fs_error(error)),
    }
}

pub(crate) fn rebuild_rules<'a>(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    snapshot: Option<&Rules>,
    expected: &[String],
    existing: impl IntoIterator<Item = &'a Path>,
) -> Result<(Option<Rules>, bool), ResponseError> {
    let local =
        state_at(fs, &account_state(user).join(site_key(user, domain)))?.unwrap_or_default();
    let missing = || missing_rules(domain);
    let Some(snapshot) = snapshot else {
        // A legacy database only recorded the expected protected directories.
        // Refuse a rebuild until the API has imported the matching agent state.
        if local.has_rules()
            || !expected.is_empty()
            || vhost_has_rules_at(fs, user, domain, existing)?
        {
            return Err(missing());
        }
        return Ok((None, false));
    };
    snapshot.validate().map_err(|_| missing())?;
    if expected
        .iter()
        .any(|path| !snapshot.protection.iter().any(|rule| &rule.path == path))
        || !snapshot.has_rules()
            && (local.has_rules() || vhost_has_rules_at(fs, user, domain, existing)?)
    {
        return Err(missing());
    }
    if local.has_rules()
        && snapshot.revision < local.revision
        && crate::appinstall::site_copy::inherited_protection_revision(fs, user, domain)?
            .is_some_and(|revision| snapshot.revision < revision)
    {
        return Err(missing());
    }
    let stage = local != *snapshot || !credentials_ready(fs, &site_key(user, domain), snapshot)?;
    Ok((Some(snapshot.clone()), stage))
}

fn vhost_has_rules(fs: &FsRoot, user: &str, domain: &str) -> Result<bool, ResponseError> {
    let live = templates::vhost_path(domain);
    vhost_has_rules_at(
        fs,
        user,
        domain,
        [live.as_path(), live.with_extension("off").as_path()],
    )
}

fn vhost_has_rules_at<'a>(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    paths: impl IntoIterator<Item = &'a Path>,
) -> Result<bool, ResponseError> {
    for path in paths {
        match fs.open_trusted_file(path, 0o022) {
            Ok(file) => {
                use std::io::{BufRead, BufReader};
                let mut reader = BufReader::new(file);
                let mut line = Vec::new();
                reader.read_until(b'\n', &mut line).map_err(fs_error)?;
                if line == templates::MANAGED_MARKER {
                    reader.read_until(b'\n', &mut line).map_err(fs_error)?;
                }
                if !templates::vhost_owned_by(&line, user) {
                    continue;
                }
                let markers = [
                    b"$lpanel_redirect_".as_slice(),
                    b"$lpanel_auth_",
                    b"$lpanel_deny_",
                    b"    error_page ",
                ];
                loop {
                    line.clear();
                    if reader.read_until(b'\n', &mut line).map_err(fs_error)? == 0 {
                        break;
                    }
                    if markers
                        .iter()
                        .any(|marker| line.windows(marker.len()).any(|part| part == *marker))
                        && line.trim_ascii()
                            != super::page_cache::fill_error_page(user, domain).as_bytes()
                    {
                        return Ok(true);
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(fs_error(error)),
        }
    }
    Ok(false)
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    action: Action,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_with_env(ops, params, action, deadline, |key| env::var(key)).await
}

pub(crate) async fn dispatch_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    action: Action,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let passwd = ops.fs.system_path("/etc/passwd");
    let mut params = params.clone();
    let cutoff = if matches!(action, Action::Apply) {
        lpanel_proto::validate::take_dispatch_deadline(&mut params)?
    } else {
        None
    };
    let (mut selector, prepare, apply) = match action {
        Action::Get => (hosting_tools::params(&params)?, None, None),
        Action::Prepare => {
            let mut input: SiteUpdate = hosting_tools::params(&params)?;
            hosting_tools::site_rules(&mut input)?;
            let selector = SiteSelector {
                user: input.user.clone(),
                domain: input.domain.clone(),
            };
            (selector, Some(input), None)
        }
        Action::Apply => {
            let input: ApplyRules = hosting_tools::params(&params)?;
            input.rules.validate()?;
            let selector = SiteSelector {
                user: input.user,
                domain: input.domain,
            };
            (selector, None, Some((input.previous_revision, input.rules)))
        }
    };
    selector.validate(&passwd, read_env)?;
    let prepare = match prepare {
        Some(input) => Some(hash_update(input, deadline).await?),
        None => None,
    };
    let ops = ops.clone();
    tokio::spawn(async move {
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        check_dispatch_deadline(cutoff)?;
        let user = selector.user.clone();
        let domain = selector.domain.clone();
        let key = site_key(&user, &domain);
        let (txn, rules) = {
            let fs = ops.fs.clone();
            tokio::task::spawn_blocking(move || {
                let current = read(&fs, &selector.user, &selector.domain)?;
                if let Some(input) = prepare {
                    return Ok((None, intended_rules(&current, input)?));
                }
                if let Some((previous, rules)) = apply {
                    let txn = prepare_transaction(&fs, selector, &current, previous, &rules, deadline)?;
                    return Ok((txn, rules));
                }
                ready_account(&fs, &selector.user)?;
                Ok::<_, ResponseError>((None, current))
            })
            .await
            .map_err(|_| fs_error(io::Error::other("site tools worker failed")))??
        };
        if let Some(txn) = txn {
            txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                .await
                .map_err(config_error)?;
        }
        if !matches!(action, Action::Prepare) {
            if let Err(error) = publish_credentials(&ops.fs, &key, &rules) {
                ops.recovery.record_issue(&format!("site tools: {domain}"), error.message.clone()).await;
                return Err(error);
            }
            ops.recovery.clear_issue(&format!("site tools: {domain}")).await;
            if rules.revision != 0 && let Err(error) = retire_credentials(&ops.fs, &key, &rules) {
                tracing::warn!(%domain, error = %error.message, "cannot retire old directory credentials");
            }
        }
        Ok(json!(rules))
    })
    .await
    .map_err(|_| fs_error(io::Error::other("site tools transaction failed")))?
}

async fn hash_update(
    input: SiteUpdate,
    deadline: Instant,
) -> Result<HashedSiteUpdate, ResponseError> {
    if !input
        .protection
        .iter()
        .any(|entry| entry.password.is_some())
    {
        return hash_passwords(input, deadline);
    }
    // Bound concurrent SHA-512 crypt work without holding the configuration lock.
    let lock = timeout_at(deadline, PASSWORD_HASH_LOCK.lock())
        .await
        .map_err(|_| timed_out())?;
    tokio::task::spawn_blocking(move || {
        let _lock = lock;
        hash_passwords(input, deadline)
    })
    .await
    .map_err(|_| fs_error(io::Error::other("directory password hashing worker failed")))?
}

fn hash_passwords(input: SiteUpdate, deadline: Instant) -> Result<HashedSiteUpdate, ResponseError> {
    let mut protection = Vec::with_capacity(input.protection.len());
    for entry in input.protection {
        let password = entry.password.map(Zeroizing::new);
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let hash = password
            .map(|password| {
                sha_crypt::sha512_simple(&password, &sha_crypt::Sha512Params::default())
                    .map_err(|_| fs_error(io::Error::other("cannot hash the directory password")))
            })
            .transpose()?;
        protection.push(ProtectionChange {
            path: entry.path,
            username: entry.username,
            hash,
        });
    }
    Ok(HashedSiteUpdate {
        revision: input.revision,
        redirects: input.redirects,
        errors: input.errors,
        protection,
    })
}

#[cfg(test)]
pub(super) fn prepare(
    fs: &FsRoot,
    selector: SiteSelector,
    input: Option<SiteUpdate>,
    deadline: Instant,
) -> Result<(Option<ConfigTxn>, Value), ResponseError> {
    let current = read(fs, &selector.user, &selector.domain)?;
    let Some(input) = input else {
        return Ok((None, view(&current)));
    };
    let rules = intended_rules(&current, hash_passwords(input, deadline)?)?;
    let txn = prepare_transaction(fs, selector, &current, current.revision, &rules, deadline)?;
    Ok((txn, view(&rules)))
}

fn intended_rules(current: &Rules, input: HashedSiteUpdate) -> Result<Rules, ResponseError> {
    if input.revision != current.revision {
        return Err(conflict("site tools have changed; reload them and retry"));
    }
    let mut protection = Vec::with_capacity(input.protection.len());
    for entry in input.protection {
        let hash = match entry.hash {
            Some(hash) => hash,
            None => current
                .protection
                .iter()
                .find(|saved| saved.path == entry.path && saved.username == entry.username)
                .map(|saved| saved.hash.clone())
                .ok_or_else(|| {
                    ResponseError::new(
                        ErrorCode::Validation,
                        "a password is required for a new directory or username",
                    )
                })?,
        };
        protection.push(Protection {
            path: entry.path,
            username: entry.username,
            hash,
        });
    }
    let credentials_changed = protection != current.protection
        || (!protection.is_empty() && current.credential_generation.is_none());
    let credential_generation = if protection.is_empty() {
        None
    } else if credentials_changed {
        let mut random = [0; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| fs_error(io::Error::other("cannot allocate a credential generation")))?;
        Some(HEXLOWER.encode(&random))
    } else {
        current.credential_generation.clone()
    };
    if input.redirects == current.redirects
        && input.errors == current.errors
        && !credentials_changed
    {
        return Ok(current.clone());
    }
    Ok(Rules {
        revision: current
            .revision
            .checked_add(1)
            .ok_or_else(|| conflict("site rules revision is exhausted"))?,
        redirects: input.redirects,
        errors: input.errors,
        protection,
        denied: current.denied.clone(),
        import_hold: current.import_hold,
        credential_generation,
    })
}

fn prepare_transaction(
    fs: &FsRoot,
    selector: SiteSelector,
    current: &Rules,
    previous: u64,
    new: &Rules,
    deadline: Instant,
) -> Result<Option<ConfigTxn>, ResponseError> {
    let SiteSelector { user, domain } = selector;
    let (_, suspended) = ready_account(fs, &user)?;
    let vhosts = hosted_vhosts(fs, deadline, Some(&user))?;
    let (site, _) = managed_vhost(&vhosts, &user, &domain)?;
    if suspended || site.path != templates::vhost_path(&domain) {
        return Err(conflict(
            "site tools can only be changed for an active site",
        ));
    }
    if previous != current.revision {
        return Err(conflict("site tools have changed; reload them and retry"));
    }
    if new == current {
        return Ok(None);
    }
    if previous.checked_add(1) != Some(new.revision)
        || new.denied != current.denied
        || (!new.protection.is_empty() && new.credential_generation.is_none())
        || (new.protection != current.protection
            && !new.protection.is_empty()
            && new.credential_generation == current.credential_generation)
    {
        return Err(conflict(
            "invalid site tools revision or credential generation",
        ));
    }
    let mut txn = ConfigTxn::new(fs.clone());
    let mut paths = vec![site.path.clone()];
    paths.extend(stage_rules(fs, &mut txn, &user, &domain, new, false)?);
    let waf = super::waf::read_policy(fs, &user, &domain)?;
    let mut rendered = templates::render_vhost_with_saved_rules(
        fs,
        &user,
        &domain,
        site.attachments(),
        false,
        templates::VhostRules {
            tools: Some(new),
            waf: waf.as_ref(),
            ..Default::default()
        },
    )?;
    crate::traffic::preserve_logging(
        fs,
        &mut rendered.contents,
        &domain,
        site.traffic_id.as_deref(),
    )?;
    append_create_marker(&mut rendered.contents, site.create_request.as_deref());
    txn.stage(&site.path, rendered.contents, 0o644, agent_owner())
        .map_err(fs_error)?;
    txn.require_active_services();
    test_nginx(&mut txn);
    txn.site_tools_update();
    txn.reload_for(nginx_command("reload"), paths)
        .map_err(fs_error)?;
    Ok(Some(txn))
}

pub(crate) fn stage_rules(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    domain: &str,
    rules: &Rules,
    committed: bool,
) -> Result<Vec<PathBuf>, ResponseError> {
    let key = site_key(user, domain);
    let directory = account_state(user);
    let state = directory.join(&key);
    let mut paths = vec![state.clone()];
    fs.durable_private_directory(&directory).map_err(fs_error)?;
    txn.stage(
        &state,
        serde_json::to_vec(rules).map_err(|error| fs_error(error.into()))?,
        0o600,
        agent_owner(),
    )
    .map_err(fs_error)?;
    if !rules.protection.is_empty() {
        fs.ensure_public_directory(Path::new(CREDENTIALS))
            .map_err(fs_error)?;
    }
    for rule in &rules.protection {
        let path = credential_path(&key, &rule.path, rules.credential_generation.as_deref());
        if credential_ready(fs, &path, rule)? {
            continue;
        }
        if !committed && fs.path_exists(&path).map_err(fs_error)? {
            return Err(conflict("directory credential generation already exists"));
        }
        // Workers cannot read candidate credentials until the transaction commits.
        let (mode, owner) = if committed {
            (0o640, credential_owner(fs)?)
        } else {
            (0o600, agent_owner())
        };
        txn.stage(&path, entry(rule), mode, owner)
            .map_err(fs_error)?;
        paths.push(path);
    }
    Ok(paths)
}

fn credential_owner(fs: &FsRoot) -> Result<Owner, ResponseError> {
    Ok(Owner {
        uid: agent_owner().uid,
        gid: crate::account::web_group(fs)?,
    })
}

fn entry(rule: &Protection) -> String {
    format!("{}:{}\n", rule.username, rule.hash)
}

fn credential_ready(fs: &FsRoot, path: &Path, rule: &Protection) -> Result<bool, ResponseError> {
    use std::io::Read;
    let mut file = match fs.open_trusted_file(path, 0o037) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(fs_error(error)),
    };
    let metadata = file.metadata().map_err(fs_error)?;
    if metadata.mode() & 0o777 != 0o640 || metadata.gid() != credential_owner(fs)?.gid {
        return Ok(false);
    }
    let mut contents = String::new();
    file.read_to_string(&mut contents).map_err(fs_error)?;
    Ok(contents == entry(rule))
}

fn credentials_ready(fs: &FsRoot, key: &str, rules: &Rules) -> Result<bool, ResponseError> {
    for rule in &rules.protection {
        if !credential_ready(
            fs,
            &credential_path(key, &rule.path, rules.credential_generation.as_deref()),
            rule,
        )? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn publish_credentials(fs: &FsRoot, key: &str, rules: &Rules) -> Result<(), ResponseError> {
    rules.validate()?;
    if !rules.protection.is_empty() {
        fs.ensure_public_directory(Path::new(CREDENTIALS))
            .map_err(fs_error)?;
    }
    for rule in &rules.protection {
        let path = credential_path(key, &rule.path, rules.credential_generation.as_deref());
        if !credential_ready(fs, &path, rule)? {
            fs.write_atomic(&path, entry(rule).as_bytes(), 0o640, credential_owner(fs)?)
                .map_err(fs_error)?;
        }
    }
    Ok(())
}

pub(crate) fn recover_credentials(fs: &FsRoot) -> Result<(), ResponseError> {
    let accounts = match fs.protected_names(Path::new(STATE)) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(fs_error(error)),
    };
    for account in accounts.iter().filter_map(|name| name.to_str()) {
        if lpanel_proto::validate::account_name(account).is_err() {
            continue;
        }
        let directory = account_state(account);
        for name in fs.protected_names(&directory).map_err(fs_error)? {
            if let Some(key) = name.to_str().filter(|key| hex(key, 64))
                && let Some(rules) = state_at(fs, &directory.join(&name))?
            {
                publish_credentials(fs, key, &rules)?;
                retire_credentials(fs, key, &rules)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn stage_site_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    domain: &str,
    dependencies: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    stage_removal(fs, txn, user, &site_key(user, domain), dependencies)
}

pub(crate) fn stage_account_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    dependencies: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    let names = match fs.protected_names(&account_state(user)) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(fs_error(error)),
    };
    for key in names.iter().filter_map(|name| name.to_str()) {
        if hex(key, 64) {
            stage_removal(fs, txn, user, key, dependencies)?;
        }
    }
    Ok(())
}

fn stage_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    key: &str,
    dependencies: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    let path = account_state(user).join(key);
    if state_at(fs, &path)?.is_some() {
        txn.stage_removal(&path).map_err(fs_error)?;
        for path in credential_files(fs, key)? {
            txn.stage_removal(&path).map_err(fs_error)?;
            dependencies.push(path);
        }
    }
    Ok(())
}

fn credential_files(fs: &FsRoot, key: &str) -> Result<Vec<PathBuf>, ResponseError> {
    let directory = Path::new(CREDENTIALS);
    let names = match fs.protected_names(directory) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(fs_error(error)),
    };
    let prefix = format!("{key}-");
    Ok(names
        .into_iter()
        .filter_map(|name| {
            let suffix = name.to_str()?.strip_prefix(&prefix)?;
            if hex(suffix, 64)
                || suffix
                    .split_once('-')
                    .is_some_and(|(path, generation)| hex(path, 64) && hex(generation, 32))
            {
                Some(directory.join(name))
            } else {
                None
            }
        })
        .collect())
}

fn retire_credentials(fs: &FsRoot, key: &str, rules: &Rules) -> Result<(), ResponseError> {
    let current: HashSet<_> = rules
        .protection
        .iter()
        .map(|rule| credential_path(key, &rule.path, rules.credential_generation.as_deref()))
        .collect();
    for path in credential_files(fs, key)? {
        if !current.contains(&path) {
            fs.remove_file(&path).map_err(fs_error)?;
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub(crate) struct NginxRules {
    key: String,
    redirects: Vec<NginxRedirect>,
    errors: Vec<ErrorPage>,
    error_files: Vec<String>,
    protection: Vec<NginxProtection>,
    denied: Vec<String>,
}

#[derive(Serialize)]
struct NginxRedirect {
    pattern: String,
    status: u16,
    target: String,
}

#[derive(Serialize)]
struct NginxProtection {
    pattern: String,
    file: PathBuf,
}

pub(crate) fn nginx_rules(user: &str, domain: &str, rules: &Rules) -> Option<NginxRules> {
    if !rules.has_rules() {
        return None;
    }
    let key = site_key(user, domain);
    let mut redirects: Vec<_> = rules.redirects.iter().collect();
    redirects.sort_by_key(|rule| {
        (
            rule.mode == RedirectMode::Prefix,
            std::cmp::Reverse(rule.path.len()),
        )
    });
    let mut protection: Vec<_> = rules.protection.iter().collect();
    protection.sort_by_key(|rule| std::cmp::Reverse(rule.path.len()));
    let errors: Vec<_> = rules
        .errors
        .iter()
        .filter(|page| hosting_tools::static_error_page(&page.path))
        .cloned()
        .collect();
    let mut error_files: Vec<_> = errors.iter().map(|page| page.path.clone()).collect();
    error_files.sort_unstable();
    error_files.dedup();
    Some(NginxRules {
        redirects: redirects
            .into_iter()
            .map(|rule| NginxRedirect {
                pattern: path_pattern(&rule.path, rule.mode),
                status: rule.status,
                target: rule.target.clone(),
            })
            .collect(),
        protection: protection
            .into_iter()
            .map(|rule| NginxProtection {
                pattern: path_pattern(&rule.path, RedirectMode::Prefix),
                file: credential_path(&key, &rule.path, rules.credential_generation.as_deref()),
            })
            .collect(),
        denied: if rules.import_hold {
            vec![path_pattern("/", RedirectMode::Prefix)]
        } else {
            rules
                .denied
                .iter()
                .map(|path| path_pattern(path, RedirectMode::Prefix))
                .collect()
        },
        key: key[..24].to_owned(),
        errors,
        error_files,
    })
}

fn path_pattern(path: &str, mode: RedirectMode) -> String {
    let mut pattern = String::from("~^");
    // Site paths only permit literal URL characters. Dot is the only regex metacharacter.
    pattern.push_str(&path.replace('.', "[.]"));
    match mode {
        RedirectMode::Exact => pattern.push_str(r"\z"),
        RedirectMode::Prefix if path != "/" => pattern.push_str(r"(?:/|\z)"),
        RedirectMode::Prefix => (),
    }
    pattern
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpanel_proto::validate::hosting_tools::ProtectionInput;

    #[test]
    fn existing_bcrypt_hash_is_kept_until_the_password_is_set() {
        let legacy_hash = format!("$2y$10${}", "A".repeat(53));
        let current = Rules {
            revision: 1,
            credential_generation: Some("1".repeat(32)),
            protection: vec![Protection {
                path: "/private".into(),
                username: "reader".into(),
                hash: legacy_hash.clone(),
            }],
            ..Rules::default()
        };
        current.validate().unwrap();

        let set = |password| {
            let input = SiteUpdate {
                user: "alice".into(),
                domain: "example.com".into(),
                revision: 1,
                redirects: vec![],
                errors: vec![],
                protection: vec![ProtectionInput {
                    path: "/private".into(),
                    username: "reader".into(),
                    password,
                }],
            };
            let hashed =
                hash_passwords(input, Instant::now() + std::time::Duration::from_secs(5)).unwrap();
            intended_rules(&current, hashed).unwrap()
        };
        assert_eq!(set(None).protection[0].hash, legacy_hash);
        let rotated = set(Some("new test password".into()));
        assert_ne!(rotated.credential_generation, current.credential_generation);
        assert!(sha_crypt::sha512_check("new test password", &rotated.protection[0].hash).is_ok());
        rotated.validate().unwrap();
    }
}
