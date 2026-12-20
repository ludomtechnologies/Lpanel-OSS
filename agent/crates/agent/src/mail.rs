use std::{
    collections::{BTreeMap, BTreeSet},
    env, io,
    io::Read,
    path::Path,
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, MailDomain},
};
use nix::unistd::{getegid, geteuid};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::{Instant, sleep, timeout_at};
use zeroize::Zeroizing;

use crate::{
    account::{self, config_error},
    command::{Command, CommandRunner},
    config_txn::{ConfigError, ConfigGuard, ConfigTxn},
    fs_root::{FsRoot, Owner},
    operations::{Operations, timed_out},
    site,
};

pub(crate) mod cpanel;
pub(crate) mod queue;
pub(crate) mod relay;
mod render;
pub(crate) mod spam;
mod storage;
pub(crate) mod tracking;
pub(crate) use spam::{
    SMTP_POLICY_JOURNAL, SPAM_ACCOUNTS, SPAM_INSTALL_JOURNAL, SPAM_POLICY, SPAM_RESET_RECEIPT,
    configure_spam, recover_spam_install, reload_spam_accounts, spam_status,
};
#[cfg(test)]
mod tests;

pub(crate) use render::{
    DOVECOT, LEGACY_PASSWD, LIST_SERVICE, PASSWD, POSTFIX, POSTFIX_MAPS, POSTFIX_MASTER,
    ROUTE_BASES, SIEVE_CURRENT, SIEVE_DIR, TRANSPORTS, USERDB, active_routes, admission_generation,
    admission_master, admission_service, is_route_generation, prepared_postfix_config,
    valid_routes,
};
use render::{DovecotVersion, HOME};

pub(crate) use tracking::TRACKING_STATE;

pub(crate) const STATE: &str = "/var/lib/lpanel-agent/mail.json";
pub(crate) const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const DOVEADM: &str = "/usr/bin/doveadm";
pub(crate) const SYSTEMCTL: &str = "/usr/bin/systemctl";
const VMAIL: &str = "lpanel-vmail";
pub(crate) const SERVICE_TIMEOUT: Duration = Duration::from_secs(20);
const DROP_HEADERS: &str = "message_drop_headers = bcc, content-length, resent-bcc, return-path, x-lpanel-spam-score, x-lpanel-authenticated-sender";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublishedDomain {
    settings: MailDomain,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    revoked: Vec<String>,
    retired: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    credentials_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project: Option<u32>,
}

type Domains = BTreeMap<String, PublishedDomain>;

fn read_file(fs: &FsRoot, path: impl AsRef<Path>, limit: u64) -> io::Result<String> {
    let mut body = String::new();
    fs.open_trusted_file(path.as_ref(), 0o022)?
        .take(limit + 1)
        .read_to_string(&mut body)?;
    if body.len() as u64 > limit {
        return Err(io::Error::other(
            "mail configuration exceeds its size limit",
        ));
    }
    Ok(body)
}

fn read_state(fs: &FsRoot) -> Result<Domains, ResponseError> {
    match read_file(fs, STATE, MAX_STATE_BYTES) {
        Ok(body) => serde_json::from_str(&body).map_err(|_| internal("invalid managed mail state")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Domains::new()),
        Err(error) => Err(file_error(error)),
    }
}

fn file_error(_: io::Error) -> ResponseError {
    internal("could not read or stage managed mail configuration")
}

fn internal(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Internal, message)
}

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

pub(crate) fn require_empty(
    fs: &FsRoot,
    user: &str,
    domain: Option<&str>,
) -> Result<(), ResponseError> {
    if cpanel::pending(fs, user, domain)? {
        return Err(conflict("finish recovering the cPanel mail import first"));
    }
    if read_state(fs)?.values().any(|entry| {
        entry.settings.user == user
            && domain.is_none_or(|domain| entry.settings.domain == domain)
            && (!entry.settings.is_empty()
                || entry.credentials_pending
                || !entry.retired.is_empty())
    }) {
        return Err(conflict("clear the site's mail settings first"));
    }
    Ok(())
}

pub(crate) fn hosting_enabled() -> bool {
    env::var("LPANEL_MAIL_HOSTING").is_ok_and(|value| {
        matches!(
            value.to_ascii_lowercase().as_str(),
            "1" | "on" | "t" | "true" | "y" | "yes"
        )
    })
}

pub(crate) fn storage_health(fs: &FsRoot) -> Value {
    match storage::check(fs) {
        Ok(()) => json!({"enforced": true}),
        Err(error) => json!({"enforced": false, "message": error.message}),
    }
}

pub(crate) fn admission_configuration(fs: &FsRoot) -> io::Result<Option<String>> {
    match read_file(fs, POSTFIX, MAX_STATE_BYTES) {
        Ok(config) => active_routes(&config)
            .map(|routes| {
                routes
                    .as_deref()
                    .and_then(admission_generation)
                    .map(str::to_owned)
            })
            .ok_or_else(|| io::Error::other("invalid managed Postfix routing configuration")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) async fn apply(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    replay_only: bool,
) -> Result<Value, ResponseError> {
    apply_with_source(ops, params, deadline, replay_only, None).await
}

pub(crate) async fn apply_cpanel(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let mut params = params.clone();
    let Some(Value::Object(source)) = params.remove("cpanel") else {
        return Err(ResponseError::new(
            ErrorCode::Validation,
            "missing cPanel mail source",
        ));
    };
    let input = validate::cpanel::service(&source, &ops.fs.system_path("/etc/passwd"))?;
    if params.get("user").and_then(Value::as_str) != Some(&input.user)
        || params.get("domain").and_then(Value::as_str) != Some(&input.domain)
    {
        return Err(conflict(
            "cPanel mail source does not match the destination account",
        ));
    }
    apply_with_source(ops, &params, deadline, false, Some(input)).await
}

async fn apply_with_source(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    replay_only: bool,
    source: Option<validate::cpanel::Service>,
) -> Result<Value, ResponseError> {
    let input = validate::mail_apply_params(params, &ops.fs.system_path("/etc/passwd"), |key| {
        env::var(key)
    })?;
    if !replay_only && !input.is_empty() && !hosting_enabled() {
        return Err(conflict("mail hosting is disabled on this server"));
    }
    let host = env::var("LPANEL_MAIL_HOST")
        .ok()
        .and_then(|host| validate::normalize_domain(&host).ok());
    let ops = ops.clone();
    tokio::spawn(async move {
        let _lock = ops.lock_account_database(&input.user, deadline).await?;
        cpanel::recover(&ops, &input.user, deadline).await?;
        if let Some(source) = source {
            return cpanel::apply(&ops, input, host.as_deref(), source, deadline).await;
        }
        publish_with_import(
            &ops,
            input,
            host.as_deref(),
            deadline,
            replay_only,
            storage::prepare,
            None,
        )
        .await
    })
    .await
    .map_err(|_| internal("mail configuration worker failed"))?
}

#[cfg(test)]
async fn publish(
    ops: &Operations,
    input: MailDomain,
    host: Option<&str>,
    deadline: Instant,
    replay_only: bool,
    prepare_storage: impl FnOnce(&FsRoot, &mut Domains, Option<&str>) -> Result<(), ResponseError>,
) -> Result<Value, ResponseError> {
    publish_with_import(
        ops,
        input,
        host,
        deadline,
        replay_only,
        prepare_storage,
        None,
    )
    .await
}

async fn publish_with_import(
    ops: &Operations,
    mut input: MailDomain,
    host: Option<&str>,
    deadline: Instant,
    replay_only: bool,
    prepare_storage: impl FnOnce(&FsRoot, &mut Domains, Option<&str>) -> Result<(), ResponseError>,
    import: Option<cpanel::Import>,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    let guard = Box::pin(ConfigGuard::acquire(
        fs,
        ops.runner.as_ref(),
        deadline,
        &ops.recovery,
    ))
    .await
    .map_err(config_error)?;
    input
        .mailboxes
        .sort_by(|left, right| left.local.cmp(&right.local));
    input
        .forwarders
        .sort_by(|left, right| left.local.cmp(&right.local));
    input
        .lists
        .sort_by(|left, right| left.local.cmp(&right.local));
    let mut domains = read_state(fs)?;
    let domain = input.domain.clone();
    let revision = input.revision;
    let ownership_generation = input.ownership_generation.take();
    let previous_generation = tracking::published_generation(fs, &domain)?;
    if let Some(stage) = import.as_ref().and_then(|import| import.stage.as_ref())
        && !stage.destination_matches(domains.get(&domain), previous_generation)
    {
        return Err(conflict(
            "the destination mail revision changed during import",
        ));
    }
    let generation_matches = previous_generation.is_none_or(|id| Some(id) == ownership_generation);
    let same_owner = generation_matches
        && domains.get(&domain).is_some_and(|current| {
            current.settings.site_id == input.site_id && current.settings.user == input.user
        });
    if replay_only
        && !(same_owner
            && domains.get(&domain).is_some_and(|current| {
                !current.credentials_pending && same_revision(&current.settings, &input)
            }))
    {
        return Err(ResponseError::new(
            ErrorCode::NotFound,
            "mail revision was not committed",
        ));
    }
    site::require_site_owner(fs, &input.user, &input.domain, deadline)?;
    if let Some(current) = domains.get(&domain) {
        let obsolete = match previous_generation {
            Some(previous) => ownership_generation.is_none_or(|next| next < previous),
            None => input.site_id < current.settings.site_id,
        };
        let conflicts = if same_owner {
            revision < current.settings.revision
        } else {
            !current.settings.is_empty() || (previous_generation.is_some() && generation_matches)
        };
        if obsolete || conflicts {
            return Err(conflict("obsolete mail configuration"));
        }
        if same_owner && revision == current.settings.revision {
            if !same_revision(&current.settings, &input) {
                return Err(conflict("mail configuration revision was reused"));
            }
            if !current.credentials_pending {
                finish_cleanup(ops, &mut domains, deadline).await?;
                return Ok(json!({"revision": revision}));
            }
        }
    }
    if let Some(current) = domains.get_mut(&domain)
        && same_owner
        && previous_generation == ownership_generation
        && input.mail_quota_mb == current.settings.mail_quota_mb
        && content_digest(&input)?.as_ref() == content_digest(&current.settings)?.as_ref()
        && !current.credentials_pending
    {
        current.settings.revision = revision;
        finish_cleanup(ops, &mut domains, deadline).await?;
        write_state(fs, &domains)?;
        return Ok(json!({"revision": revision}));
    }
    if input.is_empty() && !domains.contains_key(&domain) {
        return Ok(json!({"revision": revision}));
    }
    if domains
        .values()
        .any(|entry| entry.credentials_pending && entry.settings != input)
    {
        return Err(conflict(
            "finish the interrupted mail revision before applying another change",
        ));
    }
    finish_cleanup(ops, &mut domains, deadline).await?;
    let host = host.ok_or_else(|| conflict("the mail server hostname is not configured"))?;
    let current = domains.get(&domain);
    if import.is_some()
        && current.is_some_and(|entry| {
            !entry.settings.is_empty() && !same_revision(&entry.settings, &input)
        })
    {
        return Err(conflict("the destination already has mail settings"));
    }
    let adds_storage =
        input.mailboxes.iter().any(|mailbox| {
            current.is_none_or(|entry| {
                entry.settings.mailboxes.iter().all(|previous| {
                    mailbox.id != previous.id || mailbox.quota_mb > previous.quota_mb
                })
            })
        });
    let retired = retired_mailboxes(current, &input);
    let project = current
        .filter(|_| same_owner)
        .and_then(|entry| entry.project);
    let all_mailbox_ids = domains
        .values()
        .filter(|entry| entry.settings.domain != domain)
        .flat_map(|entry| entry.settings.mailboxes.iter().map(|mailbox| &mailbox.id))
        .collect::<BTreeSet<_>>();
    if input
        .mailboxes
        .iter()
        .any(|mailbox| all_mailbox_ids.contains(&mailbox.id))
    {
        return Err(conflict("mailbox ID is already in use"));
    }
    if let Some(current) = current
        && input.mailboxes.iter().any(|mailbox| {
            current
                .settings
                .mailboxes
                .iter()
                .any(|old| (old.id == mailbox.id) != (old.local == mailbox.local))
        })
    {
        return Err(conflict("mailbox identity does not match its address"));
    }
    update_account_limit(&mut domains, &input);
    let edited_account = input.user.clone();
    let has_mailboxes = !input.mailboxes.is_empty();
    domains.insert(
        domain.clone(),
        PublishedDomain {
            settings: input,
            revoked: Vec::new(),
            retired,
            credentials_pending: false,
            project,
        },
    );
    check_deadline(deadline)?;
    let staging = if let Some(import) = import.filter(|_| has_mailboxes) {
        let stage = import
            .stage
            .ok_or_else(|| conflict("cPanel Maildir staging is missing"))?;
        let entry = domains
            .get_mut(&domain)
            .ok_or_else(|| internal("mail import domain is missing"))?;
        let (project, _) = account::mail_allocation(fs, &edited_account)?;
        if project != stage.project || entry.project.is_some_and(|id| id != project) {
            return Err(conflict("mail storage project changed during import"));
        }
        entry.project = Some(project);
        Some(stage)
    } else {
        prepare_storage(
            fs,
            &mut domains,
            adds_storage.then_some(edited_account.as_str()),
        )?;
        None
    };
    let version = dovecot_version(ops, deadline).await?;
    let schemes = run_checked(ops, DOVEADM, ["pw", "-l"], deadline).await?;
    if !schemes
        .split(|byte| byte.is_ascii_whitespace())
        .any(|scheme| scheme == b"ARGON2ID")
    {
        return Err(conflict("mail hosting requires Dovecot ARGON2ID support"));
    }
    run_checked(
        ops,
        SYSTEMCTL,
        ["is-active", "--quiet", "dovecot.service"],
        deadline,
    )
    .await?;
    let postfix = postfix_unit(ops, deadline).await?;
    let tracking = tracking::prepare(fs, &domain, ownership_generation, has_mailboxes)?;
    let (txn, sieve) = prepare(fs, &domains, version, host, tracking)?;
    if let Some(stage) = staging {
        stage.publish(deadline).await?;
    }
    Box::pin(txn.apply_mail_locked(
        &guard,
        sieve,
        ops.runner.as_ref(),
        postfix,
        deadline,
        &ops.recovery,
    ))
    .await
    .map_err(|error| {
        // Validators can print configuration values. Keep details in the
        // agent journal and return only a generic message across the API.
        tracing::warn!(%error, "mail configuration transaction failed");
        if matches!(error, ConfigError::MailStartupGuardMissing(_)) {
            return conflict("configure the required mail recovery pre-start hooks first");
        }
        ResponseError::new(
            config_error(error).code,
            "mail configuration could not be applied",
        )
    })?;
    finish_cleanup(ops, &mut domains, deadline).await?;
    Ok(json!({"revision": revision}))
}

fn update_account_limit(domains: &mut Domains, input: &MailDomain) {
    if let Some(limit) = input.mail_quota_mb {
        for entry in domains
            .values_mut()
            .filter(|entry| entry.settings.user == input.user)
        {
            entry.settings.mail_quota_mb = Some(limit);
        }
    }
}

fn same_revision(previous: &MailDomain, next: &MailDomain) -> bool {
    let mut previous = previous.clone();
    previous.mail_quota_mb = next.mail_quota_mb;
    previous
        .mailboxes
        .sort_by(|left, right| left.local.cmp(&right.local));
    previous
        .forwarders
        .sort_by(|left, right| left.local.cmp(&right.local));
    previous
        .lists
        .sort_by(|left, right| left.local.cmp(&right.local));
    previous == *next
}

fn content_digest(settings: &MailDomain) -> Result<ring::digest::Digest, ResponseError> {
    let mut mailboxes: Vec<_> = settings.mailboxes.iter().collect();
    mailboxes.sort_by_key(|mailbox| &mailbox.local);
    let mut forwarders: Vec<_> = settings.forwarders.iter().collect();
    forwarders.sort_by_key(|forwarder| &forwarder.local);
    let mut lists: Vec<_> = settings.lists.iter().collect();
    lists.sort_by_key(|list| &list.local);
    let bytes = Zeroizing::new(
        serde_json::to_vec(&(
            mailboxes,
            forwarders,
            &settings.catch_all,
            lists,
            &settings.split_delivery,
        ))
        .map_err(|_| internal("could not encode mail settings"))?,
    );
    Ok(ring::digest::digest(&ring::digest::SHA256, &bytes))
}

fn retired_mailboxes(current: Option<&PublishedDomain>, input: &MailDomain) -> Vec<String> {
    let Some(current) = current else {
        return Vec::new();
    };
    let mut retired = current.retired.clone();
    retired.extend(
        current
            .settings
            .mailboxes
            .iter()
            .filter(|old| !input.mailboxes.iter().any(|mailbox| mailbox.id == old.id))
            .map(|old| old.id.clone()),
    );
    retired
}

fn sieve_scripts(domain: Option<&MailDomain>) -> Result<BTreeMap<String, String>, ResponseError> {
    let mut scripts = BTreeMap::new();
    if let Some(domain) = domain {
        for mailbox in &domain.mailboxes {
            if let Some(script) = render::sieve(mailbox)
                .map_err(|_| internal("could not render mailbox Sieve script"))?
            {
                scripts.insert(format!("{}@{}", mailbox.local, domain.domain), script);
            }
        }
    }
    Ok(scripts)
}

async fn finish_cleanup(
    ops: &Operations,
    domains: &mut Domains,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let mut changed = false;
    for entry in domains
        .values_mut()
        .filter(|entry| !entry.credentials_pending)
    {
        if entry.retired.is_empty() {
            continue;
        }
        changed = true;
        for id in &entry.retired {
            // The mail service owns the tree. Never traverse its files as root.
            let home = render::mailbox_home(&entry.settings.user, id);
            run_checked(
                ops,
                "/usr/sbin/runuser",
                [
                    "-u",
                    VMAIL,
                    "--",
                    "/usr/bin/rm",
                    "-rf",
                    "--one-file-system",
                    "--",
                    &home,
                ],
                deadline,
            )
            .await?;
        }
        entry.revoked.clear();
        entry.retired.clear();
    }
    if !changed {
        return Ok(());
    }
    check_deadline(deadline)?;
    write_state(&ops.fs, domains)
}

fn write_state(fs: &FsRoot, domains: &Domains) -> Result<(), ResponseError> {
    let state = serde_json::to_vec(domains).map_err(|_| internal("could not encode mail state"))?;
    fs.write_atomic(STATE, &state, 0o600, root_owner())
        .map_err(file_error)
}

fn check_deadline(deadline: Instant) -> Result<(), ResponseError> {
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    Ok(())
}

async fn run_checked<const N: usize>(
    ops: &Operations,
    program: &str,
    args: [&str; N],
    deadline: Instant,
) -> Result<Vec<u8>, ResponseError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timed_out());
    }
    let command = Command::new(program, remaining)
        .args(args)
        .clear_environment();
    let output = timeout_at(deadline, ops.runner.run(&command))
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| ResponseError::new(ErrorCode::CommandFailed, "could not run mail command"))?;
    if !output.status.success() {
        tracing::warn!(%program, status = %output.status, "mail command failed");
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "mail service command failed",
        ));
    }
    Ok(output.stdout)
}

async fn dovecot_version(
    ops: &Operations,
    deadline: Instant,
) -> Result<DovecotVersion, ResponseError> {
    let version = run_checked(ops, "/usr/sbin/dovecot", ["--version"], deadline).await?;
    if version.starts_with(b"2.3.") {
        Ok(DovecotVersion::V23)
    } else if version.starts_with(b"2.4.") {
        Ok(DovecotVersion::V24)
    } else {
        Err(conflict("mail hosting requires Dovecot 2.3 or 2.4"))
    }
}

async fn postfix_unit(ops: &Operations, deadline: Instant) -> Result<&'static str, ResponseError> {
    // Older Debian/Ubuntu packages run the default instance in a template
    // unit. Newer packages run the primary instance in postfix.service.
    const INSTANCE: &str = "postfix@-.service";
    let result = ops
        .run(SYSTEMCTL, ["is-active", "--quiet", INSTANCE], deadline)
        .await?;
    Ok(if result.status.success() {
        INSTANCE
    } else {
        "postfix.service"
    })
}

fn local_ids(passwd: &str, name: &str) -> Result<(u32, u32), ResponseError> {
    passwd
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            if fields.next()? != name {
                return None;
            }
            let uid = fields.nth(1)?.parse::<u32>().ok()?;
            let gid = fields.next()?.parse::<u32>().ok()?;
            (uid > 0 && uid < 1000 && gid > 0).then_some((uid, gid))
        })
        .ok_or_else(|| conflict("required dedicated mail system accounts are missing"))
}

fn certificates(fs: &FsRoot, host: &str) -> Result<(String, String), ResponseError> {
    for base in ["/etc/letsencrypt/live", "/etc/lpanel/ssl/system"] {
        let cert = format!("{base}/{host}/fullchain.pem");
        let key = format!("{base}/{host}/privkey.pem");
        let rooted = fs.system_path("/");
        if rooted.join(cert.trim_start_matches('/')).is_file()
            && rooted.join(key.trim_start_matches('/')).is_file()
        {
            return Ok((cert, key));
        }
    }
    Err(conflict(
        "configure a TLS certificate for the mail server hostname first",
    ))
}

fn root_owner() -> Owner {
    Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    }
}

pub(crate) struct SieveScripts {
    pub(crate) entries: Vec<(String, String)>,
    pub(crate) location: String,
    pub(crate) owner: Owner,
}

fn prepare(
    fs: &FsRoot,
    domains: &Domains,
    version: DovecotVersion,
    host: &str,
    (tracking_sequence, tracking_state): (u64, Vec<u8>),
) -> Result<(ConfigTxn, SieveScripts), ResponseError> {
    let passwd = read_file(fs, "/etc/passwd", MAX_STATE_BYTES).map_err(file_error)?;
    let (uid, gid) = local_ids(&passwd, VMAIL)?;
    let (_, auth_group) = local_ids(&passwd, "dovecot")?;
    let (_, postfix_group) = local_ids(&passwd, "postfix")?;
    let (cert, key) = certificates(fs, host)?;
    let existing = read_file(fs, POSTFIX, MAX_STATE_BYTES).map_err(file_error)?;
    let dovecot_config = render::dovecot(version, &cert, &key, host, uid);
    let mut maps = render::maps(
        domains.values().map(|entry| &entry.settings),
        version,
        uid,
        gid,
    )
    .map_err(|_| internal("could not render mail maps"))?;
    // A texthash reader caches its contents. The generation entry lets the
    // live proxymap probe distinguish an empty new map from a stale old map.
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(&tracking_sequence.to_be_bytes());
    let mut has_lists = maps
        .transports
        .lines()
        .any(|line| line.ends_with(" lpanel-list:"));
    if !has_lists
        && existing
            .lines()
            .any(|line| line == "lpanel-list_destination_recipient_limit = 1")
    {
        // Postfix has already expanded accepted posts to private recipients.
        // Keep those queue entries deliverable after removing their last list.
        maps.transports
            .push_str(&format!("{} lpanel-list:\n", validate::LIST_DOMAIN));
        has_lists = true;
    }
    let extended_routes = !maps.transports.is_empty();
    if extended_routes {
        digest.update(host.as_bytes());
    }
    for map in [
        &maps.domains,
        &maps.mailboxes,
        &maps.aliases,
        &maps.transports,
        &maps.split_access,
    ]
    .into_iter()
    .take(if extended_routes { 5 } else { 3 })
    {
        digest.update(&map.len().to_be_bytes());
        digest.update(map.as_bytes());
    }
    let generation = data_encoding::HEXLOWER.encode(digest.finish().as_ref());
    let postfix_config = render::postfix_config(
        &existing,
        &generation,
        tracking_sequence,
        extended_routes,
        has_lists,
    )
    .ok_or_else(|| conflict("invalid managed Postfix configuration block"))?;
    let routes = ROUTE_BASES.map(|base| format!("{base}.{generation}"));
    let marker = format!("@@@@ {generation}\n");
    for map in [&mut maps.domains, &mut maps.mailboxes, &mut maps.aliases] {
        map.push_str(&marker);
    }
    let state =
        serde_json::to_vec(domains).map_err(|_| internal("could not encode managed mail state"))?;
    if state.len() as u64 > MAX_STATE_BYTES {
        return Err(conflict("server mail configuration is full"));
    }
    fs.ensure_public_directory(Path::new(SIEVE_DIR))
        .map_err(file_error)?;
    let root = root_owner();
    let postfix_maps = Owner {
        uid: root.uid,
        gid: postfix_group,
    };
    let mut txn = ConfigTxn::new(fs.clone());
    txn.stage(DOVECOT, dovecot_config.as_bytes(), 0o644, root)
        .map_err(file_error)?;
    txn.stage(
        PASSWD,
        maps.passwd.as_bytes(),
        0o640,
        Owner {
            uid: root.uid,
            gid: auth_group,
        },
    )
    .map_err(file_error)?;
    txn.stage(
        USERDB,
        maps.userdb.as_bytes(),
        0o640,
        Owner {
            uid: root.uid,
            gid: auth_group,
        },
    )
    .map_err(file_error)?;
    for (path, bytes, mode, owner) in [
        (POSTFIX, postfix_config.as_bytes(), 0o644, root),
        (&routes[0], maps.domains.as_bytes(), 0o640, postfix_maps),
        (&routes[1], maps.mailboxes.as_bytes(), 0o640, postfix_maps),
        (&routes[2], maps.aliases.as_bytes(), 0o640, postfix_maps),
        (STATE, state.as_slice(), 0o600, root),
        (TRACKING_STATE, tracking_state.as_slice(), 0o600, root),
    ] {
        txn.stage(path, bytes, mode, owner).map_err(file_error)?;
    }
    if extended_routes {
        let (_, lpanel_group) = local_ids(&passwd, "lpanel")?;
        let split: BTreeMap<_, _> = domains
            .values()
            .filter_map(|entry| {
                let settings = &entry.settings;
                if settings.domain.eq_ignore_ascii_case(validate::LIST_DOMAIN) {
                    return None;
                }
                Some((&settings.domain, settings.split_delivery.as_ref()?))
            })
            .collect();
        let admission = serde_json::to_vec(&(host, &maps.aliases, split))
            .map_err(|_| internal("could not encode SMTP admission routes"))?;
        txn.stage(
            &routes[POSTFIX_MAPS],
            admission,
            0o640,
            Owner {
                uid: root.uid,
                gid: lpanel_group,
            },
        )
        .map_err(file_error)?;
        maps.transports.push_str(&marker);
        txn.stage(&routes[3], maps.transports.as_bytes(), 0o640, postfix_maps)
            .map_err(file_error)?;
        maps.split_access
            .push_str(&format!("/^{generation}$/ DUNNO\n"));
        txn.stage(
            &routes[5],
            maps.split_access.as_bytes(),
            0o640,
            postfix_maps,
        )
        .map_err(file_error)?;
    }
    if extended_routes
        || active_routes(&existing).is_some_and(|old| old.is_some_and(|routes| routes.len() > 3))
    {
        let previous = read_file(fs, POSTFIX_MASTER, MAX_STATE_BYTES).map_err(file_error)?;
        let master = render::postfix_master(
            &previous,
            has_lists,
            extended_routes.then_some(generation.as_str()),
        )
        .ok_or_else(|| conflict("invalid managed Postfix list transport block"))?;
        if master != previous {
            txn.stage(POSTFIX_MASTER, master.as_bytes(), 0o644, root)
                .map_err(file_error)?;
        }
    }
    if let Some(rate) = spam::read_policy(fs)?.policy.account_rate {
        spam::stage_accounts(fs, &mut txn, domains, &passwd, rate)?;
    }
    let mut scripts = BTreeMap::new();
    for entry in domains.values() {
        scripts.extend(sieve_scripts(Some(&entry.settings))?);
    }
    // Releases before generation publication reconstruct Dovecot's flat
    // Sieve paths on the next edit. Maintain those files after commit so a
    // compatible rollback can still read all published mailbox settings.
    let sieve_owner = Owner { uid: root.uid, gid };
    for (address, body) in &scripts {
        let path = legacy_sieve_path(address)?;
        match read_file(fs, &path, MAX_STATE_BYTES) {
            Ok(old) if old == *body => continue,
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(file_error(error)),
        }
        if let Some(directory) = Path::new(&path).parent() {
            fs.ensure_public_directory(directory).map_err(file_error)?;
        }
        txn.stage(path, body.as_bytes(), 0o640, sieve_owner)
            .map_err(file_error)?;
    }
    for entry in read_state(fs)?.values() {
        for address in sieve_scripts(Some(&entry.settings))?.into_keys() {
            if !scripts.contains_key(&address) {
                let path = legacy_sieve_path(&address)?;
                if fs.path_exists(Path::new(&path)).map_err(file_error)? {
                    txn.stage_removal(path).map_err(file_error)?;
                }
            }
        }
    }
    Ok((
        txn,
        SieveScripts {
            entries: scripts.into_iter().collect(),
            location: render::sieve_location(version),
            owner: sieve_owner,
        },
    ))
}

fn legacy_sieve_path(address: &str) -> Result<String, ResponseError> {
    let (local, domain) = address
        .split_once('@')
        .ok_or_else(|| internal("invalid Sieve identity"))?;
    Ok(format!("{SIEVE_DIR}/{domain}/{local}.sieve"))
}

pub(crate) async fn verify_users(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let passwd = match read_file(fs, USERDB, MAX_STATE_BYTES) {
        Ok(users) => Zeroizing::new(users),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(ConfigError::DovecotUsersUnconfirmed),
    };
    let users = passwd
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split(':');
            let address = fields.next()?;
            let home = fields.nth(4)?;
            Some((address, home))
        })
        .collect::<Option<BTreeMap<_, _>>>()
        .ok_or(ConfigError::DovecotUsersUnconfirmed)?;
    let users: Vec<_> = users.into_iter().collect();
    for batch in users.chunks(100) {
        let command = Command::new(DOVEADM, SERVICE_TIMEOUT)
            .args(["user", "-f", "home"])
            .args(batch.iter().map(|(address, _)| *address))
            .clear_environment();
        let output = crate::config_txn::run_before_deadline(
            runner,
            &command,
            "Dovecot userdb probe",
            deadline,
        )
        .await?;
        let homes = std::str::from_utf8(&output.stdout)
            .map_err(|_| ConfigError::DovecotUsersUnconfirmed)?;
        if homes
            .lines()
            .filter(|line| !line.is_empty())
            .ne(batch.iter().map(|(_, home)| *home))
        {
            return Err(ConfigError::DovecotUsersUnconfirmed);
        }
    }
    Ok(())
}

pub(crate) fn read_probe_file(fs: &FsRoot, path: impl AsRef<Path>) -> Result<String, ConfigError> {
    let path = path.as_ref();
    let mut body = String::new();
    fs.open_trusted_file(path, 0o022)
        .and_then(|file| file.take(MAX_STATE_BYTES + 1).read_to_string(&mut body))
        .and_then(|_| {
            if body.len() as u64 > MAX_STATE_BYTES {
                Err(io::Error::other(
                    "mail configuration exceeds its size limit",
                ))
            } else {
                Ok(body)
            }
        })
        .map_err(|source| ConfigError::File {
            action: "read restored or staged mail configuration",
            path: path.into(),
            source,
        })
}

pub(crate) async fn verify_routes(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ConfigError> {
    // A graceful reload can leave the old proxymap reachable briefly.
    let reload_grace = deadline.min(Instant::now() + Duration::from_secs(2));
    loop {
        match probe_routes(fs, runner, deadline).await {
            Err(ConfigError::PostfixRoutesUnconfirmed | ConfigError::CommandExit { .. })
                if reload_grace.saturating_duration_since(Instant::now())
                    > Duration::from_millis(50) =>
            {
                sleep(Duration::from_millis(50)).await;
            }
            result => return result,
        }
    }
}

async fn probe_routes(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ConfigError> {
    if let Some(routes) = active_routes(&read_probe_file(fs, POSTFIX)?)
        .ok_or(ConfigError::PostfixRoutesUnconfirmed)?
    {
        for path in routes.iter().take(POSTFIX_MAPS) {
            verify_mail_map(fs, runner, Path::new(path), true, deadline).await?;
        }
        if let Some(path) = routes.get(5) {
            verify_split_access(runner, Path::new(path), true, deadline).await?;
        }
    }
    Ok(())
}

pub(crate) async fn verify_split_access(
    runner: &dyn CommandRunner,
    path: &Path,
    live: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let generation = path
        .extension()
        .and_then(|part| part.to_str())
        .ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
    let prefix = if live { "proxy:regexp:" } else { "regexp:" };
    let query = format!("{generation}\n");
    let command = Command::new("/usr/sbin/postmap", SERVICE_TIMEOUT)
        .args(["-q", "-", &format!("{prefix}{}", path.display())])
        .input(Zeroizing::new(query.into_bytes()))
        .clear_environment();
    let output = crate::config_txn::run_before_deadline(
        runner,
        &command,
        "Postfix split recipient verification map probe",
        deadline,
    )
    .await?;
    if !String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .eq([generation, "DUNNO"])
    {
        return Err(ConfigError::PostfixRoutesUnconfirmed);
    }
    Ok(())
}

pub(crate) async fn verify_mail_map(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    path: &Path,
    live: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let contents = read_probe_file(fs, path)?;
    let prefix = if live { "proxy:texthash:" } else { "texthash:" };
    let lines: Vec<_> = contents.lines().collect();
    for batch in lines.chunks(100) {
        let mut input = String::new();
        let mut expected = BTreeMap::new();
        for line in batch {
            let (key, result) = line
                .split_once(' ')
                .ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
            input.push_str(key);
            input.push('\n');
            expected.insert(key, result);
        }
        let command = Command::new("/usr/sbin/postmap", SERVICE_TIMEOUT)
            .args(["-q", "-", &format!("{prefix}{}", path.display())])
            .input(Zeroizing::new(input.into_bytes()))
            .clear_environment();
        let output = crate::config_txn::run_before_deadline(
            runner,
            &command,
            "Postfix route probe",
            deadline,
        )
        .await?;
        let actual = std::str::from_utf8(&output.stdout)
            .map_err(|_| ConfigError::PostfixRoutesUnconfirmed)?;
        for line in actual.lines() {
            let (key, result) = line
                .split_once(char::is_whitespace)
                .ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
            if expected.remove(key) != Some(result.trim_start()) {
                return Err(ConfigError::PostfixRoutesUnconfirmed);
            }
        }
        if !expected.is_empty() {
            return Err(ConfigError::PostfixRoutesUnconfirmed);
        }
    }
    Ok(())
}

pub(crate) async fn usage(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let input = validate::mail_usage_params(params, &ops.fs.system_path("/etc/passwd"), read_env)?;
    let _guard = timeout_at(deadline, ops.fs.lock_local_configuration())
        .await
        .map_err(|_| timed_out())?;
    site::require_site_owner(&ops.fs, &input.user, &input.domain, deadline)?;
    let domains = read_state(&ops.fs)?;
    if !domains.get(&input.domain).is_some_and(|entry| {
        entry.settings.site_id == input.site_id
            && entry.settings.user == input.user
            && entry
                .settings
                .mailboxes
                .iter()
                .any(|mailbox| mailbox.local == input.local)
    }) {
        return Err(ResponseError::new(
            ErrorCode::NotFound,
            "mailbox is not published",
        ));
    }
    let address = format!("{}@{}", input.local, input.domain);
    let output = run_checked(
        ops,
        DOVEADM,
        ["-f", "tab", "quota", "get", "-u", &address],
        deadline,
    )
    .await?;
    let used = parse_usage(&output).ok_or_else(|| internal("mail quota usage is unavailable"))?;
    Ok(json!({"used_kib": used}))
}

fn parse_usage(output: &[u8]) -> Option<u64> {
    let output = std::str::from_utf8(output).ok()?;
    let mut rows = output.lines().filter_map(|line| {
        let mut fields = line.split('\t');
        fields.next()?;
        (fields.next()? == "STORAGE")
            .then(|| fields.next()?.parse::<u64>().ok())
            .flatten()
    });
    let used = rows.next()?;
    rows.next().is_none().then_some(used)
}
