use std::fmt::Write;

use lpanel_proto::validate::{SpamPolicy, SpamPolicyRevision, spam_policy_params};
use ring::rand::{SecureRandom, SystemRandom};

use super::*;
use crate::{
    config_txn::run_before_deadline,
    hosted_runtime::redis_available,
    php_versions::{
        APT_CACHE, APT_GET, PACKAGE_TIMEOUT, PhpHost, apt_output, check_package_database,
        distribution, official_indexes, package_offers, package_run,
        packages::{PackageChange, PackageState, install_args, plan_install_requests},
        source_policy, valid_package_version,
    },
};

pub(crate) const SPAM_POLICY: &str = "/var/lib/lpanel-agent/spam-policy.json";
pub(crate) const SPAM_RESET_RECEIPT: &str = "/var/lib/lpanel-agent/smtp-policy-reset.json";
pub(crate) const SMTP_POLICY_JOURNAL: &str = "/var/lib/lpanel-agent/transactions/smtp-policy.json";
pub(crate) const SPAM_INSTALL_JOURNAL: &str =
    "/var/lib/lpanel-agent/transactions/rspamd-install.json";
pub(crate) const SPAM_ACCOUNTS: &str = "/etc/rspamd/lpanel-accounts.map";
pub(crate) const RSPAMD: &str = "rspamd.service";
const GATE: &str = "/etc/systemd/system/rspamd.service.d/lpanel-mail.conf";
const ENABLED: &str = "/etc/rspamd/lpanel-enabled";
pub(crate) const REDIS_SERVICE: &str = "lpanel-spam-redis.service";
const REDIS_UNIT: &str = "/etc/systemd/system/lpanel-spam-redis.service";
const REDIS_CONF: &str = "/etc/rspamd/lpanel-redis.conf";
const REDIS_SOCKET: &str = "/run/lpanel-spam-redis/redis.sock";
const RECOVERY_UNIT: &str = "lpanel-smtp-policy-recovery.service";
const RECOVERY_HOOK: &str = "/etc/lpanel/mail-recover-on-start.py";
const RECOVERY_PROGRAM: &str = include_str!("../../../../../packaging/mail-recover-on-start.py");
pub(super) const MILTER: &str = "lpanel-rspamd/milter.sock";
const PROBE_DOMAIN: &str = lpanel_proto::validate::SMTP_PROBE_DOMAIN;
const PROBE_RECIPIENT: &str = "probe@lpanel-smtp-probe.invalid";
pub(super) const PROBE_MAP_VARIABLE: &str = "$lpanel_smtp_probe_routes";
const MANAGED: &str = "# Managed by Lpanel mail spam policy\n";
const BEGIN: &str = "# BEGIN LPANEL SMTP POLICY";
const END: &str = "# END LPANEL SMTP POLICY";
const PROXY_CONFIG: &str = "/etc/rspamd/override.d/worker-proxy.inc";
const LOCAL_LUA: &str = "/etc/rspamd/rspamd.local.lua";
const NORMAL_WORKER: &str = "/etc/rspamd/override.d/worker-normal.inc";
const CONTROLLER: &str = "/etc/rspamd/override.d/worker-controller.inc";
const FUZZY: &str = "/etc/rspamd/override.d/worker-fuzzy.inc";
const ACTIONS: &str = "/etc/rspamd/override.d/actions.conf";
const GREYLIST: &str = "/etc/rspamd/override.d/greylist.conf";
const HEADER_CONFIG: &str = "/etc/rspamd/override.d/milter_headers.conf";
const REDIS_CONFIG: &str = "/etc/rspamd/override.d/redis.conf";
const RATE_CONFIG: &str = "/etc/rspamd/override.d/ratelimit.conf";
const OPTIONS: &str = "/etc/rspamd/local.d/options.inc";

pub(crate) fn smtp_policy_file(path: &str) -> bool {
    matches!(
        path,
        POSTFIX
            | SPAM_POLICY
            | SPAM_RESET_RECEIPT
            | GATE
            | ENABLED
            | REDIS_UNIT
            | REDIS_CONF
            | LOCAL_LUA
            | SPAM_ACCOUNTS
            | PROXY_CONFIG
            | NORMAL_WORKER
            | CONTROLLER
            | FUZZY
            | ACTIONS
            | GREYLIST
            | HEADER_CONFIG
            | REDIS_CONFIG
            | RATE_CONFIG
            | OPTIONS
            | super::dkim::CONFIG
    )
}

pub(crate) struct ApplyOptions<'a> {
    pub scanner: bool,
    pub redis: bool,
    pub managed: bool,
    pub reset: bool,
    pub signing: Option<(&'a str, Option<&'a str>)>,
}
const GATE_BODY: &str = concat!(
    "# Managed by Lpanel mail spam policy\n",
    "[Unit]\nConditionPathExists=/etc/rspamd/lpanel-enabled\n",
    "Requires=lpanel-smtp-policy-recovery.service\nAfter=lpanel-smtp-policy-recovery.service\n",
    "[Service]\nExecStartPre=+/usr/bin/install -d -o _rspamd -g postfix -m 0750 /var/spool/postfix/lpanel-rspamd\n",
);

pub(super) fn read_policy(fs: &FsRoot) -> Result<SpamPolicyRevision, ResponseError> {
    match read_file(fs, SPAM_POLICY, 8192) {
        Ok(body) => serde_json::from_str(&body).map_err(|_| internal("invalid SMTP policy state")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(SpamPolicyRevision::default()),
        Err(error) => Err(file_error(error)),
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ResetReceipt {
    revision: u64,
    reset_id: String,
}

fn read_reset(fs: &FsRoot) -> Result<Option<ResetReceipt>, ResponseError> {
    match read_file(fs, SPAM_RESET_RECEIPT, 128) {
        Ok(body) => serde_json::from_str(&body)
            .map(Some)
            .map_err(|_| internal("invalid SMTP reset receipt")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(file_error(error)),
    }
}

fn receipt(revision: u64, reset_id: Option<&str>) -> Value {
    if let Some(reset_id) = reset_id {
        json!({"revision": revision, "reset": true, "reset_id": reset_id})
    } else {
        json!({"revision": revision})
    }
}

pub(crate) async fn spam_status(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    validate::spam_status_params(params)?;
    let _guard = Box::pin(ConfigGuard::acquire(
        &ops.fs,
        ops.runner.as_ref(),
        deadline,
        &ops.recovery,
    ))
    .await
    .map_err(config_error)?;
    let revision = read_policy(&ops.fs)?.revision;
    if revision == 0
        && let Some(reset) = read_reset(&ops.fs)?
    {
        return Ok(receipt(reset.revision, Some(&reset.reset_id)));
    }
    Ok(receipt(revision, None))
}

pub(crate) async fn configure_spam(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let desired = spam_policy_params(params)?;
    if !hosting_enabled() {
        return Err(conflict("mail hosting is disabled on this server"));
    }
    let ops = ops.clone();
    tokio::spawn(async move { Box::pin(apply_policy(&ops, desired, deadline)).await })
        .await
        .map_err(|_| internal("SMTP policy worker failed"))?
}

async fn apply_policy(
    ops: &Operations,
    desired: SpamPolicyRevision,
    deadline: Instant,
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
    let previous = read_policy(fs)?;
    let reset_id = desired.reset_id.as_deref();
    let reset = reset_id.is_some();
    if previous.revision == 0
        && let Some(last) = read_reset(fs)?
        && last.revision == desired.revision
        && reset_id == Some(last.reset_id.as_str())
    {
        return Ok(receipt(desired.revision, reset_id));
    }
    if desired.revision <= previous.revision {
        if desired == previous {
            return Ok(receipt(desired.revision, reset_id));
        }
        return Err(conflict("obsolete SMTP policy revision"));
    }
    if desired.policy.enabled
        && read_state(fs)?
            .get(PROBE_DOMAIN)
            .is_some_and(|entry| !entry.settings.is_empty())
    {
        return Err(conflict("a hosted domain occupies the SMTP probe name"));
    }
    let redis = desired.policy.account_rate.is_some();
    if redis && !redis_available(fs) {
        return Err(conflict(
            "account SMTP rate limits require the Redis server binary",
        ));
    }
    let postfix = read_file(fs, POSTFIX, MAX_STATE_BYTES).map_err(file_error)?;
    let mut random = Zeroizing::new([0; 32]);
    SystemRandom::new()
        .fill(random.as_mut())
        .map_err(|_| internal("cannot generate SMTP policy marker"))?;
    let generation = data_encoding::HEXLOWER.encode(&random[..16]);
    let probe_key = Zeroizing::new(data_encoding::HEXLOWER.encode(&random[16..]));
    let postfix = postfix_policy(&postfix, &desired.policy, &generation)
        .ok_or_else(|| conflict("invalid managed SMTP policy block"))?;
    let status = Command::new("/usr/sbin/postfix", SERVICE_TIMEOUT).args(["status"]);
    run_before_deadline(
        ops.runner.as_ref(),
        &status,
        "verify Postfix is running",
        deadline,
    )
    .await
    .map_err(config_error)?;
    require_startup_recovery(ops, deadline).await?;

    let installed = fs
        .open_trusted_file(Path::new("/usr/bin/rspamd"), 0o022)
        .is_ok();
    if desired.policy.enabled && !installed {
        Box::pin(install_rspamd(ops, desired.revision, deadline)).await?;
    }
    let result = async {
        let mut txn = ConfigTxn::new(fs.clone());
        let managed = desired.policy.enabled
            || previous.policy.enabled
            || managed_path_exists(fs, GATE).map_err(config_error)?;
        if managed {
            stage_rspamd(
                fs,
                &mut txn,
                &desired.policy,
                redis,
                &generation,
                &probe_key,
            )?;
        }
        txn.stage(POSTFIX, postfix, 0o644, root_owner())
            .map_err(file_error)?;
        if let Some(reset_id) = reset_id {
            txn.stage_removal(SPAM_POLICY).map_err(file_error)?;
            txn.stage(
                SPAM_RESET_RECEIPT,
                serde_json::to_vec(&ResetReceipt {
                    revision: desired.revision,
                    reset_id: reset_id.to_owned(),
                })
                .map_err(|_| internal("cannot encode SMTP reset receipt"))?,
                0o600,
                root_owner(),
            )
            .map_err(file_error)?;
        } else {
            txn.stage_removal(SPAM_RESET_RECEIPT).map_err(file_error)?;
            txn.stage(
                SPAM_POLICY,
                serde_json::to_vec(&desired).map_err(|_| internal("cannot encode SMTP policy"))?,
                0o600,
                root_owner(),
            )
            .map_err(file_error)?;
        }
        Box::pin(txn.apply_smtp_policy(
            &guard,
            ops.runner.as_ref(),
            deadline,
            &ops.recovery,
            ApplyOptions {
                scanner: desired.policy.enabled,
                redis,
                managed,
                reset,
                signing: None,
            },
        ))
        .await
        .map_err(config_error)?;
        Ok(receipt(desired.revision, reset_id))
    }
    .await;
    if desired.policy.enabled && !installed {
        if result.is_ok() {
            fs.remove_file(Path::new(SPAM_INSTALL_JOURNAL))
                .map_err(file_error)?;
        } else {
            // Replay must first settle any interrupted configuration transaction.
            ops.recovery
                .request_retry("rspamd installation", "Pending package rollback.")
                .await;
        }
    }
    result
}

async fn require_startup_recovery(
    ops: &Operations,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if !read_file(&ops.fs, RECOVERY_HOOK, 8192).is_ok_and(|contents| {
        contents == RECOVERY_PROGRAM || super::legacy_recovery_hook(contents.as_bytes())
    }) {
        return Err(conflict(
            "install the current LUDOM PANEL mail recovery hook first",
        ));
    }
    let postfix = postfix_unit(ops, deadline).await?;
    verify_startup_dependency(ops.runner.as_ref(), postfix, deadline)
        .await
        .map_err(|error| {
            if matches!(error, ConfigError::MailStartupGuardMissing(_)) {
                conflict("configure SMTP policy recovery for the active Postfix unit first")
            } else {
                config_error(error)
            }
        })?;
    run_checked(ops, SYSTEMCTL, ["start", RECOVERY_UNIT], deadline).await?;
    Ok(())
}

pub(crate) async fn verify_startup_dependency(
    runner: &dyn CommandRunner,
    unit: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    for property in ["--property=Requires", "--property=After"] {
        let command = Command::new(SYSTEMCTL, SERVICE_TIMEOUT)
            .args(["show", property, "--value", "--", unit])
            .clear_environment();
        let output =
            run_before_deadline(runner, &command, "verify SMTP startup dependency", deadline)
                .await?;
        if !output
            .stdout
            .split(|byte| byte.is_ascii_whitespace())
            .any(|name| name == RECOVERY_UNIT.as_bytes())
        {
            return Err(ConfigError::MailStartupGuardMissing(unit.into()));
        }
    }
    Ok(())
}

// Read the last logical assignment, including indented continuation lines.
pub(crate) fn postfix_value(config: &str, name: &str, default: &str) -> String {
    let mut value = default.to_owned();
    let mut matching = false;
    for line in config.lines() {
        let body = line.trim();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            if matching {
                value.push(' ');
                value.push_str(body);
            }
        } else {
            matching = body.split_once('=').is_some_and(|(key, body)| {
                if key.trim_end() == name {
                    value = body.trim_start().to_owned();
                    true
                } else {
                    false
                }
            });
        }
    }
    value
}

pub(super) fn operator_milters(config: &str) -> Option<String> {
    let operator = super::render::remove_block(config, BEGIN, END)?;
    Some(postfix_value(&operator, "smtpd_milters", ""))
}

pub(super) fn operator_transport_maps(config: &str) -> String {
    let mut value = postfix_value(config, "transport_maps", "");
    for parameter in [PROBE_MAP_VARIABLE, "$lpanel_mail_delivery_routes"] {
        if let Some(rest) = value.trim_start().strip_prefix(parameter)
            && rest.starts_with(char::is_whitespace)
        {
            value = rest.trim().to_owned();
        } else if value.trim() == parameter {
            value.clear();
        }
    }
    value
}

pub(super) fn has_probe_routes(config: &str) -> bool {
    config
        .split_once(BEGIN)
        .and_then(|(_, rest)| rest.split_once(END))
        .is_some_and(|(block, _)| {
            block
                .lines()
                .any(|line| line.starts_with("lpanel_smtp_probe_routes = inline:"))
        })
}

fn hosted_probe_routes(config: &str, enabled: bool) -> String {
    let suffix = format!(" {PROBE_MAP_VARIABLE}");
    let mut hosted = false;
    let mut adjusted = String::new();
    for line in config.lines() {
        if line == super::render::MANAGED_POSTFIX {
            hosted = true;
        } else if hosted && line == "# END LPANEL MAIL HOSTING" {
            hosted = false;
        }
        if hosted
            && (line.starts_with("virtual_mailbox_domains = ")
                || line.starts_with("virtual_mailbox_maps = "))
        {
            adjusted.push_str(line.strip_suffix(&suffix).unwrap_or(line));
            if enabled {
                adjusted.push_str(&suffix);
            }
        } else if hosted
            && line.starts_with("transport_maps = ")
            && line.contains("$lpanel_mail_delivery_routes")
        {
            let probe = if enabled { PROBE_MAP_VARIABLE } else { "" };
            adjusted.push_str(&format!(
                "transport_maps = {probe} $lpanel_mail_delivery_routes {}",
                operator_transport_maps(line)
            ));
        } else {
            adjusted.push_str(line);
        }
        adjusted.push('\n');
    }
    adjusted.truncate(adjusted.trim_end().len());
    adjusted
}

pub(super) fn postfix_policy(
    existing: &str,
    policy: &SpamPolicy,
    generation: &str,
) -> Option<String> {
    let existing = super::render::restore_hosted_assignments(existing);
    let mut config = match (existing.split_once(BEGIN), existing.contains(END)) {
        (None, false) => existing.trim_end().to_owned(),
        (Some((before, rest)), true) => {
            let (owned, after) = rest.split_once(END)?;
            if owned.contains(BEGIN) || after.contains(BEGIN) || after.contains(END) {
                return None;
            }
            format!("{}\n{}", before.trim_end(), after.trim())
                .trim_end()
                .to_owned()
        }
        _ => return None,
    };
    let mail_routes = super::render::active_routes(&config)?;
    if mail_routes.is_some() {
        config = hosted_probe_routes(&config, policy.enabled);
    }
    let admission = mail_routes
        .as_deref()
        .and_then(super::render::admission_generation);
    if mail_routes.is_some() {
        let milters = super::render::smtpd_milters(&config, admission, policy.enabled)?;
        let submission_milters =
            super::render::submission_milters(&config, admission, policy.enabled)?;
        let mut hosted = false;
        let mut updated = String::new();
        for line in config.lines() {
            if line == super::render::MANAGED_POSTFIX {
                hosted = true;
            } else if line == "# END LPANEL MAIL HOSTING" {
                hosted = false;
            }
            if hosted && line.starts_with("lpanel_submission_milters = ") {
                writeln!(updated, "lpanel_submission_milters = {submission_milters}").ok()?;
            } else if hosted && line.starts_with("smtpd_milters = ") {
                if admission.is_some() {
                    writeln!(updated, "smtpd_milters = {milters}").ok()?;
                }
            } else {
                writeln!(updated, "{line}").ok()?;
            }
        }
        config = updated;
    }
    let transport = operator_transport_maps(&config);
    let domains = postfix_value(&config, "virtual_mailbox_domains", "$virtual_mailbox_maps");
    let mailboxes = postfix_value(&config, "virtual_mailbox_maps", "");
    writeln!(config, "\n\n{BEGIN}\n{DROP_HEADERS}").ok()?;
    writeln!(
        config,
        "smtpd_banner = $myhostname ESMTP $mail_name (Lpanel {generation})"
    )
    .ok()?;
    if policy.enabled {
        if admission.is_none() {
            writeln!(config, "smtpd_milters = unix:{MILTER}").ok()?;
        }
        writeln!(
            config,
            "milter_protocol = 6\nmilter_default_action = tempfail"
        )
        .ok()?;
        // Resolve locally even with no tenant domains yet. If a scanner is
        // detached, a queued probe is discarded without delivering to a mailbox.
        writeln!(config, "lpanel_smtp_probe_routes = inline:{{{PROBE_DOMAIN}=discard: {PROBE_RECIPIENT}=discard:}}").ok()?;
        if !mail_routes
            .as_ref()
            .is_some_and(|routes| routes.len() >= super::render::POSTFIX_MAPS)
        {
            writeln!(
                config,
                "transport_maps = {}",
                format!("{PROBE_MAP_VARIABLE} {transport}").trim_end()
            )
            .ok()?;
        }
        if mail_routes.is_none() {
            writeln!(
                config,
                "virtual_mailbox_domains = {PROBE_MAP_VARIABLE} {domains}"
            )
            .ok()?;
            writeln!(
                config,
                "virtual_mailbox_maps = {}",
                format!("{PROBE_MAP_VARIABLE} {mailboxes}").trim_end()
            )
            .ok()?;
        }
    } else {
        writeln!(config, "lpanel_smtp_probe_routes =").ok()?;
    }
    if policy.require_helo {
        config.push_str("smtpd_helo_required = yes\nsmtpd_helo_restrictions = permit_mynetworks, reject_invalid_helo_hostname, reject_non_fqdn_helo_hostname\n");
    }
    if policy.check_sender {
        config.push_str("smtpd_sender_restrictions = permit_mynetworks, reject_non_fqdn_sender, reject_unknown_sender_domain\n");
    }
    if policy.check_recipient || !policy.rbls.is_empty() {
        // This list runs after the existing relay restrictions. Never add an
        // unconditional permit or change the hosted virtual recipient maps.
        config.push_str("smtpd_recipient_restrictions = permit_mynetworks");
        if policy.check_recipient {
            config.push_str(", reject_non_fqdn_recipient, reject_unknown_recipient_domain");
        }
        for rbl in &policy.rbls {
            // Public RBLs can return 127.255.255.* operational errors. Treat
            // only actual listing responses on the provider's 127.0.0 range as hits.
            write!(config, ", reject_rbl_client {rbl}=127.0.0.[2..254]").ok()?;
        }
        config.push('\n');
    }
    writeln!(config, "{END}").ok()?;
    Some(super::render::suppress_hosted_duplicates(config))
}

fn stage_owned(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    path: &str,
    body: Option<&str>,
) -> Result<(), ResponseError> {
    let existing = owned_path(fs, path)?;
    if let Some(body) = body {
        fs.ensure_public_directory(
            Path::new(path)
                .parent()
                .ok_or_else(|| internal("missing config directory"))?,
        )
        .map_err(file_error)?;
        txn.stage(path, format!("{MANAGED}{body}"), 0o644, root_owner())
            .map_err(file_error)?;
    } else if existing {
        txn.stage_removal(path).map_err(file_error)?;
    }
    Ok(())
}

fn owned_path(fs: &FsRoot, path: &str) -> Result<bool, ResponseError> {
    // The ownership marker has a fixed size, including for large account maps.
    let file = match fs.open_trusted_file(Path::new(path), 0o022) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(file_error(error)),
    };
    let mut prefix = Vec::new();
    file.take(MANAGED.len() as u64)
        .read_to_end(&mut prefix)
        .map_err(file_error)?;
    if prefix != MANAGED.as_bytes() {
        return Err(conflict(
            "an operator configuration already occupies a managed rspamd path",
        ));
    }
    Ok(true)
}

fn stage_rspamd(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    policy: &SpamPolicy,
    redis: bool,
    generation: &str,
    probe_key: &str,
) -> Result<(), ResponseError> {
    let enabled = policy.enabled;
    let gate = GATE_BODY.trim_start_matches(MANAGED);
    let redis_dependency = if redis {
        "\n[Unit]\nWants=lpanel-spam-redis.service\nAfter=lpanel-spam-redis.service\n"
    } else {
        ""
    };
    stage_owned(fs, txn, GATE, Some(&format!("{gate}{redis_dependency}")))?;
    stage_owned(
        fs,
        txn,
        REDIS_UNIT,
        Some(concat!(
            "[Unit]\nConditionPathIsExecutable=/usr/bin/redis-server\n",
            "ConditionPathExists=/etc/rspamd/lpanel-redis.conf\n",
            "Requires=lpanel-smtp-policy-recovery.service\nAfter=lpanel-smtp-policy-recovery.service\n",
            "[Service]\nType=notify\nUser=_rspamd\nGroup=_rspamd\nRuntimeDirectory=lpanel-spam-redis\n",
            "RuntimeDirectoryMode=0700\nRestrictAddressFamilies=AF_UNIX\nNoNewPrivileges=yes\n",
            "ExecStart=/usr/bin/redis-server /etc/rspamd/lpanel-redis.conf --supervised systemd\n",
            "[Install]\nWantedBy=multi-user.target\n",
        )),
    )?;
    stage_owned(fs, txn, REDIS_CONF, redis.then_some(
        "port 0\nunixsocket /run/lpanel-spam-redis/redis.sock\nunixsocketperm 0600\nsave \"\"\nappendonly no\nmaxmemory 64mb\nmaxmemory-policy noeviction\n",
    ))?;
    let proxy = format!(
        "bind_socket = \"/var/spool/postfix/{MILTER} mode=0666\";\nmilter = yes;\ncount = 1;\nupstream \"local\" {{ self_scan = yes; }}\n",
    );
    let redis_config = format!("servers = \"{REDIS_SOCKET}\";\n");
    for (path, body) in [
        (PROXY_CONFIG, enabled.then_some(proxy.as_str())),
        (NORMAL_WORKER, enabled.then_some("enabled = false;\n")),
        (CONTROLLER, enabled.then_some("enabled = false;\n")),
        (FUZZY, enabled.then_some("enabled = false;\n")),
        (
            ACTIONS,
            enabled.then_some("reject = null;\nrewrite_subject = null;\ngreylist = null;\n"),
        ),
        (GREYLIST, enabled.then_some("enabled = false;\n")),
        (HEADER_CONFIG, enabled.then_some(HEADERS)),
        (REDIS_CONFIG, redis.then_some(redis_config.as_str())),
        (
            OPTIONS,
            redis.then_some("map_watch_interval = 2s;\nmap_file_watch_multiplier = 0.5;\n"),
        ),
        (RATE_CONFIG, None),
    ] {
        stage_owned(fs, txn, path, body)?;
    }
    const LUA_MARKER: &str = "-- Managed by Lpanel mail spam policy\n";
    let lua_exists = match fs.open_trusted_file(Path::new(LOCAL_LUA), 0o022) {
        Ok(file) => {
            let mut marker = Vec::new();
            file.take(LUA_MARKER.len() as u64)
                .read_to_end(&mut marker)
                .map_err(file_error)?;
            if marker != LUA_MARKER.as_bytes() && enabled {
                return Err(conflict("rspamd already has a local Lua configuration"));
            }
            marker == LUA_MARKER.as_bytes()
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(file_error(error)),
    };
    if enabled {
        let rate = policy
            .account_rate
            .map(|rate| rate.to_string())
            .unwrap_or_else(|| "nil".into());
        let passwd = read_file(fs, "/etc/passwd", MAX_STATE_BYTES).map_err(file_error)?;
        let (_, gid) = local_ids(&passwd, "_rspamd")?;
        txn.stage(
            LOCAL_LUA,
            format!(
                "{LUA_MARKER}local rate = {rate}\nlocal policy_generation = '{generation}'\nlocal probe_address = '{PROBE_RECIPIENT}'\nlocal probe_key = '{probe_key}'\n{}",
                include_str!("spam_rate.lua")
            ),
            0o640,
            Owner { gid, ..root_owner() },
        ).map_err(file_error)?;
        if let Some(rate) = policy.account_rate {
            stage_accounts(fs, txn, &read_state(fs)?, &passwd, rate)?;
        }
    } else if lua_exists {
        txn.stage_removal(LOCAL_LUA).map_err(file_error)?;
    }
    if policy.account_rate.is_none() {
        stage_owned(fs, txn, SPAM_ACCOUNTS, None)?;
    }
    stage_owned(fs, txn, ENABLED, enabled.then_some(""))?;
    Ok(())
}

pub(super) async fn replace_dkim(
    ops: &Operations,
    guard: &ConfigGuard,
    mut txn: ConfigTxn,
    body: Option<&str>,
    signing: (&str, Option<&str>),
    deadline: Instant,
) -> Result<(), ResponseError> {
    stage_owned(&ops.fs, &mut txn, super::dkim::CONFIG, body)?;
    Box::pin(apply_dkim(ops, guard, txn, Some(signing), deadline)).await
}

pub(super) async fn apply_dkim(
    ops: &Operations,
    guard: &ConfigGuard,
    mut txn: ConfigTxn,
    signing: Option<(&str, Option<&str>)>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let policy = read_policy(fs)?.policy;
    let scanner = policy.enabled;
    let redis = policy.account_rate.is_some();
    let postfix = read_file(fs, POSTFIX, MAX_STATE_BYTES).map_err(file_error)?;
    let refresh_scanner = scanner && signing.is_some();
    let postfix = if refresh_scanner {
        let mut random = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(random.as_mut())
            .map_err(|_| internal("cannot generate SMTP policy marker"))?;
        let generation = data_encoding::HEXLOWER.encode(&random[..16]);
        let probe_key = Zeroizing::new(data_encoding::HEXLOWER.encode(&random[16..]));
        stage_rspamd(fs, &mut txn, &policy, redis, &generation, &probe_key)?;
        postfix_policy(&postfix, &policy, &generation)
            .ok_or_else(|| conflict("invalid managed SMTP policy block"))?
    } else {
        postfix
    };
    txn.stage(POSTFIX, postfix, 0o644, root_owner())
        .map_err(file_error)?;
    Box::pin(txn.apply_smtp_policy(
        guard,
        ops.runner.as_ref(),
        deadline,
        &ops.recovery,
        ApplyOptions {
            scanner,
            redis,
            managed: refresh_scanner,
            reset: false,
            signing: signing.filter(|_| scanner),
        },
    ))
    .await
    .map_err(config_error)
}

const HEADERS: &str = r#"
skip_local = false;
skip_authenticated = false;
use = ["lpanel-score"];
custom {
  lpanel-score = <<EOD
return function(task)
  local score = task:get_metric_score()
  local value = score and tonumber(score[1]) or 0
  local add = {["X-Lpanel-Spam-Score"] = tostring(math.floor(math.max(0, math.min(value, 100))))}
  return nil, add, {["X-Lpanel-Spam-Score"] = 0, ["X-Lpanel-Authenticated-Sender"] = 0}, {}
end
EOD
}
"#;

pub(super) fn stage_accounts(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    domains: &Domains,
    passwd: &str,
    rate: u32,
) -> Result<(), ResponseError> {
    owned_path(fs, SPAM_ACCOUNTS)?;
    let mut map = String::from(MANAGED);
    writeln!(map, "# rate={rate}").map_err(|_| internal("could not render SMTP account map"))?;
    for entry in domains.values().filter(|entry| !entry.settings.is_empty()) {
        if entry.settings.domain == PROBE_DOMAIN {
            return Err(conflict("a hosted domain occupies the SMTP probe name"));
        }
        writeln!(map, "{} {}", entry.settings.domain, entry.settings.user)
            .map_err(|_| internal("could not render SMTP account map"))?;
    }
    let generation = map_generation(&map);
    writeln!(map, "_lpanel_generation {generation}")
        .map_err(|_| internal("could not render SMTP account map"))?;
    let (_, gid) = local_ids(passwd, "_rspamd")?;
    txn.stage(
        SPAM_ACCOUNTS,
        map,
        0o640,
        Owner {
            gid,
            ..root_owner()
        },
    )
    .map_err(file_error)
}

fn map_generation(accounts: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, accounts.as_bytes());
    data_encoding::HEXLOWER.encode(&digest.as_ref()[..16])
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InstallJournal {
    revision: u64,
    before: PackageState,
    plan: PackageChange,
    created_gate: bool,
}

async fn install_rspamd(
    ops: &Operations,
    revision: u64,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let host = PhpHost::from(ops);
    let fs = host.fs;
    let distro = distribution(fs)
        .ok_or_else(|| conflict("rspamd package management is unavailable on this distribution"))?;
    apt_output(
        &host,
        APT_GET,
        &["--error-on=any", "update"],
        deadline,
        "Refresh distribution package indexes",
    )
    .await?;
    let policy = source_policy(&host, deadline).await?;
    let official = official_indexes(&policy, &distro);
    let offers = apt_output(
        &host,
        APT_CACHE,
        &["madison", "rspamd"],
        deadline,
        "Find the distribution rspamd package",
    )
    .await?;
    let candidate = package_offers(&offers)
        .find(|(package, version, index)| {
            *package == "rspamd" && valid_package_version(version) && official.contains(index)
        })
        .map(|(_, version, _)| version)
        .ok_or_else(|| conflict("the distribution rspamd package is unavailable"))?;
    check_package_database(&host, deadline).await?;
    let before = PackageState::read(&host, deadline).await?;
    let requests = vec![format!("rspamd={candidate}")];
    let plan = plan_install_requests(&host, &before, requests.clone(), deadline)
        .await
        .map_err(|error| {
            if matches!(error.code, ErrorCode::Conflict) {
                conflict(
                    "The rspamd installation requires changes outside its reversible package plan.",
                )
            } else {
                error
            }
        })?;
    plan.verify_sources(&host, deadline, |_, index| official.contains(index))
        .await
        .map_err(|error| {
            if matches!(error.code, ErrorCode::Conflict) {
                conflict("An rspamd package revision is also offered by a non-distribution repository or is missing.")
            } else {
                error
            }
        })?;
    let created_gate = match read_file(fs, GATE, 8192) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Ok(body) if body == GATE_BODY => false,
        _ => return Err(conflict("unexpected rspamd service configuration")),
    };
    fs.ensure_public_directory(Path::new("/etc/systemd/system/rspamd.service.d"))
        .map_err(file_error)?;
    let journal = InstallJournal {
        revision,
        before,
        plan: PackageChange::Install(plan),
        created_gate,
    };
    let path = Path::new(SPAM_INSTALL_JOURNAL);
    fs.store_journal(
        path,
        &serde_json::to_vec(&journal)
            .map_err(|_| internal("cannot encode rspamd package journal"))?,
    )
    .map_err(file_error)?;

    let result = async {
        if created_gate {
            fs.write_atomic(GATE, GATE_BODY.as_bytes(), 0o644, root_owner())
                .map_err(file_error)?;
        }
        run_checked(ops, SYSTEMCTL, ["daemon-reload"], deadline).await?;
        package_run(
            &host,
            &install_args(&requests),
            deadline,
            "Install distribution rspamd",
        )
        .await?;
        let PackageChange::Install(plan) = &journal.plan else {
            return Err(internal("invalid rspamd package plan"));
        };
        plan.verify(&host, &journal.before, deadline).await
    }
    .await;
    if result.is_err() {
        ops.recovery
            .request_retry("rspamd installation", "Pending package rollback.")
            .await;
    }
    result
}

pub(crate) async fn recover_spam_install(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
) -> Result<(), ResponseError> {
    let path = Path::new(SPAM_INSTALL_JOURNAL);
    let journal: InstallJournal =
        serde_json::from_slice(&fs.read_journal(path).map_err(file_error)?)
            .map_err(|_| internal("invalid rspamd package journal"))?;
    if journal.revision == 0 || !matches!(journal.plan, PackageChange::Install(_)) {
        return Err(internal("invalid rspamd package journal"));
    }
    journal.plan.validate(&journal.before).map_err(file_error)?;
    if read_policy(fs)?.revision != journal.revision {
        let host = PhpHost {
            fs,
            runner,
            package_unit: None,
            apt_options: &[],
        };
        let deadline = Instant::now() + PACKAGE_TIMEOUT;
        journal
            .plan
            .rollback(&host, &journal.before, deadline)
            .await?;
        journal.before.verify_restored(&host, deadline).await?;
        if journal.created_gate {
            fs.remove_file(Path::new(GATE)).map_err(file_error)?;
            run_before_deadline(
                runner,
                &Command::new(SYSTEMCTL, SERVICE_TIMEOUT).args(["daemon-reload"]),
                "restore rspamd service configuration",
                deadline,
            )
            .await
            .map_err(config_error)?;
        }
    }
    fs.remove_file(path).map_err(file_error)
}

pub(crate) fn scanner_enabled(fs: &FsRoot) -> Result<bool, ConfigError> {
    managed_path_exists(fs, ENABLED)
}

pub(crate) async fn reload_spam_accounts(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ConfigError> {
    // Rspamd's watched file map observes the atomic rename. An SMTP probe
    // requires the new map generation and both outcomes of a Redis charge.
    verify_live_policy(fs, runner, true, false, deadline).await
}

pub(crate) struct ScannerProbe<'a> {
    pub recipient: &'a str,
    pub generation: &'a str,
    pub map: &'a str,
    pub key: &'a str,
}

pub(crate) async fn verify_live_policy(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    scanner: bool,
    submission: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let output = run_before_deadline(
        runner,
        &Command::new("/usr/sbin/postconf", SERVICE_TIMEOUT)
            .args(["-xh", "smtpd_banner"])
            .clear_environment(),
        "read expected SMTP greeting",
        deadline,
    )
    .await?;
    let banner = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|value| value.strip_suffix('\n'))
        .filter(|value| !value.is_empty() && value.len() <= 506 && !value.contains(['\r', '\n']))
        .ok_or(ConfigError::MailSpamUnconfirmed(
            "invalid expected SMTP greeting",
        ))?;
    if !scanner {
        verify_probe(
            runner,
            &[banner],
            None,
            "verify the live Postfix policy generation",
            deadline,
        )
        .await?;
        if submission {
            super::submission::verify_published(fs, runner, Some((banner, None)), deadline).await?;
        }
        return Ok(());
    }
    let generation = banner
        .rsplit_once(" (Lpanel ")
        .and_then(|(_, generation)| generation.strip_suffix(')'))
        .filter(|value| valid_generation(value))
        .ok_or(ConfigError::MailSpamUnconfirmed(
            "missing SMTP policy generation",
        ))?;
    let map = if managed_path_exists(fs, SPAM_ACCOUNTS)? {
        let invalid = || ConfigError::MailSpamUnconfirmed("invalid SMTP account map generation");
        let map = read_file(fs, SPAM_ACCOUNTS, MAX_STATE_BYTES).map_err(|_| invalid())?;
        let (accounts, marker) = map
            .strip_suffix('\n')
            .and_then(|map| map.rsplit_once('\n'))
            .ok_or_else(invalid)?;
        let expected = map_generation(&map[..accounts.len() + 1]);
        if marker.strip_prefix("_lpanel_generation ") != Some(&expected) {
            return Err(invalid());
        }
        expected
    } else {
        "unrated".to_owned()
    };
    let invalid_key = || ConfigError::MailSpamUnconfirmed("invalid SMTP probe credential");
    let lua = Zeroizing::new(read_file(fs, LOCAL_LUA, 16_384).map_err(|_| invalid_key())?);
    let probe_key = lua
        .lines()
        .find_map(|line| line.strip_prefix("local probe_key = '")?.strip_suffix('\''))
        .filter(|key| valid_generation(key))
        .ok_or_else(invalid_key)?;
    verify_probe(
        runner,
        &[banner, PROBE_RECIPIENT, generation, &map],
        Some(probe_key),
        "verify scanner and account policy through the Postfix SMTP listener",
        deadline,
    )
    .await?;
    if submission {
        let scanner = ScannerProbe {
            recipient: PROBE_RECIPIENT,
            generation,
            map: &map,
            key: probe_key,
        };
        super::submission::verify_published(fs, runner, Some((banner, Some(scanner))), deadline)
            .await?;
    }
    Ok(())
}

fn valid_generation(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

async fn verify_probe(
    runner: &dyn CommandRunner,
    arguments: &[&str],
    probe_key: Option<&str>,
    phase: &'static str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let mut script = Zeroizing::new(Vec::new());
    if let Some(key) = probe_key {
        script.extend_from_slice(b"PROBE_KEY = '");
        script.extend_from_slice(key.as_bytes());
        script.extend_from_slice(b"'\n");
    }
    script.extend_from_slice(include_bytes!("spam_probe.py"));
    let command = Command::new("/usr/sbin/runuser", SERVICE_TIMEOUT)
        .args(["-u", "postfix", "--", "/usr/bin/python3", "-I", "-"])
        .args(arguments.iter().copied())
        .clear_environment()
        .input(script);
    run_before_deadline(runner, &command, phase, deadline).await?;
    Ok(())
}

fn managed_path_exists(fs: &FsRoot, path: &str) -> Result<bool, ConfigError> {
    match fs.path_exists(Path::new(path)) {
        Ok(enabled) => Ok(enabled),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(ConfigError::File {
            action: "inspect managed rspamd configuration",
            path: Path::new(path).to_owned(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        future::Future,
        os::unix::process::ExitStatusExt,
        pin::Pin,
        process::{ExitStatus, Output},
        sync::{Arc, Mutex},
    };

    use super::*;
    use crate::config_txn::RecoveryHealth;

    #[test]
    fn debian_12_header_callback_supplies_all_tables() {
        let (_, callback) = HEADERS.split_once("<<EOD\n").unwrap();
        let (callback, _) = callback.split_once("\nEOD").unwrap();
        // Rspamd 3.4 calls pairs() on each of the three returned tables.
        insta::assert_snapshot!(callback, @r###"
        return function(task)
          local score = task:get_metric_score()
          local value = score and tonumber(score[1]) or 0
          local add = {["X-Lpanel-Spam-Score"] = tostring(math.floor(math.max(0, math.min(value, 100))))}
          return nil, add, {["X-Lpanel-Spam-Score"] = 0, ["X-Lpanel-Authenticated-Sender"] = 0}, {}
        end
        "###);
    }

    #[test]
    fn probes_and_candidate_validators_require_the_expected_protocol_responses() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mail");
        let output = std::process::Command::new("/usr/bin/python3")
            .args(["-I", "-B"])
            .arg(directory.join("fixtures/test_spam_probe.py"))
            .arg(directory.join("spam_probe.py"))
            .arg(directory.join("spam_validate.py"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn postfix_policy_replaces_only_its_block_and_preserves_relay_protection() {
        let original = "myhostname = mail.example.net\nsmtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\n";
        let policy = SpamPolicy {
            enabled: true,
            require_helo: true,
            check_sender: true,
            check_recipient: true,
            rbls: vec!["zen.spamhaus.org".into(), "bl.spamcop.net".into()],
            account_rate: Some(12),
        };
        let rendered = postfix_policy(original, &policy, "generation").unwrap();
        insta::assert_snapshot!(rendered, @"
        myhostname = mail.example.net
        smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination

        # BEGIN LPANEL SMTP POLICY
        message_drop_headers = bcc, content-length, resent-bcc, return-path, x-lpanel-spam-score, x-lpanel-authenticated-sender
        smtpd_banner = $myhostname ESMTP $mail_name (Lpanel generation)
        smtpd_milters = unix:lpanel-rspamd/milter.sock
        milter_protocol = 6
        milter_default_action = tempfail
        lpanel_smtp_probe_routes = inline:{lpanel-smtp-probe.invalid=discard: probe@lpanel-smtp-probe.invalid=discard:}
        transport_maps = $lpanel_smtp_probe_routes
        virtual_mailbox_domains = $lpanel_smtp_probe_routes $virtual_mailbox_maps
        virtual_mailbox_maps = $lpanel_smtp_probe_routes
        smtpd_helo_required = yes
        smtpd_helo_restrictions = permit_mynetworks, reject_invalid_helo_hostname, reject_non_fqdn_helo_hostname
        smtpd_sender_restrictions = permit_mynetworks, reject_non_fqdn_sender, reject_unknown_sender_domain
        smtpd_recipient_restrictions = permit_mynetworks, reject_non_fqdn_recipient, reject_unknown_recipient_domain, reject_rbl_client zen.spamhaus.org=127.0.0.[2..254], reject_rbl_client bl.spamcop.net=127.0.0.[2..254]
        # END LPANEL SMTP POLICY
        ");
        let disabled = postfix_policy(&rendered, &SpamPolicy::default(), "reset").unwrap();
        assert!(disabled.starts_with(original));
        assert!(!disabled.contains("smtpd_milters"));
        assert!(!disabled.contains("reject_rbl_client"));
    }

    #[test]
    fn spam_policy_keeps_submission_filters_in_sync() {
        let generation = "a".repeat(64);
        let main = crate::mail::render::postfix_config(
            "smtpd_milters = unix:private/operator-filter\n",
            &generation,
            0,
            false,
            false,
        )
        .unwrap();
        let main = crate::mail::render::submission_config(
            &main,
            &format!("{}.{generation}", crate::mail::submission::SENDERS),
            "mail.example.test",
        )
        .unwrap();
        let policy = SpamPolicy {
            enabled: true,
            ..SpamPolicy::default()
        };
        let enabled = postfix_policy(&main, &policy, "generation").unwrap();
        let disabled = postfix_policy(&enabled, &SpamPolicy::default(), "reset").unwrap();
        for (config, expected) in [
            (&enabled, "unix:lpanel-rspamd/milter.sock"),
            (&disabled, "unix:private/operator-filter"),
        ] {
            assert_eq!(postfix_value(config, "smtpd_milters", ""), expected);
            assert_eq!(
                postfix_value(config, "lpanel_submission_milters", ""),
                format!(
                    "unix:private/operator-filter{} {}",
                    if expected.starts_with("unix:lpanel-rspamd") {
                        " unix:lpanel-rspamd/milter.sock"
                    } else {
                        ""
                    },
                    crate::mail::submission::MILTER
                )
            );
        }
    }

    #[test]
    fn submission_uses_one_admission_milter_with_or_without_scanning() {
        let generation = "a".repeat(64);
        let main = super::super::render::postfix_config(
            "smtpd_milters = unix:private/operator-filter\n",
            &generation,
            0,
            true,
            true,
        )
        .unwrap();
        let main = super::super::render::submission_config(
            &main,
            &format!("{}.{generation}", super::super::submission::SENDERS),
            "mail.example.test",
        )
        .unwrap();
        let enabled = postfix_policy(&main, &rated(1).policy, "enable").unwrap();
        let reset = postfix_policy(&enabled, &SpamPolicy::default(), "reset").unwrap();
        for (config, scanner) in [(&main, false), (&enabled, true), (&reset, false)] {
            let chain = postfix_value(config, "lpanel_submission_milters", "");
            assert!(chain.starts_with("unix:private/operator-filter "));
            assert_eq!(chain.contains(MILTER), scanner);
            assert!(chain.ends_with(super::super::submission::MILTER));
            assert!(!chain.contains("unix:private/lpanel-admit-"));
            assert!(
                !postfix_value(config, "smtpd_milters", "")
                    .contains(super::super::submission::MILTER)
            );
        }
    }

    #[derive(Default)]
    struct Live {
        active: BTreeSet<String>,
        enabled: BTreeSet<String>,
        postfix: Option<String>,
    }

    struct Runner {
        fs: FsRoot,
        calls: Mutex<Vec<Command>>,
        fail: Mutex<Option<&'static str>>,
        crash: Mutex<Option<&'static str>>,
        live: Mutex<Live>,
        missing_boot_guard: bool,
    }

    impl Runner {
        fn new(fs: FsRoot) -> Self {
            Self {
                fs,
                calls: Mutex::default(),
                fail: Mutex::default(),
                crash: Mutex::default(),
                live: Mutex::default(),
                missing_boot_guard: false,
            }
        }

        fn banner(&self) -> String {
            let config = fs::read_to_string(self.fs.system_path(POSTFIX)).unwrap();
            postfix_value(&config, "smtpd_banner", "$myhostname ESMTP $mail_name")
                .replace("$myhostname", "mail.example.net")
                .replace("$mail_name", "Postfix")
        }
    }

    impl CommandRunner for Runner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                self.calls.lock().unwrap().push(command.clone());
                let mut live = self.live.lock().unwrap();
                let args = command
                    .args
                    .iter()
                    .map(|arg| arg.to_str().unwrap())
                    .collect::<Vec<_>>();
                let path = |name| self.fs.system_path(name);
                let unit_exists = |unit| match unit {
                    RSPAMD => path("/usr/bin/rspamd").exists(),
                    REDIS_SERVICE => path(REDIS_UNIT).exists(),
                    _ => panic!("unexpected managed unit {unit}"),
                };
                let mut stdout = vec![];
                let mut code = 0;
                let phase = match (command.program.to_str().unwrap(), args.as_slice()) {
                    ("/usr/sbin/postfix", ["status"]) => "status",
                    ("/usr/sbin/postconf", ["-xh", "smtpd_banner"]) => {
                        stdout = format!("{}\n", self.banner()).into_bytes();
                        "banner"
                    }
                    ("/usr/sbin/postfix", ["reload"]) => {
                        assert!(path(SMTP_POLICY_JOURNAL).is_file());
                        live.postfix = Some(self.banner());
                        "postfix reload"
                    }
                    (
                        "/usr/bin/python3",
                        ["-I", "-c", _, host, generation, login, banner, scanner @ ..],
                    ) => {
                        use crate::mail::submission;
                        assert_eq!(*host, "mail.example.net");
                        assert_eq!(*generation, "a".repeat(64));
                        assert_eq!(*login, submission::PROBE_LOGIN);
                        assert_eq!(live.postfix.as_deref(), Some(*banner));
                        assert!(
                            !fs::read_to_string(path(SMTP_POLICY_JOURNAL))
                                .unwrap()
                                .contains("\"phase\":\"committed\"")
                        );
                        let input = command.stdin_bytes().unwrap();
                        if scanner.is_empty() {
                            assert_eq!(input.len(), 64);
                        } else {
                            let [recipient, revision, map] = scanner else {
                                panic!("missing scanner policy expectations");
                            };
                            assert_eq!(*recipient, PROBE_RECIPIENT);
                            assert!(banner.ends_with(&format!(" (Lpanel {revision})")));
                            assert_eq!(
                                *map,
                                map_generation(
                                    fs::read_to_string(path(SPAM_ACCOUNTS))
                                        .unwrap()
                                        .rsplit_once("_lpanel_generation ")
                                        .unwrap()
                                        .0
                                )
                            );
                            assert!(live.active.contains(RSPAMD));
                            assert_eq!(input.len(), 97);
                        }
                        "submission verification"
                    }
                    ("/usr/bin/unshare", [_, _, _, _, _, _, _, mode, ..]) => {
                        use std::os::unix::fs::PermissionsExt;

                        assert!(path(SMTP_POLICY_JOURNAL).is_file());
                        let candidate = path("/etc/postfix/.lpanel-mail-smtp-next-main.cf");
                        if args.len() > 8 {
                            assert!(candidate.is_file());
                            let staged = fs::read(candidate).unwrap();
                            let live = fs::read(path(POSTFIX)).unwrap();
                            if *mode == "postfix-rspamd"
                                && args[8..].contains(&super::super::dkim::CONFIG)
                            {
                                assert_eq!(staged, live);
                            } else {
                                assert_ne!(staged, live);
                            }
                        }
                        let (changes, trailing) = args[8..].as_chunks::<2>();
                        assert!(trailing.is_empty());
                        for [operation, key] in changes {
                            if *operation == "write"
                                && super::super::dkim::is_key_path(Path::new(key))
                            {
                                let key = path("/").join(key.trim_start_matches('/'));
                                let candidate = key.with_file_name(format!(
                                    ".lpanel-mail-smtp-next-{}",
                                    key.file_name().unwrap().to_str().unwrap(),
                                ));
                                assert_eq!(
                                    fs::metadata(candidate).unwrap().permissions().mode() & 0o777,
                                    0o600
                                );
                                assert_eq!(
                                    fs::metadata(key).unwrap().permissions().mode() & 0o777,
                                    0o600
                                );
                            }
                        }
                        assert!(["scanner", "postfix", "postfix-rspamd"].contains(mode));
                        "validate"
                    }
                    (SYSTEMCTL, ["is-active", ..]) => "unit choice",
                    (SYSTEMCTL, ["show", "--property=Requires" | "--property=After", ..]) => {
                        if !self.missing_boot_guard {
                            stdout = format!("network.target {RECOVERY_UNIT}\n").into_bytes();
                        }
                        "guard query"
                    }
                    (SYSTEMCTL, ["start", RECOVERY_UNIT]) => "guard start",
                    (SYSTEMCTL, ["--root=/", "is-enabled", "--", unit]) => {
                        (code, stdout) = if !unit_exists(unit) {
                            (1, Vec::new())
                        } else if live.enabled.contains(*unit) {
                            (0, b"enabled\n".to_vec())
                        } else {
                            (1, b"disabled\n".to_vec())
                        };
                        "boot query"
                    }
                    (SYSTEMCTL, ["--root=/", action @ ("enable" | "disable"), "--", unit]) => {
                        assert!(path(SMTP_POLICY_JOURNAL).is_file());
                        assert!(unit_exists(unit));
                        if *action == "enable" {
                            live.enabled.insert((*unit).to_owned());
                        } else {
                            live.enabled.remove(*unit);
                        }
                        if *unit == RSPAMD {
                            "rspamd boot"
                        } else {
                            "redis boot"
                        }
                    }
                    ("/usr/bin/sync", ["-f", "/etc/systemd/system"]) => "boot sync",
                    (SYSTEMCTL, ["daemon-reload"]) => "daemon reload",
                    (SYSTEMCTL, ["show", "--property=ActiveState", "--value", "--", unit]) => {
                        stdout = if live.active.contains(*unit) {
                            b"active\n".to_vec()
                        } else {
                            b"inactive\n".to_vec()
                        };
                        "activity"
                    }
                    (SYSTEMCTL, ["start" | "reload-or-restart", "--", unit]) => {
                        assert!(unit_exists(unit));
                        let active = if *unit == RSPAMD {
                            path(ENABLED).exists()
                        } else {
                            path(REDIS_CONF).exists()
                        };
                        if active {
                            live.active.insert((*unit).to_owned());
                        } else {
                            live.active.remove(*unit);
                        }
                        if *unit == RSPAMD {
                            "rspamd reload"
                        } else {
                            "redis start"
                        }
                    }
                    (SYSTEMCTL, ["stop", "--", unit]) => {
                        live.active.remove(*unit);
                        if *unit == RSPAMD {
                            "rspamd stop"
                        } else {
                            "redis stop"
                        }
                    }
                    (
                        "/usr/sbin/runuser",
                        [
                            "-u",
                            "postfix",
                            "--",
                            "/usr/bin/python3",
                            "-I",
                            "-",
                            socket,
                            domain,
                            login,
                            from,
                            selector,
                        ],
                    ) if socket.ends_with(MILTER) => {
                        assert_eq!(*domain, "customer.example");
                        assert_eq!(*login, "lpanel-signing-probe@customer.example");
                        assert_eq!(*from, "lpanel-signing-probe@customer.example");
                        assert!(lpanel_proto::validate::valid_dkim_selector(selector));
                        assert_eq!(
                            command.stdin_bytes().unwrap(),
                            include_bytes!("dkim_probe.py")
                        );
                        assert!(live.active.contains(RSPAMD));
                        assert!(
                            fs::read_to_string(path(SMTP_POLICY_JOURNAL))
                                .unwrap()
                                .contains("\"phase\":\"applying\"")
                        );
                        "dkim verification"
                    }
                    (
                        "/usr/sbin/runuser",
                        [
                            "-u",
                            "postfix",
                            "--",
                            "/usr/bin/python3",
                            "-I",
                            "-",
                            banner,
                            tail @ ..,
                        ],
                    ) => {
                        assert_eq!(live.postfix.as_deref(), Some(*banner));
                        let script = command.stdin_bytes().unwrap();
                        assert!(script.ends_with(include_bytes!("spam_probe.py")));
                        if let [recipient, generation, map] = tail {
                            let lua = fs::read_to_string(path(LOCAL_LUA)).unwrap();
                            let key = lua
                                .lines()
                                .find_map(|line| {
                                    line.strip_prefix("local probe_key = '")?.strip_suffix('\'')
                                })
                                .unwrap();
                            assert!(
                                script.starts_with(format!("PROBE_KEY = '{key}'\n").as_bytes())
                            );
                            assert!(!args.contains(&key));
                            assert_eq!(*recipient, PROBE_RECIPIENT);
                            assert!(banner.ends_with(&format!(" (Lpanel {generation})")));
                            assert!(live.active.contains(RSPAMD));
                            if *map != "unrated" {
                                assert!(live.active.contains(REDIS_SERVICE));
                                let accounts = fs::read_to_string(path(SPAM_ACCOUNTS)).unwrap();
                                assert!(accounts.ends_with(&format!("_lpanel_generation {map}\n")));
                            }
                        } else {
                            assert!(tail.is_empty());
                        }
                        "smtp verification"
                    }
                    _ => panic!("unexpected SMTP policy command {command:?}"),
                };
                // Drop the fake service lock before injecting a process crash.
                drop(live);
                let crash = self.crash.lock().unwrap().take_if(|point| *point == phase);
                assert!(crash.is_none(), "simulated crash at {phase}");
                if self
                    .fail
                    .lock()
                    .unwrap()
                    .take_if(|point| *point == phase)
                    .is_some()
                {
                    code = 1;
                }
                Ok(Output {
                    status: ExitStatus::from_raw(code << 8),
                    stdout,
                    stderr: vec![],
                })
            })
        }
    }

    struct PackageRunner {
        fs: FsRoot,
        installed: std::sync::atomic::AtomicBool,
    }

    impl CommandRunner for PackageRunner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            use std::sync::atomic::Ordering;
            Box::pin(async move {
                let has = |value: &str| command.args.iter().any(|arg| arg == value);
                let mut files = "";
                let mut code = 0;
                if command.program == SYSTEMCTL {
                    assert!(has("daemon-reload"));
                } else {
                    assert_eq!(command.program, "/usr/bin/env");
                    match command.args[4].to_str().unwrap() {
                        APT_CACHE if has("policy") => {
                            files = "500 https://deb.debian.org/debian bookworm/main amd64 Packages\n  release o=Debian,n=bookworm\n";
                        }
                        APT_CACHE if has("madison") => {
                            files = "rspamd | 3.4-1 | https://deb.debian.org/debian bookworm/main amd64 Packages\n";
                        }
                        APT_GET if has("--simulate") && has("install") => {
                            files = "Inst rspamd (3.4-1 Debian [amd64])\nConf rspamd (3.4-1 Debian [amd64])\n";
                        }
                        APT_GET if has("install") => {
                            assert!(self.fs.system_path(SPAM_INSTALL_JOURNAL).is_file());
                            assert_eq!(
                                fs::read_to_string(self.fs.system_path(GATE)).unwrap(),
                                GATE_BODY
                            );
                            assert!(!self.fs.system_path(ENABLED).exists());
                            self.installed.store(true, Ordering::Relaxed);
                            code = 100;
                        }
                        APT_GET if has("--simulate") && has("purge") => {
                            files = "Purg rspamd [3.4-1]\n"
                        }
                        APT_GET if has("purge") => {
                            assert!(has("rspamd:amd64"));
                            self.installed.store(false, Ordering::Relaxed);
                        }
                        "/usr/bin/dpkg-query" if self.installed.load(Ordering::Relaxed) => {
                            files = "rspamd\tamd64\t3.4-1\tii \n";
                        }
                        APT_GET if has("update") => (),
                        "/usr/bin/dpkg" | "/usr/bin/dpkg-query" | "/usr/bin/apt-mark" => (),
                        _ => panic!("unexpected package command {command:?}"),
                    }
                }
                Ok(Output {
                    status: ExitStatus::from_raw(code << 8),
                    stdout: files.as_bytes().to_vec(),
                    stderr: vec![],
                })
            })
        }
    }

    #[tokio::test]
    async fn failed_optional_install_is_journaled_and_replays_the_package_rollback() {
        use std::sync::atomic::Ordering;

        let temp = tempfile::tempdir().unwrap();
        for directory in ["etc/systemd/system", "var/lib/lpanel-agent"] {
            fs::create_dir_all(temp.path().join(directory)).unwrap();
        }
        fs::write(
            temp.path().join("etc/os-release"),
            "ID=debian\nVERSION_CODENAME=bookworm\n",
        )
        .unwrap();
        let fs = FsRoot::new(temp.path()).unwrap();
        let runner = Arc::new(PackageRunner {
            fs: fs.clone(),
            installed: Default::default(),
        });
        let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
        let deadline = Instant::now() + Duration::from_secs(20);
        let _guard = ConfigGuard::acquire(&fs, runner.as_ref(), deadline, &ops.recovery)
            .await
            .unwrap();
        assert!(install_rspamd(&ops, 1, deadline).await.is_err());
        assert!(runner.installed.load(Ordering::Relaxed));
        assert!(fs.system_path(SPAM_INSTALL_JOURNAL).is_file());
        recover_spam_install(&fs, runner.as_ref()).await.unwrap();
        assert!(!runner.installed.load(Ordering::Relaxed));
        assert!(!fs.system_path(GATE).exists());
        assert!(!fs.system_path(SPAM_INSTALL_JOURNAL).exists());
    }

    const ORIGINAL: &str = "myhostname = mail.example.net\n";
    const BOOT: &str = "/proc/sys/kernel/random/boot_id";

    fn policy_fixture() -> (tempfile::TempDir, Operations, Arc<Runner>) {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = tempfile::tempdir().unwrap();
        for directory in [
            "etc/lpanel",
            "etc/postfix",
            "etc/rspamd",
            "etc/systemd/system",
            "proc/sys/kernel/random",
            "var/lib/lpanel-agent",
            "usr/bin",
        ] {
            fs::create_dir_all(temp.path().join(directory)).unwrap();
        }
        let fixture = FsRoot::new(temp.path()).unwrap();
        let runner = Arc::new(Runner::new(fixture.clone()));
        let ops = Operations::new(fixture, runner.clone(), RecoveryHealth::default());
        let path = |name| ops.fs.system_path(name);
        fs::write(path(POSTFIX), ORIGINAL).unwrap();
        fs::write(path(RECOVERY_HOOK), RECOVERY_PROGRAM).unwrap();
        fs::write(path(BOOT), "7fd87d10-a810-4490-8522-4a56c6d04db8\n").unwrap();
        fs::write(
            path("/etc/passwd"),
            format!(
                "_rspamd:x:155:{}::/var/lib/rspamd:/usr/sbin/nologin\n",
                getegid().as_raw().max(1)
            ),
        )
        .unwrap();
        fs::write(path("/usr/bin/rspamd"), "").unwrap();
        let redis = path("/usr/bin/redis-check-rdb");
        fs::write(&redis, "").unwrap();
        symlink("redis-check-rdb", path("/usr/bin/redis-server")).unwrap();
        assert!(!redis_available(&ops.fs));
        fs::set_permissions(&redis, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(redis_available(&ops.fs));
        (temp, ops, runner)
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    #[tokio::test]
    async fn standalone_dkim_release_validates_rspamd_while_scanning_is_disabled() {
        let (_temp, ops, runner) = policy_fixture();
        let guard = Box::pin(ConfigGuard::acquire(
            &ops.fs,
            ops.runner.as_ref(),
            deadline(),
            &ops.recovery,
        ))
        .await
        .unwrap();
        let generation = std::num::NonZeroU64::new(1).unwrap();
        let domain = "customer.example";
        let key = super::super::dkim::seed_signing_selection(&ops.fs, domain, generation);
        let config = ops.fs.system_path(super::super::dkim::CONFIG);
        let key = ops.fs.system_path("/").join(key.trim_start_matches('/'));
        let previous = fs::read(&config).unwrap();
        *runner.fail.lock().unwrap() = Some("validate");
        assert!(
            super::super::dkim::release(&ops, &guard, domain, Some(generation), deadline())
                .await
                .is_err()
        );
        assert_eq!(fs::read(&config).unwrap(), previous);
        assert!(key.exists());
        assert!(
            runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|command| command.program == "/usr/bin/unshare"
                    && command.args[7] == "postfix-rspamd")
        );
        super::super::dkim::release(&ops, &guard, domain, Some(generation), deadline())
            .await
            .unwrap();
        assert!(!config.exists());
        assert!(!key.exists());
    }

    #[tokio::test]
    async fn dkim_selection_and_key_permissions_roll_back_on_validation_or_live_failure() {
        use std::os::unix::fs::MetadataExt;

        let (_temp, ops, runner) = policy_fixture();
        apply_policy(&ops, rated(1), deadline()).await.unwrap();
        let guard = Box::pin(ConfigGuard::acquire(
            &ops.fs,
            ops.runner.as_ref(),
            deadline(),
            &ops.recovery,
        ))
        .await
        .unwrap();
        let config = ops.fs.system_path(super::super::dkim::CONFIG);
        let postfix = ops.fs.system_path(POSTFIX);
        let initial_signing = ("customer.example", Some("lp0123456789abcdef0123"));
        let next_signing = ("customer.example", Some("lp0123456789abcdef0124"));
        replace_dkim(
            &ops,
            &guard,
            ConfigTxn::new(ops.fs.clone()),
            Some("selector = \"first\";\n"),
            initial_signing,
            deadline(),
        )
        .await
        .unwrap();
        let previous = fs::read(&config).unwrap();
        let previous_postfix = fs::read(&postfix).unwrap();
        let dir = "/etc/rspamd/lpanel-dkim/1";
        fs::create_dir_all(ops.fs.system_path(dir)).unwrap();
        let old = format!("{dir}/lp0123456789abcdef0123.pem");
        let next = format!("{dir}/lp0123456789abcdef0124.pem");
        ops.fs
            .write_atomic(&old, b"old key", 0o640, root_owner())
            .unwrap();
        ops.fs
            .write_atomic(&next, b"prepared key", 0o600, root_owner())
            .unwrap();
        let next_path = ops.fs.system_path("/").join(next.trim_start_matches('/'));
        let old_path = ops.fs.system_path("/").join(old.trim_start_matches('/'));
        let owner = Owner {
            gid: getegid().as_raw().max(1),
            ..root_owner()
        };
        let rotation = || {
            let mut txn = ConfigTxn::new(ops.fs.clone());
            txn.stage(&next, b"prepared key", 0o640, owner).unwrap();
            txn.stage_removal(&old).unwrap();
            txn
        };
        let assert_rolled_back = || {
            let info = fs::metadata(&next_path).unwrap();
            assert_eq!(info.mode() & 0o777, 0o600);
            assert_eq!(info.gid(), root_owner().gid);
            assert_eq!(fs::read(&next_path).unwrap(), b"prepared key");
            assert_eq!(fs::read(&old_path).unwrap(), b"old key");
            assert_eq!(fs::read(&config).unwrap(), previous);
            assert_eq!(fs::read(&postfix).unwrap(), previous_postfix);
            assert!(!ops.fs.system_path(SMTP_POLICY_JOURNAL).exists());
        };
        for failure in [
            "validate",
            "rspamd reload",
            "smtp verification",
            "dkim verification",
        ] {
            *runner.fail.lock().unwrap() = Some(failure);
            assert!(
                replace_dkim(
                    &ops,
                    &guard,
                    rotation(),
                    Some("selector = \"next\";\n"),
                    next_signing,
                    deadline()
                )
                .await
                .is_err()
            );
            assert_rolled_back();
        }
        let interrupted = ops.clone();
        let txn = rotation();
        *runner.crash.lock().unwrap() = Some("dkim verification");
        assert!(
            tokio::spawn(async move {
                replace_dkim(
                    &interrupted,
                    &guard,
                    txn,
                    Some("selector = \"next\";\n"),
                    next_signing,
                    deadline(),
                )
                .await
            })
            .await
            .unwrap_err()
            .is_panic()
        );
        assert_eq!(fs::metadata(&next_path).unwrap().mode() & 0o777, 0o640);
        let guard = Box::pin(ConfigGuard::acquire(
            &ops.fs,
            ops.runner.as_ref(),
            deadline(),
            &ops.recovery,
        ))
        .await
        .unwrap();
        assert_rolled_back();
        replace_dkim(
            &ops,
            &guard,
            rotation(),
            Some("selector = \"next\";\n"),
            next_signing,
            deadline(),
        )
        .await
        .unwrap();
        assert_eq!(fs::metadata(&next_path).unwrap().mode() & 0o777, 0o640);
        assert!(!old_path.exists());
        assert!(!ops.fs.system_path(SMTP_POLICY_JOURNAL).exists());
        assert_eq!(read_policy(&ops.fs).unwrap().revision, 1);
    }

    #[tokio::test]
    async fn smtp_policy_rolls_back_when_submission_verification_fails() {
        use crate::mail::{POSTFIX_MASTER, render, submission};
        let (_temp, ops, runner) = policy_fixture();
        let path = |name| ops.fs.system_path(name);
        let generation = "a".repeat(64);
        let main = render::postfix_config(ORIGINAL, &generation, 0, false, false).unwrap();
        let main = render::submission_config(
            &main,
            &format!("{}.{generation}", submission::SENDERS),
            "mail.example.net",
        )
        .unwrap();
        fs::write(path(POSTFIX), &main).unwrap();
        fs::write(path(POSTFIX_MASTER), submission::BEGIN).unwrap();
        fs::write(
            path(submission::ACTIVE),
            serde_json::to_vec(&(&generation, json!({}), true)).unwrap(),
        )
        .unwrap();
        submission::ProbePassword::load_or_create(&ops.fs, root_owner()).unwrap();

        for (make_policy, revision) in [(rated as fn(u64) -> SpamPolicyRevision, 1), (reset, 2)] {
            let previous = fs::read(path(POSTFIX)).unwrap();
            runner.calls.lock().unwrap().clear();
            *runner.fail.lock().unwrap() = Some("submission verification");
            assert!(
                apply_policy(&ops, make_policy(revision), deadline())
                    .await
                    .is_err()
            );
            assert_eq!(fs::read(path(POSTFIX)).unwrap(), previous);
            assert!(!path(SMTP_POLICY_JOURNAL).exists());
            let submission_checks = runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| call.program == "/usr/bin/python3")
                .count();
            assert_eq!(submission_checks, 2, "candidate and restored policy");
            apply_policy(&ops, make_policy(revision), deadline())
                .await
                .unwrap();
        }
    }

    fn rated(revision: u64) -> SpamPolicyRevision {
        SpamPolicyRevision {
            revision,
            reset_id: None,
            policy: SpamPolicy {
                enabled: true,
                account_rate: Some(10),
                ..SpamPolicy::default()
            },
        }
    }

    fn reset(revision: u64) -> SpamPolicyRevision {
        SpamPolicyRevision {
            revision,
            reset_id: Some(format!("{revision:032x}")),
            policy: SpamPolicy::default(),
        }
    }

    #[tokio::test]
    async fn smtp_apply_requires_the_startup_recovery_dependency() {
        let (_temp, ops, _) = policy_fixture();
        let fs = ops.fs.clone();
        let runner = Arc::new(Runner {
            missing_boot_guard: true,
            ..Runner::new(fs.clone())
        });
        let unguarded = Operations::new(fs.clone(), runner, ops.recovery);
        assert!(
            apply_policy(&unguarded, rated(1), deadline())
                .await
                .is_err()
        );
        assert!(fs.journals().unwrap().is_empty());
        assert_eq!(
            fs::read_to_string(fs.system_path(POSTFIX)).unwrap(),
            ORIGINAL
        );
    }

    #[tokio::test]
    async fn cannot_use_an_existing_hosted_domain_as_a_probe() {
        let (_temp, ops, _) = policy_fixture();
        let domain = PublishedDomain {
            settings: MailDomain {
                user: "alice".into(),
                domain: PROBE_DOMAIN.into(),
                site_id: 8,
                revision: 1,
                ownership_generation: None,
                mail_quota_mb: None,
                mailboxes: Vec::new(),
                forwarders: Vec::new(),
                catch_all: Some("elsewhere@example.net".into()),
                lists: Vec::new(),
                split_delivery: None,
            },
            revoked: Vec::new(),
            retired: Vec::new(),
            credentials_pending: false,
            project: None,
        };
        write_state(&ops.fs, &Domains::from([(PROBE_DOMAIN.into(), domain)])).unwrap();
        for account_rate in [None, Some(10)] {
            let mut input = rated(1);
            input.policy.account_rate = account_rate;
            let error = apply_policy(&ops, input, deadline()).await.unwrap_err();
            assert!(
                error
                    .message
                    .contains("hosted domain occupies the SMTP probe name")
            );
        }
        assert!(ops.fs.journals().unwrap().is_empty());
        assert!(!ops.fs.system_path(SPAM_POLICY).exists());
    }

    #[tokio::test]
    async fn apply_failures_restore_files_and_boot_state_before_reverifying() {
        let (_temp, ops, runner) = policy_fixture();
        let path = |name| ops.fs.system_path(name);
        for point in [
            "validate",
            "redis boot",
            "rspamd boot",
            "boot sync",
            "daemon reload",
            "redis start",
            "rspamd reload",
            "postfix reload",
            "smtp verification",
        ] {
            *runner.fail.lock().unwrap() = Some(point);
            runner.calls.lock().unwrap().clear();
            assert!(
                apply_policy(&ops, rated(1), deadline()).await.is_err(),
                "{point}"
            );
            assert_eq!(
                fs::read_to_string(path(POSTFIX)).unwrap(),
                ORIGINAL,
                "{point}"
            );
            assert!(!path(ENABLED).exists());
            assert!(!path(SPAM_ACCOUNTS).exists());
            assert!(!path(SPAM_POLICY).exists());
            assert!(ops.fs.journals().unwrap().is_empty(), "{point}");
            let calls = runner.calls.lock().unwrap();
            let last = calls.last().unwrap();
            if point == "validate" {
                assert_eq!(last.program, "/usr/bin/unshare");
            } else {
                assert_eq!(last.program, "/usr/sbin/runuser", "{point}");
                assert_eq!(last.args.len(), 7);
            }
            assert!(runner.live.lock().unwrap().enabled.is_empty(), "{point}");
            assert!(runner.live.lock().unwrap().active.is_empty(), "{point}");
        }
        let result = apply_policy(&ops, rated(1), deadline()).await.unwrap();
        assert_eq!(result, receipt(1, None));
        let live = runner.live.lock().unwrap();
        for unit in [RSPAMD, REDIS_SERVICE] {
            assert!(live.enabled.contains(unit));
            assert!(live.active.contains(unit));
        }
        assert!(
            fs::read_to_string(path(PROXY_CONFIG))
                .unwrap()
                .contains("milter = yes;")
        );
        assert!(
            fs::read_to_string(path(LOCAL_LUA))
                .unwrap()
                .contains("local rate = 10")
        );
    }

    #[tokio::test]
    async fn journal_and_candidate_install_failures_leave_the_previous_policy() {
        use crate::fs_root::TransactionWrite;

        for (target, step) in [
            (SMTP_POLICY_JOURNAL, TransactionWrite::Write),
            (POSTFIX, TransactionWrite::SyncFile),
        ] {
            let (_temp, ops, runner) = policy_fixture();
            let mut injected = false;
            ops.fs.on_transaction_write(move |path, action| {
                if path == Path::new(target) && action == step && !injected {
                    injected = true;
                    return Err(io::Error::other("simulated SMTP transaction write failure"));
                }
                Ok(())
            });
            assert!(apply_policy(&ops, rated(1), deadline()).await.is_err());
            assert_eq!(
                fs::read_to_string(ops.fs.system_path(POSTFIX)).unwrap(),
                ORIGINAL
            );
            assert!(ops.fs.journals().unwrap().is_empty());
            assert!(!ops.fs.system_path(SPAM_POLICY).exists());
            let calls = runner.calls.lock().unwrap();
            assert_eq!(
                calls.iter().any(|call| call.program == "/usr/sbin/runuser"),
                target == POSTFIX
            );
            assert!(runner.live.lock().unwrap().enabled.is_empty());
        }
    }

    #[tokio::test]
    async fn large_map_can_be_removed_and_failed_reset_restores_the_scanner() {
        let (_temp, ops, runner) = policy_fixture();
        let path = |name| ops.fs.system_path(name);
        apply_policy(&ops, rated(1), deadline()).await.unwrap();
        let mut accounts = format!("{MANAGED}# rate=10\n");
        for index in 0..1_000 {
            writeln!(accounts, "site-{index}.example.net alice").unwrap();
        }
        let generation = map_generation(&accounts);
        writeln!(accounts, "_lpanel_generation {generation}").unwrap();
        assert!(accounts.len() > 16_384);
        fs::write(path(SPAM_ACCOUNTS), &accounts).unwrap();
        let baseline = fs::read(path(POSTFIX)).unwrap();
        for point in [
            "rspamd boot",
            "smtp verification",
            "rspamd stop",
            "redis stop",
        ] {
            *runner.fail.lock().unwrap() = Some(point);
            assert!(
                apply_policy(&ops, reset(2), deadline()).await.is_err(),
                "{point}"
            );
            assert_eq!(fs::read(path(POSTFIX)).unwrap(), baseline);
            assert_eq!(fs::read_to_string(path(SPAM_ACCOUNTS)).unwrap(), accounts);
            assert_eq!(read_policy(&ops.fs).unwrap().revision, 1);
            assert_eq!(
                read_reset(&ops.fs).unwrap().map(|receipt| receipt.revision),
                None
            );
            assert!(ops.fs.journals().unwrap().is_empty(), "{point}");
            let live = runner.live.lock().unwrap();
            for unit in [RSPAMD, REDIS_SERVICE] {
                assert!(live.enabled.contains(unit));
                assert!(live.active.contains(unit));
            }
        }

        let unrated = SpamPolicyRevision {
            revision: 2,
            reset_id: None,
            policy: SpamPolicy {
                enabled: true,
                ..SpamPolicy::default()
            },
        };
        apply_policy(&ops, unrated, deadline()).await.unwrap();
        assert!(!path(SPAM_ACCOUNTS).exists());
        assert!(!runner.live.lock().unwrap().enabled.contains(REDIS_SERVICE));
        fs::write(path(SPAM_ACCOUNTS), &accounts).unwrap();
        let result = apply_policy(&ops, reset(3), deadline()).await.unwrap();
        assert_eq!(result, receipt(3, reset(3).reset_id.as_deref()));
        assert_eq!(
            apply_policy(&ops, reset(3), deadline()).await.unwrap(),
            result
        );
        assert_eq!(
            spam_status(&ops, &Map::new(), deadline()).await.unwrap(),
            result
        );
        assert_eq!(read_reset(&ops.fs).unwrap().unwrap().revision, 3);
        assert!(!path(SPAM_POLICY).exists());
        assert!(!path(SPAM_ACCOUNTS).exists());
        assert!(!path(ENABLED).exists());
        assert!(runner.live.lock().unwrap().enabled.is_empty());
        assert!(runner.live.lock().unwrap().active.is_empty());
        // A release rollback can restore an older API database revision.
        assert_eq!(
            apply_policy(&ops, rated(1), deadline()).await.unwrap(),
            receipt(1, None)
        );
    }

    #[tokio::test]
    async fn boot_recovery_restores_policy_and_boot_links_before_live_verification() {
        use crate::config_txn::{recover, recover_smtp_policy_on_start};

        for (point, started) in [
            ("validate", false),
            ("rspamd boot", true),
            ("smtp verification", true),
        ] {
            let (_temp, ops, runner) = policy_fixture();
            apply_policy(&ops, rated(1), deadline()).await.unwrap();
            let path = |name| ops.fs.system_path(name);
            let baseline = fs::read(path(POSTFIX)).unwrap();
            *runner.crash.lock().unwrap() = Some(point);
            let worker = tokio::spawn({
                let ops = ops.clone();
                async move { apply_policy(&ops, reset(2), deadline()).await }
            });
            assert!(worker.await.unwrap_err().is_panic());
            assert!(path(SMTP_POLICY_JOURNAL).exists());
            assert_eq!(
                read_reset(&ops.fs).unwrap().map(|receipt| receipt.revision),
                None
            );
            fs::write(path(BOOT), "6fd87d10-a810-4490-8522-4a56c6d04db8\n").unwrap();
            runner.calls.lock().unwrap().clear();
            {
                let mut live = runner.live.lock().unwrap();
                live.active.clear();
                live.postfix = None;
            }
            recover_smtp_policy_on_start(&ops.fs, runner.as_ref())
                .await
                .unwrap();
            assert_eq!(fs::read(path(POSTFIX)).unwrap(), baseline);
            assert_eq!(path(SMTP_POLICY_JOURNAL).exists(), started);
            let calls = runner.calls.lock().unwrap().clone();
            assert!(!calls.iter().any(|call| {
                call.program == "/usr/sbin/runuser"
                    || call.program == "/usr/sbin/postfix"
                    || call.program == SYSTEMCTL && call.args[0] != "--root=/"
            }));
            // Systemd can now start the daemons. Agent recovery still requires
            // a live SMTP proof before retiring an interrupted apply journal.
            runner.live.lock().unwrap().postfix = Some(runner.banner());
            if started {
                *runner.fail.lock().unwrap() = Some("smtp verification");
                let report = recover(ops.fs.clone(), runner.clone()).await;
                assert!(!report.service_errors.is_empty());
                assert!(path(SMTP_POLICY_JOURNAL).exists());
            }
            recover(ops.fs.clone(), runner.clone()).await;
            assert!(ops.fs.journals().unwrap().is_empty(), "{point}");
            assert_eq!(read_policy(&ops.fs).unwrap().revision, 1);
            assert_eq!(
                read_reset(&ops.fs).unwrap().map(|receipt| receipt.revision),
                None
            );
        }
    }

    #[tokio::test]
    async fn interrupted_commit_does_not_make_an_uncommitted_reset_look_applied() {
        use crate::{config_txn::recover, fs_root::TransactionWrite};
        let (_temp, ops, runner) = policy_fixture();
        apply_policy(&ops, rated(1), deadline()).await.unwrap();
        let mut writes = 0;
        ops.fs.on_transaction_write(move |path, step| {
            if path == Path::new(SMTP_POLICY_JOURNAL) && step == TransactionWrite::Write {
                writes += 1;
                if writes == 3 {
                    return Err(io::Error::other("simulated failure recording reset commit"));
                }
            }
            Ok(())
        });
        assert!(apply_policy(&ops, reset(2), deadline()).await.is_err());
        assert_eq!(
            read_reset(&ops.fs).unwrap().map(|receipt| receipt.revision),
            None
        );
        recover(ops.fs.clone(), runner.clone()).await;
        assert_eq!(
            spam_status(&ops, &Map::new(), deadline()).await.unwrap(),
            receipt(1, None)
        );
        assert_eq!(
            read_reset(&ops.fs).unwrap().map(|receipt| receipt.revision),
            None
        );
        assert!(ops.fs.journals().unwrap().is_empty());
    }
    #[tokio::test]
    async fn a_committed_reset_finishes_publishing_its_receipt_after_interruption() {
        use crate::{config_txn::recover, fs_root::TransactionWrite};
        let (_temp, ops, runner) = policy_fixture();
        apply_policy(&ops, rated(1), deadline()).await.unwrap();
        let mut injected = false;
        ops.fs.on_transaction_write(move |path, step| {
            if path == Path::new(SPAM_RESET_RECEIPT)
                && step == TransactionWrite::SyncFile
                && !injected
            {
                injected = true;
                return Err(io::Error::other("interrupted publishing reset receipt"));
            }
            Ok(())
        });
        assert!(apply_policy(&ops, reset(2), deadline()).await.is_err());
        assert!(ops.fs.system_path(SMTP_POLICY_JOURNAL).exists());
        assert!(!ops.fs.system_path(SPAM_POLICY).exists());
        recover(ops.fs.clone(), runner.clone()).await;
        assert_eq!(
            spam_status(&ops, &Map::new(), deadline()).await.unwrap(),
            receipt(2, reset(2).reset_id.as_deref())
        );
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}
