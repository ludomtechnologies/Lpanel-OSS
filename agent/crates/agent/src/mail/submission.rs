use std::{
    collections::BTreeMap,
    fmt::Write,
    io::{self, Read},
    path::Path,
    time::Duration,
};

use lpanel_proto::validate::{LIST_DOMAIN, MailDomain};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::{
    command::{Command, CommandRunner},
    config_txn::{ConfigError, run_before_deadline},
    fs_root::{FsRoot, Owner},
};

pub(crate) const ACTIVE: &str = "/etc/postfix/lpanel-submission-active";
pub(crate) const SENDERS: &str = "/etc/postfix/lpanel-sender-login";
pub(crate) const POLICY_SOCKET: &str = "/var/spool/postfix/private/lpanel-submission";
pub(crate) const BEGIN: &str = "# BEGIN LPANEL SMTP SUBMISSION";
const END: &str = "# END LPANEL SMTP SUBMISSION";
pub(crate) const POLICY: &str = "lpanel-submission unix - n n - 144 spawn user=lpanel argv=/opt/lpanel/current/venv/bin/python -I -m lpanel.mail_submission";
pub(crate) const PROBE_LOGIN: &str = "lpanel-submission-probe@lpanel-list.invalid";
pub(crate) const MILTER: &str = "{ unix:private/lpanel-submission, protocol=6, default_action=tempfail, connect_timeout=3s, command_timeout=5s, content_timeout=5s }";
const PROBE_PASSWORD: &str = "/var/lib/lpanel-agent/submission-probe";
const LISTENERS: [(&str, u16, &str); 4] = [
    ("0.0.0.0:587", 587, "no"),
    ("[::]:587", 587, "no"),
    ("0.0.0.0:465", 465, "yes"),
    ("[::]:465", 465, "yes"),
];

pub(crate) fn service_override(name: &str) -> bool {
    LISTENERS.iter().any(|(service, _, _)| {
        name.strip_prefix(service)
            .is_some_and(|rest| rest.starts_with("/inet/"))
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sender<'a> {
    pub(super) login: String,
    account: &'a str,
    version: String,
}

impl Sender<'_> {
    pub(super) fn probe() -> Sender<'static> {
        Sender {
            login: PROBE_LOGIN.into(),
            account: PROBE_LOGIN,
            version: "probe".into(),
        }
    }
}

pub(super) fn senders<'a>(
    domains: impl Iterator<Item = &'a MailDomain> + Clone,
) -> BTreeMap<String, Sender<'a>> {
    let domains = domains.filter(|domain| domain.domain != LIST_DOMAIN);
    let mut senders = BTreeMap::new();
    for domain in domains.clone() {
        for mailbox in &domain.mailboxes {
            let login = format!("{}@{}", mailbox.local, domain.domain);
            senders.insert(
                login.clone(),
                Sender {
                    login,
                    account: &domain.user,
                    version: {
                        let mut hash = digest::Context::new(&digest::SHA256);
                        hash.update(mailbox.id.as_bytes());
                        hash.update(mailbox.password_hash.as_bytes());
                        data_encoding::HEXLOWER.encode(hash.finish().as_ref())
                    },
                },
            );
        }
    }
    for domain in domains {
        for forwarder in &domain.forwarders {
            let destination = forwarder.destination.to_ascii_lowercase();
            // Delivery permissions alone don't authorize a different account
            // to use this domain. Only direct aliases of that account's mailboxes qualify.
            if let Some(sender) = senders.get(&destination)
                && sender.login == destination
                && sender.account == domain.user
            {
                senders.insert(
                    format!("{}@{}", forwarder.local, domain.domain),
                    Sender {
                        login: destination,
                        account: &domain.user,
                        version: sender.version.clone(),
                    },
                );
            }
        }
    }
    let mut versions = BTreeMap::new();
    for (address, sender) in &senders {
        let hash = versions.entry(&sender.login).or_insert_with(|| {
            let mut hash = digest::Context::new(&digest::SHA256);
            hash.update(sender.version.as_bytes());
            hash
        });
        hash.update(&(address.len() as u64).to_be_bytes());
        hash.update(address.as_bytes());
    }
    let versions: BTreeMap<_, _> = versions
        .into_iter()
        .map(|(login, hash)| {
            (
                login.clone(),
                data_encoding::HEXLOWER.encode(hash.finish().as_ref()),
            )
        })
        .collect();
    for sender in senders.values_mut() {
        sender.version.clone_from(&versions[&sender.login]);
    }
    senders
}

pub(crate) struct ProbePassword(Zeroizing<String>);

impl ProbePassword {
    fn generate() -> Result<Self, ConfigError> {
        let mut secret = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(secret.as_mut())
            .map_err(|_| ConfigError::PostfixRoutesUnconfirmed)?;
        Ok(Self(Zeroizing::new(
            data_encoding::HEXLOWER.encode(secret.as_ref()),
        )))
    }

    pub(crate) fn load(fs: &FsRoot) -> Result<Self, ConfigError> {
        let path = Path::new(PROBE_PASSWORD);
        let mut body = Zeroizing::new(String::new());
        fs.open_trusted_file(path, 0o177)
            .and_then(|file| file.take(65).read_to_string(&mut body))
            .map_err(|source| ConfigError::File {
                action: "read SMTP verification credential",
                path: path.to_owned(),
                source,
            })?;
        if body.len() != 64 || !body.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ConfigError::PostfixRoutesUnconfirmed);
        }
        Ok(Self(body))
    }

    pub(crate) fn load_or_create(fs: &FsRoot, owner: Owner) -> Result<Self, ConfigError> {
        match Self::load(fs) {
            Err(ConfigError::File { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                let path = Path::new(PROBE_PASSWORD);
                let password = Self::generate()?;
                fs.write_atomic(path, password.0.as_bytes(), 0o600, owner)
                    .map_err(|source| ConfigError::File {
                        action: "store SMTP verification credential",
                        path: path.to_owned(),
                        source,
                    })?;
                Ok(password)
            }
            result => result,
        }
    }

    pub(crate) fn passdb_row(&self) -> String {
        let digest = digest::digest(&digest::SHA256, self.0.as_bytes());
        let hash = data_encoding::BASE64.encode(digest.as_ref());
        format!("{PROBE_LOGIN}:{{SHA256}}{hash}\n")
    }
}

pub(crate) fn generation(path: &str) -> Option<&str> {
    super::is_route_generation(SENDERS, path).then(|| &path[SENDERS.len() + 1..])
}

pub(crate) fn active_map(config: &str) -> Result<Option<String>, ConfigError> {
    let value = super::spam::postfix_value(config, "smtpd_sender_login_maps", "");
    let Some(path) = value.strip_prefix("proxy:texthash:") else {
        return Ok(None);
    };
    if !path.starts_with(SENDERS) {
        return Ok(None);
    }
    generation(path).ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
    Ok(Some(path.to_owned()))
}

pub(crate) fn host(config: &str) -> Result<String, ConfigError> {
    config
        .lines()
        .find_map(|line| line.strip_prefix("# lpanel-submission-host = "))
        .and_then(|host| lpanel_proto::validate::normalize_domain(host).ok())
        .ok_or(ConfigError::PostfixRoutesUnconfirmed)
}

pub(super) fn master(existing: &str, cert: &str, key: &str) -> Option<String> {
    let mut config = disabled_master(existing)?;
    if config.lines().any(|line| {
        line.split_whitespace().next() == Some("lpanel-submission") || managed_listener(line)
    }) {
        return None;
    }
    writeln!(config, "\n\n{BEGIN}\n{POLICY}").ok()?;
    for (service, port, wrapper) in LISTENERS {
        writeln!(config, "{service} inet n - y - 32 smtpd").ok()?;
        for (name, value) in overrides(port, wrapper, cert, key) {
            writeln!(config, "  -o {{{name} = {value}}}").ok()?;
        }
    }
    writeln!(config, "{END}").ok()?;
    Some(config)
}

pub(crate) fn disabled_master(existing: &str) -> Option<String> {
    super::render::remove_block(existing, BEGIN, END)
}

pub(crate) fn managed_listener(line: &str) -> bool {
    let mut fields = line.split_whitespace();
    let name = fields.next().and_then(|name| name.rsplit(':').next());
    fields.next() == Some("inet")
        && matches!(
            name,
            Some("465" | "587" | "submission" | "submissions" | "smtps")
        )
}

fn overrides(port: u16, wrapper: &str, cert: &str, key: &str) -> Vec<(&'static str, String)> {
    let mut values = [
        ("smtpd_tls_security_level", "encrypt"),
        ("smtpd_tls_wrappermode", wrapper),
        ("smtpd_tls_auth_only", "yes"),
        ("smtpd_tls_cert_file", cert),
        ("smtpd_tls_key_file", key),
        ("smtpd_tls_chain_files", ""),
        ("smtpd_sasl_auth_enable", "yes"),
        ("smtpd_sasl_type", "dovecot"),
        ("smtpd_sasl_path", "private/lpanel-auth"),
        ("smtpd_sasl_security_options", "noanonymous"),
        ("smtpd_sasl_tls_security_options", "noanonymous"),
        ("smtpd_authorized_xclient_hosts", ""),
        ("smtpd_authorized_xforward_hosts", ""),
        ("smtpd_upstream_proxy_protocol", ""),
        (
            "smtpd_sender_restrictions",
            "",
        ),
        (
            "smtpd_relay_restrictions",
            "permit_sasl_authenticated, reject",
        ),
        (
            "smtpd_recipient_restrictions",
            "reject_non_fqdn_recipient, reject_unknown_recipient_domain",
        ),
        ("smtpd_client_restrictions", ""),
        ("smtpd_helo_restrictions", ""),
        ("smtpd_timeout", "20s"),
        ("smtpd_per_request_deadline", "yes"),
        ("smtpd_starttls_timeout", "10s"),
        ("smtpd_client_auth_rate_limit", "10"),
        ("smtpd_client_connection_count_limit", "8"),
        ("smtpd_client_event_limit_exceptions", ""),
        // Match the policy's per-mailbox hourly allowance so clients receive
        // Postfix's normal per-message recipient limit for larger batches.
        ("smtpd_recipient_limit", "100"),
        ("smtpd_milter_maps", ""),
        ("smtpd_proxy_filter", ""),
        ("receive_override_options", ""),
        ("milter_macro_daemon_name", "$lpanel_submission_context"),
        (
            "milter_mail_macros",
            "i {auth_type} {auth_authen} {auth_author} {mail_addr} {mail_host} {mail_mailer} {client_addr} {cipher} {daemon_name}",
        ),
        ("smtpd_milters", "$lpanel_submission_milters"),
        ("milter_end_of_data_macros", "i"),
        ("milter_rcpt_macros", "{rcpt_addr} {rcpt_mailer}"),
        ("smtpd_client_ipv4_prefix_length", "32"),
        ("smtpd_client_ipv6_prefix_length", "84"),
        ("smtpd_end_of_data_restrictions", ""),
    ]
    .map(|(name, value)| (name, value.to_owned()))
    .to_vec();
    values.push(("syslog_name", format!("postfix/submission-{port}")));
    values
}

pub(crate) fn verify_overrides(output: &str, master: &str) -> Result<(), ConfigError> {
    let result: BTreeMap<_, _> = output
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once('=')?;
            Some((name.trim(), value.trim()))
        })
        .collect();
    for (service, port, wrapper) in LISTENERS {
        let prefix = format!("{service}/inet/");
        let get = |name| result.get(format!("{prefix}{name}").as_str()).copied();
        let cert = get("smtpd_tls_cert_file").ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
        let key = get("smtpd_tls_key_file").ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
        // The certificate paths are derived by the agent. Match them against
        // the rendered candidate as well as checking the parsed Postfix overrides.
        if cert.is_empty()
            || key.is_empty()
            || !master.contains(&format!("{{smtpd_tls_cert_file = {cert}}}"))
            || !master.contains(&format!("{{smtpd_tls_key_file = {key}}}"))
            || overrides(port, wrapper, cert, key)
                .iter()
                .any(|(name, value)| get(name) != Some(value.as_str()))
            || result
                .keys()
                .filter(|name| name.starts_with(&prefix))
                .count()
                != overrides(port, wrapper, cert, key).len()
        {
            return Err(ConfigError::PostfixRoutesUnconfirmed);
        }
    }
    Ok(())
}

pub(crate) fn verify_services(output: &str, enabled: bool) -> Result<(), ConfigError> {
    for (service_name, _, _) in LISTENERS {
        let service = output
            .lines()
            .find(|line| line.split_whitespace().take(2).eq([service_name, "inet"]));
        if enabled
            && !service.is_some_and(|line| {
                line.split_whitespace().take(8).eq([
                    service_name,
                    "inet",
                    "n",
                    "-",
                    "y",
                    "-",
                    "32",
                    "smtpd",
                ])
            })
        {
            return Err(ConfigError::PostfixRoutesUnconfirmed);
        }
    }
    let policy = output
        .lines()
        .any(|line| line.split_whitespace().eq(POLICY.split_whitespace()));
    if enabled != policy {
        return Err(ConfigError::PostfixRoutesUnconfirmed);
    }
    Ok(())
}

pub(crate) async fn probe(
    runner: &dyn CommandRunner,
    host: &str,
    generation: &str,
    password: ProbePassword,
    policy: Option<(&str, Option<super::spam::ScannerProbe<'_>>)>,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let mut command = probe_command(host).args([generation, PROBE_LOGIN]);
    let mut input = Zeroizing::new(password.0.as_bytes().to_vec());
    if let Some((banner, scanner)) = policy {
        command = command.args([banner]);
        if let Some(scanner) = scanner {
            command = command.args([scanner.recipient, scanner.generation, scanner.map]);
            input.push(b'\n');
            input.extend_from_slice(scanner.key.as_bytes());
        }
    }
    let command = command.input(input);
    run_before_deadline(runner, &command, "verify live SMTP submission", deadline).await?;
    Ok(())
}

pub(crate) async fn verify_published(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    policy: Option<(&str, Option<super::spam::ScannerProbe<'_>>)>,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let config = super::read_probe_file(fs, super::POSTFIX)?;
    let Some(map) = active_map(&config)? else {
        return Ok(());
    };
    let master = super::read_probe_file(fs, super::POSTFIX_MASTER)?;
    if !master.lines().any(|line| line == BEGIN) {
        return verify_closed(runner, deadline).await;
    }
    let current = generation(&map).ok_or(ConfigError::PostfixRoutesUnconfirmed)?;
    probe(
        runner,
        &host(&config)?,
        current,
        ProbePassword::load(fs)?,
        policy,
        deadline,
    )
    .await
}

pub(crate) async fn verify_closed(
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let command = probe_command("--closed");
    run_before_deadline(
        runner,
        &command,
        "verify SMTP submission listeners closed",
        deadline,
    )
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct Listeners(BTreeMap<String, String>);

impl Listeners {
    pub(crate) fn foreign(&self) -> Option<&str> {
        self.0
            .iter()
            .find_map(|(endpoint, owner)| (owner != "postfix").then_some(endpoint.as_str()))
    }
}

pub(crate) async fn listeners(
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<Listeners, ConfigError> {
    let command = probe_command("--listeners");
    let output = run_before_deadline(
        runner,
        &command,
        "inspect SMTP submission port owners",
        deadline,
    )
    .await?;
    serde_json::from_slice(&output.stdout).map_err(|_| ConfigError::PostfixRoutesUnconfirmed)
}

fn probe_command(host: &str) -> Command {
    Command::new("/usr/bin/python3", Duration::from_secs(8))
        .args(["-I", "-c", include_str!("submission_probe.py"), host])
        .clear_environment()
}

pub(crate) fn active_exists(fs: &FsRoot) -> io::Result<bool> {
    fs.path_exists(Path::new(ACTIVE))
}
