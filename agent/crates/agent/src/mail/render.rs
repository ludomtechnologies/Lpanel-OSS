use std::{
    collections::{BTreeMap, HashSet},
    fmt::Write,
};

use lpanel_proto::validate::{
    FilterAction, FilterComparison, FilterHeader, LIST_DOMAIN, MailDomain, Mailbox,
};

use super::{DROP_HEADERS, spam::PROBE_MAP_VARIABLE};

pub(crate) const DOVECOT: &str = "/etc/dovecot/dovecot.conf";
pub(crate) const LEGACY_PASSWD: &str = "/etc/dovecot/lpanel-users";
pub(crate) const PASSWD: &str = "/etc/dovecot/lpanel-passdb";
pub(crate) const USERDB: &str = "/etc/dovecot/lpanel-userdb";
pub(crate) const SIEVE_DIR: &str = "/etc/dovecot/lpanel-sieve";
pub(crate) const SIEVE_CURRENT: &str = "/etc/dovecot/lpanel-sieve/current";
pub(crate) const POSTFIX: &str = "/etc/postfix/main.cf";
pub(crate) const POSTFIX_MASTER: &str = "/etc/postfix/master.cf";
pub(crate) const DOMAINS: &str = "/etc/postfix/lpanel-domains";
pub(crate) const MAILBOXES: &str = "/etc/postfix/lpanel-mailboxes";
pub(crate) const ALIASES: &str = "/etc/postfix/lpanel-aliases";
pub(crate) const TRANSPORTS: &str = "/etc/postfix/lpanel-transports";
pub(crate) const ADMISSION: &str = "/etc/postfix/lpanel-admission";
pub(crate) const SPLIT_ACCESS: &str = "/etc/postfix/lpanel-split-access";
pub(crate) const HOME: &str = "/var/vmail";
pub(crate) const MANAGED_POSTFIX: &str = "# BEGIN LPANEL MAIL HOSTING";
const END: &str = "# END LPANEL MAIL HOSTING";
const SUPERSEDED: &str = "# Superseded by Lpanel mail hosting: ";
const ADMISSION_MARKER: &str = "lpanel_mail_admission";
const LIST_BEGIN: &str = "# BEGIN LPANEL LIST TRANSPORT";
const LIST_END: &str = "# END LPANEL LIST TRANSPORT";
pub(crate) const LIST_SERVICE: &str = "lpanel-list unix - n n - 4 pipe flags=Xhu user=lpanel null_sender=<> argv=/opt/lpanel/current/venv/bin/python -I -m lpanel.mail_list_pipe ${recipient} ${sender} ${queue_id}";

pub(crate) fn admission_service(generation: &str) -> String {
    // Keep the full spool socket path within sockaddr_un.sun_path.
    format!("lpanel-admit-{}", &generation[..24])
}

pub(crate) fn admission_master(generation: &str) -> String {
    format!(
        "{} unix - n n - 0 spawn user=lpanel argv=/opt/lpanel/current/venv/bin/python -I -m lpanel.mail_admission {generation}",
        admission_service(generation)
    )
}

pub(super) fn postfix_master(
    existing: &str,
    lists: bool,
    admission: Option<&str>,
) -> Option<String> {
    let mut config = remove_block(existing, LIST_BEGIN, LIST_END)?;
    if config.lines().any(|line| {
        !line.starts_with(char::is_whitespace)
            && line
                .split_whitespace()
                .next()
                .is_some_and(|name| name == "lpanel-list" || name.starts_with("lpanel-admit-"))
    }) {
        return None;
    }
    if let Some(generation) = admission {
        writeln!(config, "\n\n{LIST_BEGIN}").ok()?;
        if lists {
            writeln!(config, "{LIST_SERVICE}").ok()?;
        }
        writeln!(config, "{}\n{LIST_END}", admission_master(generation)).ok()?;
    } else {
        config.push('\n');
    }
    Some(config)
}

pub(super) fn remove_block(existing: &str, begin: &str, end: &str) -> Option<String> {
    match (existing.split_once(begin), existing.contains(end)) {
        (None, false) => Some(existing.trim_end().to_owned()),
        (Some((before, block)), true) => {
            let (managed, after) = block.split_once(end)?;
            if managed.contains(begin) || after.contains(begin) || after.contains(end) {
                return None;
            }
            Some(
                format!("{}\n{}", before.trim_end(), after.trim())
                    .trim_end()
                    .to_owned(),
            )
        }
        _ => None,
    }
}

fn postfix_parameter(line: &str) -> Option<&str> {
    if line.starts_with('#') || line.starts_with(char::is_whitespace) {
        return None;
    }
    line.split_once('=').map(|(key, _)| key.trim_end())
}

pub(super) fn restore_hosted_assignments(config: &str) -> String {
    config
        .split_inclusive('\n')
        .map(|line| line.strip_prefix(SUPERSEDED).unwrap_or(line))
        .collect()
}

pub(super) fn suppress_hosted_duplicates(config: String) -> String {
    let Some((before, rest)) = config.split_once(MANAGED_POSTFIX) else {
        return config;
    };
    let Some((managed, after)) = rest.split_once(END) else {
        return config;
    };
    let owned: HashSet<_> = managed
        .lines()
        .filter_map(postfix_parameter)
        .chain([ADMISSION_MARKER])
        .collect();
    let mut result = String::with_capacity(config.len());
    let append_outside = |part: &str, output: &mut String| {
        let mut superseded = false;
        for line in part.split_inclusive('\n') {
            let body = line.trim_start();
            // Comments and blank lines do not end a Postfix continuation.
            if !body.is_empty() && !body.starts_with('#') {
                if !line.starts_with(char::is_whitespace) {
                    superseded = postfix_parameter(line).is_some_and(|key| owned.contains(key));
                }
                if superseded {
                    output.push_str(SUPERSEDED);
                }
            }
            output.push_str(line);
        }
    };
    append_outside(before, &mut result);
    result.push_str(MANAGED_POSTFIX);
    result.push_str(managed);
    result.push_str(END);
    append_outside(after, &mut result);
    result
}

pub(super) fn submission_config(config: &str, map: &str, host: &str) -> Option<String> {
    let routes = active_routes(config)?.unwrap_or_default();
    let filters = submission_milters(
        config,
        admission_generation(&routes),
        super::spam::has_probe_routes(config),
    )?;
    let generation = super::submission::generation(map)?;
    let context = match admission_generation(&routes) {
        Some(routes) => format!("{generation}.{routes}"),
        None => generation.to_owned(),
    };
    let (before, after) = config.split_once(END)?;
    let before = restore_hosted_assignments(before);
    Some(suppress_hosted_duplicates(format!(
        "{before}# lpanel-submission-host = {host}\nsmtpd_sasl_auth_enable = no\nsmtpd_sender_login_maps = proxy:texthash:{map}\nlpanel_submission_milters = {filters}\nlpanel_submission_context = {context}\n{END}{after}"
    )))
}

#[derive(Clone, Copy)]
pub(super) enum DovecotVersion {
    V23,
    V24,
}

pub(super) fn postfix_config(
    existing: &str,
    generation: &str,
    tracking_sequence: u64,
    extended_routes: bool,
    lists: bool,
) -> Option<String> {
    const BEGIN: &str = MANAGED_POSTFIX;
    // Re-read inherited settings so repeated publications preserve operator maps
    // and milters, even when their original assignments were commented out.
    let mut config = restore_hosted_assignments(&remove_block(existing, BEGIN, END)?);
    let probe = if super::spam::has_probe_routes(existing) {
        format!(" {PROBE_MAP_VARIABLE}")
    } else {
        String::new()
    };
    let tracking = if tracking_sequence > 0 {
        format!(
            "syslog_name = {}\n",
            super::tracking::syslog_name(tracking_sequence)
        )
    } else {
        String::new()
    };
    let transport = if extended_routes {
        let original = super::spam::operator_transport_maps(&config);
        format!(
            "lpanel_mail_delivery_routes = proxy:texthash:{TRANSPORTS}.{generation}\ntransport_maps = {probe} $lpanel_mail_delivery_routes {original}\n",
        )
    } else if !probe.is_empty() {
        let original = super::spam::operator_transport_maps(&config);
        format!("transport_maps = {probe} {original}\n")
    } else {
        String::new()
    };
    let admission = if extended_routes {
        let milters = smtpd_milters(
            &config,
            Some(generation),
            super::spam::has_probe_routes(existing),
        )?;
        let local_milters = super::spam::postfix_value(&config, "non_smtpd_milters", "");
        let local_milters = format!("{local_milters} {}", admission_milter(generation));
        format!(
            "# {ADMISSION_MARKER} = {ADMISSION}.{generation}\n\
             lpanel_split_access = proxy:regexp:{SPLIT_ACCESS}.{generation}\n\
             smtpd_milters = {milters}\nnon_smtpd_milters = {}\n\
             milter_end_of_data_macros = i {}\nmilter_rcpt_macros = {{rcpt_addr}} {{rcpt_mailer}} {}\n",
            local_milters.trim_start(),
            super::spam::postfix_value(&config, "milter_end_of_data_macros", ""),
            super::spam::postfix_value(&config, "milter_rcpt_macros", "i {rcpt_host}"),
        )
    } else if super::spam::has_probe_routes(existing) {
        format!("smtpd_milters = {}\n", smtpd_milters(&config, None, true)?)
    } else {
        String::new()
    };
    let list_limit = if lists {
        "lpanel-list_destination_recipient_limit = 1\n"
    } else {
        ""
    };
    let split = if extended_routes {
        "address_verify_transport_maps = $transport_maps\n\
         address_verify_negative_cache = no\n\
         unverified_recipient_reject_code = 550\n"
    } else {
        ""
    };
    let verify = if extended_routes {
        "check_recipient_access $lpanel_split_access, "
    } else {
        ""
    };
    write!(
        config,
        "\n\n{BEGIN}\n\
        inet_interfaces = all\n\
        mynetworks = 127.0.0.1/32, [::1]/128\n\
        smtpd_relay_restrictions = {verify}permit_mynetworks, reject_unauth_destination\n\
        smtpd_reject_unlisted_recipient = yes\n\
        {DROP_HEADERS}\n\
        smtpd_tls_security_level = may\n\
        recipient_delimiter = +\n\
        virtual_mailbox_domains = proxy:texthash:{DOMAINS}.{generation}{probe}\n\
        virtual_mailbox_maps = proxy:texthash:{MAILBOXES}.{generation}{probe}\n\
        virtual_alias_maps = proxy:texthash:{ALIASES}.{generation}\n\
        {transport}{admission}{split}{list_limit}\
        authorized_mailq_users = root\n\
        authorized_submit_users = root, lpanel, postfix, lpanel-account\n\
        enable_long_queue_ids = yes\n\
        {tracking}\
        virtual_alias_domains =\n\
        virtual_transport = lmtp:unix:private/lpanel-lmtp\n\
        {END}\n"
    )
    .ok()?;
    Some(suppress_hosted_duplicates(config))
}

pub(crate) const ROUTE_BASES: [&str; 6] = [
    DOMAINS,
    MAILBOXES,
    ALIASES,
    TRANSPORTS,
    ADMISSION,
    SPLIT_ACCESS,
];
pub(crate) const POSTFIX_MAPS: usize = 4;

pub(crate) fn prepared_postfix_config(
    config: &str,
    transport: Option<&str>,
    prepared: &str,
) -> String {
    if let Some(transport) = transport {
        return config.replace(
            &format!("lpanel_mail_delivery_routes = proxy:texthash:{transport}\n"),
            &format!("lpanel_mail_delivery_routes = proxy:texthash:{prepared}\n"),
        );
    }
    let maps = super::spam::postfix_value(config, "transport_maps", "");
    // Put the staged map ahead of inherited maps, so withdrawn domains
    // cannot fall through to their MX while the update is in progress.
    let Some((before, rest)) = config.split_once(MANAGED_POSTFIX) else {
        return config.to_owned();
    };
    let Some((managed, after)) = rest.split_once(END) else {
        return config.to_owned();
    };
    let managed: String = managed
        .split_inclusive('\n')
        .filter(|line| postfix_parameter(line) != Some("transport_maps"))
        .collect();
    suppress_hosted_duplicates(format!(
        "{before}{MANAGED_POSTFIX}{managed}\
         lpanel_mail_delivery_routes = proxy:texthash:{prepared}\n\
         transport_maps = $lpanel_mail_delivery_routes {maps}\n{END}{after}"
    ))
}

fn admission_milter(generation: &str) -> String {
    format!(
        "{{ unix:private/{}, protocol=6, default_action=tempfail, connect_timeout=5s, command_timeout=10s, content_timeout=15s }}",
        admission_service(generation)
    )
}

pub(super) fn smtpd_milters(config: &str, generation: Option<&str>, spam: bool) -> Option<String> {
    smtpd_filter_chain(config, generation, spam, false)
}

pub(super) fn submission_milters(
    config: &str,
    generation: Option<&str>,
    spam: bool,
) -> Option<String> {
    smtpd_filter_chain(config, generation, spam, true)
}

fn smtpd_filter_chain(
    config: &str,
    generation: Option<&str>,
    spam: bool,
    submission: bool,
) -> Option<String> {
    let operator = restore_hosted_assignments(&remove_block(config, MANAGED_POSTFIX, END)?);
    let mut filters = super::spam::operator_milters(&operator)?;
    if spam {
        write!(filters, " unix:{}", super::spam::MILTER).ok()?;
    }
    if submission {
        // The last filter owns both authorization and list admission.
        write!(filters, " {}", super::submission::MILTER).ok()?;
    } else if let Some(generation) = generation {
        write!(filters, " {}", admission_milter(generation)).ok()?;
    }
    Some(filters.trim_start().to_owned())
}

pub(crate) fn admission_generation(routes: &[String]) -> Option<&str> {
    routes
        .get(POSTFIX_MAPS)?
        .strip_prefix(ADMISSION)?
        .strip_prefix('.')
}

pub(crate) fn is_route_generation(base: &str, path: &str) -> bool {
    path.strip_prefix(base)
        .and_then(|suffix| suffix.strip_prefix('.'))
        .is_some_and(|suffix| {
            suffix.len() == 64
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

pub(crate) fn valid_routes(paths: &[String]) -> bool {
    matches!(paths.len(), 3..=6)
        && (paths.len() < 5 || is_route_generation(ADMISSION, &paths[4]))
        && (paths.len() < 6 || is_route_generation(SPLIT_ACCESS, &paths[5]))
        && ROUTE_BASES
            .iter()
            .zip(paths)
            .all(|(base, path)| path == base || is_route_generation(base, path))
}

pub(crate) fn active_routes(config: &str) -> Option<Option<Vec<String>>> {
    let Some((_, managed)) = config.split_once(MANAGED_POSTFIX) else {
        return Some(None);
    };
    let (managed, _) = managed.split_once(END)?;
    let names = [
        "virtual_mailbox_domains",
        "virtual_mailbox_maps",
        "virtual_alias_maps",
        "lpanel_mail_delivery_routes",
        ADMISSION_MARKER,
        "lpanel_split_access",
    ];
    let mut maps = Vec::new();
    for name in names {
        let line = managed.lines().find_map(|line| {
            // Older releases wrote the admission metadata as a parameter.
            let line = if name == ADMISSION_MARKER {
                line.strip_prefix("# ").unwrap_or(line)
            } else {
                line
            };
            let (key, value) = line.split_once('=')?;
            (key.trim() == name).then_some(value.trim())
        });
        if line.is_none() && (name.starts_with("lpanel_mail_") || name == "lpanel_split_access") {
            break;
        }
        let line = line?;
        let line = if name == ADMISSION_MARKER {
            line
        } else if name == "lpanel_split_access" {
            line.strip_prefix("proxy:regexp:")?
        } else {
            line.strip_prefix("proxy:texthash:")?
        };
        maps.push(
            line.strip_suffix(&format!(" {PROBE_MAP_VARIABLE}"))
                .unwrap_or(line)
                .to_owned(),
        );
    }
    valid_routes(&maps).then_some(Some(maps))
}

pub(super) struct Maps {
    pub(super) domains: String,
    pub(super) mailboxes: String,
    pub(super) aliases: String,
    pub(super) transports: String,
    pub(super) split_access: String,
    pub(super) passwd: String,
    pub(super) userdb: String,
}

pub(super) fn maps<'a>(
    domains: impl Iterator<Item = &'a MailDomain>,
    version: DovecotVersion,
    uid: u32,
    gid: u32,
) -> Result<Maps, std::fmt::Error> {
    let mut maps = Maps {
        domains: String::new(),
        mailboxes: String::new(),
        aliases: String::new(),
        transports: String::new(),
        split_access: String::new(),
        passwd: String::new(),
        userdb: String::new(),
    };
    let mut has_lists = false;
    for domain in domains
        .filter(|domain| !domain.is_empty() && !domain.domain.eq_ignore_ascii_case(LIST_DOMAIN))
    {
        let name = &domain.domain;
        writeln!(maps.domains, "{name} OK")?;
        let mut aliases = BTreeMap::new();
        for mailbox in &domain.mailboxes {
            let address = format!("{}@{name}", mailbox.local);
            writeln!(maps.mailboxes, "{address} OK")?;
            if domain.split_delivery.is_some() {
                writeln!(maps.transports, "{address} lmtp:unix:private/lpanel-lmtp")?;
            }
            let quota = match version {
                DovecotVersion::V23 => format!("quota_rule=*:storage={}M", mailbox.quota_mb),
                DovecotVersion::V24 => format!("quota_storage_size={}M", mailbox.quota_mb),
            };
            writeln!(
                maps.passwd,
                "{address}:{{ARGON2ID}}{}",
                mailbox.password_hash,
            )?;
            writeln!(
                maps.userdb,
                "{address}:*:{uid}:{gid}::{}::userdb_{quota}",
                mailbox_home(&domain.user, &mailbox.id)
            )?;
            // Identity entries take precedence over the wildcard, preserving
            // delivery to actual mailboxes on domains with a catch-all.
            aliases.insert(address.clone(), address);
        }
        if let Some(relay) = &domain.split_delivery {
            writeln!(maps.mailboxes, "@{name} OK")?;
            writeln!(maps.transports, "{name} smtp:[{relay}]:25")?;
        }
        for forwarder in &domain.forwarders {
            aliases.insert(
                format!("{}@{name}", forwarder.local),
                forwarder.destination.clone(),
            );
        }
        for list in &domain.lists {
            has_lists = true;
            aliases.insert(
                format!("{}@{name}", list.local),
                format!("{}-{}@{LIST_DOMAIN}", list.generation, list.id),
            );
        }
        if let Some(destination) = &domain.catch_all {
            aliases.insert(format!("@{name}"), destination.clone());
        }
        for (source, destination) in aliases {
            if domain.split_delivery.is_some() {
                let base = source.split_once('@').map_or("", |(base, _)| base);
                let local = base.replace('.', "\\.");
                let host = name.replace('.', "\\.");
                writeln!(maps.split_access, "/^{local}(\\+[^@]*)?@{host}$/ DUNNO")?;
            }
            writeln!(maps.aliases, "{source} {destination}")?;
        }
        if domain.split_delivery.is_some() {
            // A regexp map matches the complete recipient. A domain-only access
            // entry can also cover subdomains under some Postfix defaults.
            let host = name.replace('.', "\\.");
            writeln!(maps.split_access, "/@{host}$/ reject_unverified_recipient")?;
        }
    }
    if has_lists {
        writeln!(maps.transports, "{LIST_DOMAIN} lpanel-list:")?;
    }
    Ok(maps)
}

pub(super) fn mailbox_home(user: &str, id: &str) -> String {
    format!("{HOME}/{user}/{id}")
}

pub(super) fn dovecot(
    version: DovecotVersion,
    cert: &str,
    key: &str,
    host: &str,
    uid: u32,
) -> String {
    let protocols = format!(
        r#"protocols = imap pop3 lmtp
listen = *, ::
ssl = required
first_valid_uid = {uid}
last_valid_uid = {uid}
auth_mechanisms = plain login
recipient_delimiter = +
service auth {{
  vsz_limit = 2G
  unix_listener /var/spool/postfix/private/lpanel-auth {{
    mode = 0600
    user = postfix
  }}
}}
service auth-worker {{
  process_limit = 4
  vsz_limit = 2G
}}
service imap-login {{
  inet_listener imap {{
    port = 0
  }}
  inet_listener imaps {{
    port = 993
    ssl = yes
  }}
}}
service pop3-login {{
  inet_listener pop3 {{
    port = 0
  }}
  inet_listener pop3s {{
    port = 995
    ssl = yes
  }}
}}
service lmtp {{
  unix_listener /var/spool/postfix/private/lpanel-lmtp {{
    mode = 0600
    user = postfix
  }}
}}
postmaster_address = postmaster@{host}
"#
    );
    let settings = match version {
        DovecotVersion::V23 => format!(
            r#"disable_plaintext_auth = yes
ssl_cert = <{cert}
ssl_key = <{key}
mail_location = maildir:~/Maildir
mailbox_list_index = yes
auth_username_format = %Lu
passdb {{
  driver = passwd-file
  args = {PASSWD}
}}
userdb {{
  driver = passwd-file
  args = {USERDB}
}}
mail_plugins = quota
protocol imap {{
  mail_plugins = $mail_plugins imap_quota
}}
protocol lmtp {{
  mail_plugins = $mail_plugins sieve
  lmtp_rcpt_check_quota = yes
}}
plugin {{
  quota = count:Mailbox quota
  quota_vsizes = yes
  quota_grace = 0
  !include {SIEVE_CURRENT}/location.conf
}}
"#
        ),
        DovecotVersion::V24 => format!(
            r#"auth_allow_cleartext = no
ssl_server_cert_file = {cert}
ssl_server_key_file = {key}
mail_driver = maildir
mail_path = ~/Maildir
auth_username_format = %{{user | lower}}
passdb passwd-file {{
  passwd_file_path = {PASSWD}
}}
userdb passwd-file {{
  passwd_file_path = {USERDB}
}}
mail_plugins {{
  quota = yes
}}
quota "Mailbox quota" {{
  storage_grace = 0
}}
protocol imap {{
  mail_plugins {{
    imap_quota = yes
  }}
}}
protocol lmtp {{
  mail_plugins {{
    sieve = yes
  }}
  lmtp_rcpt_check_quota = yes
}}
!include {SIEVE_CURRENT}/location.conf
"#
        ),
    };
    let header = match version {
        DovecotVersion::V23 => "",
        DovecotVersion::V24 => "dovecot_config_version = 2.4.0\ndovecot_storage_version = 2.4.0\n",
    };
    format!("{header}# Managed by Lpanel mail hosting\n{protocols}{settings}")
}

pub(super) fn sieve_location(version: DovecotVersion) -> String {
    match version {
        DovecotVersion::V23 => format!("sieve = file:{SIEVE_CURRENT}/%d/%n.sieve\n"),
        DovecotVersion::V24 => format!(
            "sieve_script personal {{\n  path = {SIEVE_CURRENT}/%{{user | domain}}/%{{user | username}}.sieve\n}}\n"
        ),
    }
}

pub(super) fn sieve(mailbox: &Mailbox) -> Result<Option<String>, std::fmt::Error> {
    let spam = mailbox.spam.as_ref().filter(|spam| spam.move_to_junk);
    if spam.is_none() && mailbox.vacation.is_none() && mailbox.filters.is_empty() {
        return Ok(None);
    }
    let mut script = String::new();
    if mailbox.vacation.is_some() {
        script.push_str("require \"vacation\";\n");
    }
    if spam.is_none()
        && mailbox
            .filters
            .iter()
            .any(|filter| matches!(filter.action, FilterAction::Move { .. }))
    {
        script.push_str("require [\"fileinto\", \"mailbox\"];\n");
    }
    if let Some(spam) = spam {
        script.push_str(
            "require [\"fileinto\", \"mailbox\", \"envelope\", \"relational\", \"comparator-i;ascii-numeric\"];\n",
        );
        if !spam.block.is_empty() {
            writeln!(
                script,
                "if envelope :is \"from\" {} {{ fileinto :create \"Junk\"; stop; }}",
                sieve_list(&spam.block)
            )?;
        }
        writeln!(
            script,
            "if header :value \"ge\" :comparator \"i;ascii-numeric\" \"X-Lpanel-Spam-Score\" \"{}\" {{ fileinto :create \"Junk\"; stop; }}",
            spam.threshold
        )?;
    }
    for filter in &mailbox.filters {
        let header = match filter.header {
            FilterHeader::Subject => "Subject",
            FilterHeader::From => "From",
            FilterHeader::To => "To",
        };
        let comparison = match filter.comparison {
            FilterComparison::Contains => "contains",
            FilterComparison::Is => "is",
        };
        write!(
            script,
            "if header :{comparison} \"{header}\" {} {{ ",
            sieve_string(&filter.value)
        )?;
        match &filter.action {
            FilterAction::Move { folder } => {
                write!(script, "fileinto :create {}; ", sieve_string(folder))?;
            }
            FilterAction::Keep {} => script.push_str("keep; "),
            FilterAction::Discard {} => script.push_str("discard; "),
        }
        script.push_str("stop; }\n");
    }
    if let Some(message) = &mailbox.vacation {
        vacation(&mut script, message)?;
    }
    Ok(Some(script))
}

fn sieve_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn sieve_list(addresses: &[String]) -> String {
    // The protocol restricts addresses to DNS and local-part characters.
    format!("[\"{}\"]", addresses.join("\", \""))
}

fn vacation(script: &mut String, message: &str) -> std::fmt::Result {
    script.push_str("vacation :days 7 :subject \"Automatic reply\" text:\n");
    for line in message.split('\n') {
        if line.starts_with('.') {
            script.push('.');
        }
        writeln!(script, "{line}")?;
    }
    script.push_str(".\n;\n");
    Ok(())
}
