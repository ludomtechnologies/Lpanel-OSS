use std::{collections::BTreeMap, fmt::Write};

use lpanel_proto::validate::{FilterAction, FilterComparison, FilterHeader, MailDomain, Mailbox};

use super::{DROP_HEADERS, spam::PROBE_MAP_VARIABLE};

pub(crate) const DOVECOT: &str = "/etc/dovecot/dovecot.conf";
pub(crate) const LEGACY_PASSWD: &str = "/etc/dovecot/lpanel-users";
pub(crate) const PASSWD: &str = "/etc/dovecot/lpanel-passdb";
pub(crate) const USERDB: &str = "/etc/dovecot/lpanel-userdb";
pub(crate) const SIEVE_DIR: &str = "/etc/dovecot/lpanel-sieve";
pub(crate) const SIEVE_CURRENT: &str = "/etc/dovecot/lpanel-sieve/current";
pub(crate) const POSTFIX: &str = "/etc/postfix/main.cf";
pub(crate) const DOMAINS: &str = "/etc/postfix/lpanel-domains";
pub(crate) const MAILBOXES: &str = "/etc/postfix/lpanel-mailboxes";
pub(crate) const ALIASES: &str = "/etc/postfix/lpanel-aliases";
pub(crate) const HOME: &str = "/var/vmail";
pub(crate) const MANAGED_POSTFIX: &str = "# BEGIN LPANEL MAIL HOSTING";
const END: &str = "# END LPANEL MAIL HOSTING";

#[derive(Clone, Copy)]
pub(super) enum DovecotVersion {
    V23,
    V24,
}

pub(super) fn postfix_config(
    existing: &str,
    generation: &str,
    tracking_sequence: u64,
) -> Option<String> {
    const BEGIN: &str = MANAGED_POSTFIX;
    // Preserve installer settings and unrelated operator settings. Replace only
    // the complete block we own. Postfix uses the last setting for repeated keys.
    let mut config = match (existing.split_once(BEGIN), existing.contains(END)) {
        (None, false) => existing.trim_end().to_owned(),
        (Some((before, block)), true) => {
            let (managed, after) = block.split_once(END)?;
            if managed.contains(BEGIN) || after.contains(BEGIN) || after.contains(END) {
                return None;
            }
            format!("{}\n{}", before.trim_end(), after.trim())
                .trim_end()
                .to_owned()
        }
        _ => return None,
    };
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
    write!(
        config,
        "\n\n{BEGIN}\n\
        inet_interfaces = all\n\
        mynetworks = 127.0.0.0/8, [::1]/128\n\
        smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\n\
        smtpd_reject_unlisted_recipient = yes\n\
        {DROP_HEADERS}\n\
        smtpd_tls_security_level = may\n\
        recipient_delimiter = +\n\
        virtual_mailbox_domains = proxy:texthash:{DOMAINS}.{generation}{probe}\n\
        virtual_mailbox_maps = proxy:texthash:{MAILBOXES}.{generation}{probe}\n\
        virtual_alias_maps = proxy:texthash:{ALIASES}.{generation}\n\
        authorized_mailq_users = root\n\
        enable_long_queue_ids = yes\n\
        {tracking}\
        virtual_alias_domains =\n\
        virtual_transport = lmtp:unix:private/lpanel-lmtp\n\
        {END}\n"
    )
    .ok()?;
    Some(config)
}

pub(crate) const ROUTE_BASES: [&str; 3] = [DOMAINS, MAILBOXES, ALIASES];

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

pub(crate) fn valid_routes(paths: &[String; 3]) -> bool {
    ROUTE_BASES
        .iter()
        .zip(paths)
        .all(|(base, path)| path == base || is_route_generation(base, path))
}

pub(crate) fn active_routes(config: &str) -> Option<Option<[String; 3]>> {
    let Some((_, managed)) = config.split_once(MANAGED_POSTFIX) else {
        return Some(None);
    };
    let (managed, _) = managed.split_once(END)?;
    let names = [
        "virtual_mailbox_domains",
        "virtual_mailbox_maps",
        "virtual_alias_maps",
    ];
    let mut maps = [String::new(), String::new(), String::new()];
    for (map, name) in maps.iter_mut().zip(names) {
        let line = managed.lines().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == name).then_some(value.trim())
        })?;
        let line = line.strip_prefix("proxy:texthash:")?;
        *map = line
            .strip_suffix(&format!(" {PROBE_MAP_VARIABLE}"))
            .unwrap_or(line)
            .to_owned();
    }
    valid_routes(&maps).then_some(Some(maps))
}

pub(super) struct Maps {
    pub(super) domains: String,
    pub(super) mailboxes: String,
    pub(super) aliases: String,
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
        passwd: String::new(),
        userdb: String::new(),
    };
    for domain in domains.filter(|domain| !domain.is_empty()) {
        let name = &domain.domain;
        writeln!(maps.domains, "{name} OK")?;
        let mut aliases = BTreeMap::new();
        for mailbox in &domain.mailboxes {
            let address = format!("{}@{name}", mailbox.local);
            writeln!(maps.mailboxes, "{address} OK")?;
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
        for forwarder in &domain.forwarders {
            aliases.insert(
                format!("{}@{name}", forwarder.local),
                forwarder.destination.clone(),
            );
        }
        if let Some(destination) = &domain.catch_all {
            aliases.insert(format!("@{name}"), destination.clone());
        }
        for (source, destination) in aliases {
            writeln!(maps.aliases, "{source} {destination}")?;
        }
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
