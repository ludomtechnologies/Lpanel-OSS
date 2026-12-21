use std::{
    ffi::OsString,
    fs,
    future::Future,
    num::NonZeroU64,
    os::unix::{fs::MetadataExt, process::ExitStatusExt},
    path::PathBuf,
    pin::Pin,
    process::{ExitStatus, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use lpanel_proto::validate::{Forwarder, Mailbox};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
    task::JoinHandle,
};

use super::*;
use crate::{command::CommandRunner, config_txn::RecoveryHealth};

const DOMAIN: &str = "example.net";
const HOST: &str = "mail.panel.test";
const ID: &str = "0123456789abcdef0123456789abcdef";

pub(super) fn settings() -> MailDomain {
    MailDomain {
        user: "alice".into(),
        domain: DOMAIN.into(),
        site_id: 8,
        revision: 1,
        ownership_generation: NonZeroU64::new(21),
        mail_quota_mb: None,
        mailboxes: vec![Mailbox {
            local: "hello".into(),
            id: ID.into(),
            password_hash: "hashed-fixture".into(),
            quota_mb: 500,
            spam: None,
            filters: Vec::new(),
            vacation: Some("Away this week.\n.\n.;".into()),
        }],
        forwarders: vec![Forwarder {
            local: "info".into(),
            destination: "hello@example.net".into(),
        }],
        catch_all: Some("dest@elsewhere.test".into()),
        lists: Vec::new(),
        split_delivery: None,
    }
}

#[test]
fn renders_virtual_maps_dovecot_databases_and_sieve() {
    let mail = settings();
    let render = |version| render::maps([&mail].into_iter(), version, 150, 155).unwrap();
    let maps = render(DovecotVersion::V23);
    assert_eq!(maps.domains, "example.net OK\n");
    assert_eq!(maps.mailboxes, "hello@example.net OK\n");
    assert_eq!(
        maps.aliases,
        "@example.net dest@elsewhere.test\nhello@example.net hello@example.net\ninfo@example.net hello@example.net\n"
    );
    assert_eq!(maps.passwd, "hello@example.net:{ARGON2ID}hashed-fixture\n");
    assert_eq!(
        maps.userdb,
        format!(
            "hello@example.net:*:150:155::/var/vmail/alice/{ID}::userdb_quota_rule=*:storage=500M\n"
        )
    );
    assert!(
        render(DovecotVersion::V24)
            .userdb
            .ends_with("userdb_quota_storage_size=500M\n")
    );
    let config = |version| render::dovecot(version, "/cert.pem", "/key.pem", HOST, 150);
    let v23 = config(DovecotVersion::V23);
    assert!(v23.contains("ssl = required\n"));
    assert!(v23.contains("passdb {\n  driver = passwd-file"));
    assert!(v23.contains("userdb {\n  driver = passwd-file"));
    assert!(v23.contains("quota_vsizes = yes\n"));
    let v24 = config(DovecotVersion::V24);
    assert!(v24.starts_with("dovecot_config_version = 2.4.0\n"));
    assert!(v24.contains("ssl_server_key_file = /key.pem\n"));
    assert!(v24.contains("sieve = yes"));
    for config in [&v23, &v24] {
        assert!(config.contains(
            "unix_listener /var/spool/postfix/private/lpanel-auth {\n    mode = 0600\n    user = postfix\n"
        ));
    }
    let original = "myorigin = /etc/mailname\ninet_interfaces = loopback-only\n";
    let generation = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let postfix = render::postfix_config(original, generation, 2, false, false).unwrap();
    assert_eq!(
        render::postfix_config(&postfix, generation, 2, false, false),
        Some(postfix.clone())
    );
    insta::assert_snapshot!(postfix, @r"
    myorigin = /etc/mailname
    # Superseded by Lpanel mail hosting: inet_interfaces = loopback-only

    # BEGIN LPANEL MAIL HOSTING
    inet_interfaces = all
    mynetworks = 127.0.0.1/32, [::1]/128
    smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination
    smtpd_reject_unlisted_recipient = yes
    message_drop_headers = bcc, content-length, resent-bcc, return-path, x-lpanel-spam-score, x-lpanel-authenticated-sender
    smtpd_tls_security_level = may
    recipient_delimiter = +
    virtual_mailbox_domains = proxy:texthash:/etc/postfix/lpanel-domains.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    virtual_mailbox_maps = proxy:texthash:/etc/postfix/lpanel-mailboxes.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    virtual_alias_maps = proxy:texthash:/etc/postfix/lpanel-aliases.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    authorized_mailq_users = root
    authorized_submit_users = root, lpanel, postfix, lpanel-account
    enable_long_queue_ids = yes
    syslog_name = postfix/lpanel-track-2
    virtual_alias_domains =
    virtual_transport = lmtp:unix:private/lpanel-lmtp
    # END LPANEL MAIL HOSTING
    ");
    assert_eq!(
        render::sieve(&mail.mailboxes[0]).unwrap().unwrap(),
        "require \"vacation\";\nvacation :days 7 :subject \"Automatic reply\" text:\nAway this week.\n..\n..;\n.\n;\n"
    );
}

#[test]
fn hosted_postfix_supersedes_assignments_and_preserves_inherited_settings() {
    let original = "myorigin = /etc/mailname\n\
                    inet_interfaces = loopback-only\n\
                    mynetworks = 127.0.0.0/8,\n\
                    # a comment between continuation lines\n\
                    \x20 [::1]/128\n\
                    smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination\n\
                    transport_maps = hash:/etc/postfix/operator\n\
                    smtpd_milters = unix:private/operator\n\
                    lpanel_mail_admission = /etc/postfix/old-admission\n\
                    recipient_delimiter = -\n";
    let generation = "a".repeat(64);
    let render =
        |existing: &str| render::postfix_config(existing, &generation, 1, true, false).unwrap();
    let published = render(original);
    let updated = render(&format!("{published}inet_interfaces = all\n"));
    assert_eq!(render(&published), published);
    assert_eq!(render(&updated), updated);
    let active_count = |config: &str, name: &str| {
        config
            .lines()
            .filter_map(|line| line.split_once('='))
            .filter(|(key, _)| key.trim_end() == name)
            .count()
    };
    for name in [
        "inet_interfaces",
        "mynetworks",
        "smtpd_relay_restrictions",
        "transport_maps",
        "smtpd_milters",
        "recipient_delimiter",
    ] {
        assert_eq!(active_count(&updated, name), 1, "{name}");
    }
    assert!(updated.contains("# Superseded by Lpanel mail hosting:   [::1]/128\n"));
    assert!(updated.contains("# a comment between continuation lines\n"));
    assert!(updated.contains("myorigin = /etc/mailname\n"));
    assert!(updated.contains("$lpanel_mail_delivery_routes hash:/etc/postfix/operator\n"));
    assert!(updated.contains("smtpd_milters = unix:private/operator { unix:private/lpanel-admit-"));
    assert_eq!(active_count(&updated, "lpanel_mail_admission"), 0);
    let routes = active_routes(&updated).unwrap().unwrap();
    assert_eq!(routes.len(), 6);
    assert_eq!(
        render::admission_generation(&routes),
        Some(generation.as_str())
    );
    let legacy = updated.replace("# lpanel_mail_admission =", "lpanel_mail_admission =");
    assert_eq!(active_routes(&legacy), Some(Some(routes)));

    let policy = validate::SpamPolicy {
        enabled: true,
        ..Default::default()
    };
    let filtered = spam::postfix_policy(&updated, &policy, "filter").unwrap();
    assert_eq!(active_count(&filtered, "message_drop_headers"), 1);
    assert_eq!(active_count(&filtered, "smtpd_milters"), 1);
    assert!(
        filtered.contains("smtpd_milters = unix:private/operator unix:lpanel-rspamd/milter.sock")
    );
    let prepared_map = format!("{TRANSPORTS}.{}", "b".repeat(64));
    let detached = render::postfix_config(&filtered, &generation, 0, false, false).unwrap();
    let prepared = render::prepared_postfix_config(&detached, None, &prepared_map);
    assert_eq!(active_count(&prepared, "transport_maps"), 1);
    assert!(prepared.contains(
        "transport_maps = $lpanel_mail_delivery_routes $lpanel_smtp_probe_routes hash:/etc/postfix/operator\n"
    ));
}

#[test]
fn mailbox_filters_render_as_literals_between_spam_and_vacation() {
    let mut mail = settings();
    let mailbox = &mut mail.mailboxes[0];
    mailbox.spam = Some(
        serde_json::from_value(json!({
            "threshold": 7, "move_to_junk": true, "allow": [], "block": []
        }))
        .unwrap(),
    );
    mailbox.filters = serde_json::from_value(json!([
        {"header": "subject", "comparison": "contains", "value": r#"Sale "now" \ urgent"#, "action": {"kind": "move", "folder": "Receipts"}},
        {"header": "to", "comparison": "is", "value": "hello@example.net", "action": {"kind": "keep"}},
        {"header": "from", "comparison": "contains", "value": "offers", "action": {"kind": "discard"}}
    ])).unwrap();
    let script = render::sieve(mailbox).unwrap().unwrap();
    assert!(script.contains(concat!(
        "if header :contains \"Subject\" \"Sale \\\"now\\\" \\\\ urgent\" { fileinto :create \"Receipts\"; stop; }\n",
        "if header :is \"To\" \"hello@example.net\" { keep; stop; }\n",
        "if header :contains \"From\" \"offers\" { discard; stop; }\n",
    )));
    assert!(script.find("Spam-Score").unwrap() < script.find("Subject").unwrap());
    assert!(script.find("discard;").unwrap() < script.find("vacation :days").unwrap());
    assert_eq!(script.matches("\"fileinto\"").count(), 1);
    mailbox.spam = None;
    mailbox.vacation = None;
    assert!(
        render::sieve(mailbox)
            .unwrap()
            .unwrap()
            .starts_with("require [\"fileinto\", \"mailbox\"];")
    );
    mailbox.filters.clear();
    assert!(render::sieve(mailbox).unwrap().is_none());
}

#[test]
fn reads_only_the_storage_quota_in_kibibytes() {
    let data = b"Quota name\tType\tValue\tLimit\t%\nMailbox quota\tMESSAGE\t10\t-\t0\nMailbox quota\tSTORAGE\t95\t1024\t9\n";
    assert_eq!(parse_usage(data), Some(95));
    assert_eq!(parse_usage(b"Mailbox quota\tSTORAGE\t-1\t1024\t0"), None);
    assert_eq!(parse_usage(b"One\tSTORAGE\t1\nTwo\tSTORAGE\t2"), None);
}

pub(super) struct MailRunner {
    root: PathBuf,
    calls: Mutex<Vec<Command>>,
    pub(super) fail_validation: AtomicBool,
    fail_map_validation: AtomicBool,
    fail_postfix_apply: AtomicBool,
    crash_on_route_check: AtomicBool,
    stale_postfix_route: AtomicBool,
    fail_revocation: AtomicBool,
    stale_userdb: AtomicBool,
    missing_guard: AtomicBool,
    stale_spam_accounts: AtomicBool,
    lmtp_stopped: AtomicBool,
    skip_list_listener: AtomicBool,
    list_listener: Mutex<Option<JoinHandle<()>>>,
    skip_admission_listener: AtomicBool,
    bypass_admission: AtomicBool,
    admission_listener: Mutex<Option<(PathBuf, JoinHandle<()>)>>,
    rewrite_listener: Mutex<Option<JoinHandle<()>>>,
    reject_split_candidate: AtomicBool,
    fail_prepared_probe: AtomicBool,
    fail_rollback_reload: AtomicBool,
    fail_live_master: AtomicBool,
    fail_submission_probe: AtomicBool,
    fail_dkim_validation: AtomicBool,
    fail_dkim_probe: AtomicBool,
    foreign_submission_listener: AtomicBool,
    rollback_sieve: Mutex<Option<(PathBuf, Vec<String>)>>,
    verified_addresses: Mutex<BTreeSet<String>>,
}

const MAIL_JOURNAL: &str = "/var/lib/lpanel-agent/transactions/mail.json";
const CREDENTIAL_JOURNAL: &str = "/var/lib/lpanel-agent/transactions/mail-credentials.json";
const BOOT: &str = "11111111-2222-4333-8444-555555555555";
const REBOOT: &str = "66666666-2222-4333-8444-555555555555";
const LIST_SOCKET: &str = "/var/spool/postfix/private/lpanel-list";

impl MailRunner {
    fn local(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn active_routes(&self) -> Option<Vec<String>> {
        active_routes(&fs::read_to_string(self.local(POSTFIX)).unwrap()).unwrap()
    }

    fn reload_list_listener(&self) {
        let enabled = fs::read_to_string(self.local(POSTFIX_MASTER))
            .unwrap()
            .lines()
            .any(|line| line == LIST_SERVICE);
        let path = self.local(LIST_SOCKET);
        let mut task = self.list_listener.lock().unwrap();
        if let Some(task) = task.take() {
            task.abort();
            fs::remove_file(&path).unwrap();
        }
        if enabled && !self.skip_list_listener.load(Ordering::Relaxed) {
            let listener = UnixListener::bind(path).unwrap();
            *task = Some(tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let _ = stream
                        .write_all(b"protocol\0delivery_request_protocol\0\0")
                        .await;
                }
            }));
        }
    }

    fn reload_admission_listener(&self) {
        let mut task = self.admission_listener.lock().unwrap();
        if let Some((path, task)) = task.take() {
            task.abort();
            fs::remove_file(path).unwrap();
        }
        if self.skip_admission_listener.load(Ordering::Relaxed) {
            return;
        }
        if let Some(generation) = self
            .active_routes()
            .as_deref()
            .and_then(admission_generation)
        {
            let path = self
                .local("/var/spool/postfix/private")
                .join(admission_service(generation));
            let listener = UnixListener::bind(&path).unwrap();
            *task = Some((
                path,
                tokio::spawn(async move {
                    while let Ok((mut stream, _)) = listener.accept().await {
                        let mut request = [0; 17];
                        if stream.read_exact(&mut request).await.is_ok() {
                            assert_eq!(&request, b"\0\0\0\x0dO\0\0\0\x06\0\0\0\0\0\0\0\0");
                            let _ = stream
                                .write_all(b"\0\0\0\x0dO\0\0\0\x06\0\0\0\0\0\0\0\0")
                                .await;
                        }
                    }
                }),
            ));
        }
    }
    fn reload_rewrite_listener(&self, transports: String) {
        let mut task = self.rewrite_listener.lock().unwrap();
        let path = self.local("/var/spool/postfix/private/rewrite");
        if let Some(task) = task.take() {
            task.abort();
            fs::remove_file(&path).unwrap();
        }
        let listener = UnixListener::bind(path).unwrap();
        let stale = self.fail_prepared_probe.load(Ordering::Relaxed);
        *task = Some(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut stream = BufReader::new(stream);
                if stream
                    .write_all(b"protocol\0trivial_rewrite_protocol\0\0")
                    .await
                    .is_err()
                {
                    continue;
                }
                'request: loop {
                    let mut request = Vec::new();
                    for _ in 0..7 {
                        if stream.read_until(0, &mut request).await.unwrap_or_default() == 0 {
                            break 'request;
                        }
                    }
                    let request = std::str::from_utf8(&request).unwrap();
                    let fields = request.split_terminator('\0').collect::<Vec<_>>();
                    let ["request", "resolve", "sender", "", "address", address, ""] =
                        fields.as_slice()
                    else {
                        panic!("unexpected rewrite request: {request:?}");
                    };
                    let (_, domain) = address.split_once('@').unwrap();
                    let (transport, next_hop) = transports
                        .lines()
                        .filter_map(|line| line.split_once(' '))
                        .find_map(|(key, value)| {
                            (key == domain).then(|| value.split_once(':').unwrap())
                        })
                        .unwrap();
                    let next_hop = if next_hop.is_empty() {
                        domain
                    } else {
                        next_hop
                    };
                    let transport = if stale && transport == "retry" {
                        "smtp"
                    } else {
                        transport
                    };
                    let reply = format!(
                        "flags\0{}\0transport\0{transport}\0nexthop\0{next_hop}\0recipient\0{address}\0flags\0{}\0\0",
                        0, 1024
                    );
                    if stream.write_all(reply.as_bytes()).await.is_err() {
                        break;
                    }
                }
            }
        }));
    }
}

impl CommandRunner for MailRunner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(command.clone());
            let program = command.program.to_str().unwrap();
            let action = command.args[0].to_str().unwrap();
            let mut stdout = Vec::new();
            let status = match (program, action) {
                ("/usr/bin/unshare", "--mount") if command.args[7] == "dkim" => {
                    assert!(self.local(MAIL_JOURNAL).exists());
                    if command.args[8..].iter().any(|arg| arg == dkim::CONFIG) {
                        assert!(self.local(dkim::CONFIG).exists());
                        i32::from(self.fail_dkim_validation.swap(false, Ordering::Relaxed))
                    } else {
                        assert!(command.args[8..].iter().any(|arg| arg == SPAM_ACCOUNTS));
                        0
                    }
                }
                ("/usr/bin/python3", "-I") if command.args[3] == "--listeners" => {
                    let master = fs::read_to_string(self.local(POSTFIX_MASTER)).unwrap();
                    stdout = if self.foreign_submission_listener.load(Ordering::Relaxed) {
                        br#"{"465 (tcp 00000000:01D1)":"999:1000"}"#.to_vec()
                    } else if master.lines().any(|line| line == submission::BEGIN) {
                        br#"{"465 (tcp 00000000:01D1)":"postfix","587 (tcp 00000000:024B)":"postfix"}"#.to_vec()
                    } else {
                        b"{}".to_vec()
                    };
                    0
                }
                ("/usr/bin/python3", "-I") => {
                    assert_eq!(command.args[2], include_str!("submission_probe.py"));
                    assert_eq!(command.args[3], HOST);
                    assert_eq!(command.args[5], submission::PROBE_LOGIN);
                    let secret = command.stdin_bytes().unwrap();
                    assert_eq!(secret.len(), 64);
                    assert!(
                        command
                            .args
                            .iter()
                            .all(|arg| arg.as_encoded_bytes() != secret)
                    );
                    let main = fs::read_to_string(self.local(POSTFIX)).unwrap();
                    let map = submission::active_map(&main).unwrap().unwrap();
                    assert_eq!(command.args[4], submission::generation(&map).unwrap());
                    let passdb = fs::read_to_string(self.local(PASSWD)).unwrap();
                    let hash = ring::digest::digest(&ring::digest::SHA256, secret);
                    assert!(passdb.contains(&format!(
                        "{}:{{SHA256}}{}",
                        submission::PROBE_LOGIN,
                        data_encoding::BASE64.encode(hash.as_ref())
                    )));
                    assert!(
                        !fs::read_to_string(self.local(USERDB))
                            .unwrap()
                            .contains(submission::PROBE_LOGIN)
                    );
                    i32::from(
                        self.local(MAIL_JOURNAL).exists()
                            && self.fail_submission_probe.swap(false, Ordering::Relaxed),
                    )
                }
                ("/usr/sbin/postmap", "-q") => {
                    let map = command.args[2].to_str().unwrap();
                    let (kind, path) = map.rsplit_once(':').unwrap();
                    let live = kind.starts_with("proxy:");
                    assert!(self.local(MAIL_JOURNAL).exists());
                    assert!(
                        !live || !self.crash_on_route_check.swap(false, Ordering::Relaxed),
                        "simulated reboot after Postfix publication"
                    );
                    if !live {
                        assert!(path.contains(".lpanel-mail-next-"));
                    }
                    let contents = fs::read_to_string(self.local(path)).unwrap();
                    let keys = std::str::from_utf8(command.stdin_bytes().unwrap()).unwrap();
                    for line in contents.lines() {
                        let (key, value) = line.split_once(' ').unwrap();
                        let key = if kind.ends_with("regexp") {
                            key.strip_prefix("/^")
                                .and_then(|key| key.strip_suffix("$/"))
                                .unwrap_or(key)
                        } else {
                            key
                        };
                        if keys.lines().any(|query| query == key) {
                            let result = if live
                                && self.stale_postfix_route.load(Ordering::Relaxed)
                                && contents.contains("updated@elsewhere.test")
                            {
                                "stale"
                            } else {
                                value
                            };
                            stdout.extend_from_slice(format!("{key}\t{result}\n").as_bytes());
                        }
                    }
                    i32::from(!live && self.fail_map_validation.swap(false, Ordering::Relaxed))
                }
                (DOVEADM, "user") => {
                    assert!(self.local(MAIL_JOURNAL).exists());
                    let mut homes = Vec::new();
                    let userdb = fs::read_to_string(self.local(USERDB)).unwrap();
                    for address in &command.args[3..] {
                        let address = address.to_str().unwrap();
                        let home = userdb
                            .lines()
                            .find_map(|line| {
                                let mut fields = line.split(':');
                                (fields.next() == Some(address)).then(|| fields.nth(4).unwrap())
                            })
                            .unwrap();
                        homes.push(home);
                        self.verified_addresses
                            .lock()
                            .unwrap()
                            .insert(address.to_owned());
                    }
                    if self.stale_userdb.swap(false, Ordering::Relaxed) {
                        homes[0] = "/wrong-home";
                    }
                    stdout = format!("{}\n", homes.join("\n\n")).into_bytes();
                    0
                }
                ("/usr/sbin/dovecot", "--version") => {
                    stdout = b"2.3.21".to_vec();
                    0
                }
                (DOVEADM, "pw") => {
                    stdout = b"SHA512-CRYPT ARGON2ID\n".to_vec();
                    0
                }
                ("/usr/bin/doveconf", "-c") if command.args[1] == DOVECOT => {
                    assert!(self.local(DOVECOT).is_file());
                    i32::from(self.fail_validation.swap(false, Ordering::Relaxed))
                }
                ("/usr/bin/doveconf", "-c") => {
                    let config =
                        fs::read_to_string(self.local(command.args[1].to_str().unwrap())).unwrap();
                    assert!(config.contains(".lpanel-mail-next-lpanel-passdb"));
                    assert!(config.contains(".lpanel-mail-next-lpanel-userdb"));
                    let journal = fs::read_to_string(self.local(MAIL_JOURNAL)).unwrap();
                    assert!(journal.contains("\"phase\":\"staging\""));
                    i32::from(self.fail_validation.swap(false, Ordering::Relaxed))
                }
                ("/usr/bin/sievec", "-c") => {
                    let source = self.local(command.args[2].to_str().unwrap());
                    let binary = self.local(command.args[3].to_str().unwrap());
                    assert!(source.is_file());
                    assert!(source.to_string_lossy().contains("/generation-"));
                    assert!(
                        fs::read_to_string(self.local(MAIL_JOURNAL))
                            .unwrap()
                            .contains("\"phase\":\"staging\"")
                    );
                    let generation = source.parent().unwrap().parent().unwrap();
                    let location = fs::read_to_string(generation.join("location.conf")).unwrap();
                    assert!(
                        location.contains(
                            generation
                                .strip_prefix(&self.root)
                                .unwrap()
                                .to_str()
                                .unwrap()
                        )
                    );
                    assert_ne!(
                        fs::read_link(self.local(SIEVE_CURRENT)).ok().as_deref(),
                        source
                            .parent()
                            .unwrap()
                            .parent()
                            .unwrap()
                            .file_name()
                            .map(Path::new)
                    );
                    fs::write(binary, "compiled fixture").unwrap();
                    0
                }
                (SYSTEMCTL, "is-active") => 0,
                (SYSTEMCTL, "restart") if command.args.last().unwrap() == spam::RSPAMD => 0,
                (SYSTEMCTL, "show") => {
                    if command.args[1] == "--property=ActiveState" {
                        assert_eq!(command.args.last().unwrap(), "rspamd.service");
                        stdout = b"active\n".to_vec();
                    } else if matches!(
                        command.args[1].to_str(),
                        Some("--property=Requires" | "--property=After")
                    ) {
                        stdout = b"lpanel-smtp-policy-recovery.service\n".to_vec();
                    } else if !self.missing_guard.load(Ordering::Relaxed) {
                        assert_eq!(command.args[1], "--property=ExecStartPre");
                        stdout = b"{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I /etc/lpanel/mail-recover-on-start.py ; ignore_errors=no ; }\n".to_vec();
                    }
                    0
                }
                ("/usr/sbin/postconf", "-xh") => {
                    stdout = b"mail.example.net ESMTP Postfix (Lpanel 0123456789abcdef0123456789abcdef)\n".to_vec();
                    0
                }
                ("/usr/sbin/postconf", "-M") => {
                    stdout = fs::read(self.local(POSTFIX_MASTER)).unwrap();
                    i32::from(self.fail_live_master.swap(false, Ordering::Relaxed))
                }
                ("/usr/sbin/runuser", "-u")
                    if command.args.get(6).is_some_and(|arg| {
                        arg == "/var/spool/postfix/lpanel-rspamd/milter.sock"
                    }) =>
                {
                    assert_eq!(
                        command.stdin_bytes().unwrap(),
                        include_bytes!("dkim_probe.py")
                    );
                    assert!(self.local(MAIL_JOURNAL).exists());
                    assert_eq!(command.args[7], DOMAIN);
                    let restored = command.args.len() == 11;
                    assert_eq!(self.local(dkim::CONFIG).exists(), restored);
                    i32::from(!restored && self.fail_dkim_probe.swap(false, Ordering::Relaxed))
                }
                ("/usr/sbin/runuser", "-u") if command.args.len() == 10 => {
                    let map = fs::read_to_string(self.local(SPAM_ACCOUNTS)).unwrap();
                    assert_eq!(
                        map.lines()
                            .last()
                            .unwrap()
                            .strip_prefix("_lpanel_generation ")
                            .unwrap(),
                        command.args[9].to_str().unwrap()
                    );
                    assert_eq!(command.args[7], "probe@lpanel-smtp-probe.invalid");
                    if self.stale_spam_accounts.swap(false, Ordering::Relaxed) {
                        assert!(!map.contains("example.net alice"));
                        1
                    } else {
                        0
                    }
                }
                ("/usr/sbin/postfix", "reload") => {
                    if self.local(SMTP_POLICY_JOURNAL).exists() {
                        assert!(!self.local(MAIL_JOURNAL).exists());
                        return Ok(Output {
                            status: ExitStatus::from_raw(0),
                            stdout,
                            stderr: vec![],
                        });
                    }
                    assert!(self.local(MAIL_JOURNAL).exists());
                    if let Some(paths) = self.active_routes() {
                        let mut expected = self.rollback_sieve.lock().unwrap();
                        if expected
                            .as_ref()
                            .is_some_and(|(_, old_routes)| &paths == old_routes)
                        {
                            let (old_link, _) = expected.take().unwrap();
                            assert_ne!(fs::read_link(self.local(SIEVE_CURRENT)).unwrap(), old_link);
                            assert!(
                                !fs::read_to_string(self.local(DOVECOT))
                                    .unwrap()
                                    .contains("protocols = imap pop3 lmtp")
                            );
                        }
                        let routes = fs::read_to_string(self.local(&paths[1])).unwrap();
                        let verified = self.verified_addresses.lock().unwrap();
                        for line in routes.lines().filter(|line| !line.starts_with('@')) {
                            assert!(verified.contains(line.strip_suffix(" OK").unwrap()));
                        }
                    }
                    let phase = fs::read_to_string(self.local(MAIL_JOURNAL)).unwrap();
                    let transport = self
                        .active_routes()
                        .and_then(|paths| paths.get(3).cloned())
                        .map(|path| fs::read_to_string(self.local(&path)).unwrap())
                        .unwrap_or_default();
                    if transport.contains("smtp:[new-relay.example.org]:25") {
                        assert!(phase.contains("\"phase\":\"committed\""));
                    }
                    let failed = self.fail_postfix_apply.swap(false, Ordering::Relaxed)
                        || self.fail_rollback_reload.load(Ordering::Relaxed)
                            && transport.contains("smtp:[old-relay.example.org]:25")
                        || self.reject_split_candidate.load(Ordering::Relaxed)
                            && transport.contains("smtp:[new-relay.example.org]:25");
                    if !failed {
                        self.reload_list_listener();
                        self.reload_admission_listener();
                        self.reload_rewrite_listener(transport);
                    }
                    i32::from(failed)
                }
                ("/usr/sbin/postconf", "-c") => {
                    let preview = Path::new(&command.args[1]);
                    assert_eq!(preview.parent(), Some(Path::new("/etc/postfix")));
                    assert!(
                        preview
                            .file_name()
                            .unwrap()
                            .as_encoded_bytes()
                            .starts_with(b".lpanel-mail-validation-")
                    );
                    let preview = self.local(preview.to_str().unwrap());
                    let main = fs::read_to_string(preview.join("main.cf")).unwrap();
                    assert!(main.contains(render::MANAGED_POSTFIX));
                    if command.args[2] == "-M" {
                        let master = fs::read_to_string(preview.join("master.cf")).unwrap();
                        stdout = master
                            .lines()
                            .filter(|line| !line.starts_with('#'))
                            .collect::<Vec<_>>()
                            .join("\n")
                            .into_bytes();
                    } else if command.args[2] == "-xh" {
                        stdout = active_routes(&main)
                            .unwrap()
                            .unwrap()
                            .iter()
                            .take(POSTFIX_MAPS)
                            .map(|path| format!("proxy:texthash:{path}\n"))
                            .collect::<String>()
                            .into_bytes();
                        if main
                            .lines()
                            .all(|line| !line.starts_with("transport_maps = "))
                        {
                            stdout.push(b'\n');
                        }
                        for parameter in [
                            "smtpd_milters",
                            "non_smtpd_milters",
                            "smtpd_relay_restrictions",
                        ] {
                            let value = spam::postfix_value(&main, parameter, "").replace(
                                "$lpanel_split_access",
                                &spam::postfix_value(&main, "lpanel_split_access", ""),
                            );
                            stdout.extend_from_slice(value.as_bytes());
                            stdout.push(b'\n');
                        }
                        stdout.extend_from_slice(b"\n\n\n\n");
                    } else {
                        assert_eq!(command.args[2], "-P");
                        let master = fs::read_to_string(preview.join("master.cf")).unwrap();
                        let mut service = "";
                        for line in master.lines() {
                            if let Some(option) = line.trim().strip_prefix("-o {") {
                                let option = option.strip_suffix('}').unwrap();
                                stdout.extend_from_slice(
                                    format!("{service}/inet/{option}\n").as_bytes(),
                                );
                            } else if !line.starts_with(char::is_whitespace) {
                                service = line.split_whitespace().next().unwrap_or("");
                            }
                        }
                        if self.bypass_admission.load(Ordering::Relaxed) {
                            stdout.extend_from_slice(b"smtp/inet/smtpd_milters = \n");
                        }
                    }
                    0
                }
                (DOVEADM, "reload") => {
                    assert!(
                        self.local(MAIL_JOURNAL).exists()
                            || self.local(CREDENTIAL_JOURNAL).exists()
                    );
                    self.lmtp_stopped.store(false, Ordering::Relaxed);
                    0
                }
                (DOVEADM, "service") if command.args[1] == "stop" => {
                    assert_eq!(command.args[2], "lmtp");
                    self.lmtp_stopped.store(true, Ordering::Relaxed);
                    0
                }
                (DOVEADM, "service") => {
                    assert_eq!(command.args[1], "status");
                    if fs::read_to_string(self.local(DOVECOT))
                        .unwrap()
                        .contains("protocols = imap pop3 lmtp")
                    {
                        stdout = if self.lmtp_stopped.load(Ordering::Relaxed) {
                            b"name: lmtp\nprocess_count: 0\nlistening: n\ndoveadm_stop: y\n"
                                .to_vec()
                        } else {
                            b"name: lmtp\nprocess_count: 0\nlistening: y\ndoveadm_stop: n\n"
                                .to_vec()
                        };
                    }
                    0
                }
                (DOVEADM, "auth") => {
                    assert!(
                        self.local(MAIL_JOURNAL).exists()
                            || self.local(CREDENTIAL_JOURNAL).exists()
                    );
                    let address = command.args.last().unwrap().to_str().unwrap();
                    let gated = fs::read_to_string(self.local(PASSWD)).unwrap();
                    assert!(
                        !gated
                            .lines()
                            .any(|line| line.starts_with(&format!("{address}:")))
                    );
                    67
                }
                (DOVEADM, "kick") => {
                    assert_eq!(command.args[1], "hello@example.net");
                    assert!(
                        self.local(MAIL_JOURNAL).exists()
                            || self.local(CREDENTIAL_JOURNAL).exists()
                    );
                    assert!(
                        !fs::read_to_string(self.local(PASSWD))
                            .unwrap()
                            .contains("candidate-hash")
                    );
                    i32::from(self.fail_revocation.swap(false, Ordering::Relaxed))
                }
                (DOVEADM, "-f") => {
                    stdout = b"Mailbox quota\tSTORAGE\t167\t512000\t0\n".to_vec();
                    0
                }
                ("/usr/sbin/runuser", "-u") => 0,
                _ => panic!("unexpected mail command: {command:?}"),
            };
            Ok(Output {
                status: ExitStatus::from_raw(status << 8),
                stdout,
                stderr: vec![],
            })
        })
    }
}

pub(super) fn fixture() -> (TempDir, Operations, Arc<MailRunner>) {
    // The Postfix admission socket includes the generation in its name.
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = temp.path();
    for directory in [
        "etc/postfix",
        "etc/lpanel",
        "proc/sys/kernel/random",
        "etc/dovecot",
        "etc/nginx/lpanel/sites",
        "var/lib/lpanel-agent",
        "var/lib/lpanel-agent/accounts",
        "var/spool/postfix/private",
        "etc/letsencrypt/live/mail.panel.test",
    ] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    fs::write(root.join("proc/sys/kernel/random/boot_id"), BOOT).unwrap();
    fs::write(
        root.join("etc/lpanel/mail-recover-on-start.py"),
        "# root-owned test hook",
    )
    .unwrap();
    let gid = getegid().as_raw().max(1);
    fs::write(root.join("etc/passwd"), format!(
        "alice:x:1001:1001::/home/alice:/usr/sbin/nologin\nlpanel-vmail:x:150:{gid}::/var/vmail:/usr/sbin/nologin\ndovecot:x:151:{gid}::/var/run/dovecot:/usr/sbin/nologin\npostfix:x:152:{gid}::/var/spool/postfix:/usr/sbin/nologin\nlpanel:x:153:{gid}::/var/lib/lpanel:/usr/sbin/nologin\n"
    )).unwrap();
    fs::write(
        root.join("etc/nginx/lpanel/sites/example.net.conf"),
        "# managed-by: lpanel\n# lpanel-account: alice\nserver { server_name example.net; }\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/postfix/main.cf"),
        "inet_interfaces = loopback-only\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/postfix/master.cf"),
        "lmtp unix - - y - - lmtp\nretry unix - - y - - error\n",
    )
    .unwrap();
    fs::write(root.join("etc/dovecot/dovecot.conf"), "# distro default\n").unwrap();
    fs::write(
        root.join("var/lib/lpanel-agent/accounts/alice.json"),
        r#"{"disk_mb":1000,"state":{"phase":"ready","owner":{"uid":1001,"gid":1001},"suspended":false,"quota_enforced":true}}"#,
    ).unwrap();
    fs::set_permissions(
        root.join("var/lib/lpanel-agent/accounts/alice.json"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    fs::write(
        root.join("etc/letsencrypt/live/mail.panel.test/fullchain.pem"),
        "cert",
    )
    .unwrap();
    fs::write(
        root.join("etc/letsencrypt/live/mail.panel.test/privkey.pem"),
        "key",
    )
    .unwrap();
    let runner = Arc::new(MailRunner {
        root: root.to_owned(),
        calls: Mutex::new(vec![]),
        fail_validation: AtomicBool::new(false),
        fail_map_validation: AtomicBool::new(false),
        fail_postfix_apply: AtomicBool::new(false),
        crash_on_route_check: AtomicBool::new(false),
        stale_postfix_route: AtomicBool::new(false),
        fail_revocation: AtomicBool::new(false),
        stale_userdb: AtomicBool::new(false),
        missing_guard: AtomicBool::new(false),
        stale_spam_accounts: AtomicBool::new(false),
        lmtp_stopped: AtomicBool::new(false),
        skip_list_listener: AtomicBool::new(false),
        list_listener: Mutex::default(),
        skip_admission_listener: AtomicBool::new(false),
        bypass_admission: AtomicBool::new(false),
        admission_listener: Mutex::default(),
        rewrite_listener: Mutex::default(),
        reject_split_candidate: AtomicBool::new(false),
        fail_prepared_probe: AtomicBool::new(false),
        fail_rollback_reload: AtomicBool::new(false),
        fail_live_master: AtomicBool::new(false),
        fail_submission_probe: AtomicBool::new(false),
        fail_dkim_validation: AtomicBool::new(false),
        fail_dkim_probe: AtomicBool::new(false),
        foreign_submission_listener: AtomicBool::new(false),
        rollback_sieve: Mutex::new(None),
        verified_addresses: Mutex::default(),
    });
    let ops = Operations::new(
        FsRoot::new(root).unwrap(),
        runner.clone(),
        RecoveryHealth::default(),
    );
    (temp, ops, runner)
}

#[tokio::test]
async fn mailbox_publication_restores_spam_map_without_restoring_revoked_credentials() {
    let (_temp, ops, runner) = fixture();
    let passwd_path = runner.local("/etc/passwd");
    let mut passwd = fs::read_to_string(&passwd_path).unwrap();
    let gid = getegid().as_raw().max(1);
    passwd.push_str(&format!(
        "_rspamd:x:155:{gid}::/var/lib/rspamd:/usr/sbin/nologin\n"
    ));
    fs::write(passwd_path, &passwd).unwrap();
    fs::create_dir_all(runner.local("/etc/rspamd")).unwrap();
    fs::write(runner.local("/etc/rspamd/lpanel-enabled"), "").unwrap();
    fs::write(
        runner.local(SPAM_POLICY),
        r#"{"revision":1,"policy":{"enabled":true,"account_rate":10,"require_helo":false,"check_sender":false,"check_recipient":false,"rbls":[]}}"#,
    ).unwrap();
    let original = fs::read_to_string(runner.local(POSTFIX)).unwrap();
    let policy = spam::read_policy(&ops.fs).unwrap().policy;
    fs::write(
        runner.local(POSTFIX),
        spam::postfix_policy(&original, &policy, "0123456789abcdef0123456789abcdef").unwrap(),
    )
    .unwrap();
    fs::write(
        runner.local("/etc/rspamd/rspamd.local.lua"),
        "local probe_key = 'abcdef0123456789abcdef0123456789'\n",
    )
    .unwrap();
    let map = runner.local(SPAM_ACCOUNTS);
    let deadline = || Instant::now() + Duration::from_secs(20);
    let apply = |input| {
        Box::pin(publish(
            &ops,
            input,
            Some(HOST),
            deadline(),
            false,
            test_storage,
        ))
    };
    apply(settings()).await.unwrap();
    let previous_map = fs::read(&map).unwrap();
    runner.calls.lock().unwrap().clear();
    runner.stale_spam_accounts.store(true, Ordering::Relaxed);
    let mut candidate = settings();
    candidate.revision += 1;
    candidate.mailboxes.clear();
    candidate.forwarders.clear();
    candidate.catch_all = None;
    assert!(apply(candidate.clone()).await.is_err());
    assert_eq!(fs::read(&map).unwrap(), previous_map);
    let state = read_state(&ops.fs).unwrap();
    assert_eq!(state[DOMAIN].settings.revision, 1);
    assert_eq!(state[DOMAIN].revoked, ["hello@example.net"]);
    assert!(
        !fs::read_to_string(runner.local(PASSWD))
            .unwrap()
            .contains("hashed-fixture")
    );
    assert!(!runner.local(MAIL_JOURNAL).exists());
    let calls = runner.calls.lock().unwrap().clone();
    let probes: Vec<_> = calls
        .iter()
        .filter(|call| call.program == "/usr/sbin/runuser")
        .collect();
    assert_eq!(probes.len(), 2);
    assert_ne!(probes[0].args[9], probes[1].args[9]);
    apply(candidate).await.unwrap();
    assert!(!runner.calls.lock().unwrap().iter().any(|call| {
        call.program == SYSTEMCTL && call.args.iter().any(|arg| arg == "rspamd.service")
    }));
    assert!(
        !fs::read_to_string(map)
            .unwrap()
            .contains("example.net alice")
    );
}

fn test_storage(_: &FsRoot, domains: &mut Domains, _: Option<&str>) -> Result<(), ResponseError> {
    for entry in domains.values_mut() {
        entry.project = Some(1001);
    }
    Ok(())
}

#[tokio::test]
async fn postconf_validates_staged_mail_using_the_host_directory() {
    let (_temp, ops, runner) = fixture();
    let mut input = settings();
    input.catch_all = None;
    input.split_delivery = Some("secondary.example.org".into());
    publish(
        &ops,
        input,
        Some(HOST),
        Instant::now() + Duration::from_secs(20),
        false,
        test_storage,
    )
    .await
    .unwrap();
    let calls = runner.calls.lock().unwrap();
    let preview = calls
        .iter()
        .find(|command| command.program == "/usr/sbin/postconf" && command.args[0] == "-c")
        .unwrap();
    let preview = preview.args[1].to_str().unwrap();
    assert!(preview.starts_with("/etc/postfix/.lpanel-mail-validation-"));
    assert!(!runner.local(preview).exists());
}

#[tokio::test]
async fn publishes_list_and_split_routes_and_restores_master_on_failure() {
    let (_temp, ops, runner) = fixture();
    let apply = |input| {
        Box::pin(publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + Duration::from_secs(20),
            false,
            test_storage,
        ))
    };
    let old_master = fs::read_to_string(runner.local(POSTFIX_MASTER)).unwrap();
    let old_main = "myorigin = /etc/mailname\r\n\
                    inet_interfaces = loopback-only\r\n\
                    mynetworks = 127.0.0.0/8,\r\n\
                    \x20 [::1]/128\r\n\
                    smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination";
    fs::write(runner.local(POSTFIX), old_main).unwrap();
    let mut input = settings();
    input.catch_all = None;
    input.split_delivery = Some("secondary.example.org".into());
    input.lists.push(lpanel_proto::validate::MailingList {
        local: "news".into(),
        id: ID.into(),
        generation: NonZeroU64::new(21).unwrap(),
    });
    runner.bypass_admission.store(true, Ordering::Relaxed);
    assert!(apply(input.clone()).await.is_err());
    assert_eq!(fs::read_to_string(runner.local(POSTFIX)).unwrap(), old_main);
    assert_eq!(
        fs::read_to_string(runner.local(POSTFIX_MASTER)).unwrap(),
        old_master
    );
    assert!(!runner.lmtp_stopped.load(Ordering::Relaxed));
    runner.bypass_admission.store(false, Ordering::Relaxed);

    runner.fail_postfix_apply.store(true, Ordering::Relaxed);
    assert!(apply(input.clone()).await.is_err());
    assert_eq!(
        fs::read_to_string(runner.local(POSTFIX_MASTER)).unwrap(),
        old_master
    );
    assert_eq!(fs::read_to_string(runner.local(POSTFIX)).unwrap(), old_main);
    assert!(!runner.local(STATE).exists());
    assert!(!runner.lmtp_stopped.load(Ordering::Relaxed));
    assert!(!runner.local(MAIL_JOURNAL).exists());

    runner.fail_live_master.store(true, Ordering::Relaxed);
    assert!(apply(input.clone()).await.is_err());
    assert_eq!(
        fs::read(runner.local(POSTFIX)).unwrap(),
        old_main.as_bytes()
    );
    assert!(!runner.lmtp_stopped.load(Ordering::Relaxed));
    assert!(!runner.local(MAIL_JOURNAL).exists());

    runner.skip_list_listener.store(true, Ordering::Relaxed);
    assert!(apply(input.clone()).await.is_err());
    assert_eq!(fs::read_to_string(runner.local(POSTFIX)).unwrap(), old_main);
    assert_eq!(
        fs::read_to_string(runner.local(POSTFIX_MASTER)).unwrap(),
        old_master
    );
    assert!(!runner.local(MAIL_JOURNAL).exists());
    runner.skip_list_listener.store(false, Ordering::Relaxed);

    runner
        .skip_admission_listener
        .store(true, Ordering::Relaxed);
    assert!(apply(input.clone()).await.is_err());
    assert_eq!(fs::read_to_string(runner.local(POSTFIX)).unwrap(), old_main);
    assert_eq!(
        fs::read_to_string(runner.local(POSTFIX_MASTER)).unwrap(),
        old_master
    );
    assert!(!runner.local(MAIL_JOURNAL).exists());
    assert!(!runner.lmtp_stopped.load(Ordering::Relaxed));
    runner
        .skip_admission_listener
        .store(false, Ordering::Relaxed);

    apply(input.clone()).await.unwrap();
    let routes = runner.active_routes().unwrap();
    assert_eq!(routes.len(), 6);
    let contents = |index: usize| fs::read_to_string(runner.local(&routes[index])).unwrap();
    assert!(contents(1).contains("@example.net OK\n"));
    assert!(contents(2).contains("info@example.net hello@example.net\n"));
    assert!(contents(2).contains(&format!("news@example.net 21-{ID}@lpanel-list.invalid\n")));
    assert!(contents(3).contains("hello@example.net lmtp:unix:private/lpanel-lmtp\n"));
    assert!(contents(3).contains("example.net smtp:[secondary.example.org]:25\n"));
    assert!(contents(3).contains("lpanel-list.invalid lpanel-list:\n"));
    let access = contents(5);
    assert!(access.contains(r"/^hello(\+[^@]*)?@example\.net$/ DUNNO"));
    assert!(access.contains(r"/^news(\+[^@]*)?@example\.net$/ DUNNO"));
    assert!(access.contains(r"/@example\.net$/ reject_unverified_recipient"));
    let main = fs::read_to_string(runner.local(POSTFIX)).unwrap();
    assert!(main.contains("lpanel-list_destination_recipient_limit = 1\n"));
    assert!(main.contains("smtpd_milters = { unix:private/lpanel-admit-"));
    assert!(main.contains("non_smtpd_milters = { unix:private/lpanel-admit-"));
    assert!(main.contains("smtpd_relay_restrictions = check_recipient_access $lpanel_split_access, permit_mynetworks, reject_unauth_destination"));
    assert!(main.contains("address_verify_transport_maps = $transport_maps"));
    assert!(main.contains("default_action=tempfail"));
    assert!(!LIST_SERVICE.contains("size="));
    assert!(
        fs::read_to_string(runner.local(POSTFIX_MASTER))
            .unwrap()
            .contains(LIST_SERVICE)
    );
    let policy = lpanel_proto::validate::SpamPolicy {
        enabled: true,
        ..Default::default()
    };
    let spam = spam::postfix_policy(&main, &policy, "probe").unwrap();
    assert!(
        spam.contains("transport_maps = $lpanel_smtp_probe_routes $lpanel_mail_delivery_routes")
    );
    assert!(
        spam.contains(
            "smtpd_milters = unix:lpanel-rspamd/milter.sock { unix:private/lpanel-admit-"
        )
    );
    let off = spam::postfix_policy(&spam, &Default::default(), "probe").unwrap();
    assert!(off.contains("smtpd_milters = { unix:private/lpanel-admit-"));
    let detached = render::postfix_config(&spam, &"a".repeat(64), 0, false, false).unwrap();
    assert!(detached.contains("smtpd_milters = unix:lpanel-rspamd/milter.sock"));
    assert!(!detached.contains("private/lpanel-admit-"));
    let reset = spam::postfix_policy(&detached, &Default::default(), "probe").unwrap();
    assert!(!reset.contains("smtpd_milters ="));
    assert_eq!(active_routes(&spam), Some(Some(routes)));

    input.revision += 1;
    input.lists.clear();
    input.split_delivery = None;
    apply(input).await.unwrap();
    let paths = runner.active_routes().unwrap();
    assert!(
        !fs::read_to_string(runner.local(&paths[2]))
            .unwrap()
            .contains("news@")
    );
    assert!(
        fs::read_to_string(runner.local(&paths[3]))
            .unwrap()
            .contains("lpanel-list.invalid lpanel-list:")
    );
    assert!(
        !fs::read_to_string(runner.local(&paths[5]))
            .unwrap()
            .contains("reject_unverified_recipient")
    );
}

#[tokio::test]
async fn split_delivery_rolls_back_failed_apply_and_commit() {
    use crate::fs_root::TransactionWrite;

    let (_temp, ops, runner) = fixture();
    let apply = |input| {
        Box::pin(publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + Duration::from_secs(20),
            false,
            test_storage,
        ))
    };
    let mut input = settings();
    input.catch_all = None;
    input.split_delivery = Some("old-relay.example.org".into());
    apply(input.clone()).await.unwrap();
    let old_main = fs::read(runner.local(POSTFIX)).unwrap();
    let old_master = fs::read(runner.local(POSTFIX_MASTER)).unwrap();
    let old_dovecot = fs::read(runner.local(DOVECOT)).unwrap();
    input.revision = 2;
    input.split_delivery = Some("new-relay.example.org".into());

    runner.fail_prepared_probe.store(true, Ordering::Relaxed);
    assert!(apply(input.clone()).await.is_err());
    assert_eq!(fs::read(runner.local(POSTFIX)).unwrap(), old_main);
    assert_eq!(fs::read(runner.local(POSTFIX_MASTER)).unwrap(), old_master);
    assert_eq!(fs::read(runner.local(DOVECOT)).unwrap(), old_dovecot);
    assert!(!runner.lmtp_stopped.load(Ordering::Relaxed));
    assert!(!runner.local(MAIL_JOURNAL).exists());
    runner.fail_prepared_probe.store(false, Ordering::Relaxed);

    let mut journal_writes = 0;
    let running = runner.clone();
    let previous = old_main.clone();
    ops.fs.on_transaction_write(move |path, write| {
        if path == Path::new(MAIL_JOURNAL) && write == TransactionWrite::Write {
            journal_writes += 1;
            if journal_writes == 3 {
                assert_ne!(fs::read(running.local(POSTFIX)).unwrap(), previous);
                let routes = running.active_routes().unwrap();
                let staged = fs::read_to_string(running.local(&routes[3])).unwrap();
                assert!(staged.contains("example.net retry:4.3.0 Mail route activation pending"));
                assert!(!staged.contains("new-relay.example.org"));
                assert!(
                    fs::read_to_string(running.local(MAIL_JOURNAL))
                        .unwrap()
                        .contains("\"phase\":\"publishing\"")
                );
                return Err(io::Error::other("could not persist the mail commit"));
            }
            if journal_writes == 4 {
                return Err(io::Error::other("could not rearm the rollback journal"));
            }
        }
        Ok(())
    });
    assert!(apply(input.clone()).await.is_err());
    assert_eq!(fs::read(runner.local(POSTFIX)).unwrap(), old_main);
    assert_eq!(fs::read(runner.local(POSTFIX_MASTER)).unwrap(), old_master);
    assert_eq!(fs::read(runner.local(DOVECOT)).unwrap(), old_dovecot);
    assert!(!runner.lmtp_stopped.load(Ordering::Relaxed));
    assert_eq!(read_state(&ops.fs).unwrap()[DOMAIN].settings.revision, 1);
    assert!(!runner.local(MAIL_JOURNAL).exists());

    ops.fs.on_transaction_write(|_, _| Ok(()));
    apply(input.clone()).await.unwrap();
    let routes = runner.active_routes().unwrap();
    let transports = fs::read_to_string(runner.local(&routes[3])).unwrap();
    assert!(transports.contains("example.net smtp:[new-relay.example.org]:25\n"));
    assert_eq!(read_state(&ops.fs).unwrap()[DOMAIN].settings.revision, 2);
    assert!(!runner.local(MAIL_JOURNAL).exists());

    let running = runner.clone();
    let mut writes = 0;
    ops.fs.on_transaction_write(move |path, write| {
        if path == Path::new(MAIL_JOURNAL) && write == TransactionWrite::Write {
            writes += 1;
            if writes == 3 {
                let routes = running.active_routes().unwrap();
                assert_eq!(routes.len(), 4);
                assert!(
                    fs::read_to_string(running.local(&routes[3]))
                        .unwrap()
                        .contains("example.net retry:4.3.0 Mail route activation pending")
                );
            }
        }
        Ok(())
    });
    input.revision = 3;
    input.split_delivery = None;
    apply(input).await.unwrap();
    assert_eq!(runner.active_routes().unwrap().len(), 3);
}

#[tokio::test]
async fn persistent_postfix_failure_leaves_lmtp_running_in_both_journal_phases() {
    let (_temp, ops, runner) = fixture();
    let apply = |input| {
        Box::pin(publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + Duration::from_secs(20),
            false,
            test_storage,
        ))
    };
    let mut input = settings();
    input.catch_all = None;
    input.split_delivery = Some("old-relay.example.org".into());
    apply(input.clone()).await.unwrap();
    let prior = [POSTFIX, POSTFIX_MASTER, DOVECOT, PASSWD, STATE]
        .map(|path| (path, fs::read(runner.local(path)).unwrap()));
    input.revision = 2;
    input.split_delivery = Some("new-relay.example.org".into());

    runner.fail_prepared_probe.store(true, Ordering::Relaxed);
    runner.fail_rollback_reload.store(true, Ordering::Relaxed);
    assert!(apply(input.clone()).await.is_err());
    for (path, expected) in &prior {
        assert_eq!(&fs::read(runner.local(path)).unwrap(), expected);
    }
    let journal = || fs::read_to_string(runner.local(MAIL_JOURNAL)).unwrap();
    assert!(journal().contains("\"phase\":\"publishing\""));
    assert!(!runner.lmtp_stopped.load(Ordering::Relaxed));
    crate::config_txn::recover_mail_on_start(&ops.fs)
        .await
        .unwrap();
    assert!(journal().contains("\"phase\":\"publishing\""));

    runner.fail_prepared_probe.store(false, Ordering::Relaxed);
    runner.fail_rollback_reload.store(false, Ordering::Relaxed);
    crate::config_txn::recover(ops.fs.clone(), runner.clone()).await;
    assert!(!runner.local(MAIL_JOURNAL).exists());

    runner.reject_split_candidate.store(true, Ordering::Relaxed);
    assert!(apply(input).await.is_err());
    assert!(journal().contains("\"phase\":\"committed\""));
    assert!(!runner.lmtp_stopped.load(Ordering::Relaxed));
    assert_eq!(fs::read(runner.local(DOVECOT)).unwrap(), prior[2].1);
    assert_eq!(read_state(&ops.fs).unwrap()[DOMAIN].settings.revision, 2);
    crate::config_txn::recover_mail_on_start(&ops.fs)
        .await
        .unwrap();
    assert!(journal().contains("\"phase\":\"committed\""));
    runner
        .reject_split_candidate
        .store(false, Ordering::Relaxed);
    crate::config_txn::recover(ops.fs.clone(), runner.clone()).await;
    assert!(!runner.local(MAIL_JOURNAL).exists());
    let active = runner.active_routes().unwrap();
    assert!(
        fs::read_to_string(runner.local(&active[3]))
            .unwrap()
            .contains("smtp:[new-relay.example.org]:25")
    );
}

#[tokio::test]
async fn legacy_reserved_domain_catch_all_is_ignored_during_publication() {
    let (_temp, ops, runner) = fixture();
    let reserved = lpanel_proto::validate::LIST_DOMAIN;
    let legacy = MailDomain {
        domain: reserved.into(),
        user: "legacy".into(),
        site_id: 99,
        mailboxes: Vec::new(),
        forwarders: Vec::new(),
        ..settings()
    };
    let published = PublishedDomain {
        settings: legacy,
        revoked: Vec::new(),
        retired: Vec::new(),
        credentials_pending: false,
        project: None,
    };
    write_state(&ops.fs, &Domains::from([(reserved.into(), published)])).unwrap();
    let mut input = settings();
    input.lists.push(lpanel_proto::validate::MailingList {
        local: "news".into(),
        id: ID.into(),
        generation: NonZeroU64::new(21).unwrap(),
    });
    publish(
        &ops,
        input,
        Some(HOST),
        Instant::now() + Duration::from_secs(20),
        false,
        test_storage,
    )
    .await
    .unwrap();
    let routes = runner.active_routes().unwrap();
    let domains = fs::read_to_string(runner.local(&routes[0])).unwrap();
    let aliases = fs::read_to_string(runner.local(&routes[2])).unwrap();
    assert!(!domains.contains(reserved));
    assert!(
        !aliases
            .lines()
            .any(|line| line.starts_with("@lpanel-list.invalid "))
    );
    assert!(aliases.contains(&format!("news@example.net 21-{ID}@{reserved}")));
    assert!(!runner.local(MAIL_JOURNAL).exists());
}

#[tokio::test]
async fn validation_and_postfix_apply_failures_restore_the_published_files() {
    let (temp, ops, runner) = fixture();
    let deadline = || Instant::now() + Duration::from_secs(20);
    let apply = |input| {
        Box::pin(publish(
            &ops,
            input,
            Some(HOST),
            deadline(),
            false,
            test_storage,
        ))
    };
    let env = |_: &str| Ok("panel.example.org".to_owned());
    let installed = |path: &str| temp.path().join(path.trim_start_matches('/'));
    assert!(
        apply(MailDomain {
            user: "bobby".into(),
            ..settings()
        })
        .await
        .is_err()
    );
    assert!(runner.calls.lock().unwrap().is_empty());
    runner.fail_validation.store(true, Ordering::Relaxed);
    assert!(apply(settings()).await.is_err());
    assert!(!installed(STATE).exists());
    assert!(!installed(PASSWD).exists());
    assert_eq!(
        fs::read_to_string(installed(POSTFIX)).unwrap(),
        "inet_interfaces = loopback-only\n"
    );
    assert_eq!(
        fs::read_to_string(installed(DOVECOT)).unwrap(),
        "# distro default\n"
    );

    runner.fail_map_validation.store(true, Ordering::Relaxed);
    assert!(apply(settings()).await.is_err());
    assert!(!installed(STATE).exists());
    apply(settings()).await.unwrap();
    assert_eq!(
        fs::metadata(installed(&runner.active_routes().unwrap()[2]))
            .unwrap()
            .mode()
            & 0o777,
        0o640
    );
    runner.calls.lock().unwrap().clear();
    assert!(require_empty(&ops.fs, "alice", Some(DOMAIN)).is_err());
    let mut target = Map::from_iter([
        ("user".into(), json!("alice")),
        ("domain".into(), json!(DOMAIN)),
        ("site_id".into(), json!(8)),
        ("local".into(), json!("hello")),
    ]);
    assert_eq!(
        usage(&ops, &target, deadline(), env).await.unwrap(),
        json!({"used_kib": 167})
    );
    target.insert("site_id".into(), json!(7));
    assert!(matches!(
        usage(&ops, &target, deadline(), env)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    ));

    let mut cleared = settings();
    cleared.revision = 2;
    cleared.mailboxes.clear();
    cleared.forwarders.clear();
    cleared.catch_all = None;
    runner.fail_postfix_apply.store(true, Ordering::Relaxed);
    assert!(apply(cleared.clone()).await.is_err());
    assert_eq!(read_state(&ops.fs).unwrap()[DOMAIN].settings.revision, 1);
    assert!(
        !fs::read_to_string(installed(PASSWD))
            .unwrap()
            .contains("hashed-fixture")
    );
    assert!(
        !runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|call| call.program == "/usr/sbin/runuser")
    );

    let mut updated = settings();
    updated.revision = 2;
    updated.mailboxes[0].password_hash = "candidate-hash".into();
    updated.forwarders[0].destination = "updated@elsewhere.test".into();
    let recover = |input| Box::pin(publish(&ops, input, None, deadline(), true, test_storage));
    let mut replaced = updated.clone();
    replaced.mailboxes[0].id = "f".repeat(32);
    assert!(matches!(
        apply(replaced).await.unwrap_err().code,
        ErrorCode::Conflict
    ));

    let revoked_state = fs::read(installed(STATE)).unwrap();
    let revoked_passdb = fs::read(installed(PASSWD)).unwrap();
    runner.fail_revocation.store(true, Ordering::Relaxed);
    assert!(apply(updated.clone()).await.is_err());
    assert_eq!(fs::read(installed(STATE)).unwrap(), revoked_state);
    assert_eq!(fs::read(installed(PASSWD)).unwrap(), revoked_passdb);

    runner.stale_postfix_route.store(true, Ordering::Relaxed);
    assert!(apply(updated.clone()).await.is_err());
    runner.stale_postfix_route.store(false, Ordering::Relaxed);
    assert_eq!(read_state(&ops.fs).unwrap()[DOMAIN].settings.revision, 1);
    assert!(
        fs::read_to_string(installed(PASSWD))
            .unwrap()
            .contains("candidate-hash")
    );
    assert!(matches!(
        recover(updated.clone()).await.unwrap_err().code,
        ErrorCode::NotFound
    ));

    apply(updated.clone()).await.unwrap();
    recover(updated).await.unwrap();
    assert!(
        fs::read_to_string(installed(PASSWD))
            .unwrap()
            .contains("candidate-hash")
    );

    cleared.revision = 3;
    apply(cleared.clone()).await.unwrap();
    apply(cleared).await.unwrap();
    assert!(apply(settings()).await.is_err());
    assert!(
        fs::read_to_string(installed(&runner.active_routes().unwrap()[2]))
            .unwrap()
            .starts_with("@@@@ ")
    );
    require_empty(&ops.fs, "alice", Some(DOMAIN)).unwrap();
    assert!(runner.calls.lock().unwrap().iter().any(|call| {
        call.program == "/usr/sbin/runuser"
            && call.args.last() == Some(&OsString::from(format!("{HOME}/alice/{ID}")))
    }));
    let mut reprovisioned = settings();
    reprovisioned.site_id = 9;
    reprovisioned.ownership_generation = NonZeroU64::new(22);
    Box::pin(publish(
        &ops,
        reprovisioned,
        Some(HOST),
        deadline(),
        false,
        |_, domains, _| {
            assert_eq!(domains[DOMAIN].project, None);
            domains.get_mut(DOMAIN).unwrap().project = Some(1002);
            Ok(())
        },
    ))
    .await
    .unwrap();
    assert!(
        fs::read_to_string(installed(USERDB))
            .unwrap()
            .contains(&format!("/var/vmail/alice/{ID}"))
    );
}

#[test]
fn storage_checks_account_totals_and_reserves_capacity() {
    let (_temp, ops, _) = fixture();
    let existing = settings();
    let mut requested = settings();
    requested.domain = "another.example".into();
    requested.mailboxes[0].quota_mb = 501;
    let domains = BTreeMap::from([(
        existing.domain.clone(),
        PublishedDomain {
            settings: existing,
            revoked: vec![],
            retired: vec![],
            credentials_pending: false,
            project: None,
        },
    )]);
    let mut domains = domains;
    domains.insert(
        requested.domain.clone(),
        PublishedDomain {
            settings: requested,
            revoked: Vec::new(),
            retired: Vec::new(),
            credentials_pending: false,
            project: None,
        },
    );
    let error = storage::prepare(&ops.fs, &mut domains, Some("alice")).unwrap_err();
    assert!(error.message.contains("account's mail storage limit"));
}

#[tokio::test]
async fn verified_dovecot_records_gate_new_postfix_routes_and_failed_writes_roll_back() {
    use crate::fs_root::TransactionWrite;

    let (temp, ops, runner) = fixture();
    let apply = |input| {
        Box::pin(publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + Duration::from_secs(20),
            false,
            test_storage,
        ))
    };
    runner.missing_guard.store(true, Ordering::Relaxed);
    assert!(apply(settings()).await.is_err());
    assert!(!temp.path().join(&STATE[1..]).exists());
    assert!(
        !runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|cmd| cmd.args.first().is_some_and(|arg| arg == "stop"))
    );
    runner.missing_guard.store(false, Ordering::Relaxed);
    apply(settings()).await.unwrap();

    let installed = |path: &str| temp.path().join(path.trim_start_matches('/'));
    let routes = runner.active_routes().unwrap();
    let paths = [
        STATE, PASSWD, USERDB, DOVECOT, POSTFIX, &routes[0], &routes[1], &routes[2],
    ];
    let original = paths.map(|path| fs::read(installed(path)).unwrap());
    let mut updated = settings();
    updated.revision = 2;
    let mut added = updated.mailboxes[0].clone();
    added.id = "a".repeat(32);
    added.local = "new".into();
    updated.mailboxes.push(added);

    let mut failed = false;
    ops.fs.on_transaction_write(move |path, write| {
        if path == Path::new(USERDB) && matches!(write, TransactionWrite::SyncFile) && !failed {
            failed = true;
            return Err(io::Error::other("injected userdb publication failure"));
        }
        Ok(())
    });
    assert!(apply(updated.clone()).await.is_err());
    assert_eq!(
        paths.map(|path| fs::read(installed(path)).unwrap()),
        original
    );

    runner.stale_userdb.store(true, Ordering::Relaxed);
    assert!(apply(updated.clone()).await.is_err());
    assert_eq!(
        paths.map(|path| fs::read(installed(path)).unwrap()),
        original
    );

    runner.calls.lock().unwrap().clear();
    apply(updated).await.unwrap();
    let calls = runner.calls.lock().unwrap();
    let user_probe = calls
        .iter()
        .position(|cmd| {
            cmd.program == DOVEADM && cmd.args.iter().any(|arg| arg == "new@example.net")
        })
        .unwrap();
    let postfix_reload = calls
        .iter()
        .position(|cmd| cmd.program == "/usr/sbin/postfix" && cmd.args == ["reload"])
        .unwrap();
    assert!(user_probe < postfix_reload);
}

#[tokio::test]
async fn reassignment_reserves_a_new_queue_generation_even_after_a_failed_publication() {
    let (_temp, ops, runner) = fixture();
    let apply = |input| {
        Box::pin(publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + Duration::from_secs(20),
            false,
            test_storage,
        ))
    };
    let generation = || {
        let state: Value =
            serde_json::from_slice(&fs::read(runner.local(TRACKING_STATE)).unwrap()).unwrap();
        state[DOMAIN].clone()
    };
    let first = settings();
    apply(first.clone()).await.unwrap();
    assert_eq!(
        generation(),
        json!({"ownership_generation": 21, "queue_generation": 1})
    );
    assert!(
        fs::read_to_string(runner.local(POSTFIX))
            .unwrap()
            .contains("syslog_name = postfix/lpanel-track-1")
    );

    let mut cleared = first.clone();
    cleared.revision += 1;
    cleared.mailboxes.clear();
    cleared.forwarders.clear();
    cleared.catch_all = None;
    apply(cleared).await.unwrap();
    let mut new_site = first;
    new_site.ownership_generation = NonZeroU64::new(22);
    new_site.mailboxes[0].id = "a".repeat(32);
    runner.fail_validation.store(true, Ordering::Relaxed);
    assert!(apply(new_site.clone()).await.is_err());
    assert_eq!(
        generation(),
        json!({"ownership_generation": 21, "queue_generation": 1})
    );

    apply(new_site).await.unwrap();
    assert_eq!(
        generation(),
        json!({"ownership_generation": 22, "queue_generation": 3})
    );
    assert!(
        fs::read_to_string(runner.local(POSTFIX))
            .unwrap()
            .contains("syslog_name = postfix/lpanel-track-3")
    );
}

#[tokio::test]
async fn adding_a_forwarder_and_removing_discard_switches_sieve_before_routes_and_rolls_back_in_reverse()
 {
    use crate::fs_root::TransactionWrite;

    let (_temp, ops, runner) = fixture();
    let apply = |input| {
        Box::pin(publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + Duration::from_secs(20),
            false,
            test_storage,
        ))
    };
    let mut first = settings();
    first.mailboxes[0].filters = vec![serde_json::from_value(json!({
        "header": "subject", "comparison": "contains", "value": "urgent", "action": {"kind": "discard"}
    })).unwrap()];
    apply(first.clone()).await.unwrap();
    let previous = runner.active_routes().unwrap();
    let link = runner.local(SIEVE_CURRENT);
    let previous_sieve = fs::read_link(&link).unwrap();

    let mut second = first;
    second.revision += 1;
    second.mailboxes[0].filters.clear();
    second.forwarders.push(lpanel_proto::validate::Forwarder {
        local: "added".into(),
        destination: format!("hello@{DOMAIN}"),
    });
    let fixture = runner.clone();
    let candidate_link = link.clone();
    let old_link = previous_sieve.clone();
    let old_routes = previous.clone();
    let checked_order = Arc::new(AtomicBool::new(false));
    let checked = checked_order.clone();
    ops.fs.on_transaction_write(move |path, write| {
        if path == Path::new(POSTFIX) && matches!(write, TransactionWrite::SyncFile) {
            assert_ne!(fs::read_link(&candidate_link).unwrap(), old_link);
            let script = fixture.local(&format!("{SIEVE_CURRENT}/{DOMAIN}/hello.sieve"));
            assert!(!fs::read_to_string(&script).unwrap().contains("discard;"));
            assert!(script.with_extension("svbin").is_file());
            assert_ne!(fixture.active_routes().unwrap(), old_routes);
            assert!(
                !fs::read_to_string(fixture.local(DOVECOT))
                    .unwrap()
                    .contains("protocols = imap pop3 lmtp")
            );
            checked.store(true, Ordering::Relaxed);
            *fixture.rollback_sieve.lock().unwrap() = Some((old_link.clone(), old_routes.clone()));
            fixture.fail_postfix_apply.store(true, Ordering::Relaxed);
        }
        Ok(())
    });
    assert!(apply(second.clone()).await.is_err());
    assert!(checked_order.load(Ordering::Relaxed));
    assert!(runner.rollback_sieve.lock().unwrap().is_none());
    assert_eq!(runner.active_routes().unwrap(), previous);
    assert_eq!(fs::read_link(&link).unwrap(), previous_sieve);
    assert!(
        fs::read_to_string(runner.local(&format!("{SIEVE_CURRENT}/{DOMAIN}/hello.sieve")))
            .unwrap()
            .contains("discard;")
    );
    assert!(!runner.local(MAIL_JOURNAL).exists());

    ops.fs.on_transaction_write(|_, _| Ok(()));
    apply(second).await.unwrap();
    assert!(
        fs::read_to_string(runner.local(&runner.active_routes().unwrap()[2]))
            .unwrap()
            .contains("added@example.net hello@example.net")
    );
    assert!(
        !fs::read_to_string(runner.local(&format!("{SIEVE_CURRENT}/{DOMAIN}/hello.sieve")))
            .unwrap()
            .contains("discard;")
    );
    assert!(
        fs::read_to_string(runner.local(DOVECOT))
            .unwrap()
            .contains("protocols = imap pop3 lmtp")
    );
}

#[tokio::test]
async fn failed_credential_commit_restores_dovecot_without_postfix() {
    use crate::fs_root::TransactionWrite;
    let (_temp, ops, runner) = fixture();
    let apply = |input| {
        Box::pin(publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + Duration::from_secs(20),
            false,
            test_storage,
        ))
    };
    apply(settings()).await.unwrap();
    let files = [STATE, PASSWD, DOVECOT, POSTFIX, submission::ACTIVE];
    let old = files.map(|path| fs::read(runner.local(path)).unwrap());
    let mut changed = settings();
    changed.revision = 2;
    changed.mailboxes[0].password_hash = "candidate-hash".into();
    let mut writes = 0;
    let fake = runner.clone();
    ops.fs.on_transaction_write(move |path, write| {
        if path == Path::new(CREDENTIAL_JOURNAL) && write == TransactionWrite::Write {
            writes += 1;
            if writes == 3 {
                let gated = fs::read_to_string(fake.local(PASSWD)).unwrap();
                assert!(!gated.contains("candidate-hash"));
                assert!(!gated.contains("hashed-fixture"));
                return Err(io::Error::other("injected credential commit failure"));
            }
        }
        Ok(())
    });
    runner.calls.lock().unwrap().clear();
    assert!(apply(changed).await.is_err());
    assert_eq!(old, files.map(|path| fs::read(runner.local(path)).unwrap()));
    assert!(!runner.local(CREDENTIAL_JOURNAL).exists());
    assert!(
        !runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|call| call.program == "/usr/sbin/postfix")
    );
}

#[tokio::test]
async fn reboot_finishes_durable_mail_commit_without_service_commands() {
    use crate::fs_root::TransactionWrite;

    let (temp, ops, runner) = fixture();
    let apply = |input| {
        Box::pin(publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + Duration::from_secs(20),
            false,
            test_storage,
        ))
    };
    apply(settings()).await.unwrap();
    let sieve = runner.local(&format!("{SIEVE_CURRENT}/{DOMAIN}/hello.sieve"));
    assert!(sieve.is_file());
    let legacy = runner.local(&format!("{SIEVE_DIR}/{DOMAIN}/hello.sieve"));
    assert!(legacy.is_file());
    let mut changed = settings();
    changed.revision = 2;
    changed.mailboxes[0].vacation = None;
    let mut failed = false;
    let state = runner.clone();
    let sieve_at_commit = sieve.clone();
    let mut journal_writes = 0;
    ops.fs.on_transaction_write(move |path, write| {
        if path == Path::new(MAIL_JOURNAL) && matches!(write, TransactionWrite::Write) {
            journal_writes += 1;
            if journal_writes == 3 {
                assert!(!sieve_at_commit.exists());
            }
        }
        if path == Path::new(STATE) && matches!(write, TransactionWrite::SyncFile) && !failed {
            failed = true;
            assert!(
                fs::read_to_string(state.local(MAIL_JOURNAL))
                    .unwrap()
                    .contains("\"phase\":\"committed\"")
            );
            assert!(
                fs::read_to_string(state.local(PASSWD))
                    .unwrap()
                    .contains("hashed-fixture")
            );
            return Err(io::Error::other("interrupted committed publication"));
        }
        Ok(())
    });
    assert!(apply(changed.clone()).await.is_err());
    assert!(runner.local(MAIL_JOURNAL).exists());
    fs::write(temp.path().join("proc/sys/kernel/random/boot_id"), REBOOT).unwrap();
    runner.calls.lock().unwrap().clear();
    crate::config_txn::recover_mail_on_start(&ops.fs)
        .await
        .unwrap();
    assert!(!sieve.exists());
    assert!(!legacy.exists());
    assert!(
        fs::read_to_string(runner.local(PASSWD))
            .unwrap()
            .contains("hashed-fixture")
    );
    assert!(!runner.local(MAIL_JOURNAL).exists());

    changed.revision = 3;
    apply(changed).await.unwrap();
    assert!(runner.calls.lock().unwrap().is_empty());
    assert_eq!(read_state(&ops.fs).unwrap()[DOMAIN].settings.revision, 3);
}

#[tokio::test]
async fn reboot_mid_route_probe_restores_the_committed_generation() {
    let (temp, ops, runner) = fixture();
    Box::pin(publish(
        &ops,
        settings(),
        Some(HOST),
        Instant::now() + Duration::from_secs(20),
        false,
        test_storage,
    ))
    .await
    .unwrap();
    let committed = runner.active_routes().unwrap();
    let old_master = fs::read(runner.local(POSTFIX_MASTER)).unwrap();
    let old_senders = fs::read(runner.local(submission::ACTIVE)).unwrap();
    let mut candidate = settings();
    candidate.revision = 2;
    candidate.catch_all = None;
    candidate.split_delivery = Some("secondary.example.org".into());
    candidate.lists.push(lpanel_proto::validate::MailingList {
        local: "news".into(),
        id: ID.into(),
        generation: NonZeroU64::new(21).unwrap(),
    });
    candidate.mailboxes[0].password_hash = "candidate-hash".into();
    candidate.forwarders[0].destination = "updated@elsewhere.test".into();
    runner.crash_on_route_check.store(true, Ordering::Relaxed);

    let publishing = ops.clone();
    let crash = tokio::spawn(async move {
        Box::pin(publish(
            &publishing,
            candidate,
            Some(HOST),
            Instant::now() + Duration::from_secs(20),
            false,
            test_storage,
        ))
        .await
    })
    .await;
    assert!(crash.unwrap_err().is_panic());
    let partial = runner.active_routes().unwrap();
    assert_eq!(partial.len(), 6);
    assert_ne!(partial, committed);
    assert_ne!(fs::read(runner.local(POSTFIX_MASTER)).unwrap(), old_master);
    assert!(runner.local(MAIL_JOURNAL).exists());
    assert!(
        fs::read_to_string(runner.local(PASSWD))
            .unwrap()
            .contains("candidate-hash")
    );
    assert!(submission_configured(&ops.fs).unwrap());
    assert!(
        !fs::read_to_string(runner.local(DOVECOT))
            .unwrap()
            .contains("protocols = imap pop3 lmtp")
    );

    fs::write(temp.path().join("proc/sys/kernel/random/boot_id"), REBOOT).unwrap();
    runner.calls.lock().unwrap().clear();
    crate::config_txn::recover_mail_on_start(&ops.fs)
        .await
        .unwrap();
    assert_eq!(runner.active_routes().unwrap(), committed);
    assert_eq!(fs::read(runner.local(POSTFIX_MASTER)).unwrap(), old_master);
    assert!(partial.iter().all(|path| !runner.local(path).exists()));
    assert_ne!(
        fs::read(runner.local(submission::ACTIVE)).unwrap(),
        old_senders
    );
    let restored = read_state(&ops.fs).unwrap();
    assert_eq!(restored[DOMAIN].settings.revision, 1);
    assert_eq!(
        restored[DOMAIN].settings.mailboxes[0].password_hash,
        "candidate-hash"
    );
    assert!(
        fs::read_to_string(runner.local(PASSWD))
            .unwrap()
            .contains("candidate-hash")
    );
    assert!(
        fs::read_to_string(runner.local(DOVECOT))
            .unwrap()
            .contains("protocols = imap pop3 lmtp")
    );
    assert!(runner.calls.lock().unwrap().is_empty());
    assert!(!runner.local(MAIL_JOURNAL).exists());
}

#[test]
fn mailbox_spam_rules_require_authenticated_identity_before_allowing_a_sender() {
    let mut mail = settings();
    mail.mailboxes[0].spam = Some(validate::MailboxSpam {
        threshold: 7,
        move_to_junk: true,
        allow: vec!["friend@example.org".into()],
        block: vec!["junk@example.org".into()],
    });
    let scripts = sieve_scripts(Some(&mail)).unwrap();
    insta::assert_snapshot!(scripts["hello@example.net"], @r#"
    require "vacation";
    require ["fileinto", "mailbox", "envelope", "relational", "comparator-i;ascii-numeric"];
    if envelope :is "from" ["junk@example.org"] { fileinto :create "Junk"; stop; }
    if header :value "ge" :comparator "i;ascii-numeric" "X-Lpanel-Spam-Score" "7" { fileinto :create "Junk"; stop; }
    vacation :days 7 :subject "Automatic reply" text:
    Away this week.
    ..
    ..;
    .
    ;
    "#);
}

#[tokio::test]
async fn clearing_mail_rolls_back_routing_and_dkim_together() {
    let (_root, ops, runner) = fixture();
    let current = settings();
    let generation = current.ownership_generation.unwrap();
    let apply = |input, recovery| {
        publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + SERVICE_TIMEOUT,
            recovery,
            test_storage,
        )
    };
    apply(current.clone(), false).await.unwrap();
    ops.fs
        .write_atomic(
            SPAM_POLICY,
            &serde_json::to_vec(&validate::SpamPolicyRevision {
                revision: 1,
                reset_id: None,
                policy: validate::SpamPolicy {
                    enabled: true,
                    ..Default::default()
                },
            })
            .unwrap(),
            0o600,
            root_owner(),
        )
        .unwrap();
    let key = dkim::seed_signing_selection(&ops.fs, DOMAIN, generation);
    let pending = format!("/etc/rspamd/lpanel-dkim/{generation}/lp0123456789abcdef0124.pem");
    ops.fs
        .write_atomic(&pending, b"prepared key", 0o600, root_owner())
        .unwrap();
    let routes = runner.active_routes().unwrap();
    let main = fs::read(runner.local(POSTFIX)).unwrap();
    let signing = fs::read(runner.local(dkim::CONFIG)).unwrap();
    let mut empty = current;
    empty.revision += 1;
    empty.mailboxes.clear();
    empty.forwarders.clear();
    empty.catch_all = None;
    assert!(empty.is_empty());

    let assert_restored = || {
        let state = read_state(&ops.fs).unwrap();
        assert_eq!(state[DOMAIN].settings.revision, empty.revision - 1);
        assert!(!state[DOMAIN].settings.is_empty());
        assert_eq!(runner.active_routes().unwrap(), routes);
        assert_eq!(fs::read(runner.local(POSTFIX)).unwrap(), main);
        assert_eq!(fs::read(runner.local(dkim::CONFIG)).unwrap(), signing);
        assert!(runner.local(&key).exists());
        assert_eq!(fs::read(runner.local(&pending)).unwrap(), b"prepared key");
        assert_eq!(
            fs::metadata(runner.local(&pending)).unwrap().mode() & 0o777,
            0o600
        );
        assert!(!runner.local(MAIL_JOURNAL).exists());
    };
    for fault in [
        &runner.fail_dkim_validation,
        &runner.fail_dkim_probe,
        &runner.fail_postfix_apply,
    ] {
        fault.store(true, Ordering::Relaxed);
        assert!(apply(empty.clone(), false).await.is_err());
        assert_restored();
    }

    runner.crash_on_route_check.store(true, Ordering::Relaxed);
    let interrupted = ops.clone();
    let clearing = empty.clone();
    assert!(
        tokio::spawn(async move {
            publish(
                &interrupted,
                clearing,
                Some(HOST),
                Instant::now() + SERVICE_TIMEOUT,
                false,
                test_storage,
            )
            .await
        })
        .await
        .unwrap_err()
        .is_panic()
    );
    assert!(!runner.local(dkim::CONFIG).exists());
    assert!(runner.local(&key).exists());
    drop(
        Box::pin(ConfigGuard::acquire(
            &ops.fs,
            ops.runner.as_ref(),
            Instant::now() + SERVICE_TIMEOUT,
            &ops.recovery,
        ))
        .await
        .unwrap(),
    );
    assert_restored();

    assert_eq!(
        apply(empty.clone(), false).await.unwrap()["revision"],
        empty.revision
    );
    assert!(!runner.local(dkim::CONFIG).exists());
    assert!(!runner.local(&key).exists());
    assert!(!runner.local(&pending).exists());
    assert!(read_state(&ops.fs).unwrap()[DOMAIN].settings.is_empty());
}

#[tokio::test]
async fn clearing_mail_validates_remaining_dkim_config_with_scanning_disabled() {
    let (_root, ops, runner) = fixture();
    let current = settings();
    let apply = |input| {
        publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + SERVICE_TIMEOUT,
            false,
            test_storage,
        )
    };
    apply(current.clone()).await.unwrap();
    let removed =
        dkim::seed_signing_selection(&ops.fs, DOMAIN, current.ownership_generation.unwrap());
    let survivor =
        dkim::seed_signing_selection(&ops.fs, "other.example", NonZeroU64::new(123).unwrap());
    let previous = fs::read(runner.local(dkim::CONFIG)).unwrap();
    let routes = runner.active_routes().unwrap();
    let mut empty = current;
    empty.revision += 1;
    empty.mailboxes.clear();
    empty.forwarders.clear();
    empty.catch_all = None;
    runner.fail_dkim_validation.store(true, Ordering::Relaxed);
    assert!(apply(empty.clone()).await.is_err());
    assert_eq!(fs::read(runner.local(dkim::CONFIG)).unwrap(), previous);
    assert_eq!(runner.active_routes().unwrap(), routes);
    assert!(runner.local(&removed).exists());
    apply(empty).await.unwrap();
    let config = fs::read_to_string(runner.local(dkim::CONFIG)).unwrap();
    assert!(!config.contains(DOMAIN));
    assert!(config.contains("other.example"));
    assert!(!runner.local(&removed).exists());
    assert!(runner.local(&survivor).exists());
}

#[tokio::test]
async fn clearing_mail_removes_prepared_dkim_without_an_active_selector() {
    let (_root, ops, runner) = fixture();
    let mut current = settings();
    let apply = |input| {
        publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + SERVICE_TIMEOUT,
            false,
            test_storage,
        )
    };
    apply(current.clone()).await.unwrap();
    let generation = current.ownership_generation.unwrap();
    let directory = format!("/etc/rspamd/lpanel-dkim/{generation}");
    fs::create_dir_all(runner.local(&directory)).unwrap();
    let key = format!("{directory}/lp0123456789abcdef0124.pem");
    ops.fs
        .write_atomic(&key, b"prepared key", 0o600, root_owner())
        .unwrap();

    current.revision += 1;
    current.mailboxes.clear();
    current.forwarders.clear();
    current.catch_all = None;
    runner.fail_postfix_apply.store(true, Ordering::Relaxed);
    assert!(apply(current.clone()).await.is_err());
    assert_eq!(fs::read(runner.local(&key)).unwrap(), b"prepared key");
    apply(current).await.unwrap();
    assert!(!runner.local(&key).exists());
    assert!(!runner.local(dkim::CONFIG).exists());
}

#[tokio::test]
async fn publishing_and_clearing_hosted_mail_preserves_the_outbound_relay() {
    let (root, ops, _) = fixture();
    let main = root.path().join("etc/postfix/main.cf");
    let sasl = root.path().join("etc/postfix/lpanel_relay_sasl");
    let database = sasl.with_extension("db");
    let relay = "# BEGIN LPANEL OUTBOUND RELAY\nrelayhost = [smtp.example.test]:465\n\
                 smtp_sasl_password_maps = hash:/etc/postfix/lpanel_relay_sasl\n\
                 # END LPANEL OUTBOUND RELAY\n";
    fs::write(&main, format!("inet_interfaces = loopback-only\n{relay}")).unwrap();
    fs::write(&sasl, b"fake credential source").unwrap();
    fs::write(&database, b"fake compiled credential").unwrap();
    let mut empty = settings();
    empty.revision += 1;
    empty.mailboxes.clear();
    empty.forwarders.clear();
    empty.catch_all = None;
    for input in [settings(), empty] {
        publish(
            &ops,
            input,
            Some(HOST),
            Instant::now() + SERVICE_TIMEOUT,
            false,
            test_storage,
        )
        .await
        .unwrap();
        let published = fs::read_to_string(&main).unwrap();
        assert!(submission::active_map(&published).unwrap().is_some());
        assert!(published.contains(relay));
        let policy = validate::SpamPolicy {
            enabled: true,
            ..validate::SpamPolicy::default()
        };
        let filtered = spam::postfix_policy(&published, &policy, "fixture").unwrap();
        let reset =
            spam::postfix_policy(&filtered, &validate::SpamPolicy::default(), "reset").unwrap();
        assert!(filtered.contains(relay) && reset.contains(relay));
        assert_eq!(fs::read(&sasl).unwrap(), b"fake credential source");
        assert_eq!(fs::read(&database).unwrap(), b"fake compiled credential");
    }
}

#[test]
fn submission_sender_permissions_follow_explicit_aliases_within_the_account() {
    let original = settings();
    let mut other_domain = settings();
    other_domain.domain = "second.example.net".into();
    other_domain.mailboxes.clear();
    let mut other_account = settings();
    other_account.user = "bobby".into();
    other_account.domain = "third.example.net".into();
    other_account.mailboxes.clear();
    let senders = submission::senders([&original, &other_domain, &other_account].into_iter());
    assert_eq!(
        senders
            .iter()
            .map(|(address, sender)| (address.as_str(), sender.login.as_str()))
            .collect::<Vec<_>>(),
        [
            ("hello@example.net", "hello@example.net"),
            ("info@example.net", "hello@example.net"),
            ("info@second.example.net", "hello@example.net"),
        ]
    );
    assert_eq!(
        dkim::probe_identities(senders, "second.example.net"),
        ("hello@example.net".into(), "info@second.example.net".into())
    );
}

#[test]
fn submission_master_preserves_inbound_smtp_and_refuses_conflicting_listeners() {
    let existing = "smtp inet n - y - - smtpd\n#submission inet n - y - - smtpd\n";
    let master = submission::master(existing, "/cert.pem", "/key.pem").unwrap();
    assert!(master.starts_with(existing));
    assert_eq!(
        submission::master(&master, "/cert.pem", "/key.pem"),
        Some(master.clone())
    );
    for (service, wrapper) in [(587, "no"), (465, "yes")] {
        let (_, config) = master
            .split_once(&format!("0.0.0.0:{service} inet n - y - 32 smtpd\n"))
            .unwrap();
        let stanza = config
            .lines()
            .take_while(|line| line.starts_with("  -o "))
            .collect::<Vec<_>>()
            .join("\n");
        for option in [
            "smtpd_tls_security_level = encrypt",
            &format!("smtpd_tls_wrappermode = {wrapper}"),
            "smtpd_sasl_type = dovecot",
            "smtpd_sasl_path = private/lpanel-auth",
            "smtpd_relay_restrictions = permit_sasl_authenticated, reject",
            "smtpd_timeout = 20s",
            "smtpd_starttls_timeout = 10s",
            "smtpd_per_request_deadline = yes",
            "smtpd_client_auth_rate_limit = 10",
            "smtpd_client_connection_count_limit = 8",
            "smtpd_client_event_limit_exceptions = }",
            "smtpd_recipient_limit = 100",
            "smtpd_milters = $lpanel_submission_milters",
            "milter_macro_daemon_name = $lpanel_submission_context",
        ] {
            assert!(stanza.contains(option), "{option}");
        }
    }
    for service in ["submission", "submissions", "smtps", "127.0.0.1:587", "465"] {
        assert!(
            submission::master(
                &format!("{service} inet n - y - - smtpd"),
                "/cert.pem",
                "/key.pem"
            )
            .is_none()
        );
    }
}

#[tokio::test]
async fn submission_port_conflict_changes_no_listener_configuration_and_leaves_no_journal() {
    let (_temp, ops, runner) = fixture();
    let deadline = || Instant::now() + Duration::from_secs(20);
    runner
        .foreign_submission_listener
        .store(true, Ordering::Relaxed);
    publish(
        &ops,
        settings(),
        Some(HOST),
        deadline(),
        false,
        test_storage,
    )
    .await
    .unwrap();
    let files = [POSTFIX, POSTFIX_MASTER, PASSWD, submission::ACTIVE];
    let live = files.map(|path| fs::read(runner.local(path)).unwrap());
    let error = publish_submission(&ops, HOST, deadline())
        .await
        .unwrap_err();
    assert!(error.message.contains("465") && error.message.contains("owned by another process"));
    assert_eq!(
        live,
        files.map(|path| fs::read(runner.local(path)).unwrap())
    );
    assert!(!runner.local(MAIL_JOURNAL).exists());
    runner
        .foreign_submission_listener
        .store(false, Ordering::Relaxed);
    publish_submission(&ops, HOST, deadline()).await.unwrap();
    assert!(submission_configured(&ops.fs).unwrap());
}

#[tokio::test]
async fn submission_probe_failure_verifies_restored_ports_and_live_previous_generation() {
    let (_temp, ops, runner) = fixture();
    let deadline = || Instant::now() + Duration::from_secs(20);
    runner.fail_submission_probe.store(true, Ordering::Relaxed);
    publish(
        &ops,
        settings(),
        Some(HOST),
        deadline(),
        false,
        test_storage,
    )
    .await
    .unwrap();
    assert!(!submission_configured(&ops.fs).unwrap());
    assert!(!runner.local(MAIL_JOURNAL).exists());
    publish_submission(&ops, HOST, deadline()).await.unwrap();
    let files = [POSTFIX, POSTFIX_MASTER, PASSWD, submission::ACTIVE];
    let live = files.map(|path| fs::read(runner.local(path)).unwrap());
    runner.calls.lock().unwrap().clear();
    runner.fail_submission_probe.store(true, Ordering::Relaxed);
    assert!(publish_submission(&ops, HOST, deadline()).await.is_err());
    assert_eq!(
        live,
        files.map(|path| fs::read(runner.local(path)).unwrap())
    );
    let calls = runner.calls.lock().unwrap();
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.program == "/usr/bin/python3" && call.args[3] == HOST)
            .count(),
        3
    );
    assert!(!runner.local(MAIL_JOURNAL).exists());
}

#[tokio::test]
async fn submission_outage_keeps_password_reset_and_removal_effective() {
    for remove in [false, true] {
        let (_temp, ops, runner) = fixture();
        let apply = |input| {
            Box::pin(publish(
                &ops,
                input,
                Some(HOST),
                Instant::now() + Duration::from_secs(20),
                false,
                test_storage,
            ))
        };
        apply(settings()).await.unwrap();
        runner.calls.lock().unwrap().clear();

        let mut updated = settings();
        updated.revision += 1;
        if remove {
            updated.mailboxes.clear();
            updated.forwarders.clear();
            updated.catch_all = None;
        } else {
            updated.mailboxes[0].password_hash = "updated-fixture".into();
        }
        runner.fail_submission_probe.store(true, Ordering::Relaxed);
        apply(updated.clone()).await.unwrap();

        let passdb = fs::read_to_string(runner.local(PASSWD)).unwrap();
        assert!(!passdb.contains("hashed-fixture"));
        assert!(passdb.contains(submission::PROBE_LOGIN));
        if remove {
            assert_eq!(passdb.lines().count(), 1);
            assert!(fs::read_to_string(runner.local(USERDB)).unwrap().is_empty());
        } else {
            assert!(passdb.contains("updated-fixture"));
        }
        assert!(runner.calls.lock().unwrap().iter().any(|call| {
            call.program == DOVEADM && call.args.as_slice() == ["kick", "hello@example.net"]
        }));
        assert_eq!(
            read_state(&ops.fs).unwrap()[DOMAIN].settings.revision,
            updated.revision
        );
        assert!(submission_configured(&ops.fs).unwrap());
        assert!(runner.fail_submission_probe.load(Ordering::Relaxed));
        assert!(!runner.local(MAIL_JOURNAL).exists());

        if !remove {
            apply(updated).await.unwrap();
            assert!(submission_configured(&ops.fs).unwrap());
            assert!(
                fs::read_to_string(runner.local(POSTFIX_MASTER))
                    .unwrap()
                    .contains(submission::BEGIN)
            );
        }
    }
}

#[tokio::test]
async fn dkim_preparation_is_private_idempotent_and_bound_to_the_mail_owner() {
    use lpanel_proto::validate::{DkimAction, MailDkim};

    let (_temp, ops, _) = fixture();
    let input = settings();
    let generation = input.ownership_generation.unwrap();
    let revision = NonZeroU64::new(input.revision).unwrap();
    let (_, tracking_state) = tracking::prepare(&ops.fs, DOMAIN, Some(generation), true).unwrap();
    ops.fs
        .write_atomic(
            TRACKING_STATE,
            tracking_state.as_slice(),
            0o600,
            root_owner(),
        )
        .unwrap();
    write_state(
        &ops.fs,
        &BTreeMap::from([(
            DOMAIN.into(),
            PublishedDomain {
                settings: input,
                retired: vec![],
                revoked: vec![],
                credentials_pending: false,
                project: None,
            },
        )]),
    )
    .unwrap();
    let ops = Operations::new(
        ops.fs,
        Arc::new(crate::command::RealRunner),
        RecoveryHealth::default(),
    );
    let prepare = |selector: &str, generation| MailDkim {
        user: "alice".into(),
        domain: DOMAIN.into(),
        site_id: NonZeroU64::new(8).unwrap(),
        revision,
        ownership_generation: generation,
        selector: selector.into(),
        action: DkimAction::Prepare,
        public_key: None,
    };
    let first = "lp0123456789abcdef0123";
    let next = "lp0123456789abcdef0124";
    let deadline = || Instant::now() + Duration::from_secs(20);
    let public = dkim::configure(&ops, prepare(first, generation), deadline())
        .await
        .unwrap();
    let key_path = ops
        .fs
        .system_path("/")
        .join(format!("etc/rspamd/lpanel-dkim/{generation}/{first}.pem"));
    let private = fs::read_to_string(&key_path).unwrap();
    assert!(private.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert_eq!(fs::metadata(&key_path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(public["public_key"].as_str().unwrap().len(), 392);
    assert_eq!(public.as_object().unwrap().len(), 2);
    assert_eq!(
        dkim::configure(&ops, prepare(first, generation), deadline())
            .await
            .unwrap(),
        public
    );
    assert_eq!(fs::read_to_string(key_path).unwrap(), private);
    assert_ne!(
        dkim::configure(&ops, prepare(next, generation), deadline())
            .await
            .unwrap(),
        public
    );
    assert!(
        dkim::configure(
            &ops,
            prepare(next, NonZeroU64::new(99).unwrap()),
            deadline()
        )
        .await
        .is_err()
    );
    assert!(!ops.fs.system_path(dkim::CONFIG).exists());
    let stale = MailDkim {
        revision: NonZeroU64::new(revision.get() + 1).unwrap(),
        ..prepare(next, generation)
    };
    assert!(dkim::configure(&ops, stale, deadline()).await.is_err());
}
