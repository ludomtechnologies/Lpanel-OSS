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

use super::*;
use crate::{command::CommandRunner, config_txn::RecoveryHealth};

const DOMAIN: &str = "example.net";
const HOST: &str = "mail.panel.test";
const ID: &str = "0123456789abcdef0123456789abcdef";

fn settings() -> MailDomain {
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
    let original = "myorigin = /etc/mailname\ninet_interfaces = loopback-only\n";
    let generation = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let postfix = render::postfix_config(original, generation, 2).unwrap();
    assert_eq!(
        render::postfix_config(&postfix, generation, 2),
        Some(postfix.clone())
    );
    insta::assert_snapshot!(postfix, @r"
    myorigin = /etc/mailname
    inet_interfaces = loopback-only

    # BEGIN LPANEL MAIL HOSTING
    inet_interfaces = all
    mynetworks = 127.0.0.0/8, [::1]/128
    smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination
    smtpd_reject_unlisted_recipient = yes
    message_drop_headers = bcc, content-length, resent-bcc, return-path, x-lpanel-spam-score, x-lpanel-authenticated-sender
    smtpd_tls_security_level = may
    recipient_delimiter = +
    virtual_mailbox_domains = proxy:texthash:/etc/postfix/lpanel-domains.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    virtual_mailbox_maps = proxy:texthash:/etc/postfix/lpanel-mailboxes.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    virtual_alias_maps = proxy:texthash:/etc/postfix/lpanel-aliases.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    authorized_mailq_users = root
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

struct MailRunner {
    root: PathBuf,
    calls: Mutex<Vec<Command>>,
    fail_validation: AtomicBool,
    fail_map_validation: AtomicBool,
    fail_postfix_apply: AtomicBool,
    crash_on_route_check: AtomicBool,
    stale_postfix_route: AtomicBool,
    fail_revocation: AtomicBool,
    stale_userdb: AtomicBool,
    missing_guard: AtomicBool,
    stale_spam_accounts: AtomicBool,
    lmtp_stopped: AtomicBool,
    rollback_sieve: Mutex<Option<(PathBuf, [String; 3])>>,
    verified_addresses: Mutex<BTreeSet<String>>,
}

const MAIL_JOURNAL: &str = "/var/lib/lpanel-agent/transactions/mail.json";
const BOOT: &str = "11111111-2222-4333-8444-555555555555";
const REBOOT: &str = "66666666-2222-4333-8444-555555555555";

impl MailRunner {
    fn local(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn active_routes(&self) -> Option<[String; 3]> {
        active_routes(&fs::read_to_string(self.local(POSTFIX)).unwrap()).unwrap()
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
                ("/usr/sbin/postmap", "-q") => {
                    let map = command.args[2].to_str().unwrap();
                    let (kind, path) = map.rsplit_once(':').unwrap();
                    let live = kind == "proxy:texthash";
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
                (SYSTEMCTL, "show") => {
                    if command.args[1] == "--property=ActiveState" {
                        assert_eq!(command.args.last().unwrap(), "rspamd.service");
                        stdout = b"active\n".to_vec();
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
                        for line in routes.lines().filter(|line| !line.starts_with("@@@@ ")) {
                            assert!(verified.contains(line.strip_suffix(" OK").unwrap()));
                        }
                    }
                    i32::from(self.fail_postfix_apply.swap(false, Ordering::Relaxed))
                }
                (DOVEADM, "reload") => {
                    assert!(self.local(MAIL_JOURNAL).exists());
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
                    assert!(self.local(MAIL_JOURNAL).exists());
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
                    assert!(self.local(MAIL_JOURNAL).exists());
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

fn fixture() -> (TempDir, Operations, Arc<MailRunner>) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for directory in [
        "etc/postfix",
        "etc/lpanel",
        "proc/sys/kernel/random",
        "etc/dovecot",
        "etc/nginx/lpanel/sites",
        "var/lib/lpanel-agent",
        "var/lib/lpanel-agent/accounts",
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
        "alice:x:1001:1001::/home/alice:/usr/sbin/nologin\nlpanel-vmail:x:150:{gid}::/var/vmail:/usr/sbin/nologin\ndovecot:x:151:{gid}::/var/run/dovecot:/usr/sbin/nologin\npostfix:x:152:{gid}::/var/spool/postfix:/usr/sbin/nologin\n"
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
async fn mailbox_publication_restores_map_and_credentials_when_rspamd_has_the_old_map() {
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
    let previous_state = fs::read(runner.local(STATE)).unwrap();
    let previous_creds = fs::read(runner.local(PASSWD)).unwrap();
    runner.calls.lock().unwrap().clear();
    runner.stale_spam_accounts.store(true, Ordering::Relaxed);
    let mut candidate = settings();
    candidate.revision += 1;
    candidate.mailboxes.clear();
    candidate.forwarders.clear();
    candidate.catch_all = None;
    assert!(apply(candidate.clone()).await.is_err());
    assert_eq!(fs::read(&map).unwrap(), previous_map);
    assert_eq!(fs::read(runner.local(STATE)).unwrap(), previous_state);
    assert_eq!(fs::read(runner.local(PASSWD)).unwrap(), previous_creds);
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
    let original = fs::read(installed(STATE)).unwrap();
    let original_passwd = fs::read(installed(PASSWD)).unwrap();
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
    assert_eq!(fs::read(installed(STATE)).unwrap(), original);
    assert_eq!(fs::read(installed(PASSWD)).unwrap(), original_passwd);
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
    runner.stale_postfix_route.store(true, Ordering::Relaxed);
    assert!(apply(updated.clone()).await.is_err());
    runner.stale_postfix_route.store(false, Ordering::Relaxed);
    assert_eq!(fs::read(installed(STATE)).unwrap(), original);
    assert_eq!(fs::read(installed(PASSWD)).unwrap(), original_passwd);
    let recover = |input| Box::pin(publish(&ops, input, None, deadline(), true, test_storage));
    assert!(matches!(
        recover(updated.clone()).await.unwrap_err().code,
        ErrorCode::NotFound
    ));

    let mut replaced = updated.clone();
    replaced.mailboxes[0].id = "f".repeat(32);
    assert!(matches!(
        apply(replaced).await.unwrap_err().code,
        ErrorCode::Conflict
    ));
    runner.fail_revocation.store(true, Ordering::Relaxed);
    assert!(apply(updated.clone()).await.is_err());
    assert_eq!(fs::read(installed(STATE)).unwrap(), original);
    assert_eq!(fs::read(installed(PASSWD)).unwrap(), original_passwd);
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
async fn password_failure_rollback_stays_armed_and_boot_restores_original_state() {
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
    let previous_passwords = fs::read(runner.local(PASSWD)).unwrap();
    let original_state = fs::read(runner.local(STATE)).unwrap();
    let sieve = runner.local(&format!("{SIEVE_CURRENT}/{DOMAIN}/hello.sieve"));
    let original_sieve = fs::read(&sieve).unwrap();
    let sieve_at_commit = sieve.clone();
    let mut changed = settings();
    changed.revision = 2;
    changed.mailboxes[0].password_hash = "candidate-hash".into();
    changed.mailboxes[0].filters = vec![serde_json::from_value(json!({
        "header": "subject", "comparison": "contains", "value": "urgent", "action": {"kind": "discard"}
    })).unwrap()];

    // Fail the commit journal write after live probes and kick. Fail the
    // ensuing rollback kick so recovery must retain the journal.
    let mut writes = 0;
    let rollback = runner.clone();
    ops.fs.on_transaction_write(move |path, write| {
        if path == Path::new(MAIL_JOURNAL) && matches!(write, TransactionWrite::Write) {
            writes += 1;
            if writes == 3 {
                assert!(rollback.local(MAIL_JOURNAL).exists());
                assert!(
                    fs::read_to_string(&sieve_at_commit)
                        .unwrap()
                        .contains("discard;")
                );
                assert!(sieve_at_commit.with_extension("svbin").is_file());
                assert!(
                    !fs::read_to_string(rollback.local(DOVECOT))
                        .unwrap()
                        .contains("protocols = imap pop3 lmtp")
                );
                assert!(
                    !fs::read_to_string(rollback.local(PASSWD))
                        .unwrap()
                        .contains("candidate-hash")
                );
                rollback.fail_revocation.store(true, Ordering::Relaxed);
                return Err(io::Error::other("injected commit failure"));
            }
        }
        Ok(())
    });
    assert!(apply(changed).await.is_err());
    assert!(runner.local(MAIL_JOURNAL).exists());
    assert!(!ops.recovery.report().await.service_errors.is_empty());
    assert_eq!(fs::read(runner.local(PASSWD)).unwrap(), previous_passwords);
    assert!(
        crate::config_txn::recover_mail_on_start(&ops.fs)
            .await
            .is_err()
    );
    fs::write(temp.path().join("proc/sys/kernel/random/boot_id"), REBOOT).unwrap();
    runner.calls.lock().unwrap().clear();
    crate::config_txn::recover_mail_on_start(&ops.fs)
        .await
        .unwrap();
    assert!(!runner.local(MAIL_JOURNAL).exists());
    assert!(runner.calls.lock().unwrap().is_empty());
    assert_eq!(fs::read(runner.local(PASSWD)).unwrap(), previous_passwords);
    assert_eq!(fs::read(runner.local(STATE)).unwrap(), original_state);
    assert_eq!(fs::read(sieve).unwrap(), original_sieve);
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
    changed.mailboxes[0].password_hash = "candidate-hash".into();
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
                !fs::read_to_string(state.local(PASSWD))
                    .unwrap()
                    .contains("candidate-hash")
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
            .contains("candidate-hash")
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
    let state = fs::read(runner.local(STATE)).unwrap();
    let passwords = fs::read(runner.local(PASSWD)).unwrap();
    let mut candidate = settings();
    candidate.revision = 2;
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
    assert_ne!(partial, committed);
    assert!(runner.local(MAIL_JOURNAL).exists());
    assert_eq!(fs::read(runner.local(PASSWD)).unwrap(), passwords);

    fs::write(temp.path().join("proc/sys/kernel/random/boot_id"), REBOOT).unwrap();
    runner.calls.lock().unwrap().clear();
    crate::config_txn::recover_mail_on_start(&ops.fs)
        .await
        .unwrap();
    assert_eq!(runner.active_routes().unwrap(), committed);
    assert!(partial.iter().all(|path| !runner.local(path).exists()));
    assert_eq!(fs::read(runner.local(STATE)).unwrap(), state);
    assert_eq!(fs::read(runner.local(PASSWD)).unwrap(), passwords);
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
