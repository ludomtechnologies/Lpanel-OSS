use std::sync::Mutex;

use rcgen::{CertificateParams, KeyPair};
use time::{OffsetDateTime, macros::datetime};
use tokio::{
    sync::Notify,
    time::{advance, pause, resume, sleep, timeout, timeout_at},
};

use super::*;
use crate::{
    REQUEST_TIMEOUT,
    acme::{AcmeError, AcmeIssuer, StagedCertificate},
    fs_root::CONFIG_BACKUPS,
    site::ssl::{ACME_ISSUANCE_TIMEOUT, MAX_CONCURRENT_ORDERS, renew_due_with_env},
    templates::{TLS_CERT_FILE, TLS_KEY_FILE},
};

const TLS_DIR: &str = "/etc/lpanel/ssl/example.com";
const EXPIRY: OffsetDateTime = datetime!(2099-06-15 12:34:56 UTC);
const ATTEMPT: &str = "0123456789abcdef0123456789abcdef";
const OTHER_ATTEMPT: &str = "fedcba9876543210fedcba9876543210";

fn assert_no_key_snapshots(fixture: &Fixture) {
    let snapshots = fixture.path(CONFIG_BACKUPS);
    for snapshot in fs::read_dir(snapshots).unwrap() {
        assert!(!snapshot.unwrap().path().join(TLS_KEY_FILE).exists());
    }
}

struct Issuer {
    root: PathBuf,
    fs: FsRoot,
    runner: Arc<HostedRunner>,
    orders: Mutex<Vec<Vec<String>>>,
    failed_domain: Mutex<Option<String>>,
    pause: Option<OrderPause>,
}

#[derive(Default)]
struct OrderPause {
    started: Notify,
    resume: Notify,
}

impl AcmeIssuer for Issuer {
    fn issue<'a>(
        &'a self,
        names: &'a [String],
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<StagedCertificate, AcmeError>> + Send + 'a>> {
        Box::pin(async move {
            let path = vhost_path(&names[0]);
            let vhost =
                fs::read_to_string(self.root.join(path.strip_prefix("/").unwrap())).unwrap();
            assert!(vhost.contains("root /var/lib/lpanel-acme;"));
            let generation = nginx_generation(&self.fs).unwrap();
            assert_eq!(
                self.runner.services.served_generations().last(),
                Some(&generation)
            );
            self.orders.lock().unwrap().push(names.to_vec());
            if self.failed_domain.lock().unwrap().as_ref() == names.first() {
                return Err(AcmeError::Authorization);
            }
            if let Some(pause) = &self.pause {
                pause.started.notify_one();
                timeout_at(deadline, pause.resume.notified())
                    .await
                    .map_err(|_| AcmeError::Timeout)?;
            }
            let key = KeyPair::generate()?;
            let mut params = CertificateParams::new(names.to_vec())?;
            params.not_after = EXPIRY;
            let certificate = params.self_signed(&key)?;
            self.fs
                .stage_acme_certificate(
                    certificate.pem().as_bytes(),
                    key.serialize_pem().as_bytes(),
                    EXPIRY,
                )
                .map_err(AcmeError::from)
        })
    }
}

fn use_faked_issuer(fixture: &mut Fixture) -> Arc<Issuer> {
    set_issuer(fixture, None)
}

fn set_issuer(fixture: &mut Fixture, pause: Option<OrderPause>) -> Arc<Issuer> {
    let issuer = Arc::new(Issuer {
        root: fixture.root.path().to_owned(),
        fs: fixture.ops.fs.clone(),
        runner: fixture.runner.clone(),
        orders: Mutex::default(),
        failed_domain: Mutex::default(),
        pause,
    });
    fixture.ops.acme = Ok(issuer.clone());
    issuer
}

async fn issue(fixture: &Fixture) -> Result<Value, ResponseError> {
    issue_with_ops(&fixture.ops, "EXAMPLE.COM").await
}

async fn tracked_rpc(ops: &Operations, op: &str, attempt: &str) -> Result<Value, ResponseError> {
    let params = json!({"user": "alice", "domain": "example.com", "attempt_id": attempt});
    let params = params.as_object().unwrap();
    let deadline = Instant::now() + CONFIG_TIMEOUT;
    match op {
        "ssl.prepare_issue" => {
            crate::site::ssl::prepare_issue_with_env(ops, params, deadline, original_system_domains)
                .await
        }
        "ssl.issue" => {
            crate::site::ssl::dispatch_with_env(ops, params, deadline, original_system_domains)
                .await
        }
        "ssl.recover_issue" => {
            crate::site::ssl::recover_issue_with_env(ops, params, deadline, original_system_domains)
                .await
        }
        _ => panic!("unexpected test RPC {op}"),
    }
}

async fn tracked_issue(fixture: &Fixture, attempt: &str) -> Result<Value, ResponseError> {
    tracked_rpc(&fixture.ops, "ssl.prepare_issue", attempt).await?;
    tracked_rpc(&fixture.ops, "ssl.issue", attempt).await
}

async fn issue_with_ops(ops: &Operations, domain: &str) -> Result<Value, ResponseError> {
    crate::site::ssl::dispatch_with_env(
        ops,
        json!({"user": "alice", "domain": domain})
            .as_object()
            .unwrap(),
        Instant::now() + REQUEST_TIMEOUT,
        original_system_domains,
    )
    .await
}

async fn start_paused_issue(
    fixture: &mut Fixture,
) -> (
    Arc<Issuer>,
    tokio::task::JoinHandle<Result<Value, ResponseError>>,
) {
    let issuer = set_issuer(fixture, Some(OrderPause::default()));
    let ops = fixture.ops.clone();
    let pending = tokio::spawn(async move { issue_with_ops(&ops, "EXAMPLE.COM").await });
    timeout_at(
        Instant::now() + CONFIG_TIMEOUT,
        issuer.pause.as_ref().unwrap().started.notified(),
    )
    .await
    .unwrap();
    (issuer, pending)
}

async fn start_paused_alias_update(
    fixture: &mut Fixture,
) -> (
    Arc<Issuer>,
    tokio::task::JoinHandle<Result<Value, ResponseError>>,
) {
    let issuer = set_issuer(fixture, Some(OrderPause::default()));
    let ops = fixture.ops.clone();
    let pending = tokio::spawn(async move {
        crate::site::ssl::set_aliases_with_env(
            &ops,
            json!({"user": "alice", "domain": "example.com", "aliases": ["new.example.com"]})
                .as_object()
                .unwrap(),
            Instant::now() + REQUEST_TIMEOUT,
            original_system_domains,
        )
        .await
    });
    timeout(
        CONFIG_TIMEOUT,
        issuer.pause.as_ref().unwrap().started.notified(),
    )
    .await
    .unwrap();
    (issuer, pending)
}

#[tokio::test]
async fn installs_certificate_after_migrating_http01_and_removes_it_on_site_delete() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain(shared_pool_change())
            .chain(successful_change()),
    );
    let issuer = use_faked_issuer(&mut fixture);
    fixture
        .create("example.com", &["www.example.com"])
        .await
        .unwrap();
    let original = fs::read_to_string(fixture.path(VHOST)).unwrap();
    fs::write(
        fixture.path(VHOST),
        original.replace("/var/lib/lpanel-acme", "/var/lib/lpanel/acme"),
    )
    .unwrap();
    let result = tracked_issue(&fixture, ATTEMPT).await.unwrap();
    assert_eq!(result, json!({"expires_at": "2099-06-15T12:34:56Z"}));
    assert_eq!(
        *issuer.orders.lock().unwrap(),
        [["example.com", "www.example.com"]]
    );
    assert_eq!(fixture.runner.services.served_generations().len(), 3);

    let vhost = fs::read_to_string(fixture.path(VHOST)).unwrap();
    let directory = fixture.path(TLS_DIR);
    let cert = directory.join(TLS_CERT_FILE);
    let key = directory.join(TLS_KEY_FILE);
    let receipt = directory.join("issue-receipt");
    assert!(vhost.contains(&format!("ssl_certificate {TLS_DIR}/{TLS_CERT_FILE};")));
    assert!(vhost.contains(&format!("ssl_certificate_key {TLS_DIR}/{TLS_KEY_FILE};")));
    assert!(
        fs::read_to_string(&cert)
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );
    let metadata = fs::metadata(&key).unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(metadata.uid(), geteuid().as_raw());
    assert_eq!(fs::metadata(&receipt).unwrap().mode() & 0o777, 0o600);
    // A new agent process has no preparation or order reservations.
    let restarted = Operations::new(
        fixture.ops.fs.clone(),
        fixture.runner.clone(),
        Default::default(),
    );
    assert_eq!(
        tracked_rpc(&restarted, "ssl.recover_issue", ATTEMPT)
            .await
            .unwrap(),
        result
    );
    assert_eq!(tracked_issue(&fixture, ATTEMPT).await.unwrap(), result);
    assert_eq!(issuer.orders.lock().unwrap().len(), 1);
    assert_eq!(
        tracked_rpc(&restarted, "ssl.recover_issue", OTHER_ATTEMPT)
            .await
            .unwrap(),
        json!({"expires_at": null})
    );
    let identity = json!({"user": "alice", "domain": "example.com"});
    let legacy = crate::site::ssl::recover_issue_with_env(
        &restarted,
        identity.as_object().unwrap(),
        Instant::now() + CONFIG_TIMEOUT,
        original_system_domains,
    )
    .await
    .unwrap();
    assert_eq!(legacy["expires_at"], result["expires_at"]);
    assert!(legacy["installed_at"].is_string());
    assert!(
        fixture
            .ops
            .fs
            .protected_names(Path::new("/var/lib/lpanel-agent/acme/staging"))
            .unwrap()
            .is_empty()
    );

    fixture.delete("example.com").await.unwrap();
    assert!(!cert.exists());
    assert!(!key.exists());
    assert!(!receipt.exists());
    assert!(!fixture.path(VHOST).exists());
    assert!(fixture.path(DOCROOT).join("index.html").is_file());
}

#[tokio::test]
async fn failed_nginx_reload_restores_http_vhost_and_removes_candidate_pair() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change().take(4))
            .chain([output(1), output(0)])
            .chain(successful_restart()),
    );
    use_faked_issuer(&mut fixture);
    fixture.create("example.com", &[]).await.unwrap();
    let original = fs::read(fixture.path(VHOST)).unwrap();
    let generation = nginx_generation(&fixture.ops.fs).unwrap();

    let error = issue(&fixture).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed), "{error:?}");
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), original);
    let directory = fixture.path(TLS_DIR);
    assert!(!directory.join(TLS_CERT_FILE).exists());
    assert!(!directory.join(TLS_KEY_FILE).exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert_eq!(
        fixture.runner.services.served_generations().last(),
        Some(&generation)
    );
}

#[tokio::test]
async fn failed_reissue_and_delete_restore_the_existing_pair() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain([0, 1, 0, 0, 1, 0, 0].map(output)),
    );
    use_faked_issuer(&mut fixture);
    fixture.create("example.com", &[]).await.unwrap();
    tracked_issue(&fixture, ATTEMPT).await.unwrap();

    let directory = fixture.path(TLS_DIR);
    let paths = [
        fixture.path(VHOST),
        directory.join(TLS_CERT_FILE),
        directory.join(TLS_KEY_FILE),
        directory.join("issue-receipt"),
    ];
    let original = paths.each_ref().map(|path| fs::read(path).unwrap());
    let error = tracked_issue(&fixture, OTHER_ATTEMPT).await.unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_eq!(
        paths.each_ref().map(|path| fs::read(path).unwrap()),
        original
    );

    let error = fixture.delete("example.com").await.unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_eq!(
        paths.each_ref().map(|path| fs::read(path).unwrap()),
        original
    );
    assert_eq!(fs::metadata(&paths[2]).unwrap().mode() & 0o777, 0o600);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert_no_key_snapshots(&fixture);
}

#[tokio::test]
async fn recovery_cancels_prepared_requests_and_waits_for_active_issuance() {
    let mut fixture = Fixture::with_outputs(successful_change().chain(shared_pool_change()));
    fixture
        .site(
            Action::Create,
            json!({
                "user": "alice", "domain": "example.com", "php": "8.3", "request_id": ATTEMPT,
            }),
        )
        .await
        .unwrap();
    let issuer = set_issuer(&mut fixture, Some(OrderPause::default()));
    tracked_rpc(&fixture.ops, "ssl.prepare_issue", ATTEMPT)
        .await
        .unwrap();
    assert_eq!(
        tracked_rpc(&fixture.ops, "ssl.recover_issue", ATTEMPT)
            .await
            .unwrap(),
        json!({"expires_at": null})
    );
    let error = tracked_rpc(&fixture.ops, "ssl.issue", ATTEMPT)
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(issuer.orders.lock().unwrap().is_empty());

    let ops = fixture.ops.clone();
    let issue = tokio::spawn(async move {
        tracked_rpc(&ops, "ssl.prepare_issue", OTHER_ATTEMPT)
            .await
            .unwrap();
        tracked_rpc(&ops, "ssl.issue", OTHER_ATTEMPT).await
    });
    let pause = issuer.pause.as_ref().unwrap();
    timeout(CONFIG_TIMEOUT, pause.started.notified())
        .await
        .unwrap();
    let error = tracked_rpc(&fixture.ops, "ssl.recover_issue", OTHER_ATTEMPT)
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    let identity = json!({"user": "alice", "domain": "example.com"});
    let error = fixture
        .site(Action::Inspect, identity.clone())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    pause.resume.notify_one();
    let result = issue.await.unwrap().unwrap();
    assert_eq!(
        tracked_rpc(&fixture.ops, "ssl.recover_issue", OTHER_ATTEMPT)
            .await
            .unwrap(),
        result
    );
    assert_eq!(issuer.orders.lock().unwrap().len(), 1);
    let inspected = fixture.site(Action::Inspect, identity).await.unwrap();
    assert_eq!(inspected["site"]["request_id"], ATTEMPT);
}

#[tokio::test]
async fn committed_reissue_removes_the_retired_key_snapshot() {
    let mut fixture =
        Fixture::with_outputs(successful_change().chain((0..2).flat_map(|_| shared_pool_change())));
    use_faked_issuer(&mut fixture);
    fixture.create("example.com", &[]).await.unwrap();
    issue(&fixture).await.unwrap();
    let key = fixture.path(TLS_DIR).join(TLS_KEY_FILE);
    let retired = fs::read(&key).unwrap();

    issue(&fixture).await.unwrap();
    assert_ne!(fs::read(key).unwrap(), retired);
    assert_no_key_snapshots(&fixture);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

fn seed_certificate(fixture: &Fixture, domain: &str, expiry: OffsetDateTime) -> PathBuf {
    let directory = fixture.path("etc/lpanel/ssl").join(domain);
    fs::create_dir_all(&directory).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![domain.to_owned()]).unwrap();
    params.not_after = expiry;
    let cert = directory.join(TLS_CERT_FILE);
    fs::write(&cert, params.self_signed(&key).unwrap().pem()).unwrap();
    let key_path = directory.join(TLS_KEY_FILE);
    fs::write(&key_path, key.serialize_pem()).unwrap();
    fs::set_permissions(key_path, fs::Permissions::from_mode(0o600)).unwrap();
    cert
}

#[tokio::test]
async fn renewal_rpc_accepts_only_empty_parameters() {
    let fixture = Fixture::new([]);
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let request = br#"{"id":"renew","op":"ssl.renew_due","params":{}}"#;
    let reply = crate::dispatch_with_context(request, deadline, &fixture.ops).await;
    assert_eq!(reply.result.unwrap(), json!({"results":[]}));

    let request = br#"{"id":"renew","op":"ssl.renew_due","params":{"domain":"example.com"}}"#;
    let reply = crate::dispatch_with_context(request, deadline, &fixture.ops).await;
    assert!(matches!(reply.error.unwrap().code, ErrorCode::Validation));
}

#[tokio::test]
async fn renewal_skips_fresh_and_http_sites_and_continues_after_a_failed_order() {
    let mut fixture =
        Fixture::with_outputs(successful_change().chain((0..4).flat_map(|_| shared_pool_change())));
    let issuer = use_faked_issuer(&mut fixture);
    *issuer.failed_domain.lock().unwrap() = Some("a.example.org".into());
    for domain in [
        "a.example.org",
        "example.com",
        "fresh.example.org",
        "http.example.org",
    ] {
        fixture.create(domain, &[]).await.unwrap();
    }
    let now = OffsetDateTime::now_utc();
    let failed = seed_certificate(&fixture, "a.example.org", now + time::Duration::days(29));
    let due = seed_certificate(&fixture, "example.com", now - time::Duration::days(1));
    let fresh = seed_certificate(
        &fixture,
        "fresh.example.org",
        now + time::Duration::days(31),
    );
    let [old_failed, old_due, old_fresh] =
        [&failed, &due, &fresh].map(|path| fs::read(path).unwrap());
    let sites = fixture.path("etc/nginx/lpanel/sites");
    fs::write(
        sites.join("bad-encoding.conf"),
        b"# non-UTF-8 comment \xff\n",
    )
    .unwrap();
    let unsafe_path = sites.join("unsafe-mode.conf");
    fs::write(&unsafe_path, b"# unmanaged vhost\n").unwrap();
    fs::set_permissions(&unsafe_path, fs::Permissions::from_mode(0o666)).unwrap();
    let target = sites.join("unmanaged.inc");
    fs::write(&target, b"# unmanaged include\n").unwrap();
    symlink(target, sites.join("symlink.conf")).unwrap();

    let result = renew_due_with_env(
        &fixture.ops,
        &Map::new(),
        Instant::now() + REQUEST_TIMEOUT,
        original_system_domains,
    )
    .await
    .unwrap();
    assert_eq!(result["results"].as_array().unwrap().len(), 2);
    assert_eq!(result["results"][0]["domain"], "a.example.org");
    assert_eq!(result["results"][0]["status"], "failed");
    assert_eq!(result["results"][0]["error"]["code"], "command_failed");
    let errors = result["discovery_errors"].as_array().unwrap();
    assert_eq!(errors.len(), 3);
    for (error, name) in
        errors
            .iter()
            .zip(["bad-encoding.conf", "symlink.conf", "unsafe-mode.conf"])
    {
        assert_eq!(error["path"], format!("/etc/nginx/lpanel/sites/{name}"));
        assert_eq!(error["error"]["code"], "internal");
    }
    assert_eq!(
        result["results"][1],
        json!({
            "domain": "example.com", "status": "renewed", "expires_at": "2099-06-15T12:34:56Z"
        })
    );
    assert_eq!(
        *issuer.orders.lock().unwrap(),
        [["a.example.org"], ["example.com"]]
    );
    assert_eq!(fs::read(failed).unwrap(), old_failed);
    assert_ne!(fs::read(due).unwrap(), old_due);
    assert_eq!(fs::read(fresh).unwrap(), old_fresh);
    assert_no_key_snapshots(&fixture);
}

#[tokio::test]
async fn changing_tls_aliases_reissues_for_the_new_names_and_an_identical_set_skips_acme() {
    let mut fixture =
        Fixture::with_outputs(successful_change().chain((0..3).flat_map(|_| shared_pool_change())));
    let issuer = use_faked_issuer(&mut fixture);
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    issue(&fixture).await.unwrap();

    assert_eq!(
        fixture
            .set_aliases(&["new.example.com", "extra.example.com"])
            .await
            .unwrap(),
        json!({"aliases": ["new.example.com", "extra.example.com"]}),
    );
    fixture
        .set_aliases(&["extra.example.com", "new.example.com"])
        .await
        .unwrap();
    assert_eq!(
        *issuer.orders.lock().unwrap(),
        [
            vec!["example.com", "old.example.com"],
            vec!["example.com", "new.example.com", "extra.example.com"],
        ]
    );
    let vhost = fs::read_to_string(fixture.path(VHOST)).unwrap();
    assert!(vhost.contains("server_name example.com extra.example.com new.example.com;"));
    assert!(vhost.contains("ssl_certificate_key"));

    let chain = fs::read(fixture.path(TLS_DIR).join(TLS_CERT_FILE)).unwrap();
    let (_, pem) = x509_parser::pem::parse_x509_pem(&chain).unwrap();
    let leaf = pem.parse_x509().unwrap();
    let san = leaf.subject_alternative_name().unwrap().unwrap();
    use x509_parser::extensions::GeneralName::DNSName;
    assert_eq!(
        san.value.general_names,
        [
            DNSName("example.com"),
            DNSName("new.example.com"),
            DNSName("extra.example.com")
        ]
    );
}

#[tokio::test]
async fn tls_alias_change_restores_previous_names_and_pair_on_failed_validation() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain([0, 1, 0].map(output)),
    );
    let issuer = use_faked_issuer(&mut fixture);
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    issue(&fixture).await.unwrap();
    let paths = [
        fixture.path(VHOST),
        fixture.path(TLS_DIR).join(TLS_CERT_FILE),
        fixture.path(TLS_DIR).join(TLS_KEY_FILE),
    ];
    let before = paths.each_ref().map(|path| fs::read(path).unwrap());

    let error = fixture.set_aliases(&[]).await.unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_eq!(
        *issuer.orders.lock().unwrap(),
        [vec!["example.com", "old.example.com"], vec!["example.com"]]
    );
    assert_eq!(paths.each_ref().map(|path| fs::read(path).unwrap()), before);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn a_pending_tls_alias_update_prevents_competing_name_changes() {
    let mut fixture =
        Fixture::with_outputs(successful_change().chain((0..6).flat_map(|_| shared_pool_change())));
    use_faked_issuer(&mut fixture);
    fixture.create("example.com", &[]).await.unwrap();
    issue(&fixture).await.unwrap();
    fixture.create("http.example.com", &[]).await.unwrap();
    fixture.create("tls.example.com", &[]).await.unwrap();
    issue_with_ops(&fixture.ops, "tls.example.com")
        .await
        .unwrap();
    let (issuer, pending) = start_paused_alias_update(&mut fixture).await;
    let calls = fixture.runner.calls().len();
    let alias = "NEW.EXAMPLE.COM";
    for error in [
        fixture.create(alias, &[]).await.unwrap_err(),
        fixture
            .create("competing.example.com", &[alias])
            .await
            .unwrap_err(),
        fixture
            .set_site_aliases("http.example.com", &[alias])
            .await
            .unwrap_err(),
        fixture
            .set_site_aliases("tls.example.com", &["free.example.com", alias])
            .await
            .unwrap_err(),
    ] {
        assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
        assert!(error.message.contains("reserved"), "{error:?}");
    }

    let desired = json!({
        "accounts": [{"user": "alice", "suspended": false}],
        "sites": [
            {"user": "alice", "domain": "example.com", "aliases": [], "php": "8.3"},
            {"user": "alice", "domain": "http.example.com", "aliases": [alias], "php": "8.3"},
            {"user": "alice", "domain": "tls.example.com", "aliases": [], "php": "8.3"}
        ]
    });
    let error = crate::rebuild::dispatch_with_env(
        &fixture.ops,
        desired.as_object().unwrap(),
        Instant::now() + REQUEST_TIMEOUT,
        original_system_domains,
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert!(error.message.contains("reserved"), "{error:?}");
    assert_eq!(fixture.runner.calls().len(), calls);
    assert_eq!(
        *issuer.orders.lock().unwrap(),
        [["example.com", "new.example.com"]]
    );

    fixture.create("free.example.com", &[]).await.unwrap();
    issuer.pause.as_ref().unwrap().resume.notify_one();
    assert_eq!(
        pending.await.unwrap().unwrap(),
        json!({"aliases": ["new.example.com"]}),
    );
}

#[tokio::test]
async fn tls_alias_change_rechecks_collisions_after_the_order() {
    let mut fixture =
        Fixture::with_outputs(successful_change().chain((0..2).flat_map(|_| shared_pool_change())));
    use_faked_issuer(&mut fixture);
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    issue(&fixture).await.unwrap();
    let paths = [
        fixture.path(VHOST),
        fixture.path(TLS_DIR).join(TLS_CERT_FILE),
        fixture.path(TLS_DIR).join(TLS_KEY_FILE),
    ];
    let before = paths.each_ref().map(|path| fs::read(path).unwrap());

    let (issuer, pending) = start_paused_alias_update(&mut fixture).await;
    let unmanaged = fixture.path("etc/nginx/lpanel/sites/unmanaged.conf");
    fs::write(&unmanaged, "server { server_name new.example.com; }").unwrap();
    issuer.pause.as_ref().unwrap().resume.notify_one();

    let error = pending.await.unwrap().unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert_eq!(paths.each_ref().map(|path| fs::read(path).unwrap()), before);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    fs::remove_file(unmanaged).unwrap();
    fixture.create("new.example.com", &[]).await.unwrap();
}

#[tokio::test]
async fn installs_tls_on_a_suspension_page_and_its_saved_vhost() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain([0; 4].map(output))
            .chain(successful_restart())
            .chain(successful_restart())
            .chain([output(0)])
            .chain(shared_pool_change()),
    );
    use_faked_issuer(&mut fixture);
    fixture.create("example.com", &[]).await.unwrap();
    suspend(&fixture).await;
    issue(&fixture).await.unwrap();

    let live = fixture.path(VHOST);
    let saved = fs::read_to_string(live.with_extension("off")).unwrap();
    let live = fs::read_to_string(live).unwrap();
    assert!(live.contains(SUSPENDED_MARKER));
    assert!(live.contains("return 503"));
    assert!(saved.contains("fastcgi_pass"));
    for config in [live, saved] {
        assert!(config.contains(&format!("ssl_certificate_key {TLS_DIR}/{TLS_KEY_FILE};")));
    }
    assert!(!fixture.path(POOL).exists());
}

async fn suspend(fixture: &Fixture) {
    crate::account::dispatch(
        &fixture.ops,
        crate::account::Action::Suspend,
        json!({"user": "alice"}).as_object().unwrap(),
        Instant::now() + CONFIG_TIMEOUT,
    )
    .await
    .unwrap();
}

struct CheckSavedTlsVhost {
    runner: Arc<HostedRunner>,
    live: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    previous_key: Vec<u8>,
}

impl CommandRunner for CheckSavedTlsVhost {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        if command.program == "/usr/sbin/nginx"
            && command.args.starts_with(&["-t".into(), "-c".into()])
        {
            let scratch = fs::read_to_string(Path::new(&command.args[2])).unwrap();
            let saved = fs::read_to_string(self.live.with_extension("off")).unwrap();
            assert!(scratch.contains(&saved));
            assert!(scratch.contains("fastcgi_pass"));
            assert!(scratch.contains(&format!("ssl_certificate_key {TLS_DIR}/{TLS_KEY_FILE};")));
            assert!(
                fs::read_to_string(&self.live)
                    .unwrap()
                    .contains(SUSPENDED_MARKER)
            );
            assert!(self.cert.is_file());
            assert!(fs::read(&self.key).unwrap() != self.previous_key);
            assert_eq!(fs::metadata(&self.key).unwrap().mode() & 0o777, 0o600);
        }
        self.runner.run(command)
    }
}

#[tokio::test]
async fn failed_saved_vhost_validation_rolls_back_both_vhosts_and_existing_certificate() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain([0; 4].map(output))
            .chain(successful_restart())
            .chain(successful_restart())
            .chain([output(0)])
            .chain(shared_pool_change())
            .chain([0, 1, 0].map(output)),
    );
    use_faked_issuer(&mut fixture);
    fixture.create("example.com", &[]).await.unwrap();
    suspend(&fixture).await;
    issue(&fixture).await.unwrap();
    let live = fixture.path(VHOST);
    let cert = fixture.path(TLS_DIR).join(TLS_CERT_FILE);
    let key = fixture.path(TLS_DIR).join(TLS_KEY_FILE);
    let paths = [
        live.clone(),
        live.with_extension("off"),
        cert.clone(),
        key.clone(),
    ];
    let before = paths.each_ref().map(|path| fs::read(path).unwrap());
    let generation = nginx_generation(&fixture.ops.fs).unwrap();
    let calls = fixture.runner.calls().len();
    fixture.ops.runner = Arc::new(CheckSavedTlsVhost {
        runner: fixture.runner.clone(),
        live,
        cert,
        key,
        previous_key: before[3].clone(),
    });

    let error = issue(&fixture).await.unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_eq!(paths.each_ref().map(|path| fs::read(path).unwrap()), before);
    assert_eq!(nginx_generation(&fixture.ops.fs).unwrap(), generation);
    assert_eq!(
        fixture.runner.services.served_generations().last(),
        Some(&generation)
    );
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert!(
        matches!(&fixture.runner.calls()[calls..], [baseline, saved, restored]
        if baseline.args == ["-t", "-q"]
            && saved.args[..2] == ["-t", "-c"]
            && restored.args == ["-t"])
    );
}

#[tokio::test]
async fn a_pending_order_reserves_its_site_and_allows_an_unrelated_site_create() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain(shared_pool_change()),
    );
    fixture.create("example.com", &[]).await.unwrap();
    let (issuer, pending) = start_paused_issue(&mut fixture).await;

    let duplicate = issue(&fixture).await.unwrap_err();
    assert!(
        matches!(duplicate.code, ErrorCode::Conflict),
        "{duplicate:?}"
    );
    fixture.create("other.example.com", &[]).await.unwrap();
    assert!(!pending.is_finished());
    issuer.pause.as_ref().unwrap().resume.notify_one();

    assert_eq!(
        pending.await.unwrap().unwrap()["expires_at"],
        "2099-06-15T12:34:56Z"
    );
    assert_eq!(*issuer.orders.lock().unwrap(), [["example.com"]]);
}

#[tokio::test]
async fn all_acme_entry_points_share_a_fail_fast_panel_limit() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain((0..(2 * MAX_CONCURRENT_ORDERS + 2)).flat_map(|_| shared_pool_change())),
    );
    let domains = (0..MAX_CONCURRENT_ORDERS)
        .map(|index| format!("site{index}.example.com"))
        .collect::<Vec<_>>();
    for domain in domains.iter().map(String::as_str).chain(["example.com"]) {
        fixture.create(domain, &[]).await.unwrap();
    }
    seed_certificate(&fixture, "example.com", OffsetDateTime::now_utc());
    let issuer = set_issuer(&mut fixture, Some(OrderPause::default()));
    let order_pause = issuer.pause.as_ref().unwrap();
    let mut pending = Vec::new();
    for domain in domains {
        let ops = fixture.ops.clone();
        pending.push(tokio::spawn(
            async move { issue_with_ops(&ops, &domain).await },
        ));
        timeout(CONFIG_TIMEOUT, order_pause.started.notified())
            .await
            .unwrap();
    }

    let busy = timeout(Duration::from_secs(1), issue(&fixture))
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(busy.code, ErrorCode::Conflict));
    assert!(busy.message.contains("busy"));
    let busy = timeout(
        Duration::from_secs(1),
        fixture.set_aliases(&["new.example.com"]),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(matches!(busy.code, ErrorCode::Conflict));
    assert!(busy.message.contains("busy"));
    let renewal = timeout(
        Duration::from_secs(1),
        renew_due_with_env(
            &fixture.ops,
            &Map::new(),
            Instant::now() + REQUEST_TIMEOUT,
            original_system_domains,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(renewal["results"][0]["domain"], "example.com");
    assert_eq!(renewal["results"][0]["status"], "failed");
    assert!(
        renewal["results"][0]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("busy")
    );

    timeout(CONFIG_TIMEOUT, fixture.create("free.example.com", &[]))
        .await
        .unwrap()
        .unwrap();
    assert!(pending.iter().all(|task| !task.is_finished()));
    assert_eq!(issuer.orders.lock().unwrap().len(), MAX_CONCURRENT_ORDERS);
    order_pause.resume.notify_waiters();
    for order in pending {
        order.await.unwrap().unwrap();
    }
    use_faked_issuer(&mut fixture);
    issue(&fixture).await.unwrap();
}

struct DelayedNginxTest(Arc<HostedRunner>);

impl CommandRunner for DelayedNginxTest {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            if command.program == "/usr/sbin/nginx" && command.args == ["-t", "-q"] {
                sleep(Duration::from_secs(2)).await;
            }
            self.0.run(command).await
        })
    }
}

#[tokio::test]
async fn issuance_keeps_a_full_install_window_after_a_slow_order() {
    let mut fixture = Fixture::with_outputs(successful_change().chain(shared_pool_change()));
    fixture.create("example.com", &[]).await.unwrap();
    fixture.ops.runner = Arc::new(DelayedNginxTest(fixture.runner.clone()));
    let (issuer, pending) = start_paused_issue(&mut fixture).await;

    pause();
    let started = Instant::now();
    advance(ACME_ISSUANCE_TIMEOUT - Duration::from_secs(1)).await;
    resume();
    assert!(!fixture.path(TLS_DIR).exists());
    issuer.pause.as_ref().unwrap().resume.notify_one();
    let result = timeout(REQUEST_TIMEOUT, pending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(result, json!({"expires_at": "2099-06-15T12:34:56Z"}));
    assert!(started.elapsed() > ACME_ISSUANCE_TIMEOUT);
    assert!(fixture.path(TLS_DIR).join(TLS_KEY_FILE).is_file());
    assert_eq!(*issuer.orders.lock().unwrap(), [["example.com"]]);
}

#[tokio::test]
async fn an_expired_order_leaves_the_live_site_intact_and_releases_its_reservation() {
    let mut fixture = Fixture::with_outputs(successful_change().chain(shared_pool_change()));
    fixture.create("example.com", &[]).await.unwrap();
    let original = fs::read(fixture.path(VHOST)).unwrap();
    let calls = fixture.runner.calls().len();
    let (issuer, pending) = start_paused_issue(&mut fixture).await;

    pause();
    advance(ACME_ISSUANCE_TIMEOUT).await;
    let error = pending.await.unwrap().unwrap_err();
    resume();
    assert!(matches!(error.code, ErrorCode::Internal), "{error:?}");
    assert_eq!(error.message, "request timed out");
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), original);
    assert!(!fixture.path(TLS_DIR).exists());
    assert_eq!(fixture.runner.calls().len(), calls);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
    assert_eq!(*issuer.orders.lock().unwrap(), [["example.com"]]);

    issuer.pause.as_ref().unwrap().resume.notify_one();
    issue(&fixture).await.unwrap();
    assert_eq!(
        *issuer.orders.lock().unwrap(),
        [["example.com"], ["example.com"]]
    );
}

#[tokio::test]
async fn changed_aliases_discard_the_pending_certificate_and_allow_retry() {
    let mut fixture = Fixture::with_outputs(
        successful_change()
            .chain(shared_pool_change())
            .chain(shared_pool_change()),
    );
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    let (issuer, pending) = start_paused_issue(&mut fixture).await;
    fixture.set_aliases(&["new.example.com"]).await.unwrap();
    let vhost = fs::read(fixture.path(VHOST)).unwrap();
    let error = fixture.create("old.example.com", &[]).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert!(error.message.contains("reserved"), "{error:?}");
    issuer.pause.as_ref().unwrap().resume.notify_one();

    let error = pending.await.unwrap().unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert!(!fixture.path(TLS_DIR).exists());
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), vhost);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());

    issuer.pause.as_ref().unwrap().resume.notify_one();
    issue(&fixture).await.unwrap();
    assert_eq!(
        *issuer.orders.lock().unwrap(),
        [
            ["example.com", "old.example.com"],
            ["example.com", "new.example.com"]
        ]
    );
}

#[tokio::test]
async fn unchanged_aliases_leave_the_pending_order_and_live_vhost_in_place() {
    let mut fixture = Fixture::with_outputs(successful_change().chain(shared_pool_change()));
    fixture
        .create("example.com", &["old.example.com"])
        .await
        .unwrap();
    let (issuer, pending) = start_paused_issue(&mut fixture).await;
    let inode = fs::metadata(fixture.path(VHOST)).unwrap().ino();
    let calls = fixture.runner.calls().len();
    fixture.set_aliases(&["old.example.com"]).await.unwrap();
    assert_eq!(fs::metadata(fixture.path(VHOST)).unwrap().ino(), inode);
    assert_eq!(fixture.runner.calls().len(), calls);
    issuer.pause.as_ref().unwrap().resume.notify_one();
    pending.await.unwrap().unwrap();
}

#[tokio::test]
async fn rejects_an_oversized_order_before_preparing_nginx_or_calling_the_issuer() {
    let mut fixture = Fixture::with_outputs(successful_change());
    let issuer = use_faked_issuer(&mut fixture);
    let aliases: Vec<_> = (0..100)
        .map(|id| format!("alias{id}.example.com"))
        .collect();
    let aliases: Vec<_> = aliases.iter().map(String::as_str).collect();
    fixture.create("example.com", &aliases).await.unwrap();
    let calls = fixture.runner.calls().len();
    let error = issue(&fixture).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Validation), "{error:?}");
    assert!(error.message.contains("at most 100 names"));
    assert_eq!(fixture.runner.calls().len(), calls);
    assert!(issuer.orders.lock().unwrap().is_empty());
}

#[tokio::test]
async fn replacement_site_with_the_same_owner_and_names_cannot_receive_the_pending_certificate() {
    let mut fixture = Fixture::with_outputs(successful_change().chain(successful_change()));
    fixture.create("example.com", &[]).await.unwrap();
    let vhost = fs::read(fixture.path(VHOST)).unwrap();
    let (issuer, pending) = start_paused_issue(&mut fixture).await;
    fixture.delete("example.com").await.unwrap();
    let error = fixture.create("example.com", &[]).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert!(error.message.contains("reserved"), "{error:?}");
    // Simulate a replacement by an administrator outside the agent.
    fs::write(fixture.path(VHOST), &vhost).unwrap();
    issuer.pause.as_ref().unwrap().resume.notify_one();

    let error = pending.await.unwrap().unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert!(!fixture.path(TLS_DIR).exists());
    assert_eq!(fs::read(fixture.path(VHOST)).unwrap(), vhost);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn failed_legacy_webroot_apply_prevents_issuance() {
    let mut fixture = Fixture::with_outputs(successful_change().chain([0, 1, 0].map(output)));
    let issuer = use_faked_issuer(&mut fixture);
    fixture.create("example.com", &[]).await.unwrap();
    let path = fixture.path(VHOST);
    let original = fs::read_to_string(&path)
        .unwrap()
        .replace("/var/lib/lpanel-acme", "/var/lib/lpanel/acme");
    fs::write(&path, &original).unwrap();

    let error = issue(&fixture).await.unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert!(issuer.orders.lock().unwrap().is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    assert!(!fixture.path(TLS_DIR).exists());
}

#[tokio::test]
async fn ssl_issue_rejects_caller_aliases_and_another_accounts_site() {
    let mut fixture = Fixture::with_outputs(successful_change());
    let issuer = use_faked_issuer(&mut fixture);
    fixture.create("example.com", &[]).await.unwrap();
    for request in [
        br#"{"id":"ssl","op":"ssl.issue","params":{"user":"alice","domain":"example.com","aliases":["other.example.com"]}}"#.as_slice(),
        br#"{"id":"ssl","op":"ssl.issue","params":{"user":"alice","domain":"../example.com"}}"#.as_slice(),
        br#"{"id":"ssl","op":"ssl.issue","params":{"user":"alice","domain":"example.com","attempt_id":"../invalid"}}"#.as_slice(),
        br#"{"id":"ssl","op":"ssl.prepare_issue","params":{"user":"alice","domain":"example.com","attempt_id":"/invalid"}}"#.as_slice(),
        br#"{"id":"ssl","op":"ssl.recover_issue","params":{"user":"alice","domain":"example.com","attempt_id":null}}"#.as_slice(),
    ] {
        let reply = crate::dispatch_with_context(request, Instant::now() + CONFIG_TIMEOUT, &fixture.ops).await;
        assert!(matches!(reply.error.unwrap().code, ErrorCode::Validation));
    }
    let path = fixture.path(VHOST);
    let other_site = fs::read_to_string(&path)
        .unwrap()
        .replace("# lpanel-account: alice", "# lpanel-account: bob");
    fs::write(&path, &other_site).unwrap();
    let error = issue(&fixture).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict), "{error:?}");
    assert!(issuer.orders.lock().unwrap().is_empty());
    assert_eq!(fs::read_to_string(path).unwrap(), other_site);
}
