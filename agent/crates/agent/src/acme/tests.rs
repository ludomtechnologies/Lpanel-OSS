use super::*;
use std::{
    convert::Infallible,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use data_encoding::BASE64URL_NOPAD;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateSigningRequestParams, CertifiedIssuer, IsCa};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UnixStream},
    sync::Notify,
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

const WEBROOT: &str = "var/lib/lpanel-acme/.well-known/acme-challenge";
const DOMAINS: [&str; 2] = ["example.test", "www.example.test"];
const TOKENS: [&str; 2] = ["Abc0123456789_token-one", "Abc0123456789_token-two"];

#[test]
fn validates_chain_framing_and_leaf_validity_window() {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(DOMAINS.map(str::to_owned)).unwrap();
    let names = DOMAINS.into_iter().map(str::to_owned).collect();
    let valid = params.self_signed(&key).unwrap().pem();
    assert!(verify_leaf(&format!("\n{valid}\r\n{valid}"), &key, &names).is_ok());
    assert!(matches!(
        verify_leaf(&format!("{valid}intervening junk\n{valid}"), &key, &names),
        Err(AcmeError::Certificate)
    ));
    for suffix in [
        "trailing junk",
        "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\n",
    ] {
        assert!(matches!(
            verify_leaf(&format!("{valid}{suffix}"), &key, &names),
            Err(AcmeError::Certificate)
        ));
    }
    params.not_after = OffsetDateTime::now_utc() - time::Duration::days(1);
    let expired = params.self_signed(&key).unwrap().pem();
    assert!(matches!(
        verify_leaf(&expired, &key, &names),
        Err(AcmeError::Certificate)
    ));
    params.not_before = OffsetDateTime::now_utc() + time::Duration::days(1);
    params.not_after = params.not_before + time::Duration::days(30);
    let future = params.self_signed(&key).unwrap().pem();
    assert!(matches!(
        verify_leaf(&future, &key, &names),
        Err(AcmeError::Certificate)
    ));
}

#[derive(Clone, Copy, PartialEq)]
enum Behavior {
    Issue,
    RejectSecond,
    HangAfterPresenting,
    WrongCertificate,
}

struct Fixture {
    root: tempfile::TempDir,
    server: Arc<MockAcme>,
    task: JoinHandle<()>,
}

impl Fixture {
    async fn new(behavior: Behavior) -> Self {
        let root = tempfile::tempdir().unwrap();
        let webroot = root.path().join(WEBROOT);
        fs::create_dir_all(&webroot).unwrap();
        for path in webroot.ancestors().take_while(|path| *path != root.path()) {
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
        fs::write(root.path().join("test-ca.pem"), ca.pem()).unwrap();

        let tls_key = KeyPair::generate().unwrap();
        let tls_cert = CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .signed_by(&tls_key, &ca)
            .unwrap();
        let tls = TlsAcceptor::from(Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![tls_cert.der().clone()],
                    tls_key.serialized_der().to_vec().try_into().unwrap(),
                )
                .unwrap(),
        ));
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server = Arc::new(MockAcme {
            base: format!("https://{}", listener.local_addr().unwrap()),
            webroot,
            ca,
            behavior,
            state: Mutex::default(),
            waiting_after_challenges: Notify::new(),
        });
        let connection_server = server.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (stream, _) = accepted.unwrap();
                        let tls = tls.clone();
                        let server = connection_server.clone();
                        connections.spawn(async move {
                            let stream = tls.accept(stream).await.unwrap();
                            let service = service_fn(move |request| server.clone().respond(request));
                            // A timed-out client may close the connection while we are responding.
                            let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                        });
                    }
                    result = connections.join_next(), if !connections.is_empty() => {
                        result.unwrap().unwrap();
                    }
                }
            }
        });
        Self { root, server, task }
    }

    fn client(&self) -> InstantAcme {
        let fs = FsRoot::new(self.root.path()).unwrap();
        InstantAcme::new(fs, self.server.url("directory")).unwrap()
    }

    async fn issue(
        &self,
        client: &InstantAcme,
        deadline: Instant,
    ) -> Result<StagedCertificate, AcmeError> {
        let names = certificate_names(
            &[
                "EXAMPLE.TEST".into(),
                "www.example.test".into(),
                "example.test".into(),
            ],
            validate::normalize_domain,
        )?;
        client
            .issue_with(names, deadline, || {
                Account::builder_with_root(self.root.path().join("test-ca.pem"))
            })
            .await
    }

    fn staged_path(&self) -> PathBuf {
        self.root.path().join("var/lib/lpanel-agent/acme/staging")
    }

    fn assert_unchanged(&self) {
        assert_eq!(fs::read_dir(&self.server.webroot).unwrap().count(), 0);
        assert!(!self.root.path().join("etc/lpanel/ssl").exists());
        assert!(!self.root.path().join("etc/nginx").exists());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
struct State {
    account_jwks: Vec<Value>,
    validated: BTreeSet<usize>,
    certificate: Option<String>,
}

struct MockAcme {
    base: String,
    webroot: PathBuf,
    ca: CertifiedIssuer<'static, KeyPair>,
    behavior: Behavior,
    state: Mutex<State>,
    waiting_after_challenges: Notify,
}

impl MockAcme {
    fn url(&self, endpoint: &str) -> String {
        format!("{}/{endpoint}", self.base)
    }

    async fn respond(
        self: Arc<Self>,
        request: Request<Incoming>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let path = request.uri().path().to_owned();
        let method = request.method().clone();
        let body = request.into_body().collect().await.unwrap().to_bytes();
        if path == "/order" && self.behavior == Behavior::HangAfterPresenting {
            assert_eq!(self.state.lock().unwrap().validated.len(), DOMAINS.len());
            self.waiting_after_challenges.notify_one();
            return std::future::pending().await;
        }
        let mut response = Response::builder().header("replay-nonce", "test-nonce");
        let mut state = self.state.lock().unwrap();
        let body = match (method.as_str(), path.as_str()) {
            ("GET", "/directory") => json!({
                "newNonce": self.url("nonce"), "newAccount": self.url("account"),
                "newOrder": self.url("new-order"), "revokeCert": self.url("revoke"),
                "keyChange": self.url("key-change"),
            })
            .to_string(),
            ("HEAD", "/nonce") => String::new(),
            ("POST", "/account") => {
                let protected = jws_part(&body, "protected");
                let jwk = protected["jwk"].clone();
                assert_eq!(jwk["crv"], "P-256");
                let registered = state.account_jwks.contains(&jwk);
                state.account_jwks.push(jwk);
                response =
                    response
                        .header("location", self.url("accounts/1"))
                        .status(if registered {
                            StatusCode::OK
                        } else {
                            StatusCode::CREATED
                        });
                json!({"status": "valid"}).to_string()
            }
            ("POST", "/new-order") => {
                let payload = jws_part(&body, "payload");
                assert_eq!(
                    payload["identifiers"],
                    json!(DOMAINS.map(|name| json!({"type": "dns", "value": name})))
                );
                assert_eq!(jws_part(&body, "protected")["kid"], self.url("accounts/1"));
                state.validated.clear();
                state.certificate = None;
                response = response
                    .header("location", self.url("order"))
                    .status(StatusCode::CREATED);
                self.order("pending").to_string()
            }
            ("POST", "/auth/0" | "/auth/1") => {
                let index = endpoint_index(&path);
                json!({
                    "status": "pending", "identifier": {"type": "dns", "value": DOMAINS[index]},
                    "challenges": [self.challenge(index, "pending")],
                })
                .to_string()
            }
            ("POST", "/challenge/0" | "/challenge/1") => {
                let index = endpoint_index(&path);
                let token = TOKENS[index];
                let jwk = state.account_jwks.last().unwrap();
                let canonical =
                    json!({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]});
                let thumbprint = BASE64URL_NOPAD
                    .encode(digest(&SHA256, canonical.to_string().as_bytes()).as_ref());
                let path = self.webroot.join(token);
                assert_eq!(
                    fs::read_to_string(&path).unwrap(),
                    format!("{token}.{thumbprint}")
                );
                assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o644);
                assert_eq!(fs::metadata(&path).unwrap().uid(), geteuid().as_raw());
                if self.behavior == Behavior::RejectSecond && index == 1 {
                    let mut challenge = self.challenge(index, "invalid");
                    challenge["error"] = json!({"type": "urn:ietf:params:acme:error:unauthorized", "detail": "test validation failure"});
                    challenge.to_string()
                } else {
                    state.validated.insert(index);
                    self.challenge(index, "valid").to_string()
                }
            }
            ("POST", "/order") => {
                assert_eq!(state.validated.len(), DOMAINS.len());
                self.order(if state.certificate.is_some() {
                    "valid"
                } else {
                    "ready"
                })
                .to_string()
            }
            ("POST", "/finalize") => {
                assert_eq!(state.validated.len(), DOMAINS.len());
                assert_eq!(fs::read_dir(&self.webroot).unwrap().count(), 0);
                let payload = jws_part(&body, "payload");
                let der = BASE64URL_NOPAD
                    .decode(payload["csr"].as_str().unwrap().as_bytes())
                    .unwrap();
                let mut csr =
                    CertificateSigningRequestParams::from_der(&der.as_slice().into()).unwrap();
                if self.behavior == Behavior::WrongCertificate {
                    csr.params.subject_alt_names.clear();
                }
                let leaf = csr.signed_by(&self.ca).unwrap();
                state.certificate = Some(format!("{}{}", leaf.pem(), self.ca.pem()));
                self.order("processing").to_string()
            }
            ("POST", "/certificate") => state.certificate.clone().unwrap(),
            _ => panic!("unexpected ACME request: {method} {path}"),
        };
        Ok(response.body(Full::new(Bytes::from(body))).unwrap())
    }

    fn challenge(&self, index: usize, status: &str) -> Value {
        json!({
            "type": "http-01", "status": status, "token": TOKENS[index],
            "url": self.url(&format!("challenge/{index}")),
        })
    }

    fn order(&self, status: &str) -> Value {
        json!({
            "status": status, "finalize": self.url("finalize"), "certificate": self.url("certificate"),
            "authorizations": [self.url("auth/0"), self.url("auth/1")],
        })
    }
}

fn endpoint_index(path: &str) -> usize {
    usize::from(path.ends_with('1'))
}

fn jws_part(body: &[u8], part: &str) -> Value {
    let body: Value = serde_json::from_slice(body).unwrap();
    let decoded = BASE64URL_NOPAD
        .decode(body[part].as_str().unwrap().as_bytes())
        .unwrap();
    serde_json::from_slice(&decoded).unwrap()
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

#[tokio::test]
async fn a_held_account_key_lock_times_out_while_the_agent_serves_rpc() {
    let fixture = Fixture::new(Behavior::Issue).await;
    let client = fixture.client();
    let lock = Flock::lock(
        client
            .fs
            .durable_private_directory(Path::new(ACCOUNT_DIR))
            .unwrap(),
        FlockArg::LockExclusiveNonblock,
    )
    .unwrap();
    // Release the lock from outside Tokio if the runtime ever blocks on it.
    let (release, requested) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let result = requested.recv_timeout(Duration::from_secs(3));
        drop(lock);
        result
    });
    let (mut rpc, agent) = UnixStream::pair().unwrap();
    let server = tokio::spawn(crate::serve_connection(agent));
    let started = Notify::new();
    let timeout_at = Instant::now() + Duration::from_millis(500);
    let order = client.issue_with(BTreeSet::from(["example.test".into()]), timeout_at, || {
        started.notify_one();
        Account::builder()
    });
    let ping = async {
        started.notified().await;
        // Allow the order to enter the lock retry before sending the ping.
        sleep(ACCOUNT_LOCK_RETRY).await;
        rpc.write_all(b"{\"id\":\"ping\",\"op\":\"system.ping\",\"params\":{}}\n")
            .await
            .unwrap();
        let mut line = String::new();
        BufReader::new(&mut rpc).read_line(&mut line).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap()["result"]["pong"],
            true
        );
        assert!(Instant::now() < timeout_at);
    };
    let (result, ping) = tokio::join!(order, timeout(Duration::from_secs(1), ping));
    let finished = Instant::now();
    release.send(()).unwrap();
    holder.join().unwrap().unwrap();
    server.abort();
    ping.unwrap();
    assert!(matches!(result, Err(AcmeError::Timeout)));
    assert!(finished >= timeout_at);
    assert!(finished < timeout_at + Duration::from_secs(1));
}

#[tokio::test]
async fn issues_for_primary_and_alias_and_reuses_private_account_key() {
    assert_eq!(DEFAULT_DIRECTORY.url(), LetsEncrypt::Staging.url());
    let fixture = Fixture::new(Behavior::Issue).await;
    let panel_state = fixture.root.path().join("var/lib/lpanel");
    fs::create_dir(&panel_state).unwrap();
    fs::set_permissions(&panel_state, fs::Permissions::from_mode(0o750)).unwrap();
    let legacy_root = panel_state.join("acme");
    std::os::unix::fs::symlink(&fixture.server.webroot, &legacy_root).unwrap();
    let client = fixture.client();
    let staged = fixture.issue(&client, deadline()).await.unwrap();
    fixture.assert_unchanged();
    assert_eq!(fs::metadata(&panel_state).unwrap().mode() & 0o777, 0o750);
    assert_eq!(fs::read_link(&legacy_root).unwrap(), fixture.server.webroot);

    let accounts = fixture
        .root
        .path()
        .join(ACCOUNT_DIR.trim_start_matches('/'));
    let account_keys = fs::read_dir(&accounts)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(account_keys.len(), 1);
    let account_key = &account_keys[0];
    assert_eq!(account_key.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(account_key.metadata().unwrap().uid(), geteuid().as_raw());
    assert_eq!(fs::metadata(&accounts).unwrap().mode() & 0o777, 0o700);

    let dirs = fs::read_dir(fixture.staged_path())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(dirs.len(), 1);
    assert_eq!(dirs[0].metadata().unwrap().mode() & 0o777, 0o700);
    let mut fullchain = staged.open_fullchain().unwrap();
    let mut private_key = staged.open_private_key().unwrap();
    assert_eq!(fullchain.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(private_key.metadata().unwrap().mode() & 0o777, 0o600);
    let mut chain_pem = String::new();
    fullchain.read_to_string(&mut chain_pem).unwrap();
    assert_eq!(chain_pem.matches("-----BEGIN CERTIFICATE-----").count(), 2);
    let mut key_pem = String::new();
    private_key.read_to_string(&mut key_pem).unwrap();
    let expires_at = verify_leaf(
        &chain_pem,
        &KeyPair::from_pem(&key_pem).unwrap(),
        &DOMAINS.map(str::to_owned).into(),
    )
    .unwrap();
    assert_eq!(staged.expires_at, expires_at);
    drop(staged);
    assert_eq!(fs::read_dir(fixture.staged_path()).unwrap().count(), 0);

    drop(client);
    drop(fixture.issue(&fixture.client(), deadline()).await.unwrap());
    let state = fixture.server.state.lock().unwrap();
    assert_eq!(state.account_jwks.len(), 2);
    assert_eq!(state.account_jwks[0], state.account_jwks[1]);
    assert_eq!(fs::read_dir(accounts).unwrap().count(), 1);
}

#[tokio::test]
async fn removes_all_challenges_when_one_is_rejected() {
    let fixture = Fixture::new(Behavior::RejectSecond).await;
    let outcome = fixture.issue(&fixture.client(), deadline()).await;
    assert!(matches!(
        outcome,
        Err(AcmeError::Protocol(instant_acme::Error::Api(_)))
    ));
    assert_eq!(fixture.server.state.lock().unwrap().validated.len(), 1);
    fixture.assert_unchanged();
    assert!(!fixture.staged_path().exists());
}

#[tokio::test]
async fn removes_all_challenges_on_order_timeout() {
    let fixture = Fixture::new(Behavior::HangAfterPresenting).await;
    let client = fixture.client();
    let mut issuance = std::pin::pin!(fixture.issue(&client, deadline()));
    tokio::select! {
        () = fixture.server.waiting_after_challenges.notified() => {},
        _ = &mut issuance => panic!("order finished before polling began"),
    }
    assert_eq!(fs::read_dir(&fixture.server.webroot).unwrap().count(), 2);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    assert!(matches!(issuance.await, Err(AcmeError::Timeout)));
    fixture.assert_unchanged();
    assert!(!fixture.staged_path().exists());
}

#[tokio::test]
async fn rejects_a_certificate_for_different_names() {
    let fixture = Fixture::new(Behavior::WrongCertificate).await;
    let outcome = fixture.issue(&fixture.client(), deadline()).await;
    assert!(matches!(outcome, Err(AcmeError::Certificate)));
    fixture.assert_unchanged();
    assert!(!fixture.staged_path().exists());
}

#[tokio::test]
async fn refuses_unsafe_credentials_and_challenge_directories() {
    let fixture = Fixture::new(Behavior::Issue).await;
    let client = fixture.client();
    client.account_key(deadline()).await.unwrap();
    let account_dir = fixture
        .root
        .path()
        .join(ACCOUNT_DIR.trim_start_matches('/'));
    let key = fs::read_dir(account_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::set_permissions(key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        matches!(client.account_key(deadline()).await, Err(AcmeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied)
    );

    fs::set_permissions(
        fixture.server.webroot.parent().unwrap(),
        fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    let outcome = fixture.issue(&client, deadline()).await;
    assert!(
        matches!(outcome, Err(AcmeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied)
    );
    assert!(fixture.server.state.lock().unwrap().account_jwks.is_empty());
    fixture.assert_unchanged();
}

#[tokio::test]
async fn refuses_symlinked_challenge_webroot_before_contacting_acme() {
    let fixture = Fixture::new(Behavior::Issue).await;
    let webroot = fixture.root.path().join("var/lib/lpanel-acme");
    let moved = webroot.with_extension("moved");
    fs::rename(&webroot, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &webroot).unwrap();
    let outcome = fixture.issue(&fixture.client(), deadline()).await;
    assert!(matches!(outcome, Err(AcmeError::Io(_))));
    assert!(fixture.server.state.lock().unwrap().account_jwks.is_empty());
    fixture.assert_unchanged();
}

#[tokio::test]
async fn refuses_unsafe_tokens_and_leaves_existing_challenges_alone() {
    let fixture = Fixture::new(Behavior::Issue).await;
    let client = fixture.client();
    let mut challenges = client.fs.http_challenges().unwrap();
    let error = challenges
        .publish("../some-challenge-file-that-is-outside", "value")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    let existing = fixture.server.webroot.join(TOKENS[1]);
    fs::write(&existing, "another order").unwrap();
    challenges.publish(TOKENS[0], "this order").unwrap();
    let error = challenges.publish(TOKENS[1], "this order").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    drop(challenges);
    assert_eq!(fs::read_to_string(existing).unwrap(), "another order");
    assert!(!fixture.server.webroot.join(TOKENS[0]).exists());
}
