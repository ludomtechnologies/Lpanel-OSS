use std::{io, path::Path, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    routing::{get, post},
};
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use lpanel_agent::{DnsReplicaService, monitoring};
use lpanel_proto::{ErrorCode, Request, Response, ResponseError, validate::dns::MAX_REPLICA_BYTES};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore, ServerConfig,
    SignatureScheme,
    client::danger::HandshakeSignatureValid,
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
    server::{
        WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};
use serde::Serialize;
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::{FromDer, X509Certificate};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_CONNECTIONS: usize = 32;

#[derive(Serialize)]
struct Heartbeat {
    status: &'static str,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    monitoring: Option<monitoring::Sample>,
}

async fn heartbeat(
    State((version, latest)): State<(String, monitoring::Latest)>,
) -> Json<Heartbeat> {
    Json(Heartbeat {
        status: "ok",
        version,
        monitoring: latest.read().await.clone(),
    })
}

#[derive(Debug)]
struct PanelVerifier(Arc<dyn ClientCertVerifier>);

impl ClientCertVerifier for PanelVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let verified = self.0.verify_client_cert(leaf, intermediates, now)?;
        let (_, certificate) = X509Certificate::from_der(leaf.as_ref())
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let mut names = certificate.subject().iter_common_name();
        if names.next().and_then(|name| name.as_str().ok()) != Some("lpanel-panel")
            || names.next().is_some()
        {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

pub(crate) fn load_tls(pki: &Path) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    let ca = CertificateDer::from_pem_file(pki.join("ca.pem"))?;
    let mut roots = RootCertStore::empty();
    roots.add(ca)?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let certificate = CertificateDer::from_pem_file(pki.join("node.pem"))?;
    let key = PrivateKeyDer::from_pem_file(pki.join("node.key"))?;
    let config = ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(PanelVerifier(verifier)))
        .with_single_cert(vec![certificate], key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

pub(crate) async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    version: String,
    dns: Option<DnsReplicaService>,
    metrics: monitoring::Latest,
) -> io::Result<()> {
    if let Some(service) = dns.clone() {
        tokio::spawn(async move { service.recover().await });
    }
    let app = Router::new()
        .route("/v1/heartbeat", get(heartbeat))
        .with_state((version, metrics))
        .route(
            "/v1/ops",
            post(operation).layer(DefaultBodyLimit::max(MAX_REPLICA_BYTES)),
        )
        .with_state(dns);
    let capacity = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&capacity).try_acquire_owned() else {
            continue;
        };
        let acceptor = acceptor.clone();
        let service = TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(Ok(stream)) = timeout(CONNECTION_TIMEOUT, acceptor.accept(socket)).await {
                let _ = timeout(
                    REQUEST_TIMEOUT,
                    http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(stream), service),
                )
                .await;
            }
        });
    }
}

async fn operation(
    State(dns): State<Option<DnsReplicaService>>,
    Json(request): Json<Request>,
) -> Json<Response> {
    let result = match (request.op.as_str(), dns) {
        ("dns.replicate", Some(service)) => service.replicate(&request.params).await,
        _ => Err(ResponseError::new(
            ErrorCode::NotFound,
            "node operation is unavailable",
        )),
    };
    Json(match result {
        Ok(receipt) => Response::success(request.id, receipt),
        Err(error) => Response::failure(Some(request.id), error),
    })
}

#[cfg(test)]
mod tests {
    use std::{fs, net::SocketAddr};

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };
    use rustls::{ClientConfig, pki_types::ServerName};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };
    use tokio_rustls::TlsConnector;

    use super::*;

    fn ca() -> (String, Issuer<'static, KeyPair>) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        (
            params.self_signed(&key).unwrap().pem(),
            Issuer::new(params, key),
        )
    }

    fn leaf(
        issuer: &Issuer<'_, KeyPair>,
        name: &str,
        usage: ExtendedKeyUsagePurpose,
    ) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.into()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = vec![usage];
        (
            params.signed_by(&key, issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    }

    async fn request(
        address: SocketAddr,
        ca: &str,
        identity: Option<(String, String)>,
        http_request: &[u8],
    ) -> io::Result<String> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
            .unwrap();
        let builder = ClientConfig::builder().with_root_certificates(roots);
        let config = match identity {
            Some((cert, key)) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        let mut stream = TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from("lpanel-node-web-01").unwrap(),
                TcpStream::connect(address).await?,
            )
            .await?;
        stream.write_all(http_request).await?;
        let mut response = String::new();
        stream.read_to_string(&mut response).await?;
        Ok(response)
    }

    #[tokio::test]
    async fn node_routes_require_the_panel_certificate_and_common_name() {
        const HEARTBEAT: &[u8] =
            b"GET /v1/heartbeat HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let pki = tempfile::tempdir().unwrap();
        let (pem, issuer) = ca();
        let (_, other_issuer) = ca();
        let (node, key) = leaf(
            &issuer,
            "lpanel-node-web-01",
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        fs::write(pki.path().join("ca.pem"), &pem).unwrap();
        fs::write(pki.path().join("node.pem"), node).unwrap();
        fs::write(pki.path().join("node.key"), key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let tls = load_tls(pki.path()).unwrap();
        let metrics = monitoring::Latest::default();
        let server = tokio::spawn(serve(
            listener,
            tls,
            "1.2.3-beta.1".into(),
            None,
            metrics.clone(),
        ));
        for denied in [
            None,
            Some(leaf(
                &issuer,
                "wrong-name",
                ExtendedKeyUsagePurpose::ClientAuth,
            )),
            Some(leaf(
                &other_issuer,
                "lpanel-panel",
                ExtendedKeyUsagePurpose::ClientAuth,
            )),
        ] {
            assert!(request(address, &pem, denied, HEARTBEAT).await.is_err());
        }
        let panel = leaf(&issuer, "lpanel-panel", ExtendedKeyUsagePurpose::ClientAuth);
        let response = request(address, &pem, Some(panel.clone()), HEARTBEAT)
            .await
            .unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.ends_with(r#"{"status":"ok","version":"1.2.3-beta.1"}"#));
        fs::create_dir(pki.path().join("proc")).unwrap();
        fs::write(
            pki.path().join("proc/loadavg"),
            "0.25 0.22 0.30 1/120 133\n",
        )
        .unwrap();
        let sampler = tokio::spawn(monitoring::sample(
            lpanel_agent::fs_root::FsRoot::new(pki.path()).unwrap(),
            metrics.clone(),
        ));
        timeout(Duration::from_secs(2), async {
            while metrics.read().await.is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let response = request(address, &pem, Some(panel.clone()), HEARTBEAT)
            .await
            .unwrap();
        assert!(response.contains(r#""monitoring":{"at":"#));
        assert!(response.contains(r#""load.1m":0.25"#));
        sampler.abort();
        let request_body = r#"{"id":"dns","op":"dns.replicate","params":{}}"#;
        let operation = format!(
            "POST /v1/ops HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{request_body}",
            request_body.len(),
        );
        assert!(
            request(address, &pem, None, operation.as_bytes())
                .await
                .is_err()
        );
        let response = request(address, &pem, Some(panel), operation.as_bytes())
            .await
            .unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains(r#""code":"not_found""#));
        server.abort();
    }
}
