use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    path::PathBuf,
    sync::Arc,
};

use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use pkcs8::der::{Decode, Encode};
use rcgen::{BasicConstraints, Certificate, CustomExtension, PKCS_ECDSA_P384_SHA384};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};
use x509_parser::extensions::GeneralName;

use super::*;
use crate::{command::RealRunner, operations::Operations, serve_connection_with_context};

const NAME: &str = "node-01";
const COMMON_NAME: &str = "lpanel-node-node-01";

struct TestCa {
    root: TempDir,
    cert: Certificate,
    key_path: PathBuf,
}

impl TestCa {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let pki = root.path().join("etc/lpanel/pki");
        fs::create_dir_all(&pki).unwrap();
        let mut params = subject_params("Lpanel Node CA (panel.example.com)");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        fs::write(pki.join("ca.pem"), cert.pem()).unwrap();
        let key_path = pki.join("ca.key");
        // Store the SEC1 form produced by the installer.
        let pkcs8 = PrivateKeyInfoRef::from_der(key.serialized_der()).unwrap();
        let sec1 = pem_rfc7468::encode_string(
            "EC PRIVATE KEY",
            pem_rfc7468::LineEnding::LF,
            pkcs8.private_key.as_bytes(),
        )
        .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)
            .unwrap()
            .write_all(sec1.as_bytes())
            .unwrap();
        Self {
            root,
            cert,
            key_path,
        }
    }

    fn connect(&self) -> BufReader<UnixStream> {
        let ops = Operations::new(
            FsRoot::new(self.root.path()).unwrap(),
            Arc::new(RealRunner),
            Default::default(),
        );
        let (client, server) = UnixStream::pair().unwrap();
        tokio::spawn(serve_connection_with_context(server, Arc::new(ops)));
        BufReader::new(client)
    }
}

fn subject_params(common_name: &str) -> CertificateParams {
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, common_name);
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.distinguished_name = subject;
    params
}

async fn call(client: &mut BufReader<UnixStream>, op: &str, params: Value) -> Value {
    let mut request =
        serde_json::to_vec(&json!({"id": "pki", "op": op, "params": params})).unwrap();
    request.push(b'\n');
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        client.get_mut().write_all(&request).await.unwrap();
        let mut response = String::new();
        client.read_line(&mut response).await.unwrap();
        let response: Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response["id"], "pki");
        response
    })
    .await
    .unwrap()
}

async fn sign(client: &mut BufReader<UnixStream>, csr_pem: &str) -> Value {
    call(
        client,
        "pki.sign_node_csr",
        json!({"name": NAME, "csr_pem": csr_pem}),
    )
    .await
}

#[tokio::test]
async fn signs_both_node_key_types_with_a_server_only_certificate() {
    let ca = TestCa::new();
    let mut client = ca.connect();
    let (_, ca_cert) = X509Certificate::from_der(ca.cert.der()).unwrap();
    for algorithm in [&PKCS_ECDSA_P256_SHA256, &PKCS_ED25519] {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let mut params = CertificateParams::new(vec!["unrelated.example.com".into()]).unwrap();
        params.distinguished_name = subject_params(COMMON_NAME).distinguished_name;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let csr = params.serialize_request(&key).unwrap().pem().unwrap();
        let reply = sign(&mut client, csr.trim()).await;
        assert_eq!(reply["ok"], true, "{reply}");
        let result = &reply["result"];
        let (label, der) =
            pem_rfc7468::decode_vec(result["cert_pem"].as_str().unwrap().as_bytes()).unwrap();
        assert_eq!(label, "CERTIFICATE");
        assert_eq!(
            result["fingerprint"],
            HEXLOWER.encode(digest(&SHA256, &der).as_ref())
        );

        let (rest, cert) = X509Certificate::from_der(&der).unwrap();
        assert!(rest.is_empty());
        assert_eq!(cert.issuer().as_raw(), ca_cert.subject().as_raw());
        cert.verify_signature(Some(ca_cert.public_key())).unwrap();
        assert_eq!(cert.public_key().raw, key.subject_public_key_info());
        let cn = cert.subject().iter_common_name().next().unwrap();
        assert_eq!(cn.as_str().unwrap(), COMMON_NAME);
        let san = cert.subject_alternative_name().unwrap().unwrap();
        assert_eq!(san.value.general_names, [GeneralName::DNSName(COMMON_NAME)]);
        assert!(!cert.is_ca());
        let usage = cert.key_usage().unwrap().unwrap().value;
        assert!(usage.digital_signature());
        assert!(!usage.key_cert_sign());
        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.server_auth);
        assert!(!eku.client_auth);
        assert!(cert.validity().is_valid());
        assert!(
            cert.validity().not_before.to_datetime()
                < OffsetDateTime::now_utc() - Duration::minutes(4)
        );
        assert_eq!(
            cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp(),
            Duration::days(730).whole_seconds(),
        );
        let second = sign(&mut client, &csr).await;
        assert_eq!(second["ok"], true, "{second}");
        let (_, der) =
            pem_rfc7468::decode_vec(second["result"]["cert_pem"].as_str().unwrap().as_bytes())
                .unwrap();
        let (_, second_cert) = X509Certificate::from_der(&der).unwrap();
        assert_ne!(cert.raw_serial(), second_cert.raw_serial());
    }
}

#[tokio::test]
async fn signs_a_compressed_p256_csr_and_issues_an_uncompressed_certificate_key() {
    let ca = TestCa::new();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = subject_params(COMMON_NAME).serialize_request(&key).unwrap();
    let (info, algorithm, _) = AnyRef::from_der(csr.der())
        .unwrap()
        .sequence(|reader| {
            Ok::<_, der::Error>((
                reader.decode::<AnyRef>()?,
                reader.decode::<AnyRef>()?,
                reader.decode::<BitStringRef>()?,
            ))
        })
        .unwrap();
    let info = info
        .sequence(|reader| {
            let version: AnyRef = reader.decode()?;
            let subject: AnyRef = reader.decode()?;
            let mut spki: pkcs8::spki::SubjectPublicKeyInfoRef = reader.decode()?;
            let attributes: AnyRef = reader.decode()?;
            let point = p256::PublicKey::from_sec1_bytes(key.der_bytes())
                .unwrap()
                .to_encoded_point(true);
            spki.subject_public_key = BitStringRef::from_bytes(point.as_bytes())?;
            let fields = [
                version.to_der()?,
                subject.to_der()?,
                spki.to_der()?,
                attributes.to_der()?,
            ]
            .concat();
            AnyRef::new(Tag::Sequence, &fields)?.to_der()
        })
        .unwrap();
    let random = SystemRandom::new();
    let signer = signature::EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        key.serialized_der(),
        &random,
    )
    .unwrap();
    let signature = signer.sign(&random, &info).unwrap();
    let fields = [
        info,
        algorithm.to_der().unwrap(),
        BitStringRef::from_bytes(signature.as_ref())
            .unwrap()
            .to_der()
            .unwrap(),
    ]
    .concat();
    let csr = AnyRef::new(Tag::Sequence, &fields)
        .unwrap()
        .to_der()
        .unwrap();
    let pem = pem_rfc7468::encode_string("CERTIFICATE REQUEST", pem_rfc7468::LineEnding::LF, &csr)
        .unwrap();

    let reply = sign(&mut ca.connect(), &pem).await;
    assert_eq!(reply["ok"], true, "{reply}");
    let (_, der) =
        pem_rfc7468::decode_vec(reply["result"]["cert_pem"].as_str().unwrap().as_bytes()).unwrap();
    let (_, cert) = X509Certificate::from_der(&der).unwrap();
    assert_eq!(cert.public_key().raw, key.subject_public_key_info());
}

#[tokio::test]
async fn refuses_ca_requests_wrong_keys_wrong_names_and_invalid_signatures() {
    let ca = TestCa::new();
    let mut client = ca.connect();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let other_curve = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut ca_request = subject_params(COMMON_NAME);
    ca_request.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut cert_sign_request = subject_params(COMMON_NAME);
    cert_sign_request.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    for (params, key) in [
        (ca_request, &key),
        (cert_sign_request, &key),
        (subject_params(COMMON_NAME), &other_curve),
        (subject_params("lpanel-node-other"), &key),
        (CertificateParams::default(), &key),
    ] {
        let csr = params.serialize_request(key).unwrap().pem().unwrap();
        let reply = sign(&mut client, &csr).await;
        assert_eq!(reply["error"]["code"], "validation", "{reply}");
    }

    let request = subject_params(COMMON_NAME).serialize_request(&key).unwrap();
    let mut tampered = request.der().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    let tampered = pem_rfc7468::encode_string(
        "CERTIFICATE REQUEST",
        pem_rfc7468::LineEnding::LF,
        &tampered,
    )
    .unwrap();
    let concatenated = request.pem().unwrap().repeat(2);
    for invalid in ["garbage", &tampered, &concatenated] {
        let reply = sign(&mut client, invalid).await;
        assert_eq!(reply["error"]["code"], "validation", "{reply}");
    }
}

#[test]
fn extension_request_requires_complete_der_and_exactly_one_value() {
    fn der_value(tag: Tag, contents: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, contents).unwrap().to_der().unwrap()
    }

    fn attribute(oid: ObjectIdentifier, values: &[u8], trailing: &[u8]) -> Vec<u8> {
        let mut fields = oid.to_der().unwrap();
        fields.extend(der_value(Tag::Set, values));
        fields.extend(trailing);
        der_value(Tag::Sequence, &fields)
    }

    fn request_info(attributes: &[u8]) -> Vec<u8> {
        // The attribute parser treats subject and SPKI as opaque sequences.
        let mut fields = vec![0x02, 0x01, 0x00, 0x30, 0x00, 0x30, 0x00];
        fields.extend(der_value(CSR_ATTRIBUTES, attributes));
        der_value(Tag::Sequence, &fields)
    }

    let mut fields = KEY_USAGE.to_der().unwrap();
    fields.extend(der_value(Tag::OctetString, &[0x03, 0x02, 0x07, 0x80]));
    let extensions = der_value(Tag::Sequence, &der_value(Tag::Sequence, &fields));
    let valid = attribute(EXTENSION_REQUEST, &extensions, &[]);
    let microsoft = attribute(MS_EXTENSION_REQUEST, &extensions, &[]);
    assert!(validate_requested_extensions(&request_info(&valid)).is_ok());
    assert!(validate_requested_extensions(&request_info(&microsoft)).is_ok());

    let null = [0x05, 0x00];
    fields.extend(null);
    let extra_extension_field = der_value(Tag::Sequence, &der_value(Tag::Sequence, &fields));
    for attributes in [
        attribute(EXTENSION_REQUEST, &extensions.repeat(2), &[]),
        attribute(EXTENSION_REQUEST, &extensions, &null),
        attribute(EXTENSION_REQUEST, &[], &[]),
        attribute(EXTENSION_REQUEST, &extra_extension_field, &[]),
        valid.repeat(2),
        [valid, microsoft].concat(),
    ] {
        let err = validate_requested_extensions(&request_info(&attributes)).unwrap_err();
        assert!(matches!(err.code, ErrorCode::Validation));
        assert!(err.message.contains("malformed"), "{err:?}");
    }
}

#[tokio::test]
async fn signing_checks_the_complete_key_usage_value() {
    let ca = TestCa::new();
    let mut client = ca.connect();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    for (key_usage, error) in [
        (&[0x03, 0x02, 0x07, 0x80][..], None), // digitalSignature
        (
            &[0x03, 0x02, 0x07, 0x80, 0x05, 0x00],
            Some("csr_pem: malformed CSR attributes or requested extensions"),
        ),
        (
            &[0x03, 0x02, 0x07, 0x81],
            Some("csr_pem: malformed requested key usage"),
        ),
        (
            &[0x03, 0x02, 0x01, 0x02], // cRLSign
            Some("csr_pem: CA extensions are forbidden"),
        ),
    ] {
        let mut params = subject_params(COMMON_NAME);
        params.custom_extensions = vec![CustomExtension::from_oid_content(
            &[2, 5, 29, 15],
            key_usage.to_vec(),
        )];
        let csr = params.serialize_request(&key).unwrap().pem().unwrap();
        let reply = sign(&mut client, &csr).await;
        if let Some(error) = error {
            assert_eq!(reply["error"]["code"], "validation", "{reply}");
            assert_eq!(reply["error"]["message"], error);
        } else {
            assert_eq!(reply["ok"], true, "{reply}");
        }
    }
}

#[tokio::test]
async fn signing_rejects_malformed_subject_alt_name_and_extended_key_usage() {
    let ca = TestCa::new();
    let mut client = ca.connect();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let san = &[2, 5, 29, 17][..];
    let eku = &[2, 5, 29, 37][..];
    for (description, oid, value) in [
        (
            "trailing data after SAN",
            san,
            &b"\x30\x05\x82\x03a.b\x05\x00"[..],
        ),
        ("malformed SAN entry", san, b"\x30\x05\x82\x04a.b"),
        ("constructed DNS name", san, b"\x30\x05\xa2\x03a.b"),
        ("empty SAN sequence", san, b"\x30\x00"),
        ("unparsed SAN entry", san, b"\x30\x02\xa0\x00"),
        (
            "trailing data after EKU",
            eku,
            b"\x30\x04\x06\x02\x2a\x03\x00",
        ),
        ("non-OID EKU entry", eku, b"\x30\x02\x05\x00"),
        (
            "non-canonical EKU OID",
            eku,
            b"\x30\x05\x06\x03\x2a\x80\x03",
        ),
        ("empty EKU sequence", eku, b"\x30\x00"),
    ] {
        let mut params = subject_params(COMMON_NAME);
        params.custom_extensions = vec![CustomExtension::from_oid_content(oid, value.to_vec())];
        let csr = params.serialize_request(&key).unwrap().pem().unwrap();
        let reply = sign(&mut client, &csr).await;
        assert_eq!(reply["ok"], false, "{description}: {reply}");
        assert_eq!(
            reply["error"]["code"], "validation",
            "{description}: {reply}"
        );
    }
}

#[tokio::test]
async fn signing_rejects_unsupported_and_duplicate_extensions() {
    let ca = TestCa::new();
    let mut client = ca.connect();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let usage = CustomExtension::from_oid_content(&[2, 5, 29, 15], b"\x03\x02\x07\x80".to_vec());
    for (extensions, message) in [
        (
            vec![CustomExtension::from_oid_content(
                &[1, 2, 3, 4],
                b"\x05\x00".to_vec(),
            )],
            "csr_pem: unsupported requested extension",
        ),
        (
            vec![usage.clone(), usage],
            "csr_pem: duplicate requested extension",
        ),
    ] {
        let mut params = subject_params(COMMON_NAME);
        params.custom_extensions = extensions;
        let csr = params.serialize_request(&key).unwrap().pem().unwrap();
        let reply = sign(&mut client, &csr).await;
        assert_eq!(reply["error"]["code"], "validation", "{reply}");
        assert_eq!(reply["error"]["message"], message);
    }
}

#[tokio::test]
async fn signing_rejects_small_and_mixed_order_ed25519_keys() {
    let ca = TestCa::new();
    let mut client = ca.connect();
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let request = subject_params(COMMON_NAME).serialize_request(&key).unwrap();
    let key_offset = request
        .der()
        .windows(32)
        .position(|bytes| bytes == key.der_bytes())
        .unwrap();
    let mixed_order = ED25519_BASEPOINT_POINT + EIGHT_TORSION[1];
    for point in EIGHT_TORSION.into_iter().chain([mixed_order]) {
        let mut der = request.der().to_vec();
        // Keep the original signature to isolate the public-key validation error.
        der[key_offset..key_offset + 32].copy_from_slice(point.compress().as_bytes());
        let csr =
            pem_rfc7468::encode_string("CERTIFICATE REQUEST", pem_rfc7468::LineEnding::LF, &der)
                .unwrap();
        let reply = sign(&mut client, &csr).await;
        assert_eq!(reply["error"]["code"], "validation", "{reply}");
        assert_eq!(
            reply["error"]["message"],
            "csr_pem: invalid Ed25519 public key"
        );
    }
}

#[tokio::test]
async fn ca_pin_only_needs_the_public_certificate_and_ops_reject_extra_fields() {
    let ca = TestCa::new();
    fs::remove_file(&ca.key_path).unwrap();
    let mut client = ca.connect();
    let reply = call(&mut client, "pki.ca_pin", json!({})).await;
    assert_eq!(
        reply,
        json!({"id": "pki", "ok": true, "result": {
            "pin": BASE64URL_NOPAD.encode(digest(&SHA256, ca.cert.der()).as_ref())
        }}),
    );
    for (op, params) in [
        ("pki.ca_pin", json!({"path": "ca.pem"})),
        (
            "pki.sign_node_csr",
            json!({"name": NAME, "csr_pem": "csr", "path": "ca.key"}),
        ),
        (
            "pki.sign_node_csr",
            json!({"name": "../node", "csr_pem": "csr"}),
        ),
        (
            "pki.sign_node_csr",
            json!({"name": NAME, "csr_pem": "a".repeat(16 * 1024 + 1)}),
        ),
    ] {
        let reply = call(&mut client, op, params).await;
        assert_eq!(reply["error"]["code"], "validation", "{reply}");
    }
}

#[tokio::test]
async fn signing_refuses_an_insecure_or_mismatched_ca_key() {
    let ca = TestCa::new();
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let csr = subject_params(COMMON_NAME)
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let mut client = ca.connect();

    fs::set_permissions(&ca.key_path, fs::Permissions::from_mode(0o640)).unwrap();
    let reply = sign(&mut client, &csr).await;
    assert_eq!(reply["error"]["code"], "internal", "{reply}");

    fs::set_permissions(&ca.key_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&ca.key_path, key.serialize_pem()).unwrap();
    let reply = sign(&mut client, &csr).await;
    assert_eq!(
        reply["error"]["message"],
        "panel CA private key does not match its certificate"
    );

    let original = ca.key_path.with_extension("original");
    fs::rename(&ca.key_path, &original).unwrap();
    symlink(original, &ca.key_path).unwrap();
    let reply = sign(&mut client, &csr).await;
    assert_eq!(reply["error"]["message"], "cannot read panel PKI file");
}
