use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use pem_rfc7468::{LineEnding, encode_string};
use rustls::{
    RootCertStore,
    client::{verify_server_cert_signed_by_trust_anchor, verify_server_name},
    crypto::ring::default_provider,
    server::ParsedCertificate,
    sign::CertifiedKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use time::OffsetDateTime;
use x509_parser::prelude::parse_x509_certificate;
use zeroize::Zeroizing;

pub(crate) struct Material {
    pub certificate: String,
    pub key: Zeroizing<String>,
    pub expires_at: OffsetDateTime,
}

pub(crate) fn validate<'a>(
    bundle: &str,
    names: impl IntoIterator<Item = &'a String>,
) -> Result<Material, ()> {
    let certificates = CertificateDer::pem_slice_iter(bundle.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ())?;
    let mut keys = PrivateKeyDer::pem_slice_iter(bundle.as_bytes());
    let key = keys.next().ok_or(())?.map_err(|_| ())?;
    if keys.next().is_some() || certificates.len() > 10 {
        return Err(());
    }
    let leaf = certificates.first().ok_or(())?;
    let parsed = ParsedCertificate::try_from(leaf).map_err(|_| ())?;
    for name in names {
        let name = ServerName::try_from(name.as_str()).map_err(|_| ())?;
        verify_server_name(&parsed, &name).map_err(|_| ())?;
    }
    let now = OffsetDateTime::now_utc();
    let mut expiry = None;
    let mut expected_subject = None;
    let mut certificate = String::new();
    for (index, der) in certificates.iter().enumerate() {
        let (remaining, cert) = parse_x509_certificate(der.as_ref()).map_err(|_| ())?;
        if !remaining.is_empty()
            || !cert
                .validity()
                .is_valid_at(x509_parser::time::ASN1Time::new(now))
            || expected_subject
                .as_deref()
                .is_some_and(|subject| cert.subject().as_raw() != subject)
        {
            return Err(());
        }
        if index == 0
            && (cert
                .extended_key_usage()
                .map_err(|_| ())?
                .is_some_and(|usage| !usage.value.server_auth)
                || cert.key_usage().map_err(|_| ())?.is_some_and(|usage| {
                    let usage = usage.value;
                    !(usage.digital_signature()
                        || usage.key_encipherment()
                        || usage.key_agreement())
                }))
        {
            return Err(());
        }
        expected_subject = Some(cert.issuer().as_raw().to_vec());
        expiry.get_or_insert(cert.validity().not_after.to_datetime());
        certificate
            .push_str(&encode_string("CERTIFICATE", LineEnding::LF, der.as_ref()).map_err(|_| ())?);
    }
    let label = match &key {
        PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
        PrivateKeyDer::Pkcs8(_) => "PRIVATE KEY",
        PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
        _ => return Err(()),
    };
    let provider = default_provider();
    if let [_, intermediate @ .., anchor] = certificates.as_slice() {
        // Authenticate the supplied chain to its final certificate. Local
        // installation accepts private CAs and does not assert browser trust.
        let mut roots = RootCertStore::empty();
        roots.add(anchor.clone()).map_err(|_| ())?;
        verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &roots,
            intermediate,
            UnixTime::now(),
            provider.signature_verification_algorithms.all,
        )
        .map_err(|_| ())?;
    }
    let pem =
        Zeroizing::new(encode_string(label, LineEnding::LF, key.secret_der()).map_err(|_| ())?);
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|_| ())?;
    CertifiedKey::new(certificates, signing_key)
        .keys_match()
        .map_err(|_| ())?;
    Ok(Material {
        certificate,
        key: pem,
        expires_at: expiry.ok_or(())?,
    })
}

pub(in crate::backup::cpanel) fn paths(domain: &str) -> [PathBuf; 4] {
    [
        Path::new("apache_tls").join(domain).join("combined"),
        Path::new("sslcerts").join(format!("{domain}.crt")),
        Path::new("sslcerts").join(format!("{domain}.cabundle")),
        Path::new("sslkeys").join(format!("{domain}.key")),
    ]
}

pub(in crate::backup::cpanel) fn bundle(
    files: &BTreeMap<PathBuf, Zeroizing<String>>,
    domain: &str,
) -> Option<Zeroizing<String>> {
    let [combined, crt, ca, key] = paths(domain);
    if let Some(contents) = files.get(&combined) {
        return Some(contents.clone());
    }
    let mut contents = Zeroizing::new(String::new());
    for part in [files.get(&crt)?, files.get(&key)?]
        .into_iter()
        .chain(files.get(&ca))
    {
        contents.push_str(part);
        contents.push('\n');
    }
    Some(contents)
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose};

    use super::*;

    #[test]
    fn leaf_only_bundle_requires_tls_server_usage() {
        let name = String::from("example.net");
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.clone()]).unwrap();
        for (eku, usage, accepted) in [
            (
                ExtendedKeyUsagePurpose::ClientAuth,
                KeyUsagePurpose::DigitalSignature,
                false,
            ),
            (
                ExtendedKeyUsagePurpose::ServerAuth,
                KeyUsagePurpose::CrlSign,
                false,
            ),
            (
                ExtendedKeyUsagePurpose::ServerAuth,
                KeyUsagePurpose::DigitalSignature,
                true,
            ),
        ] {
            params.extended_key_usages = vec![eku];
            params.key_usages = vec![usage];
            let cert = params.self_signed(&key).unwrap();
            let bundle = format!("{}{}", cert.pem(), key.serialize_pem());
            assert_eq!(validate(&bundle, [&name]).is_ok(), accepted);
        }
    }
}
