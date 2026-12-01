use std::{collections::HashSet, fmt::Display, io::Read, path::Path};

use curve25519_dalek::edwards::CompressedEdwardsY;
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use lpanel_proto::{ErrorCode, ResponseError};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use pkcs8::der::{
    self, Decode as _, Encode as _, Reader, SliceReader, Tag, TagNumber, Tagged,
    asn1::{AnyRef, BitStringRef, OctetStringRef, SetOfRef},
};
use pkcs8::{AlgorithmIdentifierRef, ObjectIdentifier, PrivateKeyInfoRef, SecretDocument};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ED25519, PublicKeyData, SubjectPublicKeyInfo,
};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
    signature::{self, UnparsedPublicKey, VerificationAlgorithm},
};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use x509_parser::{
    certification_request::X509CertificationRequest,
    oid_registry::{OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384, OID_SIG_ED25519},
    prelude::{FromDer, X509Certificate, X509Version},
};
use zeroize::Zeroizing;

use crate::fs_root::FsRoot;

#[cfg(test)]
mod tests;

const CA_CERT: &str = "/etc/lpanel/pki/ca.pem";
const CA_KEY: &str = "/etc/lpanel/pki/ca.key";
const MAX_PEM_BYTES: u64 = 16 * 1024;
const NODE_CLOCK_SKEW: Duration = Duration::minutes(5);
const CSR_ATTRIBUTES: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(0),
};
const EXTENSION_REQUEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.14");
const MS_EXTENSION_REQUEST: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.1.14");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");

pub(crate) fn ca_pin(fs: &FsRoot) -> Result<Value, ResponseError> {
    let der = ca_certificate_der(fs)?;
    parse_ca(&der)?;
    Ok(json!({"pin": BASE64URL_NOPAD.encode(digest(&SHA256, &der).as_ref())}))
}

pub(crate) fn sign_node_csr(
    fs: &FsRoot,
    common_name: &str,
    csr_pem: &str,
) -> Result<Value, ResponseError> {
    let public_key = validate_csr(common_name, csr_pem)?;
    let ca_der = ca_certificate_der(fs)?;
    let ca = parse_ca(&ca_der)?;
    let key = read_ca_key(fs)?;
    if key.subject_public_key_info() != ca.public_key().raw {
        return Err(internal(
            "panel CA private key does not match its certificate",
        ));
    }
    let issuer = Issuer::from_ca_cert_der(&ca_der.as_slice().into(), &*key)
        .map_err(|error| pki_error("cannot load panel CA issuer", error))?;

    let mut serial = [0; 16];
    SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| internal("cannot generate certificate serial number"))?;
    serial[0] = (serial[0] & 0x7f) | 0x40; // Keep the serial positive and nonzero.

    let not_before = OffsetDateTime::now_utc() - NODE_CLOCK_SKEW;
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, common_name);
    let mut params = CertificateParams::new(vec![common_name.to_owned()])
        .map_err(|error| pki_error("cannot set node certificate SAN", error))?;
    params.distinguished_name = subject;
    params.serial_number = Some(serial.to_vec().into());
    params.not_before = not_before;
    params.not_after = not_before + Duration::days(730);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let cert = params
        .signed_by(&public_key, &issuer)
        .map_err(|error| pki_error("cannot sign node certificate", error))?;
    Ok(json!({
        "cert_pem": cert.pem(),
        "fingerprint": HEXLOWER.encode(digest(&SHA256, cert.der()).as_ref()),
    }))
}

fn validate_csr(common_name: &str, csr_pem: &str) -> Result<SubjectPublicKeyInfo, ResponseError> {
    let malformed = || invalid_csr("expected one PKCS#10 certificate request in PEM format");
    let (label, der) =
        pem_rfc7468::decode_vec(csr_pem.trim().as_bytes()).map_err(|_| malformed())?;
    let ([], csr) = X509CertificationRequest::from_der(&der).map_err(|_| malformed())? else {
        return Err(malformed());
    };
    let info = &csr.certification_request_info;
    if label != "CERTIFICATE REQUEST" || info.version != X509Version::V1 {
        return Err(malformed());
    }

    let mut common_names = info.subject.iter_common_name();
    if common_names.next().and_then(|cn| cn.as_str().ok()) != Some(common_name)
        || common_names.next().is_some()
    {
        return Err(invalid_csr(
            "expected exactly one CN matching the node name",
        ));
    }

    let key_error = || invalid_csr("expected an EC P-256 or Ed25519 public key");
    let mut public_key =
        SubjectPublicKeyInfo::from_der(info.subject_pki.raw).map_err(|_| key_error())?;
    let sig_oid = &csr.signature_algorithm.algorithm;
    let verifier: &dyn VerificationAlgorithm = if public_key.algorithm() == &PKCS_ECDSA_P256_SHA256
    {
        if public_key.der_bytes().len() == 33 {
            public_key = uncompress_p256_key(info.subject_pki.raw, public_key.der_bytes())
                .ok_or_else(key_error)?;
        }
        if sig_oid == &OID_SIG_ECDSA_WITH_SHA256 {
            &signature::ECDSA_P256_SHA256_ASN1
        } else if sig_oid == &OID_SIG_ECDSA_WITH_SHA384 {
            &signature::ECDSA_P256_SHA384_ASN1
        } else {
            return Err(invalid_csr("invalid request signature algorithm"));
        }
    } else if public_key.algorithm() == &PKCS_ED25519 {
        if !valid_ed25519_key(public_key.der_bytes()) {
            return Err(invalid_csr("invalid Ed25519 public key"));
        }
        if sig_oid != &OID_SIG_ED25519 {
            return Err(invalid_csr("invalid request signature algorithm"));
        }
        &signature::ED25519
    } else {
        return Err(key_error());
    };
    if csr.signature_algorithm.parameters.is_some()
        || info.subject_pki.subject_public_key.unused_bits != 0
        || csr.signature_value.unused_bits != 0
        || UnparsedPublicKey::new(verifier, public_key.der_bytes())
            .verify(info.raw, csr.signature_value.as_ref())
            .is_err()
    {
        return Err(invalid_csr("invalid request signature"));
    }

    validate_requested_extensions(info.raw)?;
    Ok(public_key)
}

fn uncompress_p256_key(spki: &[u8], compressed: &[u8]) -> Option<SubjectPublicKeyInfo> {
    let point = p256::PublicKey::from_sec1_bytes(compressed)
        .ok()?
        .to_encoded_point(false);
    let mut spki = pkcs8::spki::SubjectPublicKeyInfoRef::from_der(spki).ok()?;
    spki.subject_public_key = BitStringRef::from_bytes(point.as_bytes()).ok()?;
    SubjectPublicKeyInfo::from_der(&spki.to_der().ok()?).ok()
}

fn valid_ed25519_key(bytes: &[u8]) -> bool {
    let Ok(encoded) = CompressedEdwardsY::from_slice(bytes) else {
        return false;
    };
    // Require a canonical, non-identity point in the prime-order subgroup.
    encoded.decompress().is_some_and(|point| {
        point.compress() == encoded && !point.is_small_order() && point.is_torsion_free()
    })
}

fn find_extension_request(info_der: &[u8]) -> der::Result<Option<AnyRef<'_>>> {
    // x509-parser can discard bytes inside attributes, so start with the signed DER.
    AnyRef::from_der(info_der)?.sequence(|info| {
        let _: u8 = info.decode()?; // version
        info.decode::<AnyRef>()?.tag().assert_eq(Tag::Sequence)?; // subject
        info.decode::<AnyRef>()?.tag().assert_eq(Tag::Sequence)?; // public key
        let attributes: AnyRef = info.decode()?;
        attributes.tag().assert_eq(CSR_ATTRIBUTES)?;
        let mut attributes = SliceReader::new(attributes.value())?;
        let mut request = None;
        while !attributes.is_finished() {
            let (oid, values) = attributes.sequence(|attribute| {
                let oid: ObjectIdentifier = attribute.decode()?;
                let values: SetOfRef<AnyRef> = attribute.decode()?;
                Ok::<_, der::Error>((oid, values))
            })?;
            if values.is_empty() {
                return Err(Tag::Set.value_error().into());
            }
            if oid == EXTENSION_REQUEST || oid == MS_EXTENSION_REQUEST {
                if values.len() != 1 || request.is_some() {
                    return Err(Tag::Set.value_error().into());
                }
                let extensions = values.get(0).ok_or_else(|| Tag::Set.value_error())?;
                extensions.tag().assert_eq(Tag::Sequence)?;
                if extensions.value().is_empty() {
                    return Err(Tag::Sequence.value_error().into());
                }
                request = Some(extensions);
            }
        }
        Ok(request)
    })
}

fn validate_requested_extensions(info_der: &[u8]) -> Result<(), ResponseError> {
    let malformed = |_| invalid_csr("malformed CSR attributes or requested extensions");
    let Some(extensions) = find_extension_request(info_der).map_err(malformed)? else {
        return Ok(());
    };
    let mut extensions = SliceReader::new(extensions.value()).map_err(malformed)?;
    let mut seen = HashSet::new();
    while !extensions.is_finished() {
        let (oid, value) = extensions
            .sequence(|fields| {
                let oid: ObjectIdentifier = fields.decode()?;
                let _: Option<bool> = fields.decode()?; // critical
                let value: &OctetStringRef = fields.decode()?;
                Ok((oid, value.as_bytes()))
            })
            .map_err(malformed)?;
        if !seen.insert(oid) {
            return Err(invalid_csr("duplicate requested extension"));
        }
        // Parse the entire value using its own schema. X509Extension::from_der
        // only guarantees consumption of the outer extension wrapper.
        match oid {
            BASIC_CONSTRAINTS => return Err(invalid_csr("CA extensions are forbidden")),
            KEY_USAGE => {
                let usage = BitStringRef::from_der(value).map_err(malformed)?;
                // DER named bit strings omit trailing zero bits.
                let canonical = usage
                    .raw_bytes()
                    .last()
                    .is_some_and(|last| last.trailing_zeros() == u32::from(usage.unused_bits()));
                if !(1..=9).contains(&usage.bit_len()) || !canonical {
                    return Err(invalid_csr("malformed requested key usage"));
                }
                // Bits 5 and 6 are keyCertSign and cRLSign (RFC 5280).
                if usage.bits().skip(5).take(2).any(|bit| bit) {
                    return Err(invalid_csr("CA extensions are forbidden"));
                }
            }
            SUBJECT_ALT_NAME => validate_requested_san(value).map_err(malformed)?,
            EXTENDED_KEY_USAGE => {
                let purposes = Vec::<ObjectIdentifier>::from_der(value).map_err(malformed)?;
                if purposes.is_empty() || purposes.into_iter().any(|oid| !is_canonical_oid(oid)) {
                    return Err(invalid_csr("malformed requested extended key usage"));
                }
            }
            _ => return Err(invalid_csr("unsupported requested extension")),
        }
    }
    Ok(())
}

fn validate_requested_san(value: &[u8]) -> der::Result<()> {
    AnyRef::from_der(value)?.sequence(|names| {
        if names.is_finished() {
            return Err(Tag::Sequence.value_error().into());
        }
        while !names.is_finished() {
            let name: AnyRef = names.decode()?;
            let bytes = name.value();
            match name.tag() {
                Tag::ContextSpecific {
                    constructed: false,
                    number: TagNumber(1 | 2 | 6), // rfc822Name, dNSName, URI (IA5String)
                } if !bytes.is_empty() && bytes.is_ascii() => {}
                Tag::ContextSpecific {
                    constructed: false,
                    number: TagNumber(7), // iPAddress
                } if matches!(bytes.len(), 4 | 16) => {}
                Tag::ContextSpecific {
                    constructed: false,
                    number: TagNumber(8), // registeredID
                } if ObjectIdentifier::from_bytes(bytes).is_ok_and(is_canonical_oid) => {}
                tag => return Err(tag.value_error().into()),
            }
        }
        Ok(())
    })
}

fn is_canonical_oid(oid: ObjectIdentifier) -> bool {
    // ObjectIdentifier also decodes base-128 arcs with redundant leading zero groups.
    ObjectIdentifier::from_arcs(oid.as_oid_ref().arcs()).is_ok_and(|canonical| canonical == oid)
}

fn ca_certificate_der(fs: &FsRoot) -> Result<Vec<u8>, ResponseError> {
    let pem = read_pem(fs, CA_CERT, 0o022)?;
    match pem_rfc7468::decode_vec(&pem) {
        Ok(("CERTIFICATE", der)) => Ok(der),
        _ => Err(internal("invalid panel CA certificate PEM")),
    }
}

fn parse_ca(der: &[u8]) -> Result<X509Certificate<'_>, ResponseError> {
    match X509Certificate::from_der(der) {
        Ok(([], ca)) if ca.is_ca() => Ok(ca),
        _ => Err(internal("invalid panel CA certificate")),
    }
}

fn read_ca_key(fs: &FsRoot) -> Result<Zeroizing<KeyPair>, ResponseError> {
    let pem = read_pem(fs, CA_KEY, 0o077)?;
    let (label, der) =
        pem_rfc7468::decode_vec(&pem).map_err(|_| internal("invalid panel CA private key PEM"))?;
    let der = Zeroizing::new(der);
    let key = match label {
        "PRIVATE KEY" => KeyPair::try_from(der.as_slice()),
        "EC PRIVATE KEY" => {
            // The installer writes a P-256 SEC1 key. Ring checks the inner key
            // when it loads it from the PKCS#8 wrapper.
            let p256 = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
            let algorithm = AlgorithmIdentifierRef {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"), // id-ecPublicKey
                parameters: Some((&p256).into()),
            };
            let sec1 = pkcs8::der::asn1::OctetStringRef::new(&der)
                .map_err(|_| internal("invalid panel CA private key"))?;
            let wrapped = SecretDocument::try_from(PrivateKeyInfoRef::new(algorithm, sec1))
                .map_err(|_| internal("cannot wrap panel CA private key as PKCS#8"))?;
            KeyPair::try_from(wrapped.as_bytes())
        }
        _ => return Err(internal("invalid panel CA private key PEM label")),
    };
    key.map(Zeroizing::new)
        .map_err(|_| internal("invalid panel CA private key"))
}

fn read_pem(
    fs: &FsRoot,
    path: &str,
    forbidden_mode: u32,
) -> Result<Zeroizing<Vec<u8>>, ResponseError> {
    let mut pem = Zeroizing::new(Vec::new());
    fs.open_trusted_file(Path::new(path), forbidden_mode)
        .and_then(|file| file.take(MAX_PEM_BYTES + 1).read_to_end(&mut pem))
        .map_err(|error| pki_error("cannot read panel PKI file", error))?;
    if pem.len() as u64 > MAX_PEM_BYTES {
        return Err(internal("panel PKI file exceeds size limit"));
    }
    Ok(pem)
}

fn invalid_csr(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Validation, format!("csr_pem: {message}"))
}

fn internal(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Internal, message)
}

fn pki_error(message: &str, error: impl Display) -> ResponseError {
    tracing::error!(%error, "{message}");
    internal(message)
}
