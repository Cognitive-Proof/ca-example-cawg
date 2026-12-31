//! Reading certificates and CSRs: chain checks for the wallet, and CSR and
//! leaf parsing for the CA.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use sha2::{Digest, Sha256};
use x509_parser::{
    certificate::X509Certificate,
    certification_request::X509CertificationRequest,
    extensions::{GeneralName, ParsedExtension},
    oid_registry::{
        OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ED25519, OID_X509_COMMON_NAME,
        OID_X509_GIVEN_NAME, OID_X509_SURNAME,
    },
    pem::Pem,
    prelude::FromDer,
    x509::SubjectPublicKeyInfo,
};

use crate::didcomm::signing::PublicKey;

/// `documentSigning` (RFC 9336), the EKU C2PA and CAWG signers use.
pub const EKU_DOCUMENT_SIGNING: &str = "1.3.6.1.5.5.7.3.36";
/// `emailProtection`.
pub const EKU_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";

/// What the CA and the wallet check in a leaf certificate.
#[derive(Debug, Clone)]
pub struct LeafInfo {
    /// Lowercase hex without leading zeros.
    pub serial: String,
    pub key: PublicKey,
    /// The subject's attributes in order, as `(type, value)`. The type is
    /// `commonName`, `givenName`, `surname`, `pseudonym`, or an OID.
    pub subject: Vec<(String, String)>,
    pub subject_der: Vec<u8>,
    pub emails: Vec<String>,
    pub uris: Vec<String>,
    /// The directoryName alternative names (DER).
    pub directory_names: Vec<Vec<u8>>,
    /// How many alternative names there are of any other type.
    pub other_names: usize,
    pub ekus: Vec<String>,
    pub policies: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub digital_signature: bool,
    pub is_ca: bool,
    /// The OIDs of its extensions.
    pub extensions: Vec<String>,
}

/// `b64url(SHA-256(DER))`, the root fingerprint used in `roots` and
/// Sign-off's `accepted_roots`.
pub fn fingerprint(der: &[u8]) -> String {
    B64URL.encode(Sha256::digest(der))
}

/// The DER certificates in a PEM bundle, in order.
pub fn pem_chain(pem: &str) -> Result<Vec<Vec<u8>>> {
    let ders: Vec<Vec<u8>> = Pem::iter_from_buffer(pem.as_bytes())
        .map(|p| p.map(|p| p.contents).map_err(|e| anyhow!("PEM: {e}")))
        .collect::<Result<_>>()?;
    if ders.is_empty() {
        bail!("no certificates in the chain");
    }
    Ok(ders)
}

/// An Ed25519 or P-256 subject key.
fn public_key(spki: &SubjectPublicKeyInfo) -> Result<PublicKey> {
    let bytes = spki.subject_public_key.data.as_ref();
    let algorithm = &spki.algorithm;
    if algorithm.algorithm == OID_SIG_ED25519 {
        let key = bytes
            .try_into()
            .map_err(|_| anyhow!("bad Ed25519 key length"))?;
        return Ok(PublicKey::Ed25519(key));
    }
    let curve = algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok());
    if algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY && curve == Some(OID_EC_P256) {
        return PublicKey::p256_from_sec1(bytes);
    }
    bail!("the key is not Ed25519 or P-256")
}

/// The public key of a PKCS#10 CSR, after checking its signature.
pub fn csr_key(der: &[u8]) -> Result<PublicKey> {
    let (rest, csr) = X509CertificationRequest::from_der(der).map_err(|e| anyhow!("CSR: {e}"))?;
    if !rest.is_empty() {
        bail!("trailing data after the CSR");
    }
    let key = public_key(&csr.certification_request_info.subject_pki).context("CSR")?;
    csr.verify_signature()
        .map_err(|e| anyhow!("the CSR signature doesn't verify: {e}"))?;
    Ok(key)
}

pub fn leaf_info(der: &[u8]) -> Result<LeafInfo> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| anyhow!("certificate: {e}"))?;
    let key = public_key(cert.public_key()).context("certificate")?;
    let mut info = LeafInfo {
        serial: hex(cert.raw_serial()).trim_start_matches('0').to_string(),
        key,
        subject: cert
            .subject()
            .iter_attributes()
            .map(|a| {
                let kind = match a.attr_type() {
                    oid if *oid == OID_X509_COMMON_NAME => "commonName".into(),
                    oid if *oid == OID_X509_GIVEN_NAME => "givenName".into(),
                    oid if *oid == OID_X509_SURNAME => "surname".into(),
                    oid => match oid.to_id_string() {
                        // The parser has no constant for it
                        id if id == "2.5.4.65" => "pseudonym".into(),
                        id if id == "2.5.4.10" => "organizationName".into(),
                        id if id == "2.5.4.97" => "organizationIdentifier".into(),
                        id => id,
                    },
                };
                let value = a.as_str().map_err(|e| anyhow!("subject: {e}"))?;
                Ok((kind, value.to_string()))
            })
            .collect::<Result<_>>()?,
        subject_der: cert.subject().as_raw().to_vec(),
        emails: vec![],
        uris: vec![],
        directory_names: vec![],
        other_names: 0,
        ekus: vec![],
        policies: vec![],
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        digital_signature: false,
        is_ca: false,
        extensions: vec![],
    };
    for ext in cert.extensions() {
        info.extensions.push(ext.oid.to_id_string());
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    match name {
                        GeneralName::RFC822Name(e) => info.emails.push(e.to_string()),
                        GeneralName::URI(u) => info.uris.push(u.to_string()),
                        GeneralName::DirectoryName(n) => {
                            info.directory_names.push(n.as_raw().to_vec())
                        }
                        _ => info.other_names += 1,
                    }
                }
            }
            ParsedExtension::ExtendedKeyUsage(eku) => {
                let known = [
                    (eku.any, "2.5.29.37.0"),
                    (eku.server_auth, "1.3.6.1.5.5.7.3.1"),
                    (eku.client_auth, "1.3.6.1.5.5.7.3.2"),
                    (eku.code_signing, "1.3.6.1.5.5.7.3.3"),
                    (eku.email_protection, EKU_EMAIL_PROTECTION),
                    (eku.time_stamping, "1.3.6.1.5.5.7.3.8"),
                    (eku.ocsp_signing, "1.3.6.1.5.5.7.3.9"),
                ];
                let known = known.iter().filter(|(set, _)| *set);
                info.ekus.extend(known.map(|(_, oid)| oid.to_string()));
                info.ekus.extend(eku.other.iter().map(|o| o.to_id_string()));
            }
            ParsedExtension::CertificatePolicies(policies) => {
                info.policies
                    .extend(policies.iter().map(|p| oid_string(p.policy_id.as_bytes())));
            }
            ParsedExtension::KeyUsage(ku) => info.digital_signature = ku.digital_signature(),
            ParsedExtension::BasicConstraints(bc) => info.is_ca = bc.ca,
            _ => {}
        }
    }
    Ok(info)
}

/// Checks that each certificate in `ders` (leaf first) is issued by the
/// next, which must be a CA that may, and the last is self-signed, and that
/// every certificate is within its validity period. Returns the root's
/// fingerprint.
pub fn verify_chain(ders: &[Vec<u8>], now: i64) -> Result<String> {
    let certs: Vec<X509Certificate> = ders
        .iter()
        .map(|d| {
            X509Certificate::from_der(d)
                .map(|(_, c)| c)
                .map_err(|e| anyhow!("certificate: {e}"))
        })
        .collect::<Result<_>>()?;
    for (n, cert) in certs.iter().enumerate() {
        let issuer = certs.get(n + 1).unwrap_or(cert);
        cert.verify_signature(Some(issuer.public_key()))
            .with_context(|| format!("certificate {n} is not signed by the next one"))?;
        if cert.issuer() != issuer.subject() {
            bail!("certificate {n} names another issuer than the next one");
        }
        if n > 0 {
            let limits = cert.basic_constraints()?.map(|e| e.value);
            let limits = limits.filter(|l| l.ca);
            let signs = cert.key_usage()?.is_none_or(|e| e.value.key_cert_sign());
            let (Some(limits), true) = (limits, signs) else {
                bail!("certificate {n} is not a CA");
            };
            // How many CAs are between it and the leaf
            if limits
                .path_len_constraint
                .is_some_and(|most| n as u64 - 1 > u64::from(most))
            {
                bail!("certificate {n} has too many CAs under it");
            }
        }
        let v = cert.validity();
        if now < v.not_before.timestamp() || now > v.not_after.timestamp() {
            bail!("certificate {n} is not valid now");
        }
    }
    Ok(fingerprint(ders.last().expect("non-empty chain")))
}

/// The dotted form of an OID's DER content. x509-parser falls back to hex
/// for arcs over 64 bits, which the `2.25` policy OIDs have.
pub fn oid_string(content: &[u8]) -> String {
    let mut arcs: Vec<u128> = vec![];
    let mut n: u128 = 0;
    for b in content {
        n = (n << 7) | u128::from(b & 0x7f);
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (n / 40).min(2);
                arcs.extend([first, n - first * 40]);
            } else {
                arcs.push(n);
            }
            n = 0;
        }
    }
    arcs.iter()
        .map(u128::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
