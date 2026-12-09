//! Reading certificates and CSRs: chain checks for the wallet, and CSR and
//! leaf parsing for the CA.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use sha2::{Digest, Sha256};
use x509_parser::{
    certificate::X509Certificate,
    certification_request::X509CertificationRequest,
    extensions::{GeneralName, ParsedExtension},
    oid_registry::OID_SIG_ED25519,
    pem::Pem,
    prelude::FromDer,
};

/// `documentSigning` (RFC 9336), the EKU C2PA and CAWG signers use.
pub const EKU_DOCUMENT_SIGNING: &str = "1.3.6.1.5.5.7.3.36";
/// `emailProtection`.
pub const EKU_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";

/// What the CA and the wallet check in a leaf certificate.
#[derive(Debug, Clone)]
pub struct LeafInfo {
    /// Lowercase hex, no leading zero bytes stripped.
    pub serial: String,
    pub ed25519_key: [u8; 32],
    pub emails: Vec<String>,
    pub uris: Vec<String>,
    pub ekus: Vec<String>,
    pub policies: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub digital_signature: bool,
    pub is_ca: bool,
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

/// The Ed25519 public key of a PKCS#10 CSR, after checking its signature.
pub fn csr_ed25519_key(der: &[u8]) -> Result<[u8; 32]> {
    let (rest, csr) = X509CertificationRequest::from_der(der).map_err(|e| anyhow!("CSR: {e}"))?;
    if !rest.is_empty() {
        bail!("trailing data after the CSR");
    }
    let spki = &csr.certification_request_info.subject_pki;
    if spki.algorithm.algorithm != OID_SIG_ED25519 {
        bail!("the CSR key is not Ed25519");
    }
    csr.verify_signature()
        .map_err(|e| anyhow!("the CSR signature doesn't verify: {e}"))?;
    spki.subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| anyhow!("bad Ed25519 key length"))
}

pub fn leaf_info(der: &[u8]) -> Result<LeafInfo> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| anyhow!("certificate: {e}"))?;
    let spki = cert.public_key();
    if spki.algorithm.algorithm != OID_SIG_ED25519 {
        bail!("the certificate key is not Ed25519");
    }
    let ed25519_key = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| anyhow!("bad Ed25519 key length"))?;
    let mut info = LeafInfo {
        serial: hex(cert.raw_serial()),
        ed25519_key,
        emails: vec![],
        uris: vec![],
        ekus: vec![],
        policies: vec![],
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        digital_signature: false,
        is_ca: false,
    };
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    match name {
                        GeneralName::RFC822Name(e) => info.emails.push(e.to_string()),
                        GeneralName::URI(u) => info.uris.push(u.to_string()),
                        _ => {}
                    }
                }
            }
            ParsedExtension::ExtendedKeyUsage(eku) => {
                if eku.email_protection {
                    info.ekus.push(EKU_EMAIL_PROTECTION.into());
                }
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

/// Checks that each certificate in `ders` (leaf first) is signed by the
/// next and the last is self-signed, and that every certificate is within
/// its validity period. Returns the root's fingerprint.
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
