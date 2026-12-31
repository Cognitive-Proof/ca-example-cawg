//! The certificate authority: its root, the intermediate that issues leaves
//! for the two profiles, and the CRL of each.

use std::path::Path;

use anyhow::{anyhow, bail, Context as _, Result};
use rcgen::{
    CertificateParams, CertificateRevocationListParams, CrlDistributionPoint, CustomExtension,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair,
    KeyUsagePurpose, RevocationReason, RevokedCertParams, SanType, SerialNumber,
};
use time::{Duration, OffsetDateTime};
use x509_parser::{
    certificate::X509Certificate, extensions::ParsedExtension, prelude::FromDer as _,
};

use crate::{
    didcomm::signing::{PublicKey, SubjectKey},
    offer::Attribute,
    protocol::Method,
    x509,
};

/// Certificate policy OIDs (UUID-based `2.25` arcs, so they need no
/// registration): what proofing a certificate was issued after.
pub mod policy {
    /// Identity proofed on the CA's website, key confirmed there.
    pub const WEB_ENROLLMENT: &str = "2.25.120448505483828851554523113490993960831";
    /// Mailbox control only: a code sent to the email, entered in the wallet.
    pub const EMAIL_CODE: &str = "2.25.9061689272360440753207303963379542560";
    /// A service's agent key, listed in its did:web.
    pub const DID_WEB: &str = "2.25.111539598291638641373769653813166272438";
    /// A person's name from a government photo ID, with a presence check:
    /// both simulated. For testing only.
    pub const SIMULATED_PERSON: &str = "2.25.237087004300041070492703855713898406060";
    /// The name that the public knows a person by, whose identity was
    /// checked in the same way: all simulated. For testing only.
    pub const SIMULATED_PROFESSIONAL_NAME: &str = "2.25.324397068504050875702893147184201921135";

    /// The professional name of a member of AUTRA, and AUTRA, after a real check
    /// of the membership card and a simulated one of the person. For testing
    /// only.
    pub const SIMULATED_AUTRA_MEMBER: &str = "2.25.331629477293032862063816396355938335693";

    /// A person's DID, which lists the key.
    pub const DID: &str = "2.25.145964719859212272442591061616656573491";

    /// Level of assurance 1, for tests: the person controls the email or the
    /// DID in the certificate. Nobody checked who they are. CAWG hasn't
    /// assigned its own identifiers for the levels.
    pub const TEST_LOA1: &str = "2.25.85277637488476816084708512485454571906";
    /// Level of assurance 2, for tests: the person's name was verified, here
    /// in a simulation.
    pub const TEST_LOA2: &str = "2.25.122524257058307336574232866780391933376";

    /// The level that a check gives. A service's has none.
    pub fn level(oid: &str) -> Option<&'static str> {
        match oid {
            WEB_ENROLLMENT | EMAIL_CODE | DID => Some(TEST_LOA1),
            SIMULATED_PERSON | SIMULATED_PROFESSIONAL_NAME | SIMULATED_AUTRA_MEMBER => {
                Some(TEST_LOA2)
            }
            _ => None,
        }
    }

    /// Of a certificate without an offer.
    pub fn for_method(method: super::Method) -> Option<&'static str> {
        match method {
            super::Method::Enrollment => Some(WEB_ENROLLMENT),
            super::Method::EmailCode => Some(EMAIL_CODE),
            super::Method::Did => Some(DID),
            super::Method::DidWeb => Some(DID_WEB),
            super::Method::Renewal => None,
        }
    }

    pub fn label(oid: &str) -> &'static str {
        match oid {
            WEB_ENROLLMENT => "Web enrollment",
            EMAIL_CODE => "Email code",
            SIMULATED_PERSON => "Verified person (simulated test)",
            SIMULATED_PROFESSIONAL_NAME => "Professional name (simulated test)",
            SIMULATED_AUTRA_MEMBER => "AUTRA member (simulated test)",
            DID => "DID",
            DID_WEB => "did:web",
            TEST_LOA1 => "LOA1 (test)",
            TEST_LOA2 => "LOA2 (test, simulated)",
            _ => "Unknown",
        }
    }
}

pub const LEAF_DAYS: i64 = 365;
/// How long an intermediate lasts, unless the root ends sooner.
const INTERMEDIATE_DAYS: i64 = 5 * 365;
/// `anyPolicy`: the intermediate may issue under any policy.
const ANY_POLICY: &str = "2.5.29.32.0";

/// Who a leaf certificate is for.
pub enum Subject<'a> {
    Email(&'a str),
    Did(&'a str),
    /// A service, by origin (`https://host`).
    Service(&'a str),
    /// A person, by the names in their identity document or a professional
    /// name, with the organization that sponsors the certificate if one does.
    Person(&'a [Attribute]),
}

pub struct Issued {
    pub serial: String,
    pub chain_pem: String,
    pub not_before: i64,
    pub not_after: i64,
}

pub struct Ca {
    root_pem: String,
    root_der: Vec<u8>,
    /// Signs the intermediate and its CRL, nothing else.
    root: Issuer<'static, KeyPair>,
    intermediate_pem: String,
    intermediate_not_after: i64,
    /// Signs leaves and their CRL.
    intermediate: Issuer<'static, KeyPair>,
    /// Where the leaves' CRL is served, put in each leaf.
    crl_url: String,
    root_crl_url: String,
}

impl Ca {
    /// Loads the root from `cert`/`key` PEM files, or creates one in `dir`
    /// (`root.pem`, `root.key`) on first start. The intermediate is always
    /// made and kept in `dir` (`intermediate.pem`, `intermediate.key`).
    pub fn load_or_create(
        dir: &Path,
        files: Option<(&Path, &Path)>,
        crl_url: String,
        root_crl_url: String,
    ) -> Result<Self> {
        let (cert_path, key_path) = match files {
            Some((c, k)) => (c.to_path_buf(), k.to_path_buf()),
            None => (dir.join("root.pem"), dir.join("root.key")),
        };
        if !cert_path.exists() {
            std::fs::create_dir_all(dir)?;
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CountryName, "US");
            dn.push(DnType::OrganizationName, "NotSSL Example");
            dn.push(DnType::CommonName, "NotSSL Example CAWG Root");
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            params.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
            params.not_after = OffsetDateTime::now_utc() + Duration::days(3650);
            let cert = params.self_signed(&key)?;
            write_private(&key_path, &key.serialize_pem())?;
            std::fs::write(&cert_path, cert.pem())?;
            tracing::info!("created a new example root in {}", dir.display());
        }
        let root_pem = std::fs::read_to_string(&cert_path)
            .with_context(|| format!("read {}", cert_path.display()))?;
        let key = KeyPair::from_pem(
            &std::fs::read_to_string(&key_path)
                .with_context(|| format!("read {}", key_path.display()))?,
        )?;
        let root_der = x509::pem_chain(&root_pem)?.remove(0);
        let root = Issuer::from_ca_cert_pem(&root_pem, key)?;

        let (cert_path, key_path) = (dir.join("intermediate.pem"), dir.join("intermediate.key"));
        if !cert_path.exists() {
            std::fs::create_dir_all(dir)?;
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
            let cert = new_intermediate(&key, &root, &root_der, &root_crl_url)?;
            // The certificate last: without it, the next start makes both again.
            write_private(&key_path, &key.serialize_pem())?;
            std::fs::write(&cert_path, cert)?;
            tracing::info!("created a new intermediate in {}", dir.display());
        }
        let intermediate_pem = std::fs::read_to_string(&cert_path)
            .with_context(|| format!("read {}", cert_path.display()))?;
        let key = KeyPair::from_pem(
            &std::fs::read_to_string(&key_path)
                .with_context(|| format!("read {}", key_path.display()))?,
        )?;
        let der = x509::pem_chain(&intermediate_pem)?.remove(0);
        x509::verify_chain(
            &[der.clone(), root_der.clone()],
            OffsetDateTime::now_utc().unix_timestamp(),
        )
        .with_context(|| {
            format!(
                "{} doesn't lead to this root; to start over with a new one, remove it",
                cert_path.display()
            )
        })?;
        let (_, cert) =
            X509Certificate::from_der(&der).map_err(|e| anyhow!("intermediate: {e}"))?;
        if cert.public_key().subject_public_key.data.as_ref() != key.public_key_raw() {
            bail!("{} isn't the intermediate's key", key_path.display());
        }
        let intermediate_not_after = cert.validity().not_after.timestamp();
        let intermediate = Issuer::from_ca_cert_pem(&intermediate_pem, key)?;
        Ok(Self {
            root_pem,
            root_der,
            root,
            intermediate_pem,
            intermediate_not_after,
            intermediate,
            crl_url,
            root_crl_url,
        })
    }

    pub fn root_pem(&self) -> &str {
        &self.root_pem
    }

    pub fn root_fingerprint(&self) -> String {
        x509::fingerprint(&self.root_der)
    }

    pub fn crl_url(&self) -> &str {
        &self.crl_url
    }

    /// Where the root's CRL is served, which covers the intermediate.
    pub fn root_crl_url(&self) -> &str {
        &self.root_crl_url
    }

    /// Issues a leaf for `key`, valid until `not_after` (at most
    /// [`LEAF_DAYS`], and never longer than the intermediate), under
    /// `policy_oid`. The subject says only what was checked.
    pub fn issue(
        &self,
        key: &PublicKey,
        subject: Subject,
        policy_oid: &str,
        not_after: Option<i64>,
    ) -> Result<Issued> {
        let mut policies = vec![policy_oid.to_string()];
        policies.extend(policy::level(policy_oid).map(str::to_string));
        self.issue_valid(key, subject, &policies, self.validity(not_after))
    }

    /// The validity a leaf issued now would get, at most until `not_after`.
    pub fn validity(&self, not_after: Option<i64>) -> (i64, i64) {
        let from = OffsetDateTime::now_utc().unix_timestamp() - 5 * 60;
        let longest = (from + LEAF_DAYS * 24 * 60 * 60).min(self.intermediate_not_after);
        (from, not_after.map_or(longest, |t| t.min(longest)))
    }

    /// Issues a leaf with exactly this validity, which [`Ca::validity`] gave.
    pub fn issue_valid(
        &self,
        key: &PublicKey,
        subject: Subject,
        policies: &[String],
        (not_before, not_after): (i64, i64),
    ) -> Result<Issued> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        let mut names = None;
        match subject {
            Subject::Email(email) => {
                dn.push(DnType::CommonName, email);
                params.subject_alt_names = vec![SanType::Rfc822Name(email.to_string().try_into()?)];
                params.extended_key_usages = vec![
                    ExtendedKeyUsagePurpose::EmailProtection,
                    ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 5, 5, 7, 3, 36]),
                ];
            }
            Subject::Did(did) => {
                dn.push(DnType::CommonName, did);
                params.subject_alt_names = vec![SanType::URI(did.try_into()?)];
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![
                    1, 3, 6, 1, 5, 5, 7, 3, 36,
                ])];
            }
            Subject::Service(origin) => {
                dn.push(
                    DnType::CommonName,
                    origin.split_once("://").map_or(origin, |(_, h)| h),
                );
                params.subject_alt_names = vec![SanType::URI(format!("{origin}/").try_into()?)];
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![
                    1, 3, 6, 1, 5, 5, 7, 3, 36,
                ])];
            }
            Subject::Person(attributes) => {
                for a in attributes {
                    dn.push(DnType::from_oid(&attribute_oid(&a.kind)?), a.value.as_str());
                }
                names = Some(subject_as_alt_name(attributes)?);
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![
                    1, 3, 6, 1, 5, 5, 7, 3, 36,
                ])];
            }
        }
        params.distinguished_name = dn;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.use_authority_key_identifier_extension = true;
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec![self.crl_url.clone()],
        }];
        params.custom_extensions = vec![certificate_policies(policies)?];
        params.custom_extensions.extend(names);

        let serial = new_serial();
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        params.not_before = OffsetDateTime::from_unix_timestamp(not_before)?;
        params.not_after = OffsetDateTime::from_unix_timestamp(not_after)?;
        let leaf = params.signed_by(&SubjectKey::from(key), &self.intermediate)?;
        Ok(Issued {
            serial: x509::hex(&serial),
            chain_pem: format!("{}{}{}", leaf.pem(), self.intermediate_pem, self.root_pem),
            not_before: params.not_before.unix_timestamp(),
            not_after: params.not_after.unix_timestamp(),
        })
    }

    /// The leaves' CRL listing `revoked` (serial hex, unix time, RFC 5280
    /// reason name), valid for a day from its date, which is a minute ago.
    pub fn crl(&self, number: u64, revoked: &[(String, i64, String)]) -> Result<Vec<u8>> {
        Self::signed_crl(&self.intermediate, &self.intermediate_pem, number, revoked)
    }

    /// The root's CRL. It is empty: the only certificate the root signs is
    /// the intermediate, and a CA that revoked it would stop.
    pub fn root_crl(&self) -> Result<Vec<u8>> {
        let number = OffsetDateTime::now_utc().unix_timestamp().unsigned_abs();
        Self::signed_crl(&self.root, &self.root_pem, number, &[])
    }

    fn signed_crl(
        issuer: &Issuer<'static, KeyPair>,
        issuer_pem: &str,
        number: u64,
        revoked: &[(String, i64, String)],
    ) -> Result<Vec<u8>> {
        let this_update = OffsetDateTime::now_utc() - CRL_CLOCK_ALLOWANCE;
        let revoked_certs = revoked
            .iter()
            .map(|(serial, at, reason)| {
                Ok(RevokedCertParams {
                    serial_number: SerialNumber::from_slice(&unhex(serial)?),
                    revocation_time: OffsetDateTime::from_unix_timestamp(*at)?,
                    reason_code: reason_code(reason),
                    invalidity_date: None,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let params = CertificateRevocationListParams {
            this_update,
            next_update: this_update + Duration::days(1),
            crl_number: SerialNumber::from(number),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: key_id(&x509::pem_chain(issuer_pem)?[0])?,
        };
        Ok(params.signed_by(issuer)?.der().to_vec())
    }
}

/// An intermediate for `key`, signed by the root and named after it. It can
/// issue leaves but no further CAs.
fn new_intermediate(
    key: &KeyPair,
    root: &Issuer<'static, KeyPair>,
    root_der: &[u8],
    crl_url: &str,
) -> Result<String> {
    let (_, cert) = X509Certificate::from_der(root_der).map_err(|e| anyhow!("root: {e}"))?;
    let subject = cert.subject();
    let country = subject.iter_country().next().and_then(|c| c.as_str().ok());
    let organization = subject
        .iter_organization()
        .next()
        .and_then(|o| o.as_str().ok());
    let mut dn = DistinguishedName::new();
    if let Some(country) = country {
        dn.push(DnType::CountryName, country);
    }
    if let Some(organization) = organization {
        dn.push(DnType::OrganizationName, organization);
    }
    let name = organization.map_or(String::new(), |o| format!("{o} "));
    dn.push(DnType::CommonName, format!("{name}CAWG Issuing CA"));

    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.use_authority_key_identifier_extension = true;
    params.key_identifier_method = KeyIdMethod::Sha256;
    params.crl_distribution_points = vec![CrlDistributionPoint {
        uris: vec![crl_url.to_string()],
    }];
    params.custom_extensions = vec![certificate_policies(&[ANY_POLICY.into()])?];
    params.serial_number = Some(SerialNumber::from_slice(&new_serial()));
    let now = OffsetDateTime::now_utc();
    let root_ends = OffsetDateTime::from_unix_timestamp(cert.validity().not_after.timestamp())?;
    params.not_before = now - Duration::minutes(5);
    params.not_after = (now + Duration::days(INTERMEDIATE_DAYS)).min(root_ends);
    Ok(params.signed_by(key, root)?.pem())
}

/// A certificate's own key identifier, which a CRL must name its issuer by.
/// Each CA computes it its own way.
fn key_id(der: &[u8]) -> Result<KeyIdMethod> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| anyhow!("certificate: {e}"))?;
    let id = cert
        .extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0.to_vec()),
            _ => None,
        });
    Ok(id.map_or(KeyIdMethod::Sha256, KeyIdMethod::PreSpecified))
}

/// Random, positive, and without a leading zero digit in the hex form.
fn new_serial() -> [u8; 16] {
    let mut serial: [u8; 16] = rand::random();
    serial[0] = serial[0] & 0x7f | 0x10;
    serial
}

/// Writes a private key that only its owner can read.
fn write_private(path: &Path, pem: &str) -> Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("write {}", path.display()))?;
    file.write_all(pem.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// How far back a CRL is dated. Wallets and services refuse one from the
/// future, so without this a device whose clock is a little slow could not
/// sign off. It is the allowance the protocols make for clocks.
const CRL_CLOCK_ALLOWANCE: Duration = Duration::seconds(60);

/// RFC 5280 reason names accepted in `revoke`.
pub const REASONS: [&str; 6] = [
    "unspecified",
    "keyCompromise",
    "affiliationChanged",
    "superseded",
    "cessationOfOperation",
    "privilegeWithdrawn",
];

fn reason_code(name: &str) -> Option<RevocationReason> {
    Some(match name {
        "keyCompromise" => RevocationReason::KeyCompromise,
        "affiliationChanged" => RevocationReason::AffiliationChanged,
        "superseded" => RevocationReason::Superseded,
        "cessationOfOperation" => RevocationReason::CessationOfOperation,
        "privilegeWithdrawn" => RevocationReason::PrivilegeWithdrawn,
        _ => RevocationReason::Unspecified,
    })
}

/// `certificatePolicies` (2.5.29.32) without qualifiers:
/// `SEQUENCE OF SEQUENCE { OBJECT IDENTIFIER }`.
fn certificate_policies(oids: &[String]) -> Result<CustomExtension> {
    let mut info = vec![];
    for oid in oids {
        info.extend(der_tlv(0x30, &der_oid(oid)?));
    }
    Ok(CustomExtension::from_oid_content(
        &[2, 5, 29, 32],
        der_tlv(0x30, &info),
    ))
}

/// The OIDs of the subject attributes an offer can lead to.
fn attribute_oid(kind: &str) -> Result<[u64; 4]> {
    Ok(match kind {
        "commonName" => [2, 5, 4, 3],
        "surname" => [2, 5, 4, 4],
        "givenName" => [2, 5, 4, 42],
        "pseudonym" => [2, 5, 4, 65],
        "organizationName" => [2, 5, 4, 10],
        "organizationIdentifier" => [2, 5, 4, 97],
        _ => bail!("the subject can't have a {kind}"),
    })
}

/// `subjectAltName` (2.5.29.17) with one directoryName that repeats the
/// subject, as rcgen encodes that.
fn subject_as_alt_name(attributes: &[Attribute]) -> Result<CustomExtension> {
    let mut sets = vec![];
    for a in attributes {
        let oid = attribute_oid(&a.kind)?.map(|arc| arc.to_string());
        let mut attribute = der_oid(&oid.join("."))?;
        attribute.extend(der_tlv(0x0c, a.value.as_bytes()));
        sets.extend(der_tlv(0x31, &der_tlv(0x30, &attribute)));
    }
    let subject = der_tlv(0x30, &sets);
    Ok(CustomExtension::from_oid_content(
        &[2, 5, 29, 17],
        der_tlv(0x30, &der_tlv(0xa4, &subject)),
    ))
}

fn der_oid(oid: &str) -> Result<Vec<u8>> {
    let arcs: Vec<u128> = oid
        .split('.')
        .map(|a| a.parse::<u128>().map_err(|_| anyhow!("bad OID {oid}")))
        .collect::<Result<_>>()?;
    if arcs.len() < 2 {
        return Err(anyhow!("bad OID {oid}"));
    }
    let mut body = base128(arcs[0] * 40 + arcs[1]);
    for arc in &arcs[2..] {
        body.extend(base128(*arc));
    }
    Ok(der_tlv(0x06, &body))
}

fn base128(mut n: u128) -> Vec<u8> {
    let mut out = vec![(n & 0x7f) as u8];
    n >>= 7;
    while n > 0 {
        out.push((n & 0x7f) as u8 | 0x80);
        n >>= 7;
    }
    out.reverse();
    out
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(value);
    out
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(anyhow!("bad serial {s}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| anyhow!("bad serial {s}")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::didcomm::signing::WalletKey as _;
    use ed25519_dalek::SigningKey;

    fn load(dir: &Path) -> Result<Ca> {
        Ca::load_or_create(
            dir,
            None,
            "http://localhost/crl".into(),
            "http://localhost/root.crl".into(),
        )
    }

    #[test]
    fn issues_a_participant_leaf_with_its_policy_and_revokes_it() {
        let dir = tempfile::tempdir().unwrap();
        let ca = load(dir.path()).unwrap();
        let key = SigningKey::generate(&mut rand_core::OsRng).public();
        let issued = ca
            .issue(
                &key,
                Subject::Email("b@example.com"),
                policy::EMAIL_CODE,
                None,
            )
            .unwrap();
        let ders = x509::pem_chain(&issued.chain_pem).unwrap();
        assert_eq!(
            x509::verify_chain(&ders, time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
            ca.root_fingerprint()
        );
        assert_eq!(ders.len(), 3, "leaf, intermediate, root");
        let (_, cert) = X509Certificate::from_der(&ders[0]).unwrap();
        assert_eq!(cert.subject().to_string(), "CN=b@example.com");
        let (_, middle) = X509Certificate::from_der(&ders[1]).unwrap();
        assert_eq!(
            middle.subject().to_string(),
            "C=US, O=NotSSL Example, CN=NotSSL Example CAWG Issuing CA"
        );
        let limits = middle.basic_constraints().unwrap().unwrap().value;
        assert_eq!((limits.ca, limits.path_len_constraint), (true, Some(0)));
        let leaf = x509::leaf_info(&ders[0]).unwrap();
        assert_eq!(leaf.serial, issued.serial);
        assert_eq!(leaf.key, key);
        assert_eq!(leaf.emails, vec!["b@example.com"]);
        assert_eq!(leaf.policies, [policy::EMAIL_CODE, policy::TEST_LOA1]);
        assert!(leaf.ekus.contains(&x509::EKU_DOCUMENT_SIGNING.to_string()));
        assert!(leaf.digital_signature && !leaf.is_ca);

        let crl = ca
            .crl(
                1,
                &[(
                    issued.serial.clone(),
                    issued.not_before,
                    "keyCompromise".into(),
                )],
            )
            .unwrap();
        let (_, parsed) =
            x509_parser::revocation_list::CertificateRevocationList::from_der(&crl).unwrap();
        assert_eq!(
            x509::hex(
                parsed
                    .iter_revoked_certificates()
                    .next()
                    .unwrap()
                    .raw_serial()
            ),
            issued.serial
        );
        // Usable on a device whose clock is almost a minute slow, and for no
        // more than the day that wallets accept.
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let this_update = parsed.last_update().timestamp();
        assert!((59..=70).contains(&(now - this_update)));
        assert_eq!(
            parsed.next_update().unwrap().timestamp() - this_update,
            86_400
        );

        // The leaves' CRL is the intermediate's, the root has its own.
        assert_eq!(parsed.issuer(), middle.subject());
        parsed.verify_signature(middle.public_key()).unwrap();
        let der = ca.root_crl().unwrap();
        let (_, parsed) =
            x509_parser::revocation_list::CertificateRevocationList::from_der(&der).unwrap();
        let (_, root) = X509Certificate::from_der(&ders[2]).unwrap();
        assert_eq!(parsed.issuer(), root.subject());
        parsed.verify_signature(root.public_key()).unwrap();
        assert_eq!(parsed.iter_revoked_certificates().count(), 0);

        // A second start reuses the same root and intermediate.
        let again = load(dir.path()).unwrap();
        assert_eq!(again.root_fingerprint(), ca.root_fingerprint());
        assert_eq!(again.intermediate_pem, ca.intermediate_pem);
    }

    #[test]
    fn an_intermediate_of_another_root_or_key_is_refused() {
        let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        load(one.path()).unwrap();
        load(two.path()).unwrap();
        let copy = |name: &str| {
            std::fs::copy(two.path().join(name), one.path().join(name)).unwrap();
        };
        copy("intermediate.key");
        let why = format!("{:#}", load(one.path()).err().unwrap());
        assert!(why.contains("isn't the intermediate's key"), "{why}");
        copy("intermediate.pem");
        let why = format!("{:#}", load(one.path()).err().unwrap());
        assert!(why.contains("doesn't lead to this root"), "{why}");
    }

    #[test]
    fn crls_name_their_issuer_by_its_own_key_id() {
        // A root made elsewhere, with a key identifier of its own
        let dir = tempfile::tempdir().unwrap();
        let key = KeyPair::generate().unwrap();
        let mut root = CertificateParams::default();
        root.distinguished_name
            .push(DnType::CommonName, "Elsewhere");
        root.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        root.key_identifier_method = KeyIdMethod::PreSpecified(vec![7; 20]);
        let root = root.self_signed(&key).unwrap();
        std::fs::write(dir.path().join("root.pem"), root.pem()).unwrap();
        std::fs::write(dir.path().join("root.key"), key.serialize_pem()).unwrap();
        let ca = load(dir.path()).unwrap();
        let named = |crl: &[u8]| {
            let (_, crl) =
                x509_parser::revocation_list::CertificateRevocationList::from_der(crl).unwrap();
            let id = crl
                .extensions()
                .iter()
                .find_map(|e| match e.parsed_extension() {
                    ParsedExtension::AuthorityKeyIdentifier(a) => a.key_identifier.clone(),
                    _ => None,
                });
            id.unwrap().0.to_vec()
        };
        assert_eq!(named(&ca.root_crl().unwrap()), [7; 20]);
        let der = &x509::pem_chain(&ca.intermediate_pem).unwrap()[0];
        let KeyIdMethod::PreSpecified(own) = key_id(der).unwrap() else {
            panic!("the intermediate has no key identifier")
        };
        assert_eq!(named(&ca.crl(1, &[]).unwrap()), own);
    }

    #[test]
    fn a_leaf_ends_no_later_than_the_intermediate() {
        let dir = tempfile::tempdir().unwrap();
        let mut ca = load(dir.path()).unwrap();
        ca.intermediate_not_after = OffsetDateTime::now_utc().unix_timestamp() + 86_400;
        let key = SigningKey::generate(&mut rand_core::OsRng).public();
        let issued = ca
            .issue(
                &key,
                Subject::Email("b@example.com"),
                policy::EMAIL_CODE,
                None,
            )
            .unwrap();
        assert_eq!(issued.not_after, ca.intermediate_not_after);
    }

    #[test]
    fn a_leaf_cannot_issue_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let ca = load(dir.path()).unwrap();
        let chain = |is_ca: IsCa| {
            let middle_key = KeyPair::generate().unwrap();
            let mut middle = CertificateParams::default();
            middle.distinguished_name.push(DnType::CommonName, "middle");
            middle.is_ca = is_ca;
            middle.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let pem = middle.signed_by(&middle_key, &ca.intermediate).unwrap();
            let issuer = Issuer::new(middle, middle_key);
            let leaf = CertificateParams::default()
                .signed_by(&KeyPair::generate().unwrap(), &issuer)
                .unwrap();
            let pem = format!(
                "{}{}{}{}",
                leaf.pem(),
                pem.pem(),
                ca.intermediate_pem,
                ca.root_pem
            );
            let now = OffsetDateTime::now_utc().unix_timestamp();
            let why = x509::verify_chain(&x509::pem_chain(&pem).unwrap(), now);
            format!("{:#}", why.unwrap_err())
        };
        assert!(chain(IsCa::ExplicitNoCa).contains("is not a CA"));
        let too_long = chain(IsCa::Ca(rcgen::BasicConstraints::Constrained(0)));
        assert!(too_long.contains("too many"), "{too_long}");
    }

    #[test]
    fn oid_encoding() {
        assert_eq!(
            der_oid("1.3.6.1.5.5.7.3.36").unwrap(),
            vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24]
        );
    }
}
