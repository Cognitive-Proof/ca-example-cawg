//! The certificate authority: its root, leaf issuance for the two
//! profiles, and the CRL.

use std::path::Path;

use anyhow::{anyhow, Context as _, Result};
use rcgen::{
    CertificateParams, CertificateRevocationListParams, CrlDistributionPoint, CustomExtension,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair,
    KeyUsagePurpose, RevocationReason, RevokedCertParams, SanType, SerialNumber,
};
use time::{Duration, OffsetDateTime};

use crate::{
    didcomm::signing::{PublicKey, SubjectKey},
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

    pub fn for_method(method: super::Method) -> Option<&'static str> {
        match method {
            super::Method::Enrollment => Some(WEB_ENROLLMENT),
            super::Method::EmailCode => Some(EMAIL_CODE),
            super::Method::DidWeb => Some(DID_WEB),
            super::Method::Renewal => None,
        }
    }

    pub fn label(oid: &str) -> &'static str {
        match oid {
            WEB_ENROLLMENT => "Web enrollment",
            EMAIL_CODE => "Email code",
            DID_WEB => "did:web",
            _ => "Unknown",
        }
    }
}

pub const LEAF_DAYS: i64 = 365;

/// Who a leaf certificate is for.
pub enum Subject<'a> {
    Email(&'a str),
    /// A service, by origin (`https://host`).
    Service(&'a str),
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
    issuer: Issuer<'static, KeyPair>,
    /// Where the CRL is served, put in each leaf.
    crl_url: String,
}

impl Ca {
    /// Loads the root from `cert`/`key` PEM files, or creates one in `dir`
    /// (`root.pem`, `root.key`) on first start.
    pub fn load_or_create(
        dir: &Path,
        files: Option<(&Path, &Path)>,
        crl_url: String,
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
            std::fs::write(&cert_path, cert.pem())?;
            std::fs::write(&key_path, key.serialize_pem())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
            }
            tracing::info!("created a new example root in {}", dir.display());
        }
        let root_pem = std::fs::read_to_string(&cert_path)
            .with_context(|| format!("read {}", cert_path.display()))?;
        let key = KeyPair::from_pem(
            &std::fs::read_to_string(&key_path)
                .with_context(|| format!("read {}", key_path.display()))?,
        )?;
        let root_der = x509::pem_chain(&root_pem)?.remove(0);
        let issuer = Issuer::from_ca_cert_pem(&root_pem, key)?;
        Ok(Self {
            root_pem,
            root_der,
            issuer,
            crl_url,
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

    /// Issues a leaf for `key`, valid until `not_after` (at most
    /// [`LEAF_DAYS`]), under `policy_oid`.
    pub fn issue(
        &self,
        key: &PublicKey,
        subject: Subject,
        policy_oid: &str,
        not_after: Option<i64>,
    ) -> Result<Issued> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CountryName, "US");
        dn.push(DnType::OrganizationName, "NotSSL Example");
        match subject {
            Subject::Email(email) => {
                dn.push(DnType::CommonName, email);
                params.subject_alt_names = vec![SanType::Rfc822Name(email.to_string().try_into()?)];
                params.extended_key_usages = vec![
                    ExtendedKeyUsagePurpose::EmailProtection,
                    ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 5, 5, 7, 3, 36]),
                ];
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
        }
        params.distinguished_name = dn;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.use_authority_key_identifier_extension = true;
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec![self.crl_url.clone()],
        }];
        params.custom_extensions = vec![certificate_policies(policy_oid)?];

        let mut serial: [u8; 16] = rand::random();
        // Positive, and no leading zero digit in the hex form
        serial[0] = serial[0] & 0x7f | 0x10;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        let max = now + Duration::days(LEAF_DAYS);
        params.not_after = match not_after {
            Some(t) => OffsetDateTime::from_unix_timestamp(t)?.min(max),
            None => max,
        };
        let leaf = params.signed_by(&SubjectKey::from(key), &self.issuer)?;
        Ok(Issued {
            serial: x509::hex(&serial),
            chain_pem: format!("{}{}", leaf.pem(), self.root_pem),
            not_before: params.not_before.unix_timestamp(),
            not_after: params.not_after.unix_timestamp(),
        })
    }

    /// A CRL listing `revoked` (serial hex, unix time, RFC 5280 reason
    /// name), valid for a day from its date, which is a minute ago.
    pub fn crl(&self, number: u64, revoked: &[(String, i64, String)]) -> Result<Vec<u8>> {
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
            key_identifier_method: KeyIdMethod::Sha256,
        };
        Ok(params.signed_by(&self.issuer)?.der().to_vec())
    }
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

/// `certificatePolicies` (2.5.29.32) with one policy and no qualifiers:
/// `SEQUENCE { SEQUENCE { OBJECT IDENTIFIER } }`.
fn certificate_policies(oid: &str) -> Result<CustomExtension> {
    let oid_der = der_oid(oid)?;
    let info = der_tlv(0x30, &oid_der);
    Ok(CustomExtension::from_oid_content(
        &[2, 5, 29, 32],
        der_tlv(0x30, &info),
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

    #[test]
    fn issues_a_participant_leaf_with_its_policy_and_revokes_it() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(dir.path(), None, "http://localhost/crl".into()).unwrap();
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
        let leaf = x509::leaf_info(&ders[0]).unwrap();
        assert_eq!(leaf.serial, issued.serial);
        assert_eq!(leaf.key, key);
        assert_eq!(leaf.emails, vec!["b@example.com"]);
        assert_eq!(leaf.policies, vec![policy::EMAIL_CODE]);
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

        // A second start reuses the same root.
        let again = Ca::load_or_create(dir.path(), None, "http://localhost/crl".into()).unwrap();
        assert_eq!(again.root_fingerprint(), ca.root_fingerprint());
    }

    #[test]
    fn oid_encoding() {
        assert_eq!(
            der_oid("1.3.6.1.5.5.7.3.36").unwrap(),
            vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24]
        );
    }

    use x509_parser::prelude::FromDer;
}
