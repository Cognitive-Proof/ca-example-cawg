//! Offers: a CA's published description of one kind of certificate (CAWG
//! Certificate Enrollment Manifest 1.0), and the checks of a preview and a
//! certificate against it.
//!
//! The CA and the wallet both read a manifest with this. It covers the part
//! this example needs: an individual's certificate, on one government photo
//! ID that the CA checks on its web page, with the name on the ID or a
//! professional name; and a sponsor's certificate, with a professional name and
//! an organization, after a check of the CA's own. Anything else is refused,
//! never ignored.

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, ensure, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, Date, Month, OffsetDateTime};
use unicode_normalization::UnicodeNormalization as _;

use crate::{
    didcomm::{proof::jcs, web},
    x509::{self, LeafInfo},
};

pub const MANIFEST: &str = "https://cawg.io/protocols/cawg-cert-enroll/manifest/1.0";
/// The query format of a government photo ID.
pub const PHOTO_ID: &str = "photo-id";
/// The largest manifest a wallet reads.
const MANIFEST_SIZE: usize = 256 * 1024;
const INDIVIDUAL: &str = "individual";
const SPONSOR: &str = "sponsor";
const COMMON_NAME: &str = "commonName";
const GIVEN_NAME: &str = "givenName";
const SURNAME: &str = "surname";
const PSEUDONYM: &str = "pseudonym";
const ORGANIZATION_NAME: &str = "organizationName";
const ORGANIZATION_IDENTIFIER: &str = "organizationIdentifier";
const DAY: i64 = 24 * 60 * 60;
/// How far the clocks of the CA and the wallet may differ.
const CLOCK_SKEW: i64 = 60;

/// Names one version of an offer, in messages and records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferRef {
    pub id: String,
    pub version: String,
    /// `b64url(SHA-256(JCS(manifest)))`.
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct Offer {
    pub reference: OfferRef,
    pub manifest: Manifest,
    /// The query id of the photo ID, which the challenge's `page` names. None
    /// when the CA makes a check of its own.
    pub document: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    manifest: String,
    pub id: String,
    pub version: String,
    pub ca: String,
    #[serde(default)]
    pub test: bool,
    pub valid_from: String,
    pub valid_until: String,
    pub title: String,
    pub summary: String,
    pub practice_statement: String,
    pub certificate: Terms,
    proofing: String,
    pub page: Option<String>,
    #[serde(default)]
    pub presence: Vec<String>,
    query: Option<Query>,
    evidence: Option<BTreeMap<String, Evidence>>,
    same_person: Option<String>,
    /// How the CA checks a professional name, if the certificate shows one
    /// instead of the name on the ID.
    pub professional_name: Option<ProfessionalNames>,
    fields: Vec<Field>,
    pub agreement: Agreement,
    pub records: Records,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    #[serde(rename = "type")]
    pub kind: String,
    pub eku: Vec<String>,
    pub policies: Vec<String>,
    pub max_days: i64,
    email: Choice,
    did: Choice,
}

/// Whether the applicant may ask for it. This wallet never does.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Choice {
    Never,
    Optional,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    credentials: Vec<Credential>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    id: String,
    format: String,
    meta: Meta,
    claims: Vec<Claim>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    document_types: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    path: Vec<String>,
    intent_to_retain: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    kind: String,
    issuers: Vec<EvidenceIssuer>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceIssuer {
    jurisdiction: String,
    basis: String,
    source: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    #[serde(rename = "type")]
    kind: String,
    sources: Vec<Source>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    credential: Option<String>,
    path: Option<Vec<String>>,
    paths: Option<Vec<Vec<String>>>,
    professional_name: Option<bool>,
    /// What the CA verified itself.
    record: Option<bool>,
}

/// The checks of a professional name. An organization's records
/// (`enterprise-ra`) are only for a sponsor's certificate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfessionalNames {
    pub methods: Vec<String>,
    pub source: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agreement {
    pub version: String,
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Records {
    pub summary: String,
    pub url: String,
}

impl Offer {
    /// Reads a manifest and checks that it is one this example understands.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MANIFEST_SIZE, "the offer is too large");
        // The typed read refuses unknown and duplicate names.
        let manifest: Manifest =
            serde_json::from_slice(bytes).context("this offer isn't supported")?;
        let value: Value = serde_json::from_slice(bytes)?;
        let document = manifest.check().context("this offer isn't supported")?;
        Ok(Self {
            reference: OfferRef {
                id: manifest.id.clone(),
                version: manifest.version.clone(),
                sha256: digest(&jcs(&value)?),
            },
            manifest,
            document,
        })
    }

    /// Fetches an offer from its own address.
    pub async fn fetch(url: &str) -> Result<Self> {
        let mut response = web::client()
            .get(url)
            .send()
            .await
            .with_context(|| format!("fetch {url}"))?;
        ensure!(
            response.status().is_success(),
            "{url} answered {}",
            response.status()
        );
        let mut bytes = vec![];
        while let Some(chunk) = response.chunk().await? {
            bytes.extend_from_slice(&chunk);
            ensure!(bytes.len() <= MANIFEST_SIZE, "the offer is too large");
        }
        let offer = Self::parse(&bytes)?;
        ensure!(
            offer.manifest.id == url,
            "{url} is the offer {}",
            offer.manifest.id
        );
        Ok(offer)
    }

    /// Whether new requests are accepted at `now`.
    pub fn is_open(&self, now: i64) -> bool {
        let (from, until) = (&self.manifest.valid_from, &self.manifest.valid_until);
        matches!((instant(from), instant(until)), (Ok(from), Ok(until)) if from <= now && now < until)
    }

    /// The document types and the jurisdictions the CA accepts.
    pub fn accepts(&self, document_type: &str, jurisdiction: &str) -> bool {
        let mut evidence = self.manifest.evidence.iter().flat_map(BTreeMap::values);
        self.document_types().iter().any(|t| t == document_type)
            && evidence.any(|e| e.issuers.iter().any(|i| i.jurisdiction == jurisdiction))
    }

    /// Whether the certificate shows a professional name instead of the name
    /// on the ID.
    pub fn is_professional(&self) -> bool {
        self.manifest.professional_name.is_some()
    }

    /// Whether the certificate shows an organization that sponsors it.
    pub fn is_sponsor(&self) -> bool {
        self.manifest.certificate.kind == SPONSOR
    }

    /// None when the CA makes a check of its own.
    pub fn document_types(&self) -> &[String] {
        let query = self.manifest.query.as_ref();
        query.map_or(&[], |q| &q.credentials[0].meta.document_types)
    }
}

impl Manifest {
    /// The rules that hold between members. Returns the photo ID's query id,
    /// if there is one.
    fn check(&self) -> Result<Option<String>> {
        ensure!(self.manifest == MANIFEST, "another manifest format");
        let host = web::origin_of(&self.ca).ok_or_else(|| anyhow!("ca isn't a did:web"))?;
        let page = self.page.iter().map(|page| ("page", page));
        for (name, url) in page.chain([("id", &self.id)]) {
            ensure!(
                url.starts_with(&format!("{host}/")),
                "{name} isn't on the CA's host"
            );
        }
        ensure!(
            instant(&self.valid_from)? < instant(&self.valid_until)?,
            "the offer ends before it starts"
        );

        let terms = &self.certificate;
        ensure!(
            !terms.eku.is_empty() && !terms.eku.iter().any(|e| e == x509::EKU_EMAIL_PROTECTION),
            "its extended key usages"
        );
        ensure!(!terms.policies.is_empty(), "no policies");
        ensure!((1..=365).contains(&terms.max_days), "its lifetime");
        // Neither is ever asked for here
        let (Choice::Never | Choice::Optional, Choice::Never | Choice::Optional) =
            (terms.email, terms.did);

        if let Some(names) = &self.professional_name {
            // An organization's records would need its credential
            ensure!(
                !names.methods.is_empty()
                    && names
                        .methods
                        .iter()
                        .all(|m| m == "confirmation" || m == "account"),
                "how it checks the professional name"
            );
            ensure!(
                names.source.starts_with(&format!("{host}/")),
                "the rules for professional names aren't on the CA's host"
            );
        }
        match (self.proofing.as_str(), terms.kind.as_str()) {
            ("credentials", INDIVIDUAL) => self.check_individual().map(Some),
            ("ca-check", SPONSOR) => self.check_sponsor().map(|()| None),
            (proofing, kind) => bail!("{proofing} for a {kind} certificate"),
        }
    }

    /// The CA's own check of a person and of the organization that sponsors
    /// the certificate. There is nothing to ask a wallet for, so nothing may
    /// say what would be asked.
    fn check_sponsor(&self) -> Result<()> {
        ensure!(
            self.page.is_none()
                && self.presence.is_empty()
                && self.query.is_none()
                && self.evidence.is_none()
                && self.same_person.is_none(),
            "it asks for credentials, but the CA makes its own check"
        );
        ensure!(
            self.professional_name.is_some(),
            "it has no professional name"
        );
        let record = Source {
            record: Some(true),
            ..Source::default()
        };
        let expected = [
            COMMON_NAME,
            PSEUDONYM,
            ORGANIZATION_NAME,
            ORGANIZATION_IDENTIFIER,
        ];
        self.check_fields(expected.map(|kind| (kind, record.clone())).into())
    }

    fn check_fields(&self, expected: Vec<(&str, Source)>) -> Result<()> {
        ensure!(self.fields.len() == expected.len(), "its fields");
        for (field, (kind, source)) in self.fields.iter().zip(expected) {
            ensure!(
                field.kind == kind && field.sources == [source],
                "its field {}",
                field.kind
            );
        }
        Ok(())
    }

    /// A photo ID, checked on the CA's page.
    fn check_individual(&self) -> Result<String> {
        ensure!(self.page.is_some(), "it has no page");
        ensure!(
            self.same_person.as_deref() == Some("holder-key"),
            "same_person"
        );
        ensure!(
            self.presence.iter().any(|p| p == "agent")
                && self.presence.iter().all(|p| p == "agent" || p == "face"),
            "its presence check"
        );
        let credentials = self.query.as_ref().map_or(&[][..], |q| &q.credentials);
        let [document] = credentials else {
            bail!("it doesn't ask for one credential");
        };
        ensure!(document.format == PHOTO_ID, "a {}", document.format);
        const TYPES: [&str; 4] = [
            "passport",
            "driving-licence",
            "identity-card",
            "residence-permit",
        ];
        let types = &document.meta.document_types;
        ensure!(
            !types.is_empty() && types.iter().all(|t| TYPES.contains(&t.as_str())),
            "its document types"
        );
        // With whether they must be asked for
        const CLAIMS: [(&str, bool); 8] = [
            ("given_name", true),
            ("family_name", true),
            ("birth_date", false),
            ("issuing_authority", true),
            ("document_number", true),
            ("issue_date", true),
            ("expiry_date", true),
            ("portrait", true),
        ];
        let mut asked = vec![];
        for claim in &document.claims {
            let [name] = claim.path.as_slice() else {
                bail!("a claim's path");
            };
            ensure!(
                CLAIMS.iter().any(|(c, _)| c == name) && !asked.contains(&name.as_str()),
                "the claim {name}"
            );
            let retained = if name == "portrait" {
                Some(false)
            } else {
                None
            };
            ensure!(claim.intent_to_retain == retained, "keeping the {name}");
            asked.push(name);
        }
        for (name, needed) in CLAIMS {
            ensure!(
                !needed || asked.contains(&name),
                "it doesn't ask for {name}"
            );
        }

        let evidence = self.evidence.as_ref().filter(|all| all.len() == 1);
        let evidence = evidence.and_then(|all| all.get(&document.id));
        let evidence = evidence.ok_or_else(|| anyhow!("evidence isn't the query's"))?;
        ensure!(evidence.kind == "identity", "evidence of {}", evidence.kind);
        ensure!(
            !evidence.issuers.is_empty()
                && evidence
                    .issuers
                    .iter()
                    .all(|i| i.basis == "government" && !i.source.is_empty()),
            "its issuers"
        );

        let id = |path, paths| Source {
            credential: Some(document.id.clone()),
            path,
            paths,
            ..Source::default()
        };
        let (given, family) = (
            vec!["given_name".to_string()],
            vec!["family_name".to_string()],
        );
        let expected = if self.professional_name.is_some() {
            // The legal name is in none of them
            [COMMON_NAME, PSEUDONYM]
                .map(|kind| {
                    let source = Source {
                        professional_name: Some(true),
                        ..Source::default()
                    };
                    (kind, source)
                })
                .into()
        } else {
            vec![
                (
                    COMMON_NAME,
                    id(None, Some(vec![given.clone(), family.clone()])),
                ),
                (GIVEN_NAME, id(Some(given), None)),
                (SURNAME, id(Some(family), None)),
            ]
        };
        self.check_fields(expected)?;
        Ok(document.id.clone())
    }
}

/// The body of a `preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    pub nonce: String,
    pub offer: OfferRef,
    pub certificate: Planned,
    pub agreement: AgreementRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgreementRef {
    pub version: String,
    pub sha256: String,
}

/// Every value of a certificate that identifies the person, limits its use
/// or sets its lifetime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Planned {
    #[serde(rename = "type")]
    pub kind: String,
    pub subject: Vec<Attribute>,
    pub san: Vec<AltName>,
    pub eku: Vec<String>,
    pub policies: Vec<String>,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attribute {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AltName {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

impl Planned {
    /// The certificate `offer` leads to for the person called `names`.
    pub fn new(offer: &Offer, names: &Names, not_before: i64, not_after: i64) -> Self {
        let terms = &offer.manifest.certificate;
        Self {
            kind: terms.kind.clone(),
            subject: names.subject(),
            // Without an email or a DID, it repeats the subject
            san: vec![AltName {
                kind: "directoryName".into(),
                value: None,
            }],
            eku: terms.eku.clone(),
            policies: terms.policies.clone(),
            not_before: crate::enroll::rfc3339(not_before),
            not_after: crate::enroll::rfc3339(not_after),
        }
    }

    /// The organization that sponsors the certificate.
    pub fn organization(&self) -> Option<&str> {
        Some(self.value(ORGANIZATION_NAME)).filter(|name| !name.is_empty())
    }

    /// The person's full name, or their professional name.
    pub fn name(&self) -> &str {
        self.value(COMMON_NAME)
    }

    fn value(&self, kind: &str) -> &str {
        let attribute = self.subject.iter().find(|a| a.kind == kind);
        attribute.map_or("", |a| &a.value)
    }

    /// The validity, as unix times.
    pub fn validity(&self) -> Result<(i64, i64)> {
        Ok((instant(&self.not_before)?, instant(&self.not_after)?))
    }

    /// Checks that `leaf` is this certificate, with nothing missing or
    /// added.
    pub fn check_leaf(&self, leaf: &LeafInfo) -> Result<()> {
        let subject = self.subject.iter();
        let subject = subject.map(|a| (a.kind.clone(), a.value.clone()));
        ensure!(
            leaf.subject == subject.collect::<Vec<_>>(),
            "its subject is {:?}",
            leaf.subject
        );
        ensure!(
            leaf.directory_names == [leaf.subject_der.clone()]
                && leaf.emails.is_empty()
                && leaf.uris.is_empty()
                && leaf.other_names == 0,
            "its alternative names aren't just the subject"
        );
        ensure!(
            same(&leaf.ekus, &self.eku),
            "its extended key usages are {:?}",
            leaf.ekus
        );
        ensure!(
            same(&leaf.policies, &self.policies),
            "its policies are {:?}",
            leaf.policies
        );
        let (from, until) = self.validity()?;
        ensure!(
            (leaf.not_before, leaf.not_after) == (from, until),
            "it is valid at other times"
        );
        const ALLOWED: [&str; 9] = [
            "2.5.29.14",
            "2.5.29.15",
            "2.5.29.17",
            "2.5.29.19",
            "2.5.29.31",
            "2.5.29.32",
            "2.5.29.35",
            "2.5.29.37",
            "1.3.6.1.5.5.7.1.1",
        ];
        for oid in &leaf.extensions {
            ensure!(ALLOWED.contains(&oid.as_str()), "it has an extension {oid}");
        }
        Ok(())
    }
}

/// The wallet's check of a preview's body and the agreement attached to it.
/// The name comes from a document that only the CA saw, or from its check of
/// a professional name or an organization, so the person has to check that.
pub fn check_preview(offer: &Offer, body: &Value, agreement: &[u8], now: i64) -> Result<Preview> {
    let preview: Preview = serde_json::from_value(body.clone())?;
    ensure!(preview.offer == offer.reference, "it is for another offer");
    let agreed = &offer.manifest.agreement;
    ensure!(
        preview.agreement.version == agreed.version
            && preview.agreement.sha256 == agreed.sha256
            && digest(agreement) == agreed.sha256,
        "the agreement isn't the offer's"
    );
    let planned = &preview.certificate;
    let (from, until) = planned.validity()?;
    // The comparison below then also checks that the common name agrees
    let names = if offer.is_sponsor() {
        let organization = Organization::new(
            planned.value(ORGANIZATION_NAME),
            planned.value(ORGANIZATION_IDENTIFIER),
        )?;
        Names::member(planned.value(PSEUDONYM), &organization)?
    } else if offer.is_professional() {
        Names::professional(planned.value(PSEUDONYM))?
    } else {
        Names::new(planned.value(GIVEN_NAME), planned.value(SURNAME))?
    };
    let expected = Planned::new(offer, &names, from, until);
    ensure!(*planned == expected, "the certificate isn't the offer's");
    let longest = offer.manifest.certificate.max_days * DAY;
    ensure!(
        from <= now + CLOCK_SKEW
            && now < until
            && until - from <= longest
            && until <= now + longest + CLOCK_SKEW,
        "its dates aren't the offer's"
    );
    Ok(preview)
}

/// `b64url(SHA-256(JCS(body)))` of a preview's body, which the approval
/// signs.
pub fn preview_digest(body: &Value) -> Result<String> {
    Ok(digest(&jcs(body)?))
}

pub fn digest(bytes: &[u8]) -> String {
    B64URL.encode(Sha256::digest(bytes))
}

/// A person's name, as it is certified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Names {
    /// The given and family name in a document.
    Legal { given: String, family: String },
    /// The name that the public knows them by.
    Professional(String),
    /// That name, and the organization that they are a member of.
    Member {
        name: String,
        organization: Organization,
    },
}

/// An organization, as it is certified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub name: String,
    /// Its registered identifier.
    pub identifier: String,
}

impl Organization {
    pub fn new(name: &str, identifier: &str) -> Result<Self> {
        let organization = Self {
            name: normal(name)?,
            identifier: normal(identifier)?,
        };
        ensure!(
            organization.name.chars().count() <= 64 && organization.identifier.len() <= 128,
            "the organization's name or identifier is too long"
        );
        Ok(organization)
    }
}

impl Names {
    pub fn new(given: &str, family: &str) -> Result<Self> {
        Self::legal(given, family)?.checked()
    }

    /// A legal name that isn't certified, so it can have any length.
    pub fn legal(given: &str, family: &str) -> Result<Self> {
        Ok(Self::Legal {
            given: normal(given)?,
            family: normal(family)?,
        })
    }

    pub fn professional(name: &str) -> Result<Self> {
        Self::Professional(normal(name)?).checked()
    }

    pub fn member(name: &str, organization: &Organization) -> Result<Self> {
        Self::Member {
            name: normal(name)?,
            organization: Organization::new(&organization.name, &organization.identifier)?,
        }
        .checked()
    }

    /// The limit of commonName, which is below that of the other
    /// attributes. A longer name is never cut short.
    fn checked(self) -> Result<Self> {
        ensure!(self.full().chars().count() <= 64, "the name is too long");
        Ok(self)
    }

    /// The common name.
    pub fn full(&self) -> String {
        match self {
            Self::Legal { given, family } => format!("{given} {family}"),
            Self::Professional(name) | Self::Member { name, .. } => name.clone(),
        }
    }

    /// The certificate's subject.
    fn subject(&self) -> Vec<Attribute> {
        let mut subject = vec![(COMMON_NAME, self.full())];
        match self {
            Self::Legal { given, family } => {
                subject.push((GIVEN_NAME, given.clone()));
                subject.push((SURNAME, family.clone()));
            }
            // Says that it isn't a legal name
            Self::Professional(name) => subject.push((PSEUDONYM, name.clone())),
            Self::Member { name, organization } => {
                subject.push((PSEUDONYM, name.clone()));
                subject.push((ORGANIZATION_NAME, organization.name.clone()));
                subject.push((ORGANIZATION_IDENTIFIER, organization.identifier.clone()));
            }
        }
        let attribute = |(kind, value): (&str, String)| Attribute {
            kind: kind.into(),
            value,
        };
        subject.into_iter().map(attribute).collect()
    }
}

/// Unicode NFC, with each run of white space as one space. Refuses what
/// can't be seen or changes how the rest is read.
fn normal(text: &str) -> Result<String> {
    let text: String = text.nfc().collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    ensure!(!text.is_empty(), "a name is empty");
    ensure!(
        !text.chars().any(|c| c.is_control() || invisible(c)),
        "a name has characters that can't be seen"
    );
    Ok(text)
}

fn invisible(c: char) -> bool {
    matches!(c as u32,
        0xAD | 0x34F | 0x61C | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180B..=0x180F
        | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F
        | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A
        | 0xE0000..=0xE0FFF)
}

/// The same values, in any order.
fn same(a: &[String], b: &[String]) -> bool {
    let sorted = |list: &[String]| {
        let mut list = list.to_vec();
        list.sort();
        list
    };
    sorted(a) == sorted(b)
}

/// `YYYY-MM-DDTHH:MM:SSZ`, as a unix time.
fn instant(text: &str) -> Result<i64> {
    let time = OffsetDateTime::parse(text, &Rfc3339).with_context(|| format!("time {text}"))?;
    let unix = time.unix_timestamp();
    ensure!(crate::enroll::rfc3339(unix) == text, "time {text}");
    Ok(unix)
}

/// The start of a `YYYY-MM-DD` in UTC, as a unix time.
pub fn day(text: &str) -> Result<i64> {
    let bad = || anyhow!("date {text}");
    let parts: Vec<&str> = text.split('-').collect();
    let [y, m, d] = parts.as_slice() else {
        return Err(bad());
    };
    ensure!((y.len(), m.len(), d.len()) == (4, 2, 2), "date {text}");
    let month = Month::try_from(m.parse::<u8>().map_err(|_| bad())?).map_err(|_| bad())?;
    let (y, d) = (y.parse().map_err(|_| bad())?, d.parse().map_err(|_| bad())?);
    let date = Date::from_calendar_date(y, month, d).map_err(|_| bad())?;
    Ok(date.midnight().assume_utc().unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::person;
    use serde_json::json;

    const NOW: i64 = 1_800_000_000;

    fn manifest() -> Value {
        person::manifest("https://ca.example", "did:web:ca.example")
    }

    fn parse(value: &Value) -> Result<Offer> {
        Offer::parse(&serde_json::to_vec(value).unwrap())
    }

    fn preview(offer: &Offer) -> Value {
        preview_for(offer, &Names::new("Zoë", "Specimen").unwrap())
    }

    fn preview_for(offer: &Offer, names: &Names) -> Value {
        let preview = Preview {
            nonce: "n".into(),
            offer: offer.reference.clone(),
            certificate: Planned::new(offer, names, NOW - 300, NOW + 100 * DAY),
            agreement: AgreementRef {
                version: offer.manifest.agreement.version.clone(),
                sha256: offer.manifest.agreement.sha256.clone(),
            },
        };
        serde_json::to_value(preview).unwrap()
    }

    #[test]
    fn an_offer_that_breaks_a_rule_is_refused() {
        assert!(parse(&manifest()).is_ok());
        type Change = fn(&mut Value);
        let changes: [Change; 20] = [
            |m| m["id"] = json!("https://other.example/offers/person"),
            |m| m["page"] = json!("https://ca.example.evil.example/person"),
            |m| m["ca"] = json!("did:key:z6Mk"),
            |m| m["valid_until"] = m["valid_from"].clone(),
            |m| m["certificate"]["type"] = json!("sponsor"),
            |m| m["certificate"]["eku"] = json!([x509::EKU_EMAIL_PROTECTION]),
            |m| m["certificate"]["max_days"] = json!(366),
            |m| m["certificate"]["email"] = json!("required"),
            |m| m["presence"] = json!(["face"]),
            |m| m["proofing"] = json!("ca-check"),
            |m| m["query"]["credentials"][0]["format"] = json!("mso_mdoc"),
            |m| m["query"]["credentials"][0]["meta"]["document_types"] = json!(["press-card"]),
            |m| m["query"]["credentials"][0]["claims"][0]["path"] = json!(["address"]),
            |m| m["query"]["credentials"][0]["claims"][6]["intent_to_retain"] = json!(true),
            |m| m["evidence"]["photo-id"]["kind"] = json!("supplementary"),
            |m| m["fields"][0]["type"] = json!("title"),
            |m| m["fields"][2]["sources"][0]["path"] = json!(["given_name"]),
            |m| {
                m["fields"].as_array_mut().unwrap().pop();
            },
            |m| m["derived"] = json!([]),
            |m| m["query"]["credential_sets"] = json!([]),
        ];
        for (n, change) in changes.iter().enumerate() {
            let mut changed = manifest();
            change(&mut changed);
            assert_ne!(changed, manifest(), "change {n} does nothing");
            assert!(parse(&changed).is_err(), "change {n}");
        }
        let twice =
            serde_json::to_string(&manifest())
                .unwrap()
                .replacen('{', r#"{"version":"0","#, 1);
        assert!(Offer::parse(twice.as_bytes()).is_err());
    }

    #[test]
    fn a_preview_that_differs_from_the_offer_is_refused() {
        let offer = parse(&manifest()).unwrap();
        let check = |body: &Value| check_preview(&offer, body, person::AGREEMENT, NOW);
        assert_eq!(
            check(&preview(&offer)).unwrap().certificate.name(),
            "Zoë Specimen"
        );
        let more = json!({ "type": "title", "value": "Editor" });
        let email = json!({ "type": "rfc822Name", "value": "a@b.example" });
        type Change<'a> = Box<dyn Fn(&mut Value) + 'a>;
        let changes: Vec<Change> = vec![
            Box::new(|p| p["offer"]["sha256"] = json!("other")),
            Box::new(|p| p["offer"]["version"] = json!("2")),
            Box::new(|p| p["agreement"]["version"] = json!("2")),
            Box::new(|p| p["agreement"]["sha256"] = json!("other")),
            Box::new(|p| p["certificate"]["type"] = json!("sponsor")),
            Box::new(|p| p["certificate"]["subject"] = json!([])),
            Box::new(|p| p["certificate"]["subject"][0]["value"] = json!("Zoë Other")),
            Box::new(|p| p["certificate"]["subject"][1]["value"] = json!("Ann")),
            Box::new(|p| p["certificate"]["subject"][2]["value"] = json!("")),
            Box::new(|p| {
                p["certificate"]["subject"]
                    .as_array_mut()
                    .unwrap()
                    .swap(1, 2)
            }),
            Box::new(|p| {
                p["certificate"]["subject"].as_array_mut().unwrap().pop();
            }),
            Box::new(|p| {
                let subject = p["certificate"]["subject"].as_array_mut().unwrap();
                subject.push(more.clone());
            }),
            Box::new(|p| p["certificate"]["subject"][0]["value"] = json!("Zoe\u{308} Specimen")),
            Box::new(|p| {
                // Consistent, but not normalized
                p["certificate"]["subject"][0]["value"] = json!("Zoe\u{308} Specimen");
                p["certificate"]["subject"][1]["value"] = json!("Zoe\u{308}");
            }),
            Box::new(|p| p["certificate"]["subject"][0]["value"] = json!("Zoë\u{202e} Specimen")),
            Box::new(|p| p["certificate"]["san"] = json!([email.clone()])),
            Box::new(|p| p["certificate"]["eku"] = json!([])),
            Box::new(|p| p["certificate"]["policies"] = json!(["1.2.3"])),
            Box::new(|p| p["certificate"]["not_before"] = json!("2027-06-01T00:00:00Z")),
            Box::new(|p| p["certificate"]["not_after"] = json!("2028-06-01T00:00:00Z")),
            Box::new(|p| p["certificate"]["not_after"] = json!("2027-01-15T08:00:00Z")),
            Box::new(|p| p["extra"] = json!(1)),
        ];
        for (n, change) in changes.iter().enumerate() {
            let mut body = preview(&offer);
            change(&mut body);
            assert_ne!(body, preview(&offer), "change {n} does nothing");
            assert!(check(&body).is_err(), "change {n}");
        }
        assert!(check_preview(&offer, &preview(&offer), b"other terms", NOW).is_err());
    }

    #[test]
    fn an_offer_for_a_professional_name_shows_no_other() {
        let manifest = person::professional_manifest("https://ca.example", "did:web:ca.example");
        assert!(parse(&manifest).unwrap().is_professional());
        let legal = json!([{ "credential": PHOTO_ID, "path": ["family_name"] }]);
        type Change<'a> = Box<dyn Fn(&mut Value) + 'a>;
        let changes: Vec<Change> = vec![
            Box::new(|m| {
                m.as_object_mut().unwrap().remove("professional_name");
            }),
            Box::new(|m| m["professional_name"]["methods"] = json!([])),
            Box::new(|m| m["professional_name"]["methods"] = json!(["self-declared"])),
            Box::new(|m| m["professional_name"]["methods"] = json!(["enterprise-ra"])),
            Box::new(|m| m["professional_name"]["source"] = json!("https://other.example/")),
            Box::new(|m| m["professional_name"]["claims"] = json!([])),
            Box::new(|m| m["fields"][0]["sources"] = legal.clone()),
            Box::new(|m| m["fields"][1]["sources"] = legal.clone()),
            Box::new(|m| m["fields"][1]["type"] = json!("surname")),
            Box::new(|m| {
                let surname = json!({ "type": "surname", "sources": legal });
                m["fields"].as_array_mut().unwrap().push(surname);
            }),
            Box::new(|m| m["fields"][1]["sources"][0]["professional_name"] = json!(false)),
        ];
        for (n, change) in changes.iter().enumerate() {
            let mut changed = manifest.clone();
            change(&mut changed);
            assert_ne!(changed, manifest, "change {n} does nothing");
            assert!(parse(&changed).is_err(), "change {n}");
        }
        // Nor does the offer for the name on the ID become one for another
        let mut other = self::manifest();
        other["professional_name"] = manifest["professional_name"].clone();
        assert!(parse(&other).is_err());
    }

    #[test]
    fn a_preview_with_another_name_than_the_professional_one_is_refused() {
        let manifest = person::professional_manifest("https://ca.example", "did:web:ca.example");
        let offer = parse(&manifest).unwrap();
        let terms = person::agreement(&offer);
        let check = |body: &Value| check_preview(&offer, body, terms, NOW);
        let right = preview_for(&offer, &Names::professional("Stella  Sample").unwrap());
        assert_eq!(check(&right).unwrap().certificate.name(), "Stella Sample");
        for (n, value) in [(0, "Zoë Specimen"), (1, "Zoë Specimen"), (1, "")] {
            let mut body = right.clone();
            body["certificate"]["subject"][n]["value"] = json!(value);
            assert!(check(&body).is_err(), "{n} {value}");
        }
        let mut body = right.clone();
        let surname = json!({ "type": "surname", "value": "Specimen" });
        let subject = body["certificate"]["subject"].as_array_mut().unwrap();
        subject.push(surname);
        assert!(check(&body).is_err());
        // The legal name in full, under this offer
        assert!(check(&preview(&offer)).is_err());
        assert!(check_preview(&offer, &right, person::AGREEMENT, NOW).is_err());
    }

    #[test]
    fn a_sponsors_offer_asks_for_nothing_and_shows_only_its_fields() {
        let manifest = person::autra_manifest("https://ca.example", "did:web:ca.example");
        let offer = parse(&manifest).unwrap();
        assert!(offer.is_sponsor() && offer.document.is_none());
        let individual = self::manifest();
        type Change<'a> = Box<dyn Fn(&mut Value) + 'a>;
        let mut changes: Vec<Change> = vec![
            Box::new(|m| m["proofing"] = json!("credentials")),
            Box::new(|m| m["certificate"]["type"] = json!("individual")),
            Box::new(|m| m["certificate"]["type"] = json!("organization")),
            Box::new(|m| {
                m.as_object_mut().unwrap().remove("professional_name");
            }),
            Box::new(|m| m["professional_name"]["methods"] = json!(["enterprise-ra"])),
            Box::new(|m| m["professional_name"]["source"] = json!("https://other.example/")),
            Box::new(|m| m["fields"][0]["type"] = json!("title")),
            Box::new(|m| m["fields"][0]["sources"] = json!([{ "professional_name": true }])),
            Box::new(|m| m["fields"][2]["sources"] = json!([{ "record": false }])),
            Box::new(|m| {
                m["fields"].as_array_mut().unwrap().pop();
            }),
            Box::new(|m| {
                let surname = json!({ "type": "surname", "sources": [{ "record": true }] });
                m["fields"].as_array_mut().unwrap().push(surname);
            }),
        ];
        for asked in ["page", "presence", "query", "evidence", "same_person"] {
            let value = individual[asked].clone();
            changes.push(Box::new(move |m| m[asked] = value.clone()));
        }
        for (n, change) in changes.iter().enumerate() {
            let mut changed = manifest.clone();
            change(&mut changed);
            assert_ne!(changed, manifest, "change {n} does nothing");
            assert!(parse(&changed).is_err(), "change {n}");
        }

        let check = |body: &Value| check_preview(&offer, body, person::AUTRA_AGREEMENT, NOW);
        let autra = Organization::new("AUTRA", "NTRXU-TEST-AUTRA").unwrap();
        let right = preview_for(&offer, &Names::member("Jane Sterling", &autra).unwrap());
        let planned = check(&right).unwrap().certificate;
        assert_eq!(planned.name(), "Jane Sterling");
        assert_eq!(planned.organization(), Some("AUTRA"));
        for (n, value) in [(0, "Jane Smith"), (1, "Jane Smith"), (2, ""), (3, "")] {
            let mut body = right.clone();
            body["certificate"]["subject"][n]["value"] = json!(value);
            assert!(check(&body).is_err(), "{n} {value}");
        }
        // Without the organization
        let alone = Names::professional("Jane Sterling").unwrap();
        assert!(check(&preview_for(&offer, &alone)).is_err());
    }

    #[test]
    fn names_are_normalized_and_never_cut() {
        let full = |given: &str, family: &str| Names::new(given, family).map(|n| n.full());
        assert_eq!(
            full(" Zoe\u{308}  Ann", "O\u{2019}Specimen ").unwrap(),
            "Zoë Ann O\u{2019}Specimen"
        );
        assert!(full("", "Specimen").is_err());
        assert!(full("A\u{200b}", "Specimen").is_err());
        assert!(full("A\u{0}", "Specimen").is_err());
        assert!(full(&"é".repeat(62), "B").is_ok());
        assert!(full(&"é".repeat(63), "B").is_err());
    }

    #[test]
    fn dates_are_strict() {
        assert_eq!(day("1970-01-02").unwrap(), DAY);
        for bad in ["1970-1-2", "1970-02-30", "1970-01-02T00:00:00Z", ""] {
            assert!(day(bad).is_err(), "{bad}");
        }
        assert!(instant("2027-01-01T00:00:00Z").is_ok());
        assert!(instant("2027-01-01T00:00:00+00:00").is_err());
        assert!(instant("2027-01-01T00:00:00.5Z").is_err());
    }
}
