//! A verified person's certificate, with the name on their ID or a
//! professional name: the two offers, and the checks on their web pages
//! before a wallet connects.
//!
//! The checks are simulated. The page has a fixed set of made-up documents
//! to choose from and takes no name, image or number from anybody, so no
//! real person can be certified by mistake. A real CA replaces
//! [`Service::check_document`], [`Service::check_name`] and
//! [`Service::check_presence`].

use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    ca::policy,
    enroll::{rfc3339, Service},
    now_secs,
    offer::{self, Names, Offer, OfferRef, MANIFEST, PHOTO_ID},
    store::Enrollment,
    x509::EKU_DOCUMENT_SIGNING,
};

/// The subscriber agreements. Changing one needs a new version of both it
/// and its offer.
pub const AGREEMENT: &[u8] = include_bytes!("person-agreement.txt");
pub const PROFESSIONAL_AGREEMENT: &[u8] = include_bytes!("professional-name-agreement.txt");
pub const OFFER_PATH: &str = "/offers/verified-person";
pub const AGREEMENT_PATH: &str = "/offers/verified-person/agreement.txt";
pub const PROFESSIONAL_PATH: &str = "/offers/professional-name";
pub const PROFESSIONAL_AGREEMENT_PATH: &str = "/offers/professional-name/agreement.txt";
/// How long the checks count while no wallet has connected.
const CHECK_TTL: i64 = 30 * 60;
const DAY: i64 = 24 * 60 * 60;
/// Utopia: `XU` is in the range ISO 3166-1 leaves to its users, so it is no
/// country's.
const JURISDICTION: &str = "XU";

/// The checks of one person, in one browser session.
#[derive(Clone, Serialize, Deserialize)]
pub struct PersonCheck {
    /// SHA-256 of the token in the browser's cookie.
    pub session: String,
    pub offer: OfferRef,
    pub document: Option<Document>,
    /// The offer is for a professional name, not the one on the ID.
    #[serde(default)]
    pub professional: bool,
    #[serde(default)]
    pub name: Option<ProfessionalName>,
    pub presence: Option<Presence>,
    /// A wallet asked for the certificate. The checks count for that one
    /// request only.
    pub requested: bool,
    pub failed: bool,
}

/// What the CA records of a document. No image, ever.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Document {
    #[serde(rename = "type")]
    pub kind: String,
    pub jurisdiction: String,
    pub issuing_authority: String,
    pub document_number: String,
    pub given_name: String,
    pub family_name: String,
    pub issue_date: String,
    pub expiry_date: String,
    pub checked_at: i64,
    /// Who or what checked it.
    pub checked_by: String,
}

/// What the CA records of a professional name. Only the name becomes public.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfessionalName {
    pub name: String,
    /// Shows that the public knows somebody by this name.
    pub evidence: String,
    /// How the applicant was found to be that person: `confirmation` or
    /// `account`.
    pub method: String,
    pub checked_at: i64,
    pub checked_by: String,
}

/// What all the checks of one person found.
#[derive(Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub document: Document,
    /// Only for an offer of a professional name.
    #[serde(default)]
    pub name: Option<ProfessionalName>,
    pub presence: Presence,
}

/// The name to certify: never the one on the document when there is a
/// professional name.
pub fn names(document: &Document, name: Option<&ProfessionalName>) -> Result<Names> {
    match name {
        Some(name) => Names::professional(&name.name),
        None => Names::new(&document.given_name, &document.family_name),
    }
}

/// The comparison of the person with the document's photo.
#[derive(Clone, Serialize, Deserialize)]
pub struct Presence {
    pub method: String,
    pub at: i64,
    pub checked_by: String,
}

const SIMULATION: &str = "simulation";

impl PersonCheck {
    /// Ends the checks. Their result never carries over to another request.
    pub fn fail(&mut self) {
        self.failed = true;
        self.document = None;
        self.name = None;
        self.presence = None;
    }

    /// Whether everything before the presence check is done.
    pub fn presence_due(&self) -> bool {
        self.document.is_some() && self.professional == self.name.is_some()
    }

    fn passed(&self) -> bool {
        !self.failed && self.presence_due() && self.presence.is_some()
    }

    /// The outcome of checks that a wallet may still use.
    pub fn usable(&self, now: i64) -> Option<Evidence> {
        let presence = self.presence.clone()?;
        let current = !self.requested && now <= presence.at + CHECK_TTL;
        if !self.passed() || !current {
            return None;
        }
        Some(Evidence {
            document: self.document.clone()?,
            name: self.name.clone(),
            presence,
        })
    }
}

/// The manifest of the offer for the name on the person's ID.
pub fn manifest(origin: &str, did: &str) -> Value {
    let mut manifest = common(
        origin,
        did,
        OFFER_PATH,
        "/person",
        AGREEMENT_PATH,
        AGREEMENT,
    );
    let more = json!({
        "title": "Verified person (simulated test)",
        "summary": "Shows your name, as your ID has it, in everything you sign. A demonstration: the checks are simulated.",
        "fields": [
            { "type": "commonName", "sources": [
                { "credential": PHOTO_ID, "paths": [["given_name"], ["family_name"]] }
            ] },
            { "type": "givenName", "sources": [{ "credential": PHOTO_ID, "path": ["given_name"] }] },
            { "type": "surname", "sources": [{ "credential": PHOTO_ID, "path": ["family_name"] }] }
        ],
        "records": {
            "summary": "We keep the checked details of the ID, the outcome of the checks and your approval. No photo is taken or kept.",
            "url": format!("{origin}/person/practices#records")
        }
    });
    merge(&mut manifest, more);
    manifest["certificate"]["policies"] = json!([policy::SIMULATED_PERSON, policy::TEST_LOA2]);
    manifest
}

/// The manifest of the offer for a professional name.
pub fn professional_manifest(origin: &str, did: &str) -> Value {
    let mut manifest = common(
        origin,
        did,
        PROFESSIONAL_PATH,
        "/person/professional-name",
        PROFESSIONAL_AGREEMENT_PATH,
        PROFESSIONAL_AGREEMENT,
    );
    let name = json!([{ "professional_name": true }]);
    let more = json!({
        "title": "Professional name (simulated test)",
        "summary": "Shows your stage name or pen name, and not your legal name, in everything you sign. A demonstration: the checks are simulated.",
        "professional_name": {
            "methods": ["confirmation", "account"],
            "source": format!("{origin}/person/practices#professional-names")
        },
        "fields": [
            { "type": "commonName", "sources": name },
            { "type": "pseudonym", "sources": name }
        ],
        "records": {
            "summary": "We keep your legal name and the other checked details of the ID, the evidence for your professional name, the outcome of the checks and your approval. No photo is taken or kept.",
            "url": format!("{origin}/person/practices#records")
        }
    });
    merge(&mut manifest, more);
    manifest["certificate"]["policies"] =
        json!([policy::SIMULATED_PROFESSIONAL_NAME, policy::TEST_LOA2]);
    manifest
}

/// Every offer's manifest.
pub fn manifests(origin: &str, did: &str) -> [Value; 2] {
    [manifest(origin, did), professional_manifest(origin, did)]
}

/// The subscriber agreement of `offer`.
pub fn agreement(offer: &Offer) -> &'static [u8] {
    if offer.is_professional() {
        PROFESSIONAL_AGREEMENT
    } else {
        AGREEMENT
    }
}

fn merge(manifest: &mut Value, more: Value) {
    if let (Some(manifest), Value::Object(more)) = (manifest.as_object_mut(), more) {
        manifest.extend(more);
    }
}

/// What the offers share: the same photo ID and presence check.
fn common(
    origin: &str,
    did: &str,
    path: &str,
    page: &str,
    agreement_path: &str,
    agreement: &[u8],
) -> Value {
    let practices = format!("{origin}/person/practices");
    json!({
        "manifest": MANIFEST,
        "id": format!("{origin}{path}"),
        "version": "1",
        "ca": did,
        "test": true,
        "valid_from": "2026-12-30T00:00:00Z",
        "valid_until": "2031-01-01T00:00:00Z",
        "practice_statement": practices,
        "certificate": {
            "type": "individual",
            "eku": [EKU_DOCUMENT_SIGNING],
            "max_days": 365,
            "email": "never",
            "did": "never"
        },
        "proofing": "credentials",
        "page": format!("{origin}{page}"),
        "presence": ["face", "agent"],
        "query": { "credentials": [{
            "id": PHOTO_ID,
            "format": PHOTO_ID,
            "meta": { "document_types": ["passport", "driving-licence", "identity-card"] },
            "claims": [
                { "path": ["given_name"] },
                { "path": ["family_name"] },
                { "path": ["issuing_authority"] },
                { "path": ["document_number"] },
                { "path": ["issue_date"] },
                { "path": ["expiry_date"] },
                { "path": ["portrait"], "intent_to_retain": false }
            ]
        }] },
        "evidence": { PHOTO_ID: { "kind": "identity", "issuers": [{
            "jurisdiction": JURISDICTION,
            "basis": "government",
            "source": format!("{practices}#documents")
        }] } },
        "same_person": "holder-key",
        "agreement": {
            "version": "2026-12",
            "url": format!("{origin}{agreement_path}"),
            "sha256": offer::digest(agreement)
        }
    })
}

/// A made-up professional name, with what the CA would find out about it.
pub struct NameSpecimen {
    pub id: &'static str,
    pub name: &'static str,
    /// The evidence that the public knows somebody by it.
    pub evidence: &'static str,
    /// Why the CA doesn't certify it, whoever asks.
    refused: Option<&'static str>,
}

pub const NAME_SPECIMENS: [NameSpecimen; 4] = [
    NameSpecimen {
        id: "stella",
        name: "Stella Sample",
        evidence: "Credited on three albums in the Utopia Music Register since 2019. The register names the artist's label and website.",
        refused: None,
    },
    NameSpecimen {
        id: "unknown",
        name: "Kit Placeholder",
        evidence: "Only on the applicant's own page, made last week.",
        refused: Some("no independent public evidence shows that anybody is known by this name"),
    },
    NameSpecimen {
        id: "title",
        name: "Dr Stella Sample",
        evidence: "The credits say Stella Sample. Nothing shows the title.",
        refused: Some("this name has a title that wasn't verified"),
    },
    NameSpecimen {
        id: "group",
        name: "The Placeholder Quartet",
        evidence: "Credited on two albums in the Utopia Music Register, with four members.",
        refused: Some("this is the name of a group, not of a person"),
    },
];

/// The made-up documents, with ids for the page. The last one has expired.
pub fn specimens(now: i64) -> Vec<(&'static str, Document)> {
    let date = |days: i64| rfc3339(now + days * DAY)[..10].to_string();
    let specimen = |kind: &str, authority: &str, number: &str, given: &str, from, until| Document {
        kind: kind.into(),
        jurisdiction: JURISDICTION.into(),
        issuing_authority: authority.into(),
        document_number: number.into(),
        given_name: given.into(),
        family_name: "Specimen".into(),
        issue_date: date(from),
        expiry_date: date(until),
        checked_at: now,
        checked_by: SIMULATION.into(),
    };
    vec![
        (
            "passport",
            specimen(
                "passport",
                "Utopia Passport Office",
                "SPECIMEN-P-0001",
                "Zoë",
                -400,
                3000,
            ),
        ),
        (
            "licence",
            specimen(
                "driving-licence",
                "Utopia DMV",
                "SPECIMEN-L-0002",
                "Sam",
                -1400,
                30,
            ),
        ),
        (
            "expired",
            specimen(
                "identity-card",
                "Utopia Civil Registry",
                "SPECIMEN-C-0003",
                "Kim",
                -3600,
                -1,
            ),
        ),
    ]
}

impl Service {
    /// The offer with this id, if this CA has it.
    pub fn offer(&self, id: &str) -> Result<&Offer> {
        self.offers
            .iter()
            .find(|o| o.reference.id == id)
            .ok_or_else(|| anyhow!("this CA has no such offer"))
    }

    /// The offer that an enrollment is for.
    fn offer_of(&self, id: &str) -> Result<&Offer> {
        let e = self.enrollment(id);
        let person = e.as_ref().and_then(|e| e.person.as_ref());
        let person = person.ok_or_else(|| anyhow!("no such enrollment"))?;
        self.offer(&person.offer.id)
    }

    /// Starts the checks. Returns the enrollment's id and the token that the
    /// browser has to show for everything that follows.
    pub fn create_person(&self, offer: &str) -> Result<(String, String)> {
        let offer = self.offer(offer)?;
        if !offer.is_open(now_secs()) {
            bail!("this offer has ended");
        }
        let id = uuid::Uuid::new_v4().to_string();
        let token = B64URL.encode(rand::random::<[u8; 32]>());
        let mut enrollment = Enrollment::new(id.clone(), String::new());
        enrollment.person = Some(PersonCheck {
            session: offer::digest(token.as_bytes()),
            offer: offer.reference.clone(),
            document: None,
            professional: offer.is_professional(),
            name: None,
            presence: None,
            requested: false,
            failed: false,
        });
        self.store
            .write(|s| s.enrollments.insert(id.clone(), enrollment))?;
        Ok((id, token))
    }

    /// Simulated: the examination of a photo ID held in front of the camera.
    pub fn check_document(&self, id: &str, specimen: &str) -> Result<()> {
        let offer = self.offer_of(id)?;
        let now = now_secs();
        let (_, document) = specimens(now)
            .into_iter()
            .find(|(name, _)| *name == specimen)
            .ok_or_else(|| anyhow!("choose one of the specimen documents"))?;
        if !offer.accepts(&document.kind, &document.jurisdiction) {
            bail!("this offer doesn't accept that document");
        }
        if offer::day(&document.expiry_date)? <= now {
            bail!("this document has expired");
        }
        names(&document, None)?;
        self.change_person(id, |p| {
            if p.presence.is_some() || p.name.is_some() {
                bail!("the document was already checked");
            }
            p.document = Some(document);
            Ok(())
        })
    }

    /// Simulated: the check that the public knows somebody by a professional
    /// name, and that the person on the document is that somebody.
    pub fn check_name(&self, id: &str, check: &NameInput) -> Result<()> {
        let offer = self.offer_of(id)?;
        let accepted = offer.manifest.professional_name.as_ref();
        let accepted =
            accepted.ok_or_else(|| anyhow!("this offer is for the name on the document"))?;
        let specimen = NAME_SPECIMENS.iter().find(|s| s.id == check.specimen);
        let specimen = specimen.ok_or_else(|| anyhow!("choose one of the specimen names"))?;
        if !accepted.methods.contains(&check.method) {
            bail!("choose how to show that the name is yours");
        }
        let name = ProfessionalName {
            name: specimen.name.into(),
            evidence: specimen.evidence.into(),
            method: check.method.clone(),
            checked_at: now_secs(),
            checked_by: SIMULATION.into(),
        };
        self.store.write(|s| {
            let e = s.enrollments.get_mut(id);
            let e = e.ok_or_else(|| anyhow!("no such enrollment"))?;
            let p = person(e)?;
            let document = p.document.as_ref().filter(|_| p.name.is_none());
            let document = document.ok_or_else(|| anyhow!("this check isn't due now"))?;
            if let Some(why) = specimen.refused {
                bail!("{why}");
            }
            names(document, Some(&name))?;
            if !check.linked {
                p.fail();
                e.error = Some("nothing showed that the name is this person's".into());
                return Ok(());
            }
            p.name = Some(name);
            Ok(())
        })?
    }

    /// Simulated: the comparison of the person with the document's photo.
    /// It also takes the person's word that the values were read correctly.
    pub fn check_presence(&self, id: &str, check: &PresenceInput) -> Result<()> {
        let offer = self.offer_of(id)?;
        if !offer.manifest.presence.contains(&check.method) {
            bail!("choose how to compare you with the photo");
        }
        if !check.values_confirmed {
            bail!("confirm the details that were read from the document first");
        }
        if check.method == "face" && !check.face_consent {
            bail!("agree to the facial comparison, or choose a person to do it");
        }
        self.store.write(|s| {
            let e = s.enrollments.get_mut(id);
            let e = e.ok_or_else(|| anyhow!("no such enrollment"))?;
            let p = person(e)?;
            if !p.presence_due() || p.presence.is_some() {
                bail!("this check isn't due now");
            }
            if !check.matches {
                p.fail();
                e.error = Some("the person isn't the one on the document".into());
                return Ok(());
            }
            p.presence = Some(Presence {
                method: check.method.clone(),
                at: now_secs(),
                checked_by: SIMULATION.into(),
            });
            e.verified = p.passed();
            Ok(())
        })?
    }

    /// The person gives up, or the key on the page isn't their wallet's.
    pub fn abandon_person(&self, id: &str) -> Result<()> {
        self.store.write(|s| {
            let e = s.enrollments.get_mut(id);
            let e = e.ok_or_else(|| anyhow!("no such enrollment"))?;
            person(e)?.fail();
            e.stop("you stopped this enrollment");
            // A wallet in the middle of it is told
            e.invitation_id = None;
            Ok(())
        })?
    }

    fn change_person(
        &self,
        id: &str,
        change: impl FnOnce(&mut PersonCheck) -> Result<()>,
    ) -> Result<()> {
        self.store.write(|s| {
            let e = s.enrollments.get_mut(id);
            change(person(e.ok_or_else(|| anyhow!("no such enrollment"))?)?)
        })?
    }
}

/// The checks of an enrollment that is still going on.
fn person(e: &mut Enrollment) -> Result<&mut PersonCheck> {
    if e.serial.is_some() {
        bail!("this enrollment already has its certificate");
    }
    let p = e.person.as_mut().filter(|p| !p.failed);
    p.ok_or_else(|| anyhow!("this enrollment has ended; start again"))
}

#[derive(Deserialize)]
pub struct PresenceInput {
    /// `face` or `agent`.
    pub method: String,
    #[serde(default)]
    pub face_consent: bool,
    #[serde(default)]
    pub values_confirmed: bool,
    /// What the simulated comparison finds.
    pub matches: bool,
}

#[derive(Deserialize)]
pub struct NameInput {
    /// The id of a [`NameSpecimen`].
    pub specimen: String,
    /// `confirmation` or `account`.
    pub method: String,
    /// What the simulated check of the link to the applicant finds.
    pub linked: bool,
}
