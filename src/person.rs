//! A verified person's certificate: the offer, and the checks on its web
//! page before a wallet connects.
//!
//! The checks are simulated. The page has a fixed set of made-up documents
//! to choose from and takes no name, image or number from anybody, so no
//! real person can be certified by mistake. A real CA replaces
//! [`Service::check_document`] and [`Service::check_presence`].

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

/// The subscriber agreement. Changing it needs a new version of both it and
/// the offer.
pub const AGREEMENT: &[u8] = include_bytes!("person-agreement.txt");
pub const OFFER_PATH: &str = "/offers/verified-person";
pub const AGREEMENT_PATH: &str = "/offers/verified-person/agreement.txt";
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

impl Document {
    /// The names to certify.
    pub fn names(&self) -> Result<Names> {
        Names::new(&self.given_name, &self.family_name)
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
        self.presence = None;
    }

    fn passed(&self) -> bool {
        !self.failed && self.document.is_some() && self.presence.is_some()
    }

    /// The document of a check that a wallet may still use.
    pub fn usable(&self, now: i64) -> Option<&Document> {
        let presence = self.presence.as_ref()?;
        let current = !self.failed && !self.requested && now <= presence.at + CHECK_TTL;
        self.document.as_ref().filter(|_| current)
    }
}

/// The offer's manifest.
pub fn manifest(origin: &str, did: &str) -> Value {
    let practices = format!("{origin}/person/practices");
    json!({
        "manifest": MANIFEST,
        "id": format!("{origin}{OFFER_PATH}"),
        "version": "1",
        "ca": did,
        "test": true,
        "valid_from": "2026-12-30T00:00:00Z",
        "valid_until": "2031-01-01T00:00:00Z",
        "title": "Verified person (simulated test)",
        "summary": "Shows your name, as your ID has it, in everything you sign. A demonstration: the checks are simulated.",
        "practice_statement": practices,
        "certificate": {
            "type": "individual",
            "eku": [EKU_DOCUMENT_SIGNING],
            "policies": [policy::SIMULATED_PERSON, policy::TEST_LOA2],
            "max_days": 365,
            "email": "never",
            "did": "never"
        },
        "proofing": "credentials",
        "page": format!("{origin}/person"),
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
        "fields": [
            { "type": "commonName", "sources": [
                { "credential": PHOTO_ID, "paths": [["given_name"], ["family_name"]] }
            ] },
            { "type": "givenName", "sources": [{ "credential": PHOTO_ID, "path": ["given_name"] }] },
            { "type": "surname", "sources": [{ "credential": PHOTO_ID, "path": ["family_name"] }] }
        ],
        "agreement": {
            "version": "2026-12",
            "url": format!("{origin}{AGREEMENT_PATH}"),
            "sha256": offer::digest(AGREEMENT)
        },
        "records": {
            "summary": "We keep the checked details of the ID, the outcome of the checks and your approval. No photo is taken or kept.",
            "url": format!("{practices}#records")
        }
    })
}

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
    /// The offer, if this CA has it on.
    pub fn offer(&self) -> Result<&Offer> {
        self.offer
            .as_ref()
            .ok_or_else(|| anyhow!("this CA doesn't offer certificates for a verified person"))
    }

    /// Starts the checks. Returns the enrollment's id and the token that the
    /// browser has to show for everything that follows.
    pub fn create_person(&self) -> Result<(String, String)> {
        let offer = self.offer()?;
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
        let offer = self.offer()?;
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
        document.names()?;
        self.change_person(id, |p| {
            if p.presence.is_some() {
                bail!("the document was already checked");
            }
            p.document = Some(document);
            Ok(())
        })
    }

    /// Simulated: the comparison of the person with the document's photo.
    /// It also takes the person's word that the values were read correctly.
    pub fn check_presence(&self, id: &str, check: &PresenceInput) -> Result<()> {
        let offer = self.offer()?;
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
            if p.document.is_none() || p.presence.is_some() {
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
