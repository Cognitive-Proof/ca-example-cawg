//! A verified person's certificate, with the name on their ID or a
//! professional name: the offers, and the checks on their web pages
//! before a wallet connects. A third offer is for members of AUTRA, whose
//! membership card has their professional name (see [`crate::autra`]).
//!
//! The checks are simulated. The page has a fixed set of made-up documents
//! to choose from and takes no name, image or number from anybody. The name
//! of an AUTRA member comes from the card, and AUTRA's site takes any name:
//! a demonstration of both can certify a name that a real person has, under
//! a test policy and a root that nobody should trust. A real CA replaces
//! [`Service::check_document`], [`Service::check_name`] and
//! [`Service::check_presence`].

use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

use crate::{
    autra::Card,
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
pub const AUTRA_AGREEMENT: &[u8] = include_bytes!("autra-agreement.txt");
pub const OFFER_PATH: &str = "/offers/verified-person";
pub const AGREEMENT_PATH: &str = "/offers/verified-person/agreement.txt";
pub const PROFESSIONAL_PATH: &str = "/offers/professional-name";
pub const PROFESSIONAL_AGREEMENT_PATH: &str = "/offers/professional-name/agreement.txt";
pub const AUTRA_PATH: &str = "/offers/autra-member";
pub const AUTRA_AGREEMENT_PATH: &str = "/offers/autra-member/agreement.txt";
/// How long the checks count while no wallet has connected.
const CHECK_TTL: i64 = 30 * 60;
const DAY: i64 = 24 * 60 * 60;
/// Utopia: `XU` is in the range ISO 3166-1 leaves to its users, so it is no
/// country's.
const JURISDICTION: &str = "XU";
const DOCUMENT_TYPES: [&str; 3] = ["passport", "driving-licence", "identity-card"];
/// How a person is compared with the photo.
const PRESENCE: [&str; 2] = ["face", "agent"];
/// Where the offer for AUTRA's members starts. Its manifest can't say.
const AUTRA_PAGE: &str = "/person/autra";

/// The checks of one person, in one browser session.
#[derive(Clone, Serialize, Deserialize)]
pub struct PersonCheck {
    /// SHA-256 of the token in the browser's cookie.
    pub session: String,
    /// SHA-256 of the [`revocation_code`]. It outlives the browser session.
    #[serde(default)]
    pub revocation: Option<String>,
    pub offer: OfferRef,
    pub document: Option<Document>,
    /// The offer is for a professional name, not the one on the ID.
    #[serde(default)]
    pub professional: bool,
    /// The offer is for a member of AUTRA: the name comes from their card,
    /// which is the first check.
    #[serde(default)]
    pub member: bool,
    #[serde(default)]
    pub card: Option<Card>,
    /// The invitation that waits for a wallet with the card.
    #[serde(default)]
    pub card_invitation: Option<String>,
    /// A wallet took it, and is asked for the card.
    #[serde(default)]
    pub card_asked: bool,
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
    /// Only for a member of AUTRA.
    #[serde(default)]
    pub card: Option<Card>,
    pub presence: Presence,
}

/// The name to certify: never the one on the document when there is a
/// professional name.
pub fn names(
    document: &Document,
    name: Option<&ProfessionalName>,
    card: Option<&Card>,
) -> Result<Names> {
    match (name, card) {
        (_, Some(card)) => Names::member(&card.professional_name, &card.organization),
        (Some(name), None) => Names::professional(&name.name),
        (None, None) => Names::new(&document.given_name, &document.family_name),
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
        self.card = None;
        self.card_invitation = None;
        self.presence = None;
    }

    /// Whether everything before the presence check is done.
    pub fn presence_due(&self) -> bool {
        self.document.is_some()
            && self.professional == self.name.is_some()
            && self.member == self.card.is_some()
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
            card: self.card.clone(),
            presence,
        })
    }

    /// Whether it still has details of a person that no wallet asked for in
    /// time. Once one did, the exchange with it ends the checks.
    fn expired(&self, now: i64) -> bool {
        let checked = [
            self.card.as_ref().map(|c| c.checked_at),
            self.document.as_ref().map(|d| d.checked_at),
            self.name.as_ref().map(|n| n.checked_at),
            self.presence.as_ref().map(|p| p.at),
        ];
        let last = checked.into_iter().flatten().max();
        !self.requested && last.is_some_and(|at| now > at + CHECK_TTL)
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

/// The manifest of the offer for a member of AUTRA. A query can't ask for the
/// membership card, whose proof is of an older kind, so it is a check of the
/// CA's own: the manifest doesn't say what is asked for.
pub fn autra_manifest(origin: &str, did: &str) -> Value {
    let mut manifest = common(
        origin,
        did,
        AUTRA_PATH,
        AUTRA_PAGE,
        AUTRA_AGREEMENT_PATH,
        AUTRA_AGREEMENT,
    );
    if let Some(members) = manifest.as_object_mut() {
        for asked in ["page", "presence", "query", "evidence", "same_person"] {
            members.remove(asked);
        }
    }
    let record = |kind: &str| json!({ "type": kind, "sources": [{ "record": true }] });
    let more = json!({
        "title": "AUTRA member (simulated test)",
        "summary": "Shows your professional name and AUTRA, and not your legal name, in everything you sign. A demonstration: AUTRA is made up, and the ID and presence checks are simulated.",
        "proofing": "ca-check",
        "professional_name": {
            "methods": ["confirmation"],
            "source": format!("{origin}/person/practices#autra")
        },
        "fields": [
            record("commonName"),
            record("pseudonym"),
            record("organizationName"),
            record("organizationIdentifier")
        ],
        "records": {
            "summary": "We keep the names, number and end date on your AUTRA card, the checked details of the ID, the outcome of the checks and your approval. No photo is kept, also not the one on the card.",
            "url": format!("{origin}/person/practices#records")
        }
    });
    merge(&mut manifest, more);
    manifest["certificate"]["type"] = json!("sponsor");
    manifest["certificate"]["policies"] =
        json!([policy::SIMULATED_AUTRA_MEMBER, policy::TEST_LOA2]);
    manifest
}

/// Every offer's manifest.
pub fn manifests(origin: &str, did: &str) -> [Value; 3] {
    [
        manifest(origin, did),
        professional_manifest(origin, did),
        autra_manifest(origin, did),
    ]
}

/// The subscriber agreement of `offer`.
pub fn agreement(offer: &Offer) -> &'static [u8] {
    if offer.is_sponsor() {
        AUTRA_AGREEMENT
    } else if offer.is_professional() {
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
        "presence": PRESENCE,
        "query": { "credentials": [{
            "id": PHOTO_ID,
            "format": PHOTO_ID,
            "meta": { "document_types": DOCUMENT_TYPES },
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

/// The documents that the page of these checks shows: the made-up ones, or
/// for a member one with the names on their card, and somebody else's.
pub fn documents(p: &PersonCheck, now: i64) -> Vec<(&'static str, Document)> {
    let mut all = specimens(now);
    if !p.member {
        return all;
    }
    let Some(card) = &p.card else { return vec![] };
    all.truncate(1);
    let member = Document {
        document_number: "SPECIMEN-P-0004".into(),
        given_name: card.given_name.clone(),
        family_name: card.family_name.clone(),
        ..all[0].1.clone()
    };
    all.insert(0, ("member", member));
    all
}

/// The page where `offer` starts.
pub fn page(origin: &str, offer: &Offer) -> String {
    let page = offer.manifest.page.clone();
    page.unwrap_or_else(|| format!("{origin}{AUTRA_PAGE}"))
}

/// The code that revokes the certificate from this browser session. It is
/// made from the session's token, so the page can show it again and the CA
/// doesn't have to keep it.
pub fn revocation_code(token: &str) -> String {
    let hash = Sha256::digest(format!("revocation code {token}"));
    // 125 bits
    let symbols: Vec<u8> = hash[..25]
        .iter()
        .map(|b| CODE_SYMBOLS[usize::from(b % 32)])
        .collect();
    let groups: Vec<_> = symbols.chunks(5).map(String::from_utf8_lossy).collect();
    groups.join("-")
}

/// Crockford's base 32: without letters that look like others.
const CODE_SYMBOLS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Of a code as somebody may type it.
pub fn code_digest(code: &str) -> String {
    let plain = code.chars().filter(char::is_ascii_alphanumeric);
    let plain: String = plain
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    offer::digest(plain.as_bytes())
}

impl Service {
    /// Revokes the certificate that this code was shown with. Returns its
    /// serial, and false if it was already revoked.
    pub fn revoke_with_code(&self, code: &str) -> Result<(String, bool)> {
        let digest = code_digest(code);
        let serial = self.store.read(|s| {
            let ours = |e: &&Enrollment| {
                let person = e.person.as_ref();
                person.is_some_and(|p| p.revocation.as_ref() == Some(&digest))
            };
            s.enrollments.values().find(ours)?.serial.clone()
        });
        let serial = serial.ok_or_else(|| anyhow!("no certificate has this revocation code"))?;
        let revoked = self.revoke(&serial, "keyCompromise")?;
        Ok((serial, revoked))
    }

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
            revocation: Some(code_digest(&revocation_code(&token))),
            offer: offer.reference.clone(),
            document: None,
            professional: offer.is_professional(),
            member: offer.is_sponsor(),
            card: None,
            card_invitation: None,
            card_asked: false,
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
        self.change_person(id, |p| {
            if p.member && p.card.is_none() {
                bail!("show your AUTRA membership card first");
            }
            // A member's name was there before the document
            if p.presence.is_some() || (p.name.is_some() && !p.member) {
                bail!("the document was already checked");
            }
            let (_, document) = documents(p, now)
                .into_iter()
                .find(|(name, _)| *name == specimen)
                .ok_or_else(|| anyhow!("choose one of the specimen documents"))?;
            // The offer for a member doesn't list documents
            if !p.member && !offer.accepts(&document.kind, &document.jurisdiction) {
                bail!("this offer doesn't accept that document");
            }
            if offer::day(&document.expiry_date)? <= now {
                bail!("this document has expired");
            }
            let (given, family) = (&document.given_name, &document.family_name);
            if p.professional {
                // The certificate shows another name
                Names::legal(given, family)?;
            } else {
                names(&document, None, None)?;
            }
            if p.card.as_ref().is_some_and(|c| !c.is_for(given, family)) {
                bail!("the name on this document isn't the legal name on the AUTRA card");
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
        let accepted = accepted.filter(|_| !offer.is_sponsor());
        let accepted =
            accepted.ok_or_else(|| anyhow!("this offer takes the name from what you showed"))?;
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
            names(document, Some(&name), None)?;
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
        if !PRESENCE.contains(&check.method.as_str()) {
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

    /// Deletes the checks that are too old to use, such as those of a person
    /// who closed the page.
    pub fn expire_checks(&self) -> Result<()> {
        let now = now_secs();
        let expired = |e: &Enrollment| {
            e.serial.is_none() && e.person.as_ref().is_some_and(|p| p.expired(now))
        };
        if self.store.read(|s| s.enrollments.values().any(expired)) {
            self.store.write(|s| {
                for e in s.enrollments.values_mut().filter(|e| expired(e)) {
                    e.stop("the checks took too long");
                }
            })?;
        }
        Ok(())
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
pub(crate) fn person(e: &mut Enrollment) -> Result<&mut PersonCheck> {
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
