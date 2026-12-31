//! Members of AUTRA, the made-up performers' union of Utopia World: the
//! page asks for their membership card, which their wallet presents over
//! DIDComm (Present Proof 2.0 with DIF Presentation Exchange). This is apart
//! from the enrollment protocol, and comes before it.
//!
//! The card is really checked: AUTRA's signature, its dates, and that the
//! member is in good standing. What is pretended is that being a member is
//! AUTRA's authorization of a certificate with its name.

use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, bail, ensure, Context as _, Result};
use base64::{
    engine::general_purpose::{
        STANDARD as B64, URL_SAFE as B64URL_PADDED, URL_SAFE_NO_PAD as B64URL,
    },
    Engine as _,
};
use owt_agent::protocols::{
    v1_problem_report, FORMAT_PEX_PRESENTATION, FORMAT_PEX_REQUEST, PRESENT_PROOF_ACK,
    PRESENT_PROOF_PRESENTATION, PRESENT_PROOF_PROBLEM_REPORT, PRESENT_PROOF_REQUEST,
    PROBLEM_REPORT,
};
use owt_didcomm::{
    did::{did_of, resolve_local, DidDoc, DidResolver},
    Attachment, Message,
};
use owt_vc::{jsonld::StaticLoader, time::parse_datetime, w3c};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    didcomm::{agent::CardPending, web},
    enroll::{InvitationView, Service, INVITATION_TTL},
    now_secs,
    offer::{Names, Organization},
    person::{self, ProfessionalName},
};

pub const DID: &str = "did:web:autra.utopia-world.dev";
/// What the CA knows AUTRA by. It never comes from a card. The identifier is
/// made up, and in the form that a trade register's would have.
const NAME: &str = "AUTRA";
const IDENTIFIER: &str = "NTRXU-TEST-AUTRA";
pub const CARD_TYPE: &str = "AUTRAMembershipCredential";
pub const CONTEXT: &str = "https://autra.utopia-world.dev/contexts/AUTRAMembership/v1.jsonld";
/// A copy, so that nobody can change what a card means.
const CONTEXT_DOCUMENT: &str = include_str!("autra-membership-v1.jsonld");
/// How long the person may take to answer the request in their wallet.
const ANSWER_TTL: i64 = 15 * 60;

/// What the CA records of a membership card. No portrait, ever.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Card {
    /// The DID that signed it.
    pub issuer: String,
    pub organization: Organization,
    pub membership_number: String,
    pub professional_name: String,
    pub given_name: String,
    pub family_name: String,
    /// When it ends, as a unix time.
    pub expires: i64,
    pub checked_at: i64,
}

impl Card {
    /// The name that AUTRA, which knows both names, confirms.
    fn name(&self) -> ProfessionalName {
        ProfessionalName {
            name: self.professional_name.clone(),
            evidence: format!("{NAME} membership card {}", self.membership_number),
            method: "confirmation".into(),
            checked_at: self.checked_at,
            checked_by: self.issuer.clone(),
        }
    }

    /// Whether these are the legal names on the card.
    pub fn is_for(&self, given: &str, family: &str) -> bool {
        let card = Names::new(&self.given_name, &self.family_name);
        matches!((card, Names::new(given, family)), (Ok(a), Ok(b)) if a == b)
    }
}

/// The contexts that a card and its presentation use.
pub fn contexts() -> StaticLoader {
    let mut loader = StaticLoader::bundled();
    let document = serde_json::from_str(CONTEXT_DOCUMENT).expect("AUTRA's context");
    loader.insert(CONTEXT, document);
    loader
}

/// What is asked of the wallet: one membership card from `autra`.
fn request(autra: &str, challenge: &str, domain: &str) -> Value {
    json!({
        "options": { "challenge": challenge, "domain": domain },
        "presentation_definition": {
            "id": uuid::Uuid::new_v4().to_string(),
            "input_descriptors": [{
                "id": "autra-membership",
                "name": "AUTRA membership card",
                "purpose": "To put your professional name and AUTRA in a test certificate",
                "format": { "ldp_vc": { "proof_type": ["Ed25519Signature2018"] } },
                "constraints": { "fields": [
                    { "path": ["$.type"], "filter": { "type": "array", "contains": { "const": CARD_TYPE } } },
                    { "path": ["$.issuer"], "filter": { "type": "string", "const": autra } }
                ] }
            }]
        }
    })
}

/// The document of the card's issuer, and those of DIDs that hold their own
/// keys, for the presentation.
struct Resolver(DidDoc);

impl DidResolver for Resolver {
    fn resolve(&self, did: &str) -> owt_didcomm::Result<DidDoc> {
        if did_of(did) == self.0.id {
            return Ok(self.0.clone());
        }
        resolve_local(did)
    }
}

/// Checks a presentation of one card: signed for this request, by a card
/// that AUTRA signed, now valid and of a member in good standing.
fn check(
    presentation: &Value,
    (challenge, domain): (&str, &str),
    autra: DidDoc,
    now: i64,
) -> Result<Card> {
    let issuer = autra.id.clone();
    // Before the signature, for a clearer answer
    let mut shown = match &presentation["verifiableCredential"] {
        Value::Array(cards) => cards.iter(),
        card => std::slice::from_ref(card).iter(),
    };
    ensure!(
        shown.all(|card| w3c::issuer_id(card) == Some(&issuer)),
        "that isn't an AUTRA membership card"
    );
    let (_, cards) = w3c::verify_presentation(
        presentation,
        challenge,
        Some(domain),
        &Resolver(autra),
        &contexts(),
        now.unsigned_abs(),
    )
    .map_err(|e| anyhow!("the card can't be accepted: {e}"))?;
    let [card] = cards.as_slice() else {
        bail!("show one card");
    };
    ensure!(
        card.types.iter().any(|t| t == CARD_TYPE),
        "that isn't an AUTRA membership card"
    );
    let expires = card.expires.as_deref().and_then(parse_datetime);
    let expires = expires.context("the card has no end date")?;
    ensure!(now < expires, "the card has expired");
    let claims = &card.credential["credentialSubject"];
    ensure!(
        claims["membership_status"] == "active" && claims["good_standing"] == true,
        "the member isn't active and in good standing"
    );
    let text = |name: &str| {
        let value = claims[name].as_str().map(str::to_string);
        value.with_context(|| format!("the card has no {name}"))
    };
    let checked = Card {
        issuer,
        organization: Organization::new(NAME, IDENTIFIER)?,
        membership_number: text("membership_number")?,
        professional_name: text("professional_name")?,
        given_name: text("given_name")?,
        family_name: text("family_name")?,
        expires,
        checked_at: now,
    };
    Names::professional(&checked.professional_name)?;
    Names::new(&checked.given_name, &checked.family_name)?;
    Ok(checked)
}

/// The JSON in an attachment, in either form.
pub(crate) fn attached(message: &Message, format: &str) -> Option<Value> {
    let mut all = message.attachments.iter().flatten();
    let data = &all.find(|a| a.format.as_deref() == Some(format))?.data;
    if let Some(json) = data.get("json") {
        return Some(json.clone());
    }
    let text = data.get("base64")?.as_str()?;
    let bytes = [B64, B64URL, B64URL_PADDED]
        .iter()
        .find_map(|engine| engine.decode(text).ok())?;
    serde_json::from_slice(&bytes).ok()
}

pub(crate) fn attach(message: Message, id: &str, format: &str, json: Value) -> Message {
    let mut attachment = Attachment::json(id, json);
    attachment.format = Some(format.into());
    message.attach(attachment)
}

impl Service {
    /// An invitation for the wallet that has the person's card. A new one
    /// replaces the last.
    pub async fn invite_card(self: &Arc<Self>, id: &str) -> Result<InvitationView> {
        let due = |p: &person::PersonCheck| p.member && p.card.is_none() && !p.failed;
        let e = self.enrollment(id);
        if !e.and_then(|e| e.person).is_some_and(|p| due(&p)) {
            bail!("no membership card is needed now");
        }
        let expires = now_secs() + INVITATION_TTL;
        let pending = self
            .agent
            .invite_card("Show your AUTRA membership card to NotSSL")
            .await?;
        let view = InvitationView {
            url: pending.invitation.url.clone(),
            id: pending.invitation.id.clone(),
            expires,
        };
        let last = self.store.write(|s| {
            let e = s.enrollments.get_mut(id)?;
            e.error = None;
            let p = e.person.as_mut().filter(|p| due(p))?;
            p.card_asked = false;
            Some(p.card_invitation.replace(view.id.clone()))
        })?;
        match last {
            None => {
                self.agent.close(&view.id).await;
                bail!("no membership card is needed now");
            }
            Some(Some(last)) => self.agent.close(&last).await,
            Some(None) => {}
        }
        let (svc, id) = (self.clone(), id.to_string());
        tokio::spawn(async move {
            let invitation = pending.invitation.id.clone();
            let result = svc.ask_for_card(&id, pending, expires).await;
            if let Err(e) = result {
                tracing::info!(invitation, "no membership card: {e:#}");
                let _ = svc.store.write(|s| {
                    let e_ = s.enrollments.get_mut(&id)?;
                    let p = e_.person.as_mut()?;
                    // Unless a newer invitation took over
                    if p.card_invitation.as_ref() == Some(&invitation) {
                        p.card_invitation = None;
                        e_.error = Some(format!("{e:#}"));
                    }
                    Some(())
                });
            }
            svc.agent.close(&invitation).await;
        });
        Ok(view)
    }

    /// Waits for a wallet, asks it for the card and records what it shows.
    async fn ask_for_card(&self, id: &str, mut pending: CardPending, expires: i64) -> Result<()> {
        let invitation = pending.invitation.id.clone();
        within(expires, &mut pending.connected)
            .await
            .context("no wallet connected in time")?
            .map_err(|_| anyhow!("a newer invitation replaced this one"))?;
        let ours = |p: &person::PersonCheck| p.card_invitation.as_ref() == Some(&invitation);
        self.store.write(|s| {
            let p = s.enrollments.get_mut(id).and_then(|e| e.person.as_mut());
            if let Some(p) = p.filter(|p| ours(p)) {
                p.card_asked = true;
            }
        })?;

        let challenge = B64URL.encode(rand::random::<[u8; 32]>());
        let ends = now_secs() + ANSWER_TTL;
        let body = json!({
            "comment": "Show your AUTRA membership card, to get a test certificate with your professional name and AUTRA.",
            "will_confirm": true
        });
        let asked = Message::new(PRESENT_PROOF_REQUEST, body)
            .pthid(invitation.clone())
            .expires_time(ends.unsigned_abs());
        let thid = asked.id.clone();
        let wanted = request(&self.autra, &challenge, &self.origin);
        let asked = attach(asked, "request", FORMAT_PEX_REQUEST, wanted);
        self.agent.send_on(&invitation, asked).await?;

        let answer = within(ends, pending.inbox.recv())
            .await
            .context("the wallet didn't answer in time")?
            .context("a newer invitation replaced this one")?
            .message;
        let ends_it = [PRESENT_PROOF_PROBLEM_REPORT, PROBLEM_REPORT];
        if ends_it.contains(&answer.type_.as_str()) {
            bail!("the wallet didn't show a card");
        }
        let checked = async {
            ensure!(
                answer.type_ == PRESENT_PROOF_PRESENTATION && answer.thid.as_deref() == Some(&thid),
                "the wallet answered with something else"
            );
            let presentation = attached(&answer, FORMAT_PEX_PRESENTATION);
            let presentation = presentation.context("the wallet's answer has no card")?;
            // Now, not from an earlier time: AUTRA may have changed its keys
            let document = web::document(&self.http, &self.autra).await?;
            let document = DidDoc::from_json(&self.autra, &document)?;
            let now = now_secs();
            let card = check(&presentation, (&challenge, &self.origin), document, now)?;
            self.store.write(|s| {
                let e = s.enrollments.get_mut(id);
                let p = person::person(e.context("no such enrollment")?)?;
                ensure!(ours(p) && p.card.is_none(), "this card isn't needed now");
                p.name = Some(card.name());
                p.card = Some(card);
                p.card_invitation = None;
                Ok(())
            })?
        }
        .await;
        let reply = match &checked {
            Ok(()) => Message::new(PRESENT_PROOF_ACK, json!({ "status": "OK" })).thid(thid),
            Err(e) => v1_problem_report(
                PRESENT_PROOF_PROBLEM_REPORT,
                &thid,
                "abandoned",
                &format!("{e:#}"),
            ),
        };
        if let Err(e) = self.agent.send_on(&invitation, reply).await {
            tracing::info!(invitation, "could not reach the wallet: {e:#}");
        }
        checked
    }
}

/// `future`, unless `deadline` comes first.
async fn within<T>(deadline: i64, future: impl std::future::Future<Output = T>) -> Option<T> {
    let wait = Duration::from_secs(deadline.saturating_sub(now_secs()).max(0).unsigned_abs());
    tokio::time::timeout(wait, future).await.ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use owt_didcomm::{
        did::key::{did_key, did_key_url},
        Ed25519KeyPair,
    };
    use owt_vc::ldp::{self, ProofOptions};

    const NOW: i64 = 1_800_000_000;
    const ASKED: (&str, &str) = ("challenge", "https://ca.example");

    fn card(issuer: &Ed25519KeyPair, change: impl Fn(&mut Value)) -> Value {
        let mut card = json!({
            "@context": [w3c::CREDENTIALS_V1_CONTEXT, CONTEXT],
            "type": ["VerifiableCredential", CARD_TYPE],
            "issuer": did_key(&issuer.public()),
            "issuanceDate": "2026-12-01T00:00:00Z",
            "expirationDate": "2027-12-01T23:59:59Z",
            "credentialSubject": {
                "professional_name": "Jane Sterling",
                "given_name": "Jane",
                "family_name": "Smith",
                "membership_number": "AUTRA-00123456",
                "membership_status": "active",
                "good_standing": true
            }
        });
        change(&mut card);
        let options = ProofOptions {
            proof_type: ldp::ED25519_SIGNATURE_2018.into(),
            verification_method: did_key_url(&issuer.public()),
            proof_purpose: ldp::ASSERTION_METHOD.into(),
            created: "2026-12-01T00:00:00Z".into(),
            challenge: None,
            domain: None,
        };
        ldp::sign(&card, &options, issuer, &contexts()).unwrap()
    }

    fn shown(cards: Vec<Value>) -> Value {
        let key = Ed25519KeyPair::generate();
        let shown = w3c::presentation(cards, &did_key(&key.public()), None);
        let (signer, now) = (did_key_url(&key.public()), NOW.unsigned_abs());
        w3c::sign_presentation(
            &shown,
            &signer,
            &key,
            ASKED.0,
            Some(ASKED.1),
            now,
            &contexts(),
        )
        .unwrap()
    }

    #[test]
    fn only_a_good_card_shown_for_this_request_is_accepted() {
        let autra = Ed25519KeyPair::generate();
        let document = || resolve_local(&did_key(&autra.public())).unwrap();
        let check = |shown: &Value| check(shown, ASKED, document(), NOW);
        let good = card(&autra, |_| {});
        let accepted = check(&shown(vec![good.clone()])).unwrap();
        assert_eq!(accepted.professional_name, "Jane Sterling");
        assert!(accepted.is_for("Jane", "Smith") && !accepted.is_for("Jane", "Sterling"));
        assert_eq!(accepted.organization.name, NAME);

        type Change = fn(&mut Value);
        let changes: [Change; 9] = [
            |c| c["credentialSubject"]["good_standing"] = json!(false),
            |c| c["credentialSubject"]["good_standing"] = json!("true"),
            |c| c["credentialSubject"]["membership_status"] = json!("suspended"),
            |c| c["credentialSubject"]["professional_name"] = json!(" "),
            |c| {
                let claims = c["credentialSubject"].as_object_mut().unwrap();
                claims.remove("family_name");
            },
            |c| c["expirationDate"] = json!("2027-01-15T07:59:59Z"),
            |c| {
                c.as_object_mut().unwrap().remove("expirationDate");
            },
            |c| c["issuanceDate"] = json!("2027-02-01T00:00:00Z"),
            |c| c["type"] = json!(["VerifiableCredential"]),
        ];
        for (n, change) in changes.iter().enumerate() {
            assert!(check(&shown(vec![card(&autra, change)])).is_err(), "{n}");
        }

        // Signed by somebody else, changed since, or not just one
        let other = Ed25519KeyPair::generate();
        assert!(check(&shown(vec![card(&other, |_| {})])).is_err());
        let claims_autra = |c: &mut Value| c["issuer"] = json!(did_key(&autra.public()));
        assert!(check(&shown(vec![card(&other, claims_autra)])).is_err());
        let mut changed = good.clone();
        changed["credentialSubject"]["professional_name"] = json!("Somebody Famous");
        assert!(check(&shown(vec![changed])).is_err());
        let second = card(&autra, |c| {
            c["credentialSubject"]["family_name"] = json!("Doe")
        });
        assert!(check(&shown(vec![good.clone(), second])).is_err());
        assert!(check(&shown(vec![])).is_err());

        // Shown to somebody else, or for another request
        let shown = shown(vec![good.clone()]);
        for asked in [("other", ASKED.1), (ASKED.0, "https://other.example")] {
            assert!(super::check(&shown, asked, document(), NOW).is_err());
        }
        // The card alone, without a presentation
        assert!(check(&good).is_err());
    }
}
