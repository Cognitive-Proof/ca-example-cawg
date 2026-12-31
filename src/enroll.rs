//! The CA's side of CAWG Certificate Enrollment 1.0, and the web
//! enrollment that the `enrollment` proofing method relies on.
//!
//! Each invitation runs one connection task: it waits for a `request` (or
//! a `revoke`), sends a signed `challenge`, checks the signed `response` and
//! the proofing, and issues. With an offer it sends a signed `preview` first,
//! and issues what the wallet's `approval` signs. The certificate is saved with the message that
//! carries it, so a wallet that missed the message gets it again.

use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use owt_agent::protocols::problem_report;
use owt_didcomm::{did::same_did, Attachment, Message};
use rand::Rng as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::{
    ca::{self, policy, Ca, Subject},
    didcomm::{
        agent::{Agent, Inbound, Pending},
        proof::{self, PRIOR_PROOF, PROOF},
        signing::PublicKey,
        web,
    },
    mail::Resend,
    now_secs,
    offer::{self, AgreementRef, Offer, Planned, Preview},
    person::{self, Evidence},
    protocol::{
        self, problem, Method, Profile, ACK, APPROVAL, CHALLENGE, DECLINE, ISSUE, PREVIEW,
        PROBLEM_REPORT, REQUEST, RESPONSE, REVOKE, STATUS,
    },
    store::{
        Acceptance, Approved, CertRecord, Delivery, Email, Enrollment, Exchange, Revocation, State,
        Store,
    },
    x509,
};

/// How long an invitation waits for a wallet.
pub const INVITATION_TTL: i64 = 15 * 60;
/// How long a code entered on the website lasts.
pub const EMAIL_CODE_TTL: i64 = 24 * 60 * 60;
/// How long the wallet has to respond to a challenge.
pub const CHALLENGE_TTL: i64 = 15 * 60;
/// The same for `email-code`, and so how long an emailed code lasts.
pub const WALLET_CODE_TTL: i64 = 10 * 60;
/// How long a finished exchange is kept after it expires, to answer retries.
pub const RECEIPT_TTL: i64 = 24 * 60 * 60;
/// Limits on codes for wallets, in [`DELIVERY_WINDOW`] seconds.
pub const DELIVERY_WINDOW: i64 = 60 * 60;
pub const DELIVERY_PAUSE: i64 = 60;
pub const CONNECTION_DELIVERIES: usize = 3;
/// After this many to one mailbox, a code is long.
pub const SHORT_CODES: usize = 3;
pub const MAILBOX_DELIVERIES: usize = 10;
pub const MAX_CODE_ATTEMPTS: u32 = 5;
const DAY: i64 = 24 * 60 * 60;
/// How often the checks of people who left are looked for.
const EXPIRE_CHECKS_EVERY: Duration = Duration::from_secs(60);
/// The subscriber agreement for an email or a DID. Changing it needs a new
/// version, here and in its text.
pub const AGREEMENT: &[u8] = include_bytes!("subscriber-agreement.txt");
pub const AGREEMENT_VERSION: &str = "2026-12";
/// Renewal without new proofing is allowed up to this long after the
/// identity was last proofed.
pub const PROOFING_VALID: i64 = 2 * 365 * 24 * 60 * 60;

pub struct Service {
    pub agent: Arc<Agent>,
    pub ca: Ca,
    pub store: Store,
    pub origin: String,
    /// Sends email when set; otherwise email only goes to the outbox.
    pub resend: Option<Resend>,
    /// The offers for a verified person, if they are on.
    pub offers: Vec<Offer>,
    /// The did:web that signs AUTRA's membership cards.
    pub autra: String,
    pub(crate) http: reqwest::Client,
    pub(crate) documents: web::Documents,
}

/// An invitation for the website to show.
pub struct InvitationView {
    pub url: String,
    pub id: String,
    pub expires: i64,
}

#[derive(Clone)]
enum Binding {
    /// Bound to a web enrollment: proofing method `enrollment`.
    Enrollment(String),
    /// Anyone's wallet: `email-code`, `did-web`, renewal, revoke.
    Public,
}

/// Why a connection stopped: a problem report to send, or nothing more to say.
enum Stop {
    Refuse(&'static str, String),
    Quiet(String),
    /// The wallet started over with another `request`, for a new code.
    Again(Box<Inbound>),
}

impl From<protocol::Fault> for Stop {
    fn from((code, comment): protocol::Fault) -> Self {
        Stop::Refuse(code, comment)
    }
}

impl From<anyhow::Error> for Stop {
    fn from(e: anyhow::Error) -> Self {
        Stop::Quiet(format!("{e:#}"))
    }
}

fn refuse<T>(code: &'static str, comment: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Refuse(code, comment.into()))
}

impl Service {
    pub fn new(
        agent: Arc<Agent>,
        ca: Ca,
        store: Store,
        origin: &str,
        resend: Option<Resend>,
        offers: Vec<Offer>,
        autra: &str,
    ) -> Result<Arc<Self>> {
        let http = web::client();
        let documents = web::Documents::for_ca(origin)?;
        Ok(Arc::new(Self {
            agent,
            ca,
            store,
            origin: origin.trim_end_matches('/').to_string(),
            resend,
            offers,
            autra: autra.into(),
            http,
            documents,
        }))
    }

    /// Sends an email through Resend, or only keeps it in the outbox when
    /// there is no Resend key. A body sent through Resend isn't kept: it
    /// holds a code.
    pub async fn send_email(&self, to: &str, subject: &str, body: &str) -> Result<()> {
        let (body, delivery) = match &self.resend {
            Some(resend) => {
                resend.send(&self.http, to, subject, body).await?;
                tracing::info!(subject, "email sent through Resend");
                (String::new(), "resend")
            }
            None => {
                tracing::info!(to, subject, "email (outbox only)");
                (body.to_string(), "outbox")
            }
        };
        self.store.record_email(Email {
            to: to.into(),
            subject: subject.into(),
            body,
            sent_at: now_secs(),
            delivery: delivery.into(),
        })
    }

    /// The `serviceEndpoint` of the CA's `CawgCertificateAuthority` service.
    pub fn ca_service(roots: &[String], origin: &str, offers: &[Offer]) -> Value {
        let mut service = json!({
            "roots": roots,
            "profiles": ["participant", "agent"],
            "proofing": ["enrollment", "email-code", "did", "did-web"],
            "protocol": protocol::PIURI,
            "crl": format!("{}/crl", origin.trim_end_matches('/')),
            "policies": {
                policy::WEB_ENROLLMENT: "enrollment",
                policy::EMAIL_CODE: "email-code",
                policy::DID: "did",
                policy::DID_WEB: "did-web",
            }
        });
        if !offers.is_empty() {
            service["offers"] = offers.iter().map(|o| json!(o.reference.id)).collect();
        }
        for offer in offers {
            // The first is the offer's own, as opposed to its level
            service["policies"][&offer.manifest.certificate.policies[0]] = json!("enrollment");
        }
        service
    }

    // ---- Web enrollment ----

    /// Starts a web enrollment for `email` and mails it a code.
    pub async fn create_enrollment(&self, email: &str, agreement: &str) -> Result<String> {
        let accepted = accept(agreement)?;
        let email = email.trim().to_lowercase();
        if !valid_email(&email) {
            bail!("enter a valid email address");
        }
        let id = uuid::Uuid::new_v4().to_string();
        let mut enrollment = Enrollment::new(id.clone(), email);
        enrollment.agreement = Some(accepted);
        self.store
            .write(|s| s.enrollments.insert(id.clone(), enrollment))?;
        self.send_web_code(&id).await?;
        Ok(id)
    }

    pub fn enrollment(&self, id: &str) -> Option<Enrollment> {
        self.store.read(|s| s.enrollments.get(id).cloned())
    }

    /// Mails a fresh 6-digit code for the website.
    pub async fn send_web_code(&self, id: &str) -> Result<()> {
        let code = six_digits();
        let email = self.store.write(|s| {
            let e = s
                .enrollments
                .get_mut(id)
                .ok_or_else(|| anyhow!("no such enrollment"))?;
            if e.verified || e.person.is_some() {
                bail!("there is no email to verify");
            }
            e.code_hash = Some(sha256(&code));
            e.code_expires = now_secs() + EMAIL_CODE_TTL;
            e.code_attempts = 0;
            Ok(e.email.clone())
        })??;
        self.send_email(
            &email,
            "Your NotSSL verification code",
            &format!("Your NotSSL verification code is {code}.\n\nEnter it on the enrollment page. It expires in 24 hours."),
        )
        .await
    }

    /// Checks the code entered on the website.
    pub fn verify_web_code(&self, id: &str, code: &str) -> Result<()> {
        self.store.write(|s| {
            let e = s
                .enrollments
                .get_mut(id)
                .ok_or_else(|| anyhow!("no such enrollment"))?;
            if e.verified {
                return Ok(());
            }
            if e.code_hash.is_none()
                || now_secs() > e.code_expires
                || e.code_attempts >= MAX_CODE_ATTEMPTS
            {
                bail!("this code has expired or was tried too many times; send a new one");
            }
            e.code_attempts += 1;
            if e.code_hash.as_deref() != Some(&sha256(code.trim())) {
                bail!("that code isn't right");
            }
            e.verified = true;
            e.code_hash = None;
            Ok(())
        })?
    }

    /// A single-use invitation bound to a verified enrollment. A new one
    /// replaces the last.
    pub async fn invite_enrollment(self: &Arc<Self>, id: &str) -> Result<InvitationView> {
        let e = self
            .enrollment(id)
            .ok_or_else(|| anyhow!("no such enrollment"))?;
        if e.serial.is_some() {
            bail!("a certificate was already issued for this enrollment");
        }
        let goal = match &e.person {
            None if !e.verified => bail!("verify your email first"),
            None => "Get a NotSSL CAWG certificate for your verified email",
            Some(p) if p.usable(now_secs()).is_none() => {
                bail!("the checks are missing, too old or already used; start again")
            }
            Some(_) => "Get a NotSSL CAWG test certificate with your name",
        };
        let pending = self
            .agent
            .invite(goal, now_secs() + INVITATION_TTL, Some(id.to_string()))
            .await?;
        let view = InvitationView {
            url: pending.invitation.url.clone(),
            id: pending.invitation.id.clone(),
            expires: pending.expires,
        };
        self.store.write(|s| {
            if let Some(e) = s.enrollments.get_mut(id) {
                e.invitation_id = Some(view.id.clone());
                e.invitation_expires = view.expires;
                e.pending_key = None;
                e.fingerprint = None;
                e.confirmed = false;
                e.error = None;
            }
        })?;
        self.spawn(pending);
        Ok(view)
    }

    /// The person confirms on the website that the fingerprint matches
    /// their wallet.
    pub fn confirm(&self, id: &str, fingerprint: &str) -> Result<()> {
        self.store.write(|s| {
            let e = s
                .enrollments
                .get_mut(id)
                .ok_or_else(|| anyhow!("no such enrollment"))?;
            match &e.fingerprint {
                Some(f) if f == fingerprint => {
                    e.confirmed = true;
                    Ok(())
                }
                Some(_) => bail!("that isn't the key waiting for confirmation"),
                None => bail!("no wallet is waiting for confirmation"),
            }
        })?
    }

    /// A public invitation, for any wallet. A person's certificate also needs
    /// `agreement`, the digest of the subscriber agreement they accepted.
    pub async fn invite_public(
        self: &Arc<Self>,
        agreement: Option<&str>,
    ) -> Result<InvitationView> {
        let accepted = agreement.map(accept).transpose()?;
        let pending = self
            .agent
            .invite(
                "Get or manage a NotSSL CAWG certificate",
                now_secs() + INVITATION_TTL,
                None,
            )
            .await?;
        let view = InvitationView {
            url: pending.invitation.url.clone(),
            id: pending.invitation.id.clone(),
            expires: pending.expires,
        };
        if let Some(accepted) = accepted {
            let now = now_secs();
            self.store.write(|s| {
                // As long as an exchange can last after its invitation
                s.acceptances
                    .retain(|_, a| a.at > now - INVITATION_TTL - protocol::LONGEST as i64);
                s.acceptances.insert(view.id.clone(), accepted);
            })?;
        }
        self.spawn(pending);
        Ok(view)
    }

    /// Revokes a certificate. Returns false if it was already revoked.
    pub fn revoke(&self, serial: &str, reason: &str) -> Result<bool> {
        self.store.write(|s| revoke(s, serial, reason))?
    }

    /// The current CRL (DER).
    pub fn crl(&self) -> Result<Vec<u8>> {
        let (number, revoked) = self.store.read(|s| {
            let revoked: Vec<(String, i64, String)> = s
                .certificates
                .values()
                .filter_map(|c| {
                    c.revoked
                        .as_ref()
                        .map(|r| (c.serial.clone(), r.at, r.reason.clone()))
                })
                .collect();
            (s.crl_number.max(1), revoked)
        });
        self.ca.crl(number, &revoked)
    }

    /// `did-web`: the service's did:web document, fetched from its origin,
    /// lists `key` as an assertion method.
    async fn check_did_web(&self, did: &str, key: &PublicKey) -> Result<()> {
        let doc = self.documents.get(did).await?;
        if !web::assertion_keys(&doc).iter().any(|(_, k)| k == key) {
            bail!("{did}'s assertionMethod doesn't list this key");
        }
        Ok(())
    }

    /// A person's DID lists `key`, now: the result is never used again.
    async fn check_did(&self, did: &str, key: &PublicKey) -> Result<(), Stop> {
        if did.starts_with("did:key:") {
            if did != key.did_key() {
                return refuse(problem::DID_MISMATCH, "a did:key must be the key itself");
            }
            return Ok(());
        }
        let document = match self.documents.get(did).await {
            Ok(document) => document,
            Err(e) => return refuse(problem::DID_UNAVAILABLE, format!("{e:#}")),
        };
        if !web::assertion_keys(&document).iter().any(|(_, k)| k == key) {
            return refuse(
                problem::DID_MISMATCH,
                format!("{did}'s assertionMethod doesn't list this key"),
            );
        }
        Ok(())
    }

    // ---- Codes for wallets ----

    /// Counts a code about to be mailed to `mailbox` for the wallet of
    /// `invitation`. Returns whether it must be a long one, or why it can't
    /// be sent.
    fn count_delivery(&self, invitation: &str, mailbox: &str) -> Result<Result<bool, String>> {
        self.store
            .write(|s| count_delivery(&mut s.deliveries, invitation, mailbox, now_secs()))
    }

    // ---- DIDComm connections ----

    /// Goes on from where the CA stopped: waits again for the wallets of open
    /// invitations. An exchange with a wallet ended with its WebSocket, so an
    /// enrollment in the middle of one needs a new invitation. Call it once,
    /// before serving.
    pub async fn resume(self: &Arc<Self>) -> Result<()> {
        self.expire_checks()?;
        let svc = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(EXPIRE_CHECKS_EVERY).await;
                if let Err(e) = svc.expire_checks() {
                    tracing::error!("could not delete expired checks: {e:#}");
                }
            }
        });
        // Nobody waits for a wallet with a card any more
        let waits = |e: &Enrollment| {
            e.person
                .as_ref()
                .is_some_and(|p| p.card_invitation.is_some())
        };
        if self.store.read(|s| s.enrollments.values().any(waits)) {
            self.store.write(|s| {
                for e in s.enrollments.values_mut().filter(|e| waits(e)) {
                    e.error = Some("the CA restarted before your wallet showed the card".into());
                    if let Some(p) = &mut e.person {
                        p.card_invitation = None;
                    }
                }
            })?;
        }
        let interrupted = |e: &Enrollment| {
            let asked = e.person.as_ref().is_some_and(|p| p.requested && !p.failed);
            e.serial.is_none() && (e.fingerprint.is_some() || asked)
        };
        if self.store.read(|s| s.enrollments.values().any(interrupted)) {
            self.store.write(|s| {
                for e in s.enrollments.values_mut().filter(|e| interrupted(e)) {
                    let why = e.error.take();
                    e.stop(
                        why.as_deref()
                            .unwrap_or("the CA restarted before the certificate was issued"),
                    );
                }
            })?;
        }
        let open = self.agent.restore(now_secs()).await?;
        if !open.is_empty() {
            tracing::info!("waiting again for {} open invitations", open.len());
        }
        for pending in open {
            self.spawn(pending);
        }
        let now = now_secs();
        let kept: Vec<Exchange> = self.store.write(|s| {
            s.exchanges.retain(|_, e| e.until > now);
            s.exchanges.values().cloned().collect()
        })?;
        for exchange in kept {
            let mut conn = Conn::new(self, self.agent.resume(&exchange).await?);
            tokio::spawn(async move {
                conn.settled(&exchange).await;
            });
        }
        Ok(())
    }

    fn spawn(self: &Arc<Self>, pending: Pending) {
        let svc = self.clone();
        let binding = match &pending.enrollment {
            Some(id) => Binding::Enrollment(id.clone()),
            None => Binding::Public,
        };
        tokio::spawn(async move {
            let mut conn = Conn::new(&svc, pending);
            let stop = match conn.run(&binding).await {
                Ok(exchange) => return conn.settled(&exchange).await,
                Err(stop) => stop,
            };
            let (code, comment) = match stop {
                Stop::Refuse(code, comment) => (Some(code), comment),
                Stop::Quiet(comment) => (None, comment),
                Stop::Again(_) => (None, "the wallet started over".into()),
            };
            tracing::info!(
                invitation = conn.invitation_id,
                "enrollment stopped: {comment}"
            );
            if let Binding::Enrollment(id) = &binding {
                let _ = svc.store.write(|s| {
                    let e = s.enrollments.get_mut(id);
                    // Unless a newer invitation took over
                    if let Some(e) = e.filter(|e| {
                        e.serial.is_none() && e.invitation_id.as_ref() == Some(&conn.invitation_id)
                    }) {
                        e.stop(&comment);
                    }
                });
            }
            if let (Some(code), Some(thid)) = (code, conn.thid.clone()) {
                let msg = Message::new(PROBLEM_REPORT, json!({ "code": code, "comment": comment }))
                    .pthid(thid);
                let _ = svc.agent.send_on(&conn.invitation_id, msg).await;
            }
            svc.agent.close(&conn.invitation_id).await;
        });
    }
}

struct Conn {
    svc: Arc<Service>,
    inbox: mpsc::UnboundedReceiver<Inbound>,
    invitation_id: String,
    /// When the invitation stops waiting for a wallet.
    expires: i64,
    our_did: String,
    /// The exchange's thread, once known, for a final problem report.
    thid: Option<String>,
    /// When the exchange ends, once it began: its first message says.
    ends: Option<u64>,
}

/// The request, once checked.
struct Request {
    thid: String,
    profile: Profile,
    identifier: String,
    key_did: String,
    key: PublicKey,
    method: Method,
    renews: Option<CertRecord>,
    /// The offer it asks for, and what the checks for it found.
    offer: Option<Checked>,
    /// For a person without an offer.
    agreement: Option<Acceptance>,
}

struct Checked {
    offer: Offer,
    evidence: Evidence,
}

/// The certificate the person approved, and how.
struct Approval {
    preview: Value,
    planned: Planned,
    message: Message,
}

impl Conn {
    fn new(svc: &Arc<Service>, pending: Pending) -> Self {
        Self {
            svc: svc.clone(),
            inbox: pending.inbox,
            our_did: pending.invitation.did,
            invitation_id: pending.invitation.id,
            expires: pending.expires,
            thid: None,
            ends: None,
        }
    }

    /// Runs the exchange up to its effect, which is saved when this returns.
    async fn run(&mut self, binding: &Binding) -> Result<Exchange, Stop> {
        let mut first = self.next(self.expires).await?;
        loop {
            let done = match first.message.type_.as_str() {
                REQUEST => self.enroll(first, binding).await,
                REVOKE if matches!(binding, Binding::Public) => self.revoke(first).await,
                other => refuse(
                    problem::UNEXPECTED,
                    format!("expected a request, got {other}"),
                ),
            };
            match done {
                Err(Stop::Again(request)) => first = *request,
                done => return done,
            }
        }
    }

    /// Takes the exchange's opening message.
    fn opens(&mut self, msg: &Message, longest: u64) -> Result<(), Stop> {
        self.thid = Some(msg.id.clone());
        self.ends = msg.expires_time;
        protocol::check_lifetime(msg, longest)?;
        if msg.thid.as_ref().is_some_and(|thid| *thid != msg.id) {
            return refuse(problem::UNEXPECTED, "this message starts a thread");
        }
        if msg.pthid.as_ref() != Some(&self.invitation_id) {
            return refuse(problem::UNEXPECTED, "pthid must be the invitation's id");
        }
        Ok(())
    }

    fn deadline(&self) -> i64 {
        self.ends.map_or(self.expires, |ends| ends as i64)
    }

    /// A message of this exchange, which ends with it.
    fn message(&self, type_: &str, body: Value) -> Message {
        let msg = Message::new(type_, body).expires_time(self.deadline() as u64);
        match &self.thid {
            Some(thid) => msg.thid(thid.clone()),
            None => msg,
        }
    }

    async fn enroll(&mut self, inbound: Inbound, binding: &Binding) -> Result<Exchange, Stop> {
        let req = self.check_request(&inbound, binding)?;
        let from = inbound.from;

        // Challenge.
        let nonce = B64URL.encode(rand::random::<[u8; 32]>());
        let ttl = if req.method == Method::EmailCode {
            WALLET_CODE_TTL
        } else {
            CHALLENGE_TTL
        };
        let deadline = (now_secs() + ttl).min(self.deadline());
        let mut body = json!({
            "ca_did": self.svc.agent.did(),
            "nonce": nonce,
            "method": req.method.as_str(),
            "alg": [req.key.alg()],
        });
        if let Some(Checked { offer, .. }) = &req.offer {
            body["offer"] = json!(offer.reference);
            if let Some(document) = &offer.document {
                body["page"] = json!([document]);
            }
        }
        let mut code_hash = None;
        if req.method == Method::EmailCode {
            let email = req.identifier.trim_start_matches("mailto:");
            let long = match self.svc.count_delivery(&self.invitation_id, email)? {
                Ok(long) => long,
                Err(why) => return refuse(problem::PROOFING_FAILED, why),
            };
            let code = if long { long_code() } else { six_digits() };
            code_hash = Some(sha256(&code));
            let ca = web::shown_host(self.svc.agent.did());
            let text = code_email(email, &ca, &req.key.fingerprint(), &code);
            self.svc
                .send_email(email, "Your NotSSL enrollment code", &text)
                .await?;
            body["sent_to"] = json!(email);
        }
        let challenge = self
            .message(CHALLENGE, body)
            .expires_time(deadline.max(0) as u64);
        let mut challenge = self.address(challenge).await?;
        self.svc.agent.sign(&mut challenge)?;
        self.answer(&inbound.message, challenge).await;

        // Response, and proofing.
        let proofs: &[&str] = match &req.renews {
            Some(_) => &[PROOF, PRIOR_PROOF],
            None => &[PROOF],
        };
        let fields: &[&str] = match req.method {
            Method::EmailCode => &["nonce", "code"],
            _ => &["nonce"],
        };
        let mut attempts = 0;
        let mut answered = loop {
            let inbound = self.next(deadline).await?;
            let msg = &inbound.message;
            if msg.type_ == REQUEST && req.method == Method::EmailCode {
                // For a new code. One that can't be sent leaves this one be.
                let mailbox = mailbox(msg.body["identifier"].as_str().unwrap_or_default());
                let allowed = self.svc.store.read(|s| {
                    delivery_allowed(&s.deliveries, &self.invitation_id, &mailbox, now_secs())
                });
                match allowed {
                    Ok(_) => return Err(Stop::Again(Box::new(inbound))),
                    Err(why) => {
                        let report = problem_report(msg, problem::PROOFING_FAILED, &why);
                        self.answer(msg, report).await;
                        continue;
                    }
                }
            }
            if msg.type_ != RESPONSE || msg.thid.as_deref() != Some(&req.thid) {
                return refuse(
                    problem::UNEXPECTED,
                    format!("expected a response in this thread, got {}", msg.type_),
                );
            }
            protocol::check_shape(msg, fields, proofs)?;
            if msg.body["nonce"].as_str() != Some(&nonce) {
                return refuse(problem::INVALID_NONCE, "the nonce isn't the one sent");
            }
            match &req.renews {
                None => check_proof(msg, &from, PROOF, proofs, &req.key_did)?,
                Some(old) => {
                    let signed = check_proof(msg, &from, PROOF, proofs, &req.key_did)
                        .and_then(|()| check_proof(msg, &from, PRIOR_PROOF, proofs, &old.key));
                    if let Err(Stop::Refuse(_, why)) = signed {
                        return refuse(problem::RENEWAL_REFUSED, why);
                    }
                }
            }
            match req.method {
                Method::EmailCode => {
                    let code = msg.body["code"].as_str().unwrap_or_default().trim();
                    if Some(sha256(code)) != code_hash {
                        attempts += 1;
                        if attempts >= MAX_CODE_ATTEMPTS {
                            return refuse(
                                problem::PROOFING_FAILED,
                                "the code was wrong too many times",
                            );
                        }
                        let left = MAX_CODE_ATTEMPTS - attempts;
                        let report = problem_report(
                            msg,
                            problem::WRONG_CODE,
                            &format!("that code isn't right; {left} tries left"),
                        );
                        self.answer(msg, report).await;
                        continue;
                    }
                }
                Method::DidWeb => {
                    if let Err(e) = self.svc.check_did_web(&req.identifier, &req.key).await {
                        return refuse(problem::PROOFING_FAILED, format!("{e:#}"));
                    }
                }
                Method::Enrollment => {
                    let Binding::Enrollment(id) = binding else {
                        unreachable!("enrollment is only chosen for bound invitations")
                    };
                    self.await_confirmation(id, &req, msg).await?;
                }
                Method::Did => self.svc.check_did(&req.identifier, &req.key).await?,
                // The DID has to list the new key too
                Method::Renewal
                    if req.profile == Profile::Participant
                        && req.identifier.starts_with("did:") =>
                {
                    self.svc.check_did(&req.identifier, &req.key).await?
                }
                Method::Renewal => {}
            }
            break inbound.message;
        };

        // Preview, and approval.
        let approval = match &req.offer {
            Some(checked) => {
                let approval = self.approve(&req, checked, &from, &answered).await?;
                answered = approval.message.clone();
                Some(approval)
            }
            None => None,
        };

        // Issue.
        let now = now_secs();
        if now >= self.deadline() {
            return refuse(problem::EXPIRED, "the enrollment has expired");
        }
        let (policy_oid, proofed_at) = match (&req.renews, &approval) {
            (Some(old), _) => (old.policy.clone(), old.proofed_at),
            (None, Some(approval)) => (approval.planned.policies[0].clone(), now),
            (None, None) => (
                policy::for_method(req.method)
                    .expect("a proofing method")
                    .to_string(),
                now,
            ),
        };
        let cap = proofed_at + PROOFING_VALID;
        if cap < now + 24 * 60 * 60 {
            return refuse(
                problem::RENEWAL_REFUSED,
                "this identity was proofed too long ago; enroll again",
            );
        }
        let origin;
        let subject = match req.profile {
            _ if approval.is_some() => {
                Subject::Person(approval.as_ref().map_or(&[], |a| &a.planned.subject))
            }
            Profile::Participant if req.identifier.starts_with("did:") => {
                Subject::Did(&req.identifier)
            }
            Profile::Participant => Subject::Email(req.identifier.trim_start_matches("mailto:")),
            Profile::Agent => {
                origin = web::origin_of(&req.identifier).ok_or_else(|| anyhow!("bad did:web"))?;
                Subject::Service(&origin)
            }
        };
        let validity = match &approval {
            // Exactly what was approved
            Some(approval) => approval.planned.validity()?,
            None => self.svc.ca.validity(Some(cap)),
        };
        let policies = match &approval {
            Some(approval) => approval.planned.policies.clone(),
            None => {
                let level = policy::level(&policy_oid).map(str::to_string);
                std::iter::once(policy_oid.clone()).chain(level).collect()
            }
        };
        let issued = self
            .svc
            .ca
            .issue_valid(&req.key, subject, &policies, validity)
            .context("issue")?;
        let enrollment = match binding {
            Binding::Enrollment(id) => Some(id.clone()),
            Binding::Public => None,
        };
        let record = CertRecord {
            serial: issued.serial.clone(),
            profile: req.profile,
            identifier: req.identifier.clone(),
            key: req.key_did.clone(),
            method: req.method,
            policy: policy_oid.clone(),
            issued: now,
            not_after: issued.not_after,
            proofed_at,
            chain_pem: issued.chain_pem.clone(),
            enrollment: enrollment.clone(),
            acked: false,
            renews: req.renews.as_ref().map(|o| o.serial.clone()),
            revoked: None,
            approved: approval.zip(req.offer).map(|(approval, checked)| Approved {
                offer: checked.offer.reference,
                evidence: checked.evidence,
                preview: approval.preview,
                approval: approval.message,
            }),
            agreement: req.agreement,
        };
        let issue = self
            .message(
                ISSUE,
                json!({ "serial": issued.serial, "not_after": rfc3339(issued.not_after), "assurance": policies.last() }),
            )
            .attach(
                Attachment::base64("chain", issued.chain_pem.as_bytes())
                    .media_type(protocol::CHAIN_MEDIA_TYPE),
            );
        let issue = self.address(issue).await?;
        let exchange = self
            .exchange(&answered, &issue, Some(issued.serial.clone()))
            .await?;
        self.svc.store.write(|s| {
            // Another connection may have got there first
            if let Some(old) = &req.renews {
                if !renewable(s, &old.serial, now) {
                    return refuse(
                        problem::RENEWAL_REFUSED,
                        "that certificate can't be renewed any more",
                    );
                }
            }
            if key_used(s, &req.key_did) {
                return refuse(problem::KEY_REUSED, KEY_USED);
            }
            if let Some(id) = &enrollment {
                match s.enrollments.get_mut(id) {
                    Some(e)
                        if e.serial.is_none()
                            && e.invitation_id.as_ref() == Some(&self.invitation_id)
                            && e.person.as_ref().is_none_or(|p| !p.failed) =>
                    {
                        e.serial = Some(issued.serial.clone());
                        e.error = None;
                    }
                    _ => {
                        return refuse(
                            problem::ENROLLMENT_NOT_FOUND,
                            "this enrollment has its certificate already, or was stopped",
                        )
                    }
                }
            }
            s.certificates.insert(record.serial.clone(), record);
            s.exchanges
                .insert(self.invitation_id.clone(), exchange.clone());
            Ok(())
        })??;
        self.svc.agent.settle(&self.invitation_id);
        self.send(issue).await;
        Ok(exchange)
    }

    /// Shows the wallet the exact certificate and the agreement, and waits
    /// for the person to approve them.
    async fn approve(
        &mut self,
        req: &Request,
        checked: &Checked,
        from: &str,
        response: &Message,
    ) -> Result<Approval, Stop> {
        let (offer, evidence) = (&checked.offer, &checked.evidence);
        let document = &evidence.document;
        let now = now_secs();
        let names = match person::names(document, evidence.name.as_ref(), evidence.card.as_ref()) {
            Ok(names) => names,
            Err(e) => return refuse(problem::PROOFING_FAILED, format!("{e:#}")),
        };
        let longest = now + offer.manifest.certificate.max_days * DAY;
        let card = evidence.card.as_ref().map_or(longest, |c| c.expires);
        let ends = offer::day(&document.expiry_date)?.min(card).min(longest);
        if ends < now + DAY {
            return refuse(
                problem::PROOFING_FAILED,
                "the document or the card expires too soon for a certificate",
            );
        }
        let (not_before, not_after) = self.svc.ca.validity(Some(ends));
        let planned = Planned::new(offer, &names, not_before, not_after);
        let nonce = B64URL.encode(rand::random::<[u8; 32]>());
        let preview = json!(Preview {
            nonce: nonce.clone(),
            offer: offer.reference.clone(),
            certificate: planned.clone(),
            agreement: AgreementRef {
                version: offer.manifest.agreement.version.clone(),
                sha256: offer.manifest.agreement.sha256.clone(),
            },
        });
        let digest = offer::preview_digest(&preview)?;
        let deadline = (now + DAY).min(self.deadline());
        let message = self
            .message(PREVIEW, preview.clone())
            .expires_time(deadline.max(0) as u64)
            .attach(
                Attachment::base64("agreement", person::agreement(offer))
                    .media_type(protocol::AGREEMENT_MEDIA_TYPE),
            );
        let mut message = self.address(message).await?;
        self.svc.agent.sign(&mut message)?;
        self.answer(response, message).await;

        let message = self.next(deadline).await?.message;
        if message.type_ != APPROVAL || message.thid.as_deref() != Some(&req.thid) {
            return refuse(
                problem::UNEXPECTED,
                format!("expected an approval in this thread, got {}", message.type_),
            );
        }
        protocol::check_shape(&message, &["nonce", "preview_sha256"], &[PROOF])?;
        check_proof(&message, from, PROOF, &[PROOF], &req.key_did)?;
        if message.body["nonce"] != nonce.as_str()
            || message.body["preview_sha256"] != digest.as_str()
        {
            return refuse(
                problem::PREVIEW_MISMATCH,
                "that approves another certificate than the one previewed",
            );
        }
        Ok(Approval {
            preview,
            planned,
            message,
        })
    }

    /// After the effect: takes the wallet's `ack` of its certificate, or its
    /// refusal, until the exchange is forgotten. The agent answers retries.
    async fn settled(&mut self, exchange: &Exchange) {
        let svc = self.svc.clone();
        while let Some(inbound) = self.receive(exchange.until).await {
            let msg = &inbound.message;
            let result = match (&exchange.serial, msg.type_.as_str()) {
                (Some(serial), ACK)
                    if msg.thid.as_deref() == Some(&exchange.thid)
                        && protocol::check_shape(msg, &["serial"], &[]).is_ok()
                        && msg.body["serial"].as_str() == Some(serial) =>
                {
                    svc.store.write(|s| {
                        if let Some(c) = s.certificates.get_mut(serial) {
                            c.acked = true;
                        }
                    })
                }
                (Some(serial), PROBLEM_REPORT)
                    if msg.pthid.as_deref() == Some(&exchange.thid)
                        && !svc
                            .store
                            .read(|s| s.certificates.get(serial).is_some_and(|c| c.acked)) =>
                {
                    // The wallet refused the certificate (e.g. chain-mismatch),
                    // so it will never be used.
                    svc.revoke(serial, "cessationOfOperation").map(|_| ())
                }
                (_, PROBLEM_REPORT) => Ok(()),
                _ => {
                    let report = problem_report(
                        msg,
                        problem::UNEXPECTED,
                        "this exchange is finished; start a new one",
                    );
                    self.answer(msg, report).await;
                    Ok(())
                }
            };
            if let Err(e) = result {
                tracing::error!("could not record the wallet's answer: {e:#}");
            }
        }
        if let Err(e) = svc
            .store
            .write(|s| s.exchanges.remove(&self.invitation_id).is_some())
        {
            tracing::warn!("could not forget an exchange: {e:#}");
        }
        svc.agent.close(&self.invitation_id).await;
    }

    /// Checks a `request` and picks the proofing method.
    fn check_request(&mut self, inbound: &Inbound, binding: &Binding) -> Result<Request, Stop> {
        let msg = &inbound.message;
        let thid = msg.id.clone();
        let body = &msg.body;
        let offered = |method: Method| {
            let mut offered = body["proofing"].as_array().into_iter().flatten();
            offered.any(|m| m.as_str() == Some(method.as_str()))
        };
        self.opens(
            msg,
            if offered(Method::Enrollment) {
                protocol::LONGEST_ENROLLMENT
            } else {
                protocol::LONGEST
            },
        )?;
        protocol::check_shape(
            msg,
            &[
                "profile",
                "identifier",
                "key",
                "proofing",
                "renews",
                "offer",
            ],
            &["csr"],
        )?;
        let Ok(profile) = serde_json::from_value::<Profile>(body["profile"].clone()) else {
            return refuse(
                problem::UNSUPPORTED_PROFILE,
                "profile must be participant or agent",
            );
        };
        let identifier = body["identifier"].as_str().unwrap_or_default().to_string();
        let key_did = body["key"].as_str().unwrap_or_default().to_string();
        let key = match (PublicKey::from_did_key(&key_did), profile) {
            (Ok(key @ PublicKey::Ed25519(_)), _) => key,
            (Ok(key @ PublicKey::P256(_)), Profile::Agent) => key,
            (_, Profile::Agent) => {
                return refuse(
                    problem::UNSUPPORTED_KEY,
                    "key must be an Ed25519 or P-256 did:key",
                )
            }
            (_, Profile::Participant) => {
                return refuse(problem::UNSUPPORTED_KEY, "key must be an Ed25519 did:key")
            }
        };
        let Some(csr) = attachment_bytes(msg, "csr") else {
            return refuse(
                problem::INVALID_CSR,
                "a base64 PKCS#10 CSR is needed in the csr attachment",
            );
        };
        match x509::csr_key(&csr) {
            Ok(k) if k == key => {}
            Ok(_) => return refuse(problem::KEY_BINDING, "the CSR's key isn't body.key"),
            Err(e) => return refuse(problem::INVALID_CSR, format!("{e:#}")),
        }
        if !body["offer"].is_null() {
            return self.check_offer(msg, binding, profile, identifier, key_did, key);
        }
        let identifier = match profile {
            Profile::Participant => match identifier.strip_prefix("mailto:").map(str::to_lowercase)
            {
                Some(email) if valid_email(&email) => format!("mailto:{email}"),
                None if valid_did(&identifier) => identifier,
                None if other_method(&identifier) => {
                    return refuse(
                        problem::DID_UNAVAILABLE,
                        "this CA resolves only did:key and did:web",
                    )
                }
                _ => {
                    return refuse(
                        problem::UNSUPPORTED_PROFILE,
                        "a participant's identifier is mailto:<email>, or a did:key or did:web of at most 64 characters",
                    )
                }
            },
            Profile::Agent
                if identifier.starts_with("did:web:") && web::origin_of(&identifier).is_some() =>
            {
                identifier
            }
            Profile::Agent => {
                return refuse(
                    problem::UNSUPPORTED_PROFILE,
                    "an agent's identifier is its did:web",
                )
            }
        };

        let now = now_secs();
        let (method, renews) = match binding {
            Binding::Enrollment(id) => {
                let enrollment = self.svc.enrollment(id);
                if enrollment.as_ref().is_some_and(|e| e.person.is_some()) {
                    return refuse(
                        problem::ENROLLMENT_NOT_FOUND,
                        "this invitation is for one of this CA's offers, but the wallet asked for a certificate with an email: choose the offer in your wallet, or update the wallet if it shows no offers",
                    );
                }
                let ok = enrollment.is_some_and(|e| {
                    e.verified
                        && e.serial.is_none()
                        && e.invitation_id.as_deref() == Some(&self.invitation_id)
                        && msg.pthid.as_deref() == Some(&self.invitation_id)
                        && now <= e.invitation_expires
                        && profile == Profile::Participant
                        && identifier == format!("mailto:{}", e.email)
                });
                if !ok {
                    return refuse(
                        problem::ENROLLMENT_NOT_FOUND,
                        "this invitation is for another enrollment, has expired, or the email isn't the verified one",
                    );
                }
                (Method::Enrollment, None)
            }
            Binding::Public => match body["renews"].as_str() {
                Some(serial) => {
                    match self.svc.store.read(|s| s.certificates.get(serial).cloned()) {
                        Some(old)
                            if self.svc.store.read(|s| renewable(s, serial, now))
                                && old.approved.is_none()
                                && old.profile == profile
                                && old.identifier == identifier =>
                        {
                            (Method::Renewal, Some(old))
                        }
                        _ => {
                            return refuse(
                                problem::RENEWAL_REFUSED,
                                "that certificate can't be renewed for this identity",
                            )
                        }
                    }
                }
                None => match profile {
                    Profile::Agent if offered(Method::DidWeb) => (Method::DidWeb, None),
                    Profile::Agent => {
                        return refuse(problem::PROOFING_FAILED, "an agent is proofed by did-web")
                    }
                    Profile::Participant if identifier.starts_with("did:") => {
                        if !offered(Method::Did) {
                            return refuse(
                                problem::PROOFING_FAILED,
                                "a DID is proofed by the did method",
                            );
                        }
                        (Method::Did, None)
                    }
                    Profile::Participant if offered(Method::EmailCode) => (Method::EmailCode, None),
                    Profile::Participant if offered(Method::Enrollment) => {
                        return refuse(
                            problem::ENROLLMENT_NOT_FOUND,
                            format!(
                            "start a web enrollment at {}/enroll and use the invitation it shows",
                            self.svc.origin
                        ),
                        )
                    }
                    Profile::Participant => {
                        return refuse(
                            problem::PROOFING_FAILED,
                            "none of the requested proofing methods is offered",
                        )
                    }
                },
            },
        };

        if self.svc.store.read(|s| key_used(s, &key_did)) {
            return refuse(problem::KEY_REUSED, KEY_USED);
        }
        // A person accepted the agreement on the website, or for the
        // certificate they renew if it hasn't changed since. The policy has
        // no agreement for services.
        let agreement = match binding {
            Binding::Enrollment(id) => self.svc.enrollment(id).and_then(|e| e.agreement),
            Binding::Public => self
                .svc
                .store
                .read(|s| s.acceptances.get(&self.invitation_id).cloned()),
        };
        let earlier = renews.as_ref().and_then(|old| old.agreement.clone());
        let agreement = agreement.or(earlier.filter(is_current));
        if profile == Profile::Participant && agreement.is_none() {
            return refuse(
                problem::PROOFING_FAILED,
                format!(
                    "accept the subscriber agreement at {}/wallet and use the invitation it shows then",
                    self.svc.origin
                ),
            );
        }
        Ok(Request {
            thid,
            profile,
            identifier,
            key_did,
            key,
            method,
            renews,
            offer: None,
            agreement,
        })
    }

    /// Checks the rest of a `request` for an offer. It takes the checks made
    /// on the page: they count for this request only.
    fn check_offer(
        &self,
        msg: &Message,
        binding: &Binding,
        profile: Profile,
        identifier: String,
        key_did: String,
        key: PublicKey,
    ) -> Result<Request, Stop> {
        let body = &msg.body;
        let now = now_secs();
        let offer = self
            .svc
            .offer(body["offer"]["id"].as_str().unwrap_or_default());
        let Some(offer) = offer.ok().filter(|o| o.is_open(now)) else {
            return refuse(problem::UNSUPPORTED_OFFER, "this CA has no such offer");
        };
        if body["offer"] != json!(offer.reference) {
            return refuse(problem::OFFER_CHANGED, "that isn't the current offer");
        }
        if !body["renews"].is_null() {
            return refuse(
                problem::RENEWAL_REFUSED,
                "this certificate isn't renewed; start on the website again",
            );
        }
        if profile != Profile::Participant || identifier != key_did {
            return refuse(
                problem::UNSUPPORTED_PROFILE,
                "with this offer, the profile is participant and the identifier is the key",
            );
        }
        let mut proofing = body["proofing"].as_array().into_iter().flatten();
        if !proofing.any(|m| m == Method::Enrollment.as_str()) {
            return refuse(
                problem::PROOFING_FAILED,
                "this offer needs the enrollment method",
            );
        }
        if self.svc.store.read(|s| key_used(s, &key_did)) {
            return refuse(problem::KEY_REUSED, KEY_USED);
        }
        let missing = || {
            refuse(
                problem::ENROLLMENT_NOT_FOUND,
                format!(
                    "start at {} and use the invitation it shows",
                    person::page(&self.svc.origin, offer)
                ),
            )
        };
        let Binding::Enrollment(id) = binding else {
            return missing();
        };
        let checked = self.svc.store.write(|s| {
            let e = s.enrollments.get_mut(id)?;
            let ours = e.serial.is_none()
                && e.invitation_id.as_ref() == Some(&self.invitation_id)
                && now <= e.invitation_expires;
            let p = e.person.as_mut().filter(|_| ours)?;
            let evidence = p.usable(now)?;
            p.requested = true;
            Some((p.offer.clone(), evidence))
        })?;
        let Some((shown, evidence)) = checked else {
            return missing();
        };
        if shown != offer.reference {
            return refuse(
                problem::OFFER_CHANGED,
                "the offer changed since the checks; start again",
            );
        }
        Ok(Request {
            thid: msg.id.clone(),
            profile,
            identifier,
            key_did,
            key,
            method: Method::Enrollment,
            renews: None,
            offer: Some(Checked {
                offer: offer.clone(),
                evidence,
            }),
            agreement: None,
        })
    }

    /// `enrollment`: shows the key's fingerprint on the website and waits
    /// for the person to confirm it there, until the exchange ends.
    async fn await_confirmation(
        &mut self,
        id: &str,
        req: &Request,
        response: &Message,
    ) -> Result<(), Stop> {
        let fp = req.key.fingerprint();
        let current = self.svc.store.write(|s| {
            let e = s.enrollments.get_mut(id);
            let Some(e) = e.filter(|e| e.invitation_id.as_ref() == Some(&self.invitation_id))
            else {
                return false;
            };
            e.pending_key = Some(req.key_did.clone());
            e.fingerprint = Some(fp.clone());
            e.confirmed = false;
            true
        })?;
        if !current {
            return refuse(
                problem::ENROLLMENT_NOT_FOUND,
                "a newer invitation replaced this one",
            );
        }
        let status = self.message(STATUS, json!({ "state": "pending", "fingerprint": fp }));
        let status = self.address(status).await?;
        self.answer(response, status).await;
        loop {
            let e = self.svc.enrollment(id);
            let e = e.filter(|e| e.invitation_id.as_ref() == Some(&self.invitation_id));
            let Some(e) = e else {
                return refuse(
                    problem::NOT_CONFIRMED,
                    "a newer invitation replaced this one",
                );
            };
            if e.confirmed && e.pending_key.as_deref() == Some(&req.key_did) {
                return Ok(());
            }
            if now_secs() >= self.deadline() {
                return refuse(
                    problem::NOT_CONFIRMED,
                    "the key wasn't confirmed on the website in time",
                );
            }
            // A message from the wallet while waiting ends the exchange.
            if let Ok(inbound) = self.inbox.try_recv() {
                let inbound = self.check(inbound)?;
                return refuse(
                    problem::UNEXPECTED,
                    format!(
                        "unexpected {} while waiting for confirmation",
                        inbound.message.type_
                    ),
                );
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// `revoke`, signed by the certificate's key.
    async fn revoke(&mut self, inbound: Inbound) -> Result<Exchange, Stop> {
        let msg = &inbound.message;
        self.opens(msg, protocol::LONGEST)?;
        protocol::check_shape(msg, &["serial", "reason"], &[PROOF])?;
        let serial = msg.body["serial"].as_str().unwrap_or_default().to_string();
        let reason = msg.body["reason"]
            .as_str()
            .unwrap_or("unspecified")
            .to_string();
        let cert = self
            .svc
            .store
            .read(|s| s.certificates.get(&serial).cloned());
        let Some(cert) = cert else {
            return refuse(
                problem::KEY_BINDING,
                "this wallet has no such certificate here",
            );
        };
        if let Err(Stop::Refuse(..)) = check_proof(msg, &inbound.from, PROOF, &[PROOF], &cert.key) {
            // The same answer: it doesn't say which serials exist
            return refuse(
                problem::KEY_BINDING,
                "this wallet has no such certificate here",
            );
        }
        let ack = self.message(ACK, json!({ "serial": serial }));
        let ack = self.address(ack).await?;
        let exchange = self.exchange(msg, &ack, None).await?;
        self.svc.store.write(|s| {
            revoke(s, &serial, &reason)?;
            s.exchanges
                .insert(self.invitation_id.clone(), exchange.clone());
            anyhow::Ok(())
        })??;
        self.svc.agent.settle(&self.invitation_id);
        self.send(ack).await;
        Ok(exchange)
    }

    async fn receive(&mut self, deadline: i64) -> Option<Inbound> {
        let wait = Duration::from_secs(deadline.saturating_sub(now_secs()).max(0) as u64);
        tokio::time::timeout(wait, self.inbox.recv())
            .await
            .ok()
            .flatten()
    }

    /// The next message, or a stop at `deadline`, on a problem report or
    /// when the wallet declines.
    async fn next(&mut self, deadline: i64) -> Result<Inbound, Stop> {
        match self.receive(deadline).await {
            None => refuse(problem::EXPIRED, "timed out waiting for the wallet"),
            Some(inbound) => self.check(inbound),
        }
    }

    fn check(&mut self, inbound: Inbound) -> Result<Inbound, Stop> {
        let msg = &inbound.message;
        if msg.type_ == PROBLEM_REPORT {
            return Err(Stop::Quiet(format!(
                "problem report from the wallet: {}",
                msg.body
            )));
        }
        let opening = matches!(msg.type_.as_str(), REQUEST | REVOKE);
        if self.thid.is_none() {
            self.thid = Some(msg.thread_id().to_string());
        }
        let ends = if opening { None } else { self.ends };
        protocol::check_envelope(msg, now_secs(), ends)?;
        if !msg
            .to
            .iter()
            .flatten()
            .any(|to| same_did(to, &self.our_did))
        {
            return refuse(problem::UNEXPECTED, "the message is for another connection");
        }
        if msg.type_ == DECLINE && msg.thid.is_some() && msg.thid == self.thid {
            protocol::check_shape(msg, &["reason"], &[])?;
            return Err(Stop::Quiet("the wallet declined".into()));
        }
        Ok(inbound)
    }

    async fn address(&self, msg: Message) -> Result<Message, Stop> {
        Ok(self.svc.agent.address(&self.invitation_id, msg).await?)
    }

    /// What to save with this exchange's effect, with the answer to `to`.
    async fn exchange(
        &self,
        to: &Message,
        answer: &Message,
        serial: Option<String>,
    ) -> Result<Exchange, Stop> {
        let until = self.deadline() + RECEIPT_TTL;
        let agent = &self.svc.agent;
        Ok(agent
            .exchange(&self.invitation_id, to, answer, serial, until)
            .await?)
    }

    /// Sends the answer to the wallet's message `to`, and keeps it for a
    /// retry.
    async fn answer(&self, to: &Message, answer: Message) {
        self.svc.agent.answered(&self.invitation_id, to, &answer);
        self.send(answer).await;
    }

    /// A wallet that isn't there now can ask again.
    async fn send(&self, msg: Message) {
        if let Err(e) = self.svc.agent.send_on(&self.invitation_id, msg).await {
            tracing::info!(
                invitation = self.invitation_id,
                "could not reach the wallet: {e:#}"
            );
        }
    }
}

/// Whether a certificate can be renewed at `now`: once, while it is good.
fn renewable(s: &State, serial: &str, now: i64) -> bool {
    s.certificates
        .get(serial)
        .is_some_and(|old| old.revoked.is_none() && old.not_after > now)
        && !s
            .certificates
            .values()
            .any(|c| c.acked && c.renews.as_deref() == Some(serial))
}

const KEY_USED: &str = "this key was certified before; use a new one";

/// Whether `key` was ever certified, for anyone: also in a certificate that
/// was revoked or has ended.
fn key_used(s: &State, key: &str) -> bool {
    s.certificates.values().any(|c| c.key == key)
}

/// Revokes a certificate. Returns false if it was already revoked.
fn revoke(s: &mut State, serial: &str, reason: &str) -> Result<bool> {
    let known = ca::REASONS.contains(&reason);
    let cert = s
        .certificates
        .get_mut(serial)
        .ok_or_else(|| anyhow!("no certificate {serial}"))?;
    if cert.revoked.is_some() {
        return Ok(false);
    }
    cert.revoked = Some(Revocation {
        at: now_secs(),
        reason: if known { reason } else { "unspecified" }.into(),
    });
    s.crl_number += 1;
    Ok(true)
}

/// The address in a participant's identifier, as it is certified.
fn mailbox(identifier: &str) -> String {
    identifier
        .strip_prefix("mailto:")
        .unwrap_or_default()
        .to_lowercase()
}

/// Whether another code for `mailbox` must be a long one, or why it can't
/// be sent now. One connection can't use up what another needs, short of
/// the last limit.
fn delivery_allowed(
    deliveries: &[Delivery],
    invitation: &str,
    mailbox: &str,
    now: i64,
) -> Result<bool, String> {
    let recent: Vec<&Delivery> = deliveries
        .iter()
        .filter(|d| d.mailbox == mailbox && d.at > now - DELIVERY_WINDOW)
        .collect();
    let ours: Vec<i64> = recent
        .iter()
        .filter(|d| d.invitation == invitation)
        .map(|d| d.at)
        .collect();
    if ours.iter().any(|at| *at > now - DELIVERY_PAUSE) {
        return Err("wait a minute before asking for another code".into());
    }
    if ours.len() >= CONNECTION_DELIVERIES || recent.len() >= MAILBOX_DELIVERIES {
        return Err(
            "no more codes can be sent now; try again in an hour, or enroll on the website".into(),
        );
    }
    Ok(recent.len() >= SHORT_CODES)
}

fn count_delivery(
    deliveries: &mut Vec<Delivery>,
    invitation: &str,
    mailbox: &str,
    now: i64,
) -> Result<bool, String> {
    deliveries.retain(|d| d.at > now - DELIVERY_WINDOW);
    let long = delivery_allowed(deliveries, invitation, mailbox, now)?;
    deliveries.push(Delivery {
        mailbox: mailbox.into(),
        invitation: invitation.into(),
        at: now,
    });
    Ok(long)
}

/// The person compares the CA and the key with what their wallet shows: a
/// site that passes a request on to this CA can't make both match.
fn code_email(email: &str, ca: &str, fingerprint: &str, code: &str) -> String {
    format!(
        "A wallet asked NotSSL for a CAWG certificate for {email}.\n\n\
         Certificate authority: {ca}\n\
         Key fingerprint: {fingerprint}\n\n\
         Enter this code only in a wallet that shows the same certificate authority and the same key fingerprint:\n\n\
         {code}\n\n\
         It expires in 10 minutes. If your wallet shows anything else, or you didn't ask for this, ignore this email and don't give the code to anyone."
    )
}

/// Checks the proof in attachment `id` was made by `expected_did` (a
/// did:key). `required` are all the proofs the message must have.
fn check_proof(
    msg: &Message,
    from: &str,
    id: &str,
    required: &[&str],
    expected_did: &str,
) -> Result<(), Stop> {
    match proof::verify(msg, from, id, required) {
        Ok(key) if key.did_key() == expected_did => Ok(()),
        Ok(key) => refuse(
            problem::KEY_BINDING,
            format!("the {id} is by {}, not {expected_did}", key.did_key()),
        ),
        Err(e) => refuse(problem::KEY_BINDING, format!("{e:#}")),
    }
}

fn attachment_bytes(msg: &Message, id: &str) -> Option<Vec<u8>> {
    decode_base64(msg.attachment(id)?.data["base64"].as_str()?)
}

/// Attachments come in base64url or, from some agents, standard base64.
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    let url = text.replace('+', "-").replace('/', "_");
    B64URL.decode(url).ok()
}

/// The fingerprint shown on the website and in the wallet, of a did:key.
pub fn fingerprint(did_key: &str) -> String {
    PublicKey::from_did_key(did_key)
        .map(|key| key.fingerprint())
        .unwrap_or_default()
}

pub fn valid_email(email: &str) -> bool {
    let Some((user, domain)) = email.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !email
            .chars()
            .any(|c| c.is_whitespace() || "<>\"".contains(c))
        && email.len() <= 254
}

/// Whether a person's certificate can name `did`: of a method this CA
/// resolves, without a path, query or fragment, and short enough for a
/// common name.
pub fn valid_did(did: &str) -> bool {
    let known = PublicKey::from_did_key(did).is_ok()
        || (did.starts_with("did:web:") && web::did_json_url(did).is_some());
    let plain = |c: char| c.is_ascii_alphanumeric() || ".-_:%".contains(c);
    known && did.len() <= 64 && did.chars().all(plain)
}

/// A DID of a method that this CA doesn't resolve.
fn other_method(identifier: &str) -> bool {
    let method = identifier
        .strip_prefix("did:")
        .and_then(|d| d.split_once(':'));
    method.is_some_and(|(method, _)| !method.is_empty() && method != "key" && method != "web")
}

/// The acceptance, now, of the agreement with this digest.
fn accept(sha256: &str) -> Result<Acceptance> {
    let accepted = Acceptance {
        version: AGREEMENT_VERSION.into(),
        sha256: sha256.into(),
        at: now_secs(),
    };
    if !is_current(&accepted) {
        bail!("read and accept the current subscriber agreement first");
    }
    Ok(accepted)
}

fn is_current(accepted: &Acceptance) -> bool {
    accepted.version == AGREEMENT_VERSION && accepted.sha256 == offer::digest(AGREEMENT)
}

fn six_digits() -> String {
    format!("{:06}", rand::thread_rng().gen_range(0..1_000_000))
}

/// 128 random bits in base32: too many to guess, for a mailbox that already
/// got its share of short codes.
fn long_code() -> String {
    const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = rand::random::<u128>();
    // 26 digits of 5 bits, the last of them padded
    (0..26)
        .map(|n| {
            let digit = if n < 25 {
                bits >> (123 - 5 * n)
            } else {
                bits << 2
            };
            BASE32[(digit & 31) as usize] as char
        })
        .collect()
}

fn sha256(s: &str) -> String {
    B64URL.encode(Sha256::digest(s.as_bytes()))
}

pub fn rfc3339(unix: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_deliveries_are_limited() {
        let mut sent = vec![];
        let mut send = |conn: &str, now| count_delivery(&mut sent, conn, "a@b.example", now);
        // One connection: a minute apart, and three an hour
        assert_eq!(send("one", 1000), Ok(false));
        assert!(send("one", 1059).is_err());
        assert_eq!(send("one", 1060), Ok(false));
        assert_eq!(send("one", 1120), Ok(false));
        assert!(send("one", 1180).is_err());
        // Others still get codes, but long ones, up to ten in all
        for n in 0..7 {
            assert_eq!(send(&format!("other {n}"), 1200), Ok(true));
        }
        assert!(send("last", 1200).is_err());
        assert_eq!(send("last", 1120 + DELIVERY_WINDOW), Ok(true));
        assert_eq!(
            count_delivery(&mut sent, "last", "c@d.example", 1200),
            Ok(false)
        );
    }

    #[test]
    fn dids_are_checked() {
        let key = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
        for good in [key, "did:web:pat.example", "did:web:pat.example:me"] {
            assert!(valid_did(good), "{good}");
        }
        let long = format!("did:web:{}.example", "a".repeat(60));
        for bad in [
            "did:key:z6Mk",
            "did:peer:2.Ez6LS",
            "did:web:",
            "did:web:pat.example/me",
            "did:web:pat.example#key",
            "did:web:pat.example?a=b",
            "did:web:pat example",
            &long,
        ] {
            assert!(!valid_did(bad), "{bad}");
        }
    }

    #[test]
    fn long_codes_are_base32() {
        let code = long_code();
        assert_eq!(code.len(), 26);
        assert!(code
            .chars()
            .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c)));
        assert_ne!(code, long_code());
    }
}
