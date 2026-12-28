//! The CA's side of CAWG Certificate Enrollment 1.0, and the web
//! enrollment that the `enrollment` proofing method relies on.
//!
//! Each invitation runs one connection task: it waits for a `request` (or
//! a `revoke`), sends a `challenge`, checks the signed `response` and the
//! proofing, issues, and waits for the `ack`.

use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64URL},
    Engine as _,
};
use owt_agent::protocols::problem_report;
use owt_didcomm::{Attachment, Message};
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
    protocol::{
        self, problem, Method, Profile, ACK, CHALLENGE, ISSUE, PROBLEM_REPORT, REQUEST, RESPONSE,
        REVOKE, STATUS,
    },
    store::Email,
    store::{CertRecord, Enrollment, Revocation, Store},
    x509,
};

/// How long an invitation waits for a wallet.
pub const INVITATION_TTL: i64 = 15 * 60;
/// How long a code entered on the website lasts.
pub const EMAIL_CODE_TTL: i64 = 24 * 60 * 60;
/// How long a challenge stays open (`email-code`: longer, to find the email).
/// The wallet waits on its WebSocket, which Cloud Run cuts after an hour.
pub const CHALLENGE_TTL: i64 = 15 * 60;
pub const WALLET_CODE_TTL: i64 = 55 * 60;
/// How long the person has to confirm the fingerprint on the website.
pub const CONFIRM_TTL: i64 = 15 * 60;
pub const ACK_TTL: i64 = 5 * 60;
pub const MAX_CODE_ATTEMPTS: u32 = 5;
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
    http: reqwest::Client,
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
}

impl<E: Into<anyhow::Error>> From<E> for Stop {
    fn from(e: E) -> Self {
        Stop::Quiet(format!("{:#}", e.into()))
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
    ) -> Arc<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("HTTP client");
        Arc::new(Self {
            agent,
            ca,
            store,
            origin: origin.trim_end_matches('/').to_string(),
            resend,
            http,
        })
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
    pub fn ca_service(roots: &[String], origin: &str) -> Value {
        json!({
            "roots": roots,
            "profiles": ["participant", "agent"],
            "proofing": ["enrollment", "email-code", "did-web"],
            "protocol": protocol::PIURI,
            "crl": format!("{}/crl", origin.trim_end_matches('/')),
            "policies": {
                policy::WEB_ENROLLMENT: "enrollment",
                policy::EMAIL_CODE: "email-code",
                policy::DID_WEB: "did-web",
            }
        })
    }

    // ---- Web enrollment ----

    /// Starts a web enrollment for `email` and mails it a code.
    pub async fn create_enrollment(&self, email: &str) -> Result<String> {
        let email = email.trim().to_lowercase();
        if !valid_email(&email) {
            bail!("enter a valid email address");
        }
        let id = uuid::Uuid::new_v4().to_string();
        let enrollment = Enrollment {
            id: id.clone(),
            email,
            created: now_secs(),
            code_hash: None,
            code_expires: 0,
            code_attempts: 0,
            verified: false,
            invitation_id: None,
            invitation_expires: 0,
            pending_key: None,
            fingerprint: None,
            confirmed: false,
            serial: None,
            error: None,
        };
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
            if e.verified {
                bail!("this email is already verified");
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
        if !e.verified {
            bail!("verify your email first");
        }
        if e.serial.is_some() {
            bail!("a certificate was already issued for this enrollment");
        }
        let pending = self
            .agent
            .invite(
                "Get a NotSSL CAWG certificate for your verified email",
                now_secs() + INVITATION_TTL,
                Some(id.to_string()),
            )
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

    /// A public invitation, for any wallet.
    pub async fn invite_public(self: &Arc<Self>) -> Result<InvitationView> {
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
        self.spawn(pending);
        Ok(view)
    }

    /// Revokes a certificate. Returns false if it was already revoked.
    pub fn revoke(&self, serial: &str, reason: &str) -> Result<bool> {
        let reason = if ca::REASONS.contains(&reason) {
            reason
        } else {
            "unspecified"
        };
        self.store.write(|s| {
            let cert = s
                .certificates
                .get_mut(serial)
                .ok_or_else(|| anyhow!("no certificate {serial}"))?;
            if cert.revoked.is_some() {
                return Ok(false);
            }
            cert.revoked = Some(Revocation {
                at: now_secs(),
                reason: reason.into(),
            });
            s.crl_number += 1;
            Ok(true)
        })?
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
        let url = web::did_json_url(did).ok_or_else(|| anyhow!("not a did:web"))?;
        let doc: Value = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .with_context(|| format!("fetch {url}"))?
            .json()
            .await
            .with_context(|| format!("{url} is not a DID document"))?;
        if doc["id"] != did {
            bail!("{url} is the document of {}, not {did}", doc["id"]);
        }
        let multibase = key.multibase();
        let methods = doc["verificationMethod"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let resolve = |id: &str| -> Option<Value> {
            let abs = if id.starts_with('#') {
                format!("{did}{id}")
            } else {
                id.to_string()
            };
            methods
                .iter()
                .find(|m| {
                    m["id"]
                        .as_str()
                        .is_some_and(|mid| mid == abs || format!("{did}{mid}") == abs)
                })
                .cloned()
        };
        let matches = |vm: &Value| {
            vm["publicKeyMultibase"].as_str() == Some(&multibase)
                || key.matches_jwk(&vm["publicKeyJwk"])
        };
        let listed =
            doc["assertionMethod"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|entry| match entry {
                    Value::String(id) => {
                        id.starts_with(&format!("did:key:{multibase}"))
                            || resolve(id).is_some_and(|vm| matches(&vm))
                    }
                    Value::Object(_) => matches(entry),
                    _ => false,
                });
        if !listed {
            bail!("{did}'s assertionMethod doesn't list this key");
        }
        Ok(())
    }

    // ---- DIDComm connections ----

    /// Goes on from where the CA stopped: waits again for the wallets of open
    /// invitations. An exchange with a wallet ended with its WebSocket, so an
    /// enrollment in the middle of one needs a new invitation. Call it once,
    /// before serving.
    pub async fn resume(self: &Arc<Self>) -> Result<()> {
        let interrupted = |e: &Enrollment| e.serial.is_none() && e.fingerprint.is_some();
        if self.store.read(|s| s.enrollments.values().any(interrupted)) {
            self.store.write(|s| {
                for e in s.enrollments.values_mut().filter(|e| interrupted(e)) {
                    e.pending_key = None;
                    e.fingerprint = None;
                    e.confirmed = false;
                    e.error.get_or_insert_with(|| {
                        "the CA restarted before the certificate was issued".into()
                    });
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
        Ok(())
    }

    fn spawn(self: &Arc<Self>, pending: Pending) {
        let svc = self.clone();
        let binding = match pending.enrollment {
            Some(id) => Binding::Enrollment(id),
            None => Binding::Public,
        };
        tokio::spawn(async move {
            let mut conn = Conn {
                svc: svc.clone(),
                inbox: pending.inbox,
                invitation_id: pending.invitation.id,
                expires: pending.expires,
                thid: None,
            };
            if let Err(stop) = conn.run(&binding).await {
                let (code, comment) = match stop {
                    Stop::Refuse(code, comment) => (Some(code), comment),
                    Stop::Quiet(comment) => (None, comment),
                };
                tracing::info!(
                    invitation = conn.invitation_id,
                    "enrollment stopped: {comment}"
                );
                if let Binding::Enrollment(id) = &binding {
                    let _ = svc.store.write(|s| {
                        if let Some(e) = s.enrollments.get_mut(id) {
                            if e.serial.is_none() {
                                e.error = Some(comment.clone());
                            }
                        }
                    });
                }
                if let (Some(code), Some(thid)) = (code, conn.thid.clone()) {
                    let msg =
                        Message::new(PROBLEM_REPORT, json!({ "code": code, "comment": comment }))
                            .pthid(thid);
                    let _ = svc.agent.send_on(&conn.invitation_id, msg).await;
                }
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
    /// The exchange's thread, once known, for a final problem report.
    thid: Option<String>,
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
}

impl Conn {
    async fn run(&mut self, binding: &Binding) -> Result<(), Stop> {
        let first = self.next(self.expires).await?;
        match first.message.type_.as_str() {
            REQUEST => self.enroll(first, binding).await,
            REVOKE if matches!(binding, Binding::Public) => self.revoke(first).await,
            other => {
                self.thid = Some(
                    first
                        .message
                        .thid
                        .clone()
                        .unwrap_or_else(|| first.message.id.clone()),
                );
                refuse(
                    problem::UNEXPECTED,
                    format!("expected a request, got {other}"),
                )
            }
        }
    }

    async fn enroll(&mut self, inbound: Inbound, binding: &Binding) -> Result<(), Stop> {
        let req = self.check_request(&inbound, binding)?;
        let from = inbound.from;

        // Challenge.
        let nonce = B64URL.encode(rand::random::<[u8; 32]>());
        let ttl = if req.method == Method::EmailCode {
            WALLET_CODE_TTL
        } else {
            CHALLENGE_TTL
        };
        let deadline = now_secs() + ttl;
        let mut body =
            json!({ "nonce": nonce, "method": req.method.as_str(), "alg": [req.key.alg()] });
        let mut code_hash = None;
        if req.method == Method::EmailCode {
            let email = req.identifier.trim_start_matches("mailto:");
            let code = six_digits();
            code_hash = Some(sha256(&code));
            self.svc.send_email(
                email,
                "Your NotSSL enrollment code",
                &format!(
                    "A wallet asked NotSSL for a CAWG certificate for {email}.\n\nIf that was you, enter this code in your wallet: {code}\n\nIt expires in 55 minutes. If it wasn't you, ignore this email."
                ),
            )
            .await?;
            body["sent_to"] = json!(email);
        }
        let challenge = Message::new(CHALLENGE, body)
            .thid(req.thid.clone())
            .expires_time(deadline as u64);
        self.send(challenge).await?;

        // Response, and proofing.
        let mut attempts = 0;
        loop {
            let inbound = self.next(deadline).await?;
            let msg = &inbound.message;
            if msg.type_ != RESPONSE || msg.thid.as_deref() != Some(&req.thid) {
                return refuse(
                    problem::UNEXPECTED,
                    format!("expected a response in this thread, got {}", msg.type_),
                );
            }
            if msg.body["nonce"].as_str() != Some(&nonce) {
                return refuse(problem::INVALID_NONCE, "the nonce isn't the one sent");
            }
            check_proof(msg, &from, PROOF, &req.key_did)?;
            if let Some(old) = &req.renews {
                check_proof(msg, &from, PRIOR_PROOF, &old.key)?;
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
                        self.send(report).await?;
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
                    self.await_confirmation(id, &req).await?;
                }
                Method::Renewal => {}
            }
            break;
        }

        // Issue.
        let now = now_secs();
        let (policy_oid, proofed_at) = match &req.renews {
            Some(old) => (old.policy.clone(), old.proofed_at),
            None => (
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
            Profile::Participant => Subject::Email(req.identifier.trim_start_matches("mailto:")),
            Profile::Agent => {
                origin = web::origin_of(&req.identifier).ok_or_else(|| anyhow!("bad did:web"))?;
                Subject::Service(&origin)
            }
        };
        let issued = self
            .svc
            .ca
            .issue(&req.key, subject, &policy_oid, Some(cap))
            .map_err(|e| Stop::Quiet(format!("issue: {e:#}")))?;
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
        };
        self.svc.store.write(|s| {
            s.certificates.insert(record.serial.clone(), record);
            if let Some(e) = enrollment.as_ref().and_then(|id| s.enrollments.get_mut(id)) {
                e.serial = Some(issued.serial.clone());
                e.error = None;
            }
        })?;
        let issue = Message::new(
            ISSUE,
            json!({ "serial": issued.serial, "not_after": rfc3339(issued.not_after), "assurance": policy_oid }),
        )
        .thid(req.thid.clone())
        .attach(
            Attachment::base64("chain", issued.chain_pem.as_bytes())
                .media_type(protocol::CHAIN_MEDIA_TYPE),
        );
        self.send(issue).await?;

        // Ack.
        match self.next(now_secs() + ACK_TTL).await {
            Ok(inbound)
                if inbound.message.type_ == ACK
                    && inbound.message.body["serial"].as_str() == Some(&issued.serial) =>
            {
                self.svc.store.write(|s| {
                    if let Some(c) = s.certificates.get_mut(&issued.serial) {
                        c.acked = true;
                    }
                })?;
                if let Some(old) = &req.renews {
                    self.svc.revoke(&old.serial, "superseded")?;
                }
                Ok(())
            }
            Ok(inbound) => refuse(
                problem::UNEXPECTED,
                format!("expected an ack, got {}", inbound.message.type_),
            ),
            Err(Stop::Quiet(reason)) if reason.starts_with("problem report") => {
                // The wallet refused the certificate (e.g. chain-mismatch),
                // so it will never be used.
                self.svc.revoke(&issued.serial, "cessationOfOperation")?;
                Err(Stop::Quiet(reason))
            }
            Err(stop) => Err(stop),
        }
    }

    /// Checks a `request` and picks the proofing method.
    fn check_request(&mut self, inbound: &Inbound, binding: &Binding) -> Result<Request, Stop> {
        let msg = &inbound.message;
        let thid = msg.id.clone();
        self.thid = Some(thid.clone());
        let body = &msg.body;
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
        let proofing: Vec<Method> = body["proofing"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| serde_json::from_value(m.clone()).ok())
            .collect();

        let identifier = match profile {
            Profile::Participant => match identifier.strip_prefix("mailto:").map(str::to_lowercase)
            {
                Some(email) if valid_email(&email) => format!("mailto:{email}"),
                _ => {
                    return refuse(
                        problem::UNSUPPORTED_PROFILE,
                        "a participant's identifier is mailto:<email>",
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
                let ok = self.svc.enrollment(id).is_some_and(|e| {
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
                Some(serial) => match self.svc.store.read(|s| s.certificates.get(serial).cloned()) {
                    Some(old) if old.revoked.is_none() && old.not_after > now && old.profile == profile && old.identifier == identifier => {
                        (Method::Renewal, Some(old))
                    }
                    _ => return refuse(problem::RENEWAL_REFUSED, "that certificate can't be renewed for this identity"),
                },
                None => match profile {
                    Profile::Agent => (Method::DidWeb, None),
                    Profile::Participant if proofing.contains(&Method::EmailCode) => (Method::EmailCode, None),
                    Profile::Participant if proofing.contains(&Method::Enrollment) => {
                        return refuse(
                            problem::ENROLLMENT_NOT_FOUND,
                            format!("start a web enrollment at {}/enroll and use the invitation it shows", self.svc.origin),
                        )
                    }
                    Profile::Participant => return refuse(problem::PROOFING_FAILED, "none of the requested proofing methods is offered"),
                },
            },
        };

        if self.svc.store.read(|s| {
            s.certificates
                .values()
                .any(|c| c.key == key_did && c.identifier != identifier)
        }) {
            return refuse(
                problem::KEY_REUSED,
                "this key is certified for another identity",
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
        })
    }

    /// `enrollment`: shows the key's fingerprint on the website and waits
    /// for the person to confirm it there.
    async fn await_confirmation(&mut self, id: &str, req: &Request) -> Result<(), Stop> {
        let fp = fingerprint(&req.key_did);
        self.svc.store.write(|s| {
            if let Some(e) = s.enrollments.get_mut(id) {
                e.pending_key = Some(req.key_did.clone());
                e.fingerprint = Some(fp.clone());
                e.confirmed = false;
            }
        })?;
        let status = Message::new(STATUS, json!({ "state": "pending", "fingerprint": fp }))
            .thid(req.thid.clone());
        self.send(status).await?;
        let deadline = now_secs() + CONFIRM_TTL;
        loop {
            if self
                .svc
                .enrollment(id)
                .is_some_and(|e| e.confirmed && e.pending_key.as_deref() == Some(&req.key_did))
            {
                return Ok(());
            }
            if now_secs() > deadline {
                return refuse(
                    problem::NOT_CONFIRMED,
                    "the key wasn't confirmed on the website in time",
                );
            }
            // A message from the wallet while waiting ends the exchange.
            if let Ok(inbound) = self.inbox.try_recv() {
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
    async fn revoke(&mut self, inbound: Inbound) -> Result<(), Stop> {
        let msg = &inbound.message;
        self.thid = Some(msg.id.clone());
        let serial = msg.body["serial"].as_str().unwrap_or_default().to_string();
        let reason = msg.body["reason"]
            .as_str()
            .unwrap_or("unspecified")
            .to_string();
        let Some(cert) = self
            .svc
            .store
            .read(|s| s.certificates.get(&serial).cloned())
        else {
            return refuse(problem::UNEXPECTED, format!("no certificate {serial}"));
        };
        check_proof(msg, &inbound.from, PROOF, &cert.key)?;
        self.svc.revoke(&serial, &reason)?;
        let ack = Message::new(ACK, json!({ "serial": serial, "status": "revoked" }))
            .thid(msg.id.clone());
        self.send(ack).await
    }

    /// The next message, or a stop at `deadline` or on a problem report.
    async fn next(&mut self, deadline: i64) -> Result<Inbound, Stop> {
        let wait = Duration::from_secs(deadline.saturating_sub(now_secs()).max(0) as u64);
        match tokio::time::timeout(wait, self.inbox.recv()).await {
            Err(_) => refuse(problem::EXPIRED, "timed out waiting for the wallet"),
            Ok(None) => Err(Stop::Quiet("connection closed".into())),
            Ok(Some(inbound)) if inbound.message.type_ == PROBLEM_REPORT => Err(Stop::Quiet(
                format!("problem report from the wallet: {}", inbound.message.body),
            )),
            Ok(Some(inbound)) => Ok(inbound),
        }
    }

    async fn send(&self, msg: Message) -> Result<(), Stop> {
        self.svc
            .agent
            .send_on(&self.invitation_id, msg)
            .await
            .map_err(|e| Stop::Quiet(format!("send: {e:#}")))
    }
}

/// Checks the proof in attachment `id` was made by `expected_did` (a did:key).
fn check_proof(msg: &Message, from: &str, id: &str, expected_did: &str) -> Result<(), Stop> {
    match proof::verify(msg, from, id) {
        Ok(Some(kid)) if kid.split_once('#').map_or(kid.as_str(), |(d, _)| d) == expected_did => {
            Ok(())
        }
        Ok(Some(kid)) => refuse(
            problem::KEY_BINDING,
            format!("the {id} is by {kid}, not {expected_did}"),
        ),
        Ok(None) => refuse(
            problem::KEY_BINDING,
            format!("a {id} attachment is required"),
        ),
        Err(e) => refuse(problem::KEY_BINDING, format!("{e:#}")),
    }
}

fn attachment_bytes(msg: &Message, id: &str) -> Option<Vec<u8>> {
    STANDARD
        .decode(msg.attachment(id)?.data["base64"].as_str()?)
        .ok()
}

/// The fingerprint shown on the website and in the wallet: the first 8
/// characters of the did:key after `z6Mk`.
pub fn fingerprint(did_key: &str) -> String {
    did_key
        .trim_start_matches("did:key:")
        .trim_start_matches("z6Mk")
        .chars()
        .take(8)
        .collect()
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

fn six_digits() -> String {
    format!("{:06}", rand::thread_rng().gen_range(0..1_000_000))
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
