//! The applicant's side of CAWG Certificate Enrollment 1.0: what a wallet
//! does to get, renew and revoke its certificate. `enroll-wallet` and the
//! integration tests use it.

use anyhow::{anyhow, bail, Context as _, Result};
use async_trait::async_trait;
use owt_agent::protocols::{
    problem_report, FORMAT_PEX_PRESENTATION, FORMAT_PEX_REQUEST, PRESENT_PROOF_ACK,
    PRESENT_PROOF_PRESENTATION, PRESENT_PROOF_PROBLEM_REPORT, PRESENT_PROOF_REQUEST, TRUST_PING,
};
use owt_didcomm::{
    did::{did_of, key::did_key_url},
    Attachment, Ed25519KeyPair, Message,
};
use owt_vc::{pex, w3c};
use rcgen::{CertificateParams, DistinguishedName, DnType, PublicKeyData, SignatureAlgorithm};
use serde_json::{json, Value};

use crate::{
    autra,
    didcomm::{
        client::{WalletClient, WsSession},
        proof::{self, CA_PROOF, PRIOR_PROOF, PROOF},
        signing::{PublicKey, SubjectKey, WalletKey},
        web,
    },
    enroll::{decode_base64, rfc3339},
    now_secs,
    offer::{self, Offer, Planned, Preview},
    protocol::{
        self, problem, Method, Profile, ACK, APPROVAL, CHALLENGE, DECLINE, ISSUE, PREVIEW,
        PROBLEM_REPORT, REQUEST, RESPONSE, REVOKE, STATUS,
    },
    x509,
};

/// What to enroll.
pub struct EnrollRequest<'a> {
    pub invitation_url: &'a str,
    pub profile: Profile,
    /// `mailto:<email>`, the person's DID, the service's did:web, or with an offer the key's
    /// did:key.
    pub identifier: &'a str,
    /// Ed25519, or P-256 for an agent.
    pub key: &'a dyn WalletKey,
    /// The proofing methods this wallet can do, most preferred first.
    pub proofing: Vec<Method>,
    /// Renewal: the old certificate's serial and key.
    pub renews: Option<(&'a str, &'a dyn WalletKey)>,
    /// Root fingerprints this wallet trusts. `None` accepts any root that
    /// the chain builds to (trust on first use): fine for trying the
    /// example, not for a real wallet.
    pub accepted_roots: Option<Vec<String>>,
    /// The offer to enroll under, and `identifier` is then the key's
    /// did:key. None for a certificate with an email or for a service.
    pub offer: Option<&'a Offer>,
    /// The did:webs of CAs to enroll with without asking the person.
    pub trusted_cas: Vec<String>,
}

/// Who asks for an emailed code, and for what. The email names a CA and a
/// key fingerprint too.
#[derive(Debug, Clone)]
pub struct CodeRequest {
    /// The CA's verified domain.
    pub ca: String,
    /// Of the key in this wallet.
    pub fingerprint: String,
    pub sent_to: String,
}

/// The person's side of the steps that need them.
#[async_trait]
pub trait Prompt: Send {
    /// Whether to enroll with the CA at `domain`. The domain is verified,
    /// but this wallet wasn't set up to trust it.
    async fn approve_ca(&mut self, domain: &str) -> Result<bool>;
    /// `email-code`: the code from the email. Show `request.ca` and
    /// `request.fingerprint`, and only return a code once the person
    /// confirmed that the email shows both: otherwise the code is for
    /// somebody else's key. `retry` says why the last code was refused.
    async fn code(&mut self, request: &CodeRequest, retry: Option<&str>) -> Result<String>;
    /// `enrollment`: the fingerprint to confirm on the CA's website.
    fn fingerprint(&mut self, fingerprint: &str);
    /// With an offer: whether the person approves exactly this certificate,
    /// with its values public in everything they sign, and accepts the
    /// agreement. Show all of both.
    async fn approve_certificate(&mut self, _: &Planned, _agreement: &str) -> Result<bool> {
        Ok(false)
    }
    /// Progress.
    fn note(&mut self, _text: &str) {}
}

#[derive(Debug, Clone)]
pub struct Certificate {
    pub serial: String,
    pub chain_pem: String,
    pub root_fingerprint: String,
    pub not_after: String,
    pub assurance: Option<String>,
    pub method: String,
    /// The CA's did:web, which signed the challenge. Its revocation notices
    /// are only good if this DID's keys sign them.
    pub ca_did: String,
}

/// A refusal from the CA.
#[derive(Debug)]
pub struct Problem {
    pub code: String,
    pub comment: String,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.comment)
    }
}

impl std::error::Error for Problem {}

/// A PKCS#10 CSR for `key`, signed by it.
pub fn csr_der(key: &dyn WalletKey, common_name: &str) -> Result<Vec<u8>> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    Ok(params.serialize_request(&CsrKey::new(key))?.der().to_vec())
}

/// Shows an AUTRA membership card to whoever made the invitation, as Open
/// Wallet does: with a key made for this once, since the card names none.
/// Returns once they accepted it.
pub async fn present_card(invitation_url: &str, card: &Value) -> Result<()> {
    let client = WalletClient::new();
    let inviter = client.accept(invitation_url)?;
    let mut ws = client.connect(&inviter).await?;
    // Any message connects. They answer with their request.
    let hello = ws.message(TRUST_PING, json!({ "response_requested": false }), None);
    ws.send(hello, &[]).await?;
    let request = ws.recv_within(REPLY_SECS).await?;
    let asked = autra::attached(&request, FORMAT_PEX_REQUEST);
    let asked = asked.filter(|_| request.type_ == PRESENT_PROOF_REQUEST);
    let asked = asked.ok_or_else(|| anyhow!("expected a request for a card"))?;
    let option = |name: &str| asked["options"][name].as_str();
    let challenge = option("challenge").ok_or_else(|| anyhow!("the request has no challenge"))?;
    let definition = &asked["presentation_definition"];
    let descriptor = &definition["input_descriptors"][0]["id"];
    let (Some(definition), Some(descriptor)) = (definition["id"].as_str(), descriptor.as_str())
    else {
        bail!("the request doesn't say what it is for");
    };

    let key = Ed25519KeyPair::generate();
    let signer = did_key_url(&key.public());
    let submission = pex::submission(definition, &[(descriptor.to_string(), 0)]);
    let shown = w3c::presentation(vec![card.clone()], did_of(&signer), Some(submission));
    let now = now_secs().unsigned_abs();
    let contexts = autra::contexts();
    let shown = w3c::sign_presentation(
        &shown,
        &signer,
        &key,
        challenge,
        option("domain"),
        now,
        &contexts,
    )?;
    let answer = ws.message(
        PRESENT_PROOF_PRESENTATION,
        json!({}),
        Some(request.thread_id()),
    );
    let answer = autra::attach(answer, "presentation", FORMAT_PEX_PRESENTATION, shown);
    ws.send(answer, &[]).await?;
    let reply = ws.recv_within(REPLY_SECS).await?;
    match reply.type_.as_str() {
        PRESENT_PROOF_ACK => Ok(()),
        PRESENT_PROOF_PROBLEM_REPORT => {
            let why = reply.body["description"]["en"].as_str();
            bail!("{}", why.unwrap_or("the card was refused"))
        }
        other => bail!("unexpected {other}"),
    }
}

/// How long the wallet waits for the CA to answer a message.
pub const REPLY_SECS: u64 = 60;

/// Gets a certificate. Returns it after checking the chain and sending `ack`.
pub async fn enroll(req: EnrollRequest<'_>, prompt: &mut dyn Prompt) -> Result<Certificate> {
    let client = WalletClient::new();
    let inviter = client.accept(req.invitation_url)?;
    let mut ws = client.connect(&inviter).await?;
    let public_key = req.key.public();

    // request
    let mut body = json!({
        "profile": req.profile,
        "identifier": req.identifier,
        "key": public_key.did_key(),
        "proofing": req.proofing.iter().map(|m| m.as_str()).collect::<Vec<_>>(),
    });
    if let Some((serial, _)) = req.renews {
        body["renews"] = json!(serial);
    }
    if let Some(offer) = req.offer {
        if req.identifier != public_key.did_key() || req.renews.is_some() {
            bail!("with an offer, the identifier is the key, and nothing is renewed");
        }
        body["offer"] = json!(offer.reference);
    }
    let csr = Attachment::base64("csr", &csr_der(req.key, req.identifier)?)
        .media_type(protocol::CSR_MEDIA_TYPE);
    let request = ws.message(REQUEST, body, None).attach(csr);
    let thid = request.id.clone();
    ws.send(request, &[]).await?;
    prompt.note("sent the request");

    // challenge
    let challenge = expect(&mut ws, CHALLENGE).await?;
    let ca_did = match verify_ca(&ws, &challenge, &thid).await {
        Ok(did) => did,
        Err(e) => return Err(leave(&mut ws, &challenge, problem::CA_UNVERIFIED, e).await),
    };
    let ca = web::shown_host(&ca_did);
    if !req.trusted_cas.contains(&ca_did) && !prompt.approve_ca(&ca).await? {
        let decline = ws.message(DECLINE, json!({}), Some(&thid));
        ws.send(decline, &[]).await?;
        bail!("not enrolling with {ca}");
    }
    let nonce = challenge.body["nonce"]
        .as_str()
        .ok_or_else(|| anyhow!("the challenge has no nonce"))?
        .to_string();
    let method = challenge.body["method"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let fits = match (method.as_str(), req.renews) {
        ("renewal", Some(_)) => true,
        (method, None) => req.proofing.iter().any(|m| m.as_str() == method),
        _ => false,
    };
    if let Err(e) = check_offered(&challenge, req.offer, &ca_did, &method) {
        return Err(leave(&mut ws, &challenge, problem::OFFER_CHANGED, e).await);
    }
    if !fits || challenge.body["alg"] != json!([public_key.alg()]) {
        let e = anyhow!("the CA chose {method}, which this wallet didn't offer");
        return Err(leave(&mut ws, &challenge, problem::UNEXPECTED, e).await);
    }
    prompt.note(&format!("{ca} chose proofing method {method}"));
    let fingerprint = public_key.fingerprint();

    let mut proofs: Vec<(&str, &dyn WalletKey)> = vec![(PROOF, req.key)];
    if let Some((_, old)) = req.renews {
        proofs.push((PRIOR_PROOF, old));
    }
    let mut approved: Option<Planned> = None;
    let mut retry: Option<String> = None;
    loop {
        let mut body = json!({ "nonce": nonce });
        if method == Method::EmailCode.as_str() {
            let request = CodeRequest {
                ca: ca.clone(),
                fingerprint: fingerprint.clone(),
                sent_to: challenge.body["sent_to"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            };
            let code = prompt.code(&request, retry.as_deref()).await?;
            body["code"] = json!(code.replace([' ', '-'], "").to_uppercase());
        }
        let response = ws.message(RESPONSE, body, Some(&thid));
        ws.send(response, &proofs).await?;

        // status / problem / issue
        let mut wait = REPLY_SECS;
        let issue = loop {
            let msg = ws.recv_within(wait).await?;
            match msg.type_.as_str() {
                STATUS => {
                    check_answer(&ws, &msg, &thid, &["state", "fingerprint"], &[])?;
                    if msg.body["fingerprint"] != fingerprint.as_str() {
                        let e = anyhow!("the CA is confirming another key than this wallet's");
                        return Err(leave(&mut ws, &msg, problem::KEY_BINDING, e).await);
                    }
                    // The person has until the exchange ends to confirm it
                    wait = ws.deadline().saturating_sub(now_secs() as u64);
                    prompt.fingerprint(&fingerprint);
                }
                PREVIEW if req.offer.is_some() => {
                    let offer = req.offer.expect("checked just now");
                    let checked = verify_preview(&ws, &msg, &thid, &ca_did, offer).await;
                    let (preview, agreement) = match checked {
                        Ok(checked) => checked,
                        Err(e) => {
                            return Err(leave(&mut ws, &msg, problem::PREVIEW_MISMATCH, e).await)
                        }
                    };
                    let planned = preview.certificate;
                    if !prompt.approve_certificate(&planned, &agreement).await? {
                        let decline = ws.message(DECLINE, json!({}), Some(&thid));
                        ws.send(decline, &[]).await?;
                        bail!("the certificate wasn't approved");
                    }
                    let body = json!({
                        "nonce": preview.nonce,
                        "preview_sha256": offer::preview_digest(&msg.body)?,
                    });
                    let approval = ws.message(APPROVAL, body, Some(&thid));
                    ws.send(approval, &[(PROOF, req.key)]).await?;
                    approved = Some(planned);
                    wait = REPLY_SECS;
                }
                ISSUE if req.offer.is_some() && approved.is_none() => {
                    let e = anyhow!("the CA issued a certificate that nobody approved");
                    return Err(leave(&mut ws, &msg, problem::UNEXPECTED, e).await);
                }
                ISSUE => break Some(msg),
                PROBLEM_REPORT if msg.body["code"] == problem::WRONG_CODE => {
                    retry = Some(
                        msg.body["comment"]
                            .as_str()
                            .unwrap_or("wrong code")
                            .to_string(),
                    );
                    break None;
                }
                PROBLEM_REPORT => return Err(problem_of(&msg).into()),
                other => bail!("unexpected {other}"),
            }
        };
        let Some(issue) = issue else { continue };

        // check, then ack
        let issued = check_answer(
            &ws,
            &issue,
            &thid,
            &["serial", "not_after", "assurance"],
            &["chain"],
        )
        .and_then(|()| check_issued(&issue, &req, &public_key, approved.as_ref()));
        let (chain_pem, root_fingerprint) = match issued {
            Ok(issued) => issued,
            Err(e) => {
                let e = leave(&mut ws, &issue, problem::CHAIN_MISMATCH, e).await;
                return Err(e.context("the issued certificate was refused"));
            }
        };
        let text = |name: &str| issue.body[name].as_str().map(str::to_string);
        let serial = text("serial").unwrap_or_default();
        let ack = ws.message(ACK, json!({ "serial": serial }), Some(&thid));
        ws.send(ack, &[]).await?;
        return Ok(Certificate {
            serial,
            chain_pem,
            root_fingerprint,
            not_after: text("not_after").unwrap_or_default(),
            assurance: text("assurance"),
            method,
            ca_did,
        });
    }
}

/// Checks who sent the challenge before anything else is done with it.
/// Returns the CA's did:web.
async fn verify_ca(ws: &WsSession, challenge: &Message, thid: &str) -> Result<String> {
    let fields = &[
        "ca_did",
        "nonce",
        "method",
        "alg",
        "sent_to",
        "presentation",
        "offer",
        "page",
    ];
    check_answer(ws, challenge, thid, fields, &[CA_PROOF])?;
    let from = challenge.from.as_deref().unwrap_or_default();
    let did = proof::claimed_ca(challenge, from)?;
    let document = web::Documents::new(true)?.get(&did).await?;
    proof::verify_ca(challenge, from, &document)?;
    Ok(did)
}

/// Checks that a challenge is for the offer asked for, by the offer's CA and
/// after its check of the document, or for none.
fn check_offered(
    challenge: &Message,
    offer: Option<&Offer>,
    ca_did: &str,
    method: &str,
) -> Result<()> {
    let (offered, page) = (&challenge.body["offer"], &challenge.body["page"]);
    let Some(offer) = offer else {
        if !offered.is_null() || !page.is_null() {
            bail!("the CA answered with an offer that wasn't asked for");
        }
        return Ok(());
    };
    if *offered != json!(offer.reference) || ca_did != offer.manifest.ca {
        bail!("the CA answered with another offer");
    }
    // None when the CA makes a check of its own
    let checked = offer.document.as_ref().map(|document| [document]);
    if *page != json!(checked) || method != Method::Enrollment.as_str() {
        bail!("the CA didn't make the checks that the offer asks for");
    }
    Ok(())
}

/// Checks a preview: by the CA of the challenge, and what the offer leads
/// to. Returns it with the text of the agreement.
async fn verify_preview(
    ws: &WsSession,
    msg: &Message,
    thid: &str,
    ca_did: &str,
    offer: &Offer,
) -> Result<(Preview, String)> {
    let fields = &["nonce", "offer", "certificate", "agreement"];
    check_answer(ws, msg, thid, fields, &["agreement", CA_PROOF])?;
    let from = msg.from.as_deref().unwrap_or_default();
    let document = web::Documents::new(true)?.get(ca_did).await?;
    proof::verify_ca_as(msg, from, ca_did, &document)?;
    let agreement = attachment_text(msg, "agreement")
        .ok_or_else(|| anyhow!("the preview has no agreement that can be read"))?;
    let preview = offer::check_preview(offer, &msg.body, agreement.as_bytes(), now_secs())?;
    Ok((preview, agreement))
}

/// Checks a CA's message in the exchange `thid`.
fn check_answer(
    ws: &WsSession,
    msg: &Message,
    thid: &str,
    fields: &[&str],
    attachments: &[&str],
) -> Result<()> {
    if msg.thid.as_deref() != Some(thid) {
        bail!("{} is for another exchange", msg.type_);
    }
    protocol::check_envelope(msg, now_secs(), Some(ws.deadline()))
        .and_then(|()| protocol::check_shape(msg, fields, attachments))
        .map_err(|(_, why)| anyhow!("{}: {why}", msg.type_))
}

/// Ends the exchange with a problem report about `msg`.
async fn leave(ws: &mut WsSession, msg: &Message, code: &str, why: anyhow::Error) -> anyhow::Error {
    let report = ws.address(problem_report(msg, code, &format!("{why:#}")));
    match ws.send(report, &[]).await {
        Ok(()) => why,
        Err(e) => why.context(format!("and the CA could not be told: {e:#}")),
    }
}

/// Revokes a certificate with a `revoke` signed by its key.
pub async fn revoke(
    invitation_url: &str,
    key: &dyn WalletKey,
    serial: &str,
    reason: &str,
) -> Result<()> {
    let client = WalletClient::new();
    let inviter = client.accept(invitation_url)?;
    let mut ws = client.connect(&inviter).await?;
    let msg = ws.message(REVOKE, json!({ "serial": serial, "reason": reason }), None);
    let thid = msg.id.clone();
    ws.send(msg, &[(PROOF, key)]).await?;
    let ack = expect(&mut ws, ACK).await?;
    check_answer(&ws, &ack, &thid, &["serial"], &[])?;
    if ack.body["serial"] != serial {
        bail!("the CA revoked another certificate");
    }
    Ok(())
}

/// What `issue` says must be what its certificate says. Returns the chain
/// and its root's fingerprint. `approved` is the certificate the person
/// approved, with an offer.
fn check_issued(
    issue: &Message,
    req: &EnrollRequest,
    key: &PublicKey,
    approved: Option<&Planned>,
) -> Result<(String, String)> {
    let chain_pem =
        attachment_text(issue, "chain").ok_or_else(|| anyhow!("the issue message has no chain"))?;
    let root = check_chain(&chain_pem, req, key)?;
    let leaf = x509::leaf_info(&x509::pem_chain(&chain_pem)?[0])?;
    if let Some(approved) = approved {
        approved
            .check_leaf(&leaf)
            .context("the certificate isn't the approved one")?;
    }
    if issue.body["serial"] != leaf.serial.as_str() {
        bail!("the certificate's serial is {}", leaf.serial);
    }
    if issue.body["not_after"] != rfc3339(leaf.not_after).as_str() {
        bail!("the certificate ends {}", rfc3339(leaf.not_after));
    }
    let assurance = &issue.body["assurance"];
    if !assurance.is_null() && !leaf.policies.iter().any(|p| assurance == p.as_str()) {
        bail!("the certificate's policies are {:?}", leaf.policies);
    }
    Ok((chain_pem, root))
}

/// The issued chain must build to a trusted root, certify our key, and be
/// the profile we asked for.
fn check_chain(chain_pem: &str, req: &EnrollRequest, key: &PublicKey) -> Result<String> {
    let ders = x509::pem_chain(chain_pem)?;
    let root = x509::verify_chain(&ders, now_secs())?;
    if let Some(accepted) = &req.accepted_roots {
        if !accepted.contains(&root) {
            bail!("the chain's root {root} is not one this wallet trusts");
        }
    }
    let leaf = x509::leaf_info(&ders[0])?;
    if leaf.key != *key {
        bail!("the certificate is not for this wallet's key");
    }
    if !leaf.digital_signature
        || leaf.is_ca
        || !leaf.ekus.iter().any(|e| e == x509::EKU_DOCUMENT_SIGNING)
    {
        bail!("the certificate lacks digitalSignature or documentSigning, or is a CA");
    }
    match req.profile {
        // Compared with the approved preview instead
        Profile::Participant if req.offer.is_some() => {}
        Profile::Participant => {
            // One identifier, and nothing beside it
            let named: Vec<String> = leaf
                .emails
                .iter()
                .map(|email| format!("mailto:{email}"))
                .chain(leaf.uris.iter().cloned())
                .collect();
            if named != [req.identifier] || leaf.other_names > 0 {
                bail!("the certificate is for {named:?}, not {}", req.identifier);
            }
        }
        Profile::Agent => {
            let origin = web::origin_of(req.identifier).ok_or_else(|| anyhow!("bad did:web"))?;
            if !leaf.uris.iter().any(|u| u.trim_end_matches('/') == origin) {
                bail!(
                    "the certificate's URIs {:?} don't include {origin}",
                    leaf.uris
                );
            }
        }
    }
    Ok(root)
}

async fn expect(ws: &mut WsSession, type_: &str) -> Result<Message> {
    loop {
        let msg = ws.recv_within(REPLY_SECS).await?;
        match msg.type_.as_str() {
            t if t == type_ => return Ok(msg),
            PROBLEM_REPORT => return Err(problem_of(&msg).into()),
            protocol::TRUST_PING_RESPONSE => continue,
            other => bail!("expected {type_}, got {other}"),
        }
    }
}

fn problem_of(msg: &Message) -> Problem {
    Problem {
        code: msg.body["code"].as_str().unwrap_or("unknown").to_string(),
        comment: msg.body["comment"].as_str().unwrap_or_default().to_string(),
    }
}

fn attachment_text(msg: &Message, id: &str) -> Option<String> {
    let data = &msg.attachment(id)?.data;
    match data["base64"].as_str() {
        Some(base64) => String::from_utf8(decode_base64(base64)?).ok(),
        None => data["json"].as_str().map(str::to_string),
    }
}

/// A wallet key as rcgen's signing key, for the CSR.
struct CsrKey<'a> {
    key: &'a dyn WalletKey,
    public: SubjectKey,
}

impl<'a> CsrKey<'a> {
    fn new(key: &'a dyn WalletKey) -> Self {
        Self {
            key,
            public: SubjectKey::from(&key.public()),
        }
    }
}

impl PublicKeyData for CsrKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.public.der_bytes()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.public.algorithm()
    }
}

impl rcgen::SigningKey for CsrKey<'_> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.key.sign_x509(msg))
    }
}

/// The type of a key `load_or_create_key` creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Ed25519,
    P256,
}

impl std::str::FromStr for KeyType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "ed25519" => Ok(Self::Ed25519),
            "p256" | "p-256" => Ok(Self::P256),
            _ => bail!("the key type is ed25519 or p256, not {s}"),
        }
    }
}

/// Reads a PKCS#8 PEM key (Ed25519 or P-256), or creates one at `path`.
/// `key_type` is what to create (default Ed25519), and what an existing key
/// must be if given.
pub fn load_or_create_key(
    path: &std::path::Path,
    key_type: Option<KeyType>,
) -> Result<Box<dyn WalletKey>> {
    use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
    if path.exists() {
        let pem = std::fs::read_to_string(path)?;
        let key: Box<dyn WalletKey> = match ed25519_dalek::SigningKey::from_pkcs8_pem(&pem) {
            Ok(key) => Box::new(key),
            Err(e) => match p256::ecdsa::SigningKey::from_pkcs8_pem(&pem) {
                Ok(key) => Box::new(key),
                Err(_) => bail!(
                    "{}: not an Ed25519 or P-256 PKCS#8 PEM key ({e}). A P-256 key from macOS's openssl needs -pkeyopt ec_param_enc:named_curve",
                    path.display()
                ),
            },
        };
        let found = match key.public() {
            PublicKey::Ed25519(_) => KeyType::Ed25519,
            PublicKey::P256(_) => KeyType::P256,
        };
        if key_type.is_some_and(|wanted| wanted != found) {
            bail!("{} holds a {found:?} key", path.display());
        }
        return Ok(key);
    }
    let (key, pem): (Box<dyn WalletKey>, _) = match key_type.unwrap_or(KeyType::Ed25519) {
        KeyType::Ed25519 => {
            let key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
            let pem = key.to_pkcs8_pem(Default::default());
            (Box::new(key), pem)
        }
        KeyType::P256 => {
            let key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
            let pem = key.to_pkcs8_pem(Default::default());
            (Box::new(key), pem)
        }
    };
    let pem = pem.map_err(|e| anyhow!("{e}"))?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, pem.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn a_csr_carries_and_is_signed_by_the_key() {
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let der = csr_der(&key, "mailto:b@example.com").unwrap();
        assert_eq!(x509::csr_key(&der).unwrap(), key.public());
        let mut tampered = der.clone();
        let n = tampered.len() - 1;
        tampered[n] ^= 1;
        assert!(x509::csr_key(&tampered).is_err());
    }

    #[test]
    fn a_p256_csr_carries_and_is_signed_by_the_key() {
        let key = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
        let der = csr_der(&key, "did:web:service.example").unwrap();
        assert_eq!(x509::csr_key(&der).unwrap(), key.public());
        let mut tampered = der.clone();
        let n = tampered.len() - 1;
        tampered[n] ^= 1;
        assert!(x509::csr_key(&tampered).is_err());
    }

    #[test]
    fn keys_are_created_and_read_back_by_type() {
        let dir = tempfile::tempdir().unwrap();
        let (ed, ec) = (dir.path().join("ed.pem"), dir.path().join("ec.pem"));
        let made = load_or_create_key(&ed, None).unwrap().public();
        assert!(matches!(made, PublicKey::Ed25519(_)));
        assert_eq!(load_or_create_key(&ed, None).unwrap().public(), made);
        let made = load_or_create_key(&ec, Some(KeyType::P256))
            .unwrap()
            .public();
        assert!(matches!(made, PublicKey::P256(_)));
        assert_eq!(load_or_create_key(&ec, None).unwrap().public(), made);
        assert!(load_or_create_key(&ec, Some(KeyType::Ed25519)).is_err());
    }
}
