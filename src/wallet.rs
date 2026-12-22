//! The applicant's side of CAWG Certificate Enrollment 1.0: what a wallet
//! does to get, renew and revoke its certificate. `enroll-wallet` and the
//! integration tests use it.

use anyhow::{anyhow, bail, Context as _, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use didcomm::{Attachment, AttachmentData, Message};
use rcgen::{CertificateParams, DistinguishedName, DnType, PublicKeyData, SignatureAlgorithm};
use serde_json::{json, Value};

use crate::{
    didcomm::{
        client::{WalletClient, WsSession},
        proof::{PRIOR_PROOF, PROOF},
        signing::{PublicKey, SubjectKey, WalletKey},
        web,
    },
    now_secs,
    protocol::{
        self, problem, Method, Profile, ACK, CHALLENGE, ISSUE, PROBLEM_REPORT, REQUEST, RESPONSE,
        REVOKE, STATUS,
    },
    x509,
};

/// What to enroll.
pub struct EnrollRequest<'a> {
    pub invitation_url: &'a str,
    pub profile: Profile,
    /// `mailto:<email>` or the service's did:web.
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
}

/// The person's side of the steps that need them.
#[async_trait]
pub trait Prompt: Send {
    /// `email-code`: the code mailed to `sent_to`. `retry` says why the
    /// last one was refused.
    async fn code(&mut self, sent_to: &str, retry: Option<&str>) -> Result<String>;
    /// `enrollment`: the fingerprint to confirm on the CA's website.
    fn fingerprint(&mut self, fingerprint: &str);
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

/// How long the wallet waits for the CA to answer a message.
pub const REPLY_SECS: u64 = 60;
/// How long it waits for the person to confirm the fingerprint.
pub const CONFIRM_SECS: u64 = 15 * 60;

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
    let mut request = ws.message(REQUEST, body, None);
    request.attachments = Some(vec![Attachment::base64(
        STANDARD.encode(csr_der(req.key, req.identifier)?),
    )
    .id("csr".into())
    .media_type(protocol::CSR_MEDIA_TYPE.into())
    .finalize()]);
    let thid = request.id.clone();
    ws.send(request, &[]).await?;
    prompt.note("sent the request");

    // challenge
    let challenge = expect(&mut ws, CHALLENGE).await?;
    let nonce = challenge.body["nonce"]
        .as_str()
        .ok_or_else(|| anyhow!("the challenge has no nonce"))?
        .to_string();
    let method = challenge.body["method"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    prompt.note(&format!("the CA chose proofing method {method}"));

    let mut proofs: Vec<(&str, &dyn WalletKey)> = vec![(PROOF, req.key)];
    if let Some((_, old)) = req.renews {
        proofs.push((PRIOR_PROOF, old));
    }
    let mut retry: Option<String> = None;
    loop {
        let mut body = json!({ "nonce": nonce });
        if method == Method::EmailCode.as_str() {
            let sent_to = challenge.body["sent_to"].as_str().unwrap_or_default();
            body["code"] = json!(prompt.code(sent_to, retry.as_deref()).await?);
        }
        ws.send(ws.message(RESPONSE, body, Some(&thid)), &proofs)
            .await?;

        // status / problem / issue
        let mut wait = REPLY_SECS;
        let issue = loop {
            let msg = ws.recv_within(wait).await?;
            match msg.type_.as_str() {
                STATUS => {
                    wait = CONFIRM_SECS;
                    if let Some(fp) = msg.body["fingerprint"].as_str() {
                        prompt.fingerprint(fp);
                    }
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
        let chain_pem = match attachment_text(&issue, "chain") {
            Some(pem) => pem,
            None => bail!("the issue message has no chain"),
        };
        match check_chain(&chain_pem, &req, &public_key) {
            Ok(root_fingerprint) => {
                let serial = issue.body["serial"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                ws.send(
                    ws.message(ACK, json!({ "serial": serial }), Some(&thid)),
                    &[],
                )
                .await?;
                return Ok(Certificate {
                    serial,
                    chain_pem,
                    root_fingerprint,
                    not_after: issue.body["not_after"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    assurance: issue.body["assurance"].as_str().map(str::to_string),
                    method,
                });
            }
            Err(e) => {
                let report = Message::build(
                    crate::didcomm::agent::new_id(),
                    PROBLEM_REPORT.into(),
                    json!({ "code": problem::CHAIN_MISMATCH, "comment": format!("{e:#}") }),
                )
                .pthid(thid.clone())
                .from(client.did().to_string())
                .to(ws.inviter().did.clone())
                .finalize();
                ws.send(report, &[]).await?;
                return Err(e.context("the issued certificate was refused"));
            }
        }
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
    ws.send(msg, &[(PROOF, key)]).await?;
    expect(&mut ws, ACK).await?;
    Ok(())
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
        Profile::Participant => {
            let email = req.identifier.trim_start_matches("mailto:");
            if leaf.emails != [email] {
                bail!("the certificate's email is {:?}, not {email}", leaf.emails);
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
    let a = msg
        .attachments
        .iter()
        .flatten()
        .find(|a| a.id.as_deref() == Some(id))?;
    match &a.data {
        AttachmentData::Base64 { value } => {
            String::from_utf8(STANDARD.decode(&value.base64).ok()?).ok()
        }
        AttachmentData::Json { value } => match &value.json {
            Value::String(s) => Some(s.clone()),
            _ => None,
        },
        _ => None,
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
