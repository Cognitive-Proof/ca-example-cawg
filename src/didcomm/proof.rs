//! Message proofs (draft revision 3): a signature over a DIDComm message,
//! carried in an attachment.
//!
//! The attachment `{ "id": "proof", "data": { "json": <statement>, "jws": … } }`
//! holds a statement naming the message (its id, type, threads, addresses
//! and times) and the SHA-256 of its body and of every other attachment, and
//! a compact JWS with detached payload (`EdDSA`, or `ES256` for a P-256 key)
//! over the statement's JCS.
//!
//! The applicant's proofs are by a `did:key`. A renewal's response has two
//! over the same statement: `prior-proof` is by the old certificate's key.
//! The CA's `ca-proof` on its challenge is by a key of its did:web.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use owt_didcomm::{Attachment, Message};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::didcomm::{
    keys,
    signing::{PublicKey, WalletKey},
    web,
};

/// The proof of possession of the key being certified.
pub const PROOF: &str = "proof";
/// Renewal: the same statement, signed by the certificate being renewed.
pub const PRIOR_PROOF: &str = "prior-proof";
/// The CA's, on its challenge and its preview.
pub const CA_PROOF: &str = "ca-proof";

/// The statement's `type`.
pub const STATEMENT_TYPE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/proof";
pub const REVISION: u64 = 3;

/// Adds one proof per `(attachment id, key)` to `msg`, each by the key's
/// did:key. The message must be complete otherwise: addresses and times are
/// part of what is signed.
pub fn attach(msg: &mut Message, proofs: &[(&str, &dyn WalletKey)]) -> Result<()> {
    let signers = proofs
        .iter()
        .map(|(id, key)| Ok((*id, keys::did_key_kid(&key.public().did_key())?, *key)))
        .collect::<Result<Vec<_>>>()?;
    sign(msg, &signers)
}

/// Adds the CA's proof, by the key its did:web document lists as `kid`.
pub fn attach_ca(msg: &mut Message, kid: &str, key: &dyn WalletKey) -> Result<()> {
    sign(msg, &[(CA_PROOF, kid.to_string(), key)])
}

fn sign(msg: &mut Message, signers: &[(&str, String, &dyn WalletKey)]) -> Result<()> {
    if msg.from.is_none() || msg.to.is_none() || msg.expires_time.is_none() {
        bail!("set the addresses and times before adding a proof");
    }
    let ids: Vec<&str> = signers.iter().map(|(id, ..)| *id).collect();
    if let Some(list) = msg.attachments.as_mut() {
        list.retain(|a| !a.id.as_deref().is_some_and(|id| ids.contains(&id)));
    }
    let statement = statement(msg, &ids)?;
    let payload = B64URL.encode(jcs(&statement)?);
    for (id, kid, key) in signers {
        let header = B64URL.encode(json!({ "alg": key.public().alg(), "kid": kid }).to_string());
        let signature = B64URL.encode(key.sign_jws(format!("{header}.{payload}").as_bytes()));
        let mut attachment = Attachment::json(*id, statement.clone());
        attachment.data["jws"] = json!(format!("{header}..{signature}"));
        msg.attachments
            .get_or_insert_with(Vec::new)
            .push(attachment);
    }
    Ok(())
}

/// Checks the proof in attachment `id`, for a message whose authenticated
/// sender is `from`, and returns the did:key's key. `required` are all the
/// proofs this message must carry: those the statement leaves out.
pub fn verify(msg: &Message, from: &str, id: &str, required: &[&str]) -> Result<PublicKey> {
    let signed = open(msg, from, id, required)?;
    let key = PublicKey::from_did_key(&signed.kid)?;
    if signed.kid != keys::did_key_kid(&key.did_key())? {
        bail!("the {id}'s kid must be did:key:M#M");
    }
    signed.check(&key, id)?;
    Ok(key)
}

/// The did:web that a challenge's `ca-proof` claims to be by, to resolve
/// before [`verify_ca`]. It is `body.ca_did`.
pub fn claimed_ca(msg: &Message, from: &str) -> Result<String> {
    let did = msg.body["ca_did"].as_str().unwrap_or_default();
    if !did.starts_with("did:web:") {
        bail!("ca_did isn't a did:web");
    }
    signed_by(msg, from, did)?;
    Ok(did.to_string())
}

/// A `ca-proof` that claims to be by `did`; the signature isn't checked.
fn signed_by(msg: &Message, from: &str, did: &str) -> Result<Signed> {
    let signed = open(msg, from, CA_PROOF, &[CA_PROOF])?;
    if signed.kid.split_once('#').map(|(by, _)| by) != Some(did) {
        bail!("the {CA_PROOF} is by {}, not a key of {did}", signed.kid);
    }
    Ok(signed)
}

/// Checks a challenge's `ca-proof` with the CA's DID document.
pub fn verify_ca(msg: &Message, from: &str, document: &Value) -> Result<()> {
    let did = claimed_ca(msg, from)?;
    verify_ca_as(msg, from, &did, document)
}

/// Checks that a `ca-proof` is by `did`, with that DID's document. A preview
/// doesn't name its CA: it must be the challenge's.
pub fn verify_ca_as(msg: &Message, from: &str, did: &str, document: &Value) -> Result<()> {
    let signed = signed_by(msg, from, did)?;
    if document["id"] != did {
        bail!("that is the document of {}, not {did}", document["id"]);
    }
    let key = web::assertion_key(document, &signed.kid)
        .ok_or_else(|| anyhow!("{did}'s assertionMethod doesn't list {}", signed.kid))?;
    if !matches!(key, PublicKey::Ed25519(_)) {
        bail!("the CA's key must be Ed25519");
    }
    signed.check(&key, CA_PROOF)
}

/// A proof whose statement matches its message; the signature isn't checked.
struct Signed {
    kid: String,
    alg: String,
    input: Vec<u8>,
    signature: Vec<u8>,
}

impl Signed {
    /// The key decides the algorithm; the header only has to agree.
    fn check(&self, key: &PublicKey, id: &str) -> Result<()> {
        if self.alg != key.alg() {
            bail!("the {id} must be {}", key.alg());
        }
        key.verify(&self.input, &self.signature)
            .with_context(|| format!("the {id}"))
    }
}

fn open(msg: &Message, from: &str, id: &str, required: &[&str]) -> Result<Signed> {
    let attachment = msg
        .attachment(id)
        .ok_or_else(|| anyhow!("a {id} attachment is required"))?;
    let (Some(claimed), Some(jws)) = (
        attachment.data.get("json"),
        attachment.data.get("jws").and_then(Value::as_str),
    ) else {
        bail!("the {id} attachment needs `json` and `jws`");
    };
    if msg.from.as_deref() != Some(from) {
        bail!("the {id} is for a message from {:?}, not {from}", msg.from);
    }
    if *claimed != statement(msg, required)? {
        bail!("the {id} doesn't match this message");
    }
    let (header, signature) = jws
        .split_once("..")
        .ok_or_else(|| anyhow!("the {id} must be a compact JWS with a detached payload"))?;
    let fields: Value = serde_json::from_slice(&B64URL.decode(header).context("JWS header")?)
        .context("JWS header")?;
    if fields.get("crit").is_some() {
        bail!("the {id} has a critical header");
    }
    let field = |name: &str| fields[name].as_str().unwrap_or_default().to_string();
    Ok(Signed {
        kid: field("kid"),
        alg: field("alg"),
        input: format!("{header}.{}", B64URL.encode(jcs(claimed)?)).into_bytes(),
        signature: B64URL.decode(signature).context("JWS signature")?,
    })
}

/// What a proof signs. `thid` and `pthid` are in it exactly when the message
/// has them.
fn statement(msg: &Message, excluded: &[&str]) -> Result<Value> {
    let mut attachments = Map::new();
    for a in msg.attachments.iter().flatten() {
        let id =
            a.id.clone()
                .ok_or_else(|| anyhow!("an attachment has no id"))?;
        if excluded.contains(&id.as_str()) {
            continue;
        }
        if attachments
            .insert(id.clone(), json!(digest(&a.data)?))
            .is_some()
        {
            bail!("two attachments are called {id}");
        }
    }
    let mut message = json!({
        "id": msg.id, "type": msg.type_, "from": msg.from, "to": msg.to,
        "created_time": msg.created_time, "expires_time": msg.expires_time,
    });
    for (name, value) in [("thid", &msg.thid), ("pthid", &msg.pthid)] {
        if let Some(value) = value {
            message[name] = json!(value);
        }
    }
    Ok(json!({
        "type": STATEMENT_TYPE,
        "revision": REVISION,
        "message": message,
        "body_sha256": digest(&msg.body)?,
        "attachments_sha256": attachments,
    }))
}

fn digest(v: &Value) -> Result<String> {
    Ok(B64URL.encode(Sha256::digest(jcs(v)?)))
}

/// RFC 8785 canonical JSON.
pub fn jcs(v: &Value) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(v).map_err(|e| anyhow!("JCS: {e}"))
}

/// Identifies a whole message, to tell a retry from a changed one.
pub fn message_digest(msg: &Message) -> Result<String> {
    digest(&serde_json::to_value(msg)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;

    const FROM: &str = "did:peer:2.Ez6LSwallet";
    const BOTH: &[&str] = &[PROOF, PRIOR_PROOF];

    fn message() -> Message {
        let mut msg = Message::new(
            "https://cawg.io/protocols/cawg-cert-enroll/1.0/response",
            json!({ "nonce": "abc" }),
        )
        .thid("t1")
        .expires_time(4_000_000_000);
        msg.from = Some(FROM.into());
        msg.to = Some(vec!["did:peer:2.Ez6LSca".into()]);
        msg
    }

    fn signed(key: &dyn WalletKey) -> Message {
        let mut msg = message();
        attach(&mut msg, &[(PROOF, key)]).unwrap();
        msg
    }

    #[test]
    fn proofs_verify_and_name_their_keys() {
        let new = SigningKey::generate(&mut OsRng);
        let old = SigningKey::generate(&mut OsRng);
        let mut msg = message();
        attach(&mut msg, &[(PROOF, &new), (PRIOR_PROOF, &old)]).unwrap();
        let round: Message = serde_json::from_str(&serde_json::to_string(&msg).unwrap()).unwrap();
        assert_eq!(verify(&round, FROM, PROOF, BOTH).unwrap(), new.public());
        assert_eq!(
            verify(&round, FROM, PRIOR_PROOF, BOTH).unwrap(),
            old.public()
        );
        // A proof that this message shouldn't have isn't left out
        assert!(verify(&round, FROM, PROOF, &[PROOF]).is_err());
    }

    #[test]
    fn a_p256_key_signs_with_es256() {
        let key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let msg = signed(&key);
        assert_eq!(verify(&msg, FROM, PROOF, &[PROOF]).unwrap(), key.public());

        // The header can't name another algorithm than the key's.
        let kid = keys::did_key_kid(&key.public().did_key()).unwrap();
        let mut wrong_alg = msg.clone();
        let jws = &mut wrong_alg.attachments.as_mut().unwrap()[0].data["jws"];
        let signature = jws.as_str().unwrap().split_once("..").unwrap().1;
        let header = B64URL.encode(json!({ "alg": "EdDSA", "kid": kid }).to_string());
        *jws = json!(format!("{header}..{signature}"));
        assert!(verify(&wrong_alg, FROM, PROOF, &[PROOF]).is_err());
    }

    #[test]
    fn changes_and_replays_fail() {
        let key = SigningKey::generate(&mut OsRng);
        let changes: [fn(&mut Message); 6] = [
            |m| m.body["nonce"] = json!("abd"),
            |m| m.thid = Some("t2".into()),
            |m| m.pthid = Some("p".into()),
            |m| m.created_time = Some(1),
            |m| m.expires_time = Some(4_000_000_001),
            |m| m.to = Some(vec!["did:peer:2.Ez6LSother".into()]),
        ];
        for (n, change) in changes.iter().enumerate() {
            let mut msg = signed(&key);
            assert!(verify(&msg, FROM, PROOF, &[PROOF]).is_ok());
            change(&mut msg);
            assert!(verify(&msg, FROM, PROOF, &[PROOF]).is_err(), "change {n}");
        }
        assert!(verify(&signed(&key), "did:peer:2.Ez6LSother", PROOF, &[PROOF]).is_err());
        assert!(verify(&signed(&key), FROM, PRIOR_PROOF, &[PROOF]).is_err());
    }

    fn vector(file: &str) -> Value {
        let path = format!("{}/tests/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// The protocol's own test vectors.
    #[test]
    fn the_protocols_vectors_verify() {
        let ca = vector("trust.json")["ca"].clone();
        let mut checked = (0, 0);
        for file in [
            "enrollment.json",
            "email-code.json",
            "renewal.json",
            "cert-revoke.json",
        ] {
            for msg in vector(file)["messages"].as_array().unwrap() {
                let msg: Message = serde_json::from_value(msg.clone()).unwrap();
                let from = msg.from.clone().unwrap();
                let ids: Vec<&str> = [PROOF, PRIOR_PROOF]
                    .into_iter()
                    .filter(|id| msg.attachment(id).is_some())
                    .collect();
                for id in &ids {
                    verify(&msg, &from, id, &ids).unwrap();
                    checked.0 += 1;
                }
                if msg.attachment(CA_PROOF).is_some() {
                    verify_ca(&msg, &from, &ca).unwrap();
                    checked.1 += 1;
                    let mut other = msg.clone();
                    other.body["ca_did"] = json!("did:web:other.example");
                    assert!(verify_ca(&other, &from, &ca).is_err());
                    let mut unlisted = ca.clone();
                    unlisted["assertionMethod"] = json!([]);
                    assert!(verify_ca(&msg, &from, &unlisted).is_err());
                }
            }
        }
        assert_eq!(checked, (5, 3));
    }

    #[test]
    fn the_fingerprint_is_the_vectors() {
        let v = vector("email-code.json");
        let key = v["messages"][0]["body"]["key"].as_str().unwrap();
        assert_eq!(
            PublicKey::from_did_key(key).unwrap().fingerprint(),
            v["email"]["fingerprint"].as_str().unwrap()
        );
    }
}
