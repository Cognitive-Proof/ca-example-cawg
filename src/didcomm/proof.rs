//! Message proofs: a `did:key` signature over a DIDComm message, carried in
//! an attachment (adapted from did-com-o-tron's CAWG Sign-off proofs).
//!
//! The attachment `{ "id": "proof", "data": { "json": <statement>, "jws": … } }`
//! holds a statement naming the message (`id`, `type`, `thid`, `from`, `to`)
//! and the SHA-256 of its body and of every other attachment, and a compact
//! JWS with detached payload (`EdDSA`, `kid` = the did:key verification
//! method) over the statement's JCS.
//!
//! A message can carry more than one proof over the same statement:
//! renewal adds `prior-proof`, by the old certificate's key. Proof
//! attachments are left out of the statement, so each signs the same thing.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use didcomm::{Attachment, AttachmentData, JsonAttachmentData, Message};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::didcomm::keys;

/// The proof of possession of the key being certified.
pub const PROOF: &str = "proof";
/// Renewal: the same statement, signed by the certificate being renewed.
pub const PRIOR_PROOF: &str = "prior-proof";
const PROOF_IDS: [&str; 2] = [PROOF, PRIOR_PROOF];

/// The statement's `type`.
pub const STATEMENT_TYPE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/proof";

/// Adds one proof per `(attachment id, key)` to `msg`. `from` and `to`
/// must already be set; they are part of what is signed.
pub fn attach(msg: &mut Message, proofs: &[(&str, &SigningKey)]) -> Result<()> {
    if msg.from.is_none() || msg.to.is_none() {
        bail!("set `from` and `to` before adding a proof");
    }
    remove(msg);
    let statement = statement(msg)?;
    let payload = B64URL.encode(jcs(&statement)?);
    for (id, key) in proofs {
        if !PROOF_IDS.contains(id) {
            bail!("unknown proof attachment {id}");
        }
        let kid = keys::did_key_kid(&keys::did_key(&key.verifying_key().to_bytes()))?;
        let header = B64URL.encode(json!({ "alg": "EdDSA", "kid": kid }).to_string());
        let signature = B64URL.encode(
            key.sign(format!("{header}.{payload}").as_bytes())
                .to_bytes(),
        );
        let attachment = Attachment {
            id: Some(id.to_string()),
            media_type: Some("application/json".into()),
            data: AttachmentData::Json {
                value: JsonAttachmentData {
                    json: statement.clone(),
                    jws: Some(format!("{header}..{signature}")),
                },
            },
            description: Some("did:key signature over this message".into()),
            filename: None,
            format: None,
            lastmod_time: None,
            byte_count: None,
        };
        msg.attachments
            .get_or_insert_with(Vec::new)
            .push(attachment);
    }
    Ok(())
}

/// Checks the proof in attachment `id`, if there is one, for a message
/// whose authenticated sender is `from`. Returns the did:key verification
/// method that signed it, `None` without that attachment, and an error for
/// a proof that doesn't hold.
pub fn verify(msg: &Message, from: &str, id: &str) -> Result<Option<String>> {
    let Some(attachment) = msg
        .attachments
        .iter()
        .flatten()
        .find(|a| a.id.as_deref() == Some(id))
    else {
        return Ok(None);
    };
    let AttachmentData::Json {
        value: JsonAttachmentData {
            json: claimed,
            jws: Some(jws),
        },
    } = &attachment.data
    else {
        bail!("the {id} attachment needs `json` and `jws`");
    };
    if msg.from.as_deref() != Some(from) {
        bail!("the {id} is for a message from {:?}, not {from}", msg.from);
    }
    let mut unsigned = msg.clone();
    remove(&mut unsigned);
    if *claimed != statement(&unsigned)? {
        bail!("the {id} doesn't match this message");
    }
    let (header, rest) = jws
        .split_once('.')
        .ok_or_else(|| anyhow!("malformed JWS"))?;
    let signature = rest
        .strip_prefix('.')
        .ok_or_else(|| anyhow!("the JWS payload must be detached"))?;
    let header_json: Value = serde_json::from_slice(&B64URL.decode(header).context("JWS header")?)
        .context("JWS header")?;
    if header_json["alg"] != "EdDSA" {
        bail!("the {id} must be EdDSA");
    }
    let kid = header_json["kid"]
        .as_str()
        .filter(|k| k.starts_with("did:key:"))
        .ok_or_else(|| anyhow!("the {id}'s kid must be a did:key"))?;
    let key = VerifyingKey::from_bytes(&keys::did_key_ed25519(kid)?).context("did:key")?;
    let signature = Signature::from_slice(&B64URL.decode(signature).context("JWS signature")?)
        .context("JWS signature")?;
    let input = format!("{header}.{}", B64URL.encode(jcs(claimed)?));
    key.verify(input.as_bytes(), &signature)
        .map_err(|_| anyhow!("the {id}'s signature doesn't verify"))?;
    Ok(Some(kid.to_string()))
}

fn remove(msg: &mut Message) {
    if let Some(list) = msg.attachments.as_mut() {
        list.retain(|a| !a.id.as_deref().is_some_and(|id| PROOF_IDS.contains(&id)));
    }
}

/// What a proof signs: the message's addressing and threading, and digests
/// of its body and attachments.
fn statement(msg: &Message) -> Result<Value> {
    let mut attachments = Map::new();
    for (n, a) in msg.attachments.iter().flatten().enumerate() {
        let id = a.id.clone().unwrap_or_else(|| format!("#{n}"));
        attachments.insert(id, json!(digest(&serde_json::to_value(&a.data)?)?));
    }
    Ok(json!({
        "type": STATEMENT_TYPE,
        "message": { "id": msg.id, "type": msg.type_, "thid": msg.thid, "from": msg.from, "to": msg.to },
        "body_sha256": digest(&msg.body)?,
        "attachments_sha256": attachments,
    }))
}

fn digest(v: &Value) -> Result<String> {
    Ok(B64URL.encode(Sha256::digest(jcs(v)?)))
}

fn jcs(v: &Value) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(v).map_err(|e| anyhow!("JCS: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    const FROM: &str = "did:peer:2.Ez6LSwallet";

    fn signed(proofs: &[(&str, &SigningKey)]) -> Message {
        let mut msg = Message::build(
            "m1".into(),
            "https://cawg.io/protocols/cawg-cert-enroll/1.0/response".into(),
            json!({ "nonce": "abc" }),
        )
        .thid("t1".into())
        .from(FROM.into())
        .to("did:peer:2.Ez6LSca".into())
        .finalize();
        attach(&mut msg, proofs).unwrap();
        msg
    }

    #[test]
    fn proofs_verify_and_name_their_keys() {
        let (new, old) = (
            SigningKey::generate(&mut OsRng),
            SigningKey::generate(&mut OsRng),
        );
        let msg = signed(&[(PROOF, &new), (PRIOR_PROOF, &old)]);
        let round: Message = serde_json::from_str(&serde_json::to_string(&msg).unwrap()).unwrap();
        let kid = |k: &SigningKey| {
            keys::did_key_kid(&keys::did_key(&k.verifying_key().to_bytes())).unwrap()
        };
        assert_eq!(verify(&round, FROM, PROOF).unwrap(), Some(kid(&new)));
        assert_eq!(verify(&round, FROM, PRIOR_PROOF).unwrap(), Some(kid(&old)));
    }

    #[test]
    fn changes_and_replays_fail() {
        let key = SigningKey::generate(&mut OsRng);
        let mut body = signed(&[(PROOF, &key)]);
        body.body["nonce"] = json!("abd");
        assert!(verify(&body, FROM, PROOF).is_err());
        let mut thread = signed(&[(PROOF, &key)]);
        thread.thid = Some("t2".into());
        assert!(verify(&thread, FROM, PROOF).is_err());
        assert!(verify(&signed(&[(PROOF, &key)]), "did:peer:2.Ez6LSother", PROOF).is_err());
        assert_eq!(
            verify(&signed(&[(PROOF, &key)]), FROM, PRIOR_PROOF).unwrap(),
            None
        );
    }
}
