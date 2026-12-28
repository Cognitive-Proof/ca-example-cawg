//! The keys a certificate can be for: Ed25519, or (for `agent`s) P-256.
//!
//! [`PublicKey`] is what the CA certifies and compares; [`WalletKey`] is what
//! the applicant signs CSRs and proofs with.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use ed25519_dalek::{Signer as _, Verifier as _};
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::didcomm::keys::{multibase, ED25519_PUB};

/// Multicodec prefix (varint of 0x1200) for a compressed P-256 public key.
pub const P256_PUB: [u8; 2] = [0x80, 0x24];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519([u8; 32]),
    P256(p256::PublicKey),
}

impl PublicKey {
    /// A P-256 key from a SEC1 point (compressed or not), checked to be on the curve.
    pub fn p256_from_sec1(point: &[u8]) -> Result<Self> {
        p256::PublicKey::from_sec1_bytes(point)
            .map(Self::P256)
            .map_err(|_| anyhow!("not a point on P-256"))
    }

    /// From `z…` multibase (base58btc) of a multicodec key, as in did:key and Multikey.
    pub fn from_multibase(value: &str) -> Result<Self> {
        let b58 = value
            .strip_prefix('z')
            .ok_or_else(|| anyhow!("multibase key must start with 'z'"))?;
        let bytes = bs58::decode(b58).into_vec().context("base58btc")?;
        let key = match bytes.split_at_checked(2) {
            Some((codec, key)) if codec == ED25519_PUB => {
                Self::Ed25519(key.try_into().context("Ed25519 key length")?)
            }
            Some((codec, key)) if codec == P256_PUB => Self::p256_from_sec1(key)?,
            _ => bail!("not an Ed25519 or P-256 multicodec key"),
        };
        // SEC1 has other encodings of the same point (uncompressed, compact).
        // One key must have one name, or it could be certified twice.
        if key.multibase() != value {
            bail!("not the canonical (compressed) form of this key");
        }
        Ok(key)
    }

    /// The key of a `did:key` (or one of its key ids).
    pub fn from_did_key(did_or_kid: &str) -> Result<Self> {
        let did = did_or_kid.split_once('#').map_or(did_or_kid, |(d, _)| d);
        let id = did
            .strip_prefix("did:key:")
            .ok_or_else(|| anyhow!("not a did:key: {did}"))?;
        Self::from_multibase(id)
    }

    pub fn multibase(&self) -> String {
        match self {
            Self::Ed25519(key) => multibase(&ED25519_PUB, key),
            Self::P256(key) => multibase(&P256_PUB, key.to_encoded_point(true).as_bytes()),
        }
    }

    /// `did:key:z6Mk…` (Ed25519) or `did:key:zDn…` (P-256).
    pub fn did_key(&self) -> String {
        format!("did:key:{}", self.multibase())
    }

    /// The JWS `alg` this key signs with.
    pub fn alg(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "EdDSA",
            Self::P256(_) => "ES256",
        }
    }

    /// The content of the SubjectPublicKeyInfo bit string: the raw Ed25519
    /// key, or the uncompressed P-256 point.
    pub fn spki_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.to_vec(),
            Self::P256(key) => key.to_encoded_point(false).as_bytes().to_vec(),
        }
    }

    /// The key's DER SubjectPublicKeyInfo.
    pub fn spki_der(&self) -> Vec<u8> {
        // SEQUENCE { AlgorithmIdentifier, BIT STRING } up to the key's bytes
        const ED25519: &[u8] = &[
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        const P256: &[u8] = &[
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        let prefix = match self {
            Self::Ed25519(_) => ED25519,
            Self::P256(_) => P256,
        };
        [prefix, &self.spki_bytes()].concat()
    }

    /// What a person compares between the CA and the wallet: the first 16
    /// bytes of the SHA-256 of [`Self::spki_der`], in hex groups of four.
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.spki_der());
        let groups: Vec<String> = digest[..16]
            .chunks(2)
            .map(|pair| format!("{:02X}{:02X}", pair[0], pair[1]))
            .collect();
        groups.join(" ")
    }

    /// From an Ed25519 or P-256 public JWK.
    pub fn from_jwk(jwk: &Value) -> Result<Self> {
        let coordinate = |name: &str| -> Result<[u8; 32]> {
            B64URL
                .decode(jwk[name].as_str().unwrap_or_default())?
                .try_into()
                .map_err(|_| anyhow!("bad {name} in the JWK"))
        };
        match (jwk["kty"].as_str(), jwk["crv"].as_str()) {
            (Some("OKP"), Some("Ed25519")) => Ok(Self::Ed25519(coordinate("x")?)),
            (Some("EC"), Some("P-256")) => {
                Self::p256_from_sec1(&[&[4][..], &coordinate("x")?, &coordinate("y")?].concat())
            }
            _ => bail!("not an Ed25519 or P-256 JWK"),
        }
    }

    /// Whether `jwk` is this public key.
    pub fn matches_jwk(&self, jwk: &Value) -> bool {
        Self::from_jwk(jwk).is_ok_and(|key| key == *self)
    }

    /// Checks a JWS signature (EdDSA, or ES256 as r || s) over `input`.
    pub fn verify(&self, input: &[u8], signature: &[u8]) -> Result<()> {
        let ok = match self {
            Self::Ed25519(key) => {
                let signature =
                    ed25519_dalek::Signature::from_slice(signature).context("JWS signature")?;
                ed25519_dalek::VerifyingKey::from_bytes(key)
                    .context("did:key")?
                    .verify(input, &signature)
                    .is_ok()
            }
            Self::P256(key) => {
                let signature =
                    p256::ecdsa::Signature::from_slice(signature).context("JWS signature")?;
                p256::ecdsa::VerifyingKey::from(key)
                    .verify(input, &signature)
                    .is_ok()
            }
        };
        if !ok {
            bail!("the signature doesn't verify");
        }
        Ok(())
    }
}

impl rcgen::PublicKeyData for SubjectKey {
    fn der_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm
    }
}

/// A public key in the form rcgen puts in certificates and CSRs.
pub struct SubjectKey {
    bytes: Vec<u8>,
    algorithm: &'static rcgen::SignatureAlgorithm,
}

impl From<&PublicKey> for SubjectKey {
    fn from(key: &PublicKey) -> Self {
        Self {
            bytes: key.spki_bytes(),
            algorithm: match key {
                PublicKey::Ed25519(_) => &rcgen::PKCS_ED25519,
                PublicKey::P256(_) => &rcgen::PKCS_ECDSA_P256_SHA256,
            },
        }
    }
}

/// A private key an applicant holds.
pub trait WalletKey: Send + Sync {
    fn public(&self) -> PublicKey;
    /// A JWS signature: EdDSA, or ES256 as r || s.
    fn sign_jws(&self, input: &[u8]) -> Vec<u8>;
    /// A signature as X.509 carries it: Ed25519 raw, ECDSA in DER.
    fn sign_x509(&self, input: &[u8]) -> Vec<u8>;
}

impl WalletKey for ed25519_dalek::SigningKey {
    fn public(&self) -> PublicKey {
        PublicKey::Ed25519(self.verifying_key().to_bytes())
    }

    fn sign_jws(&self, input: &[u8]) -> Vec<u8> {
        self.sign(input).to_bytes().to_vec()
    }

    fn sign_x509(&self, input: &[u8]) -> Vec<u8> {
        self.sign_jws(input)
    }
}

impl WalletKey for p256::ecdsa::SigningKey {
    fn public(&self) -> PublicKey {
        PublicKey::P256(self.verifying_key().into())
    }

    fn sign_jws(&self, input: &[u8]) -> Vec<u8> {
        let signature: p256::ecdsa::Signature = self.sign(input);
        signature.to_bytes().to_vec()
    }

    fn sign_x509(&self, input: &[u8]) -> Vec<u8> {
        let signature: p256::ecdsa::Signature = self.sign(input);
        signature.to_der().as_bytes().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // The did:key is the P-256 example in the did:key specification.
    #[test]
    fn p256_encodings() {
        let did = "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";
        let key = PublicKey::from_did_key(did).unwrap();
        assert_eq!(key.did_key(), did);
        assert_eq!(key.alg(), "ES256");
        let point = key.spki_bytes();
        assert_eq!((point.len(), point[0]), (65, 4));
        let jwk = json!({ "kty": "EC", "crv": "P-256", "x": B64URL.encode(&point[1..33]), "y": B64URL.encode(&point[33..]) });
        assert!(key.matches_jwk(&jwk));
        // The same x with the other y is another key.
        let mut other = jwk.clone();
        other["y"] = json!(B64URL.encode([1u8; 32]));
        assert!(!key.matches_jwk(&other));
        // Only compressed points are did:keys.
        assert!(PublicKey::from_multibase(&multibase(&P256_PUB, &point)).is_err());
        let mut compact = bs58::decode(&key.multibase()[1..]).into_vec().unwrap()[2..].to_vec();
        compact[0] = 5;
        assert!(PublicKey::from_multibase(&multibase(&P256_PUB, &compact)).is_err());
    }

    #[test]
    fn signatures_verify_only_with_their_key() {
        let (a, b) = (
            p256::ecdsa::SigningKey::random(&mut rand_core::OsRng),
            p256::ecdsa::SigningKey::random(&mut rand_core::OsRng),
        );
        let signature = a.sign_jws(b"input");
        assert_eq!(signature.len(), 64);
        a.public().verify(b"input", &signature).unwrap();
        assert!(a.public().verify(b"other", &signature).is_err());
        assert!(b.public().verify(b"input", &signature).is_err());
        assert!(a.public().verify(b"input", &a.sign_x509(b"input")).is_err());
    }
}
