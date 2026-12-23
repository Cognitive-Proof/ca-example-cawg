//! The CA's Ed25519 + X25519 service keys, and did:key helpers.

use anyhow::{anyhow, Result};
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use x25519_dalek::StaticSecret;

/// Multicodec prefix (varint) for an Ed25519 public key.
pub const ED25519_PUB: [u8; 2] = [0xed, 0x01];

/// An Ed25519 signing key plus an X25519 key-agreement key.
pub struct KeyPair {
    pub ed25519: SigningKey,
    pub x25519: StaticSecret,
}

impl KeyPair {
    pub fn generate() -> Self {
        Self {
            ed25519: SigningKey::generate(&mut OsRng),
            x25519: StaticSecret::random_from_rng(OsRng),
        }
    }
}

pub fn multibase(codec: &[u8; 2], key: &[u8]) -> String {
    let mut bytes = codec.to_vec();
    bytes.extend_from_slice(key);
    format!("z{}", bs58::encode(bytes).into_string())
}

/// The key id did:key uses for its only verification method
/// (`did:key:z6Mk…#z6Mk…`).
pub fn did_key_kid(did: &str) -> Result<String> {
    let id = did
        .strip_prefix("did:key:")
        .ok_or_else(|| anyhow!("not a did:key"))?;
    Ok(format!("{did}#{id}"))
}
