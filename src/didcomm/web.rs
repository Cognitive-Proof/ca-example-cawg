//! The CA's own did:web identity.

use didcomm::did::{
    DIDCommMessagingService, DIDDoc, Service, ServiceKind, VerificationMaterial,
    VerificationMethod, VerificationMethodType,
};
use serde_json::{json, Value};

use crate::didcomm::keys::KeyPair;

/// `https://host:port/path` → `did:web:host%3Aport:path`.
pub fn did_from_origin(origin: &str) -> String {
    let rest = origin
        .trim_end_matches('/')
        .split_once("://")
        .map_or(origin, |(_, r)| r);
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let mut did = format!("did:web:{}", host.replace(':', "%3A"));
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        did.push(':');
        did.push_str(segment);
    }
    did
}

/// `did:web:host%3Aport:path` → `https://host:port/path/did.json` (or
/// `/.well-known/did.json` without a path). `http` is used for localhost,
/// so the example runs without TLS.
pub fn did_json_url(did: &str) -> Option<String> {
    let rest = did.strip_prefix("did:web:")?;
    let mut parts = rest.split(':');
    let host = parts.next()?.replace("%3A", ":");
    let path: Vec<&str> = parts.collect();
    let scheme = if host.starts_with("localhost") || host.starts_with("127.0.0.1") {
        "http"
    } else {
        "https"
    };
    Some(if path.is_empty() {
        format!("{scheme}://{host}/.well-known/did.json")
    } else {
        format!("{scheme}://{host}/{}/did.json", path.join("/"))
    })
}

/// The origin a did:web is served from (`https://host[:port]`).
pub fn origin_of(did: &str) -> Option<String> {
    let url = did_json_url(did)?;
    let (scheme, rest) = url.split_once("://")?;
    Some(format!("{scheme}://{}", rest.split('/').next()?))
}

/// The CA's did:web: its keys, published at `<origin>/.well-known/did.json`,
/// with DIDComm endpoints on the origin and a `CawgCertificateAuthority`
/// service naming the roots it issues under.
pub struct WebDid {
    pub did: String,
    pub keys: KeyPair,
    pub endpoints: Vec<String>,
    /// The `serviceEndpoint` of the `CawgCertificateAuthority` service.
    pub ca_service: Value,
}

impl WebDid {
    pub fn new(origin: &str, keys: KeyPair, endpoints: Vec<String>, ca_service: Value) -> Self {
        Self {
            did: did_from_origin(origin),
            keys,
            endpoints,
            ca_service,
        }
    }

    pub fn x25519_kid(&self) -> String {
        format!("{}#key-x25519", self.did)
    }

    pub fn ed25519_kid(&self) -> String {
        format!("{}#key-ed25519", self.did)
    }

    /// The document in the didcomm crate's form, for local resolution.
    pub fn doc(&self) -> DIDDoc {
        DIDDoc {
            id: self.did.clone(),
            key_agreement: vec![self.x25519_kid()],
            authentication: vec![self.ed25519_kid()],
            verification_method: vec![
                VerificationMethod {
                    id: self.x25519_kid(),
                    type_: VerificationMethodType::X25519KeyAgreementKey2020,
                    controller: self.did.clone(),
                    verification_material: VerificationMaterial::Multibase {
                        public_key_multibase: self.keys.x25519_multibase(),
                    },
                },
                VerificationMethod {
                    id: self.ed25519_kid(),
                    type_: VerificationMethodType::Ed25519VerificationKey2020,
                    controller: self.did.clone(),
                    verification_material: VerificationMaterial::Multibase {
                        public_key_multibase: self.keys.ed25519_multibase(),
                    },
                },
            ],
            service: self
                .endpoints
                .iter()
                .enumerate()
                .map(|(n, uri)| Service {
                    id: format!("{}#didcomm-{n}", self.did),
                    service_endpoint: ServiceKind::DIDCommMessaging {
                        value: DIDCommMessagingService {
                            uri: uri.clone(),
                            accept: Some(vec!["didcomm/v2".into()]),
                            routing_keys: vec![],
                        },
                    },
                })
                .collect(),
        }
    }

    /// The published `did.json` (W3C DID Core).
    pub fn did_json(&self) -> Value {
        let mut services: Vec<Value> = self
            .endpoints
            .iter()
            .enumerate()
            .map(|(n, uri)| {
                json!({
                    "id": format!("{}#didcomm-{n}", self.did),
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": { "uri": uri, "accept": ["didcomm/v2"] }
                })
            })
            .collect();
        services.push(json!({
            "id": format!("{}#cawg-ca", self.did),
            "type": "CawgCertificateAuthority",
            "serviceEndpoint": self.ca_service,
        }));
        json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/suites/ed25519-2020/v1",
                "https://w3id.org/security/suites/x25519-2020/v1"
            ],
            "id": self.did,
            "verificationMethod": [
                { "id": self.x25519_kid(), "type": "X25519KeyAgreementKey2020", "controller": self.did, "publicKeyMultibase": self.keys.x25519_multibase() },
                { "id": self.ed25519_kid(), "type": "Ed25519VerificationKey2020", "controller": self.did, "publicKeyMultibase": self.keys.ed25519_multibase() }
            ],
            "authentication": [self.ed25519_kid()],
            "assertionMethod": [self.ed25519_kid()],
            "keyAgreement": [self.x25519_kid()],
            "service": services
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_web_encoding() {
        assert_eq!(
            did_from_origin("https://ca.example.com/"),
            "did:web:ca.example.com"
        );
        assert_eq!(
            did_from_origin("http://localhost:8080"),
            "did:web:localhost%3A8080"
        );
        assert_eq!(
            did_from_origin("https://example.com/a/b"),
            "did:web:example.com:a:b"
        );
        assert_eq!(
            did_json_url("did:web:localhost%3A8080").unwrap(),
            "http://localhost:8080/.well-known/did.json"
        );
        assert_eq!(
            did_json_url("did:web:example.com:a:b").unwrap(),
            "https://example.com/a/b/did.json"
        );
        assert_eq!(
            origin_of("did:web:example.com:a").unwrap(),
            "https://example.com"
        );
    }
}
