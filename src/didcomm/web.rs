//! did:web: where a service's document is, fetching it, and the keys it
//! speaks with. The CA checks an agent's document, and a wallet the CA's.

use anyhow::{anyhow, bail, Context as _, Result};
use owt_agent::{web::Web, Hosts};
use serde_json::Value;

use crate::didcomm::signing::PublicKey;

pub use owt_didcomm::did::web::did_web_of as did_from_origin;

/// `did:web:host%3Aport:path` → `https://host:port/path/did.json` (or
/// `/.well-known/did.json` without a path). `http` is used for localhost,
/// so the example runs without TLS.
pub fn did_json_url(did: &str) -> Option<String> {
    let rest = did.strip_prefix("did:web:")?;
    let mut parts = rest.split(':');
    let host = parts.next()?.replace("%3A", ":");
    let path: Vec<&str> = parts.collect();
    if host.is_empty() || host.contains(['/', '?', '#', '@', '%', '\\']) {
        return None;
    }
    if path
        .iter()
        .any(|p| p.is_empty() || p.contains(['/', '?', '#', '\\']) || *p == "..")
    {
        return None;
    }
    let name = host.split_once(':').map_or(host.as_str(), |(name, _)| name);
    let scheme = if name == "localhost" || name == "127.0.0.1" {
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

/// The host a person is shown for a did:web, with its port and path if it
/// has them.
pub fn shown_host(did: &str) -> String {
    let rest = did.strip_prefix("did:web:").unwrap_or(did);
    let mut parts = rest.split(':');
    let host = parts.next().unwrap_or_default().replace("%3A", ":");
    parts.fold(host, |shown, part| format!("{shown}/{part}"))
}

/// A client for offers and email. It follows no redirect.
pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("HTTP client")
}

/// The most that is read of a DID document.
const DOCUMENT_SIZE: usize = 256 * 1024;

/// Fetches DID documents. Whoever asks names the host, so it connects to
/// public addresses only, which it checks after looking the name up. It
/// follows no redirect: the document must come from the DID's own host.
pub struct Documents {
    web: Web,
    /// Also from this machine, over http.
    local: bool,
}

impl Documents {
    pub fn new(local: bool) -> Result<Self> {
        let web = Web::new(Hosts::default())?;
        Ok(Self { web, local })
    }

    /// For the CA at `origin`: this machine's own documents count only when
    /// the CA runs on it for development.
    pub fn for_ca(origin: &str) -> Result<Self> {
        let url = reqwest::Url::parse(origin).with_context(|| format!("bad origin {origin}"))?;
        let host = url.host_str();
        Self::new(matches!(host, Some("localhost" | "127.0.0.1" | "[::1]")))
    }

    /// The document of a did:web, checked to be that DID's.
    pub async fn get(&self, did: &str) -> Result<Value> {
        let url = did_json_url(did).ok_or_else(|| anyhow!("not a did:web: {did}"))?;
        if self.local {
            let document = self.web.users_did_web_document(did).await;
            return document.with_context(|| format!("fetch {url}"));
        }
        // Takes https only, so not this machine's
        let bytes = self.web.get(
            &url,
            "application/did+json, application/json",
            DOCUMENT_SIZE,
        );
        let bytes = bytes.await.with_context(|| format!("fetch {url}"))?;
        let doc: Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("{url} is not a DID document"))?;
        if doc["id"] != did {
            bail!("{url} is the document of {}, not {did}", doc["id"]);
        }
        Ok(doc)
    }
}

/// The keys `doc` lists under `assertionMethod`, by reference or embedded,
/// with their absolute ids.
pub fn assertion_keys(doc: &Value) -> Vec<(String, PublicKey)> {
    let did = doc["id"].as_str().unwrap_or_default();
    let absolute = |id: &str| {
        if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        }
    };
    let read = |method: &Value| {
        let id = absolute(method["id"].as_str()?);
        let key = match method["publicKeyMultibase"].as_str() {
            Some(multibase) => PublicKey::from_multibase(multibase),
            None => PublicKey::from_jwk(&method["publicKeyJwk"]),
        };
        Some((id, key.ok()?))
    };
    let methods = doc["verificationMethod"].as_array();
    let listed = doc["assertionMethod"].as_array();
    listed
        .into_iter()
        .flatten()
        .filter_map(|entry| match entry {
            Value::String(id) if id.starts_with("did:key:") => {
                Some((id.clone(), PublicKey::from_did_key(id).ok()?))
            }
            Value::String(id) => methods
                .into_iter()
                .flatten()
                .find(|m| {
                    m["id"]
                        .as_str()
                        .is_some_and(|mid| absolute(mid) == absolute(id))
                })
                .and_then(read),
            Value::Object(_) => read(entry),
            _ => None,
        })
        .collect()
}

/// The key `doc` lists under `assertionMethod` as `kid`.
pub fn assertion_key(doc: &Value, kid: &str) -> Option<PublicKey> {
    let mut keys = assertion_keys(doc).into_iter();
    keys.find(|(id, _)| id == kid).map(|(_, key)| key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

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
        // Only localhost itself goes without TLS
        assert_eq!(
            did_json_url("did:web:localhost.example.com").unwrap(),
            "https://localhost.example.com/.well-known/did.json"
        );
        for bad in ["did:web:", "did:web:a%2Fb", "did:web:a:..:b", "did:web:u@h"] {
            assert_eq!(did_json_url(bad), None, "{bad}");
        }
        assert_eq!(
            shown_host("did:web:example.com%3A8443:a"),
            "example.com:8443/a"
        );
    }

    /// Serves `body` for a DID's document. Returns the DID and how often it was asked for.
    async fn serve(body: impl Fn(&str) -> Vec<u8>) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let did = format!(
            "did:web:localhost%3A{}",
            listener.local_addr().unwrap().port()
        );
        let (body, asked) = (body(&did), Arc::new(AtomicUsize::new(0)));
        let count = asked.clone();
        let answer = move || async move {
            count.fetch_add(1, Ordering::SeqCst);
            body
        };
        let app = axum::Router::new().route("/.well-known/did.json", axum::routing::get(answer));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (did, asked)
    }

    #[tokio::test]
    async fn only_a_ca_on_this_machine_reads_documents_from_it() {
        let document = |did: &str| serde_json::to_vec(&json!({ "id": did })).unwrap();
        let (did, asked) = serve(document).await;
        let public = Documents::for_ca("https://ca.example").unwrap();
        for local in [did.clone(), did.replace("localhost", "127.0.0.1")] {
            assert!(public.get(&local).await.is_err(), "{local}");
        }
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        for origin in ["http://localhost:4011", "http://127.0.0.1:4011"] {
            let documents = Documents::for_ca(origin).unwrap();
            assert_eq!(documents.get(&did).await.unwrap()["id"], did.as_str());
            // Nor may a developer's CA be sent into the network it is in
            for inside in ["10.0.0.1", "192.168.1.1", "169.254.169.254"] {
                let e = documents.get(&format!("did:web:{inside}")).await;
                assert!(format!("{:#}", e.unwrap_err()).contains("not on the public internet"));
            }
        }
        for inside in ["10.0.0.1", "192.168.1.1", "169.254.169.254", "2130706433"] {
            let e = public.get(&format!("did:web:{inside}")).await;
            let e = format!("{:#}", e.unwrap_err());
            assert!(e.contains("not on the public internet"), "{inside}: {e}");
        }
    }

    #[tokio::test]
    async fn a_huge_document_is_refused() {
        let huge = |did: &str| {
            serde_json::to_vec(&json!({ "id": did, "more": "x".repeat(DOCUMENT_SIZE) })).unwrap()
        };
        let (did, _) = serve(huge).await;
        let e = Documents::new(true).unwrap().get(&did).await.unwrap_err();
        assert!(format!("{e:#}").contains("too large"), "{e:#}");
    }
}
