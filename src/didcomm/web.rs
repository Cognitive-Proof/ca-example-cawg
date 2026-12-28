//! did:web addresses: where a service's document is, and its origin. The CA
//! fetches an applicant's itself ([`crate::enroll`]).

pub use owt_didcomm::did::web::did_web_of as did_from_origin;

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
