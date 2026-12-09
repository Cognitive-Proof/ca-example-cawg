//! CAWG Certificate Enrollment 1.0: message types, profiles, proofing
//! methods and problem codes (docs/cawg-cert-enroll-1.0.md).

use serde::{Deserialize, Serialize};

pub const PIURI: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0";

pub const REQUEST: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/request";
pub const CHALLENGE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/challenge";
pub const RESPONSE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/response";
pub const STATUS: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/status";
pub const ISSUE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/issue";
pub const ACK: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/ack";
pub const REVOKE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/revoke";
pub const DECLINE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/decline";

pub const PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";
pub const TRUST_PING: &str = "https://didcomm.org/trust-ping/2.0/ping";
pub const TRUST_PING_RESPONSE: &str = "https://didcomm.org/trust-ping/2.0/ping-response";
pub const DISCOVER_QUERIES: &str = "https://didcomm.org/discover-features/2.0/queries";
pub const DISCOVER_DISCLOSE: &str = "https://didcomm.org/discover-features/2.0/disclose";

/// Invitation goal code.
pub const GOAL_ENROLL: &str = "cawg.cert-enroll";

pub const CSR_MEDIA_TYPE: &str = "application/pkcs10";
pub const CHAIN_MEDIA_TYPE: &str = "application/pem-certificate-chain";

pub fn is_enroll(type_: &str) -> bool {
    type_
        .strip_prefix(PIURI)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// A person: rfc822Name SAN = the verified email.
    Participant,
    /// A service's agent key: URI SAN = the service's origin.
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Method {
    /// Identity proofed on the CA's website; the invitation is bound to it.
    Enrollment,
    /// A 6-digit code sent to the requested email.
    EmailCode,
    /// The service's did:web lists the key (`agent`).
    DidWeb,
    /// Renewal of an unexpired certificate for the same identity.
    Renewal,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Enrollment => "enrollment",
            Method::EmailCode => "email-code",
            Method::DidWeb => "did-web",
            Method::Renewal => "renewal",
        }
    }
}

/// Report Problem 2.0 codes.
pub mod problem {
    pub const EXPIRED: &str = "e.p.msg.cawg-cert-enroll.expired";
    pub const INVALID_CSR: &str = "e.p.msg.cawg-cert-enroll.invalid-csr";
    pub const UNSUPPORTED_KEY: &str = "e.p.msg.cawg-cert-enroll.unsupported-key";
    pub const UNSUPPORTED_PROFILE: &str = "e.p.msg.cawg-cert-enroll.unsupported-profile";
    pub const KEY_REUSED: &str = "e.p.msg.cawg-cert-enroll.key-reused";
    pub const KEY_BINDING: &str = "e.p.msg.cawg-cert-enroll.key-binding";
    pub const INVALID_NONCE: &str = "e.p.msg.cawg-cert-enroll.invalid-nonce";
    pub const ENROLLMENT_NOT_FOUND: &str = "e.p.msg.cawg-cert-enroll.enrollment-not-found";
    pub const PROOFING_FAILED: &str = "e.p.msg.cawg-cert-enroll.proofing-failed";
    /// A wrong `email-code`: scope `m`, so the wallet may send another `response`.
    pub const WRONG_CODE: &str = "e.m.msg.cawg-cert-enroll.proofing-failed";
    pub const NOT_CONFIRMED: &str = "e.p.msg.cawg-cert-enroll.not-confirmed";
    pub const CHAIN_MISMATCH: &str = "e.p.msg.cawg-cert-enroll.chain-mismatch";
    pub const RENEWAL_REFUSED: &str = "e.p.msg.cawg-cert-enroll.renewal-refused";
    pub const UNEXPECTED: &str = "e.p.msg.cawg-cert-enroll.unexpected-message";
}
