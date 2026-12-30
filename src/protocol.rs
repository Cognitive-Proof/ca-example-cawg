//! CAWG Certificate Enrollment 1.0: message types, profiles, proofing
//! methods and problem codes (docs/cawg-cert-enroll-1.0.md).

use owt_didcomm::Message;
use serde::{Deserialize, Serialize};

pub const PIURI: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0";

pub const REQUEST: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/request";
pub const CHALLENGE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/challenge";
pub const RESPONSE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/response";
pub const STATUS: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/status";
pub const PREVIEW: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/preview";
pub const APPROVAL: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/approval";
pub const ISSUE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/issue";
pub const ACK: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/ack";
pub const REVOKE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/revoke";
pub const DECLINE: &str = "https://cawg.io/protocols/cawg-cert-enroll/1.0/decline";

pub use owt_agent::protocols::{PROBLEM_REPORT, TRUST_PING_RESPONSE};

/// Invitation goal code.
pub const GOAL_ENROLL: &str = "cawg.cert-enroll";

pub const CSR_MEDIA_TYPE: &str = "application/pkcs10";
pub const AGREEMENT_MEDIA_TYPE: &str = "text/plain";
pub const CHAIN_MEDIA_TYPE: &str = "application/pem-certificate-chain";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// A person: rfc822Name SAN = the verified email, or URI SAN = the
    /// checked DID. With an offer, what
    /// the approved preview says.
    Participant,
    /// A service's agent key: URI SAN = the service's origin.
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Method {
    /// Identity proofed on the CA's website; the invitation is bound to it.
    Enrollment,
    /// A code sent to the requested email.
    EmailCode,
    /// The person's DID lists the key (`participant`).
    Did,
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
            Method::Did => "did",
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
    /// The wallet's: the challenge isn't provably by the CA it names.
    pub const CA_UNVERIFIED: &str = "e.p.msg.cawg-cert-enroll.ca-unverified";
    pub const STATUS_UNAVAILABLE: &str = "e.p.msg.cawg-cert-enroll.status-unavailable";
    pub const DID_MISMATCH: &str = "e.p.msg.cawg-cert-enroll.did-mismatch";
    pub const DID_UNAVAILABLE: &str = "e.p.msg.cawg-cert-enroll.did-unavailable";
    pub const UNSUPPORTED_OFFER: &str = "e.p.msg.cawg-cert-enroll.unsupported-offer";
    pub const OFFER_CHANGED: &str = "e.p.msg.cawg-cert-enroll.offer-changed";
    pub const PREVIEW_MISMATCH: &str = "e.p.msg.cawg-cert-enroll.preview-mismatch";
    pub const UNEXPECTED: &str = "e.p.msg.cawg-cert-enroll.unexpected-message";
}

/// How far a sender's clock may be ahead.
const CLOCK_SKEW: u64 = 60;
/// The longest an exchange may last, from its opening message.
pub const LONGEST: u64 = 24 * 60 * 60;
/// The same, for a request that offers `enrollment`.
pub const LONGEST_ENROLLMENT: u64 = 7 * 24 * 60 * 60;

/// Why a message can't be processed: a problem code and a comment.
pub type Fault = (&'static str, String);

/// Checks what every message needs, when it is first processed: its
/// addresses and times. `deadline` is the exchange's, none for a message
/// that opens one.
pub fn check_envelope(msg: &Message, now: i64, deadline: Option<u64>) -> Result<(), Fault> {
    let now = now.max(0) as u64;
    let unexpected = |why: &str| Err((problem::UNEXPECTED, why.to_string()));
    if msg.from.is_none() || msg.to.as_ref().is_none_or(|to| to.len() != 1) {
        return unexpected("a message needs `from` and one `to`");
    }
    let (Some(created), Some(expires)) = (msg.created_time, msg.expires_time) else {
        return unexpected("a message needs `created_time` and `expires_time`");
    };
    if created > now + CLOCK_SKEW {
        return unexpected("the message is from the future");
    }
    if now >= expires {
        return Err((problem::EXPIRED, "the message has expired".into()));
    }
    if deadline.is_some_and(|deadline| expires > deadline) {
        return unexpected("the message expires after the exchange it is in");
    }
    Ok(())
}

/// Refuses an opening message that lasts longer than `longest`.
pub fn check_lifetime(msg: &Message, longest: u64) -> Result<(), Fault> {
    let created = msg.created_time.unwrap_or_default();
    if msg.expires_time.unwrap_or(u64::MAX).saturating_sub(created) > longest {
        return Err((
            problem::UNEXPECTED,
            format!("the exchange may last at most {} hours", longest / 3600),
        ));
    }
    Ok(())
}

/// Refuses body fields and attachments that the message doesn't have in the
/// protocol. A missing one is its reader's to report.
pub fn check_shape(msg: &Message, fields: &[&str], attachments: &[&str]) -> Result<(), Fault> {
    let unexpected = |why: String| Err((problem::UNEXPECTED, why));
    let Some(body) = msg.body.as_object() else {
        return unexpected("the body must be an object".into());
    };
    if let Some(field) = body.keys().find(|k| !fields.contains(&k.as_str())) {
        return unexpected(format!("unexpected body field {field}"));
    }
    let mut seen = vec![];
    for attachment in msg.attachments.iter().flatten() {
        let id = attachment.id.as_deref().unwrap_or_default();
        if !attachments.contains(&id) || seen.contains(&id) {
            return unexpected(format!("unexpected attachment {id:?}"));
        }
        seen.push(id);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn message(created: u64, expires: u64) -> Message {
        let mut msg = Message::new(REQUEST, json!({ "a": 1 })).expires_time(expires);
        msg.created_time = Some(created);
        msg.from = Some("did:peer:2.a".into());
        msg.to = Some(vec!["did:peer:2.b".into()]);
        msg
    }

    #[test]
    fn times_are_checked() {
        let code = |msg: &Message, deadline| check_envelope(msg, 1000, deadline).map_err(|e| e.0);
        assert_eq!(code(&message(1060, 2000), None), Ok(()));
        assert_eq!(code(&message(1061, 2000), None), Err(problem::UNEXPECTED));
        assert_eq!(code(&message(900, 1000), None), Err(problem::EXPIRED));
        assert_eq!(code(&message(900, 1001), Some(1001)), Ok(()));
        assert_eq!(
            code(&message(900, 1002), Some(1001)),
            Err(problem::UNEXPECTED)
        );
        let mut untimed = message(900, 2000);
        untimed.expires_time = None;
        assert_eq!(code(&untimed, None), Err(problem::UNEXPECTED));
        assert!(check_lifetime(&message(0, LONGEST), LONGEST).is_ok());
        assert!(check_lifetime(&message(0, LONGEST + 1), LONGEST).is_err());
    }

    #[test]
    fn unlisted_fields_and_attachments_are_refused() {
        let msg = message(0, 1);
        assert!(check_shape(&msg, &["a"], &[]).is_ok());
        assert!(check_shape(&msg, &["b"], &[]).is_err());
        let one = msg.attach(owt_didcomm::Attachment::json("x", json!({})));
        assert!(check_shape(&one, &["a"], &["x"]).is_ok());
        assert!(check_shape(&one, &["a"], &[]).is_err());
        let two = one.attach(owt_didcomm::Attachment::json("x", json!({})));
        assert!(check_shape(&two, &["a"], &["x"]).is_err());
    }
}
