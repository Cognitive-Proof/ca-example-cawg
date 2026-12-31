//! An example CAWG certificate authority that enrolls wallets over DIDComm
//! v2, implementing CAWG Certificate Enrollment 1.0
//! (docs/cawg-cert-enroll-1.0.md).
//!
//! - [`didcomm`]: the DIDComm v2 agent, on the `owt-agent` framework, and
//!   did:key message proofs
//! - [`ca`]: the root, leaf issuance for the `participant` and `agent`
//!   profiles, certificate policies and the CRL
//! - [`enroll`]: the CA's side of the protocol
//! - [`offer`]: enrollment manifests, and what follows from one
//! - [`person`]: the offer for a verified person, with simulated checks
//! - [`autra`]: the membership card that AUTRA's members show
//! - [`wallet`]: the applicant's side, used by `enroll-wallet` and the tests
//! - [`http`]: the website API, DIDComm endpoints and the React front end

pub mod autra;
pub mod ca;
pub mod didcomm;
pub mod enroll;
pub mod http;
pub mod mail;
pub mod offer;
pub mod person;
pub mod protocol;
pub mod store;
pub mod wallet;
pub mod x509;

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
