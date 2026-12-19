//! An example CAWG certificate authority that enrolls wallets over DIDComm
//! v2, implementing CAWG Certificate Enrollment 1.0
//! (docs/cawg-cert-enroll-1.0.md).
//!
//! - [`didcomm`]: the DIDComm v2 agent (did:peer:2/4, did:web, OOB 2.0,
//!   authcrypt, did:key message proofs), adapted from did-com-o-tron
//! - [`ca`]: the root, leaf issuance for the `participant` and `agent`
//!   profiles, certificate policies and the CRL
//! - [`enroll`]: the CA's side of the protocol
//! - [`wallet`]: the applicant's side, used by `enroll-wallet` and the tests
//! - [`http`]: the website API, DIDComm endpoints and the React front end

pub mod ca;
pub mod didcomm;
pub mod enroll;
pub mod http;
pub mod mail;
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
