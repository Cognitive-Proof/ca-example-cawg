//! The CA's state, kept in one JSON file (`$DATA_DIR/state.json`).
//! Fine for an example; a real CA keeps an audited database.

use std::{
    collections::BTreeMap,
    io::Write as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::Result;
use owt_agent::{Connection, Invitation, OwnDid};
use owt_didcomm::Message;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    now_secs,
    offer::OfferRef,
    person::{Evidence, PersonCheck},
    protocol::{Method, Profile},
};

#[derive(Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub enrollments: BTreeMap<String, Enrollment>,
    /// Keyed by serial (hex).
    #[serde(default)]
    pub certificates: BTreeMap<String, CertRecord>,
    #[serde(default)]
    pub outbox: Vec<Email>,
    #[serde(default)]
    pub crl_number: u64,
    /// Finished exchanges, by invitation id, to answer a wallet that missed
    /// the answer. In the same file as what they did, so that one can't be
    /// saved without the other.
    #[serde(default)]
    pub exchanges: BTreeMap<String, Exchange>,
    /// The codes mailed to wallets' addresses in the last hour.
    #[serde(default)]
    pub deliveries: Vec<Delivery>,
    /// Who accepted the subscriber agreement for a public invitation, by the
    /// invitation's id.
    #[serde(default)]
    pub acceptances: BTreeMap<String, Acceptance>,
}

/// A connection whose exchange had its effect: a certificate was issued or
/// revoked.
#[derive(Clone, Serialize, Deserialize)]
pub struct Exchange {
    pub invitation: Invitation,
    /// Our DID of the connection, with its private keys.
    pub did: OwnDid,
    pub connection: Connection,
    pub thid: String,
    /// The certificate issued, waiting for its `ack`; none for a `revoke`.
    pub serial: Option<String>,
    /// When to forget it.
    pub until: i64,
    /// The wallet's messages, by id.
    pub receipts: BTreeMap<String, Receipt>,
}

/// A message we got, and the last answer to it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Receipt {
    /// Of the whole message.
    pub digest: String,
    pub answer: Option<Message>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Delivery {
    pub mailbox: String,
    /// The connection's invitation.
    pub invitation: String,
    pub at: i64,
}

/// The subscriber agreement, accepted on the website for an email or a DID. An
/// offer has its own, which the wallet's `approval` accepts.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Acceptance {
    pub version: String,
    /// Of the text, in base64url.
    pub sha256: String,
    pub at: i64,
}

/// A web enrollment (proofing method `enrollment`).
#[derive(Clone, Serialize, Deserialize)]
pub struct Enrollment {
    pub id: String,
    /// Empty for a verified person.
    pub email: String,
    /// The checks for a verified person's certificate.
    #[serde(default)]
    pub person: Option<PersonCheck>,
    /// None for a verified person.
    #[serde(default)]
    pub agreement: Option<Acceptance>,
    pub created: i64,
    /// SHA-256 (b64url) of the code mailed to `email`.
    pub code_hash: Option<String>,
    pub code_expires: i64,
    pub code_attempts: u32,
    /// The mailbox is verified: the code was entered on the website. For a
    /// person, all checks passed.
    pub verified: bool,
    /// The single-use invitation bound to this enrollment.
    pub invitation_id: Option<String>,
    pub invitation_expires: i64,
    /// The key a wallet asked to certify, waiting for confirmation.
    pub pending_key: Option<String>,
    pub fingerprint: Option<String>,
    pub confirmed: bool,
    /// The certificate issued for this enrollment.
    pub serial: Option<String>,
    /// The last problem, shown on the page.
    pub error: Option<String>,
}

impl Enrollment {
    pub fn new(id: String, email: String) -> Self {
        Self {
            id,
            email,
            person: None,
            agreement: None,
            created: now_secs(),
            code_hash: None,
            code_expires: 0,
            code_attempts: 0,
            verified: false,
            invitation_id: None,
            invitation_expires: 0,
            pending_key: None,
            fingerprint: None,
            confirmed: false,
            serial: None,
            error: None,
        }
    }

    /// Ends the exchange with a wallet. A person's checks end with it.
    pub fn stop(&mut self, why: &str) {
        self.pending_key = None;
        self.fingerprint = None;
        self.confirmed = false;
        self.error = Some(why.into());
        if let Some(person) = &mut self.person {
            person.fail();
        }
    }
}

/// What a verified person's certificate was issued on.
#[derive(Clone, Serialize, Deserialize)]
pub struct Approved {
    pub offer: OfferRef,
    pub evidence: Evidence,
    /// The preview's body: the certificate and the agreement.
    pub preview: Value,
    /// The wallet's `approval`, with its proof.
    pub approval: Message,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CertRecord {
    pub serial: String,
    pub profile: Profile,
    /// `mailto:…`, the person's DID, the service's did:web, or for a verified person the key.
    pub identifier: String,
    /// The certified key, as a did:key.
    pub key: String,
    pub method: Method,
    pub policy: String,
    pub issued: i64,
    pub not_after: i64,
    /// When this identity was last proofed (kept across renewals).
    pub proofed_at: i64,
    pub chain_pem: String,
    pub enrollment: Option<String>,
    /// The wallet acknowledged the certificate.
    pub acked: bool,
    pub renews: Option<String>,
    pub revoked: Option<Revocation>,
    /// With an offer only.
    #[serde(default)]
    pub approved: Option<Approved>,
    /// For an email or a DID. A renewal keeps it.
    #[serde(default)]
    pub agreement: Option<Acceptance>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Revocation {
    pub at: i64,
    pub reason: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Email {
    pub to: String,
    pub subject: String,
    /// Empty for email sent through Resend: codes aren't kept.
    pub body: String,
    pub sent_at: i64,
    /// `outbox` (not sent) or `resend`.
    #[serde(default)]
    pub delivery: String,
}

#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    state: Arc<Mutex<State>>,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("state.json");
        let state = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path,
            state: Arc::new(Mutex::new(state)),
        })
    }

    /// Reads the state.
    pub fn read<T>(&self, f: impl FnOnce(&State) -> T) -> T {
        f(&self.state.lock().unwrap())
    }

    /// Changes the state and saves it.
    pub fn write<T>(&self, f: impl FnOnce(&mut State) -> T) -> Result<T> {
        let mut state = self.state.lock().unwrap();
        let out = f(&mut state);
        let tmp = self.path.with_extension("json.tmp");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            // It holds the keys of finished connections
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&serde_json::to_vec_pretty(&*state)?)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &self.path)?;
        Ok(out)
    }

    /// Records an email in the outbox. Without Resend that is all
    /// "sending" does, and /outbox shows it.
    pub fn record_email(&self, email: Email) -> Result<()> {
        self.write(|s| s.outbox.push(email))
    }
}
