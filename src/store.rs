//! The CA's state, kept in one JSON file (`$DATA_DIR/state.json`).
//! Fine for an example; a real CA keeps an audited database.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::protocol::{Method, Profile};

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
}

/// A web enrollment (proofing method `enrollment`).
#[derive(Clone, Serialize, Deserialize)]
pub struct Enrollment {
    pub id: String,
    pub email: String,
    pub created: i64,
    /// SHA-256 (b64url) of the code mailed to `email`.
    pub code_hash: Option<String>,
    pub code_expires: i64,
    pub code_attempts: u32,
    /// The mailbox is verified: the code was entered on the website.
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

#[derive(Clone, Serialize, Deserialize)]
pub struct CertRecord {
    pub serial: String,
    pub profile: Profile,
    /// `mailto:…` or the service's did:web.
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
    pub body: String,
    pub sent_at: i64,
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
        std::fs::write(&tmp, serde_json::to_vec_pretty(&*state)?)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(out)
    }

    /// "Sends" an email: this example only keeps an outbox, shown at
    /// /outbox.
    pub fn send_email(&self, to: &str, subject: &str, body: &str) -> Result<()> {
        tracing::info!(to, subject, "email (outbox only)");
        self.write(|s| {
            s.outbox.push(Email {
                to: to.into(),
                subject: subject.into(),
                body: body.into(),
                sent_at: crate::now_secs(),
            })
        })
    }
}
