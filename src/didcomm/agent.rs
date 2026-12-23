//! The CA's side of DIDComm: an invitation for each enrollment, and delivery
//! of enrollment messages to its handler.
//!
//! Each invitation gets a fresh pairwise did:peer:2. A wallet accepts by
//! sending its first authcrypt message to that DID, which fixes the
//! connection's other party: an invitation is good for one wallet only.
//! Enrollment messages go to the connection's inbox; the handler answers
//! on the wallet's WebSocket, since issuing can wait on the person
//! confirming the key on the CA's site.
//!
//! The framework (`owt_agent`) does the DIDs, connections and transports,
//! Trust Ping 2.0 and Discover Features 2.0.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use owt_agent::{
    protocols::{problem_report, PROBLEM_REPORT, REPORT_PROBLEM_PROTOCOL},
    AgentConfig, AgentEvent, Hooks, Invitation, Outcome, PeerMethod, Protocol,
};
use owt_didcomm::{
    did::web::{did_web_of, WebDid},
    Message, PublicKey,
};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::{
    didcomm::keys::KeyPair,
    protocol::{self, PIURI},
};

/// A message for a connection's handler, with its authenticated sender.
#[derive(Debug, Clone)]
pub struct Inbound {
    pub message: Message,
    pub from: String,
}

/// A new connection's handle for its handler.
pub struct Pending {
    pub invitation: Invitation,
    pub inbox: mpsc::UnboundedReceiver<Inbound>,
}

struct Enrollment {
    our_did: String,
    /// The framework's connection, once a wallet took the invitation.
    connection: Option<String>,
    inbox: mpsc::UnboundedSender<Inbound>,
}

/// The enrollments under way, by invitation id.
#[derive(Default)]
struct Enrollments(Mutex<HashMap<String, Enrollment>>);

impl Hooks for Enrollments {
    fn event(&self, event: &AgentEvent) {
        if let AgentEvent::ConnectionCreated { connection } = event {
            let mut enrollments = self.0.lock().unwrap();
            if let Some(e) = enrollments
                .values_mut()
                .find(|e| e.our_did == connection.our_did)
            {
                e.connection = Some(connection.id.clone());
            }
        }
    }
}

/// CAWG Certificate Enrollment 1.0: messages go to the enrollment's
/// handler. So do problem reports, which may be about it.
struct EnrollProtocol(Arc<Enrollments>);

#[async_trait]
impl Protocol for EnrollProtocol {
    fn protocols(&self) -> &[&str] {
        &[PIURI, REPORT_PROBLEM_PROTOCOL]
    }

    fn disclosed(&self) -> &[&str] {
        &[PIURI]
    }

    async fn handle(
        &self,
        _: &owt_agent::Agent,
        inbound: &owt_agent::Inbound,
    ) -> owt_agent::Result<Outcome> {
        let message = &inbound.message;
        let delivered = {
            let enrollments = self.0 .0.lock().unwrap();
            enrollments
                .values()
                .find(|e| e.connection.as_ref() == Some(&inbound.connection_id))
                .is_some_and(|e| {
                    let from = message.from.clone().unwrap_or_default();
                    let message = message.clone();
                    e.inbox.send(Inbound { message, from }).is_ok()
                })
        };
        if delivered || message.type_ == PROBLEM_REPORT {
            return Ok(Outcome::Done);
        }
        Ok(Outcome::Reply(Box::new(problem_report(
            message,
            protocol::problem::EXPIRED,
            "this enrollment has ended; start a new one",
        ))))
    }
}

pub struct Agent {
    didcomm: owt_agent::Agent,
    did: String,
    did_json: Value,
    enrollments: Arc<Enrollments>,
}

impl Agent {
    /// `service_keys` are the CA's did:web keys, and `ca_service` the
    /// `serviceEndpoint` of its `CawgCertificateAuthority` service, which
    /// names the roots it issues under.
    pub fn new(origin: &str, service_keys: &KeyPair, ca_service: Value) -> Result<Self> {
        let origin = origin.trim_end_matches('/');
        let enrollments = Arc::new(Enrollments::default());
        let config = AgentConfig {
            hooks: enrollments.clone(),
            // For wallets that don't resolve did:peer:4
            peer_method: PeerMethod::Peer2,
            invitation_base_url: format!("{origin}/oob"),
            ..AgentConfig::service(&format!("{origin}/didcomm"))
        };
        let web = WebDid {
            did: did_web_of(origin),
            authentication: PublicKey::Ed25519(service_keys.ed25519.verifying_key().to_bytes()),
            key_agreement: PublicKey::X25519(
                x25519_dalek::PublicKey::from(&service_keys.x25519).to_bytes(),
            ),
            endpoints: config
                .endpoint
                .iter()
                .chain(&config.websocket_endpoint)
                .cloned()
                .collect(),
        };
        let mut did_json = web.document();
        if let Some(services) = did_json["service"].as_array_mut() {
            services.push(json!({
                "id": format!("{}#cawg-ca", web.did),
                "type": "CawgCertificateAuthority",
                "serviceEndpoint": ca_service,
            }));
        }
        let didcomm = owt_agent::Agent::new(config)?;
        didcomm.register(Arc::new(EnrollProtocol(enrollments.clone())));
        Ok(Self {
            didcomm,
            did: web.did,
            did_json,
            enrollments,
        })
    }

    /// The CA's did:web.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The document to publish at `<origin>/.well-known/did.json`.
    pub fn did_json(&self) -> &Value {
        &self.did_json
    }

    /// The endpoints wallets send to, for `<origin>/didcomm`.
    pub fn router(&self) -> axum::Router {
        self.didcomm.router()
    }

    /// Creates an OOB 2.0 invitation from a fresh did:peer:2. Its URL is
    /// `<origin>/oob?_oob=…`. The caller runs the connection from the
    /// returned inbox and calls [`Agent::close`] when done.
    pub async fn invite(&self, goal: &str) -> Result<Pending> {
        let invitation = self
            .didcomm
            .create_invitation(Some(goal), Some(protocol::GOAL_ENROLL), false)
            .await?;
        let (tx, inbox) = mpsc::unbounded_channel();
        self.enrollments.0.lock().unwrap().insert(
            invitation.id.clone(),
            Enrollment {
                our_did: invitation.did.clone(),
                connection: None,
                inbox: tx,
            },
        );
        Ok(Pending { invitation, inbox })
    }

    /// Forgets an invitation, its connection and its keys.
    pub async fn close(&self, invitation_id: &str) {
        self.enrollments.0.lock().unwrap().remove(invitation_id);
        if let Err(e) = self.didcomm.end_invitation(invitation_id).await {
            tracing::warn!(invitation_id, "could not forget an invitation: {e}");
        }
    }

    /// Sends `msg` to the wallet that took the invitation, over its
    /// WebSocket, filling in `from` and `to`.
    pub async fn send_on(&self, invitation_id: &str, msg: Message) -> Result<()> {
        let connection = {
            let enrollments = self.enrollments.0.lock().unwrap();
            enrollments
                .get(invitation_id)
                .and_then(|e| e.connection.clone())
        };
        let connection = connection.ok_or_else(|| anyhow!("the wallet has not connected"))?;
        Ok(self.didcomm.send(&connection, msg).await?)
    }
}
