//! The CA's side of DIDComm: invitations, connections, Trust Ping 2.0,
//! Discover Features 2.0, and delivery of enrollment messages to the
//! connection's handler (adapted from did-com-o-tron's agent).
//!
//! Each invitation gets a fresh pairwise did:peer:2. A wallet accepts by
//! sending its first authcrypt message to that DID, which fixes the
//! connection's other party: an invitation is good for one wallet only.
//! Enrollment messages go to the connection's inbox; the handler answers
//! on the wallet's WebSocket, since issuing can wait on the person
//! confirming the key on the CA's site.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Result};
use didcomm::Message;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::{
    didcomm::{
        envelope,
        keys::KeyPair,
        oob::{Invitation, INVITATION_TYPE},
        peer,
        resolver::{Resolver, SecretStore},
        web::WebDid,
    },
    protocol::{
        self, DISCOVER_DISCLOSE, DISCOVER_QUERIES, PIURI, PROBLEM_REPORT, TRUST_PING,
        TRUST_PING_RESPONSE,
    },
};

/// A message for a connection's handler, with its authenticated sender.
#[derive(Debug, Clone)]
pub struct Inbound {
    pub message: Message,
    pub from: String,
}

/// How a packed message arrived, and so where a reply goes.
pub enum Transport {
    Http,
    WebSocket(mpsc::UnboundedSender<String>),
}

struct Connection {
    their_did: Option<String>,
    outbound: Option<mpsc::UnboundedSender<String>>,
    inbox: mpsc::UnboundedSender<Inbound>,
}

/// A new connection's handle for its handler.
pub struct Pending {
    pub invitation: Invitation,
    pub url: String,
    pub our_did: String,
    pub inbox: mpsc::UnboundedReceiver<Inbound>,
}

pub struct Agent {
    origin: String,
    web: WebDid,
    resolver: Resolver,
    secrets: SecretStore,
    /// Keyed by our pairwise DID.
    connections: Mutex<HashMap<String, Connection>>,
}

impl Agent {
    pub fn new(origin: &str, service_keys: KeyPair, ca_service: Value) -> Self {
        let origin = origin.trim_end_matches('/').to_string();
        let web = WebDid::new(&origin, service_keys, endpoints_for(&origin), ca_service);
        let resolver = Resolver::default();
        let secrets = SecretStore::default();
        resolver.register(web.doc());
        secrets.insert(web.keys.secrets(&web.x25519_kid(), &web.ed25519_kid()));
        Self {
            origin,
            web,
            resolver,
            secrets,
            connections: Mutex::default(),
        }
    }

    pub fn web_did(&self) -> &WebDid {
        &self.web
    }

    /// Creates an OOB 2.0 invitation from a fresh did:peer:2. Its URL is
    /// `<origin>/oob?_oob=…`. The caller runs the connection from the
    /// returned inbox and calls [`Agent::close`] when done.
    pub fn invite(&self, goal: &str) -> Pending {
        let keys = KeyPair::generate();
        let our_did = peer::create(&keys, &endpoints_for(&self.origin));
        let (x_kid, ed_kid) = peer::kids(&our_did);
        self.secrets.insert(keys.secrets(&x_kid, &ed_kid));
        let invitation = Invitation {
            type_: INVITATION_TYPE.into(),
            id: new_id(),
            from: our_did.clone(),
            body: json!({ "goal_code": protocol::GOAL_ENROLL, "goal": goal, "accept": ["didcomm/v2"] }),
        };
        let url = invitation.to_url(&format!("{}/oob", self.origin));
        let (inbox, inbox_rx) = mpsc::unbounded_channel();
        self.connections.lock().unwrap().insert(
            our_did.clone(),
            Connection {
                their_did: None,
                outbound: None,
                inbox,
            },
        );
        Pending {
            invitation,
            url,
            our_did,
            inbox: inbox_rx,
        }
    }

    /// Forgets a connection and its keys.
    pub fn close(&self, our_did: &str) {
        self.connections.lock().unwrap().remove(our_did);
        self.secrets.remove_did(our_did);
    }

    /// Handles one inbound packed message. Returns a packed reply when it
    /// should go back in the HTTP response (`return_route: all`).
    pub async fn receive(&self, packed: &str, transport: Transport) -> Result<Option<String>> {
        let received = envelope::unpack(packed, &self.resolver, &self.secrets).await?;
        let (msg, from, our_did) = (received.message, received.from, received.to);

        let inbox = {
            let mut connections = self.connections.lock().unwrap();
            let conn = connections
                .get_mut(&our_did)
                .ok_or_else(|| anyhow!("no connection for {our_did}"))?;
            match &conn.their_did {
                None => conn.their_did = Some(from.clone()),
                Some(their) if *their != from => {
                    bail!("message from {from}, but this invitation was used by {their}")
                }
                Some(_) => {}
            }
            if let Transport::WebSocket(tx) = &transport {
                conn.outbound = Some(tx.clone());
            }
            conn.inbox.clone()
        };

        let reply = match msg.type_.as_str() {
            TRUST_PING => {
                (msg.body.get("response_requested") != Some(&Value::Bool(false))).then(|| {
                    Message::build(new_id(), TRUST_PING_RESPONSE.into(), json!({}))
                        .thid(msg.id.clone())
                })
            }
            TRUST_PING_RESPONSE => None,
            DISCOVER_QUERIES => Some(disclose(&msg)),
            t if t == PROBLEM_REPORT || protocol::is_enroll(t) => {
                if inbox
                    .send(Inbound {
                        message: msg.clone(),
                        from: from.clone(),
                    })
                    .is_err()
                {
                    Some(problem_report(
                        &msg,
                        protocol::problem::EXPIRED,
                        "this enrollment has ended; start a new one",
                    ))
                } else {
                    None
                }
            }
            other => Some(problem_report(
                &msg,
                "e.p.msg.unsupported",
                &format!("message type {other} is not supported"),
            )),
        };
        let Some(reply) = reply else { return Ok(None) };
        let reply = reply
            .from(our_did.clone())
            .to(from.clone())
            .created_time(now())
            .finalize();
        let packed = envelope::pack(&reply, &from, &our_did, &self.resolver, &self.secrets).await?;
        match transport {
            Transport::WebSocket(tx) => {
                tx.send(packed).map_err(|_| anyhow!("WebSocket closed"))?;
                Ok(None)
            }
            Transport::Http if return_route_all(&msg) => Ok(Some(packed)),
            Transport::Http => {
                if !self.push(&our_did, packed) {
                    tracing::warn!("reply to {from} dropped: no return route or WebSocket");
                }
                Ok(None)
            }
        }
    }

    /// Sends `msg` on the connection `our_did` over the wallet's WebSocket,
    /// filling in `from`, `to` and `created_time`.
    pub async fn send_on(&self, our_did: &str, mut msg: Message) -> Result<()> {
        let their = self
            .connections
            .lock()
            .unwrap()
            .get(our_did)
            .and_then(|c| c.their_did.clone())
            .ok_or_else(|| anyhow!("the wallet has not connected"))?;
        msg.from = Some(our_did.to_string());
        msg.to = Some(vec![their.clone()]);
        msg.created_time = Some(now());
        let packed = envelope::pack(&msg, &their, our_did, &self.resolver, &self.secrets).await?;
        if !self.push(our_did, packed) {
            bail!("the wallet has no open WebSocket");
        }
        Ok(())
    }

    fn push(&self, our_did: &str, packed: String) -> bool {
        let connections = self.connections.lock().unwrap();
        connections
            .get(our_did)
            .and_then(|c| c.outbound.as_ref())
            .is_some_and(|tx| tx.send(packed).is_ok())
    }
}

/// Discover Features 2.0: disclose this protocol when a query matches it.
fn disclose(msg: &Message) -> didcomm::MessageBuilder {
    let matches = msg.body["queries"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|q| {
            q["feature-type"] == "protocol"
                && q["match"].as_str().is_some_and(|m| {
                    m == "*"
                        || m == PIURI
                        || m.strip_suffix('*').is_some_and(|p| PIURI.starts_with(p))
                })
        });
    let disclosures = if matches {
        vec![json!({ "feature-type": "protocol", "id": PIURI, "roles": ["ca"] })]
    } else {
        vec![]
    };
    Message::build(
        new_id(),
        DISCOVER_DISCLOSE.into(),
        json!({ "disclosures": disclosures }),
    )
    .thid(msg.id.clone())
}

/// HTTP and WebSocket endpoints on `origin`.
pub fn endpoints_for(origin: &str) -> Vec<String> {
    let ws = if let Some(rest) = origin.strip_prefix("https://") {
        format!("wss://{rest}/didcomm/ws")
    } else if let Some(rest) = origin.strip_prefix("http://") {
        format!("ws://{rest}/didcomm/ws")
    } else {
        format!("{origin}/didcomm/ws")
    };
    vec![format!("{origin}/didcomm"), ws]
}

fn return_route_all(msg: &Message) -> bool {
    msg.extra_headers
        .get("return_route")
        .and_then(Value::as_str)
        == Some("all")
}

pub fn problem_report(msg: &Message, code: &str, comment: &str) -> didcomm::MessageBuilder {
    Message::build(
        new_id(),
        PROBLEM_REPORT.into(),
        json!({ "code": code, "comment": comment }),
    )
    .pthid(msg.thid.clone().unwrap_or_else(|| msg.id.clone()))
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}
