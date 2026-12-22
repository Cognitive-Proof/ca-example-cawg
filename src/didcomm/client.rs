//! A minimal DIDComm v2 wallet transport (adapted from did-com-o-tron's
//! test client): accept an OOB invitation and talk to the inviter over a
//! WebSocket.

use anyhow::{anyhow, bail, Context as _, Result};
use didcomm::Message;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio_tungstenite::{tungstenite::Message as WsMessage, MaybeTlsStream, WebSocketStream};

use crate::didcomm::{
    agent::{new_id, now},
    envelope,
    keys::KeyPair,
    oob::Invitation,
    peer, proof,
    resolver::{Resolver, SecretStore},
    signing::WalletKey,
};

/// A wallet's pairwise identity: a did:peer:2 with no service endpoint (it
/// only receives on its own WebSocket).
#[derive(Clone)]
pub struct WalletClient {
    did: String,
    resolver: Resolver,
    secrets: SecretStore,
}

/// An accepted invitation.
#[derive(Debug, Clone)]
pub struct Inviter {
    pub invitation: Invitation,
    pub did: String,
    pub ws_endpoint: String,
}

impl Default for WalletClient {
    fn default() -> Self {
        Self::new()
    }
}

impl WalletClient {
    pub fn new() -> Self {
        let keys = KeyPair::generate();
        let did = peer::create(&keys, &[]);
        let (x_kid, ed_kid) = peer::kids(&did);
        let secrets = SecretStore::default();
        secrets.insert(keys.secrets(&x_kid, &ed_kid));
        Self {
            did,
            resolver: Resolver::default(),
            secrets,
        }
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// Parses an invitation URL and resolves the inviter's WebSocket endpoint.
    pub fn accept(&self, invitation_url: &str) -> Result<Inviter> {
        let invitation = Invitation::from_url(invitation_url)?;
        let doc = peer::resolve(&invitation.from).context("inviter DID")?;
        let ws_endpoint = peer::endpoints(&doc)
            .into_iter()
            .find(|e| e.starts_with("ws"))
            .ok_or_else(|| anyhow!("the inviter has no WebSocket endpoint"))?;
        Ok(Inviter {
            did: invitation.from.clone(),
            invitation,
            ws_endpoint,
        })
    }

    /// Opens a WebSocket to the inviter.
    pub async fn connect(&self, inviter: &Inviter) -> Result<WsSession> {
        let (stream, _) = tokio_tungstenite::connect_async(&inviter.ws_endpoint)
            .await
            .with_context(|| format!("connect {}", inviter.ws_endpoint))?;
        Ok(WsSession {
            client: self.clone(),
            inviter: inviter.clone(),
            stream,
        })
    }
}

/// A WebSocket connection to the inviter.
pub struct WsSession {
    client: WalletClient,
    inviter: Inviter,
    stream: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
}

impl WsSession {
    /// A message from this wallet to the inviter. The first message of a
    /// connection carries the invitation id as `pthid`.
    pub fn message(&self, type_: &str, body: Value, thid: Option<&str>) -> Message {
        let mut builder = Message::build(new_id(), type_.into(), body)
            .from(self.client.did.clone())
            .to(self.inviter.did.clone())
            .created_time(now());
        builder = match thid {
            Some(thid) => builder.thid(thid.into()),
            None => builder.pthid(self.inviter.invitation.id.clone()),
        };
        builder.finalize()
    }

    /// Sends `msg`, adding a proof per `(attachment id, key)`.
    pub async fn send(
        &mut self,
        mut msg: Message,
        proofs: &[(&str, &dyn WalletKey)],
    ) -> Result<()> {
        if !proofs.is_empty() {
            proof::attach(&mut msg, proofs)?;
        }
        let packed = envelope::pack(
            &msg,
            &self.inviter.did,
            &self.client.did,
            &self.client.resolver,
            &self.client.secrets,
        )
        .await?;
        self.stream.send(WsMessage::text(packed)).await?;
        Ok(())
    }

    /// Waits up to `secs` for the next DIDComm message from the inviter.
    pub async fn recv_within(&mut self, secs: u64) -> Result<Message> {
        tokio::time::timeout(std::time::Duration::from_secs(secs), self.recv())
            .await
            .map_err(|_| anyhow!("no answer from the CA within {secs} s"))?
    }

    /// Waits for the next DIDComm message from the inviter.
    pub async fn recv(&mut self) -> Result<Message> {
        while let Some(frame) = self.stream.next().await {
            let text = match frame? {
                WsMessage::Text(text) => text.to_string(),
                WsMessage::Binary(bytes) => String::from_utf8(bytes.to_vec())?,
                WsMessage::Close(_) => break,
                _ => continue,
            };
            let received =
                envelope::unpack(&text, &self.client.resolver, &self.client.secrets).await?;
            if received.from != self.inviter.did {
                bail!("message from {}, not the inviter", received.from);
            }
            return Ok(received.message);
        }
        bail!("WebSocket closed")
    }

    pub fn inviter(&self) -> &Inviter {
        &self.inviter
    }
}
