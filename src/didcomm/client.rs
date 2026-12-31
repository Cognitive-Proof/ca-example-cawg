//! A minimal DIDComm v2 wallet transport: accept an OOB invitation and talk
//! to the inviter over a WebSocket.

use anyhow::{anyhow, bail, Context as _, Result};
use futures_util::{SinkExt, StreamExt};
use owt_agent::OutOfBandInvitation;
use owt_didcomm::{
    did::{resolve_local, same_did, DidDoc},
    Identity, LocalResolver, Message,
};
use serde_json::Value;
use tokio_tungstenite::{tungstenite::Message as WsMessage, MaybeTlsStream, WebSocketStream};

use crate::{
    didcomm::{proof, signing::WalletKey},
    now_secs,
};

/// A wallet's pairwise identity: a did:peer:2 with no service endpoint (it
/// only receives on its own WebSocket).
#[derive(Clone)]
pub struct WalletClient(Identity);

/// An accepted invitation.
#[derive(Debug, Clone)]
pub struct Inviter {
    pub invitation: OutOfBandInvitation,
    pub did: String,
    pub ws_endpoint: String,
    doc: DidDoc,
}

impl Default for WalletClient {
    fn default() -> Self {
        Self::new()
    }
}

impl WalletClient {
    pub fn new() -> Self {
        Self(Identity::generate(&[]))
    }

    pub fn did(&self) -> &str {
        self.0.did()
    }

    /// Parses an invitation URL and resolves the inviter's WebSocket endpoint.
    pub fn accept(&self, invitation_url: &str) -> Result<Inviter> {
        let invitation = OutOfBandInvitation::parse(invitation_url)?;
        let doc = resolve_local(&invitation.from).context("inviter DID")?;
        let ws_endpoint = doc
            .didcomm_v2_services()
            .into_iter()
            .map(|s| s.uri.clone())
            .find(|uri| uri.starts_with("ws"))
            .ok_or_else(|| anyhow!("the inviter has no WebSocket endpoint"))?;
        Ok(Inviter {
            did: invitation.from.clone(),
            invitation,
            ws_endpoint,
            doc,
        })
    }

    /// Opens a WebSocket to the inviter.
    pub async fn connect(&self, inviter: &Inviter) -> Result<WsSession> {
        let stream = open(&inviter.ws_endpoint).await?;
        Ok(WsSession {
            client: self.clone(),
            inviter: inviter.clone(),
            stream,
            deadline: 0,
        })
    }
}

type Stream = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

async fn open(endpoint: &str) -> Result<Stream> {
    // Two of rustls's crypto providers are built in, and it panics on wss
    // unless one is chosen. An error means that one was already.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (stream, _) = tokio_tungstenite::connect_async(endpoint)
        .await
        .with_context(|| format!("connect {endpoint}"))?;
    Ok(stream)
}

/// A WebSocket connection to the inviter.
pub struct WsSession {
    client: WalletClient,
    inviter: Inviter,
    stream: Stream,
    /// When the exchange ends, from its opening message.
    deadline: u64,
}

/// How long an exchange may last: a person has to find an email, or confirm
/// a fingerprint.
const EXCHANGE_SECS: u64 = 60 * 60;

impl WsSession {
    /// A message from this wallet to the inviter. One without `thid` opens
    /// an exchange: it carries the invitation id as `pthid`, and says when
    /// the exchange ends.
    pub fn message(&mut self, type_: &str, body: Value, thid: Option<&str>) -> Message {
        if thid.is_none() {
            self.deadline = now_secs() as u64 + EXCHANGE_SECS;
        }
        let message = Message::new(type_, body).expires_time(self.deadline);
        self.address(match thid {
            Some(thid) => message.thid(thid),
            None => message.pthid(self.inviter.invitation.id.clone()),
        })
    }

    /// When the exchange ends.
    pub fn deadline(&self) -> u64 {
        self.deadline
    }

    /// Fills in `from` and `to`.
    pub fn address(&self, mut message: Message) -> Message {
        message.from = Some(self.client.did().to_string());
        message.to = Some(vec![self.inviter.did.clone()]);
        message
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
        let packed = self.client.0.pack(&msg, &self.inviter.doc)?;
        self.stream
            .send(WsMessage::text(packed.to_string()))
            .await?;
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
            let packed = match frame? {
                frame @ (WsMessage::Text(_) | WsMessage::Binary(_)) => frame.into_data(),
                WsMessage::Close(_) => break,
                _ => continue,
            };
            let received = self.client.0.unpack(&packed, &LocalResolver)?;
            if !received.metadata.authenticated || received.metadata.anonymous_sender {
                bail!("only authcrypt messages are accepted");
            }
            let message = received.message;
            let from = message.from.as_deref().unwrap_or_default();
            if !same_did(from, &self.inviter.did) {
                bail!("message from {from}, not the inviter");
            }
            return Ok(message);
        }
        bail!("WebSocket closed")
    }

    pub fn inviter(&self) -> &Inviter {
        &self.inviter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nobody speaks TLS here, so it can't connect, but it mustn't panic.
    #[tokio::test]
    async fn wss_has_a_crypto_provider() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        let opened = open(&format!("wss://127.0.0.1:{port}")).await;
        assert!(opened.is_err());
    }
}
