//! The CA's DIDComm v2 side, on the `owt-agent` framework (Open Wallet
//! Tauri's), which does envelopes, DIDs, connections and transports.

pub mod agent;
pub mod client;
pub mod keys;
pub mod open;
pub mod proof;
pub mod signing;
pub mod web;

pub use owt_didcomm::{Attachment, Message};
