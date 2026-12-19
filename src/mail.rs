//! Email delivery through Resend (https://resend.com).
//!
//! Without a Resend key the CA only keeps an outbox, shown at /outbox, so it
//! runs locally with no mail account. With a key it sends real email and the
//! public outbox is off: otherwise anyone could read anyone's code.

use anyhow::{bail, Result};
use serde_json::json;

const RESEND_API: &str = "https://api.resend.com/emails";
const DEFAULT_FROM: &str = "NotSSL Example <onboarding@resend.dev>";

/// How the CA sends email through Resend.
#[derive(Clone)]
pub struct Resend {
    pub api_key: String,
    /// The `From` header, e.g. `Utopia Certificate Authority <ca@utopia-world.dev>`.
    /// Its domain must be verified in the Resend account.
    pub from: String,
    /// Resend's send endpoint; tests point it at a mock.
    pub api_url: String,
}

impl Resend {
    /// From `RESEND_API_KEY`, `EMAIL_FROM` and (for tests) `RESEND_API_URL`.
    /// `None` when there is no key.
    pub fn from_env() -> Option<Self> {
        let api_key = std::env::var("RESEND_API_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty())?;
        Some(Self {
            api_key: api_key.trim().to_string(),
            from: std::env::var("EMAIL_FROM")
                .ok()
                .filter(|f| !f.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_FROM.into()),
            api_url: std::env::var("RESEND_API_URL").unwrap_or_else(|_| RESEND_API.into()),
        })
    }

    /// Sends a plain-text email.
    pub async fn send(
        &self,
        http: &reqwest::Client,
        to: &str,
        subject: &str,
        body: &str,
    ) -> Result<()> {
        let res = http
            .post(&self.api_url)
            .bearer_auth(&self.api_key)
            .json(&json!({ "from": self.from, "to": [to], "subject": subject, "text": body }))
            .send()
            .await;
        match res {
            Ok(r) if r.status().is_success() => Ok(()),
            Ok(r) => {
                let status = r.status();
                let detail = r.text().await.unwrap_or_default();
                tracing::warn!(%status, detail, "Resend refused the email");
                bail!("the email could not be sent ({status}); try again later")
            }
            Err(e) => {
                tracing::warn!(error = %e, "Resend unreachable");
                bail!("the email could not be sent; try again later")
            }
        }
    }
}
