//! `ca-example-cawg`: the example CA's web server.
//!
//! Env:
//! - `PORT` (default 4011)
//! - `PUBLIC_ORIGIN` (default `http://localhost:$PORT`): the origin wallets
//!   and browsers reach the CA at
//! - `DATA_DIR` (default `./data`): state, the generated root and the CA's
//!   DID keys
//! - `CA_CERT` and `CA_KEY`: PEM files of an existing root to issue under
//!   (e.g. a CAWG test root) instead of the generated one
//! - `WEB_DIST` (default `./web/dist`): the built front end
//! - `RESEND_API_KEY`: send email through Resend. Without it, email only
//!   goes to the outbox at /outbox
//! - `EMAIL_FROM`: the sender for Resend, on a domain verified there

use std::path::PathBuf;

use ca_example_cawg::{
    http::{build, Config},
    mail::Resend,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,didcomm=warn".into()),
        )
        .init();
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(4011);
    let origin =
        std::env::var("PUBLIC_ORIGIN").unwrap_or_else(|_| format!("http://localhost:{port}"));
    let ca_files = match (std::env::var("CA_CERT"), std::env::var("CA_KEY")) {
        (Ok(c), Ok(k)) => Some((PathBuf::from(c), PathBuf::from(k))),
        _ => None,
    };
    let config = Config {
        origin: origin.clone(),
        data_dir: std::env::var("DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| "data".into()),
        ca_files,
        web_dist: std::env::var("WEB_DIST")
            .map(PathBuf::from)
            .unwrap_or_else(|_| "web/dist".into()),
        resend: Resend::from_env(),
    };
    match &config.resend {
        Some(r) => tracing::info!("email through Resend, from {}", r.from),
        None => tracing::info!("no RESEND_API_KEY: email only goes to /outbox"),
    }
    let (router, service) = build(&config)?;
    tracing::info!(
        "CA {} at {origin}, root {}",
        service.agent.web_did().did,
        service.ca.root_fingerprint()
    );
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    axum::serve(listener, router).await?;
    Ok(())
}
