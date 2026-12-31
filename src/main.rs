//! `ca-example-cawg`: the example CA's web server.
//!
//! Env:
//! - `PORT` (default 4011)
//! - `PUBLIC_ORIGIN` (default `http://localhost:$PORT`): the origin wallets
//!   and browsers reach the CA at
//! - `DATA_DIR` (default `./data`): state, the generated root, the intermediate
//!   and the CA's DID keys
//! - `CA_CERT` and `CA_KEY`: PEM files of an existing root to issue under
//!   (e.g. a CAWG test root) instead of the generated one
//! - `WEB_DIST` (default `./web/dist`): the built front end
//! - `RESEND_API_KEY`: send email through Resend. Without it, email only
//!   goes to the outbox at /outbox
//! - `EMAIL_FROM`: the sender for Resend, on a domain verified there
//! - `SIMULATED_PERSON=1`: offer certificates for a verified person at
//!   /person, with made-up documents and simulated checks (default off)
//! - `AUTRA_DID` (default `did:web:autra.utopia-world.dev`): who signs the
//!   membership cards for /person/autra, e.g. `did:web:localhost%3A4000`

use std::{future::IntoFuture as _, path::PathBuf, sync::Arc, time::Duration};

use ca_example_cawg::{
    autra,
    enroll::Service,
    http::{build, Config},
    mail::Resend,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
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
        simulated_person: std::env::var("SIMULATED_PERSON").is_ok_and(|v| v == "1"),
        autra: std::env::var("AUTRA_DID").unwrap_or_else(|_| autra::DID.into()),
    };
    match &config.resend {
        Some(r) => tracing::info!("email through Resend, from {}", r.from),
        None => tracing::info!("no RESEND_API_KEY: email only goes to /outbox"),
    }
    if config.simulated_person {
        tracing::warn!(
            "offering verified-person certificates after SIMULATED checks: for testing only"
        );
    }
    let (router, service) = build(&config).await?;
    tracing::info!(
        "CA {} at {origin}, root {}",
        service.agent.did(),
        service.ca.root_fingerprint()
    );
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    let serve =
        axum::serve(listener, router).with_graceful_shutdown(when_exchanges_end(service.clone()));
    tokio::select! {
        served = serve.into_future() => served?,
        () = stop_overdue() => tracing::warn!("stopped with requests or exchanges unfinished"),
    }
    Ok(())
}

/// How long a stop may take. Cloud Run kills the CA 10 seconds after asking
/// it to stop.
const STOP_WAIT: Duration = Duration::from_secs(8);

/// Waits until the CA is asked to stop, and then for
/// exchanges to have their effect, which is saved then.
async fn when_exchanges_end(service: Arc<Service>) {
    asked_to_stop().await;
    tracing::info!("stopping");
    while service.agent.busy() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn stop_overdue() {
    asked_to_stop().await;
    tokio::time::sleep(STOP_WAIT).await;
}

/// SIGTERM or Ctrl-C.
async fn asked_to_stop() {
    let interrupt = async {
        tokio::signal::ctrl_c().await.expect("listen for Ctrl-C");
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("listen for SIGTERM");
        tokio::select! {
            _ = terminate.recv() => {}
            () = interrupt => {}
        }
    }
    #[cfg(not(unix))]
    interrupt.await;
}
