//! HTTP: the website's JSON API, the CA's public files (root, CRL,
//! did.json), the DIDComm endpoints, and the React front end.

use std::{path::PathBuf, sync::Arc};

use anyhow::{anyhow, Result};
use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};
use tower_http::services::{ServeDir, ServeFile};

use crate::{
    ca::{policy, Ca},
    didcomm::{agent::Agent, keys::KeyPair},
    enroll::{self, InvitationView, Service},
    mail::Resend,
    protocol::PIURI,
    store::{CertRecord, Store},
};

pub struct Config {
    /// Public origin, e.g. `https://ca.example.com`. Sets the did:web, the
    /// DIDComm endpoints, invitation links and the CRL URL.
    pub origin: String,
    pub data_dir: PathBuf,
    /// An existing root (cert PEM, key PEM) instead of a generated one.
    pub ca_files: Option<(PathBuf, PathBuf)>,
    /// The built front end (`web/dist`).
    pub web_dist: PathBuf,
    /// Sends real email when set; otherwise the outbox at /outbox stands in.
    pub resend: Option<Resend>,
}

type AppState = Arc<Service>;

/// Builds the service and its router, and resumes what a restart
/// interrupted.
pub async fn build(config: &Config) -> Result<(Router, Arc<Service>)> {
    let origin = config.origin.trim_end_matches('/').to_string();
    let ca = Ca::load_or_create(
        &config.data_dir.join("pki"),
        config
            .ca_files
            .as_ref()
            .map(|(c, k)| (c.as_path(), k.as_path())),
        format!("{origin}/crl"),
        format!("{origin}/root.crl"),
    )?;
    let store = Store::open(&config.data_dir)?;
    let agent = Arc::new(Agent::new(
        &origin,
        &service_keys(&config.data_dir)?,
        Service::ca_service(&[ca.root_fingerprint()], &origin),
        &config.data_dir,
    )?);
    let service = Service::new(agent, ca, store, &origin, config.resend.clone());
    service.resume().await?;

    let index = config.web_dist.join("index.html");
    let router = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/.well-known/did.json", get(did_json))
        // POST, and a WebSocket at /didcomm/ws
        .nest_service("/didcomm", service.agent.router())
        .route("/ca.pem", get(root_pem))
        .route("/crl", get(crl))
        .route("/root.crl", get(root_crl))
        .route("/api/ca", get(ca_info))
        .route("/api/enrollments", post(create_enrollment))
        .route("/api/enrollments/{id}", get(get_enrollment))
        .route("/api/enrollments/{id}/code", post(verify_code))
        .route("/api/enrollments/{id}/code/resend", post(resend_code))
        .route(
            "/api/enrollments/{id}/invitation",
            post(enrollment_invitation),
        )
        .route("/api/enrollments/{id}/confirm", post(confirm))
        .route("/api/enrollments/{id}/revoke", post(revoke_enrollment))
        .route("/api/invitations", post(public_invitation))
        .route("/api/certificates", get(certificates))
        .route("/api/certificates/{serial}/chain.pem", get(chain_pem))
        .route("/api/outbox", get(outbox))
        .fallback_service(ServeDir::new(&config.web_dist).fallback(ServeFile::new(index)))
        .with_state(service.clone());
    Ok((router, service))
}

/// The CA's did:web keys, kept in `$DATA_DIR/service-keys.json`.
fn service_keys(dir: &std::path::Path) -> Result<KeyPair> {
    let path = dir.join("service-keys.json");
    if let Ok(bytes) = std::fs::read(&path) {
        let v: Value = serde_json::from_slice(&bytes)?;
        let get = |k: &str| -> Result<[u8; 32]> {
            STANDARD
                .decode(v[k].as_str().unwrap_or_default())?
                .try_into()
                .map_err(|_| anyhow!("bad {k} in {}", path.display()))
        };
        return Ok(KeyPair {
            ed25519: ed25519_dalek::SigningKey::from_bytes(&get("ed25519")?),
            x25519: get("x25519")?.into(),
        });
    }
    let keys = KeyPair::generate();
    std::fs::create_dir_all(dir)?;
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&json!({
            "ed25519": STANDARD.encode(keys.ed25519.to_bytes()),
            "x25519": STANDARD.encode(keys.x25519.to_bytes()),
        }))?,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(keys)
}

// ---- Public CA files ----

async fn did_json(State(svc): State<AppState>) -> Json<Value> {
    Json(svc.agent.did_json().clone())
}

async fn root_pem(State(svc): State<AppState>) -> Response {
    (
        [(header::CONTENT_TYPE, "application/x-pem-file")],
        svc.ca.root_pem().to_string(),
    )
        .into_response()
}

async fn crl(State(svc): State<AppState>) -> Result<Response, ApiError> {
    Ok(([(header::CONTENT_TYPE, "application/pkix-crl")], svc.crl()?).into_response())
}

/// For the intermediate, which its certificate points here for.
async fn root_crl(State(svc): State<AppState>) -> Result<Response, ApiError> {
    Ok((
        [(header::CONTENT_TYPE, "application/pkix-crl")],
        svc.ca.root_crl()?,
    )
        .into_response())
}

async fn ca_info(State(svc): State<AppState>) -> Json<Value> {
    let (issued, revoked) = svc.store.read(|s| {
        (
            s.certificates.len(),
            s.certificates
                .values()
                .filter(|c| c.revoked.is_some())
                .count(),
        )
    });
    Json(json!({
        "did": svc.agent.did(),
        "origin": svc.origin,
        "protocol": PIURI,
        "root_fingerprint": svc.ca.root_fingerprint(),
        "root_pem": svc.ca.root_pem(),
        "crl": svc.ca.crl_url(),
        "root_crl": svc.ca.root_crl_url(),
        "policies": [
            { "oid": policy::WEB_ENROLLMENT, "method": "enrollment", "label": policy::label(policy::WEB_ENROLLMENT) },
            { "oid": policy::EMAIL_CODE, "method": "email-code", "label": policy::label(policy::EMAIL_CODE) },
            { "oid": policy::DID_WEB, "method": "did-web", "label": policy::label(policy::DID_WEB) },
        ],
        "issued": issued,
        "revoked": revoked,
        "email": if svc.resend.is_some() { "resend" } else { "outbox" },
    }))
}

// ---- Web enrollment ----

#[derive(Deserialize)]
struct NewEnrollment {
    email: String,
}

async fn create_enrollment(
    State(svc): State<AppState>,
    Json(body): Json<NewEnrollment>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        json!({ "id": svc.create_enrollment(&body.email).await? }),
    ))
}

async fn get_enrollment(
    State(svc): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let e = svc
        .enrollment(&id)
        .ok_or_else(|| ApiError::not_found("no such enrollment"))?;
    let cert = e
        .serial
        .as_ref()
        .and_then(|s| svc.store.read(|st| st.certificates.get(s).cloned()));
    let step = if !e.verified {
        "verify"
    } else if cert.is_some() {
        "issued"
    } else if e.confirmed {
        "issuing"
    } else if e.fingerprint.is_some() {
        "confirm"
    } else {
        "connect"
    };
    Ok(Json(json!({
        "id": e.id,
        "email": e.email,
        "step": step,
        "verified": e.verified,
        "code_live": e.code_hash.is_some() && crate::now_secs() <= e.code_expires && e.code_attempts < enroll::MAX_CODE_ATTEMPTS,
        "invitation_expires": e.invitation_expires,
        "fingerprint": e.fingerprint,
        "pending_key": e.pending_key,
        "error": e.error,
        "certificate": cert.as_ref().map(cert_view),
    })))
}

#[derive(Deserialize)]
struct Code {
    code: String,
}

async fn verify_code(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<Code>,
) -> Result<Json<Value>, ApiError> {
    svc.verify_web_code(&id, &body.code)?;
    Ok(Json(json!({ "ok": true })))
}

async fn resend_code(
    State(svc): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    svc.send_web_code(&id).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn enrollment_invitation(
    State(svc): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(invitation_view(svc.invite_enrollment(&id).await?)))
}

#[derive(Deserialize)]
struct Confirm {
    fingerprint: String,
}

async fn confirm(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<Confirm>,
) -> Result<Json<Value>, ApiError> {
    svc.confirm(&id, &body.fingerprint)?;
    Ok(Json(json!({ "ok": true })))
}

/// The enrollment's id is the capability to revoke its certificate from
/// the website (for a wallet that lost its key).
async fn revoke_enrollment(
    State(svc): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let serial = svc
        .enrollment(&id)
        .and_then(|e| e.serial)
        .ok_or_else(|| ApiError::not_found("no certificate for this enrollment"))?;
    svc.revoke(&serial, "keyCompromise")?;
    Ok(Json(json!({ "ok": true })))
}

async fn public_invitation(State(svc): State<AppState>) -> Result<Json<Value>, ApiError> {
    Ok(Json(invitation_view(svc.invite_public().await?)))
}

fn invitation_view(view: InvitationView) -> Value {
    let qr = qrcode::QrCode::new(view.url.as_bytes())
        .map(|code| {
            code.render::<qrcode::render::svg::Color>()
                .min_dimensions(240, 240)
                .quiet_zone(true)
                .build()
        })
        .unwrap_or_default();
    json!({ "id": view.id, "url": view.url, "expires": view.expires, "qr_svg": qr })
}

// ---- Certificates, outbox ----

fn cert_view(c: &CertRecord) -> Value {
    json!({
        "serial": c.serial,
        "profile": c.profile,
        "identifier": c.identifier,
        "key": c.key,
        "fingerprint": enroll::fingerprint(&c.key),
        "method": c.method,
        "policy": c.policy,
        "policy_label": policy::label(&c.policy),
        "issued": c.issued,
        "not_after": c.not_after,
        "acked": c.acked,
        "renews": c.renews,
        "revoked": c.revoked.as_ref().map(|r| json!({ "at": r.at, "reason": r.reason })),
        "chain_pem": c.chain_pem,
    })
}

async fn certificates(State(svc): State<AppState>) -> Json<Value> {
    let mut list: Vec<Value> = svc
        .store
        .read(|s| s.certificates.values().map(cert_view).collect());
    list.sort_by_key(|c| -c["issued"].as_i64().unwrap_or_default());
    Json(json!(list))
}

async fn chain_pem(
    State(svc): State<AppState>,
    Path(serial): Path<String>,
) -> Result<Response, ApiError> {
    let pem = svc
        .store
        .read(|s| s.certificates.get(&serial).map(|c| c.chain_pem.clone()))
        .ok_or_else(|| ApiError::not_found("no such certificate"))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-pem-file".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{serial}.chain.pem\""),
            ),
        ],
        pem,
    )
        .into_response())
}

/// The outbox, only while email isn't really sent. With Resend on it
/// would show who enrolled, so it's off.
async fn outbox(State(svc): State<AppState>) -> Result<Json<Value>, ApiError> {
    if svc.resend.is_some() {
        return Err(ApiError::not_found(
            "this CA sends real email, so there is no public outbox",
        ));
    }
    let mut list: Vec<Value> = svc.store.read(|s| {
        s.outbox.iter().map(|e| json!({ "to": e.to, "subject": e.subject, "body": e.body, "sent_at": e.sent_at })).collect()
    });
    list.reverse();
    Ok(Json(json!(list)))
}

// ---- Errors ----

pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        Self::bad_request(format!("{:#}", e.into()))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}
