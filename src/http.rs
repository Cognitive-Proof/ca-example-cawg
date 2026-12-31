//! HTTP: the website's JSON API, the CA's public files (root, CRL,
//! did.json), the DIDComm endpoints, and the React front end.

use std::{path::PathBuf, sync::Arc};

use anyhow::{anyhow, Result};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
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
    didcomm::{agent::Agent, keys::KeyPair, web},
    enroll::{self, InvitationView, Service},
    mail::Resend,
    offer::{self, Offer},
    person::{self, NameInput, PersonCheck, PresenceInput},
    protocol::PIURI,
    store::{CertRecord, Enrollment, Store},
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
    /// Offers certificates for a verified person, after simulated checks of
    /// made-up documents.
    pub simulated_person: bool,
    /// The did:web that signs AUTRA's membership cards, `autra::DID` but for
    /// tests.
    pub autra: String,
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
    let offers = if config.simulated_person {
        person::manifests(&origin, &web::did_from_origin(&origin))
            .iter()
            .map(|manifest| Offer::parse(&serde_json::to_vec(manifest)?))
            .collect::<Result<_>>()?
    } else {
        vec![]
    };
    let agent = Arc::new(Agent::new(
        &origin,
        &service_keys(&config.data_dir)?,
        Service::ca_service(&[ca.root_fingerprint()], &origin, &offers),
        &config.data_dir,
    )?);
    let service = Service::new(
        agent,
        ca,
        store,
        &origin,
        config.resend.clone(),
        offers,
        &config.autra,
    )?;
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
        .route("/agreement.txt", get(agreement))
        .route("/offers/{name}", get(offer_manifest))
        .route("/offers/{name}/agreement.txt", get(offer_agreement))
        .route("/api/persons", post(create_person))
        .route("/api/enrollments/{id}/card", post(card_invitation))
        .route("/api/enrollments/{id}/document", post(check_document))
        .route("/api/enrollments/{id}/name", post(check_name))
        .route("/api/enrollments/{id}/presence", post(check_presence))
        .route("/api/enrollments/{id}/abandon", post(abandon))
        .route("/api/enrollments", post(create_enrollment))
        .route("/api/enrollments/{id}", get(get_enrollment))
        .route("/api/enrollments/{id}/code", post(verify_code))
        .route("/api/enrollments/{id}/code/resend", post(resend_code))
        .route(
            "/api/enrollments/{id}/invitation",
            post(enrollment_invitation),
        )
        .route("/api/enrollments/{id}/chain.pem", get(chain_pem))
        .route("/api/enrollments/{id}/confirm", post(confirm))
        .route("/api/enrollments/{id}/revoke", post(revoke_enrollment))
        .route("/api/revoke", post(revoke_with_code))
        .route("/api/invitations", post(public_invitation))
        .route("/api/certificates", get(certificates))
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

/// The subscriber agreement for an email or a DID.
async fn agreement() -> Response {
    let kind = [(header::CONTENT_TYPE, "text/plain; charset=utf-8")];
    (kind, enroll::AGREEMENT).into_response()
}

/// The offer at `/offers/{name}`.
fn offer_at<'a>(svc: &'a Service, name: &str) -> Result<&'a Offer, ApiError> {
    svc.offer(&format!("{}/offers/{name}", svc.origin))
        .map_err(|e| ApiError::not_found(e.to_string()))
}

async fn offer_manifest(
    State(svc): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let offer = offer_at(&svc, &name)?;
    let mut all = person::manifests(&svc.origin, svc.agent.did()).into_iter();
    all.find(|m| m["id"] == offer.reference.id.as_str())
        .map(Json)
        .ok_or_else(|| ApiError::not_found("no such offer"))
}

async fn offer_agreement(
    State(svc): State<AppState>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    let kind = [(header::CONTENT_TYPE, "text/plain; charset=utf-8")];
    Ok((kind, person::agreement(offer_at(&svc, &name)?)).into_response())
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
            { "oid": policy::DID, "method": "did", "label": policy::label(policy::DID) },
            { "oid": policy::DID_WEB, "method": "did-web", "label": policy::label(policy::DID_WEB) },
        ],
        "issued": issued,
        "revoked": revoked,
        "agreement": {
            "version": enroll::AGREEMENT_VERSION,
            "url": format!("{}/agreement.txt", svc.origin),
            "sha256": offer::digest(enroll::AGREEMENT),
        },
        "offers": svc.offers.iter().map(|o| json!({
            "id": o.reference.id,
            "title": o.manifest.title,
            "summary": o.manifest.summary,
            "document_types": o.document_types(),
            "max_days": o.manifest.certificate.max_days,
            "records": o.manifest.records.summary,
            "agreement": o.manifest.agreement.url,
            "page": person::page(&svc.origin, o),
            "professional": o.is_professional(),
            // A member of AUTRA's
            "member": o.is_sponsor(),
        })).collect::<Vec<_>>(),
        "email": if svc.resend.is_some() { "resend" } else { "outbox" },
    }))
}

// ---- Web enrollment ----

#[derive(Deserialize)]
struct NewEnrollment {
    email: String,
    /// The digest of the subscriber agreement they accepted.
    #[serde(default)]
    agreement: String,
}

async fn create_enrollment(
    State(svc): State<AppState>,
    Json(body): Json<NewEnrollment>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        json!({ "id": svc.create_enrollment(&body.email, &body.agreement).await? }),
    ))
}

/// The cookie of a person's checks. It is sent back only to that
/// enrollment's own API, and never from another site.
fn session_cookie(svc: &Service, id: &str, token: &str) -> String {
    let secure = if svc.origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    format!("{COOKIE}={token}; Path=/api/enrollments/{id}; HttpOnly; SameSite=Strict{secure}")
}

const COOKIE: &str = "person-session";

/// The enrollment, if this browser may see it. A person's is only for the
/// browser session that started it: its id alone gives nothing.
fn allowed(svc: &Service, id: &str, headers: &HeaderMap) -> Result<Enrollment, ApiError> {
    let missing = || ApiError::not_found("no such enrollment");
    let e = svc.enrollment(id).ok_or_else(missing)?;
    match &e.person {
        Some(person) if session_token(person, headers).is_none() => Err(missing()),
        _ => Ok(e),
    }
}

/// The token of the browser session that started these checks, if it is this one.
fn session_token<'a>(person: &PersonCheck, headers: &'a HeaderMap) -> Option<&'a str> {
    let sent = headers.get_all(header::COOKIE).iter();
    sent.filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(name, token)| *name == COOKIE && offer::digest(token.as_bytes()) == person.session)
        .map(|(_, token)| token)
}

#[derive(Deserialize)]
struct NewPerson {
    /// The offer's id.
    offer: String,
}

async fn create_person(
    State(svc): State<AppState>,
    Json(body): Json<NewPerson>,
) -> Result<Response, ApiError> {
    let (id, token) = svc.create_person(&body.offer)?;
    let cookie = [(header::SET_COOKIE, session_cookie(&svc, &id, &token))];
    Ok((cookie, Json(json!({ "id": id }))).into_response())
}

#[derive(Deserialize)]
struct Specimen {
    specimen: String,
}

async fn card_invitation(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    allowed(&svc, &id, &headers)?;
    Ok(Json(invitation_view(svc.invite_card(&id).await?)))
}

async fn check_document(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Specimen>,
) -> Result<Json<Value>, ApiError> {
    allowed(&svc, &id, &headers)?;
    svc.check_document(&id, &body.specimen)?;
    Ok(Json(json!({ "ok": true })))
}

async fn check_name(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<NameInput>,
) -> Result<Json<Value>, ApiError> {
    allowed(&svc, &id, &headers)?;
    svc.check_name(&id, &body)?;
    Ok(Json(json!({ "ok": true })))
}

async fn check_presence(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<PresenceInput>,
) -> Result<Json<Value>, ApiError> {
    allowed(&svc, &id, &headers)?;
    svc.check_presence(&id, &body)?;
    Ok(Json(json!({ "ok": true })))
}

async fn abandon(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    allowed(&svc, &id, &headers)?;
    svc.abandon_person(&id)?;
    Ok(Json(json!({ "ok": true })))
}

async fn get_enrollment(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let e = allowed(&svc, &id, &headers)?;
    let cert = e
        .serial
        .as_ref()
        .and_then(|s| svc.store.read(|st| st.certificates.get(s).cloned()));
    let step = if cert.is_some() {
        "issued"
    } else if let Some(p) = e.person.as_ref().filter(|p| p.failed || !e.verified) {
        match &p.document {
            _ if p.failed => "failed",
            _ if p.member && p.card.is_none() => "card",
            None => "document",
            Some(_) if !p.presence_due() => "name",
            Some(_) => "presence",
        }
    } else if !e.verified {
        "verify"
    } else if e.confirmed {
        "issuing"
    } else if e.fingerprint.is_some() {
        "confirm"
    } else {
        "connect"
    };
    let approved = cert.as_ref().and_then(|c| c.approved.as_ref());
    let (document, professional, card) = match (approved, &e.person) {
        (Some(a), _) => {
            let found = &a.evidence;
            (
                Some(&found.document),
                found.name.as_ref(),
                found.card.as_ref(),
            )
        }
        (None, Some(p)) => (p.document.as_ref(), p.name.as_ref(), p.card.as_ref()),
        (None, None) => (None, None, None),
    };
    // The one to certify, once it is known
    let name = document
        .filter(|_| step != "name")
        .and_then(|d| person::names(d, professional, card).ok())
        .map(|n| n.full());
    // To keep: this page is gone with the browser session
    let code = e
        .person
        .as_ref()
        .filter(|p| p.revocation.is_some() && cert.as_ref().is_some_and(|c| c.revoked.is_none()))
        .and_then(|p| session_token(p, &headers))
        .map(person::revocation_code);
    Ok(Json(json!({
        "id": e.id,
        "revocation_code": code,
        "person": e.person.as_ref().map(|p| json!({
            "document": document,
            "name": name,
            "specimens": if step == "document" {
                let list = person::documents(p, crate::now_secs());
                json!(list.iter().map(|(id, d)| json!({ "id": id, "document": d })).collect::<Vec<_>>())
            } else {
                json!([])
            },
            "requested": p.requested,
            "professional": p.professional,
            "offer": p.offer.id,
            "professional_name": professional,
            "member": p.member,
            "card": card,
            // `waiting` for a wallet, or `asked` once one connected
            "card_request": p.card_invitation.as_ref().map(|_| if p.card_asked { "asked" } else { "waiting" }),
            "names": if step == "name" {
                let list = person::NAME_SPECIMENS.iter();
                json!(list.map(|n| json!({ "id": n.id, "name": n.name, "evidence": n.evidence })).collect::<Vec<_>>())
            } else {
                json!([])
            },
        })),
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
    headers: HeaderMap,
    Json(body): Json<Code>,
) -> Result<Json<Value>, ApiError> {
    allowed(&svc, &id, &headers)?;
    svc.verify_web_code(&id, &body.code)?;
    Ok(Json(json!({ "ok": true })))
}

async fn resend_code(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    allowed(&svc, &id, &headers)?;
    svc.send_web_code(&id).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn enrollment_invitation(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    allowed(&svc, &id, &headers)?;
    Ok(Json(invitation_view(svc.invite_enrollment(&id).await?)))
}

#[derive(Deserialize)]
struct Confirm {
    fingerprint: String,
}

async fn confirm(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Confirm>,
) -> Result<Json<Value>, ApiError> {
    allowed(&svc, &id, &headers)?;
    svc.confirm(&id, &body.fingerprint)?;
    Ok(Json(json!({ "ok": true })))
}

/// The enrollment's id is the capability to revoke its certificate from
/// the website (for a wallet that lost its key). For a person it also takes
/// the browser session, or later [`revoke_with_code`].
async fn revoke_enrollment(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let serial = allowed(&svc, &id, &headers)?
        .serial
        .ok_or_else(|| ApiError::not_found("no certificate for this enrollment"))?;
    svc.revoke(&serial, "keyCompromise")?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct RevocationCode {
    code: String,
}

/// For a person who closed the browser: the code says which certificate.
async fn revoke_with_code(
    State(svc): State<AppState>,
    Json(body): Json<RevocationCode>,
) -> Result<Json<Value>, ApiError> {
    let (serial, revoked) = svc.revoke_with_code(&body.code)?;
    Ok(Json(json!({ "serial": serial, "already": !revoked })))
}

#[derive(Deserialize)]
struct NewInvitation {
    /// The digest of the subscriber agreement, if they accepted it. Only a
    /// person's new certificate needs it.
    agreement: Option<String>,
}

async fn public_invitation(
    State(svc): State<AppState>,
    body: Option<Json<NewInvitation>>,
) -> Result<Json<Value>, ApiError> {
    let agreement = body.and_then(|Json(b)| b.agreement);
    let view = svc.invite_public(agreement.as_deref()).await?;
    Ok(Json(invitation_view(view)))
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

/// For its holder, on the page of their enrollment.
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
        "level": policy::level(&c.policy).map(policy::label),
        "issued": c.issued,
        "not_after": c.not_after,
        "acked": c.acked,
        "renews": c.renews,
        "revoked": c.revoked.as_ref().map(|r| json!({ "at": r.at, "reason": r.reason })),
        "chain_pem": c.chain_pem,
    })
}

/// For everybody: not whose it is, nor what tells. That goes for services too,
/// so the list doesn't have to tell a name from a host.
fn public_view(c: &CertRecord) -> Value {
    json!({
        "serial": c.serial,
        "profile": c.profile,
        "method": c.method,
        "policy_label": policy::label(&c.policy),
        "level": policy::level(&c.policy).map(policy::label),
        "issued": c.issued,
        "not_after": c.not_after,
        "acked": c.acked,
        "revoked": c.revoked.as_ref().map(|r| json!({ "at": r.at, "reason": r.reason })),
    })
}

async fn certificates(State(svc): State<AppState>) -> Json<Value> {
    let mut list: Vec<Value> = svc
        .store
        .read(|s| s.certificates.values().map(public_view).collect());
    list.sort_by_key(|c| -c["issued"].as_i64().unwrap_or_default());
    Json(json!(list))
}

async fn chain_pem(
    State(svc): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let serial = allowed(&svc, &id, &headers)?.serial.unwrap_or_default();
    let pem = svc
        .store
        .read(|s| s.certificates.get(&serial).map(|c| c.chain_pem.clone()))
        .ok_or_else(|| ApiError::not_found("no certificate for this enrollment"))?;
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
