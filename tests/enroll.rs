//! End to end: the CA's server and the wallet library over DIDComm v2.

use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use ca_example_cawg::{
    ca::policy,
    didcomm::{
        keys,
        signing::{PublicKey, WalletKey},
        web,
    },
    http::{build, Config},
    mail::Resend,
    protocol::{problem, Method, Profile},
    wallet::{self, Certificate, CodeRequest, EnrollRequest, Problem, Prompt},
    x509,
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tokio::sync::mpsc;

struct Ca {
    origin: String,
    http: reqwest::Client,
    dir: tempfile::TempDir,
    /// Everything the server runs: dropping it is the process dying.
    server: Option<tokio::runtime::Runtime>,
}

/// Runs a CA on its own runtime, as its own process would.
async fn serve(
    dir: &std::path::Path,
    origin: &str,
    resend: Option<Resend>,
    listener: std::net::TcpListener,
) -> tokio::runtime::Runtime {
    let config = Config {
        origin: origin.into(),
        data_dir: dir.into(),
        ca_files: None,
        web_dist: dir.join("dist"),
        resend,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let ready = runtime.spawn(async move {
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let (router, _) = build(&config).await.unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    });
    ready.await.unwrap();
    runtime
}

impl Drop for Ca {
    fn drop(&mut self) {
        self.kill();
    }
}

impl Ca {
    async fn start() -> Ca {
        Self::start_with(None).await
    }

    async fn start_with(resend: Option<Resend>) -> Ca {
        let dir = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = serve(dir.path(), &origin, resend, listener).await;
        Ca {
            origin,
            http: reqwest::Client::new(),
            dir,
            server: Some(server),
        }
    }

    /// Stops the server where it is, with its connections and tasks.
    fn kill(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown_background();
        }
    }

    /// Kills the server and starts another on the same data and port.
    /// `between` changes the data while none runs.
    async fn restart(&mut self, between: impl FnOnce(&std::path::Path)) {
        self.kill();
        let addr = self.origin.trim_start_matches("http://").to_string();
        let mut tries = 0;
        let listener = loop {
            match std::net::TcpListener::bind(&addr) {
                Ok(listener) => break listener,
                Err(e) if tries == 100 => panic!("{addr} is still in use: {e}"),
                Err(_) => tries += 1,
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        between(self.dir.path());
        self.http = reqwest::Client::new();
        self.server = Some(serve(self.dir.path(), &self.origin, None, listener).await);
    }

    /// The files of open invitations.
    fn saved(&self) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(self.dir.path().join("invitations"))
            .map(|d| d.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default()
    }

    /// Starts a web enrollment and verifies its email. Returns its id.
    async fn verified_enrollment(&self, email: &str) -> String {
        let (_, created) = self
            .post("/api/enrollments", json!({ "email": email }))
            .await;
        let id = created["id"].as_str().unwrap().to_string();
        let code = self.latest_code(email).await;
        let path = format!("/api/enrollments/{id}/code");
        assert_eq!(self.post(&path, json!({ "code": code })).await.0, 200);
        id
    }

    async fn enrollment_invitation(&self, id: &str) -> String {
        let path = format!("/api/enrollments/{id}/invitation");
        let (_, invitation) = self.post(&path, json!({})).await;
        invitation["url"].as_str().unwrap().to_string()
    }

    async fn get(&self, path: &str) -> Value {
        self.http
            .get(format!("{}{path}", self.origin))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let res = self
            .http
            .post(format!("{}{path}", self.origin))
            .json(&body)
            .send()
            .await
            .unwrap();
        (res.status().as_u16(), res.json().await.unwrap())
    }

    async fn public_invitation(&self) -> String {
        self.post("/api/invitations", json!({})).await.1["url"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn latest_email(&self, to: &str) -> String {
        let outbox = self.get("/api/outbox").await;
        outbox
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["to"] == to)
            .expect("an email")["body"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// The code in the latest email to `to`.
    async fn latest_code(&self, to: &str) -> String {
        let body = self.latest_email(to).await;
        let long = |w: &&str| w.len() == 26 && !w.contains(|c: char| c.is_ascii_lowercase());
        body.split(|c: char| !c.is_ascii_alphanumeric())
            .find(|w| (w.len() == 6 && w.bytes().all(|b| b.is_ascii_digit())) || long(w))
            .expect("a code")
            .to_string()
    }

    async fn root(&self) -> String {
        self.get("/api/ca").await["root_fingerprint"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn certificate(&self, serial: &str) -> Value {
        self.get("/api/certificates")
            .await
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["serial"] == serial)
            .cloned()
            .unwrap()
    }

    /// Waits for the CA to record something the wallet's last message caused.
    async fn until(&self, serial: &str, f: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..50 {
            let c = self.certificate(serial).await;
            if f(&c) {
                return c;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!(
            "certificate {serial} never reached the expected state: {}",
            self.certificate(serial).await
        );
    }

    async fn crl_serials(&self) -> Vec<String> {
        self.listed("/crl").await
    }

    /// The serials in the CRL at `path`.
    async fn listed(&self, path: &str) -> Vec<String> {
        let der = self
            .http
            .get(format!("{}{path}", self.origin))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        use x509_parser::prelude::FromDer;
        let (_, crl) =
            x509_parser::revocation_list::CertificateRevocationList::from_der(&der).unwrap();
        crl.iter_revoked_certificates()
            .map(|r| x509::hex(r.raw_serial()))
            .collect()
    }
}

/// Reads email codes from the CA's outbox (wrong first, if asked), and
/// reports fingerprints on a channel.
struct TestPrompt {
    ca: Arc<Ca>,
    wrong_first: bool,
    fingerprints: Option<mpsc::UnboundedSender<String>>,
    retries: Vec<String>,
}

#[async_trait]
impl Prompt for TestPrompt {
    async fn approve_ca(&mut self, domain: &str) -> Result<bool> {
        Ok(self.ca.origin.ends_with(domain))
    }

    async fn code(&mut self, request: &CodeRequest, retry: Option<&str>) -> Result<String> {
        if let Some(why) = retry {
            self.retries.push(why.to_string());
        }
        // What the person checks
        let email = self.ca.latest_email(&request.sent_to).await;
        if !email.contains(&request.ca) || !email.contains(&request.fingerprint) {
            anyhow::bail!("the email is about another key");
        }
        let code = self.ca.latest_code(&request.sent_to).await;
        if self.wrong_first && self.retries.is_empty() {
            return Ok(if code == "000000" {
                "111111".into()
            } else {
                "000000".into()
            });
        }
        Ok(code)
    }

    fn fingerprint(&mut self, fingerprint: &str) {
        if let Some(tx) = &self.fingerprints {
            let _ = tx.send(fingerprint.to_string());
        }
    }
}

fn prompt(ca: &Arc<Ca>) -> TestPrompt {
    TestPrompt {
        ca: ca.clone(),
        wrong_first: false,
        fingerprints: None,
        retries: vec![],
    }
}

fn new_key() -> SigningKey {
    SigningKey::generate(&mut rand_core::OsRng)
}

fn participant<'a>(
    url: &'a str,
    identifier: &'a str,
    key: &'a dyn WalletKey,
    roots: Option<Vec<String>>,
) -> EnrollRequest<'a> {
    EnrollRequest {
        invitation_url: url,
        profile: Profile::Participant,
        identifier,
        key,
        proofing: vec![Method::Enrollment, Method::EmailCode],
        renews: None,
        accepted_roots: roots,
        trusted_cas: vec![],
    }
}

fn problem_code(e: &anyhow::Error) -> String {
    e.downcast_ref::<Problem>()
        .map(|p| p.code.clone())
        .unwrap_or_else(|| format!("not a problem report: {e:#}"))
}

fn leaf(cert: &Certificate) -> x509::LeafInfo {
    x509::leaf_info(&x509::pem_chain(&cert.chain_pem).unwrap()[0]).unwrap()
}

#[tokio::test]
async fn web_enrollment_issues_after_the_fingerprint_is_confirmed() {
    let ca = Arc::new(Ca::start().await);
    let (_, created) = ca
        .post("/api/enrollments", json!({ "email": "Pat@Example.com" }))
        .await;
    let id = created["id"].as_str().unwrap().to_string();

    // No invitation before the email is verified.
    assert_eq!(
        ca.post(&format!("/api/enrollments/{id}/invitation"), json!({}))
            .await
            .0,
        400
    );
    assert_eq!(
        ca.post(
            &format!("/api/enrollments/{id}/code"),
            json!({ "code": "nope" })
        )
        .await
        .0,
        400
    );
    let code = ca.latest_code("pat@example.com").await;
    assert_eq!(
        ca.post(
            &format!("/api/enrollments/{id}/code"),
            json!({ "code": code })
        )
        .await
        .0,
        200
    );
    assert_eq!(
        ca.get(&format!("/api/enrollments/{id}")).await["step"],
        "connect"
    );

    let (_, invitation) = ca
        .post(&format!("/api/enrollments/{id}/invitation"), json!({}))
        .await;
    let url = invitation["url"].as_str().unwrap().to_string();
    assert!(invitation["qr_svg"].as_str().unwrap().starts_with("<?xml"));

    let key = new_key();
    let (tx, mut fingerprints) = mpsc::unbounded_channel();
    let root = ca.root().await;
    let wallet = {
        let (ca, url, key) = (ca.clone(), url.clone(), key.clone());
        tokio::spawn(async move {
            let mut p = TestPrompt {
                ca: ca.clone(),
                wrong_first: false,
                fingerprints: Some(tx),
                retries: vec![],
            };
            wallet::enroll(
                participant(&url, "mailto:pat@example.com", &key, Some(vec![root])),
                &mut p,
            )
            .await
        })
    };

    // The page shows the same fingerprint the wallet does; nothing is issued
    // until the person confirms it there.
    let fp = fingerprints.recv().await.unwrap();
    let page = ca.get(&format!("/api/enrollments/{id}")).await;
    assert_eq!(page["step"], "confirm");
    assert_eq!(page["fingerprint"], fp.as_str());
    assert_eq!(
        ca.post(
            &format!("/api/enrollments/{id}/confirm"),
            json!({ "fingerprint": "wrong" })
        )
        .await
        .0,
        400
    );
    assert_eq!(
        ca.post(
            &format!("/api/enrollments/{id}/confirm"),
            json!({ "fingerprint": fp })
        )
        .await
        .0,
        200
    );

    let cert = wallet.await.unwrap().unwrap();
    assert_eq!(cert.method, "enrollment");
    let leaf = leaf(&cert);
    assert_eq!(leaf.emails, vec!["pat@example.com"]);
    assert_eq!(leaf.policies, vec![policy::WEB_ENROLLMENT]);
    assert_eq!(leaf.key, key.public());
    ca.until(&cert.serial, |c| c["acked"] == true).await;
    assert_eq!(
        ca.get(&format!("/api/enrollments/{id}")).await["step"],
        "issued"
    );

    // The invitation was single-use, and the enrollment is done.
    let again = wallet::enroll(
        participant(&url, "mailto:pat@example.com", &new_key(), None),
        &mut prompt(&ca),
    )
    .await;
    assert!(again.is_err());
    assert_eq!(
        ca.post(&format!("/api/enrollments/{id}/invitation"), json!({}))
            .await
            .0,
        400
    );
}

#[tokio::test]
async fn an_enrollment_invitation_only_works_for_its_verified_email() {
    let ca = Arc::new(Ca::start().await);
    let id = ca
        .post("/api/enrollments", json!({ "email": "pat@example.com" }))
        .await
        .1["id"]
        .as_str()
        .unwrap()
        .to_string();
    let code = ca.latest_code("pat@example.com").await;
    ca.post(
        &format!("/api/enrollments/{id}/code"),
        json!({ "code": code }),
    )
    .await;
    let url = ca
        .post(&format!("/api/enrollments/{id}/invitation"), json!({}))
        .await
        .1["url"]
        .as_str()
        .unwrap()
        .to_string();
    let err = wallet::enroll(
        participant(&url, "mailto:mallory@example.com", &new_key(), None),
        &mut prompt(&ca),
    )
    .await
    .unwrap_err();
    assert_eq!(problem_code(&err), problem::ENROLLMENT_NOT_FOUND);
    assert!(ca.get(&format!("/api/enrollments/{id}")).await["error"].is_string());
}

#[tokio::test]
async fn email_code_renewal_and_revocation() {
    let ca = Arc::new(Ca::start().await);
    let root = ca.root().await;

    // email-code, with one wrong try.
    let key = new_key();
    let url = ca.public_invitation().await;
    let mut p = TestPrompt {
        ca: ca.clone(),
        wrong_first: true,
        fingerprints: None,
        retries: vec![],
    };
    let cert = wallet::enroll(
        participant(
            &url,
            "mailto:sam@example.com",
            &key,
            Some(vec![root.clone()]),
        ),
        &mut p,
    )
    .await
    .unwrap();
    assert_eq!(p.retries.len(), 1, "one wrong code, then the right one");
    assert_eq!(cert.method, "email-code");
    assert_eq!(leaf(&cert).policies, vec![policy::EMAIL_CODE]);
    ca.until(&cert.serial, |c| c["acked"] == true).await;

    // The leaf comes with the intermediate, and each has its own list.
    assert_eq!(x509::pem_chain(&cert.chain_pem).unwrap().len(), 3);
    assert!(ca.crl_serials().await.is_empty());
    assert!(ca.listed("/root.crl").await.is_empty());

    // The same key can't be certified again, for anyone.
    for email in ["mailto:other@example.com", "mailto:sam@example.com"] {
        let url = ca.public_invitation().await;
        let err = wallet::enroll(participant(&url, email, &key, None), &mut prompt(&ca))
            .await
            .unwrap_err();
        assert_eq!(problem_code(&err), problem::KEY_REUSED);
    }
    let url = ca.public_invitation().await;
    let mut same_key = participant(&url, "mailto:sam@example.com", &key, None);
    same_key.renews = Some((&cert.serial, &key));
    assert_eq!(
        problem_code(
            &wallet::enroll(same_key, &mut prompt(&ca))
                .await
                .unwrap_err()
        ),
        problem::KEY_REUSED
    );

    // A wallet that can only do web enrollment is sent to the website.
    let url = ca.public_invitation().await;
    let mut only_web = participant(&url, "mailto:sam@example.com", &key, None);
    only_web.proofing = vec![Method::Enrollment];
    assert_eq!(
        problem_code(
            &wallet::enroll(only_web, &mut prompt(&ca))
                .await
                .unwrap_err()
        ),
        problem::ENROLLMENT_NOT_FOUND
    );

    // Renewal needs the old key's prior-proof.
    let new = new_key();
    let url = ca.public_invitation().await;
    let mut forged = participant(&url, "mailto:sam@example.com", &new, None);
    let stranger = new_key();
    forged.renews = Some((&cert.serial, &stranger));
    assert_eq!(
        problem_code(&wallet::enroll(forged, &mut prompt(&ca)).await.unwrap_err()),
        problem::RENEWAL_REFUSED
    );

    let url = ca.public_invitation().await;
    let mut renew = participant(
        &url,
        "mailto:sam@example.com",
        &new,
        Some(vec![root.clone()]),
    );
    renew.renews = Some((&cert.serial, &key));
    let renewed = wallet::enroll(renew, &mut prompt(&ca)).await.unwrap();
    assert_eq!(renewed.method, "renewal");
    assert_eq!(
        leaf(&renewed).policies,
        vec![policy::EMAIL_CODE],
        "a renewal keeps the original assurance"
    );
    // The old certificate stays good, so grants made with it do too
    ca.until(&renewed.serial, |c| c["acked"] == true).await;
    assert!(ca.certificate(&cert.serial).await["revoked"].is_null());
    assert!(!ca.crl_serials().await.contains(&cert.serial));

    // But it is renewed once: the next renewal is of the new one
    let url = ca.public_invitation().await;
    let third = new_key();
    let mut twice = participant(&url, "mailto:sam@example.com", &third, None);
    twice.renews = Some((&cert.serial, &key));
    assert_eq!(
        problem_code(&wallet::enroll(twice, &mut prompt(&ca)).await.unwrap_err()),
        problem::RENEWAL_REFUSED
    );

    // Revoking needs the certificate's own key.
    let url = ca.public_invitation().await;
    let err = wallet::revoke(&url, &key, &renewed.serial, "keyCompromise")
        .await
        .unwrap_err();
    assert_eq!(problem_code(&err), problem::KEY_BINDING);
    let url = ca.public_invitation().await;
    wallet::revoke(&url, &new, &renewed.serial, "keyCompromise")
        .await
        .unwrap();
    assert_eq!(
        ca.certificate(&renewed.serial).await["revoked"]["reason"],
        "keyCompromise"
    );
    assert!(ca.crl_serials().await.contains(&renewed.serial));

    // Nor can its key be certified again.
    let url = ca.public_invitation().await;
    let again = participant(&url, "mailto:sam@example.com", &new, None);
    assert_eq!(
        problem_code(&wallet::enroll(again, &mut prompt(&ca)).await.unwrap_err()),
        problem::KEY_REUSED
    );

    // A revoked certificate can't be renewed.
    let url = ca.public_invitation().await;
    let fresh = new_key();
    let mut renew = participant(&url, "mailto:sam@example.com", &fresh, None);
    renew.renews = Some((&renewed.serial, &new));
    assert_eq!(
        problem_code(&wallet::enroll(renew, &mut prompt(&ca)).await.unwrap_err()),
        problem::RENEWAL_REFUSED
    );
}

#[tokio::test]
async fn a_wallet_refuses_a_chain_from_an_unexpected_root_and_the_ca_revokes_it() {
    let ca = Arc::new(Ca::start().await);
    let url = ca.public_invitation().await;
    let err = wallet::enroll(
        participant(
            &url,
            "mailto:kim@example.com",
            &new_key(),
            Some(vec!["not-this-root".into()]),
        ),
        &mut prompt(&ca),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("not one this wallet trusts"),
        "{err:#}"
    );
    let certs = ca.get("/api/certificates").await;
    let serial = certs[0]["serial"].as_str().unwrap().to_string();
    let c = ca.until(&serial, |c| c["revoked"].is_object()).await;
    assert_eq!(c["revoked"]["reason"], "cessationOfOperation");
}

#[tokio::test]
async fn an_agent_is_certified_for_the_key_its_did_web_lists() {
    let ca = Arc::new(Ca::start().await);
    let key = new_key();

    // The service publishes its did:web with the agent key.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service_origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let did = web::did_from_origin(&service_origin);
    let multibase = keys::multibase(&keys::ED25519_PUB, &key.verifying_key().to_bytes());
    let doc = json!({
        "id": did,
        "verificationMethod": [{ "id": "#agent", "type": "Ed25519VerificationKey2020", "controller": did, "publicKeyMultibase": multibase }],
        "assertionMethod": ["#agent"]
    });
    let app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || async move { axum::Json(doc) }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let request = |url: &'static str, key: &'static SigningKey| EnrollRequest {
        invitation_url: url,
        profile: Profile::Agent,
        identifier: Box::leak(did.clone().into_boxed_str()),
        key,
        proofing: vec![Method::DidWeb],
        renews: None,
        accepted_roots: None,
        trusted_cas: vec![],
    };
    let key: &'static SigningKey = Box::leak(Box::new(key));
    let url: &'static str = Box::leak(ca.public_invitation().await.into_boxed_str());
    let cert = wallet::enroll(request(url, key), &mut prompt(&ca))
        .await
        .unwrap();
    let leaf = leaf(&cert);
    assert_eq!(leaf.uris, vec![format!("{service_origin}/")]);
    assert!(leaf.emails.is_empty());
    assert_eq!(leaf.policies, vec![policy::DID_WEB]);

    // A key the did:web doesn't list is refused.
    let other: &'static SigningKey = Box::leak(Box::new(new_key()));
    let url: &'static str = Box::leak(ca.public_invitation().await.into_boxed_str());
    let err = wallet::enroll(request(url, other), &mut prompt(&ca))
        .await
        .unwrap_err();
    assert_eq!(problem_code(&err), problem::PROOFING_FAILED);
}

/// Serves `doc(did)` as a service's did:web document. Returns (origin, did).
async fn serve_did_web(doc: impl FnOnce(&str) -> Value) -> (String, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let did = web::did_from_origin(&origin);
    let doc = doc(&did);
    let app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || async move { axum::Json(doc) }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, did)
}

fn p256_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::random(&mut rand_core::OsRng)
}

fn agent<'a>(url: &'a str, did: &'a str, key: &'a dyn WalletKey) -> EnrollRequest<'a> {
    EnrollRequest {
        invitation_url: url,
        profile: Profile::Agent,
        identifier: did,
        key,
        proofing: vec![Method::DidWeb],
        renews: None,
        accepted_roots: None,
        trusted_cas: vec![],
    }
}

#[tokio::test]
async fn an_agent_is_certified_for_a_p256_multikey() {
    let ca = Arc::new(Ca::start().await);
    let key = p256_key();
    let multibase = key.public().multibase();
    let unlisted = p256_key();
    let not_for_assertion = unlisted.public().multibase();
    let (origin, did) = serve_did_web(|did| {
        json!({
            "id": did,
            "verificationMethod": [
                { "id": format!("{did}#key-1"), "type": "Multikey", "controller": did, "publicKeyMultibase": multibase },
                { "id": format!("{did}#key-2"), "type": "Multikey", "controller": did, "publicKeyMultibase": not_for_assertion },
            ],
            "assertionMethod": [format!("{did}#key-1")],
            "authentication": [format!("{did}#key-2")]
        })
    })
    .await;

    let url = ca.public_invitation().await;
    let cert = wallet::enroll(agent(&url, &did, &key), &mut prompt(&ca))
        .await
        .unwrap();
    assert_eq!(cert.method, "did-web");
    let info = leaf(&cert);
    assert_eq!(info.key, key.public());
    assert!(matches!(info.key, PublicKey::P256(_)));
    assert_eq!(info.uris, vec![format!("{origin}/")]);
    assert_eq!(info.policies, vec![policy::DID_WEB]);
    assert_eq!(info.ekus, vec![x509::EKU_DOCUMENT_SIGNING]);
    assert!(info.digital_signature && !info.is_ca);
    ca.until(&cert.serial, |c| c["acked"] == true).await;

    // Published, but not under assertionMethod.
    let url = ca.public_invitation().await;
    let err = wallet::enroll(agent(&url, &did, &unlisted), &mut prompt(&ca))
        .await
        .unwrap_err();
    assert_eq!(problem_code(&err), problem::PROOFING_FAILED);

    // Only the certificate's own key can revoke it.
    let url = ca.public_invitation().await;
    let err = wallet::revoke(&url, &unlisted, &cert.serial, "keyCompromise")
        .await
        .unwrap_err();
    assert_eq!(problem_code(&err), problem::KEY_BINDING);
    let url = ca.public_invitation().await;
    wallet::revoke(&url, &key, &cert.serial, "keyCompromise")
        .await
        .unwrap();
    assert!(ca.crl_serials().await.contains(&cert.serial));
}

#[tokio::test]
async fn an_agent_is_certified_for_a_p256_jwk_and_renews() {
    let ca = Arc::new(Ca::start().await);
    let key = p256_key();
    let point = key.public().spki_bytes();
    let b64 = |b: &[u8]| {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    };
    let jwk =
        json!({ "kty": "EC", "crv": "P-256", "x": b64(&point[1..33]), "y": b64(&point[33..]) });
    let (_, did) = serve_did_web(|did| {
        json!({ "id": did, "assertionMethod": [{ "id": "#key-1", "type": "JsonWebKey", "controller": did, "publicKeyJwk": jwk }] })
    })
    .await;
    let url = ca.public_invitation().await;
    let cert = wallet::enroll(agent(&url, &did, &key), &mut prompt(&ca))
        .await
        .unwrap();

    let new = p256_key();
    let url = ca.public_invitation().await;
    let mut forged = agent(&url, &did, &new);
    let stranger = p256_key();
    forged.renews = Some((&cert.serial, &stranger));
    let err = wallet::enroll(forged, &mut prompt(&ca)).await.unwrap_err();
    assert_eq!(problem_code(&err), problem::RENEWAL_REFUSED);

    let url = ca.public_invitation().await;
    let mut renew = agent(&url, &did, &new);
    renew.renews = Some((&cert.serial, &key));
    let renewed = wallet::enroll(renew, &mut prompt(&ca)).await.unwrap();
    assert_eq!(renewed.method, "renewal");
    assert_eq!(leaf(&renewed).key, new.public());
}

#[tokio::test]
async fn a_persons_certificate_is_still_ed25519_only() {
    let ca = Arc::new(Ca::start().await);
    let url = ca.public_invitation().await;
    let key = p256_key();
    let err = wallet::enroll(
        participant(&url, "mailto:pat@example.com", &key, None),
        &mut prompt(&ca),
    )
    .await
    .unwrap_err();
    assert_eq!(problem_code(&err), problem::UNSUPPORTED_KEY);
}

#[tokio::test]
async fn the_ca_publishes_its_did_and_discloses_the_protocol() {
    let ca = Arc::new(Ca::start().await);
    let doc = ca.get("/.well-known/did.json").await;
    let service = doc["service"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["type"] == "CawgCertificateAuthority")
        .unwrap()
        .clone();
    assert_eq!(
        service["serviceEndpoint"]["roots"],
        json!([ca.root().await])
    );
    assert_eq!(
        service["serviceEndpoint"]["protocol"],
        "https://cawg.io/protocols/cawg-cert-enroll/1.0"
    );

    let client = ca_example_cawg::didcomm::client::WalletClient::new();
    let inviter = client.accept(&ca.public_invitation().await).unwrap();
    let mut ws = client.connect(&inviter).await.unwrap();
    let query = ws.message(
        "https://didcomm.org/discover-features/2.0/queries",
        json!({ "queries": [{ "feature-type": "protocol", "match": "https://cawg.io/protocols/cawg-cert-enroll/*" }] }),
        None,
    );
    ws.send(query, &[]).await.unwrap();
    let disclose = ws.recv().await.unwrap();
    assert_eq!(
        disclose.body["disclosures"][0]["id"],
        "https://cawg.io/protocols/cawg-cert-enroll/1.0"
    );
}

/// A stand-in for Resend's send endpoint: answers with `status` and passes
/// on each request's Authorization header and JSON body.
async fn mock_resend(status: u16) -> (String, mpsc::UnboundedReceiver<(String, Value)>) {
    use axum::{http::HeaderMap, routing::post, Json, Router};
    let (tx, rx) = mpsc::unbounded_channel();
    let app = Router::new().route(
        "/emails",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let tx = tx.clone();
            async move {
                let auth = headers["authorization"].to_str().unwrap().to_string();
                tx.send((auth, body)).unwrap();
                (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    Json(json!({ "id": "mock" })),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/emails", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, rx)
}

fn resend(api_url: String) -> Option<Resend> {
    Some(Resend {
        api_key: "re_test_key".into(),
        from: "Utopia Certificate Authority <ca@utopia-world.test>".into(),
        api_url,
    })
}

#[tokio::test]
async fn with_resend_the_code_is_emailed_and_the_outbox_is_off() {
    let (url, mut sent) = mock_resend(200).await;
    let ca = Ca::start_with(resend(url)).await;
    assert_eq!(ca.get("/api/ca").await["email"], "resend");

    let (status, created) = ca
        .post("/api/enrollments", json!({ "email": "Ada@Example.com" }))
        .await;
    assert_eq!(status, 200, "{created}");
    let id = created["id"].as_str().unwrap().to_string();

    let (auth, email) = sent.recv().await.unwrap();
    assert_eq!(auth, "Bearer re_test_key");
    assert_eq!(
        email["from"],
        "Utopia Certificate Authority <ca@utopia-world.test>"
    );
    assert_eq!(email["to"], json!(["ada@example.com"]));
    let code = email["text"]
        .as_str()
        .unwrap()
        .split(|c: char| !c.is_ascii_digit())
        .find(|w| w.len() == 6)
        .expect("a code")
        .to_string();

    // Nobody can read the code, or who enrolled, from the CA.
    let res = ca
        .http
        .get(format!("{}/api/outbox", ca.origin))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);

    let (status, _) = ca
        .post(
            &format!("/api/enrollments/{id}/code"),
            json!({ "code": code }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        ca.get(&format!("/api/enrollments/{id}")).await["verified"],
        true
    );
}

#[tokio::test]
async fn a_refused_email_is_reported_to_the_applicant() {
    let (url, _sent) = mock_resend(422).await;
    let ca = Ca::start_with(resend(url)).await;
    let (status, body) = ca
        .post("/api/enrollments", json!({ "email": "ada@example.com" }))
        .await;
    assert_eq!(status, 400);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("could not be sent"),
        "{body}"
    );
}

#[tokio::test]
async fn without_resend_the_outbox_holds_the_email() {
    let ca = Ca::start().await;
    assert_eq!(ca.get("/api/ca").await["email"], "outbox");
    ca.post("/api/enrollments", json!({ "email": "ada@example.com" }))
        .await;
    let outbox = ca.get("/api/outbox").await;
    assert_eq!(outbox[0]["to"], "ada@example.com");
    assert!(outbox[0]["body"]
        .as_str()
        .unwrap()
        .contains("verification code"));
    let health = ca
        .http
        .get(format!("{}/health", ca.origin))
        .send()
        .await
        .unwrap();
    assert_eq!(health.text().await.unwrap(), "ok");
}

/// Enrolls with a web enrollment's invitation, confirming on the page.
/// Returns the certificate's serial.
async fn enroll_and_confirm(ca: &Arc<Ca>, id: &str, url: &str, email: &str) -> String {
    let (tx, mut fingerprints) = mpsc::unbounded_channel();
    let mut p = prompt(ca);
    p.fingerprints = Some(tx);
    let (key, identifier) = (new_key(), format!("mailto:{email}"));
    let confirm = async {
        let fp = fingerprints.recv().await.expect("a fingerprint");
        let path = format!("/api/enrollments/{id}/confirm");
        assert_eq!(ca.post(&path, json!({ "fingerprint": fp })).await.0, 200);
    };
    let (cert, ()) = tokio::join!(
        wallet::enroll(participant(url, &identifier, &key, None), &mut p),
        confirm
    );
    cert.unwrap().serial
}

#[tokio::test]
async fn open_invitations_outlive_a_restart() {
    let mut ca = Ca::start().await;
    let public = ca.public_invitation().await;
    let id = ca.verified_enrollment("pat@example.com").await;
    let bound = ca.enrollment_invitation(&id).await;
    assert_eq!(ca.saved().len(), 2);

    // Twice: a restored invitation stays saved
    ca.restart(|_| {}).await;
    ca.restart(|_| {}).await;
    assert_eq!(ca.saved().len(), 2);

    let ca = Arc::new(ca);
    let cert = wallet::enroll(
        participant(&public, "mailto:sam@example.com", &new_key(), None),
        &mut prompt(&ca),
    )
    .await
    .unwrap();
    assert_eq!(cert.method, "email-code");

    // Still bound to its enrollment, which is still verified
    let serial = enroll_and_confirm(&ca, &id, &bound, "pat@example.com").await;
    let page = ca.get(&format!("/api/enrollments/{id}")).await;
    assert_eq!(page["step"], "issued");
    assert_eq!(page["certificate"]["serial"], serial.as_str());
    assert!(ca.saved().is_empty(), "keys go when a wallet connects");
}

#[tokio::test]
async fn a_restart_does_not_reopen_a_used_invitation() {
    let mut ca = Ca::start().await;
    let url = ca.public_invitation().await;
    let shared = Arc::new(ca);
    wallet::enroll(
        participant(&url, "mailto:pat@example.com", &new_key(), None),
        &mut prompt(&shared),
    )
    .await
    .unwrap();
    ca = Arc::into_inner(shared).unwrap();
    ca.restart(|_| {}).await;
    let ca = Arc::new(ca);
    let again = wallet::enroll(
        participant(&url, "mailto:pat@example.com", &new_key(), None),
        &mut prompt(&ca),
    )
    .await;
    assert!(again.is_err());
    assert_eq!(
        ca.get("/api/certificates").await.as_array().unwrap().len(),
        1
    );
}

#[tokio::test]
async fn a_restart_drops_expired_and_unreadable_invitations() {
    let mut ca = Ca::start().await;
    let expired = ca.public_invitation().await;
    let file = ca.saved().remove(0);
    ca.restart(|dir| {
        let mut saved: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        saved["expires"] = json!(1);
        std::fs::write(&file, saved.to_string()).unwrap();
        std::fs::write(dir.join("invitations/cut-short.json.tmp"), "{").unwrap();
        std::fs::write(dir.join("invitations/bad.json"), "{").unwrap();
    })
    .await;
    let names: Vec<_> = ca
        .saved()
        .iter()
        .map(|p| p.file_name().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["bad.json"]);

    let ca = Arc::new(ca);
    let refused = wallet::enroll(
        participant(&expired, "mailto:pat@example.com", &new_key(), None),
        &mut prompt(&ca),
    )
    .await;
    assert!(refused.is_err());
}

#[tokio::test]
async fn an_enrollment_interrupted_by_a_restart_starts_over() {
    let mut ca = Ca::start().await;
    let id = ca.verified_enrollment("pat@example.com").await;
    let url = ca.enrollment_invitation(&id).await;
    let shared = Arc::new(ca);
    let (tx, mut fingerprints) = mpsc::unbounded_channel();
    let wallet = {
        let ca = shared.clone();
        tokio::spawn(async move {
            let mut p = prompt(&ca);
            p.fingerprints = Some(tx);
            let key = new_key();
            wallet::enroll(
                participant(&url, "mailto:pat@example.com", &key, None),
                &mut p,
            )
            .await
        })
    };
    fingerprints.recv().await.unwrap();
    wallet.abort();
    let _ = wallet.await;
    ca = Arc::into_inner(shared).unwrap();
    let page = ca.get(&format!("/api/enrollments/{id}")).await;
    assert_eq!(page["step"], "confirm");

    ca.restart(|_| {}).await;
    let page = ca.get(&format!("/api/enrollments/{id}")).await;
    assert_eq!(page["step"], "connect");
    assert!(page["fingerprint"].is_null());
    assert!(page["error"].as_str().unwrap().contains("restarted"));

    let ca = Arc::new(ca);
    let url = ca.enrollment_invitation(&id).await;
    enroll_and_confirm(&ca, &id, &url, "pat@example.com").await;
}

/// A wallet's side by hand, for what the wallet library never does.
mod by_hand {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use ca_example_cawg::{
        didcomm::{
            client::{WalletClient, WsSession},
            proof::{self, PROOF},
        },
        protocol::{ACK, CHALLENGE, DECLINE, ISSUE, PROBLEM_REPORT, REQUEST, RESPONSE, REVOKE},
        wallet::csr_der,
    };
    use owt_didcomm::{Attachment, Message};

    struct Hand {
        ca: Arc<Ca>,
        client: WalletClient,
        url: String,
        key: SigningKey,
    }

    impl Hand {
        async fn new(ca: &Arc<Ca>) -> Self {
            Self {
                ca: ca.clone(),
                client: WalletClient::new(),
                url: ca.public_invitation().await,
                key: new_key(),
            }
        }

        async fn connect(&self) -> WsSession {
            let inviter = self.client.accept(&self.url).unwrap();
            self.client.connect(&inviter).await.unwrap()
        }

        fn request(&self, ws: &mut WsSession, email: &str) -> Message {
            let body = json!({
                "profile": "participant",
                "identifier": format!("mailto:{email}"),
                "key": self.key.public().did_key(),
                "proofing": ["email-code"],
            });
            let csr = csr_der(&self.key, email).unwrap();
            // As DIDComm has it, not as the wallet library sends it
            let mut csr = Attachment::base64("csr", &csr);
            csr.data = json!({ "base64": URL_SAFE_NO_PAD.encode(csr_bytes(&csr)) });
            ws.message(REQUEST, body, None).attach(csr)
        }

        async fn response(&self, ws: &mut WsSession, challenge: &Message, email: &str) -> Message {
            let code = self.ca.latest_code(email).await;
            self.answer(ws, challenge, &code)
        }

        fn answer(&self, ws: &mut WsSession, challenge: &Message, code: &str) -> Message {
            let body = json!({ "nonce": challenge.body["nonce"], "code": code });
            let mut msg = ws.message(RESPONSE, body, challenge.thid.as_deref());
            proof::attach(&mut msg, &[(PROOF, &self.key)]).unwrap();
            msg
        }
    }

    fn csr_bytes(csr: &Attachment) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(csr.data["base64"].as_str().unwrap())
            .unwrap()
    }

    async fn ask(ws: &mut WsSession, msg: &Message) -> Message {
        ws.send(msg.clone(), &[]).await.unwrap();
        ws.recv_within(10).await.unwrap()
    }

    fn code_of(msg: &Message) -> &str {
        assert_eq!(msg.type_, PROBLEM_REPORT, "{}", msg.body);
        msg.body["code"].as_str().unwrap()
    }

    #[tokio::test]
    async fn a_lost_certificate_is_sent_again_and_not_issued_again() {
        let mut ca = Ca::start().await;
        let shared = Arc::new(ca);
        let hand = Hand::new(&shared).await;
        let email = "pat@example.com";
        let mut ws = hand.connect().await;
        let request = hand.request(&mut ws, email);
        let challenge = ask(&mut ws, &request).await;
        assert_eq!(challenge.type_, CHALLENGE);

        // The request again: the same challenge, and no second email
        assert_eq!(ask(&mut ws, &request).await.id, challenge.id);
        let outbox = shared.get("/api/outbox").await;
        assert_eq!(outbox.as_array().unwrap().len(), 1);

        let response = hand.response(&mut ws, &challenge, email).await;
        let issue = ask(&mut ws, &response).await;
        assert_eq!(issue.type_, ISSUE);
        drop(ws);
        let mut ws = hand.connect().await;
        assert_eq!(ask(&mut ws, &response).await, issue);

        // The same id with other content isn't a retry
        let mut changed = response.clone();
        changed.body["code"] = json!("000000");
        assert_eq!(code_of(&ask(&mut ws, &changed).await), problem::UNEXPECTED);
        drop(ws);

        // Also after a restart, and then the certificate can be accepted
        let (client, key, url) = (hand.client.clone(), hand.key.clone(), hand.url.clone());
        drop(hand);
        ca = Arc::into_inner(shared).unwrap();
        ca.restart(|_| {}).await;
        let ca = Arc::new(ca);
        let hand = Hand {
            ca: ca.clone(),
            client,
            url,
            key,
        };
        let mut ws = hand.connect().await;
        assert_eq!(ask(&mut ws, &response).await, issue);
        let certs = ca.get("/api/certificates").await;
        assert_eq!(certs.as_array().unwrap().len(), 1);

        let serial = issue.body["serial"].as_str().unwrap();
        // Of an exchange that isn't this one
        ws.message(REQUEST, json!({}), None);
        let mut ack = ws.message(ACK, json!({ "serial": serial }), Some("other"));
        let refused = ask(&mut ws, &ack).await;
        assert_eq!(code_of(&refused), problem::UNEXPECTED);
        ack.id = "ack".into();
        ack.thid = Some(request.id.clone());
        ws.send(ack, &[]).await.unwrap();
        ca.until(serial, |c| c["acked"] == true).await;
    }

    #[tokio::test]
    async fn a_revocation_is_acknowledged_with_only_the_serial_also_when_retried() {
        let ca = Arc::new(Ca::start().await);
        let key = new_key();
        let url = ca.public_invitation().await;
        let cert = wallet::enroll(
            participant(&url, "mailto:pat@example.com", &key, None),
            &mut prompt(&ca),
        )
        .await
        .unwrap();
        assert_eq!(cert.ca_did, web::did_from_origin(&ca.origin));

        let hand = Hand::new(&ca).await;
        let mut ws = hand.connect().await;
        let mut revoke = ws.message(REVOKE, json!({ "serial": cert.serial }), None);
        proof::attach(&mut revoke, &[(PROOF, &key)]).unwrap();
        let ack = ask(&mut ws, &revoke).await;
        assert_eq!(ack.type_, ACK);
        assert_eq!(ack.body, json!({ "serial": cert.serial }));
        assert_eq!(ask(&mut ws, &revoke).await, ack);

        // An unknown serial gets the same answer as another wallet's
        let refusal = |serial: String| {
            let ca = ca.clone();
            async move {
                let hand = Hand::new(&ca).await;
                let mut ws = hand.connect().await;
                let mut msg = ws.message(REVOKE, json!({ "serial": serial }), None);
                proof::attach(&mut msg, &[(PROOF, &hand.key)]).unwrap();
                ask(&mut ws, &msg).await.body
            }
        };
        let unknown = refusal("1234".into()).await;
        assert_eq!(unknown["code"], problem::KEY_BINDING);
        assert_eq!(unknown, refusal(cert.serial.clone()).await);
    }

    #[tokio::test]
    async fn another_code_needs_a_minute_and_leaves_the_last_one_good() {
        let ca = Arc::new(Ca::start().await);
        let hand = Hand::new(&ca).await;
        let email = "pat@example.com";
        let mut ws = hand.connect().await;
        let request = hand.request(&mut ws, email);
        let challenge = ask(&mut ws, &request).await;
        let again = hand.request(&mut ws, email);
        assert_eq!(
            code_of(&ask(&mut ws, &again).await),
            problem::PROOFING_FAILED
        );

        // Another connection's code doesn't replace this one's
        let code = ca.latest_code(email).await;
        let other = Hand::new(&ca).await;
        let mut theirs = other.connect().await;
        let request = other.request(&mut theirs, email);
        assert_eq!(ask(&mut theirs, &request).await.type_, CHALLENGE);
        let response = hand.answer(&mut ws, &challenge, &code);
        assert_eq!(ask(&mut ws, &response).await.type_, ISSUE);
    }

    #[tokio::test]
    async fn the_fourth_code_for_a_mailbox_is_long_and_works() {
        let ca = Arc::new(Ca::start().await);
        for _ in 0..3 {
            let hand = Hand::new(&ca).await;
            let mut ws = hand.connect().await;
            let request = hand.request(&mut ws, "pat@example.com");
            ask(&mut ws, &request).await;
            assert_eq!(ca.latest_code("pat@example.com").await.len(), 6);
        }
        let url = ca.public_invitation().await;
        wallet::enroll(
            participant(&url, "mailto:pat@example.com", &new_key(), None),
            &mut prompt(&ca),
        )
        .await
        .unwrap();
        assert_eq!(ca.latest_code("pat@example.com").await.len(), 26);
    }

    #[tokio::test]
    async fn five_wrong_codes_end_the_exchange() {
        let ca = Arc::new(Ca::start().await);
        let hand = Hand::new(&ca).await;
        let mut ws = hand.connect().await;
        let request = hand.request(&mut ws, "pat@example.com");
        let challenge = ask(&mut ws, &request).await;
        for n in 1..=5 {
            let wrong = hand.answer(&mut ws, &challenge, "wrong");
            let refused = ask(&mut ws, &wrong).await;
            let expected = if n < 5 {
                problem::WRONG_CODE
            } else {
                problem::PROOFING_FAILED
            };
            assert_eq!(code_of(&refused), expected, "try {n}");
            if n < 4 {
                // A retry of a wrong one isn't another try
                assert_eq!(ask(&mut ws, &wrong).await, refused);
            }
        }
    }

    #[tokio::test]
    async fn messages_that_break_the_rules_are_refused() {
        let ca = Arc::new(Ca::start().await);
        type Change = (&'static str, fn(&mut Message));
        let changes: [Change; 6] = [
            (problem::EXPIRED, |m| m.expires_time = Some(1)),
            (problem::UNEXPECTED, |m| m.expires_time = None),
            (problem::UNEXPECTED, |m| {
                m.expires_time = m.created_time.map(|t| t + 24 * 60 * 60 + 1)
            }),
            (problem::UNEXPECTED, |m| {
                m.created_time = m.created_time.map(|t| t + 120)
            }),
            (problem::UNEXPECTED, |m| m.pthid = Some("other".into())),
            (problem::UNEXPECTED, |m| m.body["extra"] = json!(1)),
        ];
        for (n, (code, change)) in changes.into_iter().enumerate() {
            let hand = Hand::new(&ca).await;
            let mut ws = hand.connect().await;
            let mut request = hand.request(&mut ws, "pat@example.com");
            change(&mut request);
            assert_eq!(code_of(&ask(&mut ws, &request).await), code, "change {n}");
        }
        assert_eq!(ca.get("/api/outbox").await, json!([]));
    }

    struct Wary;

    #[async_trait]
    impl Prompt for Wary {
        async fn approve_ca(&mut self, _: &str) -> Result<bool> {
            Ok(false)
        }
        async fn code(&mut self, _: &CodeRequest, _: Option<&str>) -> Result<String> {
            panic!("the CA wasn't approved")
        }
        fn fingerprint(&mut self, _: &str) {}
    }

    #[tokio::test]
    async fn a_ca_the_person_does_not_approve_gets_a_decline() {
        let ca = Arc::new(Ca::start().await);
        let id = ca.verified_enrollment("pat@example.com").await;
        let url = ca.enrollment_invitation(&id).await;
        let key = new_key();
        let refused = wallet::enroll(
            participant(&url, "mailto:pat@example.com", &key, None),
            &mut Wary,
        )
        .await
        .unwrap_err();
        assert!(refused.to_string().contains("not enrolling"), "{refused:#}");
        let path = format!("/api/enrollments/{id}");
        for _ in 0..50 {
            let page = ca.get(&path).await;
            if page["error"] == "the wallet declined" {
                assert_eq!(page["step"], "connect");
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the CA didn't take the {DECLINE}");
    }
}
