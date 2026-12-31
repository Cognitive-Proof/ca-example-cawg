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
    enroll,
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
    /// Who signs AUTRA's membership cards.
    autra: String,
    /// Everything the server runs: dropping it is the process dying.
    server: Option<tokio::runtime::Runtime>,
}

/// Runs a CA on its own runtime, as its own process would.
async fn serve(
    dir: &std::path::Path,
    origin: &str,
    resend: Option<Resend>,
    simulated_person: bool,
    autra: &str,
    listener: std::net::TcpListener,
) -> tokio::runtime::Runtime {
    let config = Config {
        origin: origin.into(),
        data_dir: dir.into(),
        ca_files: None,
        web_dist: dir.join("dist"),
        resend,
        simulated_person,
        autra: autra.into(),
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
        Self::start_offering(resend, true).await
    }

    /// `person`: with the offer for a verified person.
    async fn start_offering(resend: Option<Resend>, person: bool) -> Ca {
        Self::start_knowing(resend, person, ca_example_cawg::autra::DID).await
    }

    async fn start_knowing(resend: Option<Resend>, person: bool, autra: &str) -> Ca {
        let dir = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = serve(dir.path(), &origin, resend, person, autra, listener).await;
        Ca {
            origin,
            http: reqwest::Client::new(),
            dir,
            autra: autra.into(),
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
        self.server = Some(
            serve(
                self.dir.path(),
                &self.origin,
                None,
                true,
                &self.autra,
                listener,
            )
            .await,
        );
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
            .post(
                "/api/enrollments",
                json!({ "email": email, "agreement": agreement() }),
            )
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
        self.post("/api/invitations", json!({ "agreement": agreement() }))
            .await
            .1["url"]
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
        offer: None,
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

/// The digest of the subscriber agreement for an email or a DID.
fn agreement() -> String {
    ca_example_cawg::offer::digest(enroll::AGREEMENT)
}

#[tokio::test]
async fn a_person_accepts_the_agreement_before_a_certificate() {
    let ca = Arc::new(Ca::start().await);
    let info = ca.get("/api/ca").await["agreement"].clone();
    let text = ca.http.get(info["url"].as_str().unwrap()).send().await;
    let text = text.unwrap().bytes().await.unwrap();
    assert_eq!(info["sha256"], ca_example_cawg::offer::digest(&text));

    // Not without it, nor with another text
    for body in [
        json!({ "email": "pat@example.com" }),
        json!({ "email": "pat@example.com", "agreement": "other" }),
    ] {
        assert_eq!(ca.post("/api/enrollments", body).await.0, 400);
    }
    let other = json!({ "agreement": "other" });
    assert_eq!(ca.post("/api/invitations", other).await.0, 400);
    assert_eq!(ca.get("/api/outbox").await, json!([]));

    // An invitation that nobody accepted it for: no code is mailed either
    let bare = || async {
        let (_, made) = ca.post("/api/invitations", json!({})).await;
        made["url"].as_str().unwrap().to_string()
    };
    let key = new_key();
    let did = WalletKey::public(&key).did_key();
    for identifier in ["mailto:pat@example.com", did.as_str()] {
        let url = bare().await;
        let mut asks = participant(&url, identifier, &key, None);
        if identifier == did {
            asks.proofing = vec![Method::Did];
        }
        let err = wallet::enroll(asks, &mut prompt(&ca)).await.unwrap_err();
        assert_eq!(problem_code(&err), problem::PROOFING_FAILED);
        assert!(format!("{err:#}").contains("subscriber agreement"));
    }
    assert_eq!(ca.get("/api/outbox").await, json!([]));

    // With it, the CA keeps what was accepted and when
    let url = ca.public_invitation().await;
    let asks = participant(&url, "mailto:pat@example.com", &key, None);
    let cert = wallet::enroll(asks, &mut prompt(&ca)).await.unwrap();
    let kept = |serial: &str| {
        let state = std::fs::read_to_string(ca.dir.path().join("state.json")).unwrap();
        let state: Value = serde_json::from_str(&state).unwrap();
        state["certificates"][serial]["agreement"].clone()
    };
    let accepted = kept(&cert.serial);
    assert_eq!(accepted["version"], enroll::AGREEMENT_VERSION);
    assert_eq!(accepted["sha256"], agreement());
    assert!(accepted["at"].as_i64().unwrap() > 0);

    // It still holds for a renewal, and revoking never needs it
    let (url, new) = (bare().await, new_key());
    let mut renewal = participant(&url, "mailto:pat@example.com", &new, None);
    renewal.renews = Some((&cert.serial, &key));
    let renewed = wallet::enroll(renewal, &mut prompt(&ca)).await.unwrap();
    assert_eq!(kept(&renewed.serial), accepted);
}

#[tokio::test]
async fn the_public_list_does_not_say_whose_a_certificate_is() {
    let ca = Arc::new(Ca::start().await);
    let (url, key) = (ca.public_invitation().await, new_key());
    let asks = participant(&url, "mailto:pat@example.com", &key, None);
    let cert = wallet::enroll(asks, &mut prompt(&ca)).await.unwrap();

    let list = ca.get("/api/certificates").await;
    let shown = list[0].as_object().unwrap();
    let mut fields: Vec<&str> = shown.keys().map(String::as_str).collect();
    fields.sort();
    assert_eq!(
        fields,
        [
            "acked",
            "issued",
            "level",
            "method",
            "not_after",
            "policy_label",
            "profile",
            "revoked",
            "serial"
        ]
    );
    assert_eq!(shown["serial"], cert.serial.as_str());
    assert!(!list.to_string().contains("pat@example.com"));
    // Nor can the certificate be fetched by its serial
    let path = format!("{}/api/certificates/{}/chain.pem", ca.origin, cert.serial);
    let got = ca.http.get(path).send().await.unwrap().text().await;
    assert!(!got.unwrap().contains("BEGIN CERTIFICATE"));
}

#[tokio::test]
async fn web_enrollment_issues_after_the_fingerprint_is_confirmed() {
    let ca = Arc::new(Ca::start().await);
    let (_, created) = ca
        .post(
            "/api/enrollments",
            json!({ "email": "Pat@Example.com", "agreement": agreement() }),
        )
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
    assert_eq!(leaf.policies, [policy::WEB_ENROLLMENT, policy::TEST_LOA1]);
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
        .post(
            "/api/enrollments",
            json!({ "email": "pat@example.com", "agreement": agreement() }),
        )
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
    assert_eq!(
        leaf(&cert).policies,
        [policy::EMAIL_CODE, policy::TEST_LOA1]
    );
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
        [policy::EMAIL_CODE, policy::TEST_LOA1],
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
        offer: None,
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
        offer: None,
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
        .post(
            "/api/enrollments",
            json!({ "email": "Ada@Example.com", "agreement": agreement() }),
        )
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
        .post(
            "/api/enrollments",
            json!({ "email": "ada@example.com", "agreement": agreement() }),
        )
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
    ca.post(
        "/api/enrollments",
        json!({ "email": "ada@example.com", "agreement": agreement() }),
    )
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

fn did_request<'a>(url: &'a str, did: &'a str, key: &'a dyn WalletKey) -> EnrollRequest<'a> {
    EnrollRequest {
        proofing: vec![Method::Did],
        ..participant(url, did, key, None)
    }
}

/// A person's did:web that lists these keys.
async fn persons_did(keys: &[&SigningKey]) -> String {
    let listed: Vec<String> = keys.iter().map(|k| k.public().did_key()).collect();
    let (_, did) = serve_did_web(|did| json!({ "id": did, "assertionMethod": listed })).await;
    did
}

#[tokio::test]
async fn a_person_can_be_certified_for_a_did_instead_of_an_email() {
    let ca = Arc::new(Ca::start().await);
    let (key, next) = (new_key(), new_key());
    let own = key.public().did_key();
    let web = persons_did(&[&next]).await;
    for (did, key) in [(&own, &key), (&web, &next)] {
        let url = ca.public_invitation().await;
        let cert = wallet::enroll(did_request(&url, did, key), &mut prompt(&ca)).await;
        let cert = cert.unwrap();
        assert_eq!(cert.method, "did");
        assert_eq!(cert.assurance.as_deref(), Some(policy::TEST_LOA1));
        let leaf = leaf(&cert);
        assert_eq!(leaf.subject, [("commonName".to_string(), did.clone())]);
        assert_eq!(leaf.uris, std::slice::from_ref(did));
        assert!(leaf.emails.is_empty() && leaf.other_names == 0);
        assert_eq!(leaf.ekus, [x509::EKU_DOCUMENT_SIGNING]);
        assert_eq!(leaf.policies, [policy::DID, policy::TEST_LOA1]);
        let view = ca.certificate(&cert.serial).await;
        assert_eq!(view["level"], "LOA1 (test)");
    }
    assert_eq!(ca.get("/api/outbox").await, json!([]));
}

#[tokio::test]
async fn a_did_that_does_not_list_the_key_is_refused() {
    let ca = Arc::new(Ca::start().await);
    let (key, other) = (new_key(), new_key());
    let long = format!("did:web:{}.example", "a".repeat(60));
    let cases = [
        (other.public().did_key(), problem::DID_MISMATCH),
        (persons_did(&[&other]).await, problem::DID_MISMATCH),
        ("did:web:127.0.0.1%3A1".into(), problem::DID_UNAVAILABLE),
        ("did:example:pat".into(), problem::DID_UNAVAILABLE),
        (long, problem::UNSUPPORTED_PROFILE),
    ];
    for (did, code) in cases {
        let url = ca.public_invitation().await;
        let refused = wallet::enroll(did_request(&url, &did, &key), &mut prompt(&ca)).await;
        assert_eq!(problem_code(&refused.unwrap_err()), code, "{did}");
    }
    // Not after an email's check, on the website or by code
    let id = ca.verified_enrollment("pat@example.com").await;
    let url = ca.enrollment_invitation(&id).await;
    let did = key.public().did_key();
    let mut request = did_request(&url, &did, &key);
    request.proofing = vec![Method::Enrollment, Method::Did];
    let refused = wallet::enroll(request, &mut prompt(&ca)).await;
    let code = problem_code(&refused.unwrap_err());
    assert_eq!(code, problem::ENROLLMENT_NOT_FOUND);
    let url = ca.public_invitation().await;
    let refused = wallet::enroll(participant(&url, &did, &key, None), &mut prompt(&ca)).await;
    let code = problem_code(&refused.unwrap_err());
    assert_eq!(code, problem::PROOFING_FAILED);
    assert_eq!(ca.get("/api/certificates").await, json!([]));
}

#[tokio::test]
async fn a_did_certificate_is_renewed_only_for_a_key_the_did_lists() {
    let ca = Arc::new(Ca::start().await);
    let (old, new, stranger) = (new_key(), new_key(), new_key());
    let did = persons_did(&[&old, &new]).await;
    let url = ca.public_invitation().await;
    let first = wallet::enroll(did_request(&url, &did, &old), &mut prompt(&ca)).await;
    let serial = first.unwrap().serial;
    for (key, listed) in [(&stranger, false), (&new, true)] {
        let url = ca.public_invitation().await;
        let mut request = did_request(&url, &did, key);
        request.renews = Some((&serial, &old));
        let renewed = wallet::enroll(request, &mut prompt(&ca)).await;
        if listed {
            let leaf = leaf(&renewed.unwrap());
            assert_eq!(leaf.uris, std::slice::from_ref(&did));
            assert_eq!(leaf.policies, [policy::DID, policy::TEST_LOA1]);
        } else {
            let code = problem_code(&renewed.unwrap_err());
            assert_eq!(code, problem::DID_MISMATCH);
        }
    }
}

/// A new key is another did:key, so another identity.
#[tokio::test]
async fn a_did_key_certificate_is_not_renewed() {
    let ca = Arc::new(Ca::start().await);
    let (old, new) = (new_key(), new_key());
    let (first, second) = (old.public().did_key(), new.public().did_key());
    let url = ca.public_invitation().await;
    let issued = wallet::enroll(did_request(&url, &first, &old), &mut prompt(&ca)).await;
    let serial = issued.unwrap().serial;
    for did in [&first, &second] {
        let url = ca.public_invitation().await;
        let mut request = did_request(&url, did, &new);
        request.renews = Some((&serial, &old));
        let refused = wallet::enroll(request, &mut prompt(&ca)).await;
        let expected = match did == &first {
            true => problem::DID_MISMATCH,
            false => problem::RENEWAL_REFUSED,
        };
        assert_eq!(problem_code(&refused.unwrap_err()), expected);
    }
}

/// A verified person's certificate: simulated checks on the page, then a
/// preview that the wallet approves.
mod person {
    use super::*;
    use ca_example_cawg::{
        autra,
        didcomm::{
            client::{WalletClient, WsSession},
            proof::{self, PROOF},
        },
        offer::{self, Offer, Planned},
        protocol::{
            APPROVAL, CHALLENGE, ISSUE, PREVIEW, PROBLEM_REPORT, REQUEST, RESPONSE, STATUS,
        },
        wallet::csr_der,
    };
    use owt_didcomm::{Attachment, Ed25519KeyPair, Message};
    use owt_vc::ldp::{self, ProofOptions};

    /// One browser session on the page.
    #[derive(Clone)]
    struct Page {
        ca: Arc<Ca>,
        id: String,
        cookie: String,
        /// The last part of the offer's address.
        offer: &'static str,
    }

    impl Page {
        async fn start(ca: &Arc<Ca>) -> Self {
            Self::start_for(ca, "verified-person").await
        }

        async fn start_for(ca: &Arc<Ca>, offer: &'static str) -> Self {
            let url = format!("{}/api/persons", ca.origin);
            let body = json!({ "offer": format!("{}/offers/{offer}", ca.origin) });
            let res = ca.http.post(url).json(&body).send().await.unwrap();
            assert_eq!(res.status(), 200);
            let cookie = res.headers()["set-cookie"].to_str().unwrap().to_string();
            assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
            let id = res.json::<Value>().await.unwrap()["id"].clone();
            Self {
                ca: ca.clone(),
                id: id.as_str().unwrap().into(),
                cookie: cookie.split(';').next().unwrap().into(),
                offer,
            }
        }

        /// With both checks passed.
        async fn passed(ca: &Arc<Ca>, specimen: &str) -> Self {
            let page = Self::start(ca).await;
            page.ok("document", json!({ "specimen": specimen })).await;
            page.ok("presence", presence(true)).await;
            page
        }

        /// Up to the check of a professional name.
        async fn at_name(ca: &Arc<Ca>) -> Self {
            let page = Self::start_for(ca, "professional-name").await;
            page.ok("document", json!({ "specimen": "passport" })).await;
            page
        }

        /// With all three checks passed, for a professional name.
        async fn named(ca: &Arc<Ca>) -> Self {
            let page = Self::at_name(ca).await;
            page.ok("name", name("stella", true)).await;
            page.ok("presence", presence(true)).await;
            page
        }

        async fn post(&self, action: &str, body: Value) -> (u16, Value) {
            let url = format!("{}/api/enrollments/{}/{action}", self.ca.origin, self.id);
            let request = self.ca.http.post(url).header("cookie", &self.cookie);
            let res = request.json(&body).send().await.unwrap();
            (res.status().as_u16(), res.json().await.unwrap())
        }

        async fn ok(&self, action: &str, body: Value) -> Value {
            let (status, body) = self.post(action, body).await;
            assert_eq!(status, 200, "{action}: {body}");
            body
        }

        async fn refused(&self, action: &str, body: Value) -> String {
            let (status, body) = self.post(action, body).await;
            assert_eq!(status, 400, "{action}: {body}");
            body["error"].as_str().unwrap().into()
        }

        async fn view(&self) -> Value {
            let url = format!("{}/api/enrollments/{}", self.ca.origin, self.id);
            let request = self.ca.http.get(url).header("cookie", &self.cookie);
            request.send().await.unwrap().json().await.unwrap()
        }

        async fn reaches(&self, step: &str) -> Value {
            for _ in 0..100 {
                let view = self.view().await;
                if view["step"] == step {
                    return view;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            panic!("never reached {step}: {}", self.view().await);
        }

        async fn invitation(&self) -> String {
            let invitation = self.ok("invitation", json!({})).await;
            invitation["url"].as_str().unwrap().into()
        }

        /// The person confirms the key that the page shows.
        async fn confirm(&self) {
            let fp = self.reaches("confirm").await["fingerprint"].clone();
            self.ok("confirm", json!({ "fingerprint": fp })).await;
        }
    }

    fn presence(matches: bool) -> Value {
        json!({ "method": "agent", "values_confirmed": true, "matches": matches })
    }

    fn name(specimen: &str, linked: bool) -> Value {
        json!({ "specimen": specimen, "method": "account", "linked": linked })
    }

    async fn current_offer(ca: &Ca) -> Offer {
        offer_at(ca, "verified-person").await
    }

    async fn offer_at(ca: &Ca, name: &str) -> Offer {
        let url = format!("{}/offers/{name}", ca.origin);
        Offer::fetch(&url).await.unwrap()
    }

    /// Approves or not, and keeps what it was shown.
    struct Approver {
        approve: bool,
        shown: Vec<(Planned, String)>,
    }

    #[async_trait]
    impl Prompt for Approver {
        async fn approve_ca(&mut self, _: &str) -> Result<bool> {
            Ok(true)
        }
        async fn code(&mut self, _: &CodeRequest, _: Option<&str>) -> Result<String> {
            panic!("no code is needed")
        }
        fn fingerprint(&mut self, _: &str) {}
        async fn approve_certificate(&mut self, planned: &Planned, terms: &str) -> Result<bool> {
            self.shown.push((planned.clone(), terms.into()));
            Ok(self.approve)
        }
    }

    async fn enroll(page: &Page, approve: bool) -> (Result<Certificate>, Approver) {
        let mut prompt = Approver {
            approve,
            shown: vec![],
        };
        let (url, offer, key) = (
            page.invitation().await,
            offer_at(&page.ca, page.offer).await,
            new_key(),
        );
        let did = key.public().did_key();
        let mut request = participant(&url, &did, &key, Some(vec![page.ca.root().await]));
        request.offer = Some(&offer);
        let (result, ()) = tokio::join!(wallet::enroll(request, &mut prompt), page.confirm());
        (result, prompt)
    }

    async fn issued(ca: &Ca) -> usize {
        ca.get("/api/certificates").await.as_array().unwrap().len()
    }

    #[tokio::test]
    async fn a_checked_person_gets_exactly_the_certificate_they_approved() {
        let ca = Arc::new(Ca::start().await);
        let page = Page::passed(&ca, "passport").await;
        let (cert, prompt) = enroll(&page, true).await;
        let cert = cert.unwrap();

        let [(planned, terms)] = prompt.shown.as_slice() else {
            panic!("shown {} times", prompt.shown.len())
        };
        assert_eq!(planned.name(), "Zoë Specimen");
        assert!(terms.contains("simulated"));
        let leaf = leaf(&cert);
        planned.check_leaf(&leaf).unwrap();
        assert_eq!(
            leaf.subject,
            [
                ("commonName", "Zoë Specimen"),
                ("givenName", "Zoë"),
                ("surname", "Specimen")
            ]
            .map(|(kind, value)| (kind.to_string(), value.to_string()))
        );
        assert!(leaf.emails.is_empty() && leaf.uris.is_empty());
        assert_eq!(
            leaf.directory_names,
            std::slice::from_ref(&leaf.subject_der)
        );
        assert_eq!(leaf.ekus, [x509::EKU_DOCUMENT_SIGNING]);
        assert_eq!(leaf.policies, [policy::SIMULATED_PERSON, policy::TEST_LOA2]);
        assert_eq!(leaf.not_after - leaf.not_before, 365 * 24 * 60 * 60);

        let view = page.reaches("issued").await;
        assert_eq!(view["certificate"]["serial"], cert.serial.as_str());

        // The private details are in the CA's records, and nowhere public
        let state = std::fs::read_to_string(ca.dir.path().join("state.json")).unwrap();
        let state: Value = serde_json::from_str(&state).unwrap();
        let kept = &state["certificates"][&cert.serial]["approved"];
        assert_eq!(
            kept["evidence"]["document"]["document_number"],
            "SPECIMEN-P-0001"
        );
        assert_eq!(kept["approval"]["type"], APPROVAL);
        let der: Vec<u8> = x509::pem_chain(&cert.chain_pem).unwrap().concat();
        let public = ca.get("/api/certificates").await.to_string();
        for private in ["SPECIMEN-P-0001", "Utopia Passport Office"] {
            assert!(!public.contains(private));
            assert!(!der.windows(private.len()).any(|w| w == private.as_bytes()));
        }
        // The checks aren't used again
        page.refused("invitation", json!({})).await;
    }

    #[tokio::test]
    async fn the_code_revokes_after_the_browser_closed() {
        let mut ca = Ca::start().await;
        let (code, serial, id);
        {
            let shared = Arc::new(ca);
            let page = Page::passed(&shared, "passport").await;
            assert_eq!(page.view().await["revocation_code"], Value::Null);
            let (cert, _) = enroll(&page, true).await;
            serial = cert.unwrap().serial;
            let view = page.reaches("issued").await;
            code = view["revocation_code"].as_str().unwrap().to_string();
            // The same after a reload
            assert_eq!(page.view().await["revocation_code"], code.as_str());
            id = page.id.clone();
            drop(page);
            ca = Arc::into_inner(shared).expect("nothing else uses the CA");
        }
        assert_eq!(code.len(), 29, "{code}");
        let state = std::fs::read_to_string(ca.dir.path().join("state.json")).unwrap();
        assert!(!state.contains(&code) && !state.contains(&code.replace('-', "")));

        // No cookie any more, and a restart in between
        ca.restart(|_| ()).await;
        let path = format!("/api/enrollments/{id}/revoke");
        assert_eq!(ca.post(&path, json!({})).await.0, 404);
        for wrong in ["", "00000-00000-00000-00000-00000", &code[..28]] {
            let refused = ca.post("/api/revoke", json!({ "code": wrong })).await;
            assert_eq!(refused.0, 400, "{wrong}: {}", refused.1);
        }
        assert!(ca.crl_serials().await.is_empty());
        // However it is typed
        let typed = code.to_lowercase().replace('-', " ").replace('0', "o");
        let done = ca.post("/api/revoke", json!({ "code": typed })).await;
        assert_eq!(done, (200, json!({ "serial": serial, "already": false })));
        assert_eq!(ca.crl_serials().await, std::slice::from_ref(&serial));
        let again = ca.post("/api/revoke", json!({ "code": code })).await;
        assert_eq!(again, (200, json!({ "serial": serial, "already": true })));
    }

    #[tokio::test]
    async fn a_professional_name_is_certified_and_the_legal_name_stays_private() {
        let ca = Arc::new(Ca::start().await);
        let page = Page::named(&ca).await;
        let (cert, prompt) = enroll(&page, true).await;
        let cert = cert.unwrap();

        let (planned, terms) = &prompt.shown[0];
        assert_eq!(planned.name(), "Stella Sample");
        assert!(terms.contains("you aren't anonymous"));
        let leaf = leaf(&cert);
        planned.check_leaf(&leaf).unwrap();
        assert_eq!(
            leaf.subject,
            [
                ("commonName", "Stella Sample"),
                ("pseudonym", "Stella Sample")
            ]
            .map(|(kind, value)| (kind.to_string(), value.to_string()))
        );
        assert_eq!(
            leaf.directory_names,
            std::slice::from_ref(&leaf.subject_der)
        );
        assert_eq!(
            leaf.policies,
            [policy::SIMULATED_PROFESSIONAL_NAME, policy::TEST_LOA2]
        );

        // The CA keeps who it is and why it believed the name
        let state = std::fs::read_to_string(ca.dir.path().join("state.json")).unwrap();
        let state: Value = serde_json::from_str(&state).unwrap();
        let kept = &state["certificates"][&cert.serial]["approved"]["evidence"];
        assert_eq!(kept["document"]["family_name"], "Specimen");
        assert_eq!(kept["name"]["method"], "account");
        assert!(kept["name"]["evidence"]
            .as_str()
            .unwrap()
            .contains("Register"));

        // None of it is in the certificate or anywhere public
        let der: Vec<u8> = x509::pem_chain(&cert.chain_pem).unwrap().concat();
        let public = ca.get("/api/certificates").await.to_string();
        let shown = serde_json::to_string(planned).unwrap();
        for private in ["Zoë", "Specimen", "SPECIMEN", "Register", "Passport"] {
            assert!(!public.contains(private) && !shown.contains(private));
            assert!(!der.windows(private.len()).any(|w| w == private.as_bytes()));
        }
    }

    #[tokio::test]
    async fn a_professional_name_needs_public_evidence_and_a_link_to_the_person() {
        let ca = Arc::new(Ca::start().await);
        let page = Page::start_for(&ca, "professional-name").await;
        // Who the person is comes first
        page.refused("name", name("stella", true)).await;
        page.ok("document", json!({ "specimen": "passport" })).await;
        assert_eq!(page.view().await["step"], "name");
        page.refused("presence", presence(true)).await;
        page.refused("invitation", json!({})).await;

        // Names nobody gets, even when linked. Another can still be tried.
        for (specimen, why) in [
            ("unknown", "independent"),
            ("title", "title"),
            ("group", "group"),
            ("mine", "specimen"),
        ] {
            let error = page.refused("name", name(specimen, true)).await;
            assert!(error.contains(why), "{specimen}: {error}");
        }
        // Not on the applicant's word, nor by an organization's records
        for method in ["self-declared", "enterprise-ra", ""] {
            let mut check = name("stella", true);
            check["method"] = json!(method);
            page.refused("name", check).await;
        }
        page.refused("invitation", json!({})).await;

        // A name that turns out to be somebody else's ends it
        page.ok("name", name("stella", false)).await;
        let view = page.view().await;
        assert_eq!(view["step"], "failed");
        assert!(view["person"]["document"].is_null());
        page.refused("name", name("stella", true)).await;
        page.refused("presence", presence(true)).await;
        let state = std::fs::read_to_string(ca.dir.path().join("state.json")).unwrap();
        assert!(!state.contains("Stella") && !state.contains("Specimen"));

        // Once checked, neither the name nor the person can be swapped
        let page = Page::at_name(&ca).await;
        page.ok("name", name("stella", true)).await;
        page.refused("name", name("stella", true)).await;
        page.refused("document", json!({ "specimen": "licence" }))
            .await;
        assert_eq!(page.view().await["step"], "presence");
    }

    #[tokio::test]
    async fn the_checks_for_one_offer_are_not_for_the_other() {
        let ca = Arc::new(Ca::start().await);
        // The name on the ID needs no professional name, and takes none
        let page = Page::start(&ca).await;
        page.ok("document", json!({ "specimen": "passport" })).await;
        page.refused("name", name("stella", true)).await;

        for (page, other) in [
            (Page::named(&ca).await, "verified-person"),
            (Page::passed(&ca, "passport").await, "professional-name"),
        ] {
            let mut hand = Hand::new(&page.invitation().await).await;
            let request = hand.request(&offer_at(&ca, other).await);
            assert_eq!(code_of(&hand.ask(request).await), problem::OFFER_CHANGED);
        }
        assert_eq!(issued(&ca).await, 0);
    }

    #[tokio::test]
    async fn the_certificate_ends_with_the_id() {
        let ca = Arc::new(Ca::start().await);
        let page = Page::passed(&ca, "licence").await;
        let expiry = page.view().await["person"]["document"]["expiry_date"].clone();
        let (cert, _) = enroll(&page, true).await;
        let ends = offer::day(expiry.as_str().unwrap()).unwrap();
        assert_eq!(leaf(&cert.unwrap()).not_after, ends);
    }

    #[tokio::test]
    async fn without_both_checks_there_is_no_invitation() {
        let ca = Arc::new(Ca::start().await);
        let page = Page::start(&ca).await;
        page.refused("invitation", json!({})).await;
        page.refused("presence", presence(true)).await;
        let why = page
            .refused("document", json!({ "specimen": "expired" }))
            .await;
        assert!(why.contains("expired"), "{why}");
        page.refused("document", json!({ "specimen": "mine" }))
            .await;
        // Not by the email's way either
        page.refused("code", json!({ "code": "000000" })).await;
        page.refused("code/resend", json!({})).await;
        assert_eq!(ca.get("/api/outbox").await, json!([]));

        page.ok("document", json!({ "specimen": "passport" })).await;
        page.refused("invitation", json!({})).await;
        for (field, value) in [
            ("values_confirmed", json!(false)),
            ("method", json!("none")),
            // Facial comparison needs its own consent
            ("method", json!("face")),
        ] {
            let mut check = presence(true);
            check[field] = value;
            page.refused("presence", check).await;
        }

        // Somebody else: the check ends and its data goes
        page.ok("presence", presence(false)).await;
        let view = page.view().await;
        assert_eq!(view["step"], "failed");
        assert!(view["person"]["document"].is_null());
        for action in ["invitation", "document", "presence"] {
            let mut body = presence(true);
            body["specimen"] = json!("passport");
            page.refused(action, body).await;
        }
        let state = std::fs::read_to_string(ca.dir.path().join("state.json")).unwrap();
        assert!(!state.contains("SPECIMEN"));
    }

    #[tokio::test]
    async fn another_browser_sees_and_does_nothing() {
        let ca = Arc::new(Ca::start().await);
        let page = Page::passed(&ca, "passport").await;
        let mut stranger = page.clone();
        for cookie in ["", "person-session=guess"] {
            stranger.cookie = cookie.into();
            assert_eq!(stranger.view().await["error"], "no such enrollment");
            for (action, body) in [
                ("document", json!({ "specimen": "licence" })),
                ("name", name("stella", true)),
                ("presence", presence(true)),
                ("invitation", json!({})),
                ("confirm", json!({ "fingerprint": "" })),
                ("abandon", json!({})),
                ("revoke", json!({})),
                ("code", json!({ "code": "1" })),
                ("code/resend", json!({})),
            ] {
                assert_eq!(stranger.post(action, body).await.0, 404, "{action}");
            }
        }
        assert_eq!(page.view().await["step"], "connect");
    }

    #[tokio::test]
    async fn nothing_is_issued_without_approval_and_the_checks_are_spent() {
        let ca = Arc::new(Ca::start().await);
        let page = Page::passed(&ca, "passport").await;
        let (refused, prompt) = enroll(&page, false).await;
        assert!(refused.is_err());
        assert_eq!(prompt.shown.len(), 1);
        let view = page.reaches("failed").await;
        assert!(view["person"]["document"].is_null());
        page.refused("invitation", json!({})).await;
        assert_eq!(issued(&ca).await, 0);
    }

    /// A wallet's side by hand.
    struct Hand {
        key: SigningKey,
        ws: WsSession,
    }

    impl Hand {
        async fn new(url: &str) -> Self {
            let client = WalletClient::new();
            let inviter = client.accept(url).unwrap();
            Self {
                key: new_key(),
                ws: client.connect(&inviter).await.unwrap(),
            }
        }

        fn request(&mut self, offer: &Offer) -> Message {
            let did = self.key.public().did_key();
            let body = json!({
                "profile": "participant",
                "identifier": did,
                "key": did,
                "proofing": ["enrollment"],
                "offer": offer.reference,
            });
            let csr = Attachment::base64("csr", &csr_der(&self.key, &did).unwrap());
            self.ws.message(REQUEST, body, None).attach(csr)
        }

        async fn ask(&mut self, msg: Message) -> Message {
            self.ws.send(msg, &[]).await.unwrap();
            self.ws.recv_within(10).await.unwrap()
        }

        fn signed(&mut self, type_: &str, body: Value, thid: &str) -> Message {
            let mut msg = self.ws.message(type_, body, Some(thid));
            proof::attach(&mut msg, &[(PROOF, &self.key)]).unwrap();
            msg
        }

        /// Up to the preview. Returns the thread's id too.
        async fn preview(&mut self, page: &Page) -> (Message, String) {
            let offer = current_offer(&page.ca).await;
            let request = self.request(&offer);
            let thid = request.id.clone();
            let challenge = self.ask(request).await;
            assert_eq!(challenge.type_, CHALLENGE, "{}", challenge.body);
            assert_eq!(challenge.body["page"], json!(["photo-id"]));
            assert_eq!(challenge.body["offer"], json!(offer.reference));
            let nonce = json!({ "nonce": challenge.body["nonce"] });
            let response = self.signed(RESPONSE, nonce, &thid);
            assert_eq!(self.ask(response).await.type_, STATUS);
            page.confirm().await;
            let preview = self.ws.recv_within(10).await.unwrap();
            assert_eq!(preview.type_, PREVIEW, "{}", preview.body);
            (preview, thid)
        }

        fn approval(&mut self, preview: &Message, thid: &str) -> Message {
            let body = json!({
                "nonce": preview.body["nonce"],
                "preview_sha256": offer::preview_digest(&preview.body).unwrap(),
            });
            self.signed(APPROVAL, body, thid)
        }
    }

    fn code_of(msg: &Message) -> &str {
        assert_eq!(msg.type_, PROBLEM_REPORT, "{}", msg.body);
        msg.body["code"].as_str().unwrap()
    }

    #[tokio::test]
    async fn a_request_must_fit_the_offer_and_the_page() {
        let ca = Arc::new(Ca::start().await);
        type Change = (&'static str, fn(&mut Value));
        let changes: [Change; 8] = [
            (problem::UNSUPPORTED_OFFER, |b| {
                b["offer"]["id"] = json!("https://ca.example/offers/other")
            }),
            (problem::OFFER_CHANGED, |b| {
                b["offer"]["version"] = json!("0")
            }),
            (problem::OFFER_CHANGED, |b| {
                b["offer"]["sha256"] = json!("x")
            }),
            (problem::UNSUPPORTED_PROFILE, |b| {
                b["identifier"] = json!("mailto:pat@example.com")
            }),
            (problem::UNSUPPORTED_PROFILE, |b| {
                b["profile"] = json!("agent")
            }),
            (problem::PROOFING_FAILED, |b| {
                b["proofing"] = json!(["email-code"])
            }),
            (problem::RENEWAL_REFUSED, |b| b["renews"] = json!("1")),
            // The checks don't lead to another kind of certificate
            (problem::ENROLLMENT_NOT_FOUND, |b| {
                b["identifier"] = json!("mailto:pat@example.com");
                b.as_object_mut().unwrap().remove("offer");
            }),
        ];
        let offer = current_offer(&ca).await;
        for (n, (code, change)) in changes.into_iter().enumerate() {
            let page = Page::passed(&ca, "passport").await;
            let mut hand = Hand::new(&page.invitation().await).await;
            let mut request = hand.request(&offer);
            change(&mut request.body);
            let refused = hand.ask(request).await;
            assert_eq!(code_of(&refused), code, "change {n}");
            if code == problem::ENROLLMENT_NOT_FOUND {
                let comment = refused.body["comment"].as_str().unwrap();
                assert!(comment.contains("choose the offer"), "{comment}");
            }
        }
        // Invitations without the checks
        let id = ca.verified_enrollment("pat@example.com").await;
        for url in [
            ca.public_invitation().await,
            ca.enrollment_invitation(&id).await,
        ] {
            let mut hand = Hand::new(&url).await;
            let request = hand.request(&offer);
            let refused = hand.ask(request).await;
            assert_eq!(code_of(&refused), problem::ENROLLMENT_NOT_FOUND);
        }
        assert_eq!(issued(&ca).await, 0);
    }

    #[tokio::test]
    async fn only_an_approval_of_this_preview_by_this_key_issues() {
        let ca = Arc::new(Ca::start().await);
        // Each breaks the approval in its own way
        for n in 0..4 {
            let page = Page::passed(&ca, "passport").await;
            let mut hand = Hand::new(&page.invitation().await).await;
            let (preview, thid) = hand.preview(&page).await;
            let mut changed = preview.clone();
            let (message, expected) = match n {
                0 => {
                    changed.body["certificate"]["subject"][0]["value"] = json!("Someone Else");
                    let message = hand.approval(&changed, &thid);
                    (message, problem::PREVIEW_MISMATCH)
                }
                1 => {
                    let digest = offer::preview_digest(&preview.body).unwrap();
                    let body = json!({ "nonce": "other", "preview_sha256": digest });
                    let message = hand.signed(APPROVAL, body, &thid);
                    (message, problem::PREVIEW_MISMATCH)
                }
                2 => {
                    let own = std::mem::replace(&mut hand.key, new_key());
                    let message = hand.approval(&preview, &thid);
                    hand.key = own;
                    (message, problem::KEY_BINDING)
                }
                _ => {
                    let nonce = json!({ "nonce": preview.body["nonce"] });
                    (hand.signed(RESPONSE, nonce, &thid), problem::UNEXPECTED)
                }
            };
            assert_eq!(code_of(&hand.ask(message).await), expected, "case {n}");
            page.reaches("failed").await;
        }
        assert_eq!(issued(&ca).await, 0);

        // The right one works, and a retry gets the same certificate
        let page = Page::passed(&ca, "passport").await;
        let mut hand = Hand::new(&page.invitation().await).await;
        let (preview, thid) = hand.preview(&page).await;
        let approval = hand.approval(&preview, &thid);
        let issue = hand.ask(approval.clone()).await;
        assert_eq!(issue.type_, ISSUE, "{}", issue.body);
        assert_eq!(hand.ask(approval).await, issue);
        assert_eq!(issued(&ca).await, 1);
    }

    #[tokio::test]
    async fn stopping_on_the_page_counts_also_after_the_preview() {
        let ca = Arc::new(Ca::start().await);
        let page = Page::passed(&ca, "passport").await;
        let mut hand = Hand::new(&page.invitation().await).await;
        let (preview, thid) = hand.preview(&page).await;
        page.ok("abandon", json!({})).await;
        let approval = hand.approval(&preview, &thid);
        let refused = hand.ask(approval).await;
        assert_eq!(code_of(&refused), problem::ENROLLMENT_NOT_FOUND);
        assert_eq!(issued(&ca).await, 0);
    }

    #[tokio::test]
    async fn a_persons_certificate_is_not_renewed() {
        let ca = Arc::new(Ca::start().await);
        let page = Page::passed(&ca, "passport").await;
        let mut hand = Hand::new(&page.invitation().await).await;
        let (preview, thid) = hand.preview(&page).await;
        let approval = hand.approval(&preview, &thid);
        let issue = hand.ask(approval).await;
        let serial = issue.body["serial"].as_str().unwrap();
        let (url, key) = (ca.public_invitation().await, new_key());
        let mut request = participant(&url, "mailto:pat@example.com", &key, None);
        request.renews = Some((serial, &hand.key));
        let refused = wallet::enroll(request, &mut prompt(&ca)).await.unwrap_err();
        assert_eq!(problem_code(&refused), problem::RENEWAL_REFUSED);
    }

    #[tokio::test]
    async fn a_restart_in_the_middle_spends_the_checks() {
        let mut ca = Arc::new(Ca::start().await);
        let (id, cookie) = {
            let page = Page::passed(&ca, "passport").await;
            let mut hand = Hand::new(&page.invitation().await).await;
            hand.preview(&page).await;
            (page.id.clone(), page.cookie.clone())
        };
        let mut inner = Arc::into_inner(ca).unwrap();
        inner.restart(|_| {}).await;
        ca = Arc::new(inner);
        let page = Page {
            ca,
            id,
            cookie,
            offer: "verified-person",
        };
        let view = page.view().await;
        assert_eq!(view["step"], "failed");
        assert!(view["error"].as_str().unwrap().contains("restarted"));
        page.refused("invitation", json!({})).await;
    }

    /// Somebody who closes the page never presses Stop.
    #[tokio::test]
    async fn checks_that_nobody_finishes_are_deleted() {
        let autra = Autra::start().await;
        let mut ca = ca_of(&autra).await;
        let left = {
            let page = Page::with_card(&ca, &autra.card(|_| {})).await;
            page.ok("document", json!({ "specimen": "member" })).await;
            (page.id.clone(), page.cookie.clone())
        };
        let recent = {
            let page = Page::passed(&ca, "passport").await;
            (page.id.clone(), page.cookie.clone())
        };
        let mut inner = Arc::into_inner(ca).unwrap();
        inner
            .restart(|dir| {
                let path = dir.join("state.json");
                let mut state: Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                let person = &mut state["enrollments"][&left.0]["person"];
                for check in ["card", "name", "document"] {
                    let at = person[check]["checked_at"].as_i64().unwrap();
                    person[check]["checked_at"] = json!(at - 31 * 60);
                }
                std::fs::write(&path, state.to_string()).unwrap();
            })
            .await;
        ca = Arc::new(inner);
        let page = |(id, cookie): (String, String), offer| Page {
            ca: ca.clone(),
            id,
            cookie,
            offer,
        };
        let view = page(left, "autra-member").view().await;
        assert_eq!(view["step"], "failed");
        let state = std::fs::read_to_string(ca.dir.path().join("state.json")).unwrap();
        for private in ["Sterling", "Smith", "AUTRA-00123456", "SPECIMEN-P-0004"] {
            assert!(!state.contains(private), "{private}");
        }
        // Those that can still be used stay
        let view = page(recent, "verified-person").view().await;
        assert_eq!(view["step"], "connect");
    }

    #[tokio::test]
    async fn the_offer_is_only_there_when_turned_on() {
        let on = Ca::start().await;
        let service = |doc: &Value| {
            let services = doc["service"].as_array().unwrap().clone();
            let ca = services
                .into_iter()
                .find(|s| s["type"] == "CawgCertificateAuthority");
            ca.unwrap()["serviceEndpoint"]["offers"].clone()
        };
        let did = on.get("/.well-known/did.json").await;
        assert_eq!(
            service(&did),
            json!([
                format!("{}/offers/verified-person", on.origin),
                format!("{}/offers/professional-name", on.origin),
                format!("{}/offers/autra-member", on.origin)
            ])
        );

        let off = Ca::start_offering(None, false).await;
        assert!(service(&off.get("/.well-known/did.json").await).is_null());
        assert_eq!(off.get("/api/ca").await["offers"], json!([]));
        for path in [
            "/offers/verified-person",
            "/offers/verified-person/agreement.txt",
            "/offers/professional-name",
            "/offers/autra-member",
        ] {
            let res = off.http.get(format!("{}{path}", off.origin)).send().await;
            assert_eq!(res.unwrap().status(), 404, "{path}");
        }
        let body = json!({ "offer": format!("{}/offers/verified-person", off.origin) });
        assert_eq!(off.post("/api/persons", body).await.0, 400);
        let offer = current_offer(&on).await;
        let mut hand = Hand::new(&off.public_invitation().await).await;
        let request = hand.request(&offer);
        assert_eq!(
            code_of(&hand.ask(request).await),
            problem::UNSUPPORTED_OFFER
        );
    }
    /// AUTRA: its did.json, and cards signed with its key.
    struct Autra {
        did: String,
        key: Ed25519KeyPair,
    }

    impl Autra {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let did = format!("did:web:127.0.0.1%3A{port}");
            let key = Ed25519KeyPair::generate();
            let owt_didcomm::PublicKey::Ed25519(public) = key.public() else {
                unreachable!()
            };
            let id = format!("{did}#key-1");
            // As the site publishes it
            let doc = json!({
                "id": did,
                "verificationMethod": [{
                    "id": id,
                    "type": "Ed25519VerificationKey2018",
                    "controller": did,
                    "publicKeyBase58": bs58::encode(public).into_string()
                }],
                "assertionMethod": [id]
            });
            let route = axum::routing::get(move || std::future::ready(axum::Json(doc.clone())));
            let router = axum::Router::new().route("/.well-known/did.json", route);
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            Self { did, key }
        }

        fn card(&self, change: impl Fn(&mut Value)) -> Value {
            let day = |days: i64| {
                let at = ca_example_cawg::now_secs() + days * 24 * 60 * 60;
                enroll::rfc3339(at)
            };
            let mut card = json!({
                "@context": ["https://www.w3.org/2018/credentials/v1", autra::CONTEXT],
                "type": ["VerifiableCredential", autra::CARD_TYPE],
                "issuer": self.did,
                "issuanceDate": day(-1),
                "expirationDate": day(200),
                "credentialSubject": {
                    "professional_name": "Jane Sterling",
                    "given_name": "Jane",
                    "family_name": "Smith",
                    "membership_number": "AUTRA-00123456",
                    "membership_category": "full",
                    "membership_status": "active",
                    "good_standing": true,
                    "portrait": "data:image/jpeg;base64,PORTRAIT"
                }
            });
            change(&mut card);
            let options = ProofOptions {
                proof_type: "Ed25519Signature2018".into(),
                verification_method: format!("{}#key-1", self.did),
                proof_purpose: "assertionMethod".into(),
                created: day(-1),
                challenge: None,
                domain: None,
            };
            ldp::sign(&card, &options, &self.key, &autra::contexts()).unwrap()
        }
    }

    async fn ca_of(autra: &Autra) -> Arc<Ca> {
        Arc::new(Ca::start_knowing(None, true, &autra.did).await)
    }

    impl Page {
        async fn card_invitation(&self) -> String {
            let invitation = self.ok("card", json!({})).await;
            invitation["url"].as_str().unwrap().into()
        }

        /// A member who showed their card.
        async fn with_card(ca: &Arc<Ca>, card: &Value) -> Self {
            let page = Self::start_for(ca, "autra-member").await;
            let url = page.card_invitation().await;
            wallet::present_card(&url, card).await.unwrap();
            page
        }

        /// With all checks passed, for a member.
        async fn member(ca: &Arc<Ca>, card: &Value) -> Self {
            let page = Self::with_card(ca, card).await;
            page.ok("document", json!({ "specimen": "member" })).await;
            page.ok("presence", presence(true)).await;
            page
        }
    }

    #[tokio::test]
    async fn a_member_of_autra_is_certified_with_autra_and_without_the_legal_name() {
        let autra = Autra::start().await;
        let ca = ca_of(&autra).await;
        let card = autra.card(|_| {});
        let page = Page::member(&ca, &card).await;
        let (cert, prompt) = enroll(&page, true).await;
        let cert = cert.unwrap();

        let (planned, terms) = &prompt.shown[0];
        assert_eq!(
            (planned.name(), planned.organization(), &*planned.kind),
            ("Jane Sterling", Some("AUTRA"), "sponsor")
        );
        assert!(terms.contains("doesn't say that"));
        let leaf = leaf(&cert);
        planned.check_leaf(&leaf).unwrap();
        assert_eq!(
            leaf.subject,
            [
                ("commonName", "Jane Sterling"),
                ("pseudonym", "Jane Sterling"),
                ("organizationName", "AUTRA"),
                ("organizationIdentifier", "NTRXU-TEST-AUTRA")
            ]
            .map(|(kind, value)| (kind.to_string(), value.to_string()))
        );
        assert_eq!(
            leaf.directory_names,
            std::slice::from_ref(&leaf.subject_der)
        );
        assert_eq!(
            leaf.policies,
            [policy::SIMULATED_AUTRA_MEMBER, policy::TEST_LOA2]
        );
        // It ends with the card
        let ends = card["expirationDate"].as_str().unwrap();
        assert_eq!(enroll::rfc3339(leaf.not_after), ends);

        // The CA keeps what the card said, but not the photo
        let state = std::fs::read_to_string(ca.dir.path().join("state.json")).unwrap();
        assert!(!state.contains("PORTRAIT"));
        let state: Value = serde_json::from_str(&state).unwrap();
        let kept = &state["certificates"][&cert.serial]["approved"]["evidence"];
        assert_eq!(kept["card"]["membership_number"], "AUTRA-00123456");
        assert_eq!(kept["card"]["issuer"], autra.did.as_str());
        assert_eq!(kept["document"]["family_name"], "Smith");

        // None of it is in the certificate or anywhere public
        let der: Vec<u8> = x509::pem_chain(&cert.chain_pem).unwrap().concat();
        let public = ca.get("/api/certificates").await.to_string();
        let shown = serde_json::to_string(planned).unwrap();
        assert!(!public.contains("Sterling"));
        for private in ["Smith", "00123456", "SPECIMEN", "Passport"] {
            assert!(!public.contains(private) && !shown.contains(private));
            assert!(!der.windows(private.len()).any(|w| w == private.as_bytes()));
        }
    }

    /// The limit on a name in a certificate isn't for one that stays out.
    #[tokio::test]
    async fn a_member_can_have_a_long_legal_name() {
        let autra = Autra::start().await;
        let ca = ca_of(&autra).await;
        let (given, family) = ("G".repeat(100), "F".repeat(100));
        let card = autra.card(|c| {
            c["credentialSubject"]["given_name"] = json!(given);
            c["credentialSubject"]["family_name"] = json!(family);
        });
        // Still only with an ID that has it
        let page = Page::with_card(&ca, &card).await;
        page.refused("document", json!({ "specimen": "passport" }))
            .await;
        let page = Page::member(&ca, &card).await;
        let (cert, _) = enroll(&page, true).await;
        let subject = leaf(&cert.unwrap()).subject;
        assert_eq!(subject[0].1, "Jane Sterling");
        assert!(subject.iter().all(|(_, v)| *v != given && *v != family));

        // A name that goes in the certificate still has to fit
        let page = Page::start_for(&ca, "autra-member").await;
        let url = page.card_invitation().await;
        let long = autra.card(|c| c["credentialSubject"]["professional_name"] = json!(given));
        let told = wallet::present_card(&url, &long).await.unwrap_err();
        assert!(told.to_string().contains("too long"), "{told}");
    }

    #[tokio::test]
    async fn without_a_good_card_there_is_no_certificate() {
        let autra = Autra::start().await;
        let ca = ca_of(&autra).await;
        let page = Page::start_for(&ca, "autra-member").await;
        assert_eq!(page.view().await["step"], "card");
        for (action, body) in [
            ("document", json!({ "specimen": "passport" })),
            ("document", json!({ "specimen": "member" })),
            ("name", name("stella", true)),
            ("presence", presence(true)),
            ("invitation", json!({})),
        ] {
            page.refused(action, body).await;
        }

        let other = Autra::start().await;
        let mut changed = autra.card(|_| {});
        changed["credentialSubject"]["professional_name"] = json!("Somebody Famous");
        let lapsed = |c: &mut Value| c["credentialSubject"]["good_standing"] = json!(false);
        let expired = |c: &mut Value| c["expirationDate"] = json!("2026-01-01T00:00:00Z");
        for (card, why) in [
            (other.card(|_| {}), "AUTRA"),
            (other.card(|c| c["issuer"] = json!(autra.did)), "accepted"),
            (changed, "signature"),
            (autra.card(lapsed), "good standing"),
            (autra.card(expired), "expired"),
        ] {
            let url = page.card_invitation().await;
            let told = wallet::present_card(&url, &card).await.unwrap_err();
            assert!(told.to_string().contains(why), "{why}: {told}");
            // The page says it too, and takes another card
            let mut view = page.view().await;
            while !view["person"]["card_request"].is_null() {
                view = page.view().await;
            }
            assert_eq!(view["error"], told.to_string());
            assert_eq!(view["step"], "card");
            assert!(view["person"]["card"].is_null());
        }

        // An invitation is for one wallet, and a new one ends the last
        let last = page.card_invitation().await;
        let url = page.card_invitation().await;
        assert!(wallet::present_card(&last, &autra.card(|_| {}))
            .await
            .is_err());
        wallet::present_card(&url, &autra.card(|_| {}))
            .await
            .unwrap();
        assert!(wallet::present_card(&url, &autra.card(|_| {}))
            .await
            .is_err());
        page.refused("card", json!({})).await;
        assert_eq!(page.view().await["step"], "document");
        assert_eq!(issued(&ca).await, 0);
    }

    #[tokio::test]
    async fn the_id_has_to_be_the_members() {
        let autra = Autra::start().await;
        let ca = ca_of(&autra).await;
        let page = Page::with_card(&ca, &autra.card(|_| {})).await;
        let why = page
            .refused("document", json!({ "specimen": "passport" }))
            .await;
        assert!(why.contains("legal name"), "{why}");
        page.refused("presence", presence(true)).await;
        page.ok("document", json!({ "specimen": "member" })).await;
        page.refused("name", name("stella", true)).await;

        // Not the person in front of the camera: the card is forgotten too
        page.ok("presence", presence(false)).await;
        let view = page.view().await;
        assert_eq!(view["step"], "failed");
        assert!(view["person"]["card"].is_null());
        page.refused("card", json!({})).await;
        let state = std::fs::read_to_string(ca.dir.path().join("state.json")).unwrap();
        assert!(!state.contains("Sterling") && !state.contains("Smith"));

        // Nor do these checks count for another offer
        let page = Page::member(&ca, &autra.card(|_| {})).await;
        let mut hand = Hand::new(&page.invitation().await).await;
        let request = hand.request(&offer_at(&ca, "professional-name").await);
        assert_eq!(code_of(&hand.ask(request).await), problem::OFFER_CHANGED);
        // The other pages take no card
        let page = Page::start_for(&ca, "professional-name").await;
        page.refused("card", json!({})).await;
        assert_eq!(issued(&ca).await, 0);
    }

    #[tokio::test]
    async fn a_card_can_be_shown_again_after_a_restart() {
        let autra = Autra::start().await;
        let ca = ca_of(&autra).await;
        let page = Page::start_for(&ca, "autra-member").await;
        let url = page.card_invitation().await;
        assert_eq!(page.view().await["person"]["card_request"], "waiting");
        let Page {
            ca: held,
            id,
            cookie,
            offer,
        } = page;
        drop(held);
        let mut inner = Arc::into_inner(ca).unwrap();
        inner.restart(|_| {}).await;
        let ca = Arc::new(inner);
        let page = Page {
            ca,
            id,
            cookie,
            offer,
        };
        let view = page.view().await;
        assert!(view["error"].as_str().unwrap().contains("restarted"));
        assert!(view["person"]["card_request"].is_null());
        assert!(wallet::present_card(&url, &autra.card(|_| {}))
            .await
            .is_err());
        let url = page.card_invitation().await;
        wallet::present_card(&url, &autra.card(|_| {}))
            .await
            .unwrap();
        assert_eq!(page.view().await["step"], "document");
    }

    /// Keeps the first request for a card that an agent gets.
    struct Asked(tokio::sync::mpsc::UnboundedSender<Value>);

    #[async_trait::async_trait]
    impl owt_agent::Protocol for Asked {
        fn protocols(&self) -> &[&str] {
            &["https://didcomm.org/present-proof/2.0"]
        }

        async fn handle(
            &self,
            _: &owt_agent::Agent,
            inbound: &owt_agent::Inbound,
        ) -> owt_agent::Result<owt_agent::Outcome> {
            let _ = self.0.send(json!(inbound.message.type_));
            Ok(owt_agent::Outcome::Done)
        }
    }

    /// A wallet that has an endpoint of its own, and doesn't know that this
    /// CA only answers on a WebSocket.
    #[tokio::test]
    async fn an_ordinary_wallet_is_asked_for_the_card() {
        let autra = Autra::start().await;
        let ca = ca_of(&autra).await;
        let page = Page::start_for(&ca, "autra-member").await;
        let url = page.card_invitation().await;
        let wallet = owt_agent::Agent::new(owt_agent::AgentConfig {
            endpoint: Some("http://127.0.0.1:9".into()),
            ..Default::default()
        })
        .unwrap();
        let (tx, mut asked) = tokio::sync::mpsc::unbounded_channel();
        wallet.register(Arc::new(Asked(tx)));
        wallet.accept_invitation(&url).await.unwrap();
        let asked = tokio::time::timeout(std::time::Duration::from_secs(10), asked.recv());
        assert_eq!(
            asked.await.unwrap().unwrap(),
            "https://didcomm.org/present-proof/2.0/request-presentation"
        );
        assert_eq!(page.view().await["person"]["card_request"], "asked");
    }
}
