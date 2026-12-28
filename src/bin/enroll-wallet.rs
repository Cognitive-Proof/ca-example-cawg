//! `enroll-wallet`: a command-line wallet for trying the CA. It does the
//! applicant's side of CAWG Certificate Enrollment 1.0 over DIDComm v2.
//!
//! ```text
//! enroll-wallet enroll --invitation <url> --email <email> [--key wallet/key.pem] [--out wallet] [--root <fingerprint>] [--ca <did:web>]
//! enroll-wallet enroll --invitation <url> --agent <did:web> [--key …] [--key-type p256]
//! enroll-wallet renew  --invitation <url> --email <email> --serial <serial> --old-key <pem> [--key <new pem>]
//! enroll-wallet revoke --invitation <url> --serial <serial> --key <pem> [--reason keyCompromise]
//! enroll-wallet did-doc --key <pem> --origin <https://service> [--key-type p256]   (prints a did.json listing the key)
//! ```
//!
//! Get an invitation from the CA's website: the one an enrollment shows
//! (proofing method `enrollment`), or "Enroll from your wallet" (email
//! code, did:web agents, renewal, revocation).

use std::{collections::HashMap, io::Write as _, path::PathBuf};

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use ca_example_cawg::{
    didcomm::{signing::PublicKey, web},
    protocol::{Method, Profile},
    wallet::{self, CodeRequest, EnrollRequest, KeyType, Prompt},
};
use serde_json::json;

struct Terminal;

async fn ask(question: &str) -> Result<String> {
    print!("{question}");
    std::io::stdout().flush()?;
    let line = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map(|_| line)
    })
    .await??;
    Ok(line.trim().to_string())
}

async fn confirm(question: &str) -> Result<bool> {
    let answer = ask(&format!("{question} [y/N] ")).await?.to_lowercase();
    Ok(answer == "y" || answer == "yes")
}

#[async_trait]
impl Prompt for Terminal {
    async fn approve_ca(&mut self, domain: &str) -> Result<bool> {
        println!("  The certificate authority is {domain}.");
        confirm("Do you want a certificate from it?").await
    }

    async fn code(&mut self, request: &CodeRequest, retry: Option<&str>) -> Result<String> {
        if let Some(why) = retry {
            println!("  ✗ {why}");
        } else {
            println!();
            println!("  A code was sent to {}.", request.sent_to);
            println!("  Certificate authority:  {}", request.ca);
            println!("  Key fingerprint:        {}", request.fingerprint);
            println!();
            if !confirm("Does the email show exactly these two?").await? {
                bail!("the code is for another key or authority: don't give it to anyone");
            }
        }
        ask("Enter the code: ").await
    }

    fn fingerprint(&mut self, fingerprint: &str) {
        println!();
        println!("  Key fingerprint:  {fingerprint}");
        println!(
            "  Check that the enrollment page shows the same fingerprint, then confirm it there."
        );
        println!();
    }

    fn note(&mut self, text: &str) {
        println!("  · {text}");
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().cloned() else {
        usage();
    };
    let flags = parse_flags(&args[1..])?;
    let get = |k: &str| flags.get(k).cloned();
    let need = |k: &str| {
        flags
            .get(k)
            .cloned()
            .ok_or_else(|| anyhow!("--{k} is required"))
    };
    let key_type = get("key-type").map(|t| t.parse::<KeyType>()).transpose()?;
    let out = PathBuf::from(get("out").unwrap_or_else(|| "wallet".into()));

    match command.as_str() {
        "enroll" | "renew" => {
            let invitation = need("invitation")?;
            let key_path = get("key")
                .map(PathBuf::from)
                .unwrap_or_else(|| out.join("key.pem"));
            let key = wallet::load_or_create_key(&key_path, key_type)?;
            let (profile, identifier, proofing) = match (get("email"), get("agent")) {
                (Some(email), None) => (
                    Profile::Participant,
                    format!("mailto:{}", email.to_lowercase()),
                    vec![Method::Enrollment, Method::EmailCode],
                ),
                (None, Some(did)) => (Profile::Agent, did, vec![Method::DidWeb]),
                _ => bail!("give --email (a person) or --agent (a service's did:web)"),
            };
            let old = if command == "renew" {
                Some((
                    need("serial")?,
                    wallet::load_or_create_key(&PathBuf::from(need("old-key")?), None)?,
                ))
            } else {
                None
            };
            println!("Key {} ({})", key.public().did_key(), key_path.display());
            let request = EnrollRequest {
                invitation_url: &invitation,
                profile,
                identifier: &identifier,
                key: key.as_ref(),
                proofing,
                renews: old.as_ref().map(|(s, k)| (s.as_str(), k.as_ref())),
                accepted_roots: get("root").map(|r| vec![r]),
                trusted_cas: get("ca").into_iter().collect(),
            };
            let cert = wallet::enroll(request, &mut Terminal).await?;
            std::fs::create_dir_all(&out)?;
            let path = out.join(format!("{}.chain.pem", cert.serial));
            std::fs::write(&path, &cert.chain_pem)?;
            println!();
            println!(
                "✓ Certificate {} issued after {} proofing, valid until {}",
                cert.serial, cert.method, cert.not_after
            );
            println!("  chain: {}", path.display());
            println!(
                "  root:  {}{}",
                cert.root_fingerprint,
                if get("root").is_none() {
                    " (not pinned: pass --root to require it)"
                } else {
                    ""
                }
            );
        }
        "revoke" => {
            let key = wallet::load_or_create_key(&PathBuf::from(need("key")?), None)?;
            let serial = need("serial")?;
            wallet::revoke(
                &need("invitation")?,
                key.as_ref(),
                &serial,
                &get("reason").unwrap_or_else(|| "keyCompromise".into()),
            )
            .await?;
            println!("✓ Certificate {serial} revoked");
        }
        "did-doc" => {
            let key = wallet::load_or_create_key(&PathBuf::from(need("key")?), key_type)?;
            let origin = need("origin")?;
            let did = web::did_from_origin(&origin);
            let public = key.public();
            let (context, method) = match public {
                PublicKey::Ed25519(_) => (
                    "https://w3id.org/security/suites/ed25519-2020/v1",
                    "Ed25519VerificationKey2020",
                ),
                PublicKey::P256(_) => ("https://w3id.org/security/multikey/v1", "Multikey"),
            };
            let doc = json!({
                "@context": ["https://www.w3.org/ns/did/v1", context],
                "id": did,
                "verificationMethod": [{ "id": format!("{did}#agent"), "type": method, "controller": did, "publicKeyMultibase": public.multibase() }],
                "assertionMethod": [format!("{did}#agent")]
            });
            println!("{}", serde_json::to_string_pretty(&doc)?);
        }
        _ => usage(),
    }
    Ok(())
}

fn parse_flags(args: &[String]) -> Result<HashMap<String, String>> {
    let mut flags = HashMap::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let name = arg
            .strip_prefix("--")
            .ok_or_else(|| anyhow!("unexpected argument {arg}"))?;
        let value = it.next().ok_or_else(|| anyhow!("--{name} needs a value"))?;
        flags.insert(name.to_string(), value.clone());
    }
    Ok(flags)
}

fn usage() -> ! {
    eprintln!(
        "usage:
  enroll-wallet enroll --invitation <url> --email <email> [--key wallet/key.pem] [--out wallet] [--root <fingerprint>] [--ca <did:web>]
  enroll-wallet enroll --invitation <url> --agent <did:web> [--key …] [--key-type p256]
  enroll-wallet renew  --invitation <url> --email <email> --serial <serial> --old-key <pem> [--key <new pem>]
  enroll-wallet revoke --invitation <url> --serial <serial> --key <pem> [--reason keyCompromise]
  enroll-wallet did-doc --key <pem> --origin <https://service> [--key-type p256]"
    );
    std::process::exit(2)
}
