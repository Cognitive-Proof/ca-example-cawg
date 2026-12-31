//! `enroll-wallet`: a command-line wallet for trying the CA. It does the
//! applicant's side of CAWG Certificate Enrollment 1.0 over DIDComm v2.
//!
//! ```text
//! enroll-wallet enroll --invitation <url> --email <email> [--key wallet/key.pem] [--out wallet] [--root <fingerprint>] [--ca <did:web>]
//! enroll-wallet enroll --invitation <url> --agent <did:web> [--key …] [--key-type p256]
//! enroll-wallet enroll --invitation <url> --did <did:web>|key [--key …]   (your DID instead of an email)
//! enroll-wallet enroll --invitation <url> --offer <url> [--key …]   (a certificate with your name)
//! enroll-wallet renew  --invitation <url> --email <email> --serial <serial> --old-key <pem> [--key <new pem>]
//! enroll-wallet revoke --invitation <url> --serial <serial> --key <pem> [--reason keyCompromise]
//! enroll-wallet present --invitation <url> --card <file>   (your AUTRA membership card, as JSON)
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
    didcomm::{client::WalletClient, signing::PublicKey, web},
    offer::{Offer, Planned},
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

    async fn approve_certificate(&mut self, planned: &Planned, agreement: &str) -> Result<bool> {
        println!();
        println!("  This is the exact certificate. ALL of it is public in every file you sign:");
        for attribute in &planned.subject {
            println!("    {:<12} {}", attribute.kind, attribute.value);
        }
        println!("    {:<12} {}", "type", planned.kind);
        println!("    {:<12} {}", "policy", planned.policies.join(", "));
        println!("    {:<12} {}", "usage", planned.eku.join(", "));
        println!(
            "    {:<12} {} to {}",
            "valid", planned.not_before, planned.not_after
        );
        println!();
        for line in agreement.lines() {
            println!("  | {line}");
        }
        println!();
        confirm("Is all of this right, and do you accept the agreement?").await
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
            let offer = match get("offer") {
                Some(url) => Some(Offer::fetch(&url).await?),
                None => None,
            };
            if let Some(offer) = &offer {
                show_offer(offer);
            }
            // "key": the DID that is the key itself
            let did = get("did").map(|did| match did.as_str() {
                "key" => key.public().did_key(),
                _ => did,
            });
            if let Some(did) = &did {
                println!("This DID will be public in everything you sign with the certificate:");
                println!("  {did}");
                println!("It links those files to each other, and to its other uses.");
                if !confirm("Do you want it in your certificate?").await? {
                    bail!("nothing was sent");
                }
            }
            let named = (get("email"), get("agent"), &offer, did);
            let (profile, identifier, proofing) = match named {
                (None, None, None, Some(did)) => (Profile::Participant, did, vec![Method::Did]),
                (None, None, Some(_), None) => (
                    Profile::Participant,
                    key.public().did_key(),
                    vec![Method::Enrollment],
                ),
                (Some(email), None, None, None) => (
                    Profile::Participant,
                    format!("mailto:{}", email.to_lowercase()),
                    vec![Method::Enrollment, Method::EmailCode],
                ),
                (None, Some(did), None, None) => (Profile::Agent, did, vec![Method::DidWeb]),
                _ => bail!("give one of --email, --did or --offer (a person), or --agent (a service's did:web)"),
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
                offer: offer.as_ref(),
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
        "present" => {
            let card = std::fs::read(need("card")?)?;
            let invitation = need("invitation")?;
            let to = goal_of(&invitation)?;
            println!("{to}");
            println!(
                "  The CA will see everything on the card: both your names and the photo too."
            );
            if !confirm("Do you want to show it?").await? {
                bail!("nothing was sent");
            }
            wallet::present_card(&invitation, &serde_json::from_slice(&card)?).await?;
            println!("✓ The card was accepted. Go on with the page.");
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

/// What an invitation says that it is for.
fn goal_of(invitation: &str) -> Result<String> {
    let invitation = WalletClient::new().accept(invitation)?.invitation;
    Ok(invitation.goal.unwrap_or_else(|| "Show a card".into()))
}

fn show_offer(offer: &Offer) {
    let m = &offer.manifest;
    let ca = web::shown_host(&m.ca);
    println!("Offer: {} by {ca}, version {}", m.title, m.version);
    if m.test {
        println!("  TEST: this isn't a real certificate authority's certificate.");
    }
    if offer.is_sponsor() {
        println!(
            "  Public:   the name the public knows you by, and the organization you belong to"
        );
        println!("  Private:  your legal name, your ID, your membership card, and how you were");
        println!("            checked. You aren't anonymous: the CA knows who you are.");
    } else if offer.is_professional() {
        println!("  Public:   the name the public knows you by, such as a stage name");
        println!("  Private:  your legal name, the rest of your ID, and how you were checked");
        println!("            You aren't anonymous: the CA knows who you are. The end date can");
        println!("            show when your ID expires.");
    } else {
        println!("  Public:   your given and family name, as your ID has them");
        println!("  Private:  the ID's issuer, number and dates, and how you were checked");
    }
    println!("  Records:  {}", m.records.summary);
    println!(
        "  Lasts:    {} days, or until {} expires",
        m.certificate.max_days,
        if offer.is_sponsor() {
            "your ID or membership card"
        } else {
            "your ID"
        }
    );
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
  enroll-wallet enroll --invitation <url> --did <did:web>|key [--key …]
  enroll-wallet enroll --invitation <url> --offer <url> [--key …]
  enroll-wallet renew  --invitation <url> --email <email> --serial <serial> --old-key <pem> [--key <new pem>]
  enroll-wallet revoke --invitation <url> --serial <serial> --key <pem> [--reason keyCompromise]
  enroll-wallet present --invitation <url> --card <file>
  enroll-wallet did-doc --key <pem> --origin <https://service> [--key-type p256]"
    );
    std::process::exit(2)
}
