# ca-example-cawg

An example CAWG certificate authority that issues certificates to wallets over **DIDComm v2**. It
implements [CAWG Certificate Enrollment 1.0](docs/cawg-cert-enroll-1.0.md): a wallet sends a CSR
for a key that never leaves it, proves it holds the key and who it is, and gets back an X.509
certificate it can use to sign CAWG identity assertions (`cawg.x509.cose`) in C2PA manifests, for
example with [did-com-o-tron](https://github.com/Cognitive-Proof/did-com-o-tron).

The website is **NotSSL Example**. Its design is copied from NotSSL, the certificate site in
[consent-a-tron](https://github.com/Cognitive-Proof/consent-a-tron) (`crates/cert-site`).

**For testing only.** It issues under its own example root (or a test root you give it), and
validators trust it only if you tell them to. It sends email through [Resend](https://resend.com)
when given a key; without one, codes are kept at `/outbox`.

## What it does

| | |
|---|---|
| **Web enrollment** (`/enroll`) | Verify your email with a code, connect your wallet with the single-use invitation the page shows, confirm on the page that the key fingerprint matches your wallet, and the certificate arrives in the wallet. Proofing method `enrollment`. |
| **From your wallet** (`/wallet`) | A public invitation. A person's wallet gets an emailed code to type in (`email-code`), a service's agent gets certified for the key its `did:web` lists (`did-web`), and any wallet can renew or revoke. |
| **A DID** (`/did`) | A person's certificate that names their DID instead of an email. The CA checks that the DID lists the key. |
| **Verified person** (`/person`) | Off by default, and simulated: a certificate with a name instead of an email. See [below](#a-verified-person-simulated). `/person/professional-name` gives one with a [stage name or pen name](#a-professional-name-simulated), and `/person/autra` one with a professional name and [AUTRA](#an-autra-member-simulated). |
| **Certificates** | Leaves for Ed25519 keys, or P-256 keys for an `agent`. `participant`: rfc822Name = the email, EKU `emailProtection` + `documentSigning`. `agent`: URI = the service's origin, EKU `documentSigning`. The subject names only that email or host. An intermediate issues them, so a chain is leaf, intermediate, root. Each leaf carries a CRL distribution point and a certificate policy naming its proofing method. |
| **Revocation** | A `revoke` signed by the certificate's key, or from the enrollment page if the key is lost. A verified person's page ends with the browser session, so it shows a code that revokes the certificate later, at `/revoke`; the CA keeps only its hash. The CRL is at `/crl`. The intermediate has its own from the root, at `/root.crl`. |
| **Subscriber agreement** | A person accepts it on the page before they get an email or DID certificate, and the CA records its version, digest and time. The text is at `/agreement.txt`. The simulated offers have their own, which the wallet's signed approval accepts. |
| **Transparency** | `/certificates` lists every certificate by serial number, with its type, dates and status. It doesn't say whose it is: no name, email, DID or key. Only the enrollment's own page has the certificate. |
| **CA identity** | `did:web` at `/.well-known/did.json`, with DIDComm endpoints and a `CawgCertificateAuthority` service naming the root's fingerprint. The root is at `/ca.pem`. |

Certificate policies (UUID-based `2.25` OIDs, so they need no registration):

| Proofing | OID |
|---|---|
| Web enrollment | `2.25.120448505483828851554523113490993960831` |
| Email code | `2.25.9061689272360440753207303963379542560` |
| A person's DID | `2.25.145964719859212272442591061616656573491` |
| did:web (agents) | `2.25.111539598291638641373769653813166272438` |
| Verified person, simulated checks | `2.25.237087004300041070492703855713898406060` |
| Professional name, simulated checks | `2.25.324397068504050875702893147184201921135` |
| AUTRA member, simulated checks | `2.25.331629477293032862063816396355938335693` |

A person's certificate also has the policy of its **test level of assurance**. CAWG hasn't assigned identifiers for its levels, so these are this CA's own
and mean nothing elsewhere. A service's certificate has none.

| Level | The certificate names | The CA checked | OID |
|---|---|---|---|
| LOA1 | One of an email or a DID | Control of it, and not who the person is | `2.25.85277637488476816084708512485454571906` |
| LOA2 | A person's full, given and family name, or their [professional name](#a-professional-name-simulated), also with [AUTRA](#an-autra-member-simulated) | A photo ID and the person's presence, and for a professional name also that it's theirs, all simulated. For an AUTRA member, the name is from a card whose signature is really checked | `2.25.122524257058307336574232866780391933376` |

A renewal keeps the policy of the certificate it renews, and renewal without new proofing stops
two years after the identity was last proofed.

## Run it

The DIDComm side is built on the `owt-agent` crate, which Cargo fetches from
[Open Wallet Tauri](https://github.com/Cognitive-Proof/didcomm-tauri-wallet).

```bash
cd web && npm install && npm run build && cd ..
cargo run
```

Then open http://localhost:4011. The first start creates an example root and an intermediate in `data/pki/`, the CA's
DID keys and `data/state.json`.

| Env | Default | |
|---|---|---|
| `PORT` | `4011` | |
| `PUBLIC_ORIGIN` | `http://localhost:$PORT` | The origin wallets reach the CA at. Sets the `did:web`, DIDComm endpoints, invitation links and the CRL URL. |
| `DATA_DIR` | `./data` | State, open invitations with their keys, the generated root, the intermediate with its key, the CA's DID keys. |
| `CA_CERT`, `CA_KEY` | | PEM files of an existing root to issue under, e.g. did-com-o-tron's `pki/cawg-root.pem` and `pki/cawg-root.key`, so its sign-off flow accepts the certificates. The root needs `cRLSign` and must allow an intermediate. It signs only the intermediate, made in `DATA_DIR/pki`, and `/root.crl`. |
| `WEB_DIST` | `./web/dist` | The built front end. |
| `RESEND_API_KEY` | | Send email through Resend. Without it no email is sent and every message is shown at `/outbox`. With it, `/outbox` is off, so nobody can read another person's code. |
| `SIMULATED_PERSON` | | `1` turns on the [verified person](#a-verified-person-simulated) and [professional name](#a-professional-name-simulated) offers, and the one for [AUTRA members](#an-autra-member-simulated). For testing only. |
| `AUTRA_DID` | `did:web:autra.utopia-world.dev` | Whose membership cards count for the offer to AUTRA members. For an AUTRA on this machine, `did:web:localhost%3A4100`. |
| `EMAIL_FROM` | `NotSSL Example <onboarding@resend.dev>` | The sender for Resend. Its domain must be verified in your Resend account. |

For live front-end editing, run `npm run dev` in `web/` (port 4014; the API and DIDComm are
proxied to 4011).

`GET /health` answers `ok`.

### With Docker

```bash
docker build -t ca-example-cawg .
```

```bash
docker run -p 8080:8080 -v ca-data:/data -e PUBLIC_ORIGIN=http://localhost:8080 ca-example-cawg
```

The image listens on 8080 and keeps its state in `/data`; mount a volume there. For `CA_CERT` and
`CA_KEY`, mount the PEM files and point the variables at them. The image also has `enroll-wallet`.

### Restarts

The CA can stop at any time, so it can run where idle instances are shut down (Cloud Run with no minimum
instances). Invitations that no wallet has taken are kept in `DATA_DIR/invitations` and work again after a start.
An exchange with a wallet runs on the wallet's WebSocket and ends with it: the wallet starts again with a new
invitation. On SIGTERM the CA waits up to 8 seconds for exchanges to finish. Run one instance at a time, since
`state.json` has one writer.

## Try it with the test wallet

`enroll-wallet` is a command-line DIDComm wallet that does the applicant's side. Give it
the link of the invitation that a page shows, for example:

```bash
cargo run --bin enroll-wallet -- enroll --invitation '<url>' --email you@example.com --root <root fingerprint>
```

It creates `wallet/key.pem` (Ed25519) on first use. A key is certified only once, so give another
`--key` for each new certificate. The command prints the key fingerprint to check on the
page, and writes `wallet/<serial>.chain.pem`. Without `--root` it accepts any root the chain builds
to. Other commands:

```bash
cargo run --bin enroll-wallet -- renew  --invitation '<url>' --email you@example.com --serial <serial> --old-key wallet/key.pem --key wallet/key2.pem
cargo run --bin enroll-wallet -- revoke --invitation '<url>' --serial <serial> --key wallet/key2.pem
cargo run --bin enroll-wallet -- did-doc --key agent.pem --origin https://service.example   # a did.json for an agent
cargo run --bin enroll-wallet -- enroll --invitation '<url>' --agent did:web:service.example --key agent.pem
```

A person can have a DID in the certificate instead of an email. `--did key` uses the key itself, as a `did:key`. A `did:web` must list the key under
`assertionMethod`, and at most 64 characters fit. This is the protocol's `did` method. A `did:key` certificate can't be renewed, since a new key is
another DID: enroll again. To accept these certificates, Sign-off needs did-com-o-tron's support for people known by a DID.

```bash
cargo run --bin enroll-wallet -- enroll --invitation '<url>' --did key
```

An agent can have a **P-256** key instead: add `--key-type p256` when the tool creates the key (an existing PKCS#8 PEM is
recognized by itself). `did-doc` then lists it as a `Multikey`:

```bash
cargo run --bin enroll-wallet -- did-doc --key agent.pem --key-type p256 --origin https://service.example
cargo run --bin enroll-wallet -- enroll --invitation '<url>' --agent did:web:service.example --key agent.pem
```

The service's `did.json` must list the key under `assertionMethod`, as a `Multikey` (`publicKeyMultibase`, `zDn…`) or a
`JsonWebKey` (`publicKeyJwk`). The proof is then `ES256`. To make the key with macOS's `openssl`, add
`-pkeyopt ec_param_enc:named_curve`; other forms of EC key aren't read.

Each invitation works for one wallet: get a new one for each command.

A new certificate for a person needs an invitation from after they accepted the subscriber agreement, on `/enroll`, `/did` or `/wallet`. Through the API, send the
`agreement.sha256` of `GET /api/ca` as `agreement` in `POST /api/invitations` or `POST /api/enrollments`. A service, a revocation, or a renewal under the
same agreement doesn't need it.

## A verified person (simulated)

With `SIMULATED_PERSON=1`, `/person` issues a certificate with a person's name, on a government photo ID and a check that
they are the person on it. **Both checks are simulated.** The page has three made-up IDs to choose from, one of them expired, and
takes no real name, image or number. The certificate has a policy OID of its own, and that of the test LOA2.

1. The person picks a specimen ID, confirms what was read from it, and is "compared" with its photo, by a person or, with separate
   consent, automatically. You choose the outcome.
2. The page shows a single-use invitation. The wallet asks for the offer by its digest, and the person confirms the key's fingerprint on the page.
3. The CA sends a signed `preview` of the exact certificate, with the subscriber agreement. The wallet checks it against the
   offer. Only the wallet's signed `approval` leads to a certificate, and exactly to that one.

The subject is only the full, given and family name, and the one alternative name repeats it. There is no email or DID. It ends with the ID, or after a year. The checks count
for one request in one browser session: a decline, a failure or a restart deletes them.

The offer is an [enrollment manifest](https://github.com/Cognitive-Proof/did-com-o-tron/pull/11) at `/offers/verified-person`, and the messages follow
the same draft. It is newer than the copy of the protocol in `docs/`.

```bash
SIMULATED_PERSON=1 cargo run
```

```bash
cargo run --bin enroll-wallet -- enroll --invitation '<url>' --offer http://localhost:4011/offers/verified-person --root <root fingerprint>
```

Limits: these certificates aren't renewed. In a Sign-off the person is identified by the key's `did:key`, and the name is only shown. Like all others, they are listed at
`/certificates`, without the name. A real CA would replace `check_document`, `check_name` and `check_presence` in `src/person.rs`.

## A professional name (simulated)

`SIMULATED_PERSON=1` also turns on `/person/professional-name`, for people who publish under a stage name or pen name. The certificate shows that name **instead of** the legal name:

| | Name on the ID | Professional name |
|---|---|---|
| Offer | `/offers/verified-person` | `/offers/professional-name` |
| Subject | `CN`, `givenName`, `surname` | `CN` and `pseudonym` (`2.5.4.65`), both the professional name |
| Legal name | Public | Only in the CA's records |

The checks are those above, with one more between the ID and the presence check. It is **simulated** too, with four made-up names:

1. The public has to know somebody by the name, from evidence that the applicant doesn't control. The page refuses a name only the applicant uses, one with an unverified title, and
   the name of a group.
2. The name has to be this person's: an organization that knows both names confirms it, or they control a website or account that the evidence names. You choose
   the outcome. If it isn't theirs, the enrollment ends and the checks are deleted.

Use a separate key for each name, which this CA requires anyway. The person isn't anonymous: the CA knows who they are, and an end date that comes from the ID shows when it expires.

## An AUTRA member (simulated)

`SIMULATED_PERSON=1` also turns on `/person/autra`, for members of [AUTRA](https://autra.utopia-world.dev), Utopia World's made-up performers' union. The certificate
shows the professional name and AUTRA, for example "Jane Sterling, AUTRA". The offer is `/offers/autra-member`.

1. **Card, really checked.** The page shows an invitation, and the CA asks the wallet for the AUTRA membership card (Present Proof 2.0, Presentation Exchange, JSON-LD). It checks
   AUTRA's signature against its `did:web`, the dates, and that the member is active and in good standing. The professional name comes from the card, so nobody types one.
2. **ID and presence, simulated**, as above. The ID has to show the legal name on the card.

| In the certificate | |
|---|---|
| `CN` and `pseudonym` | The professional name |
| `O` and `organizationIdentifier` | `AUTRA` and `NTRXU-TEST-AUTRA`, a made-up number |
| End | With the card, the ID or after 365 days, whichever is first |

What is pretended, besides the ID:

- **Membership counts as AUTRA's permission** for the certificate. The certificate policy would need a permission of its own.
- **AUTRA approves everybody**, under any name they enter. So a certificate can carry the name of somebody who has nothing to do with it. That's why it's a test only.
- **The CA doesn't learn when a membership ends.** The member has to revoke the certificate.

The CA sees the whole card, and keeps the names, the member number and the end date, but not the photo. The card isn't bound to a key, so whoever has a copy could show it.

The CA never connects to an address that a wallet gives. So the invitation for the card only has its WebSocket, which the wallet has to open and keep open until the card is accepted.
A restart ends the request, and the page offers a new one.

With the test wallet and a card in a file:

```bash
cargo run --bin enroll-wallet -- present --invitation '<url>' --card card.json
```

## Layout

| Path | |
|---|---|
| `src/didcomm/` | The DIDComm v2 agent, on Open Wallet Tauri's `owt-agent` (envelopes, DIDs, Out-of-Band 2.0, transports): an invitation per enrollment, the CA's `did:web` document, and `did:key` message proofs in attachments. |
| `src/enroll.rs` | The CA's side: one task per invitation runs `request` → `challenge` → `response` → (`status`) → `issue` → `ack`, or `revoke`. Also the web enrollment. |
| `src/offer.rs` | Reading an offer, and checking a preview and a certificate against it. The CA and the wallet both use it. |
| `src/person.rs` | The offers for a verified person and a professional name, the specimens and the simulated checks. |
| `src/autra.rs` | Asking a wallet for the AUTRA membership card, and checking it. `src/autra-membership-v1.jsonld` is a copy of the card's JSON-LD context. |
| `src/wallet.rs` | The applicant's side, used by `enroll-wallet` and the tests: CSR, proofs, chain checks. |
| `src/ca.rs`, `src/x509.rs` | Root, leaf issuance, certificate policies and the CRL (rcgen); CSR, leaf and chain checks (x509-parser). |
| `src/http.rs` | JSON API, DIDComm HTTP and WebSocket endpoints, public CA files, the front end. |
| `web/` | The React front end. The home page and `styles.css` are NotSSL's; the flow pages use NotSSL's enrollment-page styles (`flow.css`). |
| `docs/cawg-cert-enroll-1.0.md` | The protocol. |
| `tests/enroll.rs` | End to end, server and wallet over DIDComm. |

## Tests

```bash
cargo test
```

The end-to-end tests cover:
- web enrollment, with the fingerprint confirmed on the page and the invitation single-use;
- an invitation used with another email;
- the subscriber agreement: nothing is issued or mailed to a person without it, and what the CA records;
- the public list, which doesn't say whose a certificate is;
- email codes, with a retry;
- refusing a key that was certified before, for anyone, also in a renewal or after revocation;
- renewal, with and without a valid prior proof, once per certificate, with the old one left valid;
- revocation by the right and the wrong key, and the CRL;
- a wallet refusing an unexpected root, after which the CA revokes the certificate;
- `did:web` agents, with a listed and an unlisted key: Ed25519, and P-256 as a Multikey and as a JWK, with renewal and revocation;
- refusing a P-256 key for a person;
- `did:web` documents: none from a private or loopback address, unless the CA itself runs on localhost, and none over 256 KB;
- a person's DID, as `did:key` and `did:web`, one that doesn't list the key or can't be read, and its renewal;
- a professional name: the names and proofs that are refused, and the legal name staying out of everything public;
- an AUTRA member: the name and AUTRA from the card, cards that are refused, an ID that isn't the member's, a restart, and a wallet that would only ping over HTTP;
- a verified person: the exact certificate that was approved, the code that revokes it, its end with the ID, failed and missing checks, another browser, a wrong or missing approval,
  a request for another offer, a restart, and the offer being off by default;
- the DID document and Discover Features;
- retries: a lost answer is sent again, also after a restart, and nothing is issued, revoked, mailed or counted twice;
- the limits on codes, the times and shape of messages, and a wallet that declines;
- the protocol's own test vectors (`tests/vectors`);
- restarts: open invitations still work, used and expired ones don't, and an interrupted enrollment starts over.

## Not implemented

- The `presentation` proofing method (a verifiable credential in a nested Present Proof exchange). The AUTRA card is asked for before the enrollment, on a connection of its own.
- An offline root. This CA keeps the root key at hand to sign `/root.crl`.
- P-256 keys for people (`participant`). Only agents can have them.
- OCSP. Revocation is CRL only.
- Telling a wallet that the CA revoked its certificate. Wallets check the CRL.
- Identity checks beyond an email (NotSSL's LOA2 flow adds payment and
  ID checks).

## License

Apache-2.0 OR MIT.
