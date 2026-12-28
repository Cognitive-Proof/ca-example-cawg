# CAWG Certificate Enrollment Protocol 1.0 (DIDComm v2)

**Status:** draft. Example implementation:
[ca-example-cawg](https://github.com/Cognitive-Proof/ca-example-cawg) (CA and command-line wallet).
**PIURI:** `https://cawg.io/protocols/cawg-cert-enroll/1.0`
(provisional, like [CAWG Sign-off](cawg-signoff-1.0.md). If this matures, propose it to DIF / CAWG
for an official namespace.)

**Draft revision 3.** See [common conventions and migration](cawg-didcomm-common-1.0.md). Examples omit some required envelope fields and proofs.

## Purpose

To get an **X.509 certificate for a wallet's signing key** from a CA whose root validators accept
for CAWG identity assertions (`cawg.x509.cose`), over the same DIDComm v2 connection style the wallet
already uses for sign-off. The wallet's key never leaves the wallet: it sends a CSR, proves it holds
the key and who it is, and gets back a chain.

The certificate is the one the wallet later presents in a CAWG Sign-off `consent` or `grant`
(`x5c`), where its key must equal the wallet's `did:key`. This protocol sets up that binding.

Why a dedicated protocol: DIDComm v2 has no standard X.509 enrollment. Issue Credential 3.0 issues
verifiable credentials, not certificates from a PKCS#10 CSR. EST (RFC 7030) and ACME (RFC 8555, RFC
8823 for email) do this over HTTPS. This protocol is the same pattern (CSR, challenge, proof of
possession, issue) for wallets that speak DIDComm and want identity proofing that can use DIDComm
(presentations, a channel already bound to an enrollment).

Prior art: consent-a-tron's cert-site (`certs.cognitive-proof.com`, `/enroll`) does identity
proofing in the browser, then issues an Ed25519 leaf after the wallet signs
`certificate-request:<challenge>` with its key. This protocol replaces that last step, and
optionally the proofing, with DIDComm messages.

## Roles

| Role | Who |
|---|---|
| `applicant` | The wallet that holds the key and wants the certificate: a person's wallet, or an agent's |
| `ca` | A CA whose root is on the CAWG trust list the validators use (test: the CAWG test CA behind `certs.cognitive-proof.com`, proposed DID `did:web:certs.cognitive-proof.com`) |

The CA's `did:web` document SHOULD carry a service that names the roots it issues under, so a
wallet can check the CA before connecting:

```jsonc
{
  "id": "did:web:certs.cognitive-proof.com#cawg-ca",
  "type": "CawgCertificateAuthority",
  "serviceEndpoint": {
    "roots": ["b64url(SHA-256 of root DER)"],     // same encoding as Sign-off accepted_roots
    "profiles": ["participant", "agent"],
    "proofing": ["enrollment", "email-code", "did-web"],
    "protocol": "https://cawg.io/protocols/cawg-cert-enroll/1.0",
    "crl": "https://certs.cognitive-proof.com/crl",
    "policies": { "<policy OID>": "<proofing method>" }   // the OIDs below, and what each means
  }
}
```

## Profiles

The CA, not the CSR, decides the certificate's contents. The CSR's subject and extensions are
ignored except for its public key.

| Profile | For | Subject / SAN | EKU | Lifetime | Proofing |
|---|---|---|---|---|---|
| `participant` | A person signing as themself (Sign-off `direct`, `delegate`) or a person acting as a remote agent (flow 3) | `CN` = email, SAN `rfc822Name` = verified email | `emailProtection`, `documentSigning` (1.3.6.1.5.5.7.3.36) | ≤ 365 days | `enrollment`, `presentation`; `email-code` only at a lower assurance (below) |
| `agent` | A service's own agent key (Sign-off flow 2) | `CN` = service name, SAN `uniformResourceIdentifier` = the service's origin | `documentSigning` | ≤ 365 days | `did-web` |

Both carry `keyUsage = digitalSignature` (critical), `basicConstraints CA:FALSE`, and SKI/AKI, as
`scripts/make-pki.sh` and cert-site do today. Keys are Ed25519 (`alg: EdDSA`), or P-256 (`ES256`)
when the CA allows it.

A key for [CAWG Sign-off](cawg-signoff-1.0.md) MUST be Ed25519: Sign-off 1.0 has no other algorithm, so a wallet can't sign
there with a P-256 certificate.

Assurance: a CA that issues at more than one level MUST mark the level with a
`certificatePolicies` OID in the leaf, so a validator can tell an LOA2 enrollment from mailbox
control alone. The test CA has one level (LOA2, its web enrollment) and, if it accepts `email-code`,
MUST issue those under a different policy OID.

When a relying party requires a specific assurance level it MUST check the leaf policy
against its own issuer-specific allowlist. A missing or unknown policy cannot qualify.
The `issue` message is informational. The applicant MUST check that any advertised policy
matches the leaf. Apply [status decisions](cawg-didcomm-common-1.0.md#status-decisions)
when relying on an existing certificate.

## Proofing methods

How the CA learns the identity it will put in the certificate. The CA picks; the applicant can say
which it prefers.

| Method | The CA checks | Carried by |
|---|---|---|
| `enrollment` | The person already finished the CA's own identity proofing (cert-site's `/enroll`: mailbox link, payment with address check, ID check, enrollment code). The CA then shows a single-use invitation bound to that enrollment. | `pthid` = that invitation, plus key confirmation on the enrollment page |
| `email-code` | Mailbox control only: a [code](#email-challenge-limits) sent to the requested email. | `response.body.code` |
| `presentation` | A verifiable presentation of a credential the CA trusts (issuer and type it names), whose subject is the requested email. | A nested Present Proof 3.0 exchange (`pthid` = this thread) |
| `did-web` | (`agent`) The service's `did:web` document, fetched over HTTPS from the origin in the requested SAN, lists the CSR key as an `assertionMethod`. | The applicant's `did:web` in `request.body.identifier` |

## Message flow

```
applicant                                   ca
 │  (scans the CA's invitation; enrollment: the one on its finished enrollment page)
 │── request ──────────────────────────────▶│ CSR, profile, identifier
 │◀──────────────────────────── challenge ──│ signed: CA domain, nonce, proofing method
 │   email-code: the code arrives by email
 │   presentation: ◀── request-presentation / presentation ──▶ (nested thread)
 │── response ─────────────────────────────▶│ signed: proof of possession over the nonce
 │   enrollment: the person confirms the key fingerprint on the CA's page
 │◀──────────────────────────────── issue ──│ chain
 │── ack ──────────────────────────────────▶│
```

Transport: the CA's later messages (`status`, `issue`) can come long after the wallet's last
message, while the person confirms a fingerprint or finds an email. The wallet SHOULD keep a
WebSocket (or another return route it can receive on) open for the exchange.

Threading: `thid` = the `request` `id`. `pthid` on `request` = the OOB invitation `id`. A nested
Present Proof thread has `pthid` = this thread's `thid`. `revoke` starts its own thread and names
the certificate.

Before the `request`, the applicant MAY send a Discover Features 2.0 `queries` for this PIURI.

## Messages

All messages are **authcrypt**ed between the connection's pairwise peer DIDs (`did:peer:2`, or
`did:peer:4`). Messages marked *signed* also carry a **proof** attachment in
[shared proof format](cawg-didcomm-common-1.0.md#proof-attachments), with the statement `type`
`https://cawg.io/protocols/cawg-cert-enroll/1.0/proof`. The CA signs its `challenge` with
[`ca-proof`](cawg-didcomm-common-1.0.md#ca-proof) instead. For a response the main JWS `kid` identifies the CSR key using the common fragment rule
(`z6Mk…` for Ed25519, `zDn…` for P-256) and `alg` matches it. This is the proof of possession that
counts: the CSR's own signature is checked but can be replayed, the proof cannot, because it covers
the CA's nonce, the thread and the connection DIDs.

### `request`
`type: https://cawg.io/protocols/cawg-cert-enroll/1.0/request`

```jsonc
{
  "id": "3c9e…",
  "type": "https://cawg.io/protocols/cawg-cert-enroll/1.0/request",
  "pthid": "<oob invitation id>",
  "body": {
    "profile": "participant",               // "participant" | "agent"
    "identifier": "mailto:b@example.com",   // participant: the email; agent: the service's did:web
    "key": "did:key:z6Mk…",                 // MUST equal the CSR's public key
    "proofing": ["enrollment"],             // the methods the applicant can do, most preferred first
    "renews": "<serial of the certificate being renewed>"   // optional, see Renewal
  },
  "attachments": [
    { "id": "csr", "media_type": "application/pkcs10", "data": { "base64": "<DER CSR>" } }
  ]
}
```

The CA checks the CSR's signature and that its key is `body.key`, and refuses an unknown profile,
an unsupported key type, or a key it has already certified for another identity
(`…key-reused`).

### `challenge` (*signed*)
`type: …/challenge`, with `expires_time` (default +15 min; 10 min maximum for `email-code`). It limits
receipt of the `response`. Later steps run to the [operation deadline](cawg-didcomm-common-1.0.md#deadlines).

```jsonc
{
  "thid": "<request id>",
  "body": {
    "ca_did": "did:web:certs.cognitive-proof.com",   // the CA, verified by `ca-proof`
    "nonce": "b64url(32 random bytes)",     // fresh and single-use
    "method": "email-code",                  // the one the CA chose from request.body.proofing, or "renewal"
    "sent_to": "b@example.com",              // email-code
    "presentation": {                        // presentation: what the nested request will ask for
      "issuers": ["did:web:…"], "types": ["EmailCredential"]
    },
    "alg": ["EdDSA"]                         // proof algorithm for the requested key: ES256 for P-256
  },
  "attachments": [
    { "id": "ca-proof", … }                  // by a key of ca_did
  ]
}
```

For `enrollment`, the CA MUST already have found the finished enrollment from `pthid` and checked
that the enrollment's email is `request.body.identifier`; otherwise it answers with a problem
report (`…enrollment-not-found`), not a challenge.

#### CA authentication

The wallet MUST verify the [`ca-proof`](cawg-didcomm-common-1.0.md#ca-proof) before it does anything else with
the challenge. It then shows the verified CA domain and the
[fingerprint](#key-fingerprint) of its own key, and continues only if the CA is one it is configured to trust or the
person approves that domain.

For `email-code`, somebody posing as a CA could ask the real one for a certificate for the
person's address and their own key, and collect the code from the person. So the email MUST contain,
besides the code:

- the CA's domain, as in `ca_did`;
- the fingerprint of `request.body.key`;
- an instruction to enter the code only in a wallet that shows the same domain and fingerprint, and to
  ignore the email otherwise.

Beside the code field the wallet MUST show the domain and its own key's fingerprint, and MUST require the person to confirm
that both match the email before it sends the code. In a relayed enrollment the
fingerprint in the email is that of the attacker's key, so it differs.

For `presentation`, `ca_did` is the audience the wallet requires, see [presentation binding](#presentation-binding).

#### Key fingerprint

The first 16 bytes of SHA-256 over the key's DER SubjectPublicKeyInfo, as uppercase hex in groups of
four. The CA computes it from the CSR key, the wallet from the key it holds.

#### Email challenge limits

Anyone can name another person's address, so one connection MUST NOT be able to cancel or
use up the challenge of another. The limits below bound guessing without a lockout that
others can trigger.

| Counted per | Limit | At the limit |
|---|---|---|
| Challenge | 5 wrong codes | End that exchange only |
| Connection and mailbox | 60 seconds between deliveries, 3 deliveries in a rolling hour | Refuse a new delivery on that connection |
| Mailbox, over all connections | 3 deliveries of a six-digit code in a rolling hour | Send a long code instead |
| Mailbox, over all connections | 10 deliveries in a rolling hour | Refuse `email-code` for that mailbox until the count falls. Other methods stay available |

- Use the same mailbox normalization as issuance. Generate a fresh random code per delivery and
  expire it with the challenge, within 600 seconds. Bind it to that challenge's thread and nonce.
- A six-digit code has exactly six decimal digits. A long code is 26 characters of uppercase RFC 4648
  base32 without padding, from at least 128 random bits. The wallet MUST accept both and send the code without
  spaces or hyphens, letters in uppercase.
- A resend starts a new request. It invalidates the previous code and nonce of the same
  connection only.
- Update limits atomically. Return `…proofing-failed` at a limit without disclosing other
  sessions. Count a duplicate message only once. A corrected response needs a fresh ID.

At most 15 guesses an hour can then be made at six-digit codes for one mailbox. Someone who
floods a mailbox can still delay `email-code` for it, for up to an hour after the flood ends. The CA
SHOULD also limit requests by network source, and SHOULD offer `enrollment` as the way around.

### `response` (*signed*)
`type: …/response`

```jsonc
{
  "thid": "<request id>",
  "body": {
    "nonce": "<echo>",
    "code": "482910",                        // email-code
    "presentation_thid": "<nested thread>"   // presentation
  },
  "attachments": [
    { "id": "proof", … },                    // by body.key from the request
    { "id": "prior-proof", … }               // renewal only: the same statement, by the old cert's key
  ]
}
```

CA checks:
1. **Possession:** the `proof` verifies, its `kid` identifies `request.body.key` under the common rule, and the nonce is the one
   sent, unexpired and unused.
2. **Identity**, by method:
   - `enrollment`: the enrollment is finished (cert-site: `verified && paid && id_checked &&
     address_confirmed`) and has no certificate yet. The CA and wallet MUST display the same
     [fingerprint](#key-fingerprint). The CA MUST require explicit confirmation in the original
     authenticated enrollment session before issuance. Bind confirmation to the enrollment,
     thread, CSR key and nonce. On cancellation, mismatch or expiry invalidate the pending
     request and invitation and issue nothing (`…not-confirmed` or `…expired`). Never carry
     confirmation to a replacement request. Consume the enrollment atomically on issuance.
   - `email-code`: the code matches (SHA-256 compare). A wrong code gets a problem report with
     scope `m`, `e.m.msg.cawg-cert-enroll.proofing-failed`, and the wallet MAY send another
     `response` with the same nonce. After 5 wrong codes on one challenge the CA ends that exchange with
     `e.p.msg.cawg-cert-enroll.proofing-failed`.
   - `presentation`: enforce [presentation binding](#presentation-binding).
   - `did-web`: the `did:web` resolves over HTTPS at the origin that goes in the SAN, and its
     `assertionMethod` includes `request.body.key`.
3. Renewal: see below.

While waiting for the person to confirm (`enrollment`), the CA MAY send a `status` (body
`{ "state": "pending", "fingerprint": "…" }`) so the wallet can show the fingerprint.

### Presentation binding

For `method: "presentation"` the CA MUST persist a single pending record keyed
by the fresh nonce. Bind it to the CA’s `did:web` as sent in `ca_did`, authenticated
applicant and CA peer DIDs, enrollment request ID, profile, identifier, CSR
key, SHA-256 of the DER CSR, expiry and the CA-created Present Proof thread ID.
Do not reassign that record. The nested exchange MUST use the same authenticated
peers, with `pthid` equal to the enrollment request ID. The CA sends the nonce
as the presentation challenge and `ca_did` as the audience (domain).
Before presenting, the wallet MUST check that they equal the nonce and `ca_did` of the
challenge whose `ca-proof` it verified on this thread.

Require a verified holder proof covering that challenge, audience and presented
credential. Check issuer and type against the CA challenge, current validity and
active status, exact requested email and issuer-authenticated binding of the
credential subject to the presenting holder key. Reject bearer credentials.
The holder key may differ from the new CSR key. Require the CSR-signed response
to echo this nonce and this exact nested thread ID as `presentation_thid`.
Match the verified exchange and unchanged request to the pending record before
issuance. Reject missing, expired, reused or mismatched evidence with
`…proofing-failed`. Consume the presentation and nonce atomically with issuance,
subject to exact retry recovery. A replacement requires fresh evidence.

### `issue`
`type: …/issue`

```jsonc
{
  "thid": "<request id>",
  "body": {
    "serial": "hex",
    "not_after": "2027-12-09T00:00:00Z",
    "assurance": "1.3.6.1.4.1.…"            // the certificatePolicies OID, if any
  },
  "attachments": [
    { "id": "chain", "media_type": "application/pem-certificate-chain",
      "data": { "base64": "<PEM: leaf, intermediates, root>" } }
  ]
}
```

The applicant MUST check, before storing it, that:
- the leaf's public key is its key;
- `serial` is the leaf serial in lowercase hexadecimal without leading zeros,
  `not_after` is the leaf's notAfter instant in UTC (YYYY-MM-DDTHH:MM:SSZ),
  and any `assurance` is an OID present in the leaf's certificatePolicies.
  Reject mismatches before storage or acknowledgement. An omitted assurance
  never waives local policy checks;
- the chain builds to a root it expected (the CA's DID document `roots`, or the roots a requester
  lists in Sign-off `accepted_roots`);
- the leaf has the profile's SAN, EKUs and key usage, and the SAN is the identity it asked for.

Otherwise it sends a problem report (`…chain-mismatch`) and does not use the certificate.

Persist the issued serial, chain and exact issue message under the
[shared recovery rules](revision-3.md#recovery). An ack timeout leaves the issued
certificate outstanding. Never repeat issuance on timeout.

### `ack`
`type: …/ack`. Body: `{ "serial" }`. The authenticated peers, thread and pending operation
determine the meaning. Require exactly the canonical serial of the pending certificate.
Reject a different thread, direction or serial and never infer the operation from serial alone.

- After `issue`, the applicant sends `ack` on the enrollment request thread to
  confirm acceptance. On a renewal it does not revoke the [old certificate](#the-old-certificate).
- After publishing an applicant-requested revocation, the CA sends `ack` on the
  revoke thread to confirm publication. CA-initiated notifications receive no ack.

### `revoke` (*signed*; either party)
`type: …/revoke`. Body: `{ "serial", "reason"? }` (reasons as RFC 5280 `CRLReason` names:
`keyCompromise`, `superseded`, `cessationOfOperation`, …).

From the applicant, the `proof` MUST be by the certificate's key (common fragment rule).
A wallet that has lost the key can't do this and revokes through the CA's web page instead. The CA
revokes, publishes it in its CRL (and OCSP, if it runs one) and replies `ack`.

From the CA it tells the wallet the certificate was revoked and needs no reply. The wallet stores
the `ca_did` whose [`ca-proof`](cawg-didcomm-common-1.0.md#ca-proof) it verified with every certificate it accepts.
The CA's `proof` MUST be by an Ed25519 key that the current document of that stored DID lists under
`assertionMethod`, with the full verification method as `kid`. Resolve the document again over HTTPS for
each notification, so that the CA can rotate keys. Require the serial of a certificate from that CA and the
authenticated connection it was issued on. Reject anything else, including a failed resolution, with `…key-binding`.
A notification alone does not establish status: check the CRL or OCSP. A wallet without a stored `ca_did`,
for example for a certificate it got outside this protocol, ignores the notification and relies on that check.

A revoked participant certificate also invalidates future CAWG Sign-off exchanges and delegations
that rely on it. Requesters check revocation in Sign-off's `consent` check 2. Assets already
signed keep their signatures. Whether a validator still accepts them depends on its own timestamp
and revocation policy.

### `decline`
`type: …/decline`. Body: `{ "reason"? }`. Either party abandons the enrollment, at any time before `issue`.
The CA then invalidates the pending request and nonce and issues nothing. After `issue`, use `revoke`.

### Errors (Report Problem 2.0)
`e.p.msg.cawg-cert-enroll.expired`, `…invalid-csr`, `…unsupported-key`, `…unsupported-profile`,
`…key-reused`, `…key-binding`, `…invalid-nonce`, `…enrollment-not-found`, `…proofing-failed`,
`…not-confirmed`, `…chain-mismatch`, `…renewal-refused`, `…ca-unverified`, `…status-unavailable`,
`…unexpected-message`. All have scope
`p` (the exchange ends) except a wrong email code (`e.m.…proofing-failed`, see `response`).

## Renewal

The applicant sends a new `request` with `renews` = the old serial. The new CSR SHOULD carry a new
key. In `response` it adds `prior-proof`: the same statement, signed by the old certificate's key.

Exclude both proofs as specified in the common table. Verify the old signature with the
leaf identified by `renews` and the new signature against the pending CSR. Bind the nonce
to that serial, CSR, profile, identifier, peer pair and thread. A missing or invalid proof
ends renewal with `…renewal-refused`. A wallet without the old key starts a fresh enrollment
without `renews`. Unknown old certificate status cannot authorize a renewal: refuse it with
`…status-unavailable`. Use the same code when the status of a presented credential is unknown.

If the old certificate is unexpired, unrevoked and of the same profile and identity, the CA MAY skip
proofing (the `challenge` then has `method: "renewal"`), keep the old certificate's policy OID and issue with the same
identity. Otherwise require a fresh enrollment without renewal privileges. A CA MUST NOT renew a certificate
for longer than its proofing allows. Each CA sets that limit: the test CA one year from enrollment, as
the payment covers a year; the example CA (`ca-example-cawg`) two years from the last proofing.

### The old certificate

Renewal is not a reason to revoke. The CA MUST NOT revoke the old certificate because it issued or
got the `ack` for a new one. It stays valid until its `notAfter`, unless the applicant [revokes](#revoke-signed-either-party) it or
the CA has another reason, such as a compromised key. Two certificates for one identity can therefore
be valid at the same time.

Revoking it would stop every grant that relies on it, because each use needs active
[status](cawg-didcomm-common-1.0.md#status-decisions) for the principal's and the agent's chains. It would also leave
files signed earlier without [historical authority](cawg-identity-assertion-1.0.md#time-and-authority) unless they have a trusted timestamp.

- The wallet MUST keep the old key until that certificate has expired or been revoked, since it is needed to
  revoke the certificate and the grants signed with it. It uses the new certificate for new
  sign-offs and grants.
- A grant stops working when a certificate it relies on expires, even if the grant itself runs longer. Before
  approving a grant that ends after its own certificate, the wallet MUST show the earlier date or renew first.
  To continue past that date, make a new grant with the new certificate.
- After the `ack` the CA MUST refuse another renewal of the same serial (`…renewal-refused`). Renew the
  latest certificate instead. An exact retry still gets the [stored response](revision-3.md#recovery).
- A person who revokes the old certificate, for example with reason `superseded` or `keyCompromise`, MUST first be
  told that its grants stop working.

## Relation to CAWG Sign-off

Enrollment establishes the certificate identity. It does not approve a grant.
Certificate delegation defaults to public attribution. The delegation VC always
publishes the principal chain when embedded. For [ZCAP](cawg-zcap-delegation-1.0.md#attribution)
the holder may explicitly choose pseudonymous attribution. The service still
checks the chain privately and enforces revocation in either mode. Renewing a
certificate never replaces the key or evidence in an existing grant, and does not end it: see
[the old certificate](#the-old-certificate).

| Here | In [Sign-off](cawg-signoff-1.0.md) |
|---|---|
| `request.body.key`, the `did:key` the certificate certifies | `consent.body.signer_key` and the controlling DID of its wallet proof |
| `issue` chain | `x5c` attachment in certificate-backed `consent` and `grant` |
| CA roots | `request.body.x509.accepted_roots` |
| `revoke` | Sign-off check 2 (not revoked) and the principal checks in `cawg.delegation` |
| `agent` profile, `did-web` proofing | did-com-o-tron's own agent cert (flow 2), today made by `scripts/make-pki.sh` |
| `participant` profile | the test wallet's and the remote agent wallet's certs (flows 1, 3) |

The two protocols can share a connection: a wallet that connects to a requester and finds it has no
certificate the requester accepts can enroll with a CA the requester names, then continue. That is a
UI flow, not a protocol change.

## Security considerations

- **Replay:** the nonce is single-use with `expires_time`; the proof covers the nonce, the thread and
  the authcrypt sender, so a captured `response` is useless on another connection.
- **Key substitution:** the CA only certifies the key that signed the proof, and the applicant checks
  that the issued leaf is its key.
- **Invitation theft (`enrollment`):** the invitation is single-use and short-lived, shown only in
  the enrolled person's browser session, and the person confirms the key fingerprint on that page.
- **Weak proofing:** `email-code` proves only mailbox control. A CA that offers it marks such
  certificates with their own policy OID, and requesters that need more can refuse them.
- **Fake CA:** the `ca-proof` shows which domain asks, and the fingerprint in the email shows whose key the code is for.
  Both rely on the person comparing them, so `email-code` stays the weaker method.
- **Wrong CA:** the applicant checks the chain against roots it already trusts, not against what the
  CA says. A CA's DID document `roots` is a hint, not a trust anchor.
- **Correlation:** the pairwise `did:peer` is not in the certificate. The certificate does reveal the
  email and the key, and is public once used in a manifest.
- **Key reuse:** one key, one identity. The CA refuses to certify a key it has certified for someone
  else.
