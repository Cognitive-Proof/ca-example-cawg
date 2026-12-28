# CAWG Certificate Enrollment Protocol 1.0 (DIDComm v2)

**Status:** draft. Example implementation:
[ca-example-cawg](https://github.com/Cognitive-Proof/ca-example-cawg) (CA and command-line wallet).
**PIURI:** `https://cawg.io/protocols/cawg-cert-enroll/1.0`
(provisional, like [CAWG Sign-off](cawg-signoff-1.0.md). If this matures, propose it to DIF / CAWG
for an official namespace.)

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

Assurance: a CA that issues at more than one level SHOULD mark the level with a
`certificatePolicies` OID in the leaf, so a validator can tell an LOA2 enrollment from mailbox
control alone. The test CA has one level (LOA2, its web enrollment) and, if it accepts `email-code`,
MUST issue those under a different policy OID.

## Proofing methods

How the CA learns the identity it will put in the certificate. The CA picks; the applicant can say
which it prefers.

| Method | The CA checks | Carried by |
|---|---|---|
| `enrollment` | The person already finished the CA's own identity proofing (cert-site's `/enroll`: mailbox link, payment with address check, ID check, enrollment code). The CA then shows a single-use invitation bound to that enrollment. | `pthid` = that invitation, plus key confirmation on the enrollment page |
| `email-code` | Mailbox control only: a 6-digit code sent to the requested email. | `response.body.code` |
| `presentation` | A verifiable presentation of a credential the CA trusts (issuer and type it names), whose subject is the requested email. | A nested Present Proof 3.0 exchange (`pthid` = this thread) |
| `did-web` | (`agent`) The service's `did:web` document, fetched over HTTPS from the origin in the requested SAN, lists the CSR key as an `assertionMethod`. | The applicant's `did:web` in `request.body.identifier` |

## Message flow

```
applicant                                   ca
 │  (scans the CA's invitation; enrollment: the one on its finished enrollment page)
 │── request ──────────────────────────────▶│ CSR, profile, identifier
 │◀──────────────────────────── challenge ──│ nonce, proofing method(s)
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
[CAWG Sign-off's format](cawg-signoff-1.0.md#messages), with the statement `type`
`https://cawg.io/protocols/cawg-cert-enroll/1.0/proof`. The JWS `kid` is the CSR key as a `did:key`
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

### `challenge`
`type: …/challenge`, with `expires_time` (default +15 min; +55 min for `email-code`, as the wallet keeps a WebSocket open meanwhile).

```jsonc
{
  "thid": "<request id>",
  "body": {
    "nonce": "b64url(32 random bytes)",     // fresh and single-use
    "method": "email-code",                  // the one the CA chose from request.body.proofing, or "renewal"
    "sent_to": "b@example.com",              // email-code
    "presentation": {                        // presentation: what the nested request will ask for
      "issuers": ["did:web:…"], "types": ["EmailCredential"]
    },
    "alg": ["EdDSA"]                         // proof algorithm for the requested key: ES256 for P-256
  }
}
```

For `enrollment`, the CA MUST already have found the finished enrollment from `pthid` and checked
that the enrollment's email is `request.body.identifier`; otherwise it answers with a problem
report (`…enrollment-not-found`), not a challenge.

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
1. **Possession:** the `proof` verifies, its `kid` is `request.body.key`, and the nonce is the one
   sent, unexpired and unused.
2. **Identity**, by method:
   - `enrollment`: the enrollment is finished (cert-site: `verified && paid && id_checked &&
     address_confirmed`) and has no certificate yet. The CA SHOULD show the key's fingerprint (the
     first 8 characters of the `did:key` after `z6Mk`) on the enrollment page, have the wallet show
     the same, and wait for the person to confirm it there before issuing. This stops someone who
     saw the invitation QR code from enrolling their own key.
   - `email-code`: the code matches (SHA-256 compare). A wrong code gets a problem report with
     scope `m`, `e.m.msg.cawg-cert-enroll.proofing-failed`, and the wallet MAY send another
     `response` with the same nonce. After 5 wrong codes the CA ends the exchange with
     `e.p.msg.cawg-cert-enroll.proofing-failed`.
   - `presentation`: the nested presentation verified, from an accepted issuer, is current, and its
     subject is the requested email.
   - `did-web`: the `did:web` resolves over HTTPS at the origin that goes in the SAN, and its
     `assertionMethod` includes `request.body.key`.
3. Renewal: see below.

While waiting for the person to confirm (`enrollment`), the CA MAY send a `status` (body
`{ "state": "pending", "fingerprint": "…" }`) so the wallet can show the fingerprint.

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
- the chain builds to a root it expected (the CA's DID document `roots`, or the roots a requester
  lists in Sign-off `accepted_roots`);
- the leaf has the profile's SAN, EKUs and key usage, and the SAN is the identity it asked for.

Otherwise it sends a problem report (`…chain-mismatch`) and does not use the certificate.

### `ack`
`type: …/ack`. Body: `{ "serial" }`. The CA records that the wallet accepted the certificate.

### `revoke` (*signed*; either party)
`type: …/revoke`. Body: `{ "serial", "reason"? }` (reasons as RFC 5280 `CRLReason` names:
`keyCompromise`, `superseded`, `cessationOfOperation`, …).

From the applicant, the `proof` MUST be by the certificate's key (`kid` = the leaf key as `did:key`).
A wallet that has lost the key can't do this and revokes through the CA's web page instead. The CA
revokes, publishes it in its CRL (and OCSP, if it runs one) and replies `ack`. From the CA it tells
the wallet the certificate was revoked and needs no reply.

A revoked participant certificate also invalidates future CAWG Sign-off exchanges and delegations
that rely on it. Requesters check revocation in Sign-off's `consent` check 2. Assets already
signed keep their signatures. Whether a validator still accepts them depends on its own timestamp
and revocation policy.

### `decline`
`type: …/decline`. Body: `{ "reason"? }`. Either party abandons the enrollment.

### Errors (Report Problem 2.0)
`e.p.msg.cawg-cert-enroll.expired`, `…invalid-csr`, `…unsupported-key`, `…unsupported-profile`,
`…key-reused`, `…key-binding`, `…invalid-nonce`, `…enrollment-not-found`, `…proofing-failed`,
`…not-confirmed`, `…chain-mismatch`, `…renewal-refused`, `…unexpected-message`. All have scope
`p` (the exchange ends) except a wrong email code (`e.m.…proofing-failed`, see `response`).

## Renewal

The applicant sends a new `request` with `renews` = the old serial. The new CSR SHOULD carry a new
key. In `response` it adds `prior-proof`: the same statement, signed by the old certificate's key.

If the old certificate is unexpired, unrevoked and of the same profile and identity, the CA MAY skip
proofing (the `challenge` then has `method: "renewal"`) and keep the old certificate's policy OID and issue with the same identity, then revoke the old one with reason `superseded` once
the new one is acked. Otherwise it proofs as for a new enrollment. A CA MUST NOT renew a certificate
for longer than its proofing allows (the test CA: one year from enrollment, as the payment covers a
year).

## Relation to CAWG Sign-off

| Here | In [Sign-off](cawg-signoff-1.0.md) |
|---|---|
| `request.body.key`, the `did:key` the certificate certifies | `consent.body.signer_key` and the `kid` of every *signed* message |
| `issue` chain | `x5c` attachment in `consent` and `grant` |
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
- **Wrong CA:** the applicant checks the chain against roots it already trusts, not against what the
  CA says. A CA's DID document `roots` is a hint, not a trust anchor.
- **Correlation:** the pairwise `did:peer` is not in the certificate. The certificate does reveal the
  email and the key, and is public once used in a manifest.
- **Key reuse:** one key, one identity. The CA refuses to certify a key it has certified for someone
  else.
