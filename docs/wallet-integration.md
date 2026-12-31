# Connecting a wallet to the NotSSL Example CA

This brief is for whoever builds a wallet that gets CAWG certificates from **ca-example-cawg** (the
"NotSSL Example" CA). It describes exactly what this CA accepts and sends. The general protocol
is [cawg-cert-enroll-1.0.md](cawg-cert-enroll-1.0.md). Where the two differ, this file describes
the running code.

The reference wallet is [`src/wallet.rs`](../src/wallet.rs). Its command-line front end is
`enroll-wallet` ([`src/bin/enroll-wallet.rs`](../src/bin/enroll-wallet.rs)). When in doubt, copy
what they do.

## 1. Run the CA

```bash
cd web && npm install && npm run build && cd .. && cargo run     # http://localhost:4011
```

Email codes are not sent: read them at `http://localhost:4011/outbox`. `GET /api/ca` gives the
CA's DID and its root's fingerprint (the root's `base64url(SHA-256(DER))`), which the wallet
should pin. To issue under did-com-o-tron's CAWG test root, set
`CA_CERT=../did-com-o-tron/pki/cawg-root.pem CA_KEY=../did-com-o-tron/pki/cawg-root.key`.

## 2. Two ways in

| | Where the invitation comes from | What the CA does |
|---|---|---|
| **Web enrollment** | The person verifies their email at `/enroll/…` on the site. The page shows an invitation (QR and link) **bound to that enrollment**. | Method `enrollment`. The CA sends a key fingerprint; the person confirms on the web page that it matches the one the wallet shows; then the CA issues. |
| **Public invitation** | The `/wallet` page, or `POST /api/invitations` → `{ "url": … }`. A person's new certificate needs an accepted [subscriber agreement](#the-subscriber-agreement). | Method `email-code` for a person (a 6-digit code is emailed to them and they type it into the wallet), `did` for a person who wants their DID in the certificate instead of an email, `did-web` for a service's agent, `renewal` if the request names a certificate to renew, or `revoke`. |

The invitation does not carry the email. For a web enrollment the wallet must ask the person,
and it must be **the email they verified on the site**.

### The subscriber agreement

A person accepts it on the site before the invitation, so the wallet has nothing to send. With an invitation that nobody accepted it for, the CA refuses
a person's `request` with `proofing-failed`, and the `comment` says where to accept it. A service, a `revoke`, or a renewal under the same agreement
doesn't need it. A test that has no browser sends the digest that `GET /api/ca` has at `agreement.sha256`:
`POST /api/invitations` with `{ "agreement": "…" }`, or `POST /api/enrollments` with `{ "email": "…", "agreement": "…" }`.

## 3. Transport

- **Invitation URL:** `http://localhost:4011/oob?_oob=<base64url(JSON)>`. This is Out-of-Band
  2.0, with `goal_code` `cawg.cert-enroll`. `from` is a fresh `did:peer:2` that names two
  endpoints: `…/didcomm` (HTTP) and `…/didcomm/ws` (WebSocket).
- **Use the WebSocket, and keep it open** for the whole exchange. The CA sends `status` and
  `issue` only on the socket, and they can come minutes after the wallet's last message, while
  the person confirms on the site. Over HTTP POST the CA has nowhere to send them. If the socket
  drops, start again with a new invitation.
- **Authcrypt only.** Plaintext, signed-only and anoncrypt messages are refused. `from` must be
  the DID whose key encrypted the message.
- **The wallet's DID:** a `did:peer:2`, or a Credo-style `did:peer:4` (long form first, then
  short form), with a key-agreement X25519 key. It needs no service endpoint.
- **One invitation, one wallet.** The first DID to send to an invitation's DID owns that
  connection. Use a fresh invitation for every enrollment, renewal or revocation. The CA
  **closes the socket** if it refuses a message outright, such as one from a second wallet.
- Trust Ping 2.0 and Discover Features 2.0 work on the connection. Discover Features discloses
  `https://cawg.io/protocols/cawg-cert-enroll/1.0`.

## 4. Keys

- **Ed25519** for a person. An `agent` may use Ed25519 or P-256 (`did:key:zDn…`, compressed point; proofs
  are then `ES256`, with the signature as the 64-byte `r || s`). The key being certified is identified by its `did:key`
  (`did:key:z6Mk…`).
- The CSR is a PKCS#10 for that key, self-signed with it. The CA checks the signature and that
  the key is the request's `key`. The subject CN isn't used; the reference wallet puts the
  identifier there.
- One key, one certificate: a key that was ever certified before is refused, for anyone
  (`key-reused`). Make a new key for each enrollment and renewal.

## 5. The exchange

All types start `https://cawg.io/protocols/cawg-cert-enroll/1.0/`. The thread id (`thid`) is the
`request`'s `id`.

This is draft revision 3 of [the protocol](cawg-cert-enroll-1.0.md). The CA takes no earlier one.

```
wallet → request     (pthid = invitation id; csr attachment)
CA     → challenge   (its DID, nonce, method; ca-proof attachment)
wallet → response    (nonce [, code]; proof attachment [, prior-proof])
CA     → status      (only for method enrollment: the fingerprint to show)
          … the person clicks "Yes, it matches" on the web page …
CA     → issue       (chain attachment)
wallet → ack         (after checking the chain)
```

**Every message** has `from`, exactly one `to`, and `created_time` and `expires_time` in integer
Unix seconds. The request's `expires_time` ends the whole exchange: at most 24 hours after its
`created_time`, or 7 days if it offers `enrollment`. No later message may expire after it. Body
fields and attachments that aren't listed here are refused.

**Retries.** If you miss an answer, connect again with the same DID and send the *same* message
(same `id` and content). You get the same answer, and nothing happens twice. The CA keeps a finished
exchange until 24 hours after it expires. Other content under a used `id` is refused.

**request.** `pthid` = the invitation's `id`; it is required for web-enrollment invitations.
```json
{
  "id": "req-1",
  "type": "https://cawg.io/protocols/cawg-cert-enroll/1.0/request",
  "from": "<wallet DID>", "to": ["<invitation DID>"], "pthid": "<invitation id>",
  "created_time": 1800000000, "expires_time": 1800003600,
  "body": {
    "profile": "participant",
    "identifier": "mailto:pat@example.com",
    "key": "did:key:z6MkvDqGT54cXesYGvABpF1UapVNwjCqRcafi4Px6Thv5T3Z",
    "proofing": ["enrollment", "email-code"]
  },
  "attachments": [{
    "id": "csr", "media_type": "application/pkcs10",
    "data": { "base64": "<standard base64 of the CSR DER>" }
  }]
}
```
- `profile`: `participant` (a person) or `agent` (a service).
- `identifier`: `mailto:<email>` for a participant, or their `did:key` or `did:web` (at most 64
  characters); the service's `did:web:…` for an agent. The certificate names this one identifier
  and no other. **Before sending a DID, tell the person** that it will be public in everything they
  sign, and links those files to each other and to its other uses.
- `proofing`: methods the wallet can do. On a web-enrollment invitation the CA always uses
  `enrollment`. On a public one, a participant must offer `email-code`, or `did` for a DID; a wallet that offers
  only `enrollment` is told to start at `/enroll`.
- `renews` (optional): the serial of the certificate being renewed.

**challenge.** Body: `{ "ca_did": "did:web:…", "nonce": "…", "method": "enrollment" | "email-code" |
"did" | "did-web" | "renewal", "alg": ["EdDSA"] }` (`["ES256"]` when the key is P-256), plus `"sent_to":
"<email>"` for `email-code`. Its `expires_time` is when the `response` must have arrived: 15 minutes,
or 10 for `email-code`.

**Check the CA before anything else.** The `ca-proof` attachment is a proof (§6) by a key of the CA:
1. Its statement matches the message, and the DID in its `kid` is `body.ca_did`, a `did:web`.
2. Fetch that DID's document over HTTPS, without following redirects. Its `id` is the DID, and its
   `assertionMethod` lists the `kid` with an Ed25519 key.
3. The signature verifies with that key.

If not, stop with `e.p.msg.cawg-cert-enroll.ca-unverified`. Then show the domain, and go on only if
your wallet is set up to trust that CA or the person approves it. Keep `ca_did` with the certificate.

**For `email-code`**, the email names the CA's domain and the fingerprint of the key it is for. Show
both beside the code field, and have the person confirm that they match before you send the code. If
they don't, somebody else is asking for a certificate with the person's address. A code is six digits,
or 26 letters and digits when the mailbox got several within the hour. Send it without spaces, in
uppercase. For another code send a new `request` on the same connection, at most one a minute and
three an hour.

**The fingerprint** is the first 16 bytes of the SHA-256 of the key's DER SubjectPublicKeyInfo, as
uppercase hex in groups of four: `30ED 67B6 7DF0 ECD6 061A 4B3E 6D18 339B`.

**response.** `thid` = the request's id. Body: `{ "nonce": "<from the challenge>" }`, plus
`"code": "123456"` for `email-code`. Give each corrected response a new `id`. It must carry a `proof` attachment by the key being
certified (§6). For a renewal it also needs a `prior-proof` by the old certificate's key.
- **Wrong code:** a problem report with code `e.m.msg.cawg-cert-enroll.proofing-failed`
  (scope `m`). Send another `response` with the same nonce and a new code. After 5 wrong codes
  the CA ends with `e.p.…proofing-failed`.
- **did-web:** the CA fetches `https://<host>/.well-known/did.json` (http for localhost), and
  the key must be in its `assertionMethod`.
- **did:** the same for a person's `did:web`. A `did:key` must be the key being certified. The CA
  checks again at each renewal. A certificate that names a `did:key` can't be renewed, since a new key is another DID.

**status** (web enrollment only). Body: `{ "state": "pending", "fingerprint": "30ED 67B6 …" }`. The
web page shows the same fingerprint. **Show the fingerprint of the key you hold**, and tell the person
to compare it with the page and confirm there. Then wait for `issue` until the exchange ends.

**issue.** Body: `{ "serial": "<hex>", "not_after": "<RFC 3339>", "assurance": "<policy OID>" }`.
The attachment `{ "id": "chain", "media_type": "application/pem-certificate-chain", "data": {
"base64": "<base64 of the PEM text>" } }` holds the leaf first, then the intermediate, then the root.

**Check the chain before acking:**
1. It builds to the root and is in date. Each certificate above the leaf is a CA. If you pinned a root fingerprint, the root must be it.
2. The leaf's key is the wallet's key.
3. The leaf has `digitalSignature`, has EKU `documentSigning` (`1.3.6.1.5.5.7.3.36`), and is
   not a CA.
4. `serial` is the leaf's, in lowercase hex without leading zeros. `not_after` is its end, as
   `YYYY-MM-DDTHH:MM:SSZ`. `assurance` is one of its policies.
5. The SAN matches and has nothing else: rfc822Name = the email, or a URI = the DID, for a
   participant; a URI equal to the service's origin for an agent.

Then send `ack` with `thid` = the request's id and body `{ "serial": "<serial>" }`. If the chain fails a check, send a problem report instead, with `pthid` = the request's
id and body `{ "code": "e.p.msg.cawg-cert-enroll.chain-mismatch", "comment": "…" }`. The CA then
revokes the certificate it just issued.

The leaf is valid for a year. It carries a certificate policy naming how the identity was
checked, for a person a second one naming the test level of assurance (see the README's tables), and a CRL distribution point (`/crl`). The intermediate has its own
(`/root.crl`), signed by the root. Check both.

## 6. The proof attachment

The CA needs proof that the wallet holds the key, beyond the DIDComm envelope (which only
proves the pairwise DID). The wallet signs a statement about the message with the key being
certified:

```json
{
  "id": "proof", "media_type": "application/json",
  "data": {
    "json": {
      "type": "https://cawg.io/protocols/cawg-cert-enroll/1.0/proof",
      "revision": 3,
      "message": { "id": "resp-1", "type": "<message type>", "thid": "req-1",
                   "from": "<wallet DID>", "to": ["<invitation DID>"],
                   "created_time": 1800000060, "expires_time": 1800003600 },
      "body_sha256": "<base64url(SHA-256(JCS(body)))>",
      "attachments_sha256": {}
    },
    "jws": "<header>..<signature>"
  }
}
```

1. **The statement.** `message` copies the message's `id`, `type`, `from`, `to`, `created_time` and
   `expires_time`, and `thid` and `pthid` exactly when the message has them (never `null`). `to` is
   an **array**, as in the message.
2. **`body_sha256`** is `base64url(SHA-256(JCS(body)))`, unpadded. JCS is RFC 8785 JSON
   canonicalization.
3. **`attachments_sha256`** maps each non-proof attachment's id to
   `base64url(SHA-256(JCS(attachment.data)))`. `response` and `revoke` have no other attachments, so
   this is `{}`.
4. **The JWS** is compact with a detached payload:
   - The header is `{"alg":"EdDSA","kid":"did:key:z6Mk…#z6Mk…"}`. The `kid` is the whole key id.
   - The signing input is `base64url(header) + "." + base64url(JCS(statement))`.
   - The `jws` value is `base64url(header) + ".." + base64url(Ed25519 signature)`.
5. **Renewal** adds a second attachment with id `prior-proof`. It holds the same statement,
   signed by the old key. Proof attachments are left out of the statement, so both sign the
   same thing.
6. **The CA's `ca-proof`** has the same form. Its `kid` is a key of the CA's `did:web`.

`tests/vectors` has whole signed messages to check an implementation with.

Anything that changes the body, thread or addressing breaks the proof, so sign last.

## 7. Renew and revoke

Both use a **public** invitation.

- **Renew:** an ordinary `request` with `"renews": "<old serial>"` and the **new** key and CSR.
  The challenge's method is `renewal` (no new identity check), and the `response` carries a
  `proof` (new key) and a `prior-proof` (old key). The old certificate stays valid until it
  expires, so keep its key: grants made with it still work, and revoking them needs it. Each
  certificate is renewed once. Renewal needs the old certificate unexpired and unrevoked, and stops
  two years after the identity was last checked.
- **Revoke:** the first message on the connection is
  `…/revoke` with body `{ "serial": "…", "reason": "keyCompromise" | "superseded" | … }`,
  `pthid` = the invitation id, no `thid`, and a `proof` by the certificate's key. The CA answers
  `…/ack` with body `{ "serial": "…" }`.

## 8. Problem codes

All are `e.p.msg.cawg-cert-enroll.<x>` (the exchange ends), except a wrong email code (`e.m.…`).

| `<x>` | Meaning |
|---|---|
| `enrollment-not-found` | The invitation is for another enrollment or another email, has expired, or (on a public invitation) the wallet offered only `enrollment`. Also when the invitation is for an offer and the request has no `offer`. |
| `invalid-csr`, `unsupported-key`, `key-binding` | The CSR is bad, the key isn't an Ed25519 did:key (or, for an agent, a P-256 one), or the CSR's key isn't `body.key`. |
| `unsupported-profile` | Bad `profile`, or an identifier in the wrong form. |
| `key-reused` | This key was certified before, for anyone. Use a new one. |
| `invalid-nonce`, `expired` | Wrong nonce, or too slow. |
| `proofing-failed` | No try left, no more codes for now, or the did:web doesn't list the key. |
| `did-mismatch`, `did-unavailable` | The person's DID doesn't list the key, or its document can't be read. |
| `not-confirmed` | Nobody confirmed the fingerprint on the site before the exchange ended. |
| `renewal-refused` | The certificate to renew is unknown, expired, revoked, renewed before or for another identity, or a proof is wrong. |
| `ca-unverified` | From the wallet: the challenge isn't provably by the CA it names. |
| `unexpected-message` | Out of order, or with times, fields or attachments it can't have. |

Each comes as a Report Problem 2.0 message, `{ "code", "comment" }`, with `pthid` = the request
id. Show the person the `comment`.

For a certificate as an [AUTRA member](../README.md#an-autra-member-simulated), the CA first asks for the membership card, on an invitation of its
own with the goal code `request-proof`. That invitation has only a WebSocket endpoint: ping on it with `return_route: "all"`, and keep it open
until the CA's `ack` or problem report.

A certificate with a verified person's name or professional name, or for an AUTRA member (LOA2, simulated), also needs an offer, a `preview` and an `approval`,
which this guide and the copy of the protocol in `docs/` don't cover yet. See the README, `src/wallet.rs`
and [the current draft](https://github.com/Cognitive-Proof/did-com-o-tron/pull/11).

## 9. Testing it

1. **Web enrollment.**
   1. Open `http://localhost:4011/enroll`, enter an email, then enter the code from `/outbox`.
   2. Give the invitation link from the page to your wallet.
   3. Check the fingerprint your wallet shows against the page, and click "Yes, it matches".
2. **Email code.** Get a URL from `http://localhost:4011/wallet`, after accepting the agreement there. The code
   arrives in `/outbox`.
3. **Compare with the reference wallet.**
   `cargo run --bin enroll-wallet -- enroll --invitation '<url>' --email you@example.com`
   does the same exchange. `tests/enroll.rs` runs every flow end to end, refusals included.
4. **Check results.** `/certificates` lists the serial numbers and status of what was issued; `/crl` is the CRL, and `/root.crl` the root's.

## 10. Not yet

- **Delivery through a mediator.** A phone that sleeps mid-exchange loses the socket and has to
  start over. The plan is that the CA sends to the wallet's DIDComm service, wrapped for its
  mediator (see the `didcomm-mediator` repo), when the socket is gone. Until then, keep the app
  in the foreground during enrollment.
- P-256 keys; the `presentation` proofing method.
