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
| **Public invitation** | The `/wallet` page, or `POST /api/invitations` → `{ "url": … }`. | Method `email-code` for a person (a 6-digit code is emailed to them and they type it into the wallet), `did-web` for a service's agent, `renewal` if the request names a certificate to renew, or `revoke`. |

The invitation does not carry the email. For a web enrollment the wallet must ask the person,
and it must be **the email they verified on the site**.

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
- One key, one identity: a key already certified for a different email or agent is refused
  (`key-reused`).

## 5. The exchange

All types start `https://cawg.io/protocols/cawg-cert-enroll/1.0/`. The thread id (`thid`) is the
`request`'s `id`.

```
wallet → request     (pthid = invitation id; csr attachment)
CA     → challenge   (nonce, method)
wallet → response    (nonce [, code]; proof attachment [, prior-proof])
CA     → status      (only for method enrollment: the fingerprint to show)
          … the person clicks "Yes, it matches" on the web page …
CA     → issue       (chain attachment)
wallet → ack         (after checking the chain)
```

**request.** `pthid` = the invitation's `id`; it is required for web-enrollment invitations.
```json
{
  "id": "req-1",
  "type": "https://cawg.io/protocols/cawg-cert-enroll/1.0/request",
  "from": "<wallet DID>", "to": ["<invitation DID>"], "pthid": "<invitation id>",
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
- `identifier`: `mailto:<email>` for a participant; the service's `did:web:…` for an agent.
- `proofing`: methods the wallet can do. On a web-enrollment invitation the CA always uses
  `enrollment`. On a public one, a participant must offer `email-code`; a wallet that offers
  only `enrollment` is told to start at `/enroll`.
- `renews` (optional): the serial of the certificate being renewed.

**challenge.** Body: `{ "nonce": "…", "method": "enrollment" | "email-code" | "did-web" |
"renewal", "alg": ["EdDSA"] }` (`["ES256"]` when the key is P-256), plus `"sent_to": "<email>"` for `email-code`. The challenge
lasts 15 minutes, or 55 minutes for `email-code`.

**response.** `thid` = the request's id. Body: `{ "nonce": "<from the challenge>" }`, plus
`"code": "123456"` for `email-code`. It must carry a `proof` attachment by the key being
certified (§6). For a renewal it also needs a `prior-proof` by the old certificate's key.
- **Wrong code:** a problem report with code `e.m.msg.cawg-cert-enroll.proofing-failed`
  (scope `m`). Send another `response` with the same nonce and a new code. After 5 wrong codes
  the CA ends with `e.p.…proofing-failed`.
- **did-web:** the CA fetches `https://<host>/.well-known/did.json` (http for localhost), and
  the key must be in its `assertionMethod`.

**status** (web enrollment only). Body: `{ "state": "pending", "fingerprint": "izDoyZPb" }`. The
fingerprint is the 8 characters after `did:key:z6Mk` in the wallet's key. The web page shows the
same 8 characters. **Show it big** and tell the person to compare it with the page and confirm
there. Then wait **up to 15 minutes** for `issue`.

**issue.** Body: `{ "serial": "<hex>", "not_after": "<RFC 3339>", "assurance": "<policy OID>" }`.
The attachment `{ "id": "chain", "media_type": "application/pem-certificate-chain", "data": {
"base64": "<base64 of the PEM text>" } }` holds the leaf first, then the root.

**Check the chain before acking:**
1. It builds to the root and is in date. If you pinned a root fingerprint, the root must be it.
2. The leaf's key is the wallet's key.
3. The leaf has `digitalSignature`, has EKU `documentSigning` (`1.3.6.1.5.5.7.3.36`), and is
   not a CA.
4. The SAN matches: rfc822Name = the email for a participant; a URI equal to the service's
   origin for an agent.

Then send `ack` with `thid` = the request's id and body `{ "serial": "<serial>" }`, within 5
minutes. If the chain fails a check, send a problem report instead, with `pthid` = the request's
id and body `{ "code": "e.p.msg.cawg-cert-enroll.chain-mismatch", "comment": "…" }`. The CA then
revokes the certificate it just issued.

The leaf is valid for a year. It carries a certificate policy naming how the identity was
checked (see the README's table) and a CRL distribution point (`/crl`).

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
      "message": { "id": "resp-1", "type": "<message type>", "thid": "req-1",
                   "from": "<wallet DID>", "to": ["<invitation DID>"] },
      "body_sha256": "<base64url(SHA-256(JCS(body)))>",
      "attachments_sha256": {}
    },
    "jws": "<header>..<signature>"
  }
}
```

1. **The statement.** `message` copies the message's `id`, `type`, `thid` (`null` if it has
   none, as in `revoke`), `from` and `to`. `to` is an **array**, as in the message.
2. **`body_sha256`** is `base64url(SHA-256(JCS(body)))`, unpadded. JCS is RFC 8785 JSON
   canonicalization.
3. **`attachments_sha256`** maps each non-proof attachment's id to
   `base64url(SHA-256(JCS(attachment.data)))`. In practice `response` and `revoke` have no
   other attachments, so this is `{}`.
4. **The JWS** is compact with a detached payload:
   - The header is `{"alg":"EdDSA","kid":"did:key:z6Mk…#z6Mk…"}`.
   - The signing input is `base64url(header) + "." + base64url(JCS(statement))`.
   - The `jws` value is `base64url(header) + ".." + base64url(Ed25519 signature)`.
5. **Renewal** adds a second attachment with id `prior-proof`. It holds the same statement,
   signed by the old key. Proof attachments are left out of the statement, so both sign the
   same thing.

Anything that changes the body, thread or addressing breaks the proof, so sign last.

## 7. Renew and revoke

Both use a **public** invitation.

- **Renew:** an ordinary `request` with `"renews": "<old serial>"` and the **new** key and CSR.
  The challenge's method is `renewal` (no new identity check), and the `response` carries a
  `proof` (new key) and a `prior-proof` (old key). After the `ack`, the old certificate is
  revoked as `superseded`. Renewal needs the old certificate unexpired and unrevoked, and stops
  two years after the identity was last checked.
- **Revoke:** the first message on the connection is
  `…/revoke` with body `{ "serial": "…", "reason": "keyCompromise" | "superseded" | … }`,
  `pthid` = the invitation id, no `thid`, and a `proof` by the certificate's key. The CA answers
  `…/ack` with body `{ "serial": "…", "status": "revoked" }`.

## 8. Problem codes

All are `e.p.msg.cawg-cert-enroll.<x>` (the exchange ends), except a wrong email code (`e.m.…`).

| `<x>` | Meaning |
|---|---|
| `enrollment-not-found` | The invitation is for another enrollment or another email, has expired, or (on a public invitation) the wallet offered only `enrollment`. |
| `invalid-csr`, `unsupported-key`, `key-binding` | The CSR is bad, the key isn't an Ed25519 did:key (or, for an agent, a P-256 one), or the CSR's key isn't `body.key`. |
| `unsupported-profile` | Bad `profile`, or an identifier in the wrong form. |
| `key-reused` | This key is certified for another identity. |
| `invalid-nonce`, `expired` | Wrong nonce, or too slow. |
| `proofing-failed` | No code left to try, or the did:web doesn't list the key. |
| `not-confirmed` | Nobody confirmed the fingerprint on the site within 15 minutes. |
| `renewal-refused` | The certificate to renew is unknown, expired, revoked, or for another identity. |
| `unexpected-message` | Out of order. |

Each comes as a Report Problem 2.0 message, `{ "code", "comment" }`, with `pthid` = the request
id. Show the person the `comment`.

## 9. Testing it

1. **Web enrollment.**
   1. Open `http://localhost:4011/enroll`, enter an email, then enter the code from `/outbox`.
   2. Give the invitation link from the page to your wallet.
   3. Check the fingerprint your wallet shows against the page, and click "Yes, it matches".
2. **Email code.** Get a URL with `curl -X POST localhost:4011/api/invitations`. The code
   arrives in `/outbox`.
3. **Compare with the reference wallet.**
   `cargo run --bin enroll-wallet -- enroll --invitation '<url>' --email you@example.com`
   does the same exchange. `tests/enroll.rs` runs every flow end to end, refusals included.
4. **Check results.** `/certificates` lists what was issued; `/crl` is the CRL.

## 10. Not yet

- **Delivery through a mediator.** A phone that sleeps mid-exchange loses the socket and has to
  start over. The plan is that the CA sends to the wallet's DIDComm service, wrapped for its
  mediator (see the `didcomm-mediator` repo), when the socket is gone. Until then, keep the app
  in the foreground during enrollment.
- P-256 keys; the `presentation` proofing method.
