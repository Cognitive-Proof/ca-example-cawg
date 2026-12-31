# CAWG Certificate Enrollment Protocol 1.0 (DIDComm v2)

**Status:** draft. Example implementation:
[ca-example-cawg](https://github.com/Cognitive-Proof/ca-example-cawg) (CA and command-line wallet).
**PIURI:** `https://cawg.io/protocols/cawg-cert-enroll/1.0`
(provisional, like [CAWG Sign-off](cawg-signoff-1.0.md). If this matures, propose it to DIF / CAWG
for an official namespace.)

**Draft revision 3.** See [common conventions and migration](cawg-didcomm-common-1.0.md). Examples omit some required envelope fields and proofs.

**Implementation:** the example implementation covers `enrollment`, `email-code`, `did`, `did-web` and renewal. For testing it also has two
[offers](#offers), with their preview and approval: a person's name from a photo ID, and a [professional name](#professional-name). All of their checks are simulated. The format of an offer is the
[enrollment manifest](cawg-cert-enrollment-manifest-1.0.md), a first draft.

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
    "proofing": ["enrollment", "email-code", "did", "did-web"],
    "protocol": "https://cawg.io/protocols/cawg-cert-enroll/1.0",
    "crl": "https://certs.cognitive-proof.com/crl",
    "policies": { "<policy OID>": "<proofing method>" },  // the OIDs below, and what each means
    "offers": ["https://certs.cognitive-proof.com/offers/journalist"]   // optional, see Offers
  }
}
```

## Profiles

The CA, not the CSR, decides the certificate's contents. The CSR's subject and extensions are
ignored except for its public key.

| Profile | For | Subject / SAN | EKU | Lifetime | Proofing |
|---|---|---|---|---|---|
| `participant` with an email, without an offer | A person signing as themself (Sign-off `direct`, `delegate`) or a person acting as a remote agent (flow 3) | `CN` = email, SAN `rfc822Name` = verified email | `emailProtection`, `documentSigning` (1.3.6.1.5.5.7.3.36) | ≤ 365 days | `enrollment`, `presentation`; `email-code` only at a lower assurance (below) |
| `participant` with a DID, without an offer | The same, for a person who wants no email in the certificate | `CN` = the DID, left out if it is longer than 64 characters. SAN `uniformResourceIdentifier` = the DID. Nothing else | `documentSigning` | ≤ 365 days | `did`, at the same lower assurance |
| `participant`, with an [offer](#offers) | A person or organization whose identity the CA has verified | Subject = the verified attributes in the approved preview. SAN = the email and DID, each only if the applicant asked for it. With neither, a `directoryName` equal to the subject | `documentSigning`, plus `emailProtection` only with an email | ≤ 365 days, and never past the evidence it depends on | the methods the offer names |
| `agent` | A service's own agent key (Sign-off flow 2) | `CN` = service name, SAN `uniformResourceIdentifier` = the service's origin | `documentSigning` | ≤ 365 days | `did-web` |

All carry `keyUsage = digitalSignature` (critical), `basicConstraints CA:FALSE`, and SKI/AKI, as
`scripts/make-pki.sh` and cert-site do today. Keys are Ed25519 (`alg: EdDSA`), or P-256 (`ES256`)
when the CA allows it.

A key for [CAWG Sign-off](cawg-signoff-1.0.md) MUST be Ed25519: Sign-off 1.0 has no other algorithm, so a wallet can't sign
there with a P-256 certificate.

Assurance: a CA that issues at more than one level MUST mark the level with a
`certificatePolicies` OID in the leaf, so a validator can tell a full identity check from mailbox
control alone. The test CA has one level (its web enrollment) and, if it accepts `email-code` or `did`,
MUST issue those under different policy OIDs.

At the lowest level a certificate names exactly one identifier, an email or a DID, and shows only that the applicant controlled it.
It says nothing about who the person is.

The names LOA1 and LOA2 belong to the [CAWG Certificate Policy](https://github.com/decentralized-identity/cawg-certificate-policy), as proposed in [#13](https://github.com/decentralized-identity/cawg-certificate-policy/pull/13).
There LOA1 is that lowest level: the certificate names one email address or one DID.
A CA MUST NOT use the names, or the policy's OIDs, for a certificate that doesn't meet the policy. The test CA's web
enrollment hasn't been shown to. A test CA MAY show its own levels under OIDs of its own, if it labels them as tests.

### Relation to the CAWG Certificate Policy

This protocol can carry an enrollment that meets the policy. Using it doesn't make a certificate compliant.

- An enrollment meant to meet the policy MUST use an [offer](#offers). Only that path has the applicant's
  signed approval of the subscriber agreement and the exact certificate. Without an offer, a CA SHOULD have the person accept its agreement
  on its website before the invitation that they use, and keep a record of it.
- The `agent` profile is outside the policy, which has no certificate type for services. The leaf MUST carry
  a policy OID of the CA's own for this profile and MUST NOT carry one of the policy's. Nobody may present it as compliant.
- Rules marked *(proposed)* come from open pull requests against the policy, tracked in the
  [enrollment plan](credential-enrollment-plan.md#policy-baseline). They apply here, and can change with the review.
- The EKUs and the SAN of a certificate without an email aren't settled in the policy. It doesn't allow a DID in the SAN yet: [#13](https://github.com/decentralized-identity/cawg-certificate-policy/pull/13) proposes it at LOA1 and [#20](https://github.com/decentralized-identity/cawg-certificate-policy/pull/20) at LOA2.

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
| `presentation` | A verifiable presentation of one or more credentials the CA trusts (issuers and types it names). Without an offer, the subject is the requested email. With one, see [evidence](#evidence). | A nested Present Proof 3.0 exchange (`pthid` = this thread) |
| `did` | (`participant`, without an offer) Control of the DID only: it [lists the CSR key](#checking-a-did) | The DID in `request.body.identifier` |
| `did-web` | (`agent`) The service's `did:web` document, fetched over HTTPS from the origin in the requested SAN, lists the CSR key as an `assertionMethod`. | The applicant's `did:web` in `request.body.identifier` |

## Offers

An offer is a CA's published description of one kind of certificate: the evidence it needs, the values it makes
public, the policy OIDs, the lifetime, the subscriber agreement and how long the CA keeps records. Its format is the
[enrollment manifest](cawg-cert-enrollment-manifest-1.0.md).

- The wallet picks an offer by comparing it with its credentials locally. It MUST NOT send the CA a list of what it holds.
- `request.body.offer` names the offer by `id`, `version` and `sha256`, the unpadded base64url SHA-256 of the
  manifest's [JCS form](cawg-cert-enrollment-manifest-1.0.md#digest-and-publication). The CA repeats the same object in its `challenge`, where `ca-proof` covers it.
- The CA MUST refuse an offer it doesn't have (`…unsupported-offer`) or whose digest or version isn't current
  (`…offer-changed`). The wallet MUST refuse a challenge with a missing or different `offer` (`…offer-changed`).
- With an offer, [`preview`](#preview-signed) and [`approval`](#approval-signed) are required before `issue`. Without
  one they MUST NOT be sent.
- The profile is `participant`, and `request.body.proofing` includes the [method](cawg-cert-enrollment-manifest-1.0.md#proofing-and-method) the offer leads to.
- Neither side may fall back. A CA that can't verify what the offer needs refuses. It MUST NOT issue on mailbox
  control or under another offer instead. A wallet starts a new `request` to try something else.

For a `participant`, these need an offer: a certificate that names neither an email nor a DID, a `did` in the request, more than one credential, and any
subject field other than the email or the DID.

### Documents on the CA's page

An offer can accept a [document](cawg-cert-enrollment-manifest-1.0.md#documents): a mobile driver's licence, a government photo ID, or either. The person presents it on the CA's web page
before the `request`, so it needs no messages of its own:

1. The person opens the offer's `page`, from the wallet or directly. The page shows the CA's domain, the offer, what it will ask for, what becomes public and
   what the CA keeps. If the offer accepts several documents, the person chooses.
2. The person presents the document, as in [licence](#licence-on-the-page) or [government photo ID](#government-photo-id-on-the-page). A failure ends it. Never accept an uploaded image or an earlier capture.
3. If the offer is for a [professional name](#professional-name), the CA checks that. Then it checks that the person is the one on the document, as in [presence check](#presence-check). Without a positive result there is no invitation.
4. The page shows a single-use invitation, in this browser session only, valid for at most 30 minutes. It is bound to the result and to the offer's `id`, `version` and `sha256`.
5. The wallet uses the invitation's `id` as `pthid`. The CA refuses a request with a different offer (`…offer-changed`) or no valid check (`…enrollment-not-found`).
6. The challenge names the accepted document by its query id, in `page`. Its `method` is `enrollment`, or `presentation` when other credentials are still needed.
7. After the `response`, and with either method, the person confirms the wallet's [key fingerprint](#key-fingerprint) in the same browser session, as for `enrollment`. Without that there is no `preview`.

The fingerprint ties the wallet's key to the browser session. It doesn't show that the session belongs to the document's holder. An attacker could open the page and pass
its request on to somebody else, whose document would then vouch for the attacker's key. So the CA MUST give the result only to the session that asked for it, never in a link,
an email or a message, and the rules for each document keep the request in that session.

#### Licence on the page

1. The page requests the licence with one of the online methods of ISO/IEC 18013-7: exactly the claims in the offer, with a fresh nonce bound to this browser session.
2. The CA verifies the issuing authority's certificate chain, the signed data (MSO) and its validity, the digests, the device's signature over this
   session, the document type, the jurisdiction, any status, and that `expiry_date` is in the future.

- The licence request MUST go to a wallet on the device that shows the page, or to another device only by a method that checks that the two are near each other. A plain QR code or
  link that works from anywhere MUST NOT be used.
- The method MUST let the licence wallet show the CA's verified web origin, and the CA MUST check that the response is bound to that origin and nonce.

#### Government photo ID on the page

1. The person holds the original document in front of the camera, live, and shows each side that the CA needs. With an agent in person, the agent handles it instead and enters
   the result in the person's session.
2. The CA checks that it is genuine: the security features that can be seen while it is moved, the layout against reference material for that document and issue, and that the printed data agree with the
   machine-readable lines and their check digits, where there are any. Tools can do this. An uncertain result goes to an agent trained for it.
3. The CA checks the type, the jurisdiction and that `expiry_date` is in the future. Where it has access to a register of lost or stolen documents, it looks the document up.
4. The person confirms the values that were read. A correction MUST be checked against the document again.
5. The CA records the values that the offer asks for, except the portrait. They include the issuer, the validity period and the number, with the checks that were made, their outcome and the agent or provider.

- Refuse photocopies, screens, prints and photos of a document, and injected or altered video.
- The capture MUST happen on the device that shows the page. It can move to another device only by a method that checks that the two are near each other, never by a plain QR code or link.
- Unlike a licence, a photo ID isn't bound to the CA's web origin. Before the camera starts, the page MUST say that the document will be used to issue a certificate that signs in the
  person's name, and that they should stop if somebody else asked them to do this.
- The images of the document follow the same rules as those of the [presence check](#presence-check), including deletion. The recorded values stay for as long as `records` says.

#### Presence check

Unlocking a phone, controlling a key or holding a card isn't proof of who somebody is. Whenever identity evidence is presented, the CA compares the person with the photo that the
evidence contains, by a method in the offer's
[`presence`](cawg-cert-enrollment-manifest-1.0.md#presence) *(proposed, [#16](https://github.com/decentralized-identity/cawg-certificate-policy/pull/16) and [#21](https://github.com/decentralized-identity/cawg-certificate-policy/pull/21), and required by the policy already for a photo ID)*. It happens on the offer's `page`:

| Identity evidence | When |
|---|---|
| Licence or government photo ID | Right after the document, in the same browser session and before the invitation |
| A credential sent over DIDComm | After the `response` and all other checks of the evidence, and before the `preview` |

For a credential the page is needed first as well. The person opens it and it shows a single-use invitation, in that browser session only, valid for at most 30 minutes and bound to
the offer. The CA refuses a request that needs the check but doesn't have such an invitation as `pthid` (`…enrollment-not-found`). After the `response` the person confirms the
[key fingerprint](#key-fingerprint) in the same session (`…not-confirmed`), and the check follows there. The challenge has no `page` member, since that names a document. A failed
check ends the enrollment with `…proofing-failed`.

- A check by an agent may need an appointment, within the operation deadline. For a document it uses a new presentation at that time.
- Before `face`, ask for separate, explicit consent to facial comparison, and offer `agent` beside it on equal terms. Refusing isn't a failure.
- Capture live. Detect presentation attacks, such as photos, recordings and masks, and injected or synthetic images. The detection SHOULD be tested against ISO/IEC 30107-3.
- An uncertain automated result goes to an agent. A negative one ends the check. Limit repeated tries.
- Use the images for this comparison only. Never train on them, search for the person elsewhere, or reuse them for another enrollment.
- Delete the portrait, the captures and anything computed from them once the decision is made, and at most 24 hours after the capture, also when the
  person gives up. The same goes for a provider that does the check for the CA. A CA whose law requires it to keep them MUST say so in the offer's `records`.
- Record the method, the time, the outcome, and the agent or provider.
- The captures and the comparison MUST NOT appear in a DIDComm message, the preview, the certificate or a signed file. The photo in a credential travels only in the
  encrypted presentation of that credential, and is deleted like the rest.

A renewal that reuses the identity evidence doesn't repeat this. Fresh identity evidence does.

#### Professional name

An offer can be for a [professional name](cawg-cert-enrollment-manifest-1.0.md#professional-names), such as a stage name or pen name, that the certificate shows instead of the legal name
*(proposed, [#22](https://github.com/decentralized-identity/cawg-certificate-policy/pull/22))*. The person enters it on the offer's `page`, in the same browser session, after the CA has checked their identity evidence and before the
[presence check](#presence-check). The CA MUST establish all three of these:

1. **Who the person is**, exactly as for a certificate with their legal name, presence check included.
2. **That the public knows someone by this name.** The evidence is independent of the applicant and was public before they asked: published credits, an entry in a name registry such as
   [ISNI](https://isni.org/), or registration with a collective management organization. A page or an account of the applicant's own isn't independent.
3. **That the applicant is that person**, by one of the offer's `methods`:

| Method | The check |
|---|---|
| `confirmation` | An organization that knows both names confirms that they are the same person's. Reach it by a reliable method of communication that the CA found itself, never by contact details from the applicant |
| `account` | The applicant publishes a random value of the CA's, valid for this enrollment only, on a website or account that the evidence of step 2 names as belonging to the person known by the name |
| `enterprise-ra` | The organization's authorization has the name, and says that its records show the person works under it |

The applicant's word, a name that matches, or an account that the evidence doesn't name MUST NOT be enough, alone or together.

**Refuse** (`…proofing-failed`) a name that:

- imitates another person or organization, or otherwise misleads about who signs;
- contains or suggests a title, qualification, office or affiliation the CA hasn't verified;
- is the name of a group, or one that several people share as if they were one;
- the CA knows somebody else is genuinely known by too, unless the certificate has other verified information that tells them apart.

**Keep the legal name out.** The certificate MUST NOT contain it anywhere, except for a part that the professional name itself contains. That covers the subject, a `directoryName`, an email and a DID. The same goes
for anything public the CA has about the certificate, such as a list of what it issued. Before the invitation or, without one, before the `preview`, the page MUST say:

- that the CA knows the legal name, keeps it with the evidence, and may have to disclose it: this isn't anonymity;
- that an email, a DID or an organization the person puts in the certificate can lead to their legal name, and that an end date taken from a document shows when it expires.

A certificate with this name says who the public knows the signer as. It isn't evidence that nobody else may use the name.

- Record the name, the evidence, the method, the time, the outcome and who checked it, together with the identity records. None of it goes into a DIDComm message, except the name in the `preview` and the certificate.
- A confirmation can take longer than the browser session. The enrollment then ends. The CA can use the outcome in a later one if that establishes the same person, by given name, family
  name and birth date from their identity evidence, and the presence check passes again.
- The age limit is that for the person's identity, counted from the check of the name.
- If the CA learns that the person wasn't known by the name, or that it misleads as above, the certificate is [inaccurate](#changes-after-issuance).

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
 │◀──────────────────────────── preview ────│ with an offer, signed: the exact certificate, agreement
 │── approval ─────────────────────────────▶│ with an offer, signed by the new key
 │◀──────────────────────────────── issue ──│ chain
 │── ack ──────────────────────────────────▶│
```

Transport: the CA's later messages (`status`, `preview`, `issue`) can come long after the wallet's last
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
`https://cawg.io/protocols/cawg-cert-enroll/1.0/proof`. The CA signs its `challenge` and `preview` with
[`ca-proof`](cawg-didcomm-common-1.0.md#ca-proof) instead. For a response or approval the main JWS `kid` identifies the CSR key using the common fragment rule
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
    "identifier": "mailto:b@example.com",   // participant: the email, or a DID; agent: the service's did:web
    "key": "did:key:z6Mk…",                 // MUST equal the CSR's public key
    "proofing": ["enrollment"],             // the methods the applicant can do, most preferred first
    "renews": "<serial of the certificate being renewed>",  // optional, see Renewal
    "offer": {                              // optional, see Offers
      "id": "https://certs.cognitive-proof.com/offers/journalist", "version": "1", "sha256": "b64url(…)"
    },
    "did": "did:web:b.example"              // optional, only with an offer: a DID to name beside the verified identity
  },
  "attachments": [
    { "id": "csr", "media_type": "application/pkcs10", "data": { "base64": "<DER CSR>" } }
  ]
}
```

The CA checks the CSR's signature and that its key is `body.key`, and refuses an unknown profile,
an unsupported key type, or a key it has ever certified before, for anyone (`…key-reused`). An exact retry still gets
the [stored response](revision-3.md#recovery). Every new enrollment and renewal therefore needs a new key.

A `participant` request asks for one of these:

- **An email in the certificate:** `identifier` is `mailto:` and the address. The email becomes public in every file the
  person signs. The CA MUST verify control of the mailbox itself. A credential that states an email isn't enough
  with an offer. The offer says how the check is made. It can combine `email-code` with `presentation`: the challenge has
  `method: "presentation"` and `sent_to`, the response has both `code` and `presentation_thid`, and the
  [code rules](#ca-authentication) and [limits](#email-challenge-limits) apply.
- **A DID instead of an email, without an offer:** `identifier` is the DID, `did:key` or another method, and `proofing` includes `did`.
  The certificate names that DID and nothing else. For a `did:key` that is `body.key` itself.
- **Neither, with an offer:** `identifier` is `body.key`. The certificate has the verified identity, and a DID only if `did` asks for it.

In the last two the CA MUST NOT put an email in the certificate. An address it learns while proofing stays private.

#### A DID in the certificate

The DID is the `identifier` with the `did` method, or `did` with an offer. The wallet MUST first tell the person that it will be public in
everything they sign with the certificate, and links those files to its other uses.

##### Checking a DID

The CA MUST resolve the DID, require `body.key` under `assertionMethod` in its document, and repeat this right before `issue`.
Compare key bytes. For a `did:key`, the DID MUST be `body.key`. Refuse a key that isn't listed (`…did-mismatch`), and
a method the CA doesn't support or a failed resolution (`…did-unavailable`). Refuse the connection's `did:peer`.
A CA MAY limit the methods and the length it accepts. It refuses a DID with a path, query or fragment, or a longer one, with `…unsupported-profile`.
The leaf then has the exact DID as a `uniformResourceIdentifier` SAN. A DID is never shortened.
It shows that the DID listed the key at issuance. It proves nothing about who the person is or a right to a domain name.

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
      "issuers": ["did:web:…"], "types": ["EmailCredential"],
      "request_sha256": "b64url(…)"          // only with an offer: see Evidence
    },
    "offer": { "id": "…", "version": "1", "sha256": "…" },   // with an offer: the same object as in the request
    "page": ["licence"],                     // with an offer: the document accepted on the CA's page, if any
    "alg": ["EdDSA"]                         // proof algorithm for the requested key: ES256 for P-256
  },
  "attachments": [
    { "id": "ca-proof", … }                  // by a key of ca_did
  ]
}
```

For `enrollment`, and whenever `page` is present, the CA MUST already have found the finished enrollment or [page check](#documents-on-the-cas-page) from `pthid`. Without an offer it also checks
that the enrollment's email is `request.body.identifier`. Otherwise it answers with a problem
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
     After a [page check](#documents-on-the-cas-page) the same confirmation is required, with either method.
   - `email-code`: the code matches (SHA-256 compare). A wrong code gets a problem report with
     scope `m`, `e.m.msg.cawg-cert-enroll.proofing-failed`, and the wallet MAY send another
     `response` with the same nonce. After 5 wrong codes on one challenge the CA ends that exchange with
     `e.p.msg.cawg-cert-enroll.proofing-failed`.
   - `presentation`: enforce [presentation binding](#presentation-binding) and, with an offer, [evidence](#evidence).
   - `did`: the DID [lists](#checking-a-did) `request.body.key`. The CA resolves it now, whatever an earlier check found.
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
as the presentation challenge and `ca_did` as the audience (domain). With an offer the audience is
`didcomm:` followed by `ca_did`, and the request is the offer's own query: see [asking over DIDComm](cawg-cert-enrollment-manifest-1.0.md#asking-over-didcomm).
Before presenting, the wallet MUST check that they equal the nonce and the audience for the `ca_did` of the
challenge whose `ca-proof` it verified on this thread.

Require a verified holder proof covering that challenge, audience and presented
credential. Check issuer and type against the CA challenge, current validity and
active status, exact requested email (when `identifier` is one and there is no offer) and issuer-authenticated binding of the
credential subject to the presenting holder key. Reject bearer credentials.
The holder key may differ from the new CSR key. Require the CSR-signed response
to echo this nonce and this exact nested thread ID as `presentation_thid`.
Match the verified exchange and unchanged request to the pending record before
issuance. Reject missing, expired, reused or mismatched evidence with
`…proofing-failed`. Without an offer, consume the presentation and nonce atomically with issuance,
subject to exact retry recovery. With one, see [when evidence is consumed](#when-evidence-is-consumed).
A replacement requires fresh evidence.

### Evidence

These rules apply with an offer, on top of presentation binding. Also bind the pending record to the offer digest and `request_sha256`.

**Before presenting.** `request_sha256` is the unpadded base64url SHA-256 of JCS over the array of `data` objects of the
nested request's attachments, in order. The wallet MUST compare it with the request it received (`…proofing-failed`).
It MUST show the person what the CA will receive, what it keeps and for how long, and what becomes public. If a
credential can't be disclosed selectively, say that the CA gets all of it. The person can `decline` here before any evidence is sent.
The CA MUST ask only for what the offer needs.

**Kinds of evidence** *(proposed, [#16](https://github.com/decentralized-identity/cawg-certificate-policy/pull/16) and [#18](https://github.com/decentralized-identity/cawg-certificate-policy/pull/18))*. The offer marks each credential as one of these:

| Kind | Use |
|---|---|
| Identity evidence | Shows who the person is. It is a [mobile driver's licence or a government photo ID](#documents-on-the-cas-page), or the issuer is a government agency or an entity one has authorized to issue identity credentials, or verified the person itself under published, independently audited practices. |
| Supplementary evidence | Employment, membership, a qualification or an account. MUST NOT establish identity alone. |
| Enterprise RA authorization | An organization's signed statement that authorizes this kind of certificate for this person. |

- For identity evidence from an audited issuer, count its age from the date the issuer verified the person, not from the date of the credential or
  presentation. Refuse a credential whose date can't be determined, or whose issuer relied only on another credential.
- Identity evidence also needs a [presence check](#presence-check). An authorization or supplementary evidence doesn't.
- Every credential used as identity evidence or as an authorization, other than a document, MUST be bound to a holder key and have a way to check its status.
- An authorization names the organization, the person and each attribute the organization has validated, says expressly that it
  authorizes a sponsor-validated certificate, and has a signing and an expiry time. An ordinary employment credential isn't one.
  The CA MUST have confirmed the organization, its representative's authority and its signing key beforehand, through a
  reliable method of communication.

**One person** *(proposed, [#17](https://github.com/decentralized-identity/cawg-certificate-policy/pull/17))*. With more than one credential, the CA MUST establish that all of them describe the same person,
by the method the offer names. For credentials sent over DIDComm that is one holder key: each issuer bound its credential to the same key,
and the presentation proves control of it. A document is [linked](cawg-cert-enrollment-manifest-1.0.md#linking-a-document-to-other-credentials) by name and birth date, all of which must match. A matching name isn't enough, and neither is presenting everything together.
Refuse contradictory evidence (`…proofing-failed`).

#### When evidence is consumed

1. Accepting the `response` spends the challenge nonce. The CA keeps the verified result in the pending record.
2. Issuance consumes that result and the preview nonce atomically. Right before it, check the status of
   every credential again. Refuse a revoked one with `…proofing-failed` and an unknown one with `…status-unavailable`.
3. A decline, an expiry or a failure discards the result. It never carries over to another request. Records the CA must
   keep by law or policy remain. Tell the person that stopping here doesn't take back evidence already shared.

### `preview` (*signed*)
`type: …/preview`. Only with an offer, after the proofing has succeeded (for `enrollment`, after the fingerprint is confirmed).

```jsonc
{
  "thid": "<request id>",
  "expires_time": 1765300000,                // at most 24 h, and never past the operation deadline
  "body": {
    "nonce": "b64url(32 random bytes)",      // fresh, not the challenge's
    "offer": { "id": "…", "version": "1", "sha256": "…" },
    "presentation_thid": "<nested thread>",  // presentation
    "certificate": {
      "type": "sponsor",                     // "individual" | "sponsor" | "organization"
      "subject": [                           // every attribute, in order
        { "type": "commonName", "value": "Pat Example" },
        { "type": "organizationName", "value": "Example News" },
        { "type": "organizationIdentifier", "value": "…" },
        { "type": "title", "value": "Photographer" }
      ],
      "san": [ { "type": "uniformResourceIdentifier", "value": "did:web:b.example" } ],
      "eku": ["1.3.6.1.5.5.7.3.36"],
      "policies": ["1.3.6.1.4.1.…"],
      "not_before": "2026-12-09T00:00:00Z",
      "not_after": "2027-12-09T00:00:00Z"
    },
    "agreement": { "version": "2026-12", "sha256": "b64url(SHA-256 of the attached bytes)" }
  },
  "attachments": [
    { "id": "agreement", "media_type": "text/plain", "data": { "base64": "…" } },
    { "id": "ca-proof", … }                  // by a key of the challenge's ca_did
  ]
}
```

`certificate` lists every value that identifies the person, limits the use or sets the lifetime. SAN types are `rfc822Name`,
`uniformResourceIdentifier` and `directoryName`. The last has no `value`: it repeats the subject. The CA MUST NOT put
anything in it that the offer doesn't allow, or its own name as the subject's organization.

The wallet MUST verify the `ca-proof` with the `ca_did` of the challenge, the offer, the agreement's digest, that the certificate is what its own
[evaluation](cawg-cert-enrollment-manifest-1.0.md#evaluation) of the manifest gives (`…preview-mismatch`), and that an email
or DID appears only if it asked for it. Then it shows every value, marks them all as public, and shows the agreement.
On a wrong value the person declines and starts over.

If a value has to change, the CA sends a new `preview` with a new `id` and nonce. That cancels the earlier one, and an approval
of the earlier one gets `…preview-mismatch`. A new preview never keeps an earlier approval.

### `approval` (*signed*)
`type: …/approval`

```jsonc
{
  "thid": "<request id>",
  "body": {
    "nonce": "<the preview's>",
    "preview_sha256": "b64url(SHA-256(JCS(preview body)))"
  },
  "attachments": [ { "id": "proof", … } ]    // by body.key from the request
}
```

Sending it means the person says the information in the preview is correct, accepts the attached subscriber agreement, and approves
the certificate and its publication in what they sign. The wallet MUST NOT send it without that explicit approval. Only the
applicant's key signs it, also for a renewal. The digest covers the offer, the presentation thread, the certificate and the agreement.

The CA checks the proof, the nonce and that the digest is that of its latest preview (`…preview-mismatch`). It
keeps the approval with the agreement as the record of acceptance, and issues exactly the previewed certificate.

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
- the leaf has the profile's SAN, EKUs and key usage, and the SAN is the identity it asked for;
- with an offer, the leaf has exactly the subject attributes, SAN entries, EKUs, policy OIDs and validity of the
  approved preview, with nothing missing or added. Besides those it may have only the key usage, basic constraints, key identifiers and
  the CA's CRL, OCSP and issuer addresses.

Otherwise it sends a problem report (`…chain-mismatch`) and does not use the certificate. If the leaf has its key, it SHOULD
[`revoke`](#revoke-signed-either-party) it. It starts over with a new key.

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
`keyCompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`, …).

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

#### Changes after issuance

A certificate that names an organization is valid only while the affiliation lasts *(proposed, [#19](https://github.com/decentralized-identity/cawg-certificate-policy/pull/19))*.

- The organization, as enterprise RA, asks the CA to revoke within 5 days of the affiliation ending. The CA revokes
  within 5 days of learning of it, however it learns, with reason `affiliationChanged`.
- An organization can signal this by revoking its authorization credential. The CA MUST then check that status
  regularly and say how often in its practice statement. An unreachable status list isn't evidence that
  the affiliation has ended. It does block a new certificate.
- If the CA learns that a DID in the certificate no longer lists the key, or has been deactivated, the
  certificate is inaccurate and the same 5 days apply *(proposed, [#13](https://github.com/decentralized-identity/cawg-certificate-policy/pull/13) for LOA1 and [#20](https://github.com/decentralized-identity/cawg-certificate-policy/pull/20) for LOA2)*. The wallet SHOULD warn before the person
  removes that key from their DID document.
- If the CA learns that a [professional name](#professional-name) was never the person's, or misleads, the same applies.

### `decline`
`type: …/decline`. Body: `{ "reason"? }`. Either party abandons the enrollment, at any time before `issue`.
The CA then invalidates the pending request and nonce and issues nothing. After `issue`, use `revoke`.

### Errors (Report Problem 2.0)
`e.p.msg.cawg-cert-enroll.expired`, `…invalid-csr`, `…unsupported-key`, `…unsupported-profile`,
`…key-reused`, `…key-binding`, `…invalid-nonce`, `…enrollment-not-found`, `…proofing-failed`,
`…not-confirmed`, `…chain-mismatch`, `…renewal-refused`, `…ca-unverified`, `…status-unavailable`,
`…unsupported-offer`, `…offer-changed`, `…preview-mismatch`, `…did-mismatch`, `…did-unavailable`,
`…unexpected-message`. All have scope
`p` (the exchange ends) except a wrong email code (`e.m.…proofing-failed`, see `response`).

## Renewal

The applicant sends a new `request` with `renews` = the old serial. The new CSR MUST carry a new
key (`…key-reused`). In `response` it adds `prior-proof`: the same statement, signed by the old certificate's key.

Exclude both proofs as specified in the common table. Verify the old signature with the
leaf identified by `renews` and the new signature against the pending CSR. Bind the nonce
to that serial, CSR, offer (if any), profile, identifier, peer pair and thread. A missing or invalid proof
ends renewal with `…renewal-refused`. A wallet without the old key starts a fresh enrollment
without `renews`. Unknown old certificate status cannot authorize a renewal: refuse it with
`…status-unavailable`. Use the same code when the status of a presented credential is unknown.

A renewal is a new application that may reuse evidence. If the old certificate is unexpired, unrevoked and of the same
profile and identity, and the evidence is still within its age limit, the CA MAY skip
proofing (the `challenge` then has `method: "renewal"`), keep the old certificate's policy OID and issue with the same
identity. Otherwise require a fresh enrollment without renewal privileges.

- With an offer, an `identifier` that is the key differs from the old one because the key does. The identity is then that of the certificate
  in `renews`. A new `did:key` in the certificate MUST be the new key.
- A certificate that names only a `did:key` can't be renewed: a new key is another DID, so another identity (`…renewal-refused`). The person enrolls
  again, and [Sign-off](cawg-signoff-1.0.md#principal-identifier) then knows them by the new DID.
- Any other DID MUST already list the new key. The CA [checks](#checking-a-did) it again at every renewal: `method: "renewal"` never skips that.
- A renewal keeps a [professional name](#professional-name) only while both the identity and the name are within their age limit. Another name is another identity.
- Renewing a certificate that was issued under an offer needs an offer, with a new preview and approval. Anything that can end, such as an affiliation,
  an authorization or an accreditation, needs fresh proof.
- Count the age from the original check, never from an earlier renewal. Each CA sets its limit: the test CA one year from enrollment, as
  the payment covers a year; the example CA (`ca-example-cawg`) two years from the last proofing. A certificate meant to meet the policy
  can't use evidence older than 825 days, or 366 days for an individual *(proposed, [#12](https://github.com/decentralized-identity/cawg-certificate-policy/pull/12))*. A mailbox check
  can be at most 30 days old *(proposed, [#13](https://github.com/decentralized-identity/cawg-certificate-policy/pull/13))*. The example CA's limit is within the first and past the second.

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
| the certificate's email, or a DID that lists its key | the [principal identifier](cawg-signoff-1.0.md#principal-identifier): consent subject and grant `principal` |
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
- **Borrowed phone:** someone who knows the passcode of another person's phone could present their licence or credentials. The [presence check](#presence-check) is there for that.
- **Relayed document:** somebody could get another person to present their document, and their face, for a session that isn't theirs. The
  [page rules](#documents-on-the-cas-page) are there for that, not the fingerprint or the presence check. For a licence they rest on the bound web origin. A photo ID has no such binding, so
  a fake page that passes live video on is only countered by the warning and by detecting injected video.
- **Somebody else's stage name:** a real ID and a real face say nothing about who performs under a name. The [check](#professional-name) therefore needs evidence that the applicant doesn't
  control, and a link from that evidence to them. It is the weakest where the only link is an account, since accounts are sold and taken over.
- **Forged document:** a photo ID carries no signature. Examination over a camera misses good forgeries that an agent with the card in hand could find.
- **Invitation theft (`enrollment`, documents):** the invitation is single-use and short-lived, shown only in
  the enrolled person's browser session, and the person confirms the key fingerprint on that page.
- **Weak proofing:** `email-code` proves only mailbox control, and `did` only that a DID lists the key. Anyone can make a `did:key`. A CA that offers them marks such
  certificates with their own policy OIDs, and requesters that need more can refuse them.
- **Fake CA:** the `ca-proof` shows which domain asks, and the fingerprint in the email shows whose key the code is for.
  Both rely on the person comparing them, so `email-code` stays the weaker method.
- **Wrong CA:** the applicant checks the chain against roots it already trusts, not against what the
  CA says. A CA's DID document `roots` is a hint, not a trust anchor.
- **Correlation:** the pairwise `did:peer` is not in the certificate. The certificate does reveal its
  subject, any email or DID, and the key, and is public once used in a manifest. Leaving out the email doesn't
  unlink a person's files: the same certificate connects them. A person who wants separate pseudonyms needs a separate certificate, key and
  DID for each.
- **Key reuse:** one key, one certificate. The CA refuses to certify a key a second time, for anyone.
- **Changed certificate:** the approval covers the digest of the preview, and the wallet compares the leaf with it. A CA can't
  add a public value that the person hasn't seen without the wallet noticing.
- **Evidence:** the CA MUST NOT log raw presentations. It records the attributes, issuer, type, validity, verification date, the result of each
  check and how it established that the evidence describes one person. Checking a status list can tell its host that a credential
  is in use.
