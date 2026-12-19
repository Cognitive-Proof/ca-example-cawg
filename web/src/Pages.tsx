import { useEffect, useState } from "react";
import { api, dateTime, date, sh, useOutbox, type CaInfo, type Invitation } from "./api";
import { CertCard } from "./Enroll";
import { FlowShell, InvitationBox, usePoll } from "./Flow";

/** /wallet: a public invitation for email-code enrollment, agents,
 * renewal and revocation. */
export function WalletPage() {
  const [invitation, setInvitation] = useState<Invitation | null>(null);
  const [ca, setCa] = useState<CaInfo | null>(null);
  const create = () => api.publicInvitation().then(setInvitation);
  useEffect(() => {
    create();
    api.ca().then(setCa);
  }, []);
  const url = invitation ? sh(invitation.url) : "";
  const root = ca ? ` --root ${ca.root_fingerprint}` : "";
  const command = `cargo run --bin enroll-wallet -- enroll \\\n  --invitation ${url} \\\n  --email you@example.com${root}`;
  return (
    <FlowShell eyebrow="CAWG Certificate Enrollment 1.0" title="Enroll from your wallet">
      <div className="layout">
        <div>
          <div className="card">
            <h2>Connect your wallet</h2>
            <p className="lead">
              Your wallet sends a request and NotSSL answers with a challenge. Which proofing it gets depends on what it asks for.
            </p>
            {invitation && <InvitationBox invitation={invitation} command={command} />}
            <div className="actions">
              <button className="secondary" onClick={create}>
                New invitation
              </button>
            </div>
          </div>
          <div className="card">
            <h2>What your wallet can do here</h2>
            <div className="methods">
              <div className="method">
                <strong>Email code</strong>
                <p>A person's certificate. We email a code to the address in the request; your wallet sends it back.</p>
              </div>
              <div className="method">
                <strong>Agent (did:web)</strong>
                <p>A service's certificate. Your did:web document must list the key as an assertion method.</p>
              </div>
              <div className="method">
                <strong>Renew</strong>
                <p>Sign with the old key and the new one. No new proofing while the old certificate is valid.</p>
              </div>
              <div className="method">
                <strong>Revoke</strong>
                <p>Send a revoke signed by the certificate's key. It's in the CRL at once.</p>
              </div>
            </div>
            <p className="small muted" style={{ marginTop: 18 }}>
              With the test wallet (one invitation per command):
            </p>
            <pre className="cmd">{`# a service's agent key (prints a did.json to publish at the origin first)
cargo run --bin enroll-wallet -- did-doc --key agent.pem --origin https://service.example
cargo run --bin enroll-wallet -- enroll --invitation ${url || "<url>"} --agent did:web:service.example --key agent.pem

# renew with a new key
cargo run --bin enroll-wallet -- renew --invitation <url> --email you@example.com \\
  --serial <serial> --old-key wallet/key.pem --key wallet/key2.pem

# revoke
cargo run --bin enroll-wallet -- revoke --invitation <url> --serial <serial> --key wallet/key2.pem`}</pre>
            <p className="help">
              Want a higher-assurance certificate? <a href="/enroll">Use web enrollment</a> instead.
            </p>
          </div>
        </div>
        <CaCard ca={ca} />
      </div>
    </FlowShell>
  );
}

function CaCard({ ca }: { ca: CaInfo | null }) {
  return (
    <aside className="card summary">
      <h3>This CA</h3>
      {ca && (
        <dl className="kv">
          <dt>DID</dt>
          <dd className="mono">{ca.did}</dd>
          <dt>Root</dt>
          <dd className="mono">{ca.root_fingerprint}</dd>
          <dt>Protocol</dt>
          <dd className="mono">{ca.protocol}</dd>
          <dt>Issued</dt>
          <dd>
            {ca.issued} ({ca.revoked} revoked)
          </dd>
        </dl>
      )}
      <h3 className="checks-title">Certificate policies</h3>
      <ul className="checks">
        {ca?.policies.map((p) => (
          <li key={p.oid}>
            <strong>{p.label}</strong>
            <div className="mono">{p.oid}</div>
          </li>
        ))}
      </ul>
      <p className="help">
        <a href="/ca.pem">Root certificate</a> · <a href="/crl">CRL</a> · <a href="/.well-known/did.json">DID document</a>
      </p>
    </aside>
  );
}

/** /certificates: everything this CA issued. */
export function CertificatesPage() {
  const { data: certs } = usePoll(api.certificates, 4000);
  const [ca, setCa] = useState<CaInfo | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => {
    api.ca().then(setCa);
  }, []);
  const shown = certs?.find((c) => c.serial === open);
  return (
    <FlowShell eyebrow="Transparency" title="Issued certificates">
      <div className="layout">
        <div>
          <div className="card">
            <h2>Every certificate NotSSL Example issued</h2>
            <p className="lead">Revoked certificates are in the CRL. Select a row to see the certificate.</p>
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th>Subject</th>
                    <th>Proofing</th>
                    <th>Issued</th>
                    <th>Expires</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {certs?.length === 0 && (
                    <tr>
                      <td colSpan={5} className="muted">
                        None yet. <a href="/enroll">Get the first one</a>.
                      </td>
                    </tr>
                  )}
                  {certs?.map((c) => (
                    <tr key={c.serial} onClick={() => setOpen(c.serial)} style={{ cursor: "pointer" }}>
                      <td>
                        {c.identifier}
                        <div className="mono muted">{c.serial}</div>
                      </td>
                      <td>{c.method === "renewal" ? `Renewal (${c.policy_label})` : c.policy_label}</td>
                      <td>{date(c.issued)}</td>
                      <td>{date(c.not_after)}</td>
                      <td>
                        {c.revoked ? (
                          <span className="badge fail">Revoked · {c.revoked.reason}</span>
                        ) : c.acked ? (
                          <span className="badge ok">Active</span>
                        ) : (
                          <span className="badge">Not acknowledged</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          {shown && (
            <div className="card">
              <CertCard cert={shown} />
              <details className="pem">
                <summary>Certificate chain (PEM)</summary>
                <pre className="agreement">{shown.chain_pem}</pre>
              </details>
              <div className="actions">
                <a className="button" href={`/api/certificates/${shown.serial}/chain.pem`}>
                  Download chain
                </a>
              </div>
            </div>
          )}
        </div>
        <CaCard ca={ca} />
      </div>
    </FlowShell>
  );
}

/** /outbox: the emails this example would have sent. */
export function OutboxPage() {
  const outbox = useOutbox();
  if (outbox === false) {
    return (
      <FlowShell eyebrow="Example CA" title="Sent emails">
        <div className="layout single">
          <div className="card">
            <h2>No public outbox</h2>
            <p className="lead">This CA sends real email, so the messages it sends aren't shown here. Look for the code in your inbox.</p>
          </div>
        </div>
      </FlowShell>
    );
  }
  return outbox ? <Outbox /> : null;
}

function Outbox() {
  const { data: emails } = usePoll(api.outbox, 2000);
  return (
    <FlowShell eyebrow="Example CA" title="Sent emails">
      <div className="layout single">
        <div className="card">
          <h2>Outbox</h2>
          <p className="lead">This example doesn't send email. Every message it would have sent is here, newest first.</p>
          {emails?.length === 0 && <p className="muted">Nothing sent yet.</p>}
          {emails?.map((m, i) => (
            <div className="email" key={i}>
              <div className="row">
                <strong>{m.subject}</strong>
                <span className="small muted">{dateTime(m.sent_at)}</span>
              </div>
              <div className="small muted">To {m.to}</div>
              <pre>{m.body}</pre>
            </div>
          ))}
        </div>
      </div>
    </FlowShell>
  );
}

/** /oob?_oob=…: what a browser shows for an invitation link. */
export function OobPage() {
  const raw = new URLSearchParams(location.search).get("_oob");
  let invitation: unknown = null;
  try {
    invitation = raw ? JSON.parse(atob(raw.replace(/-/g, "+").replace(/_/g, "/"))) : null;
  } catch {
    invitation = null;
  }
  return (
    <FlowShell eyebrow="DIDComm v2" title="Open this in your wallet">
      <div className="layout single">
        <div className="card">
          <h2>This is a DIDComm invitation</h2>
          <p className="lead">
            It's meant for a wallet, not a browser. Paste this page's address into your DIDComm wallet, or scan the QR code on the page that
            showed it.
          </p>
          {invitation ? <pre className="agreement">{JSON.stringify(invitation, null, 2)}</pre> : <div className="notice error">This link has no invitation.</div>}
          <p className="small muted" style={{ marginTop: 16 }}>
            With the test wallet:
          </p>
          <pre className="cmd">{`cargo run --bin enroll-wallet -- enroll --invitation ${sh(location.href)} --email you@example.com`}</pre>
        </div>
      </div>
    </FlowShell>
  );
}
