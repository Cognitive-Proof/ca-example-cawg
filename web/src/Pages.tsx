import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, dateTime, date, useOutbox, type CaInfo, type Invitation } from "./api";
import { Agree } from "./Agreement";
import { FlowShell, InvitationBox, usePoll } from "./Flow";

/** /wallet: a public invitation for email-code enrollment, agents,
 * renewal and revocation. */
export function WalletPage() {
  const [invitation, setInvitation] = useState<Invitation | null>(null);
  const [ca, setCa] = useState<CaInfo | null>(null);
  const [accepted, setAccepted] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [caError, setCaError] = useState<string | null>(null);
  const latest = useRef(0);
  // The invitation shown always goes with the box: the last one goes away at
  // once, and only the answer to the latest request counts
  const create = (agreement?: string) => {
    const asked = ++latest.current;
    setInvitation(null);
    setError(null);
    api.publicInvitation(agreement).then(
      (i) => asked === latest.current && setInvitation(i),
      (err) => asked === latest.current && setError(String(err.message)),
    );
  };
  useEffect(() => {
    create();
    api.ca().then(setCa, (err) => setCaError(String(err.message)));
  }, []);
  return (
    <FlowShell eyebrow="CAWG Certificate Enrollment 1.0" title="Enroll from your wallet">
      <div className="layout">
        <div>
          <div className="card">
            <h2>Connect your wallet</h2>
            <p className="lead">
              Your wallet sends a request and NotSSL answers with a challenge. Which proofing it gets depends on what it asks for.
            </p>
            <Agree
              ca={ca}
              what="My email address or DID"
              checked={accepted}
              onChange={(yes) => {
                setAccepted(yes);
                create(yes ? ca?.agreement.sha256 : undefined);
              }}
            />
            <p className="small muted" style={{ margin: "12px 0 18px" }}>Accept it to get a certificate for a person. A service's agent or a revocation doesn't need it.</p>
            {(error ?? caError) && <div className="notice error">{error ?? caError}</div>}
            {invitation && <InvitationBox key={invitation.id} invitation={invitation} />}
            <div className="actions">
              <button className="secondary" onClick={() => create(accepted ? ca?.agreement.sha256 : undefined)}>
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

/** /certificates: everything this CA issued, but not to whom. */
export function CertificatesPage() {
  const { data: certs } = usePoll(api.certificates, 4000);
  const [ca, setCa] = useState<CaInfo | null>(null);
  useEffect(() => {
    api.ca().then(setCa);
  }, []);
  return (
    <FlowShell eyebrow="Transparency" title="Issued certificates">
      <div className="layout">
        <div>
          <div className="card">
            <h2>Every certificate NotSSL Example issued</h2>
            <p className="lead">Revoked certificates are in the CRL. The list doesn't say whose a certificate is.</p>
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th>Serial</th>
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
                    <tr key={c.serial}>
                      <td className="mono">{c.serial}</td>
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
        </div>
        <CaCard ca={ca} />
      </div>
    </FlowShell>
  );
}

/** /revoke: for a verified person who lost the key and closed the browser. */
export function RevokePage() {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<{ serial: string; already: boolean } | null>(null);
  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setDone(await api.revokeWithCode(code));
    } catch (err) {
      setError(String((err as Error).message));
    }
    setBusy(false);
  };
  return (
    <FlowShell eyebrow="Lost your key?" title="Revoke your certificate">
      <div className="layout single">
        <div className="card">
          {done ? (
            <>
              <h2>{done.already ? "This certificate was already revoked" : "Your certificate is revoked"}</h2>
              <p className="lead">It's in our revocation list. Its serial number is:</p>
              <p className="mono">{done.serial}</p>
            </>
          ) : (
            <>
              <h2>Enter your revocation code</h2>
              <p className="lead">
                We showed it with a certificate from an ID, professional name or AUTRA card. Revoking can't be undone: you'd need a new certificate.
              </p>
              {error && <div className="notice error">{error}</div>}
              <form onSubmit={submit}>
                <label htmlFor="revocation-code">Revocation code</label>
                <input id="revocation-code" type="text" className="mono" required autoComplete="off" spellCheck={false} placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" value={code} onChange={(ev) => setCode(ev.target.value)} />
                <div className="actions">
                  <button disabled={busy}>Revoke the certificate</button>
                </div>
              </form>
              <p className="help">
                A certificate for your email? Revoke it from the page where you enrolled. If you still have the key, your wallet can revoke any certificate.
              </p>
            </>
          )}
        </div>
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
        </div>
      </div>
    </FlowShell>
  );
}
