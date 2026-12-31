import { useEffect, useState, type FormEvent } from "react";
import { api, date, useOutbox, type CaInfo, type Certificate, type Enrollment, type Invitation } from "./api";
import { Agree } from "./Agreement";
import { FlowShell, InvitationBox, usePoll } from "./Flow";

const STEPS = ["Email", "Verify", "Connect wallet", "Confirm key", "Certificate"];
const STEP_INDEX: Partial<Record<Enrollment["step"], number>> = { verify: 1, connect: 2, confirm: 3, issuing: 3, issued: 5 };

/** /enroll: start a web enrollment. */
export function EnrollStart() {
  const [email, setEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [ca, setCa] = useState<CaInfo | null>(null);
  const [accepted, setAccepted] = useState(false);
  useEffect(() => {
    api.ca().then(setCa, (err) => setError(String(err.message)));
  }, []);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ca || !accepted) return;
    setBusy(true);
    try {
      const { id } = await api.createEnrollment(email, ca.agreement.sha256);
      location.href = `/enroll/${id}`;
    } catch (err) {
      setError(String((err as Error).message));
      setBusy(false);
    }
  };
  return (
    <FlowShell eyebrow="CAWG Participant Certificate" title="Get your CAWG certificate" steps={STEPS} current={0}>
      <div className="layout">
        <div className="card">
          <h2>Which email goes in your certificate?</h2>
          <p className="lead">We'll send a code to check it's yours. Then you connect your wallet, which asks for the certificate.</p>
          {error && <div className="notice error">{error}</div>}
          <form onSubmit={submit}>
            <label htmlFor="email">Email</label>
            <input id="email" type="email" required autoFocus placeholder="you@example.com" value={email} onChange={(e) => setEmail(e.target.value)} />
            <OtherWays offered={!!ca?.offers.length} />
            <Agree ca={ca} what="My email address" checked={accepted} onChange={setAccepted} />
            <div className="actions">
              <button disabled={busy}>Continue</button>
            </div>
          </form>
        </div>
        <Summary />
      </div>
    </FlowShell>
  );
}

function OtherWays({ offered }: { offered: boolean }) {
  return (
    <p className="small muted" style={{ marginTop: 16 }}>
      The email becomes public in everything you sign. Rather not? <a href="/did">Use a DID</a>
      {offered && (
        <>
          , or <a href="/person">your name from a photo ID</a>, <a href="/person/professional-name">a stage name</a> or{" "}
          <a href="/person/autra">your AUTRA membership</a> (all simulated)
        </>
      )}
      .
    </p>
  );
}

/** /enroll/:id: verify, connect, confirm, done. */
export function EnrollPage({ id }: { id: string }) {
  const { data: e, error, setData } = usePoll(() => api.enrollment(id), 1500, [id]);
  const refresh = () => api.enrollment(id).then(setData);
  if (error && !e) {
    return (
      <FlowShell eyebrow="Enrollment" title="Enrollment not found">
        <div className="layout single">
          <div className="card">
            <p>{error}</p>
            <a className="button" href="/enroll">
              Start again
            </a>
          </div>
        </div>
      </FlowShell>
    );
  }
  if (!e) return null;
  return (
    <FlowShell eyebrow={e.email} title={e.step === "issued" ? "Your certificate is ready" : "Get your CAWG certificate"} steps={STEPS} current={STEP_INDEX[e.step]}>
      <div className="layout">
        <div>
          {e.step === "verify" && <Verify e={e} onDone={refresh} />}
          {e.step === "connect" && <Connect e={e} />}
          {e.step === "confirm" && <Confirm e={e} onDone={refresh} />}
          {e.step === "issuing" && (
            <div className="card">
              <h2>
                <span className="spinner" />
                Issuing your certificate
              </h2>
              <p className="lead">It's on its way to your wallet.</p>
            </div>
          )}
          {e.step === "issued" && e.certificate && <Issued id={e.id} cert={e.certificate} onRevoked={refresh} />}
        </div>
        <Summary e={e} />
      </div>
    </FlowShell>
  );
}

function Verify({ e, onDone }: { e: Enrollment; onDone: () => void }) {
  const outbox = useOutbox();
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState(false);
  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    try {
      await api.verifyCode(e.id, code);
      onDone();
    } catch (err) {
      setError(String((err as Error).message));
    }
  };
  return (
    <div className="card">
      <h2>Check your email</h2>
      <p className="lead">
        We sent a 6-digit code to <strong>{e.email}</strong>. It expires 24 hours after it was sent.
      </p>
      {outbox === true && (
        <div className="notice test">
          Example CA: no email is really sent. The code is in <a href="/outbox">Sent emails</a>.
        </div>
      )}
      {outbox === false && <p className="small muted">Not there? Check your spam folder, or send a new code.</p>}
      {error && <div className="notice error">{error}</div>}
      <form onSubmit={submit}>
        <label htmlFor="code">Verification code</label>
        <input id="code" className="code" type="text" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code" required value={code} onChange={(ev) => setCode(ev.target.value)} />
        <div className="actions">
          <button>Verify</button>
        </div>
      </form>
      <form
        className="inline"
        onSubmit={async (ev) => {
          ev.preventDefault();
          await api.resendCode(e.id).catch((err) => setError(String(err.message)));
          setSent(true);
        }}
      >
        <span className="muted small">{sent ? "A new code is on its way." : "Didn't get it?"}</span>
        <button className="link">Send a new code</button>
      </form>
    </div>
  );
}

function Connect({ e }: { e: Enrollment }) {
  const [invitation, setInvitation] = useState<Invitation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const create = () =>
    api
      .enrollmentInvitation(e.id)
      .then((i) => (setInvitation(i), setError(null)))
      .catch((err) => setError(String(err.message)));
  useEffect(() => {
    create();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [e.id]);
  return (
    <div className="card">
      <h2>Connect your wallet</h2>
      <p className="lead">
        Your mailbox is verified. Now your wallet asks for the certificate: it sends a request for its key and signs our challenge.
      </p>
      {e.error && (
        <div className="notice error">
          The last attempt stopped: {e.error}. Here's a new invitation.
        </div>
      )}
      {error && <div className="notice error">{error}</div>}
      {invitation && <InvitationBox invitation={invitation} />}
      <div className="actions">
        <button className="secondary" onClick={create}>
          New invitation
        </button>
      </div>
    </div>
  );
}

/** `onRefuse` is what "No" does, instead of a new invitation. */
export function Confirm({ e, onDone, onRefuse }: { e: Enrollment; onDone: () => void; onRefuse?: () => Promise<unknown> }) {
  const [error, setError] = useState<string | null>(null);
  return (
    <div className="card">
      <h2>Is this your wallet's key?</h2>
      <p className="lead">A wallet connected and proved it holds this key. Your wallet should show the same fingerprint.</p>
      <div className="fingerprint">{e.fingerprint}</div>
      <p className="small muted mono">{e.pending_key}</p>
      <div className="notice">
        Only confirm if your wallet shows <strong>{e.fingerprint}</strong>. If it doesn't, someone else may have used your invitation.
      </div>
      {error && <div className="notice error">{error}</div>}
      <div className="actions">
        <button
          className="secondary"
          onClick={() =>
            (onRefuse ? onRefuse() : api.enrollmentInvitation(e.id).then(onDone))
              .catch((err) => setError(String(err.message)))
          }
        >
          No, start over
        </button>
        <button
          onClick={() =>
            api
              .confirm(e.id, e.fingerprint ?? "")
              .then(onDone)
              .catch((err) => setError(String(err.message)))
          }
        >
          Yes, it matches
        </button>
      </div>
    </div>
  );
}

/** `code` revokes the certificate once this page is gone. */
export function Issued({ id, cert, code, onRevoked }: { id: string; cert: Certificate; code?: string | null; onRevoked: () => void }) {
  return (
    <div className="card">
      <div className={`big-icon${cert.revoked ? "" : " ok"}`}>{cert.revoked ? "×" : "✓"}</div>
      <h2>{cert.revoked ? "This certificate was revoked" : "Your wallet has its certificate"}</h2>
      <p className="lead">
        {cert.revoked
          ? `Revoked on ${date(cert.revoked.at)} (${cert.revoked.reason}). It's in our revocation list.`
          : cert.subject
            ? "It was delivered over DIDComm. It's a test certificate: the checks behind the name were simulated. Services that identify people by email don't accept it yet."
            : "It was delivered over DIDComm. Your wallet can now sign CAWG identity assertions with it."}
      </p>
      <CertCard cert={cert} />
      {code && (
        <>
          <h3>Save your revocation code</h3>
          <p>
            This page is gone when you close the browser. If you lose your key after that, only this code can revoke the certificate, at{" "}
            <a href="/revoke">{location.host}/revoke</a>. We can't send it to you again. Anyone who has it can revoke the certificate, but do nothing else.
          </p>
          <div className="fingerprint">{code}</div>
        </>
      )}
      <details className="pem">
        <summary>Certificate chain (PEM)</summary>
        <pre className="agreement">{cert.chain_pem}</pre>
      </details>
      <div className="actions">
        {!cert.revoked && (
          <button
            className="secondary"
            onClick={async () => {
              if (confirm("Revoke this certificate? Signatures made with it will no longer validate as current.")) {
                await api.revoke(id);
                onRevoked();
              }
            }}
          >
            Lost your key? Revoke
          </button>
        )}
        <a className="button" href={`/api/enrollments/${id}/chain.pem`}>
          Download chain
        </a>
      </div>
    </div>
  );
}

function CertCard({ cert }: { cert: Certificate }) {
  return (
    <div className="cert-card">
      <div className="cert-head">
        <span className="brand">
          <img src="/logo.svg" alt="" />
          NotSSL
        </span>
        <span className="cert-level" style={cert.revoked ? { background: "var(--red)" } : undefined}>
          {cert.revoked ? "REVOKED" : cert.subject ? "TEST" : cert.profile === "agent" ? "AGENT" : "CAWG"}
        </span>
      </div>
      <div className="cert-title">{cert.profile === "agent" ? "CAWG Agent Certificate" : "CAWG Identity Certificate"}</div>
      <dl className="cert-fields">
        <dt>Subject</dt>
        <dd>{cert.subject ?? cert.identifier}</dd>
        <dt>Key</dt>
        <dd>Ed25519 · {cert.key.slice(0, 20)}…</dd>
        <dt>Serial</dt>
        <dd>{cert.serial}</dd>
        <dt>Proofing</dt>
        <dd>
          {cert.policy_label} · {cert.policy.slice(0, 14)}…
        </dd>
        {cert.level && (
          <>
            <dt>Level</dt>
            <dd>{cert.level}</dd>
          </>
        )}
        <dt>Valid</dt>
        <dd>
          {date(cert.issued)} → {date(cert.not_after)}
        </dd>
      </dl>
      <div className="cert-foot">{cert.revoked ? `✗ Revoked: ${cert.revoked.reason}` : cert.acked ? "● Delivered to the wallet" : "● Issued"}</div>
    </div>
  );
}

function Summary({ e }: { e?: Enrollment }) {
  const checks: [string, boolean][] = [
    ["Email entered", !!e],
    ["Mailbox verified", !!e?.verified],
    ["Wallet proved its key", !!e?.fingerprint || !!e?.certificate],
    ["Key confirmed here", e?.step === "issuing" || !!e?.certificate],
    ["Certificate issued", !!e?.certificate],
  ];
  return (
    <aside className="card summary">
      <h3>Your certificate</h3>
      <div className="product">
        <img src="/logo.svg" alt="" />
        <div>
          <strong>CAWG Participant Certificate</strong>
          <span className="small muted">Web enrollment</span>
        </div>
      </div>
      <dl className="lines">
        <dt>Email</dt>
        <dd>{e?.email ?? "—"}</dd>
        <dt>Key</dt>
        <dd>Ed25519, in your wallet</dd>
        <dt>Delivery</dt>
        <dd>DIDComm v2</dd>
        <dt>Valid for</dt>
        <dd>1 year</dd>
      </dl>
      <div className="total">
        <span>Total</span>
        <span>$0.00</span>
      </div>
      <h3 className="checks-title">Progress</h3>
      <ul className="checks progress">
        {checks.map(([label, done]) => (
          <li key={label} className={done ? "done" : ""}>
            {label}
          </li>
        ))}
      </ul>
      <p className="help">
        Prefer to do it all in your wallet? <a href="/wallet">Enroll with an email code</a>.
      </p>
    </aside>
  );
}
