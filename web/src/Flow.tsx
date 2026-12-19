import { useEffect, useState, type ReactNode } from "react";
import { useOutbox, type Invitation } from "./api";

/** The page frame NotSSL's enrollment pages use: top bar, slim nav, a
 * navy band with the title (and a stepper), the page, and a slim footer. */
export function FlowShell(props: { title: string; eyebrow: string; steps?: string[]; current?: number; children: ReactNode }) {
  const outbox = useOutbox();
  useEffect(() => {
    document.title = `${props.title} · NotSSL Example`;
  }, [props.title]);
  return (
    <>
      <div className="topbar">
        <div className="wrap">
          <strong>Example CA.</strong> NotSSL Example is not a real certificate authority; it shows CAWG certificate enrollment over
          DIDComm v2.
        </div>
      </div>
      <header className="nav">
        <div className="wrap">
          <a className="brand" href="/">
            <img src="/logo.svg" alt="" />
            NotSSL
          </a>
          <span className="nav-help">
            <a href="/certificates">Issued certificates</a> · <a href="/wallet">Enroll from your wallet</a>
          </span>
        </div>
      </header>
      <section className="band">
        <div className="wrap">
          <span className="eyebrow">{props.eyebrow}</span>
          <h1>{props.title}</h1>
          {props.steps && <Stepper steps={props.steps} current={props.current ?? 0} />}
        </div>
      </section>
      <div className="wrap">{props.children}</div>
      <footer className="footer">
        <div className="wrap">
          <span>© NotSSL Example. Certificates are for testing only.</span>
          <nav>
            <a href="/.well-known/did.json">CA DID</a>
            <a href="/ca.pem">Root</a>
            <a href="/crl">CRL</a>
            <a href="/certificates">Certificates</a>
            {outbox && <a href="/outbox">Sent emails</a>}
          </nav>
        </div>
      </footer>
    </>
  );
}

function Stepper({ steps, current }: { steps: string[]; current: number }) {
  return (
    <ol className="stepper" style={{ gridTemplateColumns: `repeat(${steps.length}, 1fr)` }}>
      {steps.map((s, i) => (
        <li key={s} className={i < current ? "done" : i === current ? "now" : ""}>
          <span className="dot">{i < current ? "✓" : i + 1}</span>
          {s}
        </li>
      ))}
    </ol>
  );
}

/** A DIDComm invitation: QR code, link, and the test wallet's command. */
export function InvitationBox({ invitation, command }: { invitation: Invitation; command: string }) {
  const [copied, setCopied] = useState(false);
  const left = useCountdown(invitation.expires);
  return (
    <div className="invite">
      <div className="qr" dangerouslySetInnerHTML={{ __html: invitation.qr_svg }} />
      <div>
        <p className="small muted">
          Scan with your DIDComm wallet, or paste the link into it. It works once, for one wallet, and expires in {left}.
        </p>
        <div className="copy-row">
          <input type="text" readOnly value={invitation.url} onFocus={(e) => e.target.select()} />
          <button
            className="secondary"
            onClick={() => {
              navigator.clipboard.writeText(invitation.url);
              setCopied(true);
            }}
          >
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
        <p className="small muted" style={{ marginTop: 16 }}>
          No wallet? Use the test wallet in this CA's repository:
        </p>
        <pre className="cmd">{command}</pre>
      </div>
    </div>
  );
}

function useCountdown(until: number) {
  const [now, setNow] = useState(Date.now() / 1000);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(t);
  }, []);
  const s = Math.max(0, Math.round(until - now));
  return s === 0 ? "no time: it has expired" : `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** Calls `load` now and every `ms` until unmounted. */
export function usePoll<T>(load: () => Promise<T>, ms: number, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    const tick = () =>
      load()
        .then((d) => live && (setData(d), setError(null)))
        .catch((e) => live && setError(String(e.message ?? e)));
    tick();
    const t = setInterval(tick, ms);
    return () => {
      live = false;
      clearInterval(t);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return { data, error, setData };
}
