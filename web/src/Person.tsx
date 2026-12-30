import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, sh, type CaInfo, type Enrollment, type IdDocument, type Invitation } from "./api";
import { Confirm, Issued } from "./Enroll";
import { FlowShell, InvitationBox, usePoll } from "./Flow";

const STEPS = ["ID", "Presence", "Connect wallet", "Confirm key", "Approve", "Certificate"];
const STEP_INDEX: Partial<Record<Enrollment["step"], number>> = { document: 0, presence: 1, connect: 2, confirm: 3, issuing: 4, issued: 6 };
const KINDS: Record<string, string> = { passport: "Passport", "driving-licence": "Driving licence", "identity-card": "Identity card" };

function Simulated() {
  return (
    <div className="notice test">
      <strong>Simulated.</strong> The IDs are made up and nothing about you is checked. Your camera isn't used, and there is nowhere to enter
      your own details.
    </div>
  );
}

/** /person: what the offer is, before anything is asked. */
export function PersonStart() {
  const [ca, setCa] = useState<CaInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api.ca().then(setCa, (e) => setError(String(e.message)));
  }, []);
  const start = async () => {
    setBusy(true);
    try {
      const { id } = await api.createPerson();
      location.href = `/person/${id}`;
    } catch (e) {
      setError(String((e as Error).message));
      setBusy(false);
    }
  };
  const offer = ca?.offer;
  return (
    <FlowShell eyebrow="Verified person" title="Get a certificate with your name">
      <div className="layout single">
        <div className="card">
          {error && <div className="notice error">{error}</div>}
          {ca && !offer && <p>This CA doesn't offer certificates for a verified person.</p>}
          {offer && (
            <>
              <h2>{offer.title}</h2>
              <p className="lead">
                {new URL(ca.origin).host} checks a government photo ID and that you're the person on it. Then it certifies a key in your wallet.
              </p>
              <Simulated />
              <h3>What everyone can see</h3>
              <ul className="bullets">
                <li>
                  <strong>Your given and family name</strong>, as your ID has them. They're in every file you sign, and can't be taken back from files
                  you've shared.
                </li>
                <li>
                  <strong>The certificate's dates.</strong> It lasts {offer.max_days} days, or until your ID expires if that's sooner.
                </li>
                <li>This CA also lists every certificate it issues on a public page.</li>
              </ul>
              <h3>What only the CA sees</h3>
              <ul className="bullets">
                <li>The ID's type, issuer, number and dates, and how the checks went. No email is asked for.</li>
                <li>{offer.records}</li>
              </ul>
              <p className="small">
                <a href={offer.agreement}>Subscriber agreement</a> · <a href="/person/practices">How the checks work</a>
              </p>
              <div className="actions">
                <button onClick={start} disabled={busy}>
                  Start
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </FlowShell>
  );
}

/** /person/:id: the ID, the presence check, the wallet. */
export function PersonPage({ id }: { id: string }) {
  const { data: e, error, setData } = usePoll(() => api.enrollment(id), 1500, [id]);
  const refresh = () => api.enrollment(id).then(setData);
  const person = e?.person;
  if (!e || !person) {
    if (!error) return null;
    return (
      <FlowShell eyebrow="Verified person" title="Nothing to show here">
        <div className="layout single">
          <div className="card">
            <p>This only opens in the browser that started it, while that browser stays open.</p>
            <a className="button" href="/person">
              Start again
            </a>
          </div>
        </div>
      </FlowShell>
    );
  }
  const step = STEP_INDEX[e.step];
  return (
    <FlowShell
      eyebrow={person.name ?? "Verified person"}
      title={e.step === "issued" ? "Your certificate is ready" : "Get a certificate with your name"}
      steps={step === undefined ? undefined : STEPS}
      current={step}
    >
      <div className="layout single">
        <div>
          {e.step === "document" && <ChooseDocument e={e} onDone={refresh} />}
          {e.step === "presence" && person.document && <PresenceStep id={e.id} document={person.document} onDone={refresh} />}
          {e.step === "connect" && <ConnectWallet e={e} />}
          {e.step === "confirm" && <Confirm e={e} onDone={refresh} onRefuse={() => api.abandon(e.id).then(refresh)} />}
          {e.step === "issuing" && (
            <div className="card">
              <h2>
                <span className="spinner" />
                Approve it in your wallet
              </h2>
              <p className="lead">
                Your wallet now shows the exact certificate, for <strong>{person.name}</strong>, and the agreement. Nothing is issued until you approve
                both there.
              </p>
              <Stop id={e.id} onDone={refresh} />
            </div>
          )}
          {e.step === "issued" && e.certificate && <Issued id={e.id} cert={{ ...e.certificate, subject: person.name }} onRevoked={refresh} />}
          {e.step === "failed" && (
            <div className="card">
              <div className="big-icon">×</div>
              <h2>No certificate was issued</h2>
              <p className="lead">
                It stopped: {e.error ?? "the checks weren't passed"}. The result of the checks was deleted, so a new try starts with the ID.
              </p>
              <div className="actions">
                <a className="button" href="/person">
                  Start again
                </a>
              </div>
            </div>
          )}
        </div>
      </div>
    </FlowShell>
  );
}

function Details({ document: d }: { document: IdDocument }) {
  const rows: [string, ReactNode][] = [
    ["Document", KINDS[d.type] ?? d.type],
    ["Given name", d.given_name],
    ["Family name", d.family_name],
    ["Issued by", `${d.issuing_authority} (${d.jurisdiction})`],
    ["Number", d.document_number],
    ["Valid", `${d.issue_date} to ${d.expiry_date}`],
  ];
  return (
    <dl className="kv">
      {rows.map(([label, value]) => (
        <div key={label} style={{ display: "contents" }}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function ChooseDocument({ e, onDone }: { e: Enrollment; onDone: () => void }) {
  const specimens = e.person?.specimens ?? [];
  const [chosen, setChosen] = useState("");
  const [error, setError] = useState<string | null>(null);
  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    setError(null);
    try {
      await api.checkDocument(e.id, chosen);
      onDone();
    } catch (err) {
      setError(String((err as Error).message));
    }
  };
  return (
    <div className="card">
      <h2>Show your government photo ID</h2>
      <p className="lead">A real CA would look at your ID live, through your camera. Here, choose a specimen.</p>
      <Simulated />
      <div className="notice">
        This ID will be used for a certificate that signs in that person's name. If somebody else asked you to do this, stop.
      </div>
      {error && <div className="notice error">{error}</div>}
      <form onSubmit={submit}>
        <fieldset className="choices">
          <legend>Specimen ID</legend>
          {specimens.map(({ id, document: d }) => (
            <label className="choice" key={id}>
              <input type="radio" name="specimen" value={id} required checked={chosen === id} onChange={() => setChosen(id)} />
              <span>
                <strong>
                  {d.given_name} {d.family_name}
                </strong>
                <span>
                  {KINDS[d.type]}, {d.issuing_authority}. Expires {d.expiry_date}.
                </span>
              </span>
            </label>
          ))}
        </fieldset>
        <div className="actions">
          <button>Check this ID</button>
        </div>
      </form>
    </div>
  );
}

function PresenceStep({ id, document, onDone }: { id: string; document: IdDocument; onDone: () => void }) {
  const [confirmed, setConfirmed] = useState(false);
  const [method, setMethod] = useState("");
  const [consent, setConsent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const check = async (matches: boolean) => {
    setError(null);
    try {
      await api.checkPresence(id, { method, face_consent: method === "face" && consent, values_confirmed: confirmed, matches });
      onDone();
    } catch (err) {
      setError(String((err as Error).message));
    }
  };
  const ready = confirmed && (method === "agent" || (method === "face" && consent));
  return (
    <div className="card">
      <h2>Is this you?</h2>
      <p className="lead">First check what was read from the ID. Then you're compared with its photo.</p>
      <Details document={document} />
      <label className="choice" style={{ marginTop: 18 }}>
        <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
        <span>These details match the ID.</span>
      </label>
      <fieldset className="choices">
        <legend>How should you be compared with the photo?</legend>
        <label className="choice">
          <input type="radio" name="method" checked={method === "agent"} onChange={() => setMethod("agent")} />
          <span>
            <strong>By a person</strong>
            <span>Someone trained compares you by live video.</span>
          </span>
        </label>
        <label className="choice">
          <input type="radio" name="method" checked={method === "face"} onChange={() => setMethod("face")} />
          <span>
            <strong>Automatically</strong>
            <span>Software compares your face. The images are deleted within 24 hours.</span>
          </span>
        </label>
      </fieldset>
      {method === "face" && (
        <label className="choice" style={{ marginTop: 12 }}>
          <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} />
          <span>I agree to the facial comparison, for this check only. I can choose a person instead.</span>
        </label>
      )}
      <Simulated />
      {error && <div className="notice error">{error}</div>}
      <div className="actions">
        <button className="secondary" disabled={!ready} onClick={() => check(false)}>
          Simulate: someone else
        </button>
        <button disabled={!ready} onClick={() => check(true)}>
          Simulate: it's them
        </button>
      </div>
    </div>
  );
}

function ConnectWallet({ e }: { e: Enrollment }) {
  const [invitation, setInvitation] = useState<Invitation | null>(null);
  const [ca, setCa] = useState<CaInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const asked = useRef(false);
  const create = () =>
    api
      .enrollmentInvitation(e.id)
      .then((i) => (setInvitation(i), setError(null)))
      .catch((err) => setError(String(err.message)));
  useEffect(() => {
    if (asked.current) return;
    asked.current = true;
    if (!e.person?.requested) create();
    api.ca().then(setCa);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const command =
    invitation && ca?.offer
      ? `cargo run --bin enroll-wallet -- enroll \\\n  --invitation ${sh(invitation.url)} \\\n  --offer ${sh(ca.offer.id)} \\\n  --root ${ca.root_fingerprint}`
      : "";
  return (
    <div className="card">
      <h2>Connect your wallet</h2>
      <p className="lead">The checks passed. Your wallet makes a new key and asks for its certificate.</p>
      <div className="notice">Use this in your own wallet only. Anyone you give it to could get a certificate in your name.</div>
      {error && <div className="notice error">{error}</div>}
      {invitation && !e.person?.requested && <InvitationBox invitation={invitation} command={command} />}
      {e.person?.requested && (
        <p>
          <span className="spinner" /> A wallet is connecting.
        </p>
      )}
      <Stop id={e.id} onDone={() => location.reload()} />
    </div>
  );
}

function Stop({ id, onDone }: { id: string; onDone: () => void }) {
  return (
    <div className="actions">
      <button className="secondary" onClick={() => api.abandon(id).then(onDone)}>
        Stop and delete the checks
      </button>
    </div>
  );
}

/** /person/practices: what the offer's links point to. */
export function PracticesPage() {
  return (
    <FlowShell eyebrow="Verified person" title="How the checks work">
      <div className="layout single">
        <div className="card">
          <Simulated />
          <p>
            This is a demonstration, not a certification practice statement. Certificates from it carry this CA's own policy IDs, for simulated checks and
            for a test LOA2. Neither is CAWG's, and neither should be relied on.
          </p>
          <h3 id="documents">Documents</h3>
          <p>
            Three made-up IDs from Utopia, under the code XU, which no country has. One has expired, to show a refusal. A real CA would list here the
            governments and documents it accepts, and how it tells that one is genuine.
          </p>
          <h3>Presence</h3>
          <p>You choose what the comparison finds. A real CA would compare you, live, with the photo on the ID, by software or by a trained person.</p>
          <h3 id="records">Records</h3>
          <p>
            For an issued certificate the CA keeps the ID's type, issuer, number, names and dates, the outcome of the checks, the exact certificate shown, and
            the wallet's signed approval. If you stop or a check fails, the ID's details are deleted at once. No photo is taken or kept.
          </p>
        </div>
      </div>
    </FlowShell>
  );
}
