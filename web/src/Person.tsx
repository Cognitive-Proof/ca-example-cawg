import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, date, type CaInfo, type Enrollment, type IdDocument, type Invitation, type ProfessionalName } from "./api";
import { Confirm, Issued } from "./Enroll";
import { FlowShell, InvitationBox, usePoll } from "./Flow";

type Step = Enrollment["step"];
const STEPS: [Step, string][] = [
  ["card", "AUTRA card"],
  ["document", "ID"],
  ["name", "Name"],
  ["presence", "Presence"],
  ["connect", "Connect wallet"],
  ["confirm", "Confirm key"],
  ["issuing", "Approve"],
  ["issued", "Certificate"],
];
const METHODS: Record<string, string> = { confirmation: "Confirmed by a label or publisher", account: "Control of their website or account" };
const KINDS: Record<string, string> = { passport: "Passport", "driving-licence": "Driving licence", "identity-card": "Identity card" };

function Simulated() {
  return (
    <div className="notice test">
      <strong>Simulated.</strong> The IDs are made up and nothing about you is checked. Your camera isn't used, and there is nowhere to enter
      your own details.
    </div>
  );
}

/** What the certificate shows: the name on the ID, a professional name, or that and AUTRA. */
type Kind = "legal" | "professional" | "member";
const START: Record<Kind, string> = { legal: "/person", professional: "/person/professional-name", member: "/person/autra" };
const EYEBROWS: Record<Kind, string> = { legal: "Verified person", professional: "Professional name", member: "AUTRA member" };
const START_TITLES: Record<Kind, string> = {
  legal: "Get a certificate with your name",
  professional: "Get a certificate with your stage name or pen name",
  member: "Get a certificate as an AUTRA member",
};
const TITLES: Record<Kind, string> = {
  legal: "Get a certificate with your name",
  professional: "Get a certificate with your professional name",
  member: "Get a certificate as an AUTRA member",
};
const kindOf = (o: { professional: boolean; member: boolean }): Kind => (o.member ? "member" : o.professional ? "professional" : "legal");

/** /person, /person/professional-name and /person/autra: what the offer is, before anything is asked. */
export function PersonStart({ kind }: { kind: Kind }) {
  const [ca, setCa] = useState<CaInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api.ca().then(setCa, (e) => setError(String(e.message)));
  }, []);
  const offer = ca?.offers.find((o) => kindOf(o) === kind);
  const [professional, member] = [kind !== "legal", kind === "member"];
  const start = async () => {
    if (!offer) return;
    setBusy(true);
    try {
      const { id } = await api.createPerson(offer.id);
      location.href = `/person/${id}`;
    } catch (e) {
      setError(String((e as Error).message));
      setBusy(false);
    }
  };
  return (
    <FlowShell eyebrow={EYEBROWS[kind]} title={START_TITLES[kind]}>
      <div className="layout single">
        <div className="card">
          {error && <div className="notice error">{error}</div>}
          {ca && !offer && <p>This CA doesn't offer certificates for a verified person.</p>}
          {ca && offer && (
            <>
              <h2>{offer.title}</h2>
              <p className="lead">
                {new URL(ca.origin).host} checks {member && "your AUTRA membership card, "}a government photo ID
                {kind === "professional" && ", that the public knows you by your stage name or pen name,"} and that you're the person on it. Then it certifies a
                key in your wallet.
              </p>
              {member ? <SimulatedMember /> : <Simulated />}
              {member && (
                <p>
                  You need an AUTRA membership card in your wallet. No card yet? <a href="https://autra.utopia-world.dev">Join AUTRA</a> first.
                </p>
              )}
              <h3>What everyone can see</h3>
              <ul className="bullets">
                {professional ? (
                  <li>
                    <strong>{member ? "The professional name on your card" : "Your stage name or pen name"}</strong>, marked as a pseudonym. It's in every file you sign, and can't be taken back from files
                    you've shared.
                  </li>
                ) : (
                  <li>
                    <strong>Your given and family name</strong>, as your ID has them. They're in every file you sign, and can't be taken back from files
                    you've shared.
                  </li>
                )}
                {member && (
                  <li>
                    <strong>AUTRA</strong>, as the organization you're a member of. It doesn't say that you work for AUTRA.
                  </li>
                )}
                <li>
                  <strong>The certificate's dates.</strong> It lasts {offer.max_days} days, or until your ID{member && " or card"} expires if that's sooner.
                  {professional && ` So the end date can show when your ID${member ? " or card" : ""} expires.`}
                </li>
                <li>This CA's public list shows the certificate, but not your name.</li>
              </ul>
              <h3>What only the CA sees</h3>
              <ul className="bullets">
                {professional && (
                  <li>
                    <strong>Your legal name</strong>, and {member ? "the membership card" : "the evidence"} that ties it to the other one. This isn't anonymity: the CA knows who you are, and may
                    have to disclose it.
                  </li>
                )}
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
              <p className="small">
                {professional ? (
                  <a href="/person">Use the name on my ID instead</a>
                ) : (
                  <a href="/person/professional-name">I publish under a stage name or pen name</a>
                )}
                {!member && (
                  <>
                    {" "}
                    · <a href="/person/autra">I'm a member of AUTRA</a>
                  </>
                )}
              </p>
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
            <p>
              Lost your key? <a href="/revoke">Revoke the certificate with its code</a>.
            </p>
            <a className="button" href="/person">
              Start again
            </a>
          </div>
        </div>
      </FlowShell>
    );
  }
  const kind = kindOf(person);
  const steps = STEPS.filter(([step]) => (step !== "name" || kind === "professional") && (step !== "card" || kind === "member"));
  // As the certificate has it: "Jane Sterling, AUTRA"
  const subject = person.name && person.card ? `${person.name}, ${person.card.organization.name}` : person.name;
  // After the certificate every step is done
  const step = e.step === "issued" ? steps.length : steps.findIndex(([step]) => step === e.step);
  return (
    <FlowShell
      eyebrow={subject ?? EYEBROWS[kind]}
      title={e.step === "issued" ? "Your certificate is ready" : TITLES[kind]}
      steps={step < 0 ? undefined : steps.map(([, label]) => label)}
      current={step < 0 ? undefined : step}
    >
      <div className="layout single">
        <div>
          {e.step === "card" && <ShowCard e={e} onDone={refresh} />}
          {e.step === "document" && <ChooseDocument e={e} onDone={refresh} />}
          {e.step === "name" && <ChooseName e={e} onDone={refresh} />}
          {e.step === "presence" && person.document && <PresenceStep id={e.id} document={person.document} name={person.professional_name} member={person.member} onDone={refresh} />}
          {e.step === "connect" && <ConnectWallet e={e} />}
          {e.step === "confirm" && <Confirm e={e} onDone={refresh} onRefuse={() => api.abandon(e.id).then(refresh)} />}
          {e.step === "issuing" && (
            <div className="card">
              <h2>
                <span className="spinner" />
                Approve it in your wallet
              </h2>
              <p className="lead">
                Your wallet now shows the exact certificate, for <strong>{subject}</strong>, and the agreement. Nothing is issued until you approve
                both there.
              </p>
              <Stop id={e.id} onDone={refresh} />
            </div>
          )}
          {e.step === "issued" && e.certificate && <Issued id={e.id} cert={{ ...e.certificate, subject }} code={e.revocation_code} onRevoked={refresh} />}
          {e.step === "failed" && (
            <div className="card">
              <div className="big-icon">×</div>
              <h2>No certificate was issued</h2>
              <p className="lead">
                It stopped: {e.error ?? "the checks weren't passed"}. The result of the checks was deleted, so a new try starts from the beginning.
              </p>
              <div className="actions">
                <a className="button" href={START[kind]}>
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

function SimulatedMember() {
  return (
    <div className="notice test">
      <strong>A demonstration.</strong> AUTRA is made up, and approves everybody who applies. Your card is checked, and we pretend that it's AUTRA's permission for
      this certificate. The ID and presence checks are simulated, and your camera isn't used.
    </div>
  );
}

/** The wallet shows the membership card, before anything else is checked. */
function ShowCard({ e, onDone }: { e: Enrollment; onDone: () => Promise<void> }) {
  const [invitation, setInvitation] = useState<Invitation | null>(null);
  const [error, setError] = useState<string | null>(null);
  // After a refusal the page waits, so that its reason can be read
  const request = e.person?.card_request;
  // A new invitation cancels a request that the wallet is already showing, so
  // after a reload that's for the person to choose
  const [automatic] = useState(!e.error && request !== "asked");
  const [asking, setAsking] = useState(automatic);
  const started = useRef(false);
  const create = () => {
    setAsking(true);
    api
      .cardInvitation(e.id)
      .then((i) => (setInvitation(i), setError(null), onDone()))
      .catch((err) => setError(String(err.message)))
      .finally(() => setAsking(false));
  };
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    if (automatic) create();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div className="card">
      <h2>Show your AUTRA membership card</h2>
      <p className="lead">Your wallet asks before it shows the card. We take your professional name from it, and never ask you to type one.</p>
      <SimulatedMember />
      {(error || (e.error && !request)) && <div className="notice error">{error ?? e.error}</div>}
      {request === "waiting" && invitation && <InvitationBox invitation={invitation} />}
      {request === "asked" && (
        <p>
          <span className="spinner" /> Accept the request in your wallet.
        </p>
      )}
      <p className="small muted">
        We see everything on the card, but don't keep its photo. No card yet? <a href="https://autra.utopia-world.dev">Join AUTRA</a>.
      </p>
      {!asking && (!request || !invitation) && (
        <div className="actions">
          <button onClick={create}>{request === "asked" ? "Start over with a new invitation" : e.error || error ? "Try again" : "Show the card"}</button>
        </div>
      )}
      <Stop id={e.id} onDone={() => location.reload()} />
    </div>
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
      {e.person?.member ? <SimulatedMember /> : <Simulated />}
      {e.person?.card && (
        <div className="notice">
          Your card was accepted: <strong>{e.person.card.professional_name}</strong>, {e.person.card.organization.name} member {e.person.card.membership_number}, until{" "}
          {date(e.person.card.expires)}. The ID has to show the legal name on it, {e.person.card.given_name} {e.person.card.family_name}.
        </div>
      )}
      <div className="notice">
        This ID will be used for a certificate that signs in that person's name{e.person?.professional && ", or the name they publish under"}. If somebody else asked you to do this, stop.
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

function ChooseName({ e, onDone }: { e: Enrollment; onDone: () => void }) {
  const [chosen, setChosen] = useState("");
  const [method, setMethod] = useState("");
  const [error, setError] = useState<string | null>(null);
  const check = async (linked: boolean) => {
    setError(null);
    try {
      await api.checkName(e.id, { specimen: chosen, method, linked });
      onDone();
    } catch (err) {
      setError(String((err as Error).message));
    }
  };
  const ready = chosen !== "" && method !== "";
  return (
    <div className="card">
      <h2>Which name does the public know you by?</h2>
      <p className="lead">
        A real CA would look for independent evidence of the name, from before you asked. Then it would check that the name is yours. Here, choose a
        specimen.
      </p>
      <Simulated />
      <fieldset className="choices">
        <legend>Specimen name</legend>
        {(e.person?.names ?? []).map((n) => (
          <label className="choice" key={n.id}>
            <input type="radio" name="stage-name" checked={chosen === n.id} onChange={() => setChosen(n.id)} />
            <span>
              <strong>{n.name}</strong>
              <span>{n.evidence}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <fieldset className="choices">
        <legend>How can the CA tell that the name is yours?</legend>
        <label className="choice">
          <input type="radio" name="link" checked={method === "confirmation"} onChange={() => setMethod("confirmation")} />
          <span>
            <strong>Someone who knows both names confirms it</strong>
            <span>A label, publisher or rights organization, which the CA contacts itself.</span>
          </span>
        </label>
        <label className="choice">
          <input type="radio" name="link" checked={method === "account"} onChange={() => setMethod("account")} />
          <span>
            <strong>I control the website or account in the evidence</strong>
            <span>You'd publish a code there. A page that the evidence doesn't name isn't enough.</span>
          </span>
        </label>
      </fieldset>
      <div className="notice">Your legal name stays with the CA and isn't in the certificate. You aren't anonymous to the CA.</div>
      {error && <div className="notice error">{error}</div>}
      <div className="actions">
        <button className="secondary" disabled={!ready} onClick={() => check(false)}>
          Simulate: it's not theirs
        </button>
        <button disabled={!ready} onClick={() => check(true)}>
          Simulate: it's theirs
        </button>
      </div>
    </div>
  );
}

function PresenceStep({
  id,
  document,
  name,
  member,
  onDone,
}: {
  id: string;
  document: IdDocument;
  name: ProfessionalName | null;
  member: boolean;
  onDone: () => void;
}) {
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
      {name && (
        <div className="notice">
          The certificate will show <strong>{name.name}</strong>
          {member && (
            <>
              {" "}
              and <strong>AUTRA</strong>
            </>
          )}
          , and nothing from this ID, except that it may end when the ID does. {member ? "The name is from your membership card" : METHODS[name.method]}.
        </div>
      )}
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div className="card">
      <h2>Connect your wallet</h2>
      <p className="lead">The checks passed. Your wallet makes a new key and asks for its certificate.</p>
      <p>
        In Open Wallet, paste the link, press <strong>See what the CA offers</strong>, and choose this certificate. Don't enter an email.
      </p>
      <div className="notice">Use this in your own wallet only. Anyone you give it to could get a certificate in your name.</div>
      {error && <div className="notice error">{error}</div>}
      {invitation && !e.person?.requested && <InvitationBox invitation={invitation} />}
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
  // The page is drawn after the browser looked for the link's section
  useEffect(() => document.getElementById(window.location.hash.slice(1))?.scrollIntoView(), []);
  return (
    <FlowShell eyebrow="Verified person" title="How the checks work">
      <div className="layout single">
        <div className="card">
          <Simulated />
          <p>
            This is a demonstration, not a certification practice statement. Certificates from it carry this CA's own policy IDs, for simulated checks and
            for a test LOA2. None is CAWG's, and none should be relied on.
          </p>
          <h3 id="documents">Documents</h3>
          <p>
            Three made-up IDs from Utopia, under the code XU, which no country has. One has expired, to show a refusal. A real CA would list here the
            governments and documents it accepts, and how it tells that one is genuine.
          </p>
          <h3 id="professional-names">Professional names</h3>
          <p>
            Four made-up names, three of which are refused: one that only the applicant uses, one with a title nobody verified, and the name of a group. You
            choose what the check of the link to you finds. A real CA would need public evidence that it didn't get from you, and then confirmation from an
            organization that knows both names, or control of a website or account that the evidence names.
          </p>
          <p>
            The certificate marks the name as a pseudonym and has your legal name nowhere. The CA keeps your legal name with the evidence.
          </p>
          <h3 id="autra">AUTRA members</h3>
          <p>
            <a href="https://autra.utopia-world.dev">AUTRA</a> is a made-up performers' union. The check of the membership card is real: AUTRA's signature, the
            card's dates, and that the member is active and in good standing. The professional name comes from the card, and the ID has to show the card's
            legal name.
          </p>
          <p>
            The rest is pretended. We treat membership as AUTRA's permission for a certificate with its name, which a real CA couldn't: AUTRA would have to
            authorize this certificate and this key. AUTRA approves everybody who applies, with any name, so a certificate proves nothing about who somebody
            is. We didn't look for other evidence of the name, AUTRA's identifier is made up, and we don't learn when a membership ends early.
          </p>
          <p>The certificate says that the person is a member of AUTRA. It doesn't say that they work for it.</p>
          <h3>Presence</h3>
          <p>You choose what the comparison finds. A real CA would compare you, live, with the photo on the ID, by software or by a trained person.</p>
          <h3 id="records">Records</h3>
          <p>
            For an issued certificate the CA keeps the ID's type, issuer, number, names and dates, any professional name with its evidence, the names, number and end date on an AUTRA card, the outcome of the checks, the exact certificate shown, and
            the wallet's signed approval. If you stop or a check fails, the details of the ID and the card are deleted at once. No photo is taken or kept.
          </p>
        </div>
      </div>
    </FlowShell>
  );
}
