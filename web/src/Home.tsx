import { DEMO, ENROLL, Footer, Nav, TopBar, WALLET } from "./Chrome";
import { Logo } from "./Logo";

export function Home() {
  return (
    <>
      <TopBar />
      <Nav onHome />
      <main>
        <Hero />
        <Stats />
        <Certificates />
        <Assurance />
        <HowItWorks />
        <Features />
        <Resources />
        <Faq />
        <CtaBand />
      </main>
      <Footer />
    </>
  );
}

function Hero() {
  return (
    <section className="hero">
      <div className="wrap hero-inner">
        <div className="hero-copy">
          <span className="pill">New · Enrollment over DIDComm v2</span>
          <h1>CAWG certificates, straight to your wallet</h1>
          <p className="lead">
            Your wallet connects to NotSSL over DIDComm, sends a certificate request for a key that never leaves it, and
            proves who you are. You get back a CAWG certificate for signing identity assertions in C2PA manifests.
          </p>
          <div className="hero-actions">
            <a className="btn btn-primary btn-lg" href={ENROLL}>
              Get certified
            </a>
            <a className="btn btn-ghost btn-lg" href={WALLET}>
              Enroll from your wallet
            </a>
          </div>
          <ul className="hero-checks">
            <li>Issued in minutes</li>
            <li>Keys never leave your wallet</li>
            <li>Free: it's an example</li>
          </ul>
        </div>
        <CertificateCard />
      </div>
    </section>
  );
}

/** A picture of the certificate the product issues. */
function CertificateCard() {
  return (
    <div className="cert-visual" aria-hidden="true">
      <div className="cert-card">
        <div className="cert-head">
          <span className="cert-brand">
            <Logo size={22} /> NotSSL
          </span>
          <span className="cert-level">CAWG</span>
        </div>
        <div className="cert-title">CAWG Identity Certificate</div>
        <dl className="cert-fields">
          <dt>Subject</dt>
          <dd>mailto:alex@example.com</dd>
          <dt>Key</dt>
          <dd>Ed25519 · did:key:z6Mk…q4Vt</dd>
          <dt>Issuer</dt>
          <dd>NotSSL Example CAWG Root</dd>
          <dt>Valid</dt>
          <dd>Nov 21, 2026 → Nov 21, 2027</dd>
        </dl>
        <div className="cert-foot">
          <span className="cert-ok">● Verified identity</span>
          <span className="cert-seal">
            <Logo size={28} />
          </span>
        </div>
      </div>
      <div className="cert-chip chip-a">✓ Sent over DIDComm</div>
      <div className="cert-chip chip-b">✓ Key confirmed</div>
    </div>
  );
}

function Stats() {
  const stats = [
    ["DIDComm v2", "authcrypt, did:peer, did:web"],
    ["Ed25519", "modern, fast signatures"],
    ["C2PA", "works with content credentials"],
    ["CRL", "revoke from your wallet"],
  ];
  return (
    <section className="stats">
      <div className="wrap stats-grid">
        {stats.map(([big, small]) => (
          <div key={big}>
            <strong>{big}</strong>
            <span>{small}</span>
          </div>
        ))}
      </div>
    </section>
  );
}

type Product = {
  name: string;
  tag?: string;
  price: string;
  per: string;
  blurb: string;
  features: string[];
  href: string;
  cta: string;
  featured?: boolean;
};

const PRODUCTS: Product[] = [
  {
    name: "CAWG Participant Certificate",
    tag: "Most popular",
    price: "$0",
    per: "/ year",
    blurb: "For performers, creators and producers: sign identity assertions in C2PA manifests with your verified email.",
    features: [
      "Verified email in the certificate",
      "Email checked on the website, key confirmed there",
      "Or enroll from your wallet with an email code",
      "Ed25519 key held in your wallet",
      "Renew and revoke over DIDComm",
    ],
    href: ENROLL,
    cta: "Get started",
    featured: true,
  },
  {
    name: "CAWG Agent Certificate",
    price: "$0",
    per: "/ year",
    blurb: "For services that sign on someone's behalf under a delegation, like did-com-o-tron's agent.",
    features: ["Your service's origin in the certificate", "Proved by your did:web document", "documentSigning EKU", "Enrolled from the service's own agent"],
    href: WALLET,
    cta: "Enroll an agent",
  },
];

function Certificates() {
  return (
    <section id="certificates" className="section">
      <div className="wrap">
        <SectionHead
          eyebrow="CAWG Certificates"
          title="Pick the certificate that fits how you sign"
          text="Every certificate says how its identity was proofed, in a certificate policy, so a validator can decide what it trusts."
        />
        <div className="products">
          {PRODUCTS.map((p) => (
            <article key={p.name} className={`product${p.featured ? " featured" : ""}`}>
              {p.tag && <span className="product-tag">{p.tag}</span>}
              <h3>{p.name}</h3>
              <p className="muted">{p.blurb}</p>
              <div className="price">
                <strong>{p.price}</strong>
                <span>{p.per}</span>
              </div>
              <ul className="checks">
                {p.features.map((f) => (
                  <li key={f}>{f}</li>
                ))}
              </ul>
              <a className={`btn ${p.featured ? "btn-primary" : "btn-outline"}`} href={p.href}>
                {p.cta}
              </a>
            </article>
          ))}
        </div>
        <p className="center-note">
          <a href="/certificates">See how many certificates this CA issued, and which are revoked →</a>
        </p>
      </div>
    </section>
  );
}

function Assurance() {
  const levels = [
    { level: "WEB", name: "Web enrollment", text: "You verify your email on this site, connect your wallet with the invitation it shows, and confirm the key's fingerprint here before anything is issued.", supported: true },
    { level: "CODE", name: "Email code", text: "Your wallet asks for a certificate; we email a code, and you type it into the wallet. Mailbox control only, marked with its own policy.", supported: true },
    { level: "DID", name: "did:web", text: "For agents: your service's did:web document lists the key it wants certified.", supported: true },
  ];
  return (
    <section id="assurance" className="section section-alt">
      <div className="wrap split">
        <div>
          <SectionHead
            eyebrow="Proofing"
            title="How we know it's you"
            text="A certificate is only as good as the proofing behind it. Each one carries a policy OID naming how it was proofed, and a real CA would check far more than an email."
            left
          />
          <a className="btn btn-outline" href="https://github.com/Cognitive-Proof/ca-example-cawg/blob/main/docs/cawg-cert-enroll-1.0.md">
            Read the protocol
          </a>
        </div>
        <div className="levels">
          {levels.map((l) => (
            <div key={l.level} className={`level${l.supported ? " on" : ""}`}>
              <span className="level-badge">{l.level}</span>
              <div>
                <h4>
                  {l.name} {l.supported && <span className="supported">Supported</span>}
                </h4>
                <p>{l.text}</p>
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

function HowItWorks() {
  const steps = [
    ["Enter your email", "Start an enrollment with the email that goes in your certificate."],
    ["Verify it", "Enter the 6-digit code we send. It lasts 24 hours."],
    ["Connect your wallet", "Scan the single-use DIDComm invitation. Your wallet sends a certificate request."],
    ["Prove the key", "Your wallet signs our challenge with the key it wants certified."],
    ["Confirm the fingerprint", "Check that this page and your wallet show the same key fingerprint."],
    ["Get your certificate", "It arrives in your wallet over DIDComm, with the chain to our root."],
  ];
  return (
    <section id="how" className="section">
      <div className="wrap">
        <SectionHead eyebrow="How it works" title="From email to certificate in six steps" />
        <ol className="steps">
          {steps.map(([t, d], i) => (
            <li key={t}>
              <span className="step-num">{i + 1}</span>
              <h4>{t}</h4>
              <p>{d}</p>
            </li>
          ))}
        </ol>
        <div className="center-cta">
          <a className="btn btn-primary btn-lg" href={ENROLL}>
            Start now
          </a>
        </div>
      </div>
    </section>
  );
}

function Features() {
  const features = [
    ["🔑", "Your key stays yours", "Your wallet sends a CSR and signs our challenge. We only ever see the public key."],
    ["🔒", "Private by default", "Each enrollment uses a fresh pairwise did:peer, and every message is authcrypted."],
    ["🧾", "Built for C2PA", "Sign CAWG identity assertions inside content credentials, with did-com-o-tron or any CAWG signer."],
    ["♻️", "Renew from your wallet", "Sign with your old key and your new one; we skip proofing while it's still fresh."],
    ["↩️", "Revoke any time", "Send a revoke signed by the key, and it's in our CRL straight away."],
    ["🛟", "Real humans*", "*Not real. This is an example."],
  ];
  return (
    <section className="section section-dark">
      <div className="wrap">
        <SectionHead eyebrow="Why NotSSL" title="Everything you need to sign with confidence" dark />
        <div className="features">
          {features.map(([icon, t, d]) => (
            <div key={t} className="feature">
              <span className="feature-icon">{icon}</span>
              <h4>{t}</h4>
              <p>{d}</p>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

function Resources() {
  const items = [
    ["Protocol", "CAWG Certificate Enrollment 1.0"],
    ["Guide", "What is a CAWG identity assertion?"],
    ["Article", "Why DIDComm for certificate enrollment"],
  ];
  return (
    <section className="section">
      <div className="wrap">
        <SectionHead eyebrow="Resources" title="Learn more about content identity" />
        <div className="resources">
          {items.map(([kind, title]) => (
            <a key={title} className="resource" href={DEMO}>
              <span className="resource-kind">{kind}</span>
              <h4>{title}</h4>
              <span className="resource-more">Read more →</span>
            </a>
          ))}
        </div>
      </div>
    </section>
  );
}

function Faq() {
  const faqs = [
    ["What is a CAWG certificate?", "An X.509 certificate that ties your verified email to an Ed25519 key. You use it to sign CAWG identity assertions (cawg.x509.cose) in C2PA manifests."],
    ["Which wallet do I need?", "Any DIDComm v2 wallet that speaks CAWG Certificate Enrollment 1.0. To try it, use the enroll-wallet command-line wallet in this CA's repository."],
    ["Why confirm a fingerprint?", "Anyone who sees your invitation's QR code could connect their own wallet. Confirming the key here means only the wallet you're holding gets the certificate."],
    ["Where do the emails go?", "This example doesn't send email. Codes are kept in Sent emails, linked at the bottom of every page."],
    ["Is this a real certificate authority?", "No. NotSSL Example issues under its own example root, or a CAWG test root if it's configured with one. Validators only trust it if you tell them to."],
    ["How do I revoke a certificate?", "Send a revoke from your wallet, signed by the certificate's key. If you lost the key, revoke it from your enrollment page."],
  ];
  return (
    <section id="faq" className="section section-alt">
      <div className="wrap faq-wrap">
        <SectionHead eyebrow="FAQ" title="Questions, answered" />
        <div className="faq">
          {faqs.map(([q, a]) => (
            <details key={q}>
              <summary>{q}</summary>
              <p>{a}</p>
            </details>
          ))}
        </div>
      </div>
    </section>
  );
}

function CtaBand() {
  return (
    <section className="cta-band">
      <div className="wrap cta-inner">
        <div>
          <h2>Ready to sign with proof?</h2>
          <p>Get your CAWG certificate in about five minutes.</p>
        </div>
        <div className="hero-actions">
          <a className="btn btn-light btn-lg" href={ENROLL}>
            Get certified
          </a>
          <a className="btn btn-ghost-light btn-lg" href={WALLET}>
            Enroll from your wallet
          </a>
        </div>
      </div>
    </section>
  );
}

function SectionHead(props: { eyebrow: string; title: string; text?: string; left?: boolean; dark?: boolean }) {
  return (
    <div className={`section-head${props.left ? " left" : ""}${props.dark ? " dark" : ""}`}>
      <span className="eyebrow">{props.eyebrow}</span>
      <h2>{props.title}</h2>
      {props.text && <p>{props.text}</p>}
    </div>
  );
}
