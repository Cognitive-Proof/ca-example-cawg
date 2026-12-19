import { useOutbox } from "./api";
import { Logo } from "./Logo";

/** Every link without real content goes here. */
export const DEMO = "/demo";
/** Web enrollment: verify your email here, then connect your wallet. */
export const ENROLL = "/enroll";
/** Enroll, renew or revoke from a DIDComm wallet. */
export const WALLET = "/wallet";

export function TopBar() {
  const outbox = useOutbox();
  return (
    <div className="topbar">
      <div className="wrap topbar-inner">
        <span>
          <strong>Example CA.</strong> NotSSL Example is not a real certificate authority; it shows CAWG certificate enrollment over DIDComm v2.
        </span>
        <nav>
          <a href="/certificates">Issued certificates</a>
          {outbox && <a href="/outbox">Sent emails</a>}
          <a href="https://github.com/Cognitive-Proof/ca-example-cawg">Source</a>
        </nav>
      </div>
    </div>
  );
}

export function Nav({ onHome = false }: { onHome?: boolean }) {
  // On the home page, section links scroll; elsewhere they lead back to it.
  const section = (id: string) => (onHome ? `#${id}` : `/#${id}`);
  return (
    <header className="nav">
      <div className="wrap nav-inner">
        <a className="brand" href="/">
          <Logo size={34} />
          <span>NotSSL</span>
        </a>
        <nav className="nav-links">
          <a href={section("certificates")}>Certificates</a>
          <a href={section("assurance")}>Proofing</a>
          <a href={section("how")}>How it works</a>
          <a href={WALLET}>From your wallet</a>
          <a href={section("faq")}>FAQ</a>
        </nav>
        <a className="btn btn-primary btn-sm" href={ENROLL}>
          Get certified
        </a>
      </div>
    </header>
  );
}

/** [title, [label, href][]]: links with no content go to the demo page. */
const FOOTER: [string, [string, string][]][] = [
  ["Certificates", [["Web enrollment", ENROLL], ["Enroll from your wallet", WALLET], ["Agent certificates", WALLET], ["Issued certificates", "/certificates"]]],
  ["For developers", [["CA DID document", "/.well-known/did.json"], ["Root certificate", "/ca.pem"], ["Revocation list (CRL)", "/crl"], ["Enrollment protocol", "https://github.com/Cognitive-Proof/ca-example-cawg/blob/main/docs/cawg-cert-enroll-1.0.md"]]],
  ["Resources", [["What is CAWG?", "https://cawg.io/"], ["C2PA explained", DEMO], ["DIDComm v2", "https://identity.foundation/didcomm-messaging/spec/v2.1/"], ["Status", DEMO]]],
  ["Company", [["About NotSSL", DEMO], ["Careers", DEMO], ["Press", DEMO], ["Contact", DEMO]]],
];

export function Footer() {
  const outbox = useOutbox();
  return (
    <footer className="footer">
      <div className="wrap">
        <div className="footer-grid">
          <div className="footer-brand">
            <a className="brand brand-light" href="/">
              <Logo size={30} />
              <span>NotSSL</span>
            </a>
            <p>Identity certificates for the people behind the content.</p>
            <form
              className="newsletter"
              onSubmit={(e) => {
                e.preventDefault();
                location.href = DEMO;
              }}
            >
              <label htmlFor="newsletter-email">Get product updates</label>
              <div>
                <input id="newsletter-email" type="email" placeholder="you@example.com" required />
                <button className="btn btn-primary btn-sm">Subscribe</button>
              </div>
            </form>
          </div>
          {FOOTER.map(([title, links]) => (
            <div key={title}>
              <h4>{title}</h4>
              <ul>
                {links.map(([label, href]) => (
                  <li key={label}>
                    <a href={href}>{label}</a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
        <div className="footer-bottom">
          <span>© {new Date().getFullYear()} NotSSL Example. Certificates from this CA are for testing only.</span>
          <nav>
            <a href={DEMO}>Privacy</a>
            <a href={DEMO}>Terms</a>
            <a href={DEMO}>CPS</a>
            <a href="/certificates">Issued certificates</a>
            {outbox && <a href="/outbox">Sent emails</a>}
          </nav>
        </div>
      </div>
    </footer>
  );
}
