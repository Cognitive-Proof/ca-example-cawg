import { useEffect, useState } from "react";
import { api, sh, type CaInfo, type Invitation } from "./api";
import { Agree } from "./Agreement";
import { FlowShell, InvitationBox } from "./Flow";

/** /did: a certificate that names a DID instead of an email. */
export function DidPage() {
  const [invitation, setInvitation] = useState<Invitation | null>(null);
  const [ca, setCa] = useState<CaInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [accepted, setAccepted] = useState(false);
  const create = () =>
    api.publicInvitation(ca?.agreement.sha256).then((i) => (setInvitation(i), setError(null)), (e) => setError(String(e.message)));
  useEffect(() => {
    api.ca().then(setCa, (e) => setError(String(e.message)));
  }, []);
  const command = invitation
    ? `cargo run --bin enroll-wallet -- enroll \\\n  --invitation ${sh(invitation.url)} \\\n  --did key${ca ? ` \\\n  --root ${ca.root_fingerprint}` : ""}`
    : "";
  return (
    <FlowShell eyebrow="LOA1 (test)" title="Get a certificate for your DID">
      <div className="layout single">
        <div>
          <div className="card">
            <h2>Before you start</h2>
            <ul className="bullets">
              <li>
                <strong>Your DID is public</strong> in every file you sign, and can't be taken back from files you've shared. It links those files to
                each other, and to anything else that uses the same DID.
              </li>
              <li>
                <strong>No email is asked for.</strong> We check only that the DID lists your wallet's key. That says nothing about who you are.
              </li>
              <li>This CA's public list shows the certificate, but not your DID.</li>
            </ul>
            {!invitation && (
              <form onSubmit={(e) => (e.preventDefault(), create())}>
                <Agree ca={ca} what="My DID" checked={accepted} onChange={setAccepted} />
                {error && <div className="notice error">{error}</div>}
                <div className="actions">
                  <button disabled={!accepted}>Continue</button>
                </div>
              </form>
            )}
          </div>
          {invitation && (
            <div className="card">
              <h2>Connect your wallet</h2>
              <p className="lead">Your wallet asks for a certificate that names its DID. There's nothing else to do on this page.</p>
              {error && <div className="notice error">{error}</div>}
              <InvitationBox invitation={invitation} command={command} />
              <p className="small muted" style={{ marginTop: 16 }}>
                <code>--did key</code> uses the key itself as a <code>did:key</code>, which appears nowhere else. For a <code>did:web</code>, give that
                instead. Its document must list the wallet's key under <code>assertionMethod</code>.
              </p>
              <div className="actions">
                <button className="secondary" onClick={create}>
                  New invitation
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </FlowShell>
  );
}
