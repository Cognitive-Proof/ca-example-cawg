import type { CaInfo } from "./api";

/** Accepting the subscriber agreement for an email or a DID. */
export function Agree({ ca, what, checked, onChange }: { ca: CaInfo | null; what: string; checked: boolean; onChange: (accepted: boolean) => void }) {
  return (
    <label className="choice" style={{ marginTop: 18 }}>
      <input type="checkbox" required disabled={!ca} checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        <strong>
          I accept the{" "}
          <a href="/agreement.txt" target="_blank" rel="noreferrer">
            subscriber agreement
          </a>
        </strong>
        <span>
          {what} will be public in every file I sign, and can't be taken back from files I've shared. The certificate is for testing only.
        </span>
      </span>
    </label>
  );
}
