/** The CA's JSON API (src/http.rs). */

import { useEffect, useState } from "react";

export type Invitation = { id: string; url: string; expires: number; qr_svg: string };

export type Certificate = {
  serial: string;
  profile: "participant" | "agent";
  identifier: string;
  key: string;
  fingerprint: string;
  method: string;
  policy: string;
  policy_label: string;
  /** The test level of assurance. */
  level?: string | null;
  issued: number;
  not_after: number;
  acked: boolean;
  renews: string | null;
  revoked: { at: number; reason: string } | null;
  chain_pem: string;
  /** Who it's for, where the page shows that instead of the identifier. */
  subject?: string | null;
};

/** A certificate on the public list, which doesn't say whose it is. */
export type ListedCertificate = Pick<Certificate, "serial" | "profile" | "method" | "policy_label" | "level" | "issued" | "not_after" | "acked" | "revoked">;

export type IdDocument = {
  type: string;
  jurisdiction: string;
  issuing_authority: string;
  document_number: string;
  given_name: string;
  family_name: string;
  issue_date: string;
  expiry_date: string;
};

/** What the CA records of a professional name. */
export type ProfessionalName = { name: string; evidence: string; method: string };

export type Offer = {
  id: string;
  title: string;
  summary: string;
  document_types: string[];
  max_days: number;
  records: string;
  agreement: string;
  page: string;
  /** Shows a stage name or pen name instead of the name on the ID. */
  professional: boolean;
  /** For members of AUTRA: shows their professional name and AUTRA. */
  member: boolean;
};

/** What the CA records of an AUTRA membership card. */
export type MembershipCard = {
  organization: { name: string; identifier: string };
  membership_number: string;
  professional_name: string;
  given_name: string;
  family_name: string;
  /** Unix time. */
  expires: number;
};

export type Enrollment = {
  id: string;
  email: string;
  step: "verify" | "card" | "document" | "name" | "presence" | "failed" | "connect" | "confirm" | "issuing" | "issued";
  verified: boolean;
  code_live: boolean;
  invitation_expires: number;
  fingerprint: string | null;
  pending_key: string | null;
  error: string | null;
  certificate: Certificate | null;
  /** Revokes the certificate without this browser session. Only for a verified person. */
  revocation_code: string | null;
  /** Only for a verified person. */
  person: {
    document: IdDocument | null;
    name: string | null;
    specimens: { id: string; document: IdDocument }[];
    requested: boolean;
    /** The offer's id. */
    offer: string;
    professional: boolean;
    professional_name: ProfessionalName | null;
    names: { id: string; name: string; evidence: string }[];
    member: boolean;
    card: MembershipCard | null;
    /** `waiting` for a wallet with the card, or `asked` once one connected. */
    card_request: "waiting" | "asked" | null;
  } | null;
};

export type CaInfo = {
  did: string;
  origin: string;
  protocol: string;
  root_fingerprint: string;
  root_pem: string;
  crl: string;
  policies: { oid: string; method: string; label: string }[];
  issued: number;
  revoked: number;
  /** The subscriber agreement for an email or a DID. */
  agreement: { version: string; url: string; sha256: string };
  /** The offers for a verified person, if this CA has them on. */
  offers: Offer[];
  /** `resend`: real email, no public outbox. `outbox`: nothing is sent; codes are at /outbox. */
  email: "resend" | "outbox";
};

export type Email = { to: string; subject: string; body: string; sent_at: number };

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error ?? `${res.status} ${res.statusText}`);
  return data as T;
}

export const api = {
  ca: () => call<CaInfo>("GET", "/api/ca"),
  /** `agreement` is the digest of the subscriber agreement they accepted. */
  createEnrollment: (email: string, agreement: string) => call<{ id: string }>("POST", "/api/enrollments", { email, agreement }),
  enrollment: (id: string) => call<Enrollment>("GET", `/api/enrollments/${id}`),
  verifyCode: (id: string, code: string) => call("POST", `/api/enrollments/${id}/code`, { code }),
  resendCode: (id: string) => call("POST", `/api/enrollments/${id}/code/resend`, {}),
  enrollmentInvitation: (id: string) => call<Invitation>("POST", `/api/enrollments/${id}/invitation`, {}),
  confirm: (id: string, fingerprint: string) => call("POST", `/api/enrollments/${id}/confirm`, { fingerprint }),
  revoke: (id: string) => call("POST", `/api/enrollments/${id}/revoke`, {}),
  revokeWithCode: (code: string) => call<{ serial: string; already: boolean }>("POST", "/api/revoke", { code }),
  createPerson: (offer: string) => call<{ id: string }>("POST", "/api/persons", { offer }),
  cardInvitation: (id: string) => call<Invitation>("POST", `/api/enrollments/${id}/card`, {}),
  checkDocument: (id: string, specimen: string) => call("POST", `/api/enrollments/${id}/document`, { specimen }),
  checkName: (id: string, check: { specimen: string; method: string; linked: boolean }) => call("POST", `/api/enrollments/${id}/name`, check),
  checkPresence: (id: string, check: { method: string; face_consent: boolean; values_confirmed: boolean; matches: boolean }) =>
    call("POST", `/api/enrollments/${id}/presence`, check),
  abandon: (id: string) => call("POST", `/api/enrollments/${id}/abandon`, {}),
  /** Only a person's new certificate needs `agreement`. */
  publicInvitation: (agreement?: string) => call<Invitation>("POST", "/api/invitations", { agreement }),
  certificates: () => call<ListedCertificate[]>("GET", "/api/certificates"),
  outbox: () => call<Email[]>("GET", "/api/outbox"),
};

let caInfo: Promise<CaInfo> | undefined;

/**
 * Whether the public outbox is on (no real email is sent). `null` until
 * known, so links to it don't flash on a CA that sends real email.
 */
export function useOutbox(): boolean | null {
  const [on, setOn] = useState<boolean | null>(null);
  useEffect(() => {
    caInfo ??= api.ca();
    caInfo.then((ca) => setOn(ca.email === "outbox")).catch(() => setOn(false));
  }, []);
  return on;
}

export function date(unix: number) {
  return new Date(unix * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function dateTime(unix: number) {
  return new Date(unix * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
