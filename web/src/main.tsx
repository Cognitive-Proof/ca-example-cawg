import { StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";

// Pages are chosen by path; the server serves this app for every path it
// doesn't handle itself. The marketing pages (home, demo) use NotSSL's
// home page styles, the flow pages its enrollment-page styles. They share
// class names, so only one stylesheet is loaded.
const path = location.pathname.replace(/\/+$/, "") || "/";
const enrollId = path.match(/^\/enroll\/([\w-]+)$/)?.[1];
const personId = path.match(/^\/person\/([0-9a-f-]{36})$/)?.[1];
const FLOW = ["/did", "/person", "/person/professional-name", "/person/autra", "/person/practices", "/enroll", "/wallet", "/certificates", "/revoke", "/outbox", "/oob"];

async function page(): Promise<ReactNode> {
  if (!enrollId && !personId && !FLOW.includes(path)) {
    await import("./styles.css");
    if (path === "/") {
      const { Home } = await import("./Home");
      return <Home />;
    }
    const { DemoPage } = await import("./DemoPage");
    return <DemoPage />;
  }
  await import("./flow.css");
  const [enroll, pages] = await Promise.all([import("./Enroll"), import("./Pages")]);
  if (personId || path.startsWith("/person")) {
    const person = await import("./Person");
    if (personId) return <person.PersonPage id={personId} />;
    return path === "/person/practices" ? <person.PracticesPage /> : <person.PersonStart kind={path === "/person/autra" ? "member" : path === "/person" ? "legal" : "professional"} />;
  }
  if (path === "/did") {
    const { DidPage } = await import("./Did");
    return <DidPage />;
  }
  if (enrollId) return <enroll.EnrollPage id={enrollId} />;
  switch (path) {
    case "/enroll":
      return <enroll.EnrollStart />;
    case "/wallet":
      return <pages.WalletPage />;
    case "/certificates":
      return <pages.CertificatesPage />;
    case "/revoke":
      return <pages.RevokePage />;
    case "/outbox":
      return <pages.OutboxPage />;
    default:
      return <pages.OobPage />;
  }
}

page().then((p) => createRoot(document.getElementById("root")!).render(<StrictMode>{p}</StrictMode>));
