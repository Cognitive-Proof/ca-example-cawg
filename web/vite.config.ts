import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The CA (cargo run) serves the build (dist/) for every page. In
// `npm run dev`, the API, DIDComm and the CA's files are proxied to it.
const ca = "http://localhost:4011";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": ca,
      "/didcomm": { target: ca, ws: true },
      "/.well-known": ca,
      "/ca.pem": ca,
      "/crl": ca,
      "/root.crl": ca,
      "/offers": ca,
    },
  },
});
