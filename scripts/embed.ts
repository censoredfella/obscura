// Regenerates webfiles.ts from the files in the repo root.
//
// The server (combined.ts) serves the app from WEBFILES, so an edit to app.js /
// index.html only reaches the browser after `npm run embed`. Run it after every
// change to the web assets; the output is deterministic (sorted keys).
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { WEBFILES as PREVIOUS } from "../webfiles.js";

const SERVED = [
  "index.html",
  "app.js",
  "call.js",
  "core.bundle.js",
  "qrcode.bundle.js",
  "scan.bundle.js",
  "sw.js",
  "manifest.webmanifest",
  "icon-192.png",
  "icon-512.png",
  "icon.svg",
];

// Build inputs that live embedded only (their sources are not in this repo).
const BUILD_ONLY = ["core-entry.ts", "qr-entry.js", "wire.browser.ts"];

const out: Record<string, string> = {};
for (const name of [...SERVED, ...BUILD_ONLY].sort()) {
  if (existsSync(name)) {
    out[name] = readFileSync(name).toString("base64");
  } else if (PREVIOUS[name]) {
    out[name] = PREVIOUS[name];
    console.warn(`let op: ${name} staat niet in de repo — bestaande embed bewaard`);
  } else {
    console.warn(`overgeslagen: ${name} ontbreekt`);
  }
}

const body = Object.entries(out)
  .map(([k, v]) => `  ${JSON.stringify(k)}: ${JSON.stringify(v)},\n`)
  .join("");

writeFileSync(
  "webfiles.ts",
  `// Auto-generated: embedded web assets (no web/ folder needed on the host).\nexport const WEBFILES: Record<string,string> = {\n${body}};\n`,
);

console.log(`webfiles.ts: ${Object.keys(out).length} bestanden`);
