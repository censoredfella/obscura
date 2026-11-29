// Bouwt src/crypto → core.bundle.js (window.ObscuraCore) voor de browser.
import { build } from "esbuild";

await build({
  entryPoints: ["src/crypto/browser-entry.ts"],
  bundle: true,
  format: "iife",
  globalName: "ObscuraCore",
  platform: "browser",
  target: ["es2020"],
  outfile: "core.bundle.js",
  legalComments: "none",
  logLevel: "info",
});
