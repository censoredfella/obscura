// Bouwt src/qr → qrcode.bundle.js. Zonder globalName: de entry zet zelf
// window.QRCodeLib, en een globalName zou dat overschrijven.
import { build } from "esbuild";

await build({
  entryPoints: ["src/qr/browser-entry.ts"],
  bundle: true,
  format: "iife",
  platform: "browser",
  target: ["es2020"],
  outfile: "qrcode.bundle.js",
  legalComments: "none",
  logLevel: "info",
});
