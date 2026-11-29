// Bouwt twee bundels:
//   qrcode.bundle.js  QR tekenen (window.QRCodeLib), zonder globalName: de entry
//                     zet de global zelf, en een globalName zou dat overschrijven.
//   scan.bundle.js    QR lezen (window.jsQR) voor Safari, dat geen
//                     BarcodeDetector heeft.
import { build } from "esbuild";

const common = {
  bundle: true,
  format: "iife",
  platform: "browser",
  target: ["es2020"],
  legalComments: "none",
  minify: true,
  logLevel: "info",
};

await build({ ...common, entryPoints: ["src/qr/browser-entry.ts"], outfile: "qrcode.bundle.js" });
await build({ ...common, entryPoints: ["src/qr/scan-entry.ts"], outfile: "scan.bundle.js" });
