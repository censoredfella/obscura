// Entry voor `npm run build:qr` → qrcode.bundle.js zet window.QRCodeLib.
// Let op: geen --global-name gebruiken, anders overschrijft esbuild deze global
// met undefined (dat was de bug in de oude bundel).
import QRCode from "qrcode";

(window as unknown as { QRCodeLib: unknown }).QRCodeLib = QRCode;
