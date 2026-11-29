// Entry voor `npm run build:qr` → scan.bundle.js zet window.jsQR.
// Safari heeft geen BarcodeDetector, dus de app decodeert de camerabeelden zelf.
import jsQR from "jsqr";

(window as unknown as { jsQR: unknown }).jsQR = jsQR;
