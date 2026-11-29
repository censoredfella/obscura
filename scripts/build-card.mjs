// Bouwt de toegangskaart voor nieuwe toestellen:
//   docs/obscura-qr.png        QR naar de app (voor scherm en chat)
//   docs/obscura-install.pdf   A4-kaart, volledig vector, om te printen of te sturen
//
// De PDF wordt hier met de hand geschreven (geen extra dependency): tekst in
// Helvetica/Courier, de QR als losse blokjes, zodat hij op elke printer scherp
// blijft. Overschrijven van de URL: APP_URL=https://... npm run build:card
import fs from "node:fs";
import QRCode from "qrcode";

const APP_URL = process.env.APP_URL || "https://obscura-mzc4.onrender.com/";
const OUT_DIR = "docs";
const PNG_PATH = `${OUT_DIR}/obscura-qr.png`;
const PDF_PATH = `${OUT_DIR}/obscura-install.pdf`;

fs.mkdirSync(OUT_DIR, { recursive: true });

/* ---------------------------------------------------------------- QR-code */

const qr = QRCode.create(APP_URL, { errorCorrectionLevel: "M" });
const modules = qr.modules;

await QRCode.toFile(PNG_PATH, APP_URL, {
  width: 1200,
  margin: 2,
  errorCorrectionLevel: "M",
  color: { dark: "#0B0F14", light: "#FFFFFF" },
});

/* ------------------------------------------------------------------- PDF */

const PAGE_W = 595.28;
const PAGE_H = 841.89;

const INK = "#0B0F14";
const BODY = "#4C5560";
const MUTED = "#6B7480";
const FAINT = "#98A2AD";
const MINT = "#57E0A6";
const LINE = "#E4E7EB";
const PAPER = "#F5F6F8";

const HELV = [
  278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
  556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
  278, 278, 584, 584, 584, 556, 1015,
  667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667,
  778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
  278, 278, 278, 469, 556, 333,
  556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556,
  556, 333, 500, 278, 556, 500, 722, 500, 500, 500,
  334, 260, 334, 584,
];

const HELV_B = [
  278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
  556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
  333, 333, 584, 584, 584, 611, 975,
  722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667,
  778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
  333, 278, 333, 584, 556, 333,
  556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611,
  611, 389, 556, 333, 611, 556, 778, 556, 556, 500,
  389, 280, 389, 584,
];

const FONTS = {
  body: { res: "F1", widths: HELV },
  bold: { res: "F2", widths: HELV_B },
  mono: { res: "F3", widths: null },
};

const f = (n) => (Math.round(n * 100) / 100).toString();
const rgb = (hex) => {
  const h = hex.replace("#", "");
  return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255);
};

const ops = [];
const setFill = (hex) => {
  const [r, g, b] = rgb(hex);
  ops.push(`${r.toFixed(4)} ${g.toFixed(4)} ${b.toFixed(4)} rg`);
};
const setStroke = (hex) => {
  const [r, g, b] = rgb(hex);
  ops.push(`${r.toFixed(4)} ${g.toFixed(4)} ${b.toFixed(4)} RG`);
};

const rect = (x, y, w, h, hex) => {
  setFill(hex);
  ops.push(`${f(x)} ${f(PAGE_H - y - h)} ${f(w)} ${f(h)} re f`);
};

function path(x, y, w, h, r) {
  const k = 0.5522847498 * r;
  const X = (v) => f(v);
  const Y = (v) => f(PAGE_H - v);
  ops.push(`${X(x + r)} ${Y(y)} m`);
  ops.push(`${X(x + w - r)} ${Y(y)} l`);
  ops.push(`${X(x + w - r + k)} ${Y(y)} ${X(x + w)} ${Y(y + r - k)} ${X(x + w)} ${Y(y + r)} c`);
  ops.push(`${X(x + w)} ${Y(y + h - r)} l`);
  ops.push(`${X(x + w)} ${Y(y + h - r + k)} ${X(x + w - r + k)} ${Y(y + h)} ${X(x + w - r)} ${Y(y + h)} c`);
  ops.push(`${X(x + r)} ${Y(y + h)} l`);
  ops.push(`${X(x + r - k)} ${Y(y + h)} ${X(x)} ${Y(y + h - r + k)} ${X(x)} ${Y(y + h - r)} c`);
  ops.push(`${X(x)} ${Y(y + r)} l`);
  ops.push(`${X(x)} ${Y(y + r - k)} ${X(x + r - k)} ${Y(y)} ${X(x + r)} ${Y(y)} c`);
  ops.push("h");
}

function roundRect(x, y, w, h, r, { fillHex, strokeHex, lineWidth = 1 } = {}) {
  path(x, y, w, h, r);
  if (fillHex && strokeHex) {
    setFill(fillHex);
    setStroke(strokeHex);
    ops.push(`${f(lineWidth)} w`);
    ops.push("B");
  } else if (fillHex) {
    setFill(fillHex);
    ops.push("f");
  } else if (strokeHex) {
    setStroke(strokeHex);
    ops.push(`${f(lineWidth)} w`);
    ops.push("S");
  }
}

function ring(cx, cy, r, hex, lineWidth) {
  const k = 0.5522847498 * r;
  const Y = (v) => f(PAGE_H - v);
  ops.push(`${f(cx + r)} ${Y(cy)} m`);
  ops.push(`${f(cx + r)} ${Y(cy + k)} ${f(cx + k)} ${Y(cy + r)} ${f(cx)} ${Y(cy + r)} c`);
  ops.push(`${f(cx - k)} ${Y(cy + r)} ${f(cx - r)} ${Y(cy + k)} ${f(cx - r)} ${Y(cy)} c`);
  ops.push(`${f(cx - r)} ${Y(cy - k)} ${f(cx - k)} ${Y(cy - r)} ${f(cx)} ${Y(cy - r)} c`);
  ops.push(`${f(cx + k)} ${Y(cy - r)} ${f(cx + r)} ${Y(cy - k)} ${f(cx + r)} ${Y(cy)} c`);
  ops.push("h");
  setStroke(hex);
  ops.push(`${f(lineWidth)} w`);
  ops.push("S");
}

// De PDF gebruikt WinAnsiEncoding; latin1 kent de typografische tekens niet.
const WINANSI = {
  "\u20AC": 0x80, "\u201A": 0x82, "\u0192": 0x83, "\u201E": 0x84, "\u2026": 0x85,
  "\u2020": 0x86, "\u2021": 0x87, "\u02C6": 0x88, "\u2030": 0x89, "\u0160": 0x8a,
  "\u2039": 0x8b, "\u0152": 0x8c, "\u2018": 0x91, "\u2019": 0x92, "\u201C": 0x93,
  "\u201D": 0x94, "\u2022": 0x95, "\u2013": 0x96, "\u2014": 0x97, "\u2122": 0x99,
  "\u0161": 0x9a, "\u203A": 0x9b, "\u0153": 0x9c, "\u0178": 0x9f,
};

const toWinAnsi = (s) =>
  Array.from(s, (ch) => (WINANSI[ch] ? String.fromCharCode(WINANSI[ch]) : ch)).join("");

const escapeText = (s) =>
  toWinAnsi(s).replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");

function measure(str, font, size, tracking = 0) {
  const widths = FONTS[font].widths;
  let total = 0;
  for (const ch of str) total += widths ? widths[ch.charCodeAt(0) - 32] ?? 556 : 600;
  return (total / 1000) * size + tracking * str.length;
}

function text(str, x, baselineY, { font = "body", size = 10, color = INK, tracking = 0 } = {}) {
  setFill(color);
  ops.push("BT");
  ops.push(`/${FONTS[font].res} ${f(size)} Tf`);
  if (tracking) ops.push(`${f(tracking)} Tc`);
  ops.push(`1 0 0 1 ${f(x)} ${f(PAGE_H - baselineY)} Tm`);
  ops.push(`(${escapeText(str)}) Tj`);
  if (tracking) ops.push("0 Tc");
  ops.push("ET");
}

function textCentered(str, centerX, baselineY, opts = {}) {
  const size = opts.size ?? 10;
  text(str, centerX - measure(str, opts.font ?? "body", size, opts.tracking ?? 0) / 2, baselineY, opts);
}

/* --------------------------------------------------------------- Ontwerp */

const M = 48; // marge
const CARD_X = 72;
const CARD_W = PAGE_W - CARD_X * 2;

rect(0, 0, PAGE_W, PAGE_H, PAPER);

// Kop
rect(0, 0, PAGE_W, 178, INK);
ring(560, 24, 84, "#1E2A31", 0.8);
ring(560, 24, 116, "#161F25", 0.8);

text("OBSCURA · TOEGANG VOOR TWEE TOESTELLEN", M, 46, {
  size: 8,
  tracking: 1.7,
  color: MINT,
});
text("Scan. Installeer. Praat.", M, 90, { font: "bold", size: 29, color: "#FFFFFF" });
text("Eén scan per iPhone. Geen account, geen nummer,", M, 118, { size: 10.5, color: FAINT });
text("geen geschiedenis op een server.", M, 133, { size: 10.5, color: FAINT });

// Badge rechtsboven
{
  const label = "NIVEAU A";
  const w = measure(label, "bold", 7.5, 1.2) + 24;
  roundRect(PAGE_W - M - w, 30, w, 20, 10, { strokeHex: MINT, lineWidth: 0.9 });
  text(label, PAGE_W - M - w + 12, 43.5, { font: "bold", size: 7.5, tracking: 1.2, color: MINT });
}

// QR-kaart
roundRect(CARD_X, 204, CARD_W, 358, 18, { fillHex: "#FFFFFF", strokeHex: LINE, lineWidth: 1 });

const QR_PX = 284;
const QR_X = (PAGE_W - QR_PX) / 2;
const QR_Y = 222;
rect(QR_X, QR_Y, QR_PX, QR_PX, "#FFFFFF");

{
  const quiet = 4;
  const total = modules.size + quiet * 2;
  const unit = QR_PX / total;
  setFill(INK);
  for (let row = 0; row < modules.size; row++) {
    let col = 0;
    while (col < modules.size) {
      if (!modules.data[row * modules.size + col]) {
        col++;
        continue;
      }
      let run = 1;
      while (col + run < modules.size && modules.data[row * modules.size + col + run]) run++;
      ops.push(
        `${f(QR_X + (col + quiet) * unit)} ${f(
          PAGE_H - (QR_Y + (row + quiet + 1) * unit),
        )} ${f(run * unit)} ${f(unit)} re f`,
      );
      col += run;
    }
  }
}

textCentered("Scan met de Camera-app", PAGE_W / 2, 530, { size: 10, color: BODY });

{
  const label = APP_URL.replace(/^https?:\/\//, "").replace(/\/$/, "");
  const w = measure(label, "mono", 8.5) + 26;
  const x = (PAGE_W - w) / 2;
  roundRect(x, 538, w, 19, 9.5, { fillHex: "#F2F4F6" });
  textCentered(label, PAGE_W / 2, 551, { font: "mono", size: 8.5, color: "#39414B" });
}

// Stappen
rect(M, 579, 34, 2, MINT);
text("TWEE MINUTEN PER TOESTEL", M + 44, 583, { size: 8.5, tracking: 1.5, color: MUTED });

const steps = [
  ["Scan de code", "Open de Camera-app en richt op de code. Tik daarna op de gele link."],
  ["Zet op het beginscherm", "Tik op Deel en kies ‘Zet op beginscherm’. Zo opent Obscura als app."],
  ["Kies je geheim", "Stel een wachtwoordzin in. Zonder dat geheim is er geen herstel mogelijk."],
];

steps.forEach(([title, body], i) => {
  const y0 = 612 + i * 54;
  ring(M + 11, y0 + 11, 11, MINT, 1.4);
  textCentered(String(i + 1), M + 11, y0 + 14.5, { font: "bold", size: 10, color: INK });
  text(title, M + 34, y0 + 10, { font: "bold", size: 11, color: INK });
  text(body, M + 34, y0 + 27, { size: 9, color: BODY });
});

// Voet
rect(M, 778, PAGE_W - M * 2, 0.7, LINE);
text(
  "Let op: de gratis server slaapt na 15 minuten — de eerste scan kan 30–60 seconden wit blijven.",
  M,
  794,
  { size: 8.2, color: MUTED },
);
text(
  "Doe dit op beide iPhones. Voeg elkaar daarna toe via de deelknop en vergelijk de safety number.",
  M,
  807,
  { size: 8.2, color: MUTED },
);
text("obscura-mzc4.onrender.com  ·  geen account  ·  geen nummer  ·  geen historie", M, 824, {
  size: 7.5,
  color: FAINT,
});

rect(0, 834, PAGE_W, 8, MINT);

/* ------------------------------------------------------- PDF samenstellen */

const content = Buffer.from(ops.join("\n"), "latin1");
const header = Buffer.from(`%PDF-1.7\n%\xE2\xE3\xCF\xD3\n`, "latin1");

const objects = [
  "<< /Type /Catalog /Pages 2 0 R >>",
  "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
  `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${f(PAGE_W)} ${f(PAGE_H)}] ` +
    "/Resources << /Font << /F1 5 0 R /F2 6 0 R /F3 7 0 R >> >> /Contents 4 0 R >>",
  "__CONTENT__",
  "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
  "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
  "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
  `<< /Title (Obscura — toegangskaart) /Author (Obscura) /Creator (scripts/build-card.mjs) /Subject (${APP_URL}) >>`,
];

const chunks = [];
let offset = 0;
const push = (buf) => {
  chunks.push(buf);
  offset += buf.length;
};

push(header);
const offsets = [];
objects.forEach((obj, i) => {
  if (obj === "__CONTENT__") {
    offsets[i] = offset;
    push(Buffer.from(`${4} 0 obj\n<< /Length ${content.length} >>\nstream\n`, "latin1"));
    push(content);
    push(Buffer.from("\nendstream\nendobj\n", "latin1"));
    return;
  }
  offsets[i] = offset;
  push(Buffer.from(`${i + 1} 0 obj\n${obj}\nendobj\n`, "latin1"));
});

const xrefStart = offset;
const count = objects.length + 1;
let xref = `xref\n0 ${count}\n0000000000 65535 f \n`;
for (let i = 0; i < objects.length; i++) {
  xref += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
}
xref += `trailer\n<< /Size ${count} /Root 1 0 R /Info ${objects.length} 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`;
push(Buffer.from(xref, "latin1"));

fs.writeFileSync(PDF_PATH, Buffer.concat(chunks));

const pngBytes = fs.statSync(PNG_PATH).size;
const pdfBytes = fs.statSync(PDF_PATH).size;
console.log(`QR   ${PNG_PATH}  ${(pngBytes / 1024).toFixed(0)} kB  → ${APP_URL}`);
console.log(`PDF  ${PDF_PATH}  ${(pdfBytes / 1024).toFixed(0)} kB  (A4, vector, ${modules.size}×${modules.size} modules)`);
