// Combined server: ingebakken PWA + zero-knowledge relay + push-herinnering.
// Serveert de app uit WEBFILES (gegenereerd met `npm run embed`).
import { createServer } from "node:http";
import { extname } from "node:path";
import webpush from "web-push";
import { createRelayHandler } from "./relay.js";
import { WEBFILES } from "./webfiles.js";

const PORT = Number(process.env.PORT || 8080);
const DAY = 24 * 3600_000;

// VAPID-keys horen in de omgeving, niet in de repo. Zonder keys draait de app
// gewoon door, alleen zonder pushherinneringen.
const VAPID_PUBLIC = process.env.VAPID_PUBLIC || "";
const VAPID_PRIVATE = process.env.VAPID_PRIVATE || "";
const pushConfigured = Boolean(VAPID_PUBLIC && VAPID_PRIVATE);
if (pushConfigured) {
  webpush.setVapidDetails(process.env.VAPID_SUBJECT || "mailto:admin@obscura.local", VAPID_PUBLIC, VAPID_PRIVATE);
} else {
  console.warn("VAPID_PUBLIC/VAPID_PRIVATE niet gezet — pushherinneringen uit");
}

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".webmanifest": "application/manifest+json",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

// De app gebruikt inline <style> en inline style-attributen; scripts komen
// uitsluitend van de eigen origin.
const CSP = [
  "default-src 'self'",
  // 'wasm-unsafe-eval' is nodig voor libsodium (WebAssembly); het staat geen
  // JavaScript-eval toe, alleen het compileren van een wasm-module.
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "media-src 'self' blob:",
  "connect-src 'self'",
  "font-src 'self'",
  "worker-src 'self'",
  "manifest-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");

const relay = createRelayHandler({
  onCallSignal: (userId, kind) => { void ringPush(userId, kind); },
  onPushTest: (userId) => { void sendTestPush(userId); },
  onMessage: (userId) => { void messagePush(userId); },
});
const RELAY_PATHS = [
  "/register",
  "/send",
  "/fetch",
  "/pubkey",
  "/blob",
  "/signal",
  "/push/subscribe",
  "/push/unsubscribe",
  "/push/test",
  "/turn",
  "/vapid",
  "/health",
];

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const path = url.pathname;
  if (RELAY_PATHS.includes(path)) return relay.handler(req, res);

  const key = path === "/" ? "index.html" : path.replace(/^\//, "");
  const b64 = Object.prototype.hasOwnProperty.call(WEBFILES, key) ? WEBFILES[key] : undefined;
  if (!b64) {
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    return res.end("not found");
  }
  const buf = Buffer.from(b64, "base64");
  const isHtml = key.endsWith(".html");
  res.writeHead(200, {
    "content-type": MIME[extname(key)] ?? "application/octet-stream",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    // Alleen camera en microfoon, en alleen voor deze origin. De rest dicht.
    "permissions-policy":
      "camera=(self), microphone=(self), geolocation=(), payment=(), usb=(), serial=(), hid=(), interest-cohort=()",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    // Nooit over http: een downgrade naar plaintext is dan 2 jaar dicht.
    "strict-transport-security": "max-age=63072000; includeSubDomains",
    // Geen lange caching: een oude app.js of bundel mag nooit blijven hangen.
    "cache-control": isHtml ? "no-store" : "no-cache",
    "content-length": String(buf.length),
  });
  res.end(buf);
});

// Inkomend gesprek: een korte, dringende push zonder inhoud. De relay kent geen
// namen of contacten; de app zoekt zelf op wie er belt. iOS toont dit alleen
// als Obscura op het beginscherm staat en meldingen aan staan.
async function ringPush(userId: string, kind: "call" | "request") {
  if (!pushConfigured) return;
  const rec = relay.store.push.get(userId);
  if (!rec) return;
  const now = Date.now();
  if (rec.lastRung && now - rec.lastRung < 10_000) return; // niet stapelen
  rec.lastRung = now;
  try {
    await webpush.sendNotification(rec.subscription, JSON.stringify({ type: kind }), {
      TTL: 60,
      urgency: "high",
    });
  } catch (e) {
    const status = (e as { statusCode?: number }).statusCode;
    if (status === 404 || status === 410) relay.store.push.delete(userId); // abonnement weg
  }
}

// Nieuw bericht: ook zonder inhoud. De relay ziet alleen dat er iets klaarstaat;
// de app haalt het op en ontsleutelt het zelf. Hooguit één melding per 45 s,
// zodat een reeks berichten geen lawine wordt.
const lastMessagePush = new Map<string, number>();
async function messagePush(userId: string) {
  if (!pushConfigured) return;
  const rec = relay.store.push.get(userId);
  if (!rec) return;
  const now = Date.now();
  if (now - (lastMessagePush.get(userId) || 0) < 45_000) return;
  lastMessagePush.set(userId, now);
  try {
    await webpush.sendNotification(rec.subscription, JSON.stringify({ type: "message" }), {
      TTL: 300,
      urgency: "normal",
    });
  } catch (e) {
    const status = (e as { statusCode?: number }).statusCode;
    if (status === 404 || status === 410) {
      relay.store.push.delete(userId); // abonnement weg
      lastMessagePush.delete(userId);
    } else {
      lastMessagePush.delete(userId); // volgende poging mag het opnieuw proberen
    }
  }
}

// Testmelding: laat meteen zien of push op dit toestel aankomt.
async function sendTestPush(userId: string) {
  if (!pushConfigured) return;
  const rec = relay.store.push.get(userId);
  if (!rec) return;
  try {
    await webpush.sendNotification(rec.subscription, JSON.stringify({ type: "test" }), { TTL: 60, urgency: "high" });
  } catch (e) {
    const status = (e as { statusCode?: number }).statusCode;
    if (status === 404 || status === 410) relay.store.push.delete(userId);
  }
}

async function pushDue() {
  if (!pushConfigured) return;
  const now = Date.now();
  for (const [, rec] of relay.store.push) {
    if (now - rec.lastSeen >= 5 * DAY && now - rec.lastNotified >= 6 * DAY) {
      try {
        await webpush.sendNotification(rec.subscription, JSON.stringify({ type: "reminder" }));
        rec.lastNotified = now;
      } catch {
        /* abonnement verlopen */
      }
    }
  }
}
setInterval(pushDue, 6 * 3600_000).unref?.();
setTimeout(pushDue, 5000).unref?.();

server.listen(PORT, () => console.log(`Obscura combined (app + relay + push) op http://localhost:${PORT}`));
