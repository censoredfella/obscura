// Combined server: embedded PWA + zero-knowledge relay + push worker.
// Serves the app from WEBFILES (no web/ folder needed on the host).
import { createServer } from "node:http";
import { extname } from "node:path";
import webpush from "web-push";
import { createRelayHandler } from "./relay.js";
import { WEBFILES } from "./webfiles.js";

const PORT = Number(process.env.PORT || 8080);

const VAPID = {
  subject: "mailto:admin@obscura.local",
  publicKey: process.env.VAPID_PUBLIC || "BIew6rXL4RT0Es2ew6FVOqMjrZ5x9Jr4ug1Gj-m8dOKVcbPQohb83ZJqZn0m_9yVRixy-Q4b_62KP7b-8eAXpIo",
  privateKey: process.env.VAPID_PRIVATE || "T7o4_LokpM4hLP1w8l43uvfRkPad14swIQaWtvtpMxY",
};
webpush.setVapidDetails(VAPID.subject, VAPID.publicKey, VAPID.privateKey);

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

const relay = createRelayHandler();
const RELAY_PATHS = ["/register", "/send", "/fetch", "/pubkey", "/blob", "/signal", "/push/subscribe", "/push/unsubscribe", "/turn"];

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const path = url.pathname;
  if (RELAY_PATHS.includes(path)) return relay.handler(req, res);
  let key = path === "/" ? "index.html" : path.replace(/^\//, "");
  const b64 = WEBFILES[key];
  if (!b64) { res.writeHead(404); return res.end("not found"); }
  const buf = Buffer.from(b64, "base64");
  res.writeHead(200, { "content-type": MIME[extname(key)] ?? "application/octet-stream" });
  res.end(buf);
});

const DAY = 24 * 3600_000;
async function pushDue() {
  const now = Date.now();
  for (const [, rec] of relay.store.push) {
    if (now - rec.lastSeen >= 5 * DAY && now - rec.lastNotified >= 6 * DAY) {
      try { await webpush.sendNotification(rec.subscription, JSON.stringify({ type: "reminder" })); rec.lastNotified = now; } catch {}
    }
  }
}
setInterval(pushDue, 6 * 3600_000).unref?.();
setTimeout(pushDue, 5000).unref?.();

server.listen(PORT, () => console.log(`Obscura combined (embedded app + relay + push) on http://localhost:${PORT}`));