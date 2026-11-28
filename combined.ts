// Combined server: serves the PWA (web/) AND the zero-knowledge relay on ONE
// port, plus the weekly Web-Push worker (reminder before the 7-day wipe).
// Run: npx tsx src/server/combined.ts
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { join, extname, normalize } from "node:path";
import webpush from "web-push";
import { createRelayHandler } from "./relay.js";

const ROOT = join(process.cwd(), "web");
const PORT = Number(process.env.PORT || 8080);

// VAPID (generated once; keep private). Public key is embedded in web/app.js.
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
  if (RELAY_PATHS.includes(path)) {
    return relay.handler(req, res);
  }
  try {
    const rel = path === "/" ? "/index.html" : path;
    const file = normalize(join(ROOT, rel));
    if (!file.startsWith(ROOT)) {
      res.writeHead(403);
      return res.end("forbidden");
    }
    const data = await readFile(file);
    res.writeHead(200, { "content-type": MIME[extname(file)] ?? "application/octet-stream" });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end("not found");
  }
});

// Weekly Web-Push worker: remind users who have not opened the app for ~5 days
// (the app wipes itself at 7 days). Content-free; no email/number involved.
const DAY = 24 * 3600_000;
async function pushDue() {
  const now = Date.now();
  for (const [uid, rec] of relay.store.push) {
    const inactive = now - rec.lastSeen;
    if (inactive >= 5 * DAY && now - rec.lastNotified >= 6 * DAY) {
      try {
        await webpush.sendNotification(rec.subscription, JSON.stringify({ type: "reminder" }));
        rec.lastNotified = now;
      } catch {
        /* expired/invalid subscription: leave it; the user re-subscribes on open */
      }
    }
    void uid;
  }
}
setInterval(pushDue, 6 * 3600_000).unref?.();
setTimeout(pushDue, 5000).unref?.();

server.listen(PORT, () => console.log(`Obscura combined (app + relay + push) on http://localhost:${PORT}`));