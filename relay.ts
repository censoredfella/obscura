// Zero-knowledge relay: het doorgeefluik, geen archief.
//
// Bewaart per ontvanger alleen wat onderweg is, met een korte TTL:
//   users    code -> { pubkey, bundle, tokenHash, queueId }   (queueId is random, nooit publiek)
//   messages { seq, toQueue, header, blob, expiresAt }        (altijd BUCKET bytes, gepad)
//   blobs    { toQueue, data, expiresAt }                     (versleutelde bijlagen/memo's)
//   signals  { toQueue, data, expiresAt }                     (WebRTC-signalering, 2 min)
//   push     code -> { subscription, lastSeen, lastNotified }  (wekelijkse herinnering)
//
// Er is geen geschiedenis, geen logboek en geen koppeling met een e-mailadres of
// telefoonnummer. Na een herstart is alles weg — dat is de bedoeling.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { BUCKET } from "./wire.js";

const MAX_JSON = 64 * 1024;
// Foto's en memo's gaan versleuteld als base64 door /blob. Base64 maakt ~33%
// groter, dus de limiet moet ruim boven de clientlimiet (8 MB) liggen.
const MAX_BLOB = 12 * 1024 * 1024;
const DAY = 24 * 3600_000;

export interface UserRec {
  pubkey: string;
  bundle: string;
  tokenHash: string;
  queueId: string;
  lastSeen: number;
}
interface StoredMessage {
  id: string;
  seq: number;
  toQueue: string;
  header: string;
  blob: string;
  expiresAt: number;
}
interface StoredBlob {
  id: string;
  toQueue: string;
  data: string;
  expiresAt: number;
}
interface PushRec {
  subscription: { endpoint: string; keys?: { p256dh: string; auth: string } };
  lastSeen: number;
  lastNotified: number;
  /** Laatst gestuurde gespreksmelding, tegen stapelen van pushberichten. */
  lastRung?: number;
}
export interface Store {
  users: Map<string, UserRec>;
  tokenIndex: Map<string, string>;
  queues: Set<string>;
  messages: StoredMessage[];
  blobs: StoredBlob[];
  signals: StoredBlob[];
  push: Map<string, PushRec>;
  seq: number;
}

export interface RelayOptions {
  sweepMs?: number;
  now?: () => number;
  bucket?: number;
  /** Maximale berichten per IP per minuut (0 = uit). */
  rateLimit?: number;
  /**
   * Wordt aangeroepen zodra er een melding voor iemand klaarstaat: een
   * belsignaal (`call`) of een contactverzoek (`request`). De relay zelf kent
   * geen push: combined.ts laat de telefoon overgaan of meldt het verzoek.
   */
  onCallSignal?: (userId: string, kind: "call" | "request") => void;
  /** Stuurt een testmelding naar een gebruiker (knop in de instellingen). */
  onPushTest?: (userId: string) => void;
  /**
   * Wordt aangeroepen als er een bericht voor iemand klaarstaat en die persoon
   * niet net zelf al ophaalde. Zo weet de telefoon dat er iets is zonder dat de
   * relay ooit de inhoud ziet.
   */
  onMessage?: (userId: string) => void;
}

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}
function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Kortlevende TURN-credentials (coturn REST-auth) of een vaste configuratie. */
function turnCredentials() {
  const ttl = Number(process.env.TURN_TTL_SECONDS || 3600);
  const secret = process.env.TURN_SECRET || "";
  const urls = (process.env.TURN_URLS || process.env.TURN_URL || "")
    .split(",")
    .map((u) => u.trim())
    .filter(Boolean);

  if (secret && urls.length) {
    const expires = Math.floor(Date.now() / 1000) + ttl;
    const username = `${expires}:obscura`;
    const credential = createHmac("sha1", secret).update(username).digest("base64");
    return { urls, username, credential, ttl, own: true };
  }
  if (urls.length) {
    return {
      urls,
      username: process.env.TURN_USER || "",
      credential: process.env.TURN_PASS || "",
      ttl,
      own: true,
    };
  }
  // Fallback: publieke STUN + gratis TURN-relay, zodat bellen tussen netwerken
  // werkt zonder eigen infra. Media blijft end-to-end versleuteld (DTLS-SRTP);
  // de relay ziet alleen versleutelde pakketten. Zet TURN_* voor eigen infra.
  return {
    urls: [
      "stun:stun.l.google.com:19302",
      "stun:stun.cloudflare.com:3478",
      "turn:openrelay.metered.ca:80",
      "turn:openrelay.metered.ca:443",
      "turns:openrelay.metered.ca:443",
    ],
    username: "openrelayproject",
    credential: "openrelayproject",
    ttl,
    // `own: false` betekent: geen eigen TURN. De client mag dan niet relay-only
    // gaan, want dan blokkeert een trage of dode publieke relay elk gesprek.
    own: false,
  };
}

export function createRelayHandler(opts: RelayOptions = {}) {
  const now = opts.now ?? Date.now;
  const bucket = opts.bucket ?? BUCKET;
  const rateLimit = opts.rateLimit ?? 600;
  const store: Store = {
    users: new Map(),
    tokenIndex: new Map(),
    queues: new Set(),
    messages: [],
    blobs: [],
    signals: [],
    push: new Map(),
    seq: 0,
  };
  const hits = new Map<string, { count: number; reset: number }>();

  function purge() {
    const t = now();
    store.messages = store.messages.filter((m) => m.expiresAt > t);
    store.blobs = store.blobs.filter((m) => m.expiresAt > t);
    store.signals = store.signals.filter((m) => m.expiresAt > t);
  }

  function auth(req: IncomingMessage): string | null {
    const raw = req.headers["x-access-key"];
    const token = Array.isArray(raw) ? raw[0] : raw;
    if (typeof token !== "string" || token.length < 16 || token.length > 256) return null;
    return store.tokenIndex.get(hashToken(token)) ?? null;
  }
  function queueOf(userId: string): string | null {
    return store.users.get(userId)?.queueId ?? null;
  }
  function readBody(req: IncomingMessage, max: number): Promise<string> {
    return new Promise((resolve, reject) => {
      let size = 0;
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => {
        size += c.length;
        if (size > max) {
          reject(Object.assign(new Error("payload te groot"), { status: 413 }));
          req.destroy();
          return;
        }
        chunks.push(c);
      });
      req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      req.on("error", reject);
    });
  }
  function json(res: ServerResponse, code: number, body: unknown) {
    res.writeHead(code, {
      "content-type": "application/json",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    });
    res.end(JSON.stringify(body));
  }
  function limited(ip: string): boolean {
    if (!rateLimit) return false;
    const t = now();
    const rec = hits.get(ip);
    if (!rec || rec.reset < t) {
      hits.set(ip, { count: 1, reset: t + 60_000 });
      return false;
    }
    rec.count++;
    return rec.count > rateLimit;
  }
  const allowedOrigins = (process.env.PUBLIC_ORIGIN || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  function sameOrigin(req: IncomingMessage): boolean {
    const origin = req.headers.origin;
    if (!origin) return true; // curl / native app
    if (allowedOrigins.includes(origin)) return true;
    let host: string;
    try {
      host = new URL(origin).host;
    } catch {
      return false;
    }
    const candidates = [req.headers.host, req.headers["x-forwarded-host"]]
      .flat()
      .filter((h): h is string => typeof h === "string" && h.length > 0);
    if (candidates.includes(host)) return true;
    // Achter een proxy die Host herschrijft: PUBLIC_ORIGIN zetten.
    console.warn(`cross-origin geweigerd: origin=${origin} host=${req.headers.host} xfh=${req.headers["x-forwarded-host"] ?? "-"}`);
    return false;
  }

  const handler = async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const path = url.pathname;
      const ip = (req.socket.remoteAddress || "?").toString();

      if (req.method === "POST" && !sameOrigin(req)) return json(res, 403, { error: "cross-origin" });
      if (limited(ip)) {
        res.setHeader("retry-after", "60");
        return json(res, 429, { error: "te veel verzoeken" });
      }
      if (path === "/health") {
        purge();
        return json(res, 200, { ok: true, uptime: Math.round(process.uptime()) });
      }

      // Registratie: één code hoort bij één identiteit. Herregistratie met een
      // andere accessKey wordt geweigerd, anders kan iedereen die je code kent
      // jouw sleutels vervangen (MITM).
      if (req.method === "POST" && path === "/register") {
        const b = JSON.parse((await readBody(req, MAX_JSON)) || "{}");
        if (typeof b.userId !== "string" || typeof b.pubkey !== "string" || typeof b.accessKey !== "string") {
          return json(res, 400, { error: "userId, pubkey, accessKey vereist" });
        }
        if (b.userId.length < 4 || b.userId.length > 64) return json(res, 400, { error: "ongeldige code" });
        if (b.accessKey.length < 32 || b.accessKey.length > 256) return json(res, 400, { error: "ongeldige accessKey" });
        if (b.pubkey.length > 512) return json(res, 400, { error: "ongeldige pubkey" });

        const th = hashToken(b.accessKey);
        const existing = store.users.get(b.userId);
        if (existing && !safeEqual(existing.tokenHash, th)) {
          return json(res, 409, { error: "code is al in gebruik" });
        }
        const queueId = existing?.queueId ?? randomBytes(16).toString("hex");
        store.users.set(b.userId, {
          pubkey: b.pubkey,
          bundle: typeof b.bundle === "string" ? b.bundle.slice(0, 4096) : "",
          tokenHash: th,
          queueId,
          lastSeen: now(),
        });
        store.tokenIndex.set(th, b.userId);
        store.queues.add(queueId);
        const pr = store.push.get(b.userId);
        if (pr) pr.lastSeen = now();
        return json(res, 200, { ok: true });
      }

      if (req.method === "POST" && path === "/send") {
        const uid = auth(req);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        const b = JSON.parse((await readBody(req, MAX_JSON)) || "{}");
        const to = typeof b.to === "string" ? store.users.get(b.to) : undefined;
        if (!to) return json(res, 404, { error: "onbekende ontvanger" });
        if (typeof b.header !== "string" || typeof b.blob !== "string") {
          return json(res, 400, { error: "header en blob vereist" });
        }
        if (b.header.length > 512) return json(res, 400, { error: "header te groot" });
        const raw = Buffer.from(b.blob, "base64");
        if (raw.length !== bucket) return json(res, 400, { error: `blob moet ${bucket} bytes zijn` });
        const ttlMs = Number.isFinite(b.ttlMs) && b.ttlMs > 0 ? Math.min(b.ttlMs, 7 * DAY) : DAY;
        purge();
        store.messages.push({
          id: randomUUID(),
          seq: ++store.seq,
          toQueue: to.queueId,
          header: b.header,
          blob: b.blob,
          expiresAt: now() + ttlMs,
        });
        // Inhoudsloze melding, zodat de ontvanger het niet hoeft te pollen om te
        // weten dát er iets klaarstaat. Haalde die net op (app open), dan slaan
        // we het over: die ziet het bericht toch al.
        const pr = store.push.get(b.to as string);
        if (pr && now() - pr.lastSeen > 15_000) {
          try { opts.onMessage?.(b.to as string); } catch (_) {}
        }
        return json(res, 200, { ok: true });
      }

      if (req.method === "GET" && path === "/fetch") {
        const uid = auth(req);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        const rec = store.users.get(uid)!;
        const since = Number(url.searchParams.get("since") || 0);
        purge();
        rec.lastSeen = now();
        const pr = store.push.get(uid);
        if (pr) pr.lastSeen = now();
        const out = store.messages
          .filter((m) => m.toQueue === rec.queueId && m.seq > since)
          .map((m) => ({ id: m.id, seq: m.seq, header: m.header, blob: m.blob, expiresAt: m.expiresAt }));
        return json(res, 200, { messages: out, cursor: out.length ? out[out.length - 1].seq : since });
      }

      if (req.method === "GET" && path === "/pubkey") {
        const userId = url.searchParams.get("userId");
        const rec = userId ? store.users.get(userId) : undefined;
        if (!rec) return json(res, 404, { error: "onbekende code" });
        return json(res, 200, { userId, pubkey: rec.pubkey, bundle: rec.bundle });
      }

      if (req.method === "POST" && path === "/blob") {
        const uid = auth(req);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        const b = JSON.parse((await readBody(req, MAX_BLOB)) || "{}");
        const to = typeof b.to === "string" ? store.users.get(b.to) : undefined;
        if (!to) return json(res, 404, { error: "onbekende ontvanger" });
        if (typeof b.data !== "string") return json(res, 400, { error: "data vereist" });
        if (b.data.length > MAX_BLOB) return json(res, 400, { error: "blob te groot" });
        const ttlMs = Number.isFinite(b.ttlMs) && b.ttlMs > 0 ? Math.min(b.ttlMs, 7 * DAY) : DAY;
        purge();
        const id = randomUUID();
        store.blobs.push({ id, toQueue: to.queueId, data: b.data, expiresAt: now() + ttlMs });
        return json(res, 200, { ok: true, id });
      }

      if (req.method === "GET" && path === "/blob") {
        const uid = auth(req);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        const rec = store.users.get(uid)!;
        const id = url.searchParams.get("id");
        purge();
        const hit = store.blobs.find((m) => m.toQueue === rec.queueId && (!id || m.id === id));
        if (!hit) return json(res, 404, { error: "blob verlopen" });
        store.blobs = store.blobs.filter((m) => m.id !== hit.id); // eenmalig ophalen
        return json(res, 200, { id: hit.id, data: hit.data });
      }

      // WebRTC-signalering (SDP/ICE). Alleen metadata; media blijft DTLS-SRTP.
      if (req.method === "POST" && path === "/signal") {
        const uid = auth(req);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        const b = JSON.parse((await readBody(req, MAX_JSON)) || "{}");
        const to = typeof b.to === "string" ? store.users.get(b.to) : undefined;
        if (!to) return json(res, 404, { error: "onbekende ontvanger" });
        if (typeof b.data !== "string") return json(res, 400, { error: "data vereist" });
        if (b.data.length > 200_000) return json(res, 400, { error: "signaal te groot" });
        // Belsignalen leven kort, een contactverzoek mag dagen wachten tot de
        // ander de app opent.
        const ttlMs = Number.isFinite(b.ttlMs) && b.ttlMs > 0 ? Math.min(b.ttlMs, 7 * DAY) : 120_000;
        purge();
        store.signals.push({ id: randomUUID(), toQueue: to.queueId, data: b.data, expiresAt: now() + ttlMs });
        // Laat de ontvanger overgaan, ook als de app dicht is.
        if (b.call === true) {
          try { opts.onCallSignal?.(b.to as string, "call"); } catch (_) {}
        } else if (b.push === true) {
          try { opts.onCallSignal?.(b.to as string, "request"); } catch (_) {}
        }
        return json(res, 200, { ok: true });
      }

      if (req.method === "GET" && path === "/signal") {
        const uid = auth(req);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        const rec = store.users.get(uid)!;
        purge();
        const out = store.signals.filter((m) => m.toQueue === rec.queueId).map((m) => ({ id: m.id, data: m.data }));
        store.signals = store.signals.filter((m) => m.toQueue !== rec.queueId); // eenmalig
        return json(res, 200, { signals: out });
      }

      if (req.method === "POST" && path === "/push/subscribe") {
        const uid = auth(req);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        const b = JSON.parse((await readBody(req, MAX_JSON)) || "{}");
        if (!b.subscription || typeof b.subscription.endpoint !== "string") {
          return json(res, 400, { error: "subscription vereist" });
        }
        const prev = store.push.get(uid);
        store.push.set(uid, {
          subscription: b.subscription,
          lastSeen: now(),
          lastNotified: prev?.lastNotified ?? 0,
        });
        return json(res, 200, { ok: true });
      }

      if (req.method === "POST" && path === "/push/test") {
        const uid = auth(req);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        if (!store.push.has(uid)) return json(res, 404, { error: "geen push-abonnement" });
        try { opts.onPushTest?.(uid); } catch (_) {}
        return json(res, 200, { ok: true });
      }

      if (req.method === "POST" && path === "/push/unsubscribe") {
        const uid = auth(req);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        store.push.delete(uid);
        return json(res, 200, { ok: true });
      }

      if (req.method === "GET" && path === "/turn") {
        return json(res, 200, turnCredentials());
      }

      // Publieke VAPID-sleutel voor web push (de private sleutel blijft in de omgeving).
      if (req.method === "GET" && path === "/vapid") {
        return json(res, 200, { publicKey: process.env.VAPID_PUBLIC || "" });
      }

      return json(res, 404, { error: "not found" });
    } catch (e) {
      const err = e as Error & { status?: number };
      if (!res.headersSent) json(res, err.status || 500, { error: err.status ? err.message : "serverfout" });
    }
  };

  const sweep = setInterval(purge, opts.sweepMs ?? 10_000);
  sweep.unref?.();
  return { handler, store, bucket, close: () => clearInterval(sweep) };
}

export function createRelay(opts: RelayOptions = {}) {
  const { handler, store, bucket, close } = createRelayHandler(opts);
  const server = createServer(handler);
  return {
    server,
    store,
    bucket,
    close: () => {
      close();
      server.close();
    },
  };
}
