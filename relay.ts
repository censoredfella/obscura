// Zero-knowledge relay with sealed sender + recipient blinding + padding.
//
// Stores (all a full compromise yields):
//   - users:     userId -> { pubkey, tokenHash, queueId, bundle }
//   - queues:    set of valid queueIds (random, not derived from userId)
//   - messages:  { id, toQueue, header, blob, expiresAt }   (1024-byte padded)
//   - blobs:     { id, toQueue, data, expiresAt }           (large E2E attachments)
//   - signals:   { id, toQueue, data, expiresAt }           (WebRTC signalling)
//
// Sealed sender: the sender is NEVER recorded. Recipient blinding: routing is by
// random queueId. Padding: transport blob is a fixed bucket (length hidden).

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { BUCKET } from "./wire.js";

interface UserRec {
  pubkey: string;
  tokenHash: string;
  queueId: string;
  bundle?: string;
}
interface StoredMessage {
  id: string;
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
}
interface Store {
  users: Map<string, UserRec>;
  tokenIndex: Map<string, string>;
  queues: Set<string>;
  messages: StoredMessage[];
  blobs: StoredBlob[];
  signals: StoredBlob[];
  push: Map<string, PushRec>; // userId -> push subscription + activity
}

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function createRelayHandler(opts: { sweepMs?: number; now?: () => number; bucket?: number } = {}) {
  const now = opts.now ?? Date.now;
  const bucket = opts.bucket ?? BUCKET;
  const store: Store = {
    users: new Map(),
    tokenIndex: new Map(),
    queues: new Set(),
    messages: [],
    blobs: [],
    signals: [],
    push: new Map(),
  };

  function purge() {
    const t = now();
    store.messages = store.messages.filter((m) => m.expiresAt > t);
    store.blobs = store.blobs.filter((m) => m.expiresAt > t);
    store.signals = store.signals.filter((m) => m.expiresAt > t);
  }
  function auth(token: unknown): string | null {
    if (typeof token !== "string") return null;
    return store.tokenIndex.get(hashToken(token)) ?? null;
  }
  function readBody(req: IncomingMessage): Promise<string> {
    return new Promise((resolve, reject) => {
      let d = "";
      req.on("data", (c) => (d += c));
      req.on("end", () => resolve(d));
      req.on("error", reject);
    });
  }
  function json(res: ServerResponse, code: number, body: unknown) {
    res.writeHead(code, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  }
  function queueOf(token: unknown): string | null {
    const uid = auth(token);
    if (!uid) return null;
    return store.users.get(uid)?.queueId ?? null;
  }

  const handler = async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const path = url.pathname;

      if (req.method === "POST" && path === "/register") {
        const b = JSON.parse((await readBody(req)) || "{}");
        if (typeof b.userId !== "string" || typeof b.pubkey !== "string" || typeof b.accessKey !== "string") {
          return json(res, 400, { error: "userId, pubkey, accessKey required" });
        }
        const queueId = typeof b.queueId === "string" ? b.queueId : randomBytes(16).toString("hex");
        const th = hashToken(b.accessKey);
        store.users.set(b.userId, {
          pubkey: b.pubkey,
          tokenHash: th,
          queueId,
          bundle: typeof b.bundle === "string" ? b.bundle : "",
        });
        store.tokenIndex.set(th, b.userId);
        store.queues.add(queueId);
        const pr = store.push.get(b.userId);
        if (pr) pr.lastSeen = now();
        return json(res, 200, { ok: true, queueId });
      }

      if (req.method === "POST" && path === "/send") {
        const b = JSON.parse((await readBody(req)) || "{}");
        if (!auth(b.accessKey)) return json(res, 401, { error: "unauthorized" });
        if (typeof b.toQueue !== "string" || typeof b.header !== "string" || typeof b.blob !== "string") {
          return json(res, 400, { error: "toQueue, header, blob required" });
        }
        if (!store.queues.has(b.toQueue)) return json(res, 404, { error: "unknown queue" });
        const raw = Buffer.from(b.blob, "base64");
        if (raw.length !== bucket) {
          return json(res, 400, { error: `blob must be padded to ${bucket} bytes` });
        }
        const ttlMs = Number.isFinite(b.ttlMs) && b.ttlMs > 0 ? Math.min(b.ttlMs, 7 * 24 * 3600_000) : 24 * 3600_000;
        purge();
        store.messages.push({ id: randomUUID(), toQueue: b.toQueue, header: b.header, blob: b.blob, expiresAt: now() + ttlMs });
        return json(res, 200, { ok: true });
      }

      if (req.method === "GET" && path === "/fetch") {
        const uid = auth(url.searchParams.get("accessKey"));
        if (!uid) return json(res, 401, { error: "unauthorized" });
        const rec = store.users.get(uid)!;
        const peek = url.searchParams.get("peek") === "1";
        purge();
        const pr = store.push.get(uid);
        if (pr) pr.lastSeen = now();
        const out = store.messages
          .filter((m) => m.toQueue === rec.queueId)
          .map((m) => ({ id: m.id, header: m.header, blob: m.blob, expiresAt: m.expiresAt }));
        if (!peek) store.messages = store.messages.filter((m) => m.toQueue !== rec.queueId);
        return json(res, 200, { messages: out });
      }

      if (req.method === "GET" && path === "/pubkey") {
        const uid = url.searchParams.get("userId");
        const rec = uid ? store.users.get(uid) : undefined;
        if (!rec) return json(res, 404, { error: "unknown user" });
        return json(res, 200, { userId: uid, pubkey: rec.pubkey, bundle: rec.bundle ?? "" });
      }

      // Large E2E attachments (already-encrypted blobs; server sees ciphertext).
      if (req.method === "POST" && path === "/blob") {
        const b = JSON.parse((await readBody(req)) || "{}");
        if (!auth(b.accessKey)) return json(res, 401, { error: "unauthorized" });
        if (typeof b.toQueue !== "string" || typeof b.data !== "string") {
          return json(res, 400, { error: "toQueue, data required" });
        }
        if (!store.queues.has(b.toQueue)) return json(res, 404, { error: "unknown queue" });
        if (b.data.length > 4_000_000) return json(res, 400, { error: "blob too large" });
        const ttlMs = Number.isFinite(b.ttlMs) && b.ttlMs > 0 ? Math.min(b.ttlMs, 7 * 24 * 3600_000) : 24 * 3600_000;
        purge();
        const id = randomUUID();
        store.blobs.push({ id, toQueue: b.toQueue, data: b.data, expiresAt: now() + ttlMs });
        return json(res, 200, { ok: true, id });
      }

      if (req.method === "GET" && path === "/blob") {
        const uid = auth(url.searchParams.get("accessKey"));
        if (!uid) return json(res, 401, { error: "unauthorized" });
        const rec = store.users.get(uid)!;
        const id = url.searchParams.get("id");
        purge();
        const out = store.blobs
          .filter((m) => m.toQueue === rec.queueId && (!id || m.id === id))
          .map((m) => ({ id: m.id, data: m.data, expiresAt: m.expiresAt }));
        return json(res, 200, { blobs: out });
      }

      // WebRTC signalling (SDP/ICE). Metadata only; media stays DTLS-SRTP.
      if (req.method === "POST" && path === "/signal") {
        const b = JSON.parse((await readBody(req)) || "{}");
        if (!auth(b.accessKey)) return json(res, 401, { error: "unauthorized" });
        if (typeof b.toQueue !== "string" || typeof b.data !== "string") {
          return json(res, 400, { error: "toQueue, data required" });
        }
        if (!store.queues.has(b.toQueue)) return json(res, 404, { error: "unknown queue" });
        if (b.data.length > 200_000) return json(res, 400, { error: "signal too large" });
        purge();
        store.signals.push({ id: randomUUID(), toQueue: b.toQueue, data: b.data, expiresAt: now() + 120_000 });
        return json(res, 200, { ok: true });
      }

      if (req.method === "GET" && path === "/signal") {
        const uid = auth(url.searchParams.get("accessKey"));
        if (!uid) return json(res, 401, { error: "unauthorized" });
        const rec = store.users.get(uid)!;
        purge();
        const out = store.signals
          .filter((m) => m.toQueue === rec.queueId)
          .map((m) => ({ id: m.id, data: m.data, expiresAt: m.expiresAt }));
        store.signals = store.signals.filter((m) => m.toQueue !== rec.queueId); // deliver-once
        return json(res, 200, { signals: out });
      }

      // Push subscription (for the weekly "open the app" reminder).
      if (req.method === "POST" && path === "/push/subscribe") {
        const b = JSON.parse((await readBody(req)) || "{}");
        const uid = auth(b.accessKey);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        if (!b.subscription || typeof b.subscription.endpoint !== "string") {
          return json(res, 400, { error: "subscription required" });
        }
        const prev = store.push.get(uid);
        store.push.set(uid, {
          subscription: b.subscription,
          lastSeen: now(),
          lastNotified: prev?.lastNotified ?? 0,
        });
        return json(res, 200, { ok: true });
      }

      if (req.method === "POST" && path === "/push/unsubscribe") {
        const b = JSON.parse((await readBody(req)) || "{}");
        const uid = auth(b.accessKey);
        if (!uid) return json(res, 401, { error: "unauthorized" });
        store.push.delete(uid);
        return json(res, 200, { ok: true });
      }

      // TURN credentials for NAT traversal (4G <-> WiFi). Empty = STUN only.
      if (req.method === "GET" && path === "/turn") {
        return json(res, 200, {
          url: process.env.TURN_URL || "",
          user: process.env.TURN_USER || "",
          pass: process.env.TURN_PASS || "",
        });
      }

      return json(res, 404, { error: "not found" });
    } catch (e) {
      return json(res, 500, { error: (e as Error).message });
    }
  };

  const sweep = setInterval(purge, opts.sweepMs ?? 10_000);
  sweep.unref?.();
  return {
    handler,
    store,
    bucket,
    close: () => clearInterval(sweep),
  };
}

export function createRelay(opts: { sweepMs?: number; now?: () => number; bucket?: number } = {}) {
  const { handler, store, bucket, close } = createRelayHandler(opts);
  const server = createServer(handler);
  return { server, store, bucket, close: () => { close(); server.close(); } };
}