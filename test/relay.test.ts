import test from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { createRelay, type RelayOptions } from "../relay.js";

const KEY_A = "a".repeat(64);
const KEY_B = "b".repeat(64);
const head = (key?: string) => ({
  "content-type": "application/json",
  ...(key ? { "x-access-key": key } : {}),
});

async function start(opts: RelayOptions = {}) {
  const relay = createRelay({ rateLimit: 0, ...opts });
  await new Promise<void>((resolve) => relay.server.listen(0, "127.0.0.1", resolve));
  const { port } = relay.server.address() as AddressInfo;
  return { ...relay, base: `http://127.0.0.1:${port}` };
}

async function register(base: string, userId: string, accessKey: string) {
  return fetch(`${base}/register`, {
    method: "POST",
    headers: head(),
    body: JSON.stringify({
      userId,
      accessKey,
      pubkey: "pub-" + userId,
      bundle: JSON.stringify({ spk: "x", opk: "y", sig: "z", sigPub: "w" }),
    }),
  });
}

const blob = Buffer.alloc(1024, 7).toString("base64");

test("registreren, verzenden en ophalen met cursor", async (t) => {
  const r = await start();
  t.after(() => r.close());

  assert.equal((await register(r.base, "alice1", KEY_A)).status, 200);
  assert.equal((await register(r.base, "bobby1", KEY_B)).status, 200);

  const send = await fetch(`${r.base}/send`, {
    method: "POST",
    headers: head(KEY_A),
    body: JSON.stringify({ to: "bobby1", header: "h", blob }),
  });
  assert.equal(send.status, 200);

  const first = await (await fetch(`${r.base}/fetch`, { headers: head(KEY_B) })).json();
  assert.equal(first.messages.length, 1);
  assert.equal(first.cursor, 1);

  const again = await (await fetch(`${r.base}/fetch?since=${first.cursor}`, { headers: head(KEY_B) })).json();
  assert.equal(again.messages.length, 0, "cursor voorkomt dubbel afleveren");
});

test("accessKey in de querystring wordt niet geaccepteerd", async (t) => {
  const r = await start();
  t.after(() => r.close());
  await register(r.base, "alice1", KEY_A);
  const res = await fetch(`${r.base}/fetch?accessKey=${KEY_A}`);
  assert.equal(res.status, 401);
});

test("een bestaande code kan niet door iemand anders worden overgenomen", async (t) => {
  const r = await start();
  t.after(() => r.close());
  assert.equal((await register(r.base, "slachtoffer", KEY_A)).status, 200);
  const hijack = await register(r.base, "slachtoffer", KEY_B);
  assert.equal(hijack.status, 409);
  const still = await (await fetch(`${r.base}/pubkey?userId=slachtoffer`)).json();
  assert.equal(still.pubkey, "pub-slachtoffer");
});

test("berichten verlopen na de TTL", async (t) => {
  let clock = 1_000_000;
  const r = await start({ now: () => clock });
  t.after(() => r.close());
  await register(r.base, "alice1", KEY_A);
  await register(r.base, "bobby1", KEY_B);
  await fetch(`${r.base}/send`, {
    method: "POST",
    headers: head(KEY_A),
    body: JSON.stringify({ to: "bobby1", header: "h", blob, ttlMs: 1000 }),
  });
  clock += 2000;
  const res = await (await fetch(`${r.base}/fetch`, { headers: head(KEY_B) })).json();
  assert.equal(res.messages.length, 0);
});

test("blob moet exact BUCKET bytes zijn", async (t) => {
  const r = await start();
  t.after(() => r.close());
  await register(r.base, "alice1", KEY_A);
  await register(r.base, "bobby1", KEY_B);
  const res = await fetch(`${r.base}/send`, {
    method: "POST",
    headers: head(KEY_A),
    body: JSON.stringify({ to: "bobby1", header: "h", blob: Buffer.alloc(10).toString("base64") }),
  });
  assert.equal(res.status, 400);
});

test("rate limiting grijpt in", async (t) => {
  const r = await start({ rateLimit: 3 });
  t.after(() => r.close());
  const codes: number[] = [];
  for (let i = 0; i < 5; i++) codes.push((await fetch(`${r.base}/health`)).status);
  assert.equal(codes.filter((c) => c === 429).length, 2);
});

test("/turn levert een bruikbare ijs-configuratie", async (t) => {
  const r = await start();
  t.after(() => r.close());
  const turn = await (await fetch(`${r.base}/turn`)).json();
  assert.ok(Array.isArray(turn.urls) && turn.urls.length > 0);
  assert.ok(typeof turn.username === "string");
  assert.ok(typeof turn.credential === "string");
});

test("/signal neemt een data-string aan en levert hem eenmalig", async (t) => {
  const r = await start();
  t.after(() => r.close());
  await register(r.base, "alice1", KEY_A);
  await register(r.base, "bobby1", KEY_B);

  // Losse velden (zoals de oude client stuurde) horen te falen: de relay bewaart
  // alleen `data`, anders komt er nooit een aanbod aan.
  const los = await fetch(`${r.base}/signal`, {
    method: "POST",
    headers: head(KEY_A),
    body: JSON.stringify({ to: "bobby1", from: "alice1", payload: { t: "offer" }, sig: "x" }),
  });
  assert.equal(los.status, 400);

  const data = JSON.stringify({ from: "alice1", payload: { t: "offer", sdp: "v=0" }, sig: "x" });
  const ok = await fetch(`${r.base}/signal`, {
    method: "POST",
    headers: head(KEY_A),
    body: JSON.stringify({ to: "bobby1", data }),
  });
  assert.equal(ok.status, 200);

  const got = await (await fetch(`${r.base}/signal`, { headers: head(KEY_B) })).json();
  assert.equal(got.signals.length, 1);
  assert.equal(JSON.parse(got.signals[0].data).from, "alice1");

  const leeg = await (await fetch(`${r.base}/signal`, { headers: head(KEY_B) })).json();
  assert.equal(leeg.signals.length, 0);

  const turn = await (await fetch(`${r.base}/turn`)).json();
  assert.equal(turn.own, false);
});

test("alleen een belsignaal meldt de ontvanger voor push", async (t) => {
  const rung: string[] = [];
  const r = await start({ onCallSignal: (userId, kind) => rung.push(`${userId}:${kind}`) });
  t.after(() => r.close());
  await register(r.base, "alice1", KEY_A);
  await register(r.base, "bobby1", KEY_B);

  const post = (extra: Record<string, unknown>) =>
    fetch(`${r.base}/signal`, {
      method: "POST",
      headers: head(KEY_A),
      body: JSON.stringify({ to: "bobby1", data: JSON.stringify({ from: "alice1" }), ...extra }),
    });

  assert.equal((await post({})).status, 200);
  assert.deepEqual(rung, []);
  assert.equal((await post({ call: true })).status, 200);
  assert.deepEqual(rung, ["bobby1:call"]);
  assert.equal((await post({ push: true })).status, 200);
  assert.deepEqual(rung, ["bobby1:call", "bobby1:request"]);
});

test("een contactverzoek blijft liggen, een belsignaal niet", async (t) => {
  let clock = 1_000_000_000;
  const r = await start({ now: () => clock });
  t.after(() => r.close());
  await register(r.base, "alice1", KEY_A);
  await register(r.base, "bobby1", KEY_B);

  const post = (extra: Record<string, unknown>) =>
    fetch(`${r.base}/signal`, {
      method: "POST",
      headers: head(KEY_A),
      body: JSON.stringify({ to: "bobby1", data: JSON.stringify({ from: "alice1" }), ...extra }),
    });

  assert.equal((await post({})).status, 200); // belsignaal: 2 min
  assert.equal((await post({ push: true, ttlMs: 3_600_000 })).status, 200); // verzoek: 1 uur
  clock += 5 * 60_000; // vijf minuten later

  const got = await (await fetch(`${r.base}/signal`, { headers: head(KEY_B) })).json();
  assert.equal(got.signals.length, 1);
  assert.equal(JSON.parse(got.signals[0].data).from, "alice1");
});

test("push testen kan alleen met een abonnement", async (t) => {
  let tested = 0;
  const r = await start({ onPushTest: () => { tested++; } });
  t.after(() => r.close());
  await register(r.base, "alice1", KEY_A);

  const zonder = await fetch(`${r.base}/push/test`, { method: "POST", headers: head(KEY_A), body: "{}" });
  assert.equal(zonder.status, 404);
  assert.equal(tested, 0);

  const sub = { endpoint: "https://push.example/abc", keys: { p256dh: "k", auth: "a" } };
  await fetch(`${r.base}/push/subscribe`, {
    method: "POST",
    headers: head(KEY_A),
    body: JSON.stringify({ subscription: sub }),
  });
  const met = await fetch(`${r.base}/push/test`, { method: "POST", headers: head(KEY_A), body: "{}" });
  assert.equal(met.status, 200);
  assert.equal(tested, 1);
});

test("versleutelde bijlagen zijn eenmalig en alleen voor de ontvanger", async (t) => {
  const r = await start();
  t.after(() => r.close());
  await register(r.base, "alice1", KEY_A);
  await register(r.base, "bobby1", KEY_B);

  const data = Buffer.from("versleutelde inhoud").toString("base64");
  const up = await fetch(`${r.base}/blob`, {
    method: "POST",
    headers: head(KEY_A),
    body: JSON.stringify({ to: "bobby1", data }),
  });
  assert.equal(up.status, 200);
  const { id } = await up.json();

  const afzender = await fetch(`${r.base}/blob?id=${id}`, { headers: head(KEY_A) });
  assert.equal(afzender.status, 404, "de afzender kan de bijlage niet ophalen");

  const got = await (await fetch(`${r.base}/blob?id=${id}`, { headers: head(KEY_B) })).json();
  assert.equal(got.data, data);

  const again = await fetch(`${r.base}/blob?id=${id}`, { headers: head(KEY_B) });
  assert.equal(again.status, 404, "na een keer ophalen is de bijlage weg");
});

test("een bericht meldt de ontvanger, tenzij die net zelf ophaalde", async (t) => {
  let clock = 1_000_000_000;
  const meldingen: string[] = [];
  const r = await start({ now: () => clock, onMessage: (u) => meldingen.push(u) });
  t.after(() => r.close());
  await register(r.base, "alice1", KEY_A);
  await register(r.base, "bobby1", KEY_B);

  const send = () =>
    fetch(`${r.base}/send`, {
      method: "POST",
      headers: head(KEY_A),
      body: JSON.stringify({ to: "bobby1", header: "h", blob }),
    });

  // Zonder pushabonnement: niets om naartoe te melden.
  assert.equal((await send()).status, 200);
  assert.deepEqual(meldingen, []);

  await fetch(`${r.base}/push/subscribe`, {
    method: "POST",
    headers: head(KEY_B),
    body: JSON.stringify({ subscription: { endpoint: "https://push.example/abc" } }),
  });

  clock += 30_000;
  assert.equal((await send()).status, 200);
  assert.deepEqual(meldingen, ["bobby1"]);

  // Net opgehaald (app open): geen melding.
  clock += 5_000;
  await fetch(`${r.base}/fetch`, { headers: head(KEY_B) });
  assert.equal((await send()).status, 200);
  assert.deepEqual(meldingen, ["bobby1"]);
});

test("onbekende ontvanger wordt niet geaccepteerd", async (t) => {
  const r = await start();
  t.after(() => r.close());
  await register(r.base, "alice1", KEY_A);
  const res = await fetch(`${r.base}/send`, {
    method: "POST",
    headers: head(KEY_A),
    body: JSON.stringify({ to: "bestaatniet", header: "h", blob }),
  });
  assert.equal(res.status, 404);
});
