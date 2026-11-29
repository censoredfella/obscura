// Obscura PWA — één bestand, geen framework.
//
// Wat op dit toestel staat: één versleutelde blob (AES-256-GCM) waarvan de
// sleutel met PBKDF2-SHA256 uit je PIN komt. Zonder PIN is die blob niet te
// lezen. Berichten zelf worden nooit bewaard: ze leven in het geheugen en
// verdwijnen na de ingestelde tijd.
const C = window.ObscuraCore;
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();
const STORE = "obscura.vault.v3";
const STORE_LEGACY = "obscura.vault.v2";
const ATTEMPTS = "obscura.attempts";
const MAX_ATTEMPTS = 10;
const ITER = 310000; // alleen nog voor een oude v2-kluis
const ARGON_OPS = 3;
const ARGON_MEM = 64 * 1024 * 1024;

// ---------- helpers ----------
const b64 = (u8) => {
  let s = "";
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64u = (u8) => b64(u8).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => unb64(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
const randB64 = (n) => b64(crypto.getRandomValues(new Uint8Array(n)));
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const on = (id, fn) => { const el = $(id); if (el) el.onclick = fn; };

function toast(msg) {
  let t = $("toast");
  if (!t) {
    t = document.createElement("div");
    t.id = "toast";
    t.style.cssText = "position:fixed;left:50%;bottom:90px;transform:translateX(-50%);background:#1E1E1E;color:#F5F5F5;border:1px solid #262626;padding:10px 14px;border-radius:12px;font-size:14px;z-index:9999;max-width:80%;text-align:center";
    document.body.appendChild(t);
  }
  t.textContent = msg;
  t.style.display = "block";
  clearTimeout(toast._t);
  toast._t = setTimeout(() => (t.style.display = "none"), 3400);
}
window.addEventListener("error", (e) => toast("Fout: " + (e.message || "onbekend")));
window.addEventListener("unhandledrejection", (e) => toast("Fout: " + ((e.reason && e.reason.message) || "onbekend")));

// ---------- staat ----------
let vault = null; // { identity, sigPub, code, access, bundle, contacts, duress, ttlH, autoLock, notif, cursor, sessions }
let vkey = null; // AES-sleutel uit de PIN
let sessions = {}; // code -> live sessie
let chats = {}; // code -> { msgs: [{ mine, text, ts, expiresAt }] }
let unlocked = false;
let polling = false;
let pollTimer = null;
let currentChat = null;
let scanStream = null;

const identity = () => ({ publicKey: unb64(vault.identity.pub), privateKey: unb64(vault.identity.priv) });
const myBundle = () => ({
  identityKey: identity(),
  // De privésleutels zijn nodig om een inkomende X3DH te kunnen afronden.
  signedPrekey: { publicKey: unb64(vault.bundle.spk.pub), privateKey: unb64(vault.bundle.spk.priv) },
  oneTimePrekey: { publicKey: unb64(vault.bundle.opk.pub), privateKey: unb64(vault.bundle.opk.priv) },
  signature: unb64(vault.bundle.sig),
});
const ttlMs = () => (vault?.ttlH || 24) * 3600_000;
const contactOf = (code) => (vault?.contacts || {})[code];
const nameOf = (code) => contactOf(code)?.name || "Contact " + String(code).slice(0, 4).toUpperCase();

// ---------- opslag: versleutelde blob ----------
async function pbkdf2Bits(pin, saltB64, bits) {
  const base = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveBits"]);
  const out = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unb64(saltB64), iterations: ITER, hash: "SHA-256" }, base, bits);
  return new Uint8Array(out);
}
async function aesKey(pin, saltB64) {
  const base = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: unb64(saltB64), iterations: ITER, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}
// Argon2id: memory-hard, dus veel duurder om te kraken dan PBKDF2 bij dezelfde wachttijd.
async function argonKey(secret, saltB64) {
  const raw = C.argon2idKey(secret, unb64(saltB64), ARGON_OPS, ARGON_MEM);
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
const digest = async (str) => new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(str)));

async function saveVault() {
  if (!vault || !vkey) return;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, vkey, enc.encode(JSON.stringify(vault)));
  localStorage.setItem(
    STORE,
    JSON.stringify({ v: 3, kdf: "argon2id", mode: vault.mode || "pin", salt: vault.salt, iv: b64(iv), ct: b64(new Uint8Array(ct)) }),
  );
  localStorage.removeItem(STORE_LEGACY);
}
function hasVault() {
  return Boolean(localStorage.getItem(STORE) || localStorage.getItem(STORE_LEGACY));
}
function vaultMode() {
  try {
    return JSON.parse(localStorage.getItem(STORE) || "null")?.mode === "pass" ? "pass" : "pin";
  } catch (_) {
    return "pin";
  }
}
async function openVault(secret) {
  const raw = localStorage.getItem(STORE);
  if (raw) {
    const box = JSON.parse(raw);
    const key = await argonKey(secret, box.salt);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(box.iv) }, key, unb64(box.ct));
    const data = JSON.parse(dec.decode(pt));
    data.salt = box.salt;
    return { data, key, legacy: false };
  }
  const old = localStorage.getItem(STORE_LEGACY);
  if (old) {
    const box = JSON.parse(old);
    const key = await aesKey(secret, box.salt);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(box.iv) }, key, unb64(box.ct));
    const data = JSON.parse(dec.decode(pt));
    data.salt = box.salt;
    return { data, key, legacy: true };
  }
  return null;
}
function persistSession(code) {
  if (!vault || !sessions[code]) return;
  vault.sessions[code] = C.exportSession(sessions[code]);
  saveVault();
}
function persistAllSessions() {
  for (const code of Object.keys(sessions)) persistSession(code);
}

// ---------- wissen ----------
async function wipeLocal() {
  try {
    const reg = await navigator.serviceWorker?.getRegistration();
    const sub = await reg?.pushManager?.getSubscription();
    if (sub) await sub.unsubscribe();
  } catch (_) {}
  try {
    localStorage.clear();
  } catch (_) {}
  try {
    const keys = await caches.keys();
    await Promise.all(keys.map((k) => caches.delete(k)));
  } catch (_) {}
  try {
    const regs = await navigator.serviceWorker.getRegistrations();
    await Promise.all(regs.map((r) => r.unregister()));
  } catch (_) {}
  vault = null;
  vkey = null;
  sessions = {};
  chats = {};
  unlocked = false;
  clearInterval(pollTimer);
  pollTimer = null;
  for (const id of ["msgs", "chatList", "contactList"]) if ($(id)) $(id).innerHTML = "";
}

// ---------- transport ----------
async function api(path, body) {
  const headers = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (vault?.access) headers["x-access-key"] = vault.access;
  const res = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return res;
}
async function register() {
  try {
    const res = await api("/register", {
      userId: vault.code,
      accessKey: vault.access,
      pubkey: vault.identity.pub,
      bundle: JSON.stringify({
        spk: vault.bundle.spk.pub,
        opk: vault.bundle.opk.pub,
        sig: vault.bundle.sig,
        sigPub: vault.sigPub,
      }),
    });
    if (res.status === 409) toast("Deze code is al in gebruik op de relay — maak een nieuwe code.");
  } catch (_) {
    toast("Relay niet bereikbaar");
  }
}

// ---------- sessies ----------
function roleFor(code) {
  return vault.code < code ? "initiator" : "responder";
}
function bundleOf(contact) {
  return {
    identityKey: { publicKey: unb64(contact.id), privateKey: new Uint8Array(32) },
    signedPrekey: { publicKey: unb64(contact.spk), privateKey: new Uint8Array(32) },
    oneTimePrekey: { publicKey: unb64(contact.opk), privateKey: new Uint8Array(32) },
    signature: unb64(contact.sig),
  };
}
async function ensureSession(code) {
  if (sessions[code]) return sessions[code];
  const contact = contactOf(code);
  if (!contact) return null;
  if (vault.sessions[code]) {
    try {
      sessions[code] = C.importSession(vault.sessions[code]);
      return sessions[code];
    } catch (_) {}
  }
  if (roleFor(code) !== "initiator") return null;
  try {
    const { session } = C.createInitiatorSession(identity(), bundleOf(contact), unb64(contact.sigPub));
    sessions[code] = session;
    persistSession(code);
    await sendRaw(code, "\u0000HS");
    return session;
  } catch (e) {
    toast("Kon geen sessie maken: " + e.message);
    return null;
  }
}
async function sendRaw(code, text) {
  const session = sessions[code];
  if (!session) return;
  const { header, ciphertext } = C.encrypt(session, text);
  persistSession(code);
  const blob = b64(C.toWire(ciphertext));
  const payload = `${b64(header.dh)}:${header.pn}:${header.n}`;
  await api("/send", { to: code, header: payload, blob, ttlMs: ttlMs() });
}

// Eén bericht kan bij elk contact horen (sealed sender): probeer op kopieën.
function routeDecrypt(header, ct) {
  for (const code of Object.keys(sessions)) {
    const clone = C.cloneSession(sessions[code]);
    try {
      const pt = C.decrypt(clone, header, ct);
      sessions[code] = clone;
      persistSession(code);
      return { code, text: dec.decode(pt) };
    } catch (_) {}
  }
  for (const [code, contact] of Object.entries(vault.contacts)) {
    if (sessions[code]) continue;
    try {
      const { session } = C.createResponderSession(myBundle(), unb64(contact.id), header.dh);
      const pt = C.decrypt(session, header, ct);
      sessions[code] = session;
      persistSession(code);
      return { code, text: dec.decode(pt) };
    } catch (_) {}
  }
  return null;
}

function pushMsg(code, msg) {
  chats[code] = chats[code] || { msgs: [] };
  chats[code].msgs.push(msg);
  if (currentChat === code) renderMsgs();
  renderChats();
}
function schedulePrune() {
  clearInterval(schedulePrune._t);
  schedulePrune._t = setInterval(() => {
    let changed = false;
    const now = Date.now();
    for (const c of Object.values(chats)) {
      const before = c.msgs.length;
      c.msgs = c.msgs.filter((m) => m.expiresAt > now);
      if (c.msgs.length !== before) changed = true;
    }
    if (changed) {
      renderMsgs();
      renderChats();
    }
  }, 5000);
}

// ---------- poll ----------
async function poll() {
  if (!unlocked || polling || !vault?.access) return;
  polling = true;
  try {
    const res = await api(`/fetch?since=${vault.cursor || 0}`);
    if (!res.ok) return;
    const { messages, cursor } = await res.json();
    for (const m of messages || []) {
      try {
        const [dhB64, pn, n] = m.header.split(":");
        const header = { dh: unb64(dhB64), pn: +pn, n: +n };
        const hit = routeDecrypt(header, C.fromWire(unb64(m.blob)));
        if (!hit) continue;
        if (hit.text === "\u0000HS") continue;
        let env = null;
        if (hit.text[0] === "{") { try { env = JSON.parse(hit.text); } catch (_) {} }
        if (env && (env.t === "memo" || env.t === "media")) {
          const kind = env.kind || (env.t === "memo" ? "memo" : "file");
          const url = await decryptMedia(hit.code, env);
          if (!url) {
            toast("Bijlage van " + nameOf(hit.code) + " kon niet worden ontsleuteld");
          } else {
            const label = kind === "memo" ? "🎙 Spraakbericht" : kind === "image" ? "📷 Foto" : "📎 " + (env.name || "Bestand");
            pushMsg(hit.code, {
              mine: false,
              text: label,
              ts: Date.now(),
              expiresAt: Date.now() + ttlMs(),
              ...(kind === "memo" ? { audio: url } : { media: { kind, url, mime: env.mime, name: env.name } }),
            });
            notifyGeneric(hit.code);
          }
        } else {
          pushMsg(hit.code, { mine: false, text: hit.text, ts: Date.now(), expiresAt: Date.now() + ttlMs() });
          notifyGeneric(hit.code);
        }
      } catch (_) {}
    }
    if (typeof cursor === "number" && cursor !== vault.cursor) {
      vault.cursor = cursor;
      saveVault();
    }
  } catch (_) {
    /* offline */
  } finally {
    polling = false;
  }
}
function startPoll() {
  clearInterval(pollTimer);
  pollTimer = setInterval(poll, 2500);
  poll();
}
function notifyGeneric(code) {
  if (!vault?.notif) return;
  if (document.hidden && "Notification" in window && Notification.permission === "granted") {
    try { new Notification("Obscura", { body: "Nieuwe inhoud van " + nameOf(code) }); } catch (_) {}
  }
}

// ---------- memo's, foto's en bestanden ----------
// De inhoud gaat als AES-256-GCM-blob naar /blob; de sleutel (32 bytes) reist
// mee in een gewoon ratchet-bericht. Zo blijft de bijlage end-to-end
// versleuteld en past de envelop ruim binnen één bericht (max 994 bytes).
// De oude vorm (sleutel als los ratchet-bericht van 1024 bytes) paste daar nooit
// in — dat was de foutmelding bij het opnemen van een memo.
const MAX_UPLOAD = 8 * 1024 * 1024;

async function decryptMedia(code, env) {
  try {
    const res = await api(`/blob?id=${encodeURIComponent(env.blobId)}`);
    if (!res.ok) return null;
    const { data } = await res.json();
    let rawKey = env.key ? unb64(env.key) : null;
    if (!rawKey && env.keyHeader) {
      // Oude vorm: sleutel zat in een apart ratchet-bericht.
      const session = sessions[code];
      if (!session) return null;
      rawKey = C.decrypt(session, { dh: unb64(env.keyHeader.dh), pn: env.keyHeader.pn | 0, n: env.keyHeader.n | 0 }, unb64(env.keyCt));
    }
    if (!rawKey) return null;
    const key = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["decrypt"]);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(env.iv) }, key, unb64(data));
    return URL.createObjectURL(new Blob([pt], { type: env.mime || "application/octet-stream" }));
  } catch (_) {
    return null;
  }
}

// Versleutelt en uploadt één bijlage. Geeft een lokale object-URL terug voor de
// weergave in het gesprek.
async function sendAttachment(code, bytes, mime, kind, name) {
  const session = await ensureSession(code);
  if (!session) { toast("Nog geen sessie"); return null; }
  if (bytes.length > MAX_UPLOAD) { toast("Te groot (max 8 MB)"); return null; }
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes);
  const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  const res = await api("/blob", { to: code, data: b64(new Uint8Array(ct)), ttlMs: ttlMs() });
  if (!res.ok) throw new Error("upload mislukt (" + res.status + ")");
  const { id } = await res.json();
  await sendRaw(code, JSON.stringify({
    t: "media",
    kind,
    blobId: id,
    iv: Array.from(iv),
    mime,
    name: (name || "").slice(0, 60),
    key: b64(rawKey),
  }));
  return URL.createObjectURL(new Blob([bytes], { type: mime }));
}

let recorder = null;
let recChunks = [];
async function sendMemo(code, blob, mime) {
  try {
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const url = await sendAttachment(code, bytes, mime || "audio/mp4", "memo", "");
    if (!url) return;
    pushMsg(code, { mine: true, text: "🎙 Spraakbericht", audio: url, ts: Date.now(), expiresAt: Date.now() + ttlMs() });
  } catch (e) {
    toast("Memo mislukt: " + e.message);
  }
}

// ---------- contacten ----------
// Deelbare code: compact binair (OB2) in plaats van JSON met veldnamen.
// Dat scheelt ~40% (450 → 276 tekens), waardoor de QR veel grovere blokjes
// krijgt en op een telefoonscherm leesbaar blijft. Oude OB1-codes blijven werken.
function myPayload() {
  const code = enc.encode(vault.code);
  const raw = new Uint8Array(2 + code.length + 32 + 32 + 32 + 64 + 32);
  raw[0] = 2;
  raw[1] = code.length;
  let o = 2;
  raw.set(code, o);
  o += code.length;
  for (const part of [vault.identity.pub, vault.bundle.spk.pub, vault.bundle.opk.pub]) {
    raw.set(unb64(part), o);
    o += 32;
  }
  raw.set(unb64(vault.bundle.sig), o);
  o += 64;
  raw.set(unb64(vault.sigPub), o);
  return "OB2:" + b64u(raw);
}

// Leest zowel OB1 (JSON) als OB2 (binair). Geeft hetzelfde object terug.
function payloadObject(text) {
  if (text.startsWith("OB1:")) {
    try { return JSON.parse(dec.decode(unb64u(text.slice(4)))); } catch (_) { return null; }
  }
  if (text.startsWith("OB2:")) {
    const raw = unb64u(text.slice(4));
    if (raw.length < 2 || raw[0] !== 2) return null;
    const len = raw[1];
    if (len < 1 || len > 120 || raw.length !== 2 + len + 32 + 32 + 32 + 64 + 32) return null;
    let o = 2;
    const code = dec.decode(raw.subarray(o, o + len));
    o += len;
    const take = (n) => { const out = b64(raw.subarray(o, o + n)); o += n; return out; };
    return { v: 1, code, id: take(32), spk: take(32), opk: take(32), sig: take(64), sigPub: take(32) };
  }
  return null;
}
function contactFromPayload(obj) {
  if (!obj || obj.v !== 1 || !obj.code || !obj.id || !obj.spk || !obj.opk || !obj.sig || !obj.sigPub) return null;
  const bundle = {
    identityKey: { publicKey: unb64(obj.id), privateKey: new Uint8Array(32) },
    signedPrekey: { publicKey: unb64(obj.spk), privateKey: new Uint8Array(32) },
    oneTimePrekey: { publicKey: unb64(obj.opk), privateKey: new Uint8Array(32) },
    signature: unb64(obj.sig),
  };
  if (!C.verifyPrekeyBundle(bundle, unb64(obj.sigPub))) return null; // handtekening klopt niet
  return { code: obj.code, id: obj.id, spk: obj.spk, opk: obj.opk, sig: obj.sig, sigPub: obj.sigPub, name: obj.name || "" };
}
// De scanner en de Camera-app geven een link terug (…/#add=OB2:…), geen code.
// Ook geplakte tekst kan uitleg of regeleinden bevatten. Haal de code eruit.
function extractCode(raw) {
  let text = String(raw || "").trim();
  if (!text) return "";
  const link = text.match(/#add=([^#&\s]+)/) || text.match(/[?&]add=([^#&\s]+)/);
  if (link) {
    try { text = decodeURIComponent(link[1]); } catch (_) { text = link[1]; }
  }
  // Regeleinden en spaties die bij het plakken of delen zijn meegekomen.
  text = text.replace(/\s+/g, "");
  const at = text.search(/OB[12]:/);
  if (at >= 0) {
    const code = text.slice(at).match(/^OB[12]:[A-Za-z0-9_-]+/);
    return code ? code[0] : text.slice(at);
  }
  return text;
}

async function addContact(raw) {
  const text = extractCode(raw);
  if (!text) return toast("Voer een code in.");
  let obj = null;
  if (text.startsWith("OB1:") || text.startsWith("OB2:")) {
    obj = payloadObject(text);
    if (!obj) return toast("Code niet leesbaar.");
  } else {
    // korte code: alleen bruikbaar als die persoon nu geregistreerd is
    const res = await fetch("/pubkey?userId=" + encodeURIComponent(text));
    if (!res.ok) {
      return toast("Dit is geen volledige code. Scan de QR met ‘Scan QR-code’ of plak de hele code (begint met OB2:).");
    }
    const j = await res.json();
    try { obj = { v: 1, code: j.userId, id: j.pubkey, ...JSON.parse(j.bundle) }; } catch (_) { return toast("Deze code heeft geen geldige sleutel."); }
  }
  const contact = contactFromPayload(obj);
  if (!contact) return toast("Deze code is niet geldig ondertekend — niet toegevoegd.");
  if (contact.code === vault.code) return toast("Dat is je eigen code.");
  if (!(await storeContact(contact))) return;
  // De ander krijgt een verzoek: accepteren en klaar. Zonder dat kan diegene
  // jouw gesprekken niet aannemen (onbekende afzender).
  window.ObscuraCall?.request?.(contact.code);
  toast("Toegevoegd: " + nameOf(contact.code) + " — verzoek verstuurd");
  openChat(contact.code);
}

// Contact vastleggen. Gedeeld door toevoegen met code/QR en door een verzoek
// van de andere kant accepteren.
async function storeContact(contact) {
  if (!vault || !contact) return false;
  if (contact.code === vault.code) return false;
  const existing = vault.contacts[contact.code];
  const sameKey = Boolean(existing && existing.id === contact.id && existing.sigPub === contact.sigPub);
  if (existing && !sameKey) {
    const ok = confirm(
      "De sleutel van dit contact is veranderd. Dat kan betekenen dat iemand anders nu met die code meepraat.\n\nToch toevoegen?",
    );
    if (!ok) return false;
  }
  // Verificatie hoort bij de sleutel: verandert die, dan vervalt ze.
  vault.contacts[contact.code] = { ...existing, ...contact, verifiedFp: sameKey ? existing.verifiedFp || "" : "" };
  await saveVault();
  await ensureSession(contact.code);
  renderContacts();
  renderChats();
  return true;
}

// Iemand die jou toevoegde: laat het zien en voeg toe als je accepteert.
async function incomingHello(code, payload, sig) {
  if (!vault || !code || contactOf(code)) return;
  let pub = null;
  try {
    const res = await fetch("/pubkey?userId=" + encodeURIComponent(code));
    if (!res.ok) return;
    pub = await res.json();
  } catch (_) {
    return;
  }
  let bundle = null;
  try { bundle = JSON.parse(pub.bundle || "{}"); } catch (_) { return; }
  if (!bundle?.sigPub) return;
  // Het verzoek moet door de afzender zelf ondertekend zijn.
  try {
    if (!C.verifyMessage(unb64(bundle.sigPub), enc.encode(JSON.stringify(payload)), unb64(sig))) return;
  } catch (_) {
    return;
  }
  if (!confirm("Deze persoon heeft je toegevoegd:\n\n" + code.slice(0, 16) + "…\n\nToevoegen?")) return;
  const contact = contactFromPayload({ v: 1, code, id: pub.pubkey, ...bundle });
  if (!contact) return toast("De sleutel van dit verzoek klopt niet — niet toegevoegd.");
  if (await storeContact(contact)) toast("Toegevoegd: " + nameOf(code));
}

// ---------- UI ----------
function show(name) {
  for (const s of ["setup", "lock", "chats", "conv", "safety", "contacts", "addcontact", "settings", "call", "incoming", "decoy"]) {
    const el = $(s);
    if (el) el.classList.add("hidden");
  }
  const el = $(name);
  if (el) el.classList.remove("hidden");
  const withTabs = ["chats", "contacts", "settings"].includes(name);
  document.querySelectorAll(".tabs").forEach((t) => t.classList.toggle("hidden", !withTabs));
  document.querySelectorAll("[data-tabs] button").forEach((b) => b.classList.toggle("on", b.dataset.tab === name));
  if (name === "chats") renderChats();
  if (name === "contacts") renderContacts();
  if (name === "addcontact") renderMyCode();
  if (name !== "addcontact") {
    stopScan();
    $("qrFull")?.classList.add("hidden");
  }
  if (name === "settings") renderSettings();
}

const myShareUrl = () => location.origin + "/#add=" + encodeURIComponent(myPayload());

function renderMyCode() {
  if (!vault) return;
  const el = $("myCode");
  if (el) el.textContent = myPayload();
  const img = $("qr");
  if (!img || !window.QRCodeLib) return;
  // De QR is een link: op de iPhone opent de Camera-app hem direct in Obscura.
  // Groot tekenen met vier modules stilrand: een QR van 220 px die de browser
  // op een retina-scherm uitvergroot, is voor een camera niet te lezen.
  QRCodeLib.toDataURL(myShareUrl(), { errorCorrectionLevel: "M", margin: 4, width: 1024 })
    .then((u) => {
      img.src = u;
      const big = $("qrBig");
      if (big) big.src = u;
    })
    .catch(() => {});
}

// Tik op de QR: groot, wit scherm, zodat het andere toestel hem kan scannen.
on("qr", () => {
  const img = $("qr");
  const big = $("qrBig");
  if (!img?.src || !big) return;
  big.src = img.src;
  $("qrFull").classList.remove("hidden");
});
on("qrFullClose", () => $("qrFull").classList.add("hidden"));

function renderChats() {
  const list = $("chatList");
  if (!list) return;
  if (!vault) return;
  const codes = new Set([...Object.keys(vault.contacts), ...Object.keys(chats)]);
  list.innerHTML = "";
  if (!codes.size) {
    list.innerHTML = '<div class="note">Nog geen contacten. Tik op ✎ om iemand toe te voegen met een code of QR.</div>';
    return;
  }
  for (const code of codes) {
    const last = (chats[code]?.msgs || [])[chats[code]?.msgs.length - 1];
    const row = document.createElement("button");
    row.className = "row";
    row.innerHTML = `<div class="av">${esc(nameOf(code).slice(0, 1).toUpperCase())}</div>
      <div class="meta"><b>${esc(nameOf(code))}</b><span>${esc(last ? last.text : "nieuw gesprek")}</span></div>
      <div class="timer">${Math.round(ttlMs() / 3600_000)}h</div>`;
    row.onclick = () => openChat(code);
    list.appendChild(row);
  }
}

// ---------- sleutel verifiëren (safety number) ----------
// Cijfers die alleen uit jullie twee sleutels volgen. Vergelijk ze via een ander
// kanaal: dan weet je dat de sleutel bij de persoon hoort en niet bij de relay.
async function safetyNumber(code) {
  const c = contactOf(code);
  if (!c || !vault) return null;
  const ids = [vault.identity.pub, c.id].sort().join("|");
  const keys = [vault.sigPub, c.sigPub].sort().join("|");
  const h = await digest("obscura-safety-v1|" + ids + "|" + keys);
  const hex = [...h].map((b) => b.toString(16).padStart(2, "0")).join("");
  const digits = [...hex].map((ch) => String(parseInt(ch, 16) % 10)).join("").slice(0, 60);
  return digits.replace(/(.{5})/g, "$1 ").trim();
}
async function safetyFp(code) {
  const num = await safetyNumber(code);
  return num ? b64(await digest(num)).slice(0, 12) : "";
}
async function verifyState(code) {
  const c = contactOf(code);
  if (!c) return false;
  const fp = await safetyFp(code);
  return Boolean(fp && c.verifiedFp === fp);
}
async function openSafety(code) {
  if (!contactOf(code)) return;
  const num = await safetyNumber(code);
  const fp = await safetyFp(code);
  const okNow = Boolean(fp && contactOf(code).verifiedFp === fp);
  $("safetyName").textContent = nameOf(code);
  $("safetyNumber").textContent = num || "—";
  $("safetyState").textContent = okNow
    ? "Geverifieerd — je hebt deze cijfers zelf met dit contact vergeleken."
    : "Niet geverifieerd. Vergelijk de cijfers via een ander kanaal.";
  $("safetyState").style.color = okNow ? "var(--acc)" : "var(--mut)";
  const btn = $("safetyTrustBtn");
  btn.textContent = okNow ? "Verificatie intrekken" : "Deze cijfers kloppen";
  btn.onclick = async () => {
    const c = contactOf(code);
    if (!c) return;
    c.verifiedFp = okNow ? "" : fp;
    await saveVault();
    renderContacts();
    openSafety(code);
    toast(okNow ? "Verificatie ingetrokken" : "Sleutel geverifieerd");
  };
  show("safety");
}

async function renderContacts() {
  const list = $("contactList");
  if (!list) return;
  const codes = Object.keys(vault.contacts);
  list.innerHTML = "";
  if (!codes.length) {
    list.innerHTML = '<div class="note">Geen contacten. Voeg iemand toe met de ＋.</div>';
    return;
  }
  for (const code of codes) {
    const ok = await verifyState(code);
    const row = document.createElement("button");
    row.className = "row";
    row.innerHTML = `<div class="av">${esc(nameOf(code).slice(0, 1).toUpperCase())}</div>
      <div class="meta"><b>${esc(nameOf(code))}</b><span>${ok ? "sleutel vergeleken ✓" : "sleutel niet vergeleken"}</span></div>
      <span class="timer">${ok ? "🔐" : "⚠"}</span>`;
    row.onclick = () => openChat(code);
    list.appendChild(row);
  }
}

function openChat(code) {
  currentChat = code;
  $("peerName").textContent = nameOf(code);
  $("ttlPill").textContent = Math.round(ttlMs() / 3600_000) + "h";
  show("conv");
  renderMsgs();
  ensureSession(code).then(() => renderMsgs());
}

function renderMsgs() {
  const box = $("msgs");
  if (!box) return;
  const list = currentChat ? chats[currentChat]?.msgs || [] : [];
  box.innerHTML = "";
  for (const m of list) {
    const d = document.createElement("div");
    d.className = "b " + (m.mine ? "me" : "them");
    const stamp = () => {
      const s = document.createElement("small");
      s.textContent = new Date(m.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      d.appendChild(s);
    };
    if (m.audio) {
      const a = document.createElement("audio");
      a.controls = true;
      a.src = m.audio;
      a.style.width = "220px";
      d.appendChild(a);
      stamp();
    } else if (m.media && m.media.kind === "image") {
      const img = document.createElement("img");
      img.className = "att";
      img.src = m.media.url;
      img.alt = "Foto";
      d.appendChild(img);
      stamp();
    } else if (m.media) {
      const a = document.createElement("a");
      a.className = "att";
      a.href = m.media.url;
      a.download = m.media.name || "bestand";
      a.textContent = m.media.name || "Bestand";
      d.appendChild(a);
      stamp();
    } else {
      d.innerHTML = `${esc(m.text)}<small>${new Date(m.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</small>`;
    }
    box.appendChild(d);
  }
  box.scrollTop = box.scrollHeight;
}

function renderSettings() {
  if (!vault) return;
  const ttlLabel = $("ttlSet");
  if (ttlLabel) ttlLabel.textContent = vault.ttlH >= 24 ? vault.ttlH / 24 + " dagen" : vault.ttlH + " uur";
  document.querySelectorAll("#ttlSeg button").forEach((b) => b.classList.toggle("on", +b.dataset.h === vault.ttlH));
  $("autoLockSw")?.classList.toggle("on", !!vault.autoLock);
  $("notifSw")?.classList.toggle("on", !!vault.notif);
  const ns = $("notifState");
  if (ns) {
    const standalone =
      window.navigator.standalone === true || Boolean(window.matchMedia?.("(display-mode: standalone)")?.matches);
    ns.textContent = vault.notif
      ? standalone
        ? "Aan · berichten en gesprekken komen ook als de app dicht is"
        : "Aan · op iPhone alleen als Obscura op het beginscherm staat"
      : "Uit · je krijgt niets te zien als de app dicht is";
  }
  const ds = $("duressState");
  if (ds)
    ds.textContent = localStorage.getItem("obscura.duress")
      ? "Ingesteld · tweede PIN wist alles en toont een decoy"
      : "Niet ingesteld · tweede PIN wist alles en toont een decoy";
  const ps = $("panicState");
  if (ps) ps.textContent = localStorage.getItem("obscura.panic") ? "Ingesteld · wist direct, zonder decoy" : "Niet ingesteld · wist direct, zonder decoy";
  const fp = $("myFingerprint");
  if (fp) fp.textContent = (vault.fingerprint || "").replace(/(.{4})/g, "$1 ").trim() || "—";
}

// ---------- PIN ----------
function buildPad(containerId, onDigit, onOk) {
  const pad = $(containerId);
  if (!pad) return;
  pad.innerHTML = "";
  const add = (label, fn) => {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    b.onclick = fn;
    pad.appendChild(b);
  };
  for (const d of ["1", "2", "3", "4", "5", "6", "7", "8", "9"]) add(d, () => onDigit(d));
  add("⌫", () => onDigit("back"));
  add("0", () => onDigit("0"));
  add("✓", onOk);
}
function paintDots(id, len) {
  const el = $(id);
  if (!el) return;
  [...el.children].forEach((c, i) => c.classList.toggle("on", i < len));
}

let pinBuffer = "";
let setupStage = "first";
let setupFirst = "";
let pendingAdd = null; // contact uit een QR-link (#add=…), na het ontgrendelen toegevoegd

async function doSetup(secret, mode = "pin") {
  const salt = randB64(16);
  // Argon2id duurt bewust even (~200-400 ms): dat is de prijs per raadpoging.
  vkey = await argonKey(secret, salt);
  const id = C.generateKeyPair();
  const bundle = C.buildPrekeyBundle(id);
  const sigPub = C.signingPublicKey(id);
  const fingerprint = b64(await digest(b64(sigPub))).slice(0, 16);
  vault = {
    salt,
    mode,
    identity: { pub: b64(id.publicKey), priv: b64(id.privateKey) },
    sigPub: b64(sigPub),
    code: b64u(crypto.getRandomValues(new Uint8Array(9))),
    access: b64u(crypto.getRandomValues(new Uint8Array(36))),
    bundle: {
      spk: { pub: b64(bundle.signedPrekey.publicKey), priv: b64(bundle.signedPrekey.privateKey) },
      opk: { pub: b64(bundle.oneTimePrekey.publicKey), priv: b64(bundle.oneTimePrekey.privateKey) },
      sig: b64(bundle.signature),
    },
    contacts: {},
    ttlH: 24,
    autoLock: false,
    notif: false,
    cursor: 0,
    sessions: {},
    fingerprint,
  };
  await saveVault();
  await register();
  unlocked = true;
  pinBuffer = "";
  paintDots("setupPin", 0);
  startPoll();
  schedulePrune();
  show("chats");
  toast("Klaar. Deel je code via ✎ → Contact toevoegen.");
  if (pendingAdd) {
    const p = pendingAdd;
    pendingAdd = null;
    show("addcontact");
    addContact(p);
  }
}

async function tryUnlock(secret) {
  const attempts = Number(localStorage.getItem(ATTEMPTS) || 0);
  // Panic-code: wist direct, zonder decoy.
  try {
    const raw = localStorage.getItem("obscura.panic");
    if (raw) {
      const p = JSON.parse(raw);
      if (b64(await pbkdf2Bits(secret, p.salt, 256)) === p.hash) {
        await wipeLocal();
        toast("Alles gewist.");
        location.reload();
        return;
      }
    }
  } catch (_) {}
  // Duress-PIN staat buiten de vault (die is met het echte geheim versleuteld).
  try {
    const raw = localStorage.getItem("obscura.duress");
    if (raw) {
      const d = JSON.parse(raw);
      if (b64(await pbkdf2Bits(secret, d.salt, 256)) === d.hash) {
        await wipeLocal();
        show("decoy");
        return;
      }
    }
  } catch (_) {}
  let opened = null;
  try {
    opened = await openVault(secret);
  } catch (_) {
    opened = null;
  }
  if (!opened) {
    const n = attempts + 1;
    localStorage.setItem(ATTEMPTS, String(n));
    pinBuffer = "";
    paintDots("pin", 0);
    if ($("lockPassInput")) $("lockPassInput").value = "";
    if (n >= MAX_ATTEMPTS) {
      await wipeLocal();
      toast("Te veel pogingen — alles gewist.");
      location.reload();
      return;
    }
    const left = MAX_ATTEMPTS - n;
    $("lockNote").textContent = `Onjuist · nog ${left} poging${left === 1 ? "" : "en"}`;
    return;
  }
  localStorage.setItem(ATTEMPTS, "0");
  vault = opened.data;
  vkey = opened.key;
  if (opened.legacy) {
    // Oude PBKDF2-kluis: meteen opnieuw versleutelen met Argon2id. De invoervorm
    // onthouden we, anders toont het lockscherm na een herstart alleen cijfers
    // terwijl het geheim een wachtwoordzin is.
    vkey = await argonKey(secret, vault.salt);
    vault.mode = /^\d{6}$/.test(secret) ? "pin" : "pass";
    await saveVault();
  }
  sessions = {};
  for (const [code, blob] of Object.entries(vault.sessions || {})) {
    try { sessions[code] = C.importSession(blob); } catch (_) {}
  }
  unlocked = true;
  pinBuffer = "";
  paintDots("pin", 0);
  if ($("lockPassInput")) $("lockPassInput").value = "";
  await register();
  startPoll();
  schedulePrune();
  if (vault.notif) subscribePush();
  show("chats");
  if (pendingAdd) {
    const p = pendingAdd;
    pendingAdd = null;
    show("addcontact");
    addContact(p);
  }
}

function lockNow() {
  for (const c of Object.values(chats)) {
    for (const m of c.msgs) {
      if (m.audio) URL.revokeObjectURL(m.audio);
      if (m.media?.url) URL.revokeObjectURL(m.media.url);
    }
  }
  chats = {};
  currentChat = null;
  unlocked = false;
  clearInterval(pollTimer);
  pollTimer = null;
  sessions = {};
  showLockScreen();
}

// ---------- push ----------
const urlB64ToU8 = (b) => unb64u(b);
async function subscribePush() {
  if (!("serviceWorker" in navigator) || !("PushManager" in window)) return false;
  try {
    const res = await fetch("/vapid");
    const { publicKey } = await res.json();
    if (!publicKey) return false; // relay zonder VAPID-sleutels: geen push mogelijk
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: urlB64ToU8(publicKey) });
    await api("/push/subscribe", { subscription: sub.toJSON() });
    return true;
  } catch (_) {
    return false;
  }
}

async function unsubscribePush() {
  try {
    const reg = await navigator.serviceWorker.ready;
    const sub = await reg.pushManager?.getSubscription();
    if (sub) await sub.unsubscribe();
    await api("/push/unsubscribe", {});
  } catch (_) {}
}

// ---------- opstarten ----------
buildPad("setupPad", (d) => {
  if (d === "back") pinBuffer = pinBuffer.slice(0, -1);
  else if (pinBuffer.length < 6) pinBuffer += d;
  paintDots("setupPin", pinBuffer.length);
  if (pinBuffer.length === 6) {
    if (setupStage === "first") {
      setupFirst = pinBuffer;
      pinBuffer = "";
      setupStage = "confirm";
      paintDots("setupPin", 0);
      $("setupHint").textContent = "Nog een keer, om typefouten uit te sluiten.";
    } else if (pinBuffer === setupFirst) {
      doSetup(pinBuffer, "pin");
    } else {
      setupStage = "first";
      setupFirst = "";
      pinBuffer = "";
      paintDots("setupPin", 0);
      $("setupHint").textContent = "De twee PINs waren niet gelijk. Probeer opnieuw.";
    }
  }
}, () => {});

buildPad("key", (d) => {
  if (d === "back") pinBuffer = pinBuffer.slice(0, -1);
  else if (pinBuffer.length < 6) pinBuffer += d;
  paintDots("pin", pinBuffer.length);
  if (pinBuffer.length === 6) tryUnlock(pinBuffer);
}, () => { if (pinBuffer.length === 6) tryUnlock(pinBuffer); });

// ---------- wachtwoordzin (sterker dan 6 cijfers) ----------
let setupMode = "pin";
let passStage = "first";
let passFirst = "";

function showPassSetup() {
  setupMode = "pass";
  $("setupPad")?.classList.add("hidden");
  $("setupPin")?.classList.add("hidden");
  $("usePassBtn")?.classList.add("hidden");
  $("setupPass")?.classList.remove("hidden");
  $("setupHint").textContent = "Kies een wachtwoordzin. Die ontgrendelt de kluis op dit toestel — er is geen herstel.";
  setTimeout(() => $("setupPassInput")?.focus(), 60);
}

async function submitSetupPass() {
  const el = $("setupPassInput");
  const v = (el?.value || "").trim();
  if (v.length < 12) return toast("Gebruik minstens 12 tekens.");
  if (passStage === "first") {
    passFirst = v;
    passStage = "confirm";
    if (el) el.value = "";
    $("setupPassNote").textContent = "Herhaal de wachtwoordzin.";
    return;
  }
  if (v !== passFirst) {
    passStage = "first";
    passFirst = "";
    if (el) el.value = "";
    $("setupPassNote").textContent = "Niet gelijk. Probeer opnieuw.";
    return;
  }
  await doSetup(v, "pass");
}

// Het lockscherm kent twee invoervormen. Wie een wachtwoordzin koos moet die
// kunnen typen; wie een PIN koos houdt het cijferblok. De knop wisselt, zodat je
// nooit buitengesloten raakt doordat alleen het verkeerde invoerveld te zien is.
let lockKind = "pin";
function setLockKind(kind) {
  lockKind = kind === "pass" ? "pass" : "pin";
  $("pin")?.classList.toggle("hidden", lockKind !== "pin");
  $("key")?.classList.toggle("hidden", lockKind !== "pin");
  $("lockPass")?.classList.toggle("hidden", lockKind !== "pass");
  const sw = $("lockSwitch");
  if (sw) sw.textContent = lockKind === "pin" ? "Liever een wachtwoordzin" : "Liever een cijfercode";
  const note = $("lockNote");
  if (note)
    note.textContent = lockKind === "pin"
      ? "Zero-knowledge · geen account · alleen jouw geheim"
      : "Typ je wachtwoordzin · zero-knowledge · geen herstel";
  pinBuffer = "";
  paintDots("pin", 0);
  if ($("lockPassInput")) $("lockPassInput").value = "";
  if (lockKind === "pass") setTimeout(() => $("lockPassInput")?.focus(), 80);
}
function showLockScreen() {
  setLockKind(vault ? (vault.mode === "pass" ? "pass" : "pin") : vaultMode());
  show("lock");
}
on("lockSwitch", () => setLockKind(lockKind === "pin" ? "pass" : "pin"));

// Bij het instellen dezelfde keuze: terug van wachtwoordzin naar cijfercode.
function showPinSetup() {
  setupMode = "pin";
  $("setupPass")?.classList.add("hidden");
  $("usePassBtn")?.classList.remove("hidden");
  $("setupPad")?.classList.remove("hidden");
  $("setupPin")?.classList.remove("hidden");
  $("setupHint").textContent = "Kies een PIN van 6 cijfers. Zonder deze PIN is er geen toegang — er is geen herstel.";
  setupStage = "first";
  setupFirst = "";
  passStage = "first";
  passFirst = "";
  pinBuffer = "";
  paintDots("setupPin", 0);
}
on("usePinBtn", showPinSetup);

async function submitUnlockPass() {
  const v = $("lockPassInput")?.value || "";
  if (v.length < 4) return;
  await tryUnlock(v);
}

on("usePassBtn", showPassSetup);
on("setupPassOk", submitSetupPass);
on("lockPassOk", submitUnlockPass);
on("verifyBtn", () => {
  if (currentChat) openSafety(currentChat);
});
on("safetyBack", () => {
  if (currentChat) openChat(currentChat);
  else show("chats");
});
on("panicBtn", async () => {
  const pin = prompt("Panic-code (6 cijfers). Wie deze invoert, wist alles direct — zonder decoy.");
  if (!pin || !/^\d{6}$/.test(pin)) return toast("Gebruik 6 cijfers.");
  const salt = randB64(16);
  localStorage.setItem("obscura.panic", JSON.stringify({ salt, hash: b64(await pbkdf2Bits(pin, salt, 256)) }));
  renderSettings();
  toast("Panic-code ingesteld");
});
on("shareBtn", async () => {
  const text = myPayload();
  if (navigator.share) {
    try {
      await navigator.share({ title: "Obscura", text });
      return;
    } catch (_) {}
  }
  try {
    await navigator.clipboard.writeText(text);
    toast("Code gekopieerd");
  } catch (_) {
    toast("Delen lukte niet — selecteer de code hierboven");
  }
});
$("setupPassInput")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter") submitSetupPass();
});
$("lockPassInput")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter") submitUnlockPass();
});

document.querySelectorAll("[data-tabs] button").forEach((b) => (b.onclick = () => show(b.dataset.tab)));
document.addEventListener("visibilitychange", () => {
  if (document.hidden && unlocked && vault?.autoLock) lockNow();
});

on("lockBtn", () => lockNow());
on("backBtn", () => { currentChat = null; show("chats"); });
on("newChatBtn", () => show("addcontact"));
on("addContactBtn", () => show("addcontact"));
on("addBack", () => show("contacts"));
on("addCodeBtn", () => { const el = $("codeInput"); addContact(el ? el.value : ""); });
on("copyCodeBtn", async () => {
  try { await navigator.clipboard.writeText(myPayload()); toast("Code gekopieerd"); }
  catch (_) { toast("Kopiëren lukte niet — selecteer de code hierboven"); }
});
on("sendBtn", async () => {
  const input = $("input");
  const value = input.value.trim();
  if (!value || !currentChat) return;
  const session = await ensureSession(currentChat);
  if (!session) {
    toast(roleFor(currentChat) === "initiator" ? "Nog geen sessie" : "Wacht op het eerste bericht van dit contact");
    return;
  }
  input.value = "";
  try {
    await sendRaw(currentChat, value);
    pushMsg(currentChat, { mine: true, text: value, ts: Date.now(), expiresAt: Date.now() + ttlMs() });
  } catch (e) {
    toast("Versturen mislukt: " + e.message);
  }
});
$("input")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("sendBtn")?.click();
});

document.querySelectorAll("#ttlSeg button").forEach((b) => (b.onclick = () => {
  vault.ttlH = +b.dataset.h;
  saveVault();
  renderSettings();
}));
on("autoLockSw", () => {
  vault.autoLock = !vault.autoLock;
  saveVault();
  renderSettings();
});
on("notifSw", async () => {
  if (!vault.notif) {
    // Aanzetten: toestemming vragen binnen deze tik (iOS staat dat alleen dan toe).
    if ("Notification" in window) {
      let perm = Notification.permission;
      if (perm === "default") {
        try { perm = await Notification.requestPermission(); } catch (_) {}
      }
      if (perm !== "granted") {
        return toast("Meldingen zijn geblokkeerd. Sta ze toe bij Instellingen → Meldingen → Obscura, dan rinkelen gesprekken ook.");
      }
    }
    vault.notif = true;
    await saveVault();
    renderSettings();
    const ok = await subscribePush();
    toast(ok
      ? "Meldingen aan — berichten en gesprekken komen ook als de app dicht is"
      : "Meldingen aan, maar push lukte niet. Op iPhone alleen in de app op het beginscherm (iOS 16.4 of nieuwer).");
    return;
  }
  vault.notif = false;
  await saveVault();
  await unsubscribePush();
  renderSettings();
  toast("Meldingen uit");
});
on("pushTestBtn", async () => {
  if (!vault?.notif) return toast("Zet eerst ‘Meldingen zonder inhoud’ aan.");
  if ("Notification" in window && Notification.permission !== "granted") {
    return toast("Meldingen zijn niet toegestaan. Zet ze aan bij iOS → Instellingen → Meldingen → Obscura.");
  }
  const ok = await subscribePush(); // opnieuw aanmelden: de relay kan herstart zijn
  if (!ok) return toast("Dit toestel kon zich niet aanmelden. Op iPhone moet Obscura op het beginscherm staan (iOS 16.4 of nieuwer).");
  const res = await api("/push/test", {});
  if (res.status === 404) return toast("De relay kent dit toestel niet. Zet meldingen uit en weer aan.");
  if (!res.ok) return toast("Testmelding mislukt (" + res.status + ")");
  toast("Testmelding onderweg. Komt hij niet aan, kijk dan bij iOS → Instellingen → Meldingen → Obscura: aan, plus ‘Tijdelijke meldingen’ aan.");
});
// Camera en microfoon testen: laat de echte iOS-foutnaam zien in plaats van
// "videobellen lukt niet", zodat duidelijk is of het een instelling is.
on("camTestBtn", async () => {
  if (!navigator.mediaDevices?.getUserMedia) {
    return toast("Deze browser heeft geen camera/microfoon-toegang. Open Obscura vanaf het beginscherm via https.");
  }
  const probe = async (constraints) => {
    try {
      const s = await navigator.mediaDevices.getUserMedia(constraints);
      s.getTracks().forEach((t) => t.stop());
      return null;
    } catch (e) {
      return e;
    }
  };
  const both = await probe({ audio: true, video: { facingMode: "user" } });
  if (!both) return toast("Camera en microfoon werken — videobellen kan op dit toestel.");
  const cam = await probe({ video: { facingMode: "user" } });
  const mic = await probe({ audio: true });
  toast("Camera: " + (cam ? cam.name : "ok") + " · microfoon: " + (mic ? mic.name : "ok"));
});
on("duressBtn", async () => {
  const pin = prompt("Duress-PIN (6 cijfers). Wie deze invoert, ziet een lege notitie-app en alles wordt gewist.");
  if (!pin || pin.length !== 6 || !/^\d{6}$/.test(pin)) return toast("Gebruik 6 cijfers.");
  const salt = randB64(16);
  localStorage.setItem("obscura.duress", JSON.stringify({ salt, hash: b64(await pbkdf2Bits(pin, salt, 256)) }));
  renderSettings();
  toast("Duress-PIN ingesteld");
});
on("wipeNowBtn", async () => {
  if (!confirm("Alles wissen? Je identiteit, contacten en sleutels verdwijnen. Dit kan niet terug.")) return;
  await wipeLocal();
  location.reload();
});
on("recBtn", async () => {
  if (!currentChat) return;
  if (recorder && recorder.state === "recording") { recorder.stop(); return; }
  if (!window.MediaRecorder || !navigator.mediaDevices) return toast("Opnemen wordt hier niet ondersteund");
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    // iOS neemt op als audio/mp4; Chrome als webm. Kies wat dit toestel kan.
    const mime = ["audio/mp4", "audio/webm;codecs=opus", "audio/webm"].find((t) => MediaRecorder.isTypeSupported(t)) || "";
    recChunks = [];
    recorder = new MediaRecorder(stream, mime ? { mimeType: mime } : undefined);
    recorder.ondataavailable = (e) => { if (e.data.size) recChunks.push(e.data); };
    recorder.onstop = async () => {
      stream.getTracks().forEach((t) => t.stop());
      $("recBtn")?.classList.remove("on");
      const to = currentChat;
      if (!to) return toast("Open eerst een gesprek");
      await sendMemo(to, new Blob(recChunks, { type: mime || "audio/mp4" }), mime || "audio/mp4");
    };
    recorder.start();
    $("recBtn")?.classList.add("on");
    toast("Opnemen… tik nogmaals om te stoppen");
  } catch (e) {
    toast("Microfoon: " + e.message);
  }
});

// ---------- foto's en bestanden ----------
// Foto's van een telefoon zijn vaak 3–6 MB. Verkleinen houdt versturen snel en
// binnen de limiet; originele bestanden gaan ongewijzigd als dat kan.
async function shrinkImage(file) {
  if (!file.type.startsWith("image/") || file.size <= 1.5 * 1024 * 1024) return null;
  try {
    const bitmap = await createImageBitmap(file);
    const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(bitmap.width * scale);
    canvas.height = Math.round(bitmap.height * scale);
    canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise((res) => canvas.toBlob(res, "image/jpeg", 0.82));
    if (!blob) return null;
    return new File([blob], (file.name || "foto").replace(/\.[^.]+$/, "") + ".jpg", { type: "image/jpeg" });
  } catch (_) {
    return null;
  }
}

on("attachBtn", () => $("fileInput")?.click());
$("fileInput")?.addEventListener("change", async (e) => {
  const input = e.target;
  const original = input.files?.[0];
  if (!original || !currentChat) return;
  const to = currentChat;
  input.value = "";
  try {
    const file = (await shrinkImage(original)) || original;
    if (file.size > MAX_UPLOAD) return toast("Dit bestand is te groot (max 8 MB).");
    toast("Versleutelen en versturen…");
    const bytes = new Uint8Array(await file.arrayBuffer());
    const kind = file.type.startsWith("image/") ? "image" : file.type.startsWith("audio/") ? "memo" : "file";
    const url = await sendAttachment(to, bytes, file.type || "application/octet-stream", kind, file.name || "");
    if (!url) return;
    const label = kind === "image" ? "📷 Foto" : kind === "memo" ? "🎙 Audio" : "📎 " + (file.name || "Bestand");
    pushMsg(to, {
      mine: true,
      text: label,
      ts: Date.now(),
      expiresAt: Date.now() + ttlMs(),
      ...(kind === "memo" ? { audio: url } : { media: { kind, url, mime: file.type, name: file.name } }),
    });
    toast("Verstuurd — versleuteld");
  } catch (err) {
    toast("Versturen mislukt: " + err.message);
  }
});

function startCall(video) {
  if (!currentChat) return;
  $("callName").textContent = nameOf(currentChat);
  $("callAv").textContent = nameOf(currentChat).slice(0, 1).toUpperCase();
  $("callStatus").textContent = video ? "videobellen…" : "bellen…";
  if ($("callSecs")) $("callSecs").textContent = "";
  $("camBtn")?.classList.toggle("on", false);
  window.ObscuraCall?.ui?.(video);
  show("call");
  window.ObscuraCall?.start(currentChat, video);
}
on("callBtn", () => startCall(false));
on("videoBtn", () => startCall(true));
on("camBtn", () => {
  const cam = window.ObscuraCall?.toggleCamera?.();
  if (cam === null || cam === undefined) return toast("Geen camera in dit gesprek");
  $("camBtn")?.classList.toggle("on", !cam);
  toast(cam ? "Camera aan" : "Camera uit");
});
on("endBtn", () => {
  window.ObscuraCall?.stop();
  if (currentChat) openChat(currentChat); else show("chats");
});
on("muteBtn", () => {
  const muted = window.ObscuraCall?.toggleMute();
  $("muteBtn").classList.toggle("on", !!muted);
  toast(muted ? "Microfoon uit" : "Microfoon aan");
});
on("spkBtn", () => $("spkBtn").classList.toggle("acc"));
on("acceptBtn", () => window.ObscuraCall?.accept());
on("declineBtn", () => window.ObscuraCall?.decline());

on("scanBtn", async () => {
  // Safari heeft geen BarcodeDetector; daarvoor decodeert jsQR de beelden zelf.
  const hasDetector = "BarcodeDetector" in window;
  const hasJsQr = typeof window.jsQR === "function";
  if (!hasDetector && !hasJsQr) return toast("QR scannen wordt hier niet ondersteund — plak de code.");
  if (scanStream) return stopScan();
  try {
    scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    const v = $("scanVid");
    v.srcObject = scanStream;
    v.classList.remove("hidden");
    await v.play().catch(() => {});
    const det = hasDetector ? new BarcodeDetector({ formats: ["qr_code"] }) : null;
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    const tick = async () => {
      if (!scanStream) return;
      if (v.videoWidth) {
        // Klein genoeg houden: een telefoonfilmbeeld van 4K decoderen per frame
        // is op iOS te traag om op te richten.
        const scale = Math.min(1, 720 / v.videoWidth);
        canvas.width = Math.round(v.videoWidth * scale);
        canvas.height = Math.round(v.videoHeight * scale);
        ctx.drawImage(v, 0, 0, canvas.width, canvas.height);
        let value = null;
        try {
          if (det) {
            const codes = await det.detect(canvas);
            if (codes && codes.length) value = codes[0].rawValue;
          } else {
            const frame = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const found = window.jsQR(frame.data, frame.width, frame.height, { inversionAttempts: "dontInvert" });
            if (found && found.data) value = found.data;
          }
        } catch (_) {}
        if (value) {
          stopScan();
          addContact(value);
          return;
        }
      }
      requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  } catch (e) {
    stopScan();
    toast("Camera: " + e.message);
  }
});
function stopScan() {
  if (scanStream) {
    try { scanStream.getTracks().forEach((t) => t.stop()); } catch (_) {}
    scanStream = null;
  }
  const v = $("scanVid");
  if (v) {
    try { v.pause(); } catch (_) {}
    v.classList.add("hidden");
  }
}

// service worker: push-only, nooit een fetch-handler (dus nooit oude code)
if ("serviceWorker" in navigator) {
  navigator.serviceWorker
    .getRegistrations()
    .then((rs) => Promise.all(rs.map((r) => r.unregister())))
    .then(() => navigator.serviceWorker.register("sw.js"))
    .catch(() => {});
  // Een tik op de gespreksmelding: meteen kijken of het aanbod klaarstaat.
  navigator.serviceWorker.addEventListener("message", (e) => {
    if (e.data?.type === "call") window.ObscuraCall?.poll?.();
  });
}

// Elke keer dat de app weer in beeld komt het pushabonnement opnieuw aanmelden:
// de relay bewaart het alleen in het geheugen en kan herstart zijn.
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && unlocked && vault?.notif) subscribePush();
});

// app.js is de enige plek met de identiteit; call.js leunt hierop.
window.ObscuraApp = {
  get code() { return vault?.code || null; },
  get access() { return vault?.access || null; },
  name: nameOf,
  api,
  toast,
  show,
  isContact: (code) => Boolean(contactOf(code)),
  incomingHello,
  signSignal(obj) {
    return b64(C.signMessage(identity(), enc.encode(JSON.stringify(obj))));
  },
  verifySignal(code, obj, sig) {
    const contact = contactOf(code);
    if (!contact) return false;
    return C.verifyMessage(unb64(contact.sigPub), enc.encode(JSON.stringify(obj)), unb64(sig));
  },
  contacts: () => Object.keys(vault?.contacts || {}),
};

(async () => {
  if (!C) {
    toast("Crypto-kern niet geladen");
    return;
  }
  await C.initSodium();
  // QR-link (#add=…): bewaren tot de kluis open is, dan meteen toevoegen.
  // Werkt voor OB1- en OB2-codes, met of zonder nieuwe app-versie.
  const m = location.hash.match(/^#add=(.+)$/);
  if (m) {
    try {
      pendingAdd = decodeURIComponent(m[1]);
    } catch (_) {
      pendingAdd = null;
    }
    history.replaceState(null, "", location.pathname);
  }
  if (!hasVault()) {
    show("setup");
    if (pendingAdd) toast("Stel eerst een PIN of wachtwoordzin in — daarna wordt het contact toegevoegd.");
    return;
  }
  showLockScreen();
})();
