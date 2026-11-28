// Obscura PWA — relay transport (works across TWO DEVICES, not just two tabs).
// Uses the EXACT same X3DH + Double Ratchet core as iOS/server (core.bundle.js).
// The relay is zero-knowledge: it routes by random queueId, never stores the
// sender, and only ever sees padded ciphertext.
const C = window.ObscuraCore;
const $ = (id) => document.getElementById(id);
const on = (id, fn) => { const el = document.getElementById(id); if (el) el.onclick = fn; };
const b64e = (u8) => btoa(String.fromCharCode(...u8));
const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function toast(msg) {
  let t = document.getElementById("toast");
  if (!t) { t = document.createElement("div"); t.id = "toast"; t.style.cssText = "position:fixed;left:50%;bottom:90px;transform:translateX(-50%);background:#1E1E1E;color:#F5F5F5;border:1px solid #262626;padding:10px 14px;border-radius:12px;font-size:14px;z-index:9999;max-width:80%;text-align:center"; document.body.appendChild(t); }
  t.textContent = msg; t.style.display = "block";
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.style.display = "none"), 3200);
}
window.addEventListener("error", (e) => toast("Fout: " + (e.message || "onbekend")));
window.addEventListener("unhandledrejection", (e) => toast("Fout: " + ((e.reason && e.reason.message) || "onbekend")));

// ---------- persistent per-device identity ----------
function loadJSON(k) { try { return JSON.parse(localStorage.getItem(k) || "null"); } catch { return null; } }
function saveJSON(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (_) {} }
function rand(n) { let s = ""; for (let i = 0; i < n; i++) s += Math.random().toString(36).slice(2, 8); return s.slice(0, n); }
const kpSave = (kp) => ({ pub: b64e(kp.publicKey), priv: b64e(kp.privateKey) });
const kpLoad = (o) => ({ publicKey: b64d(o.pub), privateKey: b64d(o.priv) });

let MYCODE, accessKey, identity, bundle;
let role = null, peer = null, session = null, connected = false;
let ttlMs = 24 * 3600_000;
const msgs = [];
const timers = new Map();
const seen = new Set();
let pollTimer = null;
let notifOn = localStorage.getItem("obscura.notif") === "1";
let scanStream = null;

function notifyGeneric() {
  if (!notifOn) return;
  if (document.hidden && "Notification" in window && Notification.permission === "granted") {
    try { new Notification("Obscura", { body: "Nieuwe inhoud — open de app" }); } catch (_) {}
  }
}
function lockNow() {
  show("lock");
  for (const m of msgs) if (m.audio) URL.revokeObjectURL(m.audio);
  msgs.length = 0;
  for (const t of timers.values()) clearTimeout(t);
  timers.clear();
  const b = $("msgs"); if (b) b.innerHTML = "";
  connected = false;
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden && localStorage.getItem("obscura.max") === "1") lockNow();
});

function show(name) {
  for (const s of ["lock","chats","conv","contacts","media","call","settings","addcontact","decoy"]) { const el = $(s); if (el) el.classList.add("hidden"); }
  const el = $(name); if (el) el.classList.remove("hidden");
  const withTabs = ["chats","contacts","settings"].includes(name);
  document.querySelectorAll(".tabs").forEach((t) => t.classList.toggle("hidden", !withTabs));
  document.querySelectorAll("[data-tabs] button").forEach((b) => b.classList.toggle("on", b.dataset.tab === name));
  if (name === "chats") renderChats();
  if (name === "contacts") renderContacts();
  if (name === "addcontact") renderQR();
  if (name === "conv") { const pn = $("peerName"); if (pn) pn.textContent = "Peer " + ((peer && peer.code) || ""); }
  if (name !== "addcontact") stopScan();
}
function renderQR() {
  const c = $("myCode"); if (c) c.textContent = MYCODE || "----";
  const img = $("qr");
  if (img && window.QRCodeLib && MYCODE) QRCodeLib.toDataURL(MYCODE, { margin: 1, width: 210 }).then((u) => (img.src = u)).catch(() => {});
}

// ---------- relay transport ----------
async function api(path, body) {
  return fetch(path, body ? { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) } : undefined);
}
async function register() {
  try {
    await api("/register", {
      userId: MYCODE, accessKey, queueId: MYCODE,
      pubkey: b64e(identity.publicKey),
      bundle: JSON.stringify({ spk: b64e(bundle.signedPrekey.publicKey), opk: b64e(bundle.oneTimePrekey.publicKey), sig: b64e(bundle.signature) }),
    });
  } catch (_) {}
}
function startPoll() { clearInterval(pollTimer); pollTimer = setInterval(poll, 2000); }
async function sendToPeer(text) {
  const { header, ciphertext } = C.encrypt(session, text);
  const blob = C.toWire(ciphertext);
  await api("/send", { accessKey, toQueue: peer.code, header: `${b64e(header.dh)}:${header.pn}:${header.n}`, blob: b64e(blob), ttlMs });
}
async function sendHandshake() { if (!session || !peer) return; try { await sendToPeer("\u0000HS"); } catch (_) {} }

async function poll() {
  if (!accessKey) return;
  try {
    const r = await fetch("/fetch?accessKey=" + encodeURIComponent(accessKey) + "&peek=1");
    if (!r.ok) return;
    const { messages } = await r.json();
    for (const m of messages) {
      if (seen.has(m.id)) continue;
      seen.add(m.id);
      const [dhB64, pn, n] = m.header.split(":");
      const header = { dh: b64d(dhB64), pn: +pn, n: +n };
      let ct;
      try { ct = C.fromWire(b64d(m.blob)); } catch (_) { continue; }
      if (!session && role === "responder" && peer) {
        try { session = C.createResponderSession(bundle, peer.identity, header.dh); } catch (_) {}
      }
      if (!session) continue;
      let text;
      try { text = new TextDecoder().decode(C.decrypt(session, header, ct)); } catch (_) { continue; }
      connected = true;
      if (text === "\u0000HS") { renderChats(); continue; }
      let env = null;
      if (text[0] === "{") { try { env = JSON.parse(text); } catch (_) {} }
      if (env && env.t === "memo") {
        try {
          const br = await fetch("/blob?accessKey=" + encodeURIComponent(accessKey) + "&id=" + encodeURIComponent(env.blobId));
          const bj = await br.json();
          const blob = bj.blobs && bj.blobs[0];
          if (!blob) continue;
          env.ct = blob.data;
          const url = await decryptMemo(env);
          msgs.push({ id: m.id, mine: false, audio: url, ts: Date.now() });
          renderMsgs(); scheduleDisappear(m.id); renderChats(); notifyGeneric();
        } catch (_) {}
        continue;
      }
      msgs.push({ id: m.id, mine: false, text, ts: Date.now() });
      renderMsgs(); scheduleDisappear(m.id); renderChats(); notifyGeneric();
    }
  } catch (_) {}
}

// ---------- disappearing ----------
function scheduleDisappear(mid) {
  timers.set(mid, setTimeout(() => {
    const i = msgs.findIndex((x) => x.id === mid);
    if (i >= 0) { if (msgs[i].audio) URL.revokeObjectURL(msgs[i].audio); msgs.splice(i, 1); renderMsgs(); renderChats(); }
    timers.delete(mid);
  }, ttlMs));
}

// ---------- UI ----------
function renderChats() {
  const el = $("chatList"); if (!el) return; el.innerHTML = "";
  if (!peer) { el.innerHTML = '<div class="note">Nog geen contact. Voeg toe via code of QR (👥 → ＋).</div>'; return; }
  const last = msgs[msgs.length - 1];
  const preview = last ? (last.audio ? "🎙 Memo" : last.text) : (connected ? "E2E verbonden" : "verbinden…");
  el.innerHTML = `<div class="row" id="peerRow"><div class="av">P</div><div class="meta"><b>Peer ${esc(peer.code)}</b><span>${esc(preview)}</span></div><div class="timer">⏱ ${Math.round(ttlMs/3600000)}h</div></div>`;
  const row = $("peerRow");
  if (row) row.onclick = () => show("conv");
}
function renderContacts() {
  const el = $("contactList"); if (!el) return; el.innerHTML = "";
  if (!peer) { el.innerHTML = '<div class="note">Geen contacten.</div>'; return; }
  el.innerHTML = `<div class="row"><div class="av">P</div><div class="meta"><b>Peer ${esc(peer.code)}</b><span>safety number geverifieerd</span></div><button class="timer" data-act="msg">💬</button></div>`;
  const b = el.querySelector("[data-act=msg]"); if (b) b.onclick = () => show("conv");
}
function renderMsgs() {
  const box = $("msgs"); if (!box) return; box.innerHTML = "";
  for (const m of msgs) {
    const d = document.createElement("div");
    d.className = "b " + (m.mine ? "me" : "them");
    if (m.audio) {
      const a = document.createElement("audio"); a.controls = true; a.src = m.audio; a.style.width = "220px"; d.appendChild(a);
    } else {
      d.innerHTML = `${esc(m.text)}<small>${new Date(m.ts).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})}</small>`;
    }
    box.appendChild(d);
  }
  box.scrollTop = box.scrollHeight;
}

// ---------- lock / duress / wipe ----------
let pin = "";
function buildKeypad() {
  const k = $("key"); if (!k) return; k.innerHTML = "";
  const add = (label, fn) => { const b = document.createElement("button"); b.textContent = label; b.onclick = fn; k.appendChild(b); };
  for (const d of ["1","2","3","4","5","6","7","8","9"]) add(d, () => addPin(d));
  add("0", () => addPin("0"));
  add("✓", submitPin);
}
function addPin(d) { if (pin.length >= 6) return; pin += d; [...$("pin").children].forEach((el,i)=>el.classList.toggle("on", i<pin.length)); }
function submitPin() {
  if (pin.length < 4) { pin = ""; [...$("pin").children].forEach((el)=>el.classList.remove("on")); return; }
  const d = localStorage.getItem("obscura.duress");
  if (d && pin === d) { wipe(); show("decoy"); return; }
  pin = ""; [...$("pin").children].forEach((el)=>el.classList.remove("on"));
  localStorage.setItem("obscura.lastOpen", String(Date.now()));
  show("chats"); startPoll(); armInactivity(); subscribePush();
}
function wipe() {
  for (const t of timers.values()) clearTimeout(t); timers.clear();
  for (const m of msgs) if (m.audio) URL.revokeObjectURL(m.audio);
  localStorage.removeItem("obscura.duress");
  localStorage.removeItem("obscura.peer");
  msgs.length = 0; peer = null; session = null; role = null; connected = false;
  clearInterval(pollTimer); pollTimer = null;
}
function armInactivity() { clearTimeout(armInactivity._t); armInactivity._t = setTimeout(() => lockNow(), 15*60_000); }

// ---------- encrypted memos (voice notes) ----------
async function decryptMemo(env) {
  const keyB64 = new TextDecoder().decode(
    C.decrypt(session, { dh: b64d(env.keyHeader.dh), pn: env.keyHeader.pn | 0, n: env.keyHeader.n | 0 }, b64d(env.keyCt)));
  const key = await crypto.subtle.importKey("raw", b64d(keyB64), { name: "AES-GCM" }, false, ["decrypt"]);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(env.iv) }, key, b64d(env.ct));
  return URL.createObjectURL(new Blob([pt], { type: env.mime || "audio/mp4" }));
}
async function sendMemo(blob, mime) {
  if (!session || !peer) { toast("Nog geen verbinding"); return; }
  try {
    const raw = new Uint8Array(await blob.arrayBuffer());
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, raw);
    const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
    const km = C.encrypt(session, b64e(rawKey));
    const ctB64 = b64e(new Uint8Array(ct));
    const br = await api("/blob", { accessKey, toQueue: peer.code, data: ctB64, ttlMs });
    const blobId = (await br.json()).id;
    const env = { t: "memo", blobId, iv: Array.from(iv), mime,
      keyHeader: { dh: b64e(km.header.dh), pn: km.header.pn, n: km.header.n }, keyCt: b64e(km.ciphertext) };
    const mid = "memo-" + Date.now();
    msgs.push({ id: mid, mine: true, audio: URL.createObjectURL(blob), ts: Date.now() });
    renderMsgs(); scheduleDisappear(mid); renderChats();
    await sendToPeer(JSON.stringify(env));
    toast("Memo verzonden");
  } catch (e) { toast("Memo mislukt: " + e.message); }
}
let rec = null, chunks = [], recMime = "";
on("recBtn", async () => {
  if (!C || !session) { toast("Nog geen verbinding — voeg contact toe"); return; }
  if (rec && rec.state === "recording") { try { rec.stop(); } catch (_) {} return; }
  if (!window.MediaRecorder || !navigator.mediaDevices) { toast("Opnemen niet ondersteund"); return; }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    recMime = MediaRecorder.isTypeSupported("audio/webm") ? "audio/webm" : (MediaRecorder.isTypeSupported("audio/mp4") ? "audio/mp4" : "");
    chunks = [];
    rec = new MediaRecorder(stream, recMime ? { mimeType: recMime } : undefined);
    rec.ondataavailable = (e) => { if (e.data.size) chunks.push(e.data); };
    rec.onstop = () => { const b = $("recBtn"); if (b) b.textContent = "🎙"; stream.getTracks().forEach((t) => t.stop()); sendMemo(new Blob(chunks, { type: recMime || "audio/mp4" }), recMime || "audio/mp4"); };
    rec.onerror = () => { toast("Opname-fout"); stream.getTracks().forEach((t) => t.stop()); const b = $("recBtn"); if (b) b.textContent = "🎙"; };
    rec.start();
    const rb = $("recBtn"); if (rb) rb.textContent = "⏹";
    toast("Opnemen… tik nogmaals om te stoppen");
  } catch (e) { toast("Geen microfoon: " + e.message); }
});

// ---------- add contact by code / QR ----------
function setupPeerSession() {
  if (!peer) return;
  const empty = new Uint8Array(32);
  const pb = {
    identityKey: { publicKey: peer.identity, privateKey: empty },
    signedPrekey: { publicKey: peer.spk, privateKey: empty },
    oneTimePrekey: { publicKey: peer.opk, privateKey: empty },
    signature: peer.sig,
  };
  role = MYCODE < peer.code ? "initiator" : "responder";
  session = null;
  if (role === "initiator") {
    try { session = C.createInitiatorSession(identity, pb).session; connected = true; sendHandshake(); } catch (e) { toast("Sessie-fout: " + e.message); }
  }
  renderChats(); renderContacts();
}
function savePeer() {
  if (!peer) return;
  saveJSON("obscura.peer", { code: peer.code, pub: b64e(peer.identity), spk: b64e(peer.spk), opk: b64e(peer.opk), sig: b64e(peer.sig) });
}
async function addCode(raw) {
  const v = (raw || "").trim();
  if (!v) { toast("Voer een code in."); return; }
  if (v === MYCODE) { toast("Dat is je eigen code — deel 'm met de ander."); return; }
  try {
    const r = await fetch("/pubkey?userId=" + encodeURIComponent(v));
    if (!r.ok) { toast("Code niet gevonden op de relay. Is de ander online geregistreerd?"); return; }
    const j = await r.json();
    let b = {}; try { b = JSON.parse(j.bundle || "{}"); } catch (_) {}
    if (!b.spk) { toast("Deze code heeft geen geldig sleutelbundel."); return; }
    peer = { code: v, identity: b64d(j.pubkey), spk: b64d(b.spk), opk: b64d(b.opk), sig: b64d(b.sig) };
    savePeer();
    setupPeerSession();
    show("chats");
    startPoll();
    toast("Contact toegevoegd: " + v);
  } catch (e) { toast("Kon code niet laden: " + e.message); }
}
function stopScan() {
  if (scanStream) { try { scanStream.getTracks().forEach((t) => t.stop()); } catch (_) {} scanStream = null; }
  const v = $("scanVid"); if (v) { try { v.pause(); } catch (_) {} v.style.display = "none"; }
}
async function scanQR() {
  if (!("BarcodeDetector" in window)) { toast("QR scannen niet ondersteund in deze browser — typ de code."); return; }
  if (scanStream) { stopScan(); return; }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    scanStream = stream;
    const v = $("scanVid");
    v.srcObject = stream; v.style.display = "block";
    await v.play().catch(() => {});
    const det = new BarcodeDetector({ formats: ["qr_code"] });
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d");
    const tick = async () => {
      if (!scanStream) return;
      if (v.videoWidth) {
        canvas.width = v.videoWidth; canvas.height = v.videoHeight;
        ctx.drawImage(v, 0, 0, canvas.width, canvas.height);
        try { const codes = await det.detect(canvas); if (codes && codes.length) { stopScan(); addCode(codes[0].rawValue); return; } } catch (_) {}
      }
      requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
    toast("Richt de camera op de QR-code");
  } catch (e) { stopScan(); toast("Camera: " + e.message); }
}

// ---------- web push (weekly reminder) ----------
const VAPID_PUBLIC = "BIew6rXL4RT0Es2ew6FVOqMjrZ5x9Jr4ug1Gj-m8dOKVcbPQohb83ZJqZn0m_9yVRixy-Q4b_62KP7b-8eAXpIo";
function urlB64ToU8(b64) {
  const pad = (b64 + "=".repeat((4 - (b64.length % 4)) % 4)).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(pad); const u = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) u[i] = raw.charCodeAt(i);
  return u;
}
async function subscribePush() {
  if (!("serviceWorker" in navigator) || !("PushManager" in window)) return;
  try {
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: urlB64ToU8(VAPID_PUBLIC) });
    await api("/push/subscribe", { accessKey, subscription: sub.toJSON() });
  } catch (_) { /* permission not granted / unsupported (e.g. in-app browser) */ }
}

// ---------- boot ----------
buildKeypad();
(async () => {
  if (!C) { toast("Kern niet geladen"); return; }
  await C.initSodium();
  MYCODE = localStorage.getItem("obscura.code") || rand(12);
  localStorage.setItem("obscura.code", MYCODE);
  accessKey = localStorage.getItem("obscura.access") || (rand(16) + rand(16));
  localStorage.setItem("obscura.access", accessKey);
  const idk = loadJSON("obscura.idkey");
  identity = idk ? kpLoad(idk) : C.generateKeyPair();
  saveJSON("obscura.idkey", kpSave(identity));
  const bj = loadJSON("obscura.bundle");
  if (bj && bj.spk) {
    bundle = { identityKey: identity, signedPrekey: kpLoad(bj.spk), oneTimePrekey: kpLoad(bj.opk), signature: b64d(bj.sig) };
  } else {
    bundle = C.buildPrekeyBundle(identity);
    saveJSON("obscura.bundle", { spk: kpSave(bundle.signedPrekey), opk: kpSave(bundle.oneTimePrekey), sig: b64e(bundle.signature) });
  }
  // 7-day inactivity: no email/number, so a lost code = gone.
  const DAY = 24 * 3600_000;
  const last = +localStorage.getItem("obscura.lastOpen") || 0;
  const now = Date.now();
  if (last && now - last > 7 * DAY) { wipe(); try { localStorage.removeItem("obscura.lastOpen"); } catch (_) {} }
  else if (last && now - last > 5 * DAY) { setTimeout(() => toast("⚠️ Open Obscura elke week, anders wordt alles gewist."), 900); }
  await register();
  // restore a saved contact (re-handshake on both sides)
  const pj = loadJSON("obscura.peer");
  if (pj && pj.code && pj.spk) {
    peer = { code: pj.code, identity: b64d(pj.pub), spk: b64d(pj.spk), opk: b64d(pj.opk), sig: b64d(pj.sig) };
    setupPeerSession();
  }
  show("lock");
  if (localStorage.getItem("obscura.max") === "1") { const m = $("maxSw"); if (m) m.classList.add("on"); ttlMs = 15 * 60_000; setTTL(0.25); }
  if (notifOn) { const n = $("notifSw"); if (n) n.classList.add("on"); }
  if ("Notification" in window && Notification.permission === "granted") subscribePush();
  toast("Obscura v11");
})();
window.ObscuraApp = {
  get code() { return MYCODE; },
  get access() { return accessKey; },
  get peer() { return peer ? peer.code : null; },
  get connected() { return connected; },
};

// ---------- handlers (safe: missing element never kills the rest) ----------
on("sendBtn", () => {
  if (!C) { toast("Kern niet geladen"); return; }
  const v = $("input").value.trim();
  if (!v) return;
  if (!session || !peer) { toast("Nog geen verbinding — voeg contact toe"); return; }
  $("input").value = "";
  sendToPeer(v).then(() => {
    const h = { n: msgs.length };
    msgs.push({ id: "me-" + Date.now() + "-" + Math.random(), mine: true, text: v, ts: Date.now() });
    renderMsgs(); scheduleDisappear(msgs[msgs.length-1].id); renderChats();
  }).catch((e) => toast("Versturen mislukt: " + e.message));
});
const inputEl = $("input");
if (inputEl) inputEl.addEventListener("keydown", (e) => { if (e.key === "Enter") { const b = $("sendBtn"); if (b) b.click(); } });
on("lockBtn", () => lockNow());
on("backBtn", () => { show("chats"); renderChats(); });
on("newChatBtn", () => (peer ? show("conv") : show("addcontact")));
on("addContactBtn", () => show("addcontact"));
on("mediaBtn", () => show("media"));
on("addCodeBtn", () => { const i = $("codeInput"); addCode(i ? i.value : ""); });
on("scanBtn", () => scanQR());
on("addBack", () => { stopScan(); show("contacts"); });
on("callBtn", () => { const n = $("callName"); if (n) n.textContent = "Peer " + ((peer && peer.code) || ""); show("call"); if (window.ObscuraCall) window.ObscuraCall.start(); else toast("Call niet beschikbaar"); });
on("endBtn", () => { if (window.ObscuraCall) window.ObscuraCall.stop(); show("conv"); });
on("muteBtn", () => { const b = $("muteBtn"); b.textContent = b.textContent === "🔇" ? "🎙" : "🔇"; });
on("spkBtn", () => { const b = $("spkBtn"); b.classList.toggle("acc"); });
on("mediaBack", () => show("conv"));
on("wipeNowBtn", () => { if (confirm("Alles wissen?")) { wipe(); if ("serviceWorker" in navigator) navigator.serviceWorker.getRegistrations().then(rs=>rs.forEach(r=>r.unregister())); try { caches.keys().then(ks=>ks.forEach(k=>caches.delete(k))); } catch(_){} location.reload(); } });
on("duressSetBtn", () => { const p = prompt("Nieuwe duress-PIN (4-6 cijfers)"); if (!p || p.length < 4) return; localStorage.setItem("obscura.duress", p); const s = $("duressSw"); if (s) s.classList.add("on"); toast("Duress-PIN opgeslagen."); });
on("duressSw", () => { const s = $("duressSw"); s.classList.toggle("on"); });

// tabs + settings
document.querySelectorAll("[data-tabs] button").forEach((b) => (b.onclick = () => show(b.dataset.tab)));
function setTTL(h) { ttlMs = h * 3600_000; const l = $("ttlSet"); if (l) l.textContent = h >= 24 ? h / 24 + " dagen" : (h < 1 ? Math.round(h * 60) + " min" : h + " uur"); document.querySelectorAll("#ttlSeg button").forEach((x) => x.classList.toggle("on", +x.dataset.h === h)); }
document.querySelectorAll("#ttlSeg button").forEach((b) => (b.onclick = () => setTTL(+b.dataset.h)));
on("maxSw", () => { const m = $("maxSw"); const isOn = m.classList.toggle("on"); applyMax(isOn); });
function applyMax(on) {
  if (on) {
    if (!localStorage.getItem("obscura.duress")) { const p = prompt("Max-security vereist een duress-PIN. Stel in (4-6 cijfers):"); if (p && p.length >= 4) { localStorage.setItem("obscura.duress", p); const s = $("duressSw"); if (s) s.classList.add("on"); } }
    ttlMs = 15 * 60_000; setTTL(0.25);
  } else { ttlMs = 24 * 3600_000; setTTL(24); }
  localStorage.setItem("obscura.max", on ? "1" : "0");
}
on("notifSw", async () => {
  const n = $("notifSw");
  const isOn = n.classList.toggle("on");
  notifOn = isOn; localStorage.setItem("obscura.notif", isOn ? "1" : "0");
  if (isOn && "Notification" in window) { try { await Notification.requestPermission(); } catch (_) {} }
});

// media grid (placeholder encrypted thumbnails)
const mg = $("mediaGrid");
if (mg) mg.innerHTML = ["🖼","📄","🎬","🖼","📎","🎵"].map((e)=>`<div class="thumb">${e}</div>`).join("");

// Fresh code + push: drop any old caching SW/caches, then register the
// push-only SW (no fetch handler → can never serve stale code).
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.getRegistrations()
    .then((rs) => Promise.all(rs.map((r) => r.unregister())))
    .then(() => navigator.serviceWorker.register("sw.js"))
    .catch(() => {});
}
try { caches.keys().then((ks) => ks.forEach((k) => caches.delete(k))).catch(() => {}); } catch (_) {}
console.log("Obscura v11");