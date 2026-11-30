// X3DH + Double Ratchet — de bron van core.bundle.js (gebouwd met `npm run build:core`).
//
// Wijzigingen t.o.v. de oude, alleen-als-bundle bestaande versie:
//  - de handtekening op de signed prekey wordt nu WEL geverifieerd (verifyPrekeyBundle)
//    met een aparte Ed25519-sleutel (sigPub) die uit de identiteitssleutel is afgeleid;
//  - de X3DH-associatedData wordt echt als AEAD-associated-data gebruikt;
//  - de plaintext wordt binnen de encryptie op vaste grootte gebracht, zodat de
//    ciphertext altijd exact BUCKET bytes is (geen lengteprefix meer op de relay);
//  - HMAC-SHA256 i.p.v. crypto_auth (HMAC-SHA512-256), zodat het echt HKDF-SHA256 is.
// sumo-variant: alleen die bevat crypto_auth_hmacsha256 (echte HMAC-SHA256 voor HKDF).
import sodium from "libsodium-wrappers-sumo";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const s = sodium as any;

export const BUCKET = 1024; // totale grootte van een wire-blob
const NONCE_LEN = 12;
const TAG_LEN = 16;
const PAD_LEN = BUCKET - NONCE_LEN - TAG_LEN; // 996: gepadde plaintext
const MAX_PLAINTEXT = PAD_LEN - 2; // 994 bytes tekst per bericht

export interface KeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}
export interface PrekeyBundle {
  identityKey: KeyPair;
  signedPrekey: KeyPair;
  oneTimePrekey: KeyPair;
  signature: Uint8Array;
}
export interface Header {
  dh: Uint8Array;
  pn: number;
  n: number;
}
export interface Session {
  state: any;
  associatedData: Uint8Array;
  sigPub: Uint8Array;
}

export async function initSodium(): Promise<void> {
  await s.ready;
}

function cat(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}
function readU32(b: Uint8Array, off: number): number {
  return new DataView(b.buffer, b.byteOffset + off, 4).getUint32(0, false);
}
function hex(b: Uint8Array): string {
  let out = "";
  for (const x of b) out += x.toString(16).padStart(2, "0");
  return out;
}
export function encodeHeader(h: Header): Uint8Array {
  return cat(h.dh, u32be(h.pn), u32be(h.n));
}

function hmac(key: Uint8Array, msg: Uint8Array): Uint8Array {
  return s.crypto_auth_hmacsha256(msg, key);
}

/** HKDF-SHA256 (RFC 5869). */
export function hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const prk = hmac(salt, ikm);
  const out = new Uint8Array(length);
  let t = new Uint8Array(0);
  let pos = 0;
  let counter = 1;
  while (pos < length) {
    t = hmac(prk, cat(t, info, Uint8Array.of(counter)));
    const take = Math.min(t.length, length - pos);
    out.set(t.subarray(0, take), pos);
    pos += take;
    counter++;
  }
  return out;
}

/**
 * Argon2id voor de kluis op het toestel. Memory-hard, dus veel duurder om op
 * een GPU of in de cloud te kraken dan PBKDF2 met dezelfde tijd op een telefoon.
 * In de browser-PWA gemeten: 64 MB / 3 iteraties ≈ 230 ms.
 */
export function argon2idKey(secret: string, salt: Uint8Array, ops: number, mem: number): Uint8Array {
  return s.crypto_pwhash(32, secret, salt, ops, mem, s.crypto_pwhash_ALG_ARGON2ID13);
}

export function generateKeyPair(): KeyPair {
  const privateKey = s.randombytes_buf(32);
  return { publicKey: s.crypto_scalarmult_base(privateKey), privateKey };
}

/** Ed25519-sleutelpaar voor handtekeningen, domein-gescheiden afgeleid uit de identiteit. */
function signingKeyPair(identity: KeyPair): KeyPair {
  const seed = hkdf(identity.privateKey, new Uint8Array(32), new TextEncoder().encode("Obscura signing v1"), 32);
  const kp = s.crypto_sign_seed_keypair(seed);
  return { publicKey: kp.publicKey, privateKey: kp.privateKey };
}

export function signingPublicKey(identity: KeyPair): Uint8Array {
  return signingKeyPair(identity).publicKey;
}

export function signMessage(identity: KeyPair, msg: Uint8Array): Uint8Array {
  return s.crypto_sign_detached(msg, signingKeyPair(identity).privateKey);
}

export function verifyMessage(sigPub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  try {
    return s.crypto_sign_verify_detached(sig, msg, sigPub) === true;
  } catch {
    return false;
  }
}

export function buildPrekeyBundle(identity: KeyPair): PrekeyBundle {
  const signedPrekey = generateKeyPair();
  const oneTimePrekey = generateKeyPair();
  // De handtekening bindt de signed prekey aan deze identiteit.
  const signature = signMessage(identity, cat(signedPrekey.publicKey, oneTimePrekey.publicKey));
  return { identityKey: identity, signedPrekey, oneTimePrekey, signature };
}

/** Verifieert de signed prekey van een contact. Zonder dit is de relay een MITM. */
export function verifyPrekeyBundle(bundle: PrekeyBundle, sigPub: Uint8Array): boolean {
  if (!bundle?.signedPrekey?.publicKey || !bundle?.oneTimePrekey?.publicKey || !bundle?.signature) return false;
  return verifyMessage(sigPub, cat(bundle.signedPrekey.publicKey, bundle.oneTimePrekey.publicKey), bundle.signature);
}

function dh(a: KeyPair, bPub: Uint8Array): Uint8Array {
  return s.crypto_scalarmult(a.privateKey, bPub);
}

function x3dhInitiator(identity: KeyPair, bundle: PrekeyBundle) {
  const ephemeral = generateKeyPair();
  const ikm = cat(
    dh(identity, bundle.signedPrekey.publicKey),
    dh(ephemeral, bundle.identityKey.publicKey),
    dh(ephemeral, bundle.signedPrekey.publicKey),
    dh(ephemeral, bundle.oneTimePrekey.publicKey),
  );
  const sharedSecret = hkdf(
    ikm,
    new Uint8Array(32),
    cat(new TextEncoder().encode("Obscura X3DH"), identity.publicKey, bundle.identityKey.publicKey),
    32,
  );
  const associatedData = cat(identity.publicKey, bundle.identityKey.publicKey);
  return { sharedSecret, ephemeral, associatedData };
}

function x3dhResponder(bundle: PrekeyBundle, initiatorIdentity: Uint8Array, initiatorEphemeral: Uint8Array) {
  const ikm = cat(
    dh(bundle.signedPrekey, initiatorIdentity),
    dh(bundle.identityKey, initiatorEphemeral),
    dh(bundle.signedPrekey, initiatorEphemeral),
    dh(bundle.oneTimePrekey, initiatorEphemeral),
  );
  const sharedSecret = hkdf(
    ikm,
    new Uint8Array(32),
    cat(new TextEncoder().encode("Obscura X3DH"), initiatorIdentity, bundle.identityKey.publicKey),
    32,
  );
  const associatedData = cat(initiatorIdentity, bundle.identityKey.publicKey);
  return { sharedSecret, associatedData };
}

const MAX_SKIP = 1000;
// Bovengrens op de hele map met overgeslagen berichtsleutels. Zonder dit kan
// iemand die veel berichten laat aankomen maar er geen één opent, het geheugen
// (en de opgeslagen sessie) laten groeien zonder limiet.
const MAX_SKIPPED_TOTAL = 2000;
const enc = new TextEncoder();

function kdfCk(ck: Uint8Array) {
  return { nextCk: hmac(ck, Uint8Array.of(1)), mk: hmac(ck, Uint8Array.of(2)) };
}
function kdfRk(rk: Uint8Array, dhOut: Uint8Array) {
  const out = hkdf(dhOut, rk, enc.encode("Obscura Ratchet"), 64);
  return { rk: out.subarray(0, 32), ck: out.subarray(32, 64) };
}

function initRatchet(sharedSecret: Uint8Array, role: "initiator" | "responder", own: KeyPair, their: Uint8Array) {
  const state: any = { rk: sharedSecret, dhs: own, dhr: their, ns: 0, nr: 0, pn: 0, skipped: new Map() };
  const step = kdfRk(state.rk, dh(state.dhs, state.dhr));
  state.rk = step.rk;
  if (role === "initiator") state.cks = step.ck;
  else state.ckr = step.ck;
  return state;
}

function skippedKey(state: any, header: Header): Uint8Array | undefined {
  const k = `${hex(header.dh)}:${header.n}`;
  const mk = state.skipped.get(k);
  if (mk) state.skipped.delete(k);
  return mk;
}

function skipMessageKeys(state: any, until: number) {
  if (!state.ckr) return;
  if (state.nr + MAX_SKIP < until) throw new Error("te veel overgeslagen berichten");
  while (state.nr < until) {
    const { nextCk, mk } = kdfCk(state.ckr);
    state.ckr = nextCk;
    state.skipped.set(`${hex(state.dhr)}:${state.nr}`, mk);
    // Oudste eerst weg: een aanvaller kan de map zo niet laten vollopen.
    while (state.skipped.size > MAX_SKIPPED_TOTAL) {
      const oldest = state.skipped.keys().next().value;
      if (oldest === undefined) break;
      state.skipped.delete(oldest);
    }
    state.nr++;
  }
}

function aad(ad: Uint8Array, header: Header): Uint8Array {
  return cat(ad, encodeHeader(header));
}

function pad(plaintext: Uint8Array): Uint8Array {
  if (plaintext.length > MAX_PLAINTEXT) throw new Error(`bericht te lang (max ${MAX_PLAINTEXT} bytes)`);
  const out = new Uint8Array(PAD_LEN);
  new DataView(out.buffer).setUint16(0, plaintext.length, false);
  out.set(plaintext, 2);
  out.set(s.randombytes_buf(PAD_LEN - 2 - plaintext.length), 2 + plaintext.length);
  return out;
}
function unpad(padded: Uint8Array): Uint8Array {
  const len = new DataView(padded.buffer, padded.byteOffset, 2).getUint16(0, false);
  if (len > PAD_LEN - 2) throw new Error("ongeldige padding");
  return padded.slice(2, 2 + len);
}

function ratchetEncrypt(state: any, plaintext: Uint8Array, ad: Uint8Array): { header: Header; ciphertext: Uint8Array } {
  if (!state.cks) {
    if (!state.dhr) throw new Error("geen ratchet-sleutel van de ander");
    state.dhs = generateKeyPair();
    const step = kdfRk(state.rk, dh(state.dhs, state.dhr));
    state.rk = step.rk;
    state.cks = step.ck;
    state.pn = state.ns;
    state.ns = 0;
  }
  const { nextCk, mk } = kdfCk(state.cks);
  state.cks = nextCk;
  const header: Header = { dh: state.dhs.publicKey, pn: state.pn, n: state.ns };
  const nonce = s.randombytes_buf(NONCE_LEN);
  const body = s.crypto_aead_chacha20poly1305_ietf_encrypt(pad(plaintext), aad(ad, header), null, nonce, mk);
  state.ns++;
  const out = new Uint8Array(NONCE_LEN + body.length);
  out.set(nonce, 0);
  out.set(body, NONCE_LEN);
  return { header, ciphertext: out };
}

function deriveChainKey(state: any, header: Header): Uint8Array {
  if (!state.dhr || hex(header.dh) !== hex(state.dhr)) {
    skipMessageKeys(state, header.pn);
    state.pn = state.ns;
    state.ns = 0;
    state.nr = 0;
    state.dhr = header.dh;
    const recv = kdfRk(state.rk, dh(state.dhs, state.dhr));
    state.rk = recv.rk;
    state.ckr = recv.ck;
    state.dhs = generateKeyPair();
    const send = kdfRk(state.rk, dh(state.dhs, state.dhr));
    state.rk = send.rk;
    state.cks = send.ck;
  }
  skipMessageKeys(state, header.n);
  const { nextCk, mk } = kdfCk(state.ckr);
  state.ckr = nextCk;
  state.nr++;
  return mk;
}

function ratchetDecrypt(state: any, header: Header, ciphertext: Uint8Array, ad: Uint8Array): Uint8Array {
  if (ciphertext.length !== BUCKET) throw new Error("wire-blob heeft niet de vaste grootte");
  const mk = skippedKey(state, header) ?? deriveChainKey(state, header);
  const nonce = ciphertext.subarray(0, NONCE_LEN);
  const body = ciphertext.subarray(NONCE_LEN);
  return unpad(s.crypto_aead_chacha20poly1305_ietf_decrypt(null, body, aad(ad, header), nonce, mk));
}

export function createInitiatorSession(identity: KeyPair, bundle: PrekeyBundle, sigPub: Uint8Array) {
  if (!verifyPrekeyBundle(bundle, sigPub)) {
    throw new Error("sleutelbundel van de ander is niet geldig ondertekend — sessie geweigerd");
  }
  const { sharedSecret, ephemeral, associatedData } = x3dhInitiator(identity, bundle);
  const state = initRatchet(sharedSecret, "initiator", ephemeral, bundle.signedPrekey.publicKey);
  const session: Session = { state, associatedData, sigPub };
  return { session, initialHeader: { dh: state.dhs.publicKey, pn: 0, n: 0 }, ephemeral };
}

export function createResponderSession(
  bundle: PrekeyBundle,
  initiatorIdentity: Uint8Array,
  initiatorEphemeral: Uint8Array,
) {
  const { sharedSecret, associatedData } = x3dhResponder(bundle, initiatorIdentity, initiatorEphemeral);
  const state = initRatchet(sharedSecret, "responder", bundle.signedPrekey, initiatorEphemeral);
  const session: Session = { state, associatedData, sigPub: new Uint8Array(32) };
  return { session, state };
}

export function encrypt(session: Session, plaintext: string | Uint8Array) {
  const pt = typeof plaintext === "string" ? enc.encode(plaintext) : plaintext;
  return ratchetEncrypt(session.state, pt, session.associatedData);
}

export function decrypt(session: Session, header: Header, ciphertext: Uint8Array): Uint8Array {
  return ratchetDecrypt(session.state, header, ciphertext, session.associatedData);
}

// ---------- sessies opslaan (versleuteld op het toestel, niet op de server) ----------
const b64 = (u8: Uint8Array): string => {
  let s = "";
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (str: string): Uint8Array => Uint8Array.from(atob(str), (c) => c.charCodeAt(0));

function keyPairToJson(kp: KeyPair) {
  return { pub: b64(kp.publicKey), priv: b64(kp.privateKey) };
}
function keyPairFromJson(o: { pub: string; priv: string }): KeyPair {
  return { publicKey: unb64(o.pub), privateKey: unb64(o.priv) };
}

export function exportSession(session: Session): string {
  const st = session.state;
  return JSON.stringify({
    ad: b64(session.associatedData),
    sigPub: b64(session.sigPub),
    rk: b64(st.rk),
    cks: st.cks ? b64(st.cks) : null,
    ckr: st.ckr ? b64(st.ckr) : null,
    dhs: keyPairToJson(st.dhs),
    dhr: st.dhr ? b64(st.dhr) : null,
    ns: st.ns,
    nr: st.nr,
    pn: st.pn,
    skipped: [...st.skipped].map(([k, v]: [string, Uint8Array]) => [k, b64(v)]),
  });
}

export function importSession(json: string): Session {
  const o = JSON.parse(json);
  const state: any = {
    rk: unb64(o.rk),
    cks: o.cks ? unb64(o.cks) : undefined,
    ckr: o.ckr ? unb64(o.ckr) : undefined,
    dhs: keyPairFromJson(o.dhs),
    dhr: o.dhr ? unb64(o.dhr) : undefined,
    ns: o.ns,
    nr: o.nr,
    pn: o.pn,
    skipped: new Map((o.skipped || []).map(([k, v]: [string, string]) => [k, unb64(v)])),
  };
  return { state, associatedData: unb64(o.ad), sigPub: unb64(o.sigPub) };
}

/** Kopie om een bericht tegen meerdere contacten te proberen zonder staat te breken. */
export function cloneSession(session: Session): Session {
  return importSession(exportSession(session));
}

/** De blob is na encryptie al exact BUCKET bytes; deze twee blijven voor compatibiliteit. */
export function toWire(ciphertext: Uint8Array): Uint8Array {
  if (ciphertext.length !== BUCKET) throw new Error(`blob moet ${BUCKET} bytes zijn`);
  return ciphertext;
}
export function fromWire(blob: Uint8Array): Uint8Array {
  if (blob.length !== BUCKET) throw new Error(`blob moet ${BUCKET} bytes zijn`);
  return blob;
}
