import test from "node:test";
import assert from "node:assert/strict";
import * as C from "../src/crypto/protocol.js";

await C.initSodium();

function handshake() {
  const alice = C.generateKeyPair();
  const bob = C.generateKeyPair();
  const bobBundle = C.buildPrekeyBundle(bob);
  const bobSig = C.signingPublicKey(bob);
  const init = C.createInitiatorSession(alice, bobBundle, bobSig);
  const resp = C.createResponderSession(bobBundle, alice.publicKey, init.session.state.dhs.publicKey);
  return { alice, bob, bobBundle, bobSig, a: init.session, b: resp.session };
}

const text = (u8: Uint8Array) => new TextDecoder().decode(u8);

test("handshake + één bericht beide kanten op", () => {
  const { a, b } = handshake();
  const m1 = C.encrypt(a, "hoi bob");
  assert.equal(text(C.decrypt(b, m1.header, m1.ciphertext)), "hoi bob");
  const m2 = C.encrypt(b, "hoi alice");
  assert.equal(text(C.decrypt(a, m2.header, m2.ciphertext)), "hoi alice");
});

test("ratchet blijft kloppen over veel berichten (beide richtingen)", () => {
  const { a, b } = handshake();
  for (let i = 0; i < 5; i++) {
    const m = C.encrypt(a, `a${i}`);
    assert.equal(text(C.decrypt(b, m.header, m.ciphertext)), `a${i}`);
    const r = C.encrypt(b, `b${i}`);
    assert.equal(text(C.decrypt(a, r.header, r.ciphertext)), `b${i}`);
  }
});

test("berichtlengte is verborgen: elke blob is precies BUCKET bytes", () => {
  const { a } = handshake();
  for (const msg of ["", "kort", "x".repeat(900)]) {
    const m = C.encrypt(a, msg);
    assert.equal(m.ciphertext.length, C.BUCKET);
  }
});

test("de skipped-key-map blijft begrensd (geen geheugengroei)", () => {
  const { alice, bob, bobBundle, a, b } = handshake();
  void alice;
  void bob;
  void bobBundle;
  let last = null;
  for (let i = 0; i < 1000; i++) last = C.encrypt(a, `x${i}`);
  assert.ok(last);
  // Ontvanger slaat 999 sleutels over.
  assert.equal(text(C.decrypt(b, last.header, last.ciphertext)), "x999");
  assert.equal(b.state.skipped.size, 999);
  // b stuurt terug, a ratchet door en versleutelt een nieuwe keten van 1000.
  const r = C.encrypt(b, "terug");
  assert.equal(text(C.decrypt(a, r.header, r.ciphertext)), "terug");
  let next = null;
  for (let i = 0; i < 1000; i++) next = C.encrypt(a, `y${i}`);
  assert.ok(next);
  assert.equal(text(C.decrypt(b, next.header, next.ciphertext)), "y999");
  // Zonder bovengrens zou dit ~3000 zijn; nu stopt hij bij de limiet van 2000.
  assert.ok(b.state.skipped.size <= 2000, `map groeide door: ${b.state.skipped.size}`);
  assert.ok(b.state.skipped.size > 1500, `map is te ver leeggelopen: ${b.state.skipped.size}`);
});

test("te lang bericht wordt geweigerd", () => {
  const { a } = handshake();
  assert.throws(() => C.encrypt(a, "x".repeat(2000)), /te lang/);
});

test("gemanipuleerde sleutelbundel wordt geweigerd", () => {
  const identity = C.generateKeyPair();
  const bob = C.generateKeyPair();
  const bundle = C.buildPrekeyBundle(bob);
  bundle.signedPrekey.publicKey[0] ^= 0xff;
  assert.throws(() => C.createInitiatorSession(identity, bundle, C.signingPublicKey(bob)), /niet geldig ondertekend/);
});

test("verkeerde signeersleutel wordt geweigerd", () => {
  const identity = C.generateKeyPair();
  const bob = C.generateKeyPair();
  const bundle = C.buildPrekeyBundle(bob);
  const ander = C.signingPublicKey(C.generateKeyPair());
  assert.equal(C.verifyPrekeyBundle(bundle, ander), false);
  assert.throws(() => C.createInitiatorSession(identity, bundle, ander), /niet geldig ondertekend/);
});

test("associated data bindt de sessie aan beide identiteiten", () => {
  const { a, b } = handshake();
  const m = C.encrypt(a, "geheim");
  const vervalst = { ...b, associatedData: new Uint8Array(64) };
  assert.throws(() => C.decrypt(vervalst, m.header, m.ciphertext));
});

test("een gewijzigde blob faalt op de AEAD-tag", () => {
  const { a, b } = handshake();
  const m = C.encrypt(a, "geheim");
  const kapot = Uint8Array.from(m.ciphertext);
  kapot[100] ^= 0x01;
  assert.throws(() => C.decrypt(b, m.header, kapot));
});
