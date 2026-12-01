// Interop-check tussen de web-client en de Kotlin-kern (Android).
//
// Zelfde opzet als scripts/interop.ts voor iOS: de web-implementatie
// (src/crypto/protocol.ts) versleutelt een bericht; de Kotlin-tool
// (android/tools) doet de responder-kant, ontsleutelt en antwoordt; de web-kant
// leest dat antwoord weer. Slaagt dit, dan spreken een Android-telefoon en de
// PWA hetzelfde protocol.
//
// gebruik: OBSCURA_ANDROID_CP=<jars> npm run interop:android
// (scripts/android-check.sh zet die variabele en compileert eerst.)
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createInitiatorSession,
  createResponderSession,
  encrypt,
  decrypt,
  generateKeyPair,
  signMessage,
  signingPublicKey,
  initSodium,
} from "../src/crypto/protocol.js";

const classPath = process.env.OBSCURA_ANDROID_CP;
if (!classPath) {
  throw new Error(
    "OBSCURA_ANDROID_CP ontbreekt: draai `npm run test:android` (die compileert de Kotlin-kern en zet het pad).",
  );
}

await initSodium();

const b64 = (u8: Uint8Array): string => Buffer.from(u8).toString("base64");
const cat = (a: Uint8Array, b: Uint8Array): Uint8Array => {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
};

const alice = generateKeyPair();
const bob = generateKeyPair();
const spk = generateKeyPair();
const opk = generateKeyPair();
const signature = signMessage(bob, cat(spk.publicKey, opk.publicKey));
const bundle = { identityKey: bob, signedPrekey: spk, oneTimePrekey: opk, signature };

const { session: aliceSession } = createInitiatorSession(alice, bundle, signingPublicKey(bob));
const message = encrypt(aliceSession, "hallo vanaf de web-client");
const { session: bobSession } = createResponderSession(bundle, alice.publicKey, message.header.dh);

const dir = mkdtempSync(join(tmpdir(), "obscura-android-interop-"));
const fixturePath = join(dir, "fixture.json");
const replyPath = join(dir, "reply.json");
writeFileSync(
  fixturePath,
  JSON.stringify({
    bobIdentityPub: b64(bob.publicKey),
    bobIdentityPriv: b64(bob.privateKey),
    bobSpkPub: b64(spk.publicKey),
    bobSpkPriv: b64(spk.privateKey),
    bobOpkPub: b64(opk.publicKey),
    bobOpkPriv: b64(opk.privateKey),
    aliceIdentityPub: b64(alice.publicKey),
    aliceSigPub: b64(signingPublicKey(alice)),
    bobSigPub: b64(signingPublicKey(bob)),
    header: `${b64(message.header.dh)}:${message.header.pn}:${message.header.n}`,
    ciphertext: b64(message.ciphertext),
  }),
);

execFileSync(
  process.env.JAVA_BIN ?? "java",
  ["-cp", classPath, "obscura.tools.InteropKt", fixturePath, replyPath],
  { stdio: "inherit", cwd: process.cwd() },
);

const reply = JSON.parse(readFileSync(replyPath, "utf8")) as {
  plaintext: string;
  header: string;
  ciphertext: string;
  selfCheck: boolean;
  safety: string;
};
if (reply.plaintext !== "hallo vanaf de web-client") {
  throw new Error("Android las het web-bericht verkeerd: " + JSON.stringify(reply.plaintext));
}
if (!reply.selfCheck) throw new Error("Android kon zijn eigen contactcode niet lezen");

// De safety number moet identiek zijn aan wat app.js (safetyNumber) laat zien:
// hex-cijfers van de SHA-256, elk cijfer % 10, 60 cijfers, groepjes van 5.
const ids = [b64(alice.publicKey), b64(bob.publicKey)].sort().join("|");
const sigs = [b64(signingPublicKey(alice)), b64(signingPublicKey(bob))].sort().join("|");
const expectedSafety = createHash("sha256")
  .update("obscura-safety-v1|" + ids + "|" + sigs)
  .digest("hex")
  .split("")
  .map((ch) => String(parseInt(ch, 16) % 10))
  .join("")
  .slice(0, 60)
  .replace(/(.{5})/g, "$1 ")
  .trim();
if (reply.safety !== expectedSafety) {
  throw new Error(`safety number wijkt af: Android ${reply.safety} vs web ${expectedSafety}`);
}
const [dh, pn, n] = reply.header.split(":");
// Het antwoord hoort bij de sessie van de *initiator* (die stuurde het eerste
// bericht); Bobs eigen sessie is al vertrokken naar de volgende keten.
const plaintext = new TextDecoder().decode(
  decrypt(
    aliceSession,
    { dh: new Uint8Array(Buffer.from(dh, "base64")), pn: +pn, n: +n },
    new Uint8Array(Buffer.from(reply.ciphertext, "base64")),
  ),
);
void bobSession;
if (plaintext !== "terug van Android") throw new Error("web las het Android-antwoord verkeerd: " + plaintext);

console.log("interop ok: web → Android → web, beide richtingen ontsleuteld");
