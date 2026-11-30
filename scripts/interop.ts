// Interop-check tussen de web-client en de iOS-kern.
//
// De web-implementatie (src/crypto/protocol.ts) versleutelt een bericht; de
// Swift-tool (ios/Core/Sources/Interop) ontsleutelt het en antwoordt; de web-kant
// ontsleutelt dat antwoord weer. Slaagt dit, dan spreken een iPhone en de PWA
// hetzelfde protocol — zelfde X3DH, zelfde ratchet, zelfde 1024-byte blobs.
//
// gebruik: npm run interop
import { execFileSync } from "node:child_process";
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

const dir = mkdtempSync(join(tmpdir(), "obscura-interop-"));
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
    header: `${b64(message.header.dh)}:${message.header.pn}:${message.header.n}`,
    ciphertext: b64(message.ciphertext),
  }),
);

execFileSync("swift", ["run", "--package-path", "ios/Core", "Interop", fixturePath, replyPath], {
  stdio: "inherit",
  cwd: process.cwd(),
});

const reply = JSON.parse(readFileSync(replyPath, "utf8")) as { plaintext: string; header: string; ciphertext: string };
if (reply.plaintext !== "hallo vanaf de web-client") {
  throw new Error("iOS las het web-bericht verkeerd: " + JSON.stringify(reply.plaintext));
}
const [dh, pn, n] = reply.header.split(":");
// Het antwoord van iOS hoort bij de sessie van de *initiator* (die stuurde het
// eerste bericht); Bobs eigen sessie is al vertrokken naar de volgende keten.
const plaintext = new TextDecoder().decode(
  decrypt(
    aliceSession,
    { dh: new Uint8Array(Buffer.from(dh, "base64")), pn: +pn, n: +n },
    new Uint8Array(Buffer.from(reply.ciphertext, "base64")),
  ),
);
void bobSession;
if (plaintext !== "terug van iOS") throw new Error("web las het iOS-antwoord verkeerd: " + plaintext);

console.log("interop ok: web → iOS → web, beide richtingen ontsleuteld");
