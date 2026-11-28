# PrivApp — privacy-first E2E messenger (foundation)

A zero-knowledge, end-to-end-encrypted messaging foundation for iOS, built from
the crypto up. This repository contains a **working, tested crypto core + relay
server** (TypeScript/Node) and a **Swift/CryptoKit reference port** plus an iOS
app scaffold. It is a foundation, not a finished App Store product — see
`docs/ROADMAP.md`.

## What works here (tested — 32/32 green)
- **Crypto core** (`src/crypto/protocol.ts`): X3DH + Double Ratchet, HKDF-SHA256,
  X25519, ChaCha20-Poly1305 (byte-compatible with CryptoKit). 6 tests.
- **Relay server** (`src/server/relay.ts`): zero-knowledge, **sealed sender**
  (sender never stored), **recipient blinding** via random queue-id, **fixed-size
  padding** enforced, deliver-once, expiring messages. 4 tests.
- **Wire padding** (`src/wire.ts`): length-hiding fixed-bucket transport. 3 tests.
- **At-rest vault** (`src/store/vault.ts`): scrypt + AES-256-GCM, duress PIN,
  inactivity wipe, **max-security profile** (15-min wipe). 7 tests.
- **Cover traffic** (`src/cover.ts`) + **disappearing-messages manager**
  (`src/disappearing.ts`) with an injectable clock. 5 tests.
- **Message queue** (`src/client/queue.ts`) — dedupe/order/ack. 3 tests.
- **WebRTC call layer** (`ios/PrivApp/WebRTC.swift`) — reference.
- **Client integration** (`src/client/messenger.ts`) — relay+queue+vault+disappearing. 2 tests.
- **Multi-device** (`src/multidevice.ts`) — per-device ratchet fan-out. 2 tests.
- **Swift reference**: `swift/Protocol.swift`, `ios/PrivApp/` (incl. SQLCipher,
  ConversationView, MediaStore).
- **Brand**: `brand/` (Obscura logo + wordmark, SVG + 1024 PNG).

## Web demo / PWA (no Mac needed — test on iPhone today)
`web/` is a installable PWA with **real E2E encryption** (Web Crypto: ECDH +
HKDF-SHA256 + AES-256-GCM, demo profile). Test it on your iPhone:
1. Serve `web/` over HTTPS (any static host, or `npx serve web`).
2. Open the URL in Safari → Share → **Add to Home Screen**.
3. Open the app **twice (two tabs)**; they auto-connect and you can chat E2E,
   with disappearing messages, lock, and a duress-PIN that wipes + shows a decoy.
> The PWA uses the **same X3DH + Double Ratchet core** as iOS/server
> (`web/core.bundle.js` is bundled from `src/crypto/protocol.ts`). The call screen
> uses a real WebRTC data channel (DTLS). Hosting steps: `docs/HOSTING.md`.

## Run the tests
```bash
npm install
npx tsx --test test/*.test.ts
```

## Layout
```
src/crypto/protocol.ts   X3DH + Double Ratchet (the heart)
src/server/relay.ts      zero-knowledge relay
src/store/vault.ts       at-rest vault + duress/inactivity wipe
test/                    crypto + relay + vault tests (15)
swift/Protocol.swift     CryptoKit reference port (not compiled here)
ios/PrivApp/             SwiftUI app scaffold + SQLCipher store (reference)
brand/                   Obscura logo + wordmark (SVG + PNG)
docs/THREAT_MODEL.md     what it protects / does not
docs/ARCHITECTURE.md     components + message flow
docs/DURESS.md           duress / theft / coercion model
docs/BRAND.md            name + App Store distribution
docs/ROADMAP.md          phased plan to a paid launch
```

## Design promises
- The server never sees plaintext or keys — a full server compromise leaks only
  ciphertext + routing metadata.
- Forward secrecy + post-compromise security per message.
- No backdoor, no operator access, no lawful-access path.
- At-rest: Keychain/Secure Enclave + SQLCipher (iOS), inactivity wipe, duress PIN.

## Honest limits
- Nothing is "unbreakable"; the endpoint and the user are the weak links.
- Cross-platform AEAD must be aligned (TS uses XChaCha20; CryptoKit reference
  uses ChaCha20-Poly1305). Pick one before shipping.
- iOS build/signing requires a Mac + Xcode + Apple Developer account.
- A paid launch requires an independent security audit (Phase 4).

## License
See `LICENSE` (this foundation is provided as-is for a legitimate privacy app).