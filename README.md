# Obscura

Privacy-first end-to-end-encrypted messenger: installable PWA, zero-knowledge relay
and web-push in one Node process (`combined.ts`).

De relay is een **doorgeefluik, geen archief**: berichten wachten er alleen tot ze
bezorgd zijn en verlopen daarna. Er is geen account, geen geschiedenis en geen
koppeling met een e-mailadres of telefoonnummer.

## Snel starten

```bash
npm install
npm start          # http://localhost:8080
```

Node 20+. De app is een PWA: open hem op een telefoon en zet hem op het
beginscherm. Kies een 6-cijferige PIN; die PIN ontgrendelt de versleutelde kluis
op het toestel (zonder PIN is er geen herstel).

## Scripts

| Script | Wat het doet |
| --- | --- |
| `npm start` | server starten (app + relay + push) |
| `npm run dev` | idem, met herstart bij wijzigingen |
| `npm run build:core` | `src/crypto` → `core.bundle.js` (esbuild) |
| `npm run build:qr` | `src/qr` → `qrcode.bundle.js` |
| `npm run build:card` | `docs/obscura-qr.png` + `docs/obscura-install.pdf` (toegangskaart met QR) |
| `npm run embed` | `webfiles.ts` opnieuw genereren uit de bestanden in de repo |
| `npm run build` | alle drie hierboven |
| `npm test` | 23 tests (crypto, ratchet, relay, TTL, rate limit) |
| `npm run test:ios` | 14 tests van de native iOS-kern (Swift) |
| `npm run test:android` | 15 tests van de Kotlin-kern + interop met de web-client |
| `npm run check:android-app` | de complete Android-app compileren (kern + Compose/CameraX) zonder SDK |
| `npm run interop` | bewijst dat de iOS-kern en de web-client elkaar begrijpen |

**Belangrijk:** de server serveert de app uit `webfiles.ts`. Na een wijziging aan
`app.js`, `call.js` of `index.html` dus `npm run embed` (of `npm run build`) en
opnieuw starten.

## Native iPhone-app

`ios/` bevat een native client (SwiftUI) met dezelfde relay en hetzelfde protocol:
X3DH + Double Ratchet, 1024-byte blobs, dezelfde `OB2:`-contactcode en dezelfde
safety numbers. Het verschil met de PWA zit in de opslag van de sleutel: geen
cijfercode meer, maar een willekeurige kluissleutel in de Keychain achter Face ID
(`ThisDeviceOnly`, ongeldig bij nieuwe biometrie), en het kluisbestand met
`completeFileProtection`. De client is een ondertekende binary in plaats van
JavaScript van de relay.

De cryptokern is hier te testen zonder Mac: `npm run test:ios` (14 tests) en
`npm run interop` (echte berichten van de web-client naar de Swift-kern en terug).
Bouwen op een toestel vraagt macOS + Xcode; zie `ios/README.md` voor de stappen en
voor wat er nog niet is (APNs-push, bellen, spraakberichten).

## Native Android-app (GrapheneOS)

`android/` is de Kotlin-client voor Android — en daarmee de enige route die op
GrapheneOS past, want GrapheneOS *is* Android. Dezelfde relay, hetzelfde protocol
(X3DH + Double Ratchet, 1024-byte blobs, `OB2:`-codes, dezelfde safety numbers).

Wat de app anders doet dan de PWA: de kluissleutel is een random DEK die verpakt
zit in een AES-256-GCM-sleutel in de Android Keystore, alleen te gebruiken na je
vingerafdruk of gezicht, met StrongBox als het toestel dat heeft. Geen PIN, geen
wachtwoordzin, niets om af te dwingen. `allowBackup=false`, geen schermafdruk in
de recente-apps-lijst, en bij naar de achtergrond gaan verdwijnen sleutel en
sessies uit het geheugen.

Bewust géén Play Services: biometrie via de platform-API, QR scannen met CameraX
+ ZXing. Op GrapheneOS werkt dat zonder Google-diensten, en er is geen Play
Integrity of SafetyNet die je aan een Google-account koppelt.

De kern is hier te testen zonder Android SDK: `npm run test:android` (15 tests +
interop: web → Kotlin → web, inclusief een controle dat de safety number identiek
is aan die van de web-client). `npm run check:android-app` compileert bovendien
de complete app-laag tegen de echte Android- en Compose-bibliotheken. Een APK
bouwen vraagt Android Studio of de SDK; zie `android/README.md` voor dat proces,
en voor wat er nog niet is (push zonder Google, bellen, spraakopname).

## Omgevingsvariabelen

| Variabele | Nodig voor |
| --- | --- |
| `PORT` | poort (standaard 8080) |
| `PUBLIC_ORIGIN` | publieke origin van de app, voor de same-origin-check achter een proxy |
| `VAPID_PUBLIC`, `VAPID_PRIVATE`, `VAPID_SUBJECT` | web push (`npx web-push generate-vapid-keys`) |
| `TURN_URLS` | kommagescheiden ICE-urls, bijv. `turn:1.2.3.4:3478,turns:turn.example.com:5349` |
| `TURN_SECRET` | coturn `static-auth-secret`; de relay deelt dan kortlevende inloggegevens uit |
| `TURN_USER`, `TURN_PASS` | alternatief voor een vaste TURN-login (zonder `TURN_SECRET`) |
| `TURN_TTL_SECONDS` | geldigheid van de TURN-inloggegevens (standaard 3600) |

Zonder `TURN_*` gebruikt de relay een publieke STUN/TURN-fallback, zodat bellen
tussen netwerken in ieder geval werkt. Voor echte privacy zet je je eigen TURN
(`turnserver.conf` staat klaar, met `use-auth-secret`).

> De VAPID-keys die eerder in deze repo stonden, zijn openbaar geworden. Genereer
> nieuwe en zet ze als omgevingsvariabele; de oude zijn onbruikbaar gemaakt.

## Hoe het werkt

- **Identiteit**: X25519-sleutelpaar op het toestel. Deelbare code is
  `OB2:<base64url>`: een compacte binaire bundel met de code, de publieke
  identiteit, de signed prekey, de one-time prekey en de handtekening (279 in
  plaats van 450 tekens, zodat de QR grof genoeg blijft om te scannen). Oude
  `OB1:`-codes worden nog gelezen. Een korte code werkt ook, maar alleen als die
  persoon op dat moment geregistreerd is.
- **Handshake**: X3DH, daarna Double Ratchet. De handtekening op de prekey wordt
  **geverifieerd** voordat er een sessie ontstaat, dus de relay kan zich er niet
  tussen zetten.
- **Berichten**: ChaCha20-Poly1305 met de header en de X3DH-`associatedData` als
  AEAD-data; de plaintext wordt binair opgevuld, zodat elke blob precies 1024
  bytes is en de lengte niets verraadt. Wat de relay **wel** ziet: wie inlogt
  (access key → code) en naar welke code er verstuurd wordt. Dus de gespreks-
  graaf, tijden en aantallen — nooit de inhoud, nooit de afzender binnen het
  bericht zelf.
- **Op het toestel**: één AES-256-GCM-blob (`obscura.vault.v3`) met een sleutel uit **Argon2id** (64 MB, 3 iteraties) over je PIN of wachtwoordzin. Contacten, identiteit en ratchet-sessies staan daarin. Berichten zelf staan alleen in het geheugen en verdwijnen na de ingestelde tijd.
- **Verifiëren**: per contact een safety number van 60 cijfers, opgebouwd uit beide identiteiten en beide signeersleutels. Je vergelijkt hem via een ander kanaal en markeert het contact daarna als geverifieerd. Verandert de sleutel van de ander, dan vervalt de verificatie automatisch.
- **Bellen**: WebRTC (DTLS-SRTP) met signalering via de relay. De beller is ondertekend, dus een inkomend gesprek kan niet vervalst worden. Met een eigen TURN gaan gesprekken **relay-only**, zodat de ander je IP-adres niet ziet.
- **Wissen**: "Wis alle data nu", de duress-PIN (wist alles en toont een decoy) en
de panic-code (wist direct, zonder decoy) verwijderen de kluis, de caches, de
service worker en het pushabonnement van dit toestel.
- **Pairen op iPhone**: de QR is een link (`/#add=…`) van 1024 px met vier
  modules stilrand. Tik erop voor een groot wit scherm en scan hem met de
  Camera-app van het andere toestel. De knop "Scan QR-code" werkt op Safari
  dankzij de ingebakken jsQR-decoder (Safari heeft zelf geen `BarcodeDetector`).
- **Installatiekaart**: `docs/obscura-install.pdf` is een A4-kaart met de QR naar
  de live app en de drie stappen per toestel; `docs/obscura-qr.png` is dezelfde
  QR als afbeelding. Opnieuw maken met `APP_URL=https://… npm run build:card`.

## Wat er (nog) niet is

- **Bijlagen/media**: foto's, bestanden en spraakberichten gaan versleuteld via
  `/blob` en zijn op grootteklassen opgevuld (64 kB t/m 8 MB), zodat de relay de
  bestandsgrootte niet ziet.
- **One-time prekey-rotatie**: de bundel wordt één keer gemaakt en hergebruikt.
  Roteren zonder de QR-uitwisseling te breken vraagt een bundel-ophaalroute
  (`/pubkey`) met een ondertekende, roterende prekey; dat staat op de lijst in
  `AUDIT.md` (A6).
- **Native app**: een PWA kan geen USB-debugging blokkeren, geen "alleen veilig
  opladen" afdwingen en geen gegevens buiten de browserprofiel-map ontoegankelijk
  maken. Dat is OS-werk (GrapheneOS-achtig), geen webapp-werk. Zie `AUDIT.md`.
- **iOS**: getest in Chromium, niet op een echte iPhone. Zet de app op het
  beginscherm; Safari kan opslag van niet-geïnstalleerde sites na verloop van
tijd opruimen, en dan is de identiteit weg (er is geen herstel).

## Deploy

- **Render**: `render.yaml` (`npm install` + `npm start`), env vars in het dashboard.
- **Docker**: `docker build -t obscura . && docker run -p 8080:8080 --env-file .env obscura`.
- **Fly.io**: `fly.toml` + de Dockerfile.

## Status

De crypto-broncode staat weer in `src/crypto` (de bundel was de enige bron), er
zijn 23 tests en de beveiligingsbevindingen uit `AUDIT.md` zijn voor het grootste
deel opgelost. Zie `AUDIT.md` voor wat precies wel en niet is gedaan.

## License

See `LICENSE`.
