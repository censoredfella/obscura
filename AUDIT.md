# Obscura — audit en status

Eerste audit: 28 november 2026. Deze versie: dezelfde dag, na de herverbouwing.
Scope: de hele repo (`censoredfella/obscura`) en de live versie op
https://obscura-mzc4.onrender.com/ (die waren byte-identiek aan `main`).

Legenda: **opgelost** · **deels** · **open**

---

## 1. Wat er nu anders is

| # | Bevinding (ernst) | Status | Bewijs |
| --- | --- | --- | --- |
| A1 | Signed prekey werd nooit geverifieerd → relay kon MITM'en (**K**) | **opgelost** | `verifyPrekeyBundle` in `src/crypto/protocol.ts`, aangeroepen in `createInitiatorSession`; tests "gemanipuleerde sleutelbundel" en "verkeerde signeersleutel" |
| A2 | Verificatie was onmogelijk: alleen de X25519-pubkey werd gepubliceerd (**K**) | **opgelost** | aparte Ed25519-sleutel (`sigPub`), domein-gescheiden afgeleid, meegestuurd in code/QR en in de bundel |
| A3 | X3DH-`associatedData` werd weggegooid (H) | **opgelost** | `aad()` = associatedData ‖ header, als AEAD-data; test "associated data bindt de sessie" |
| A4 | De blob bevatte een lengteprefix → lengte was zichtbaar (H) | **opgelost** | plaintext wordt binair opgevuld vóór encryptie; ciphertext is altijd 1024 bytes; test "berichtlengte is verborgen" |
| A5 | "HKDF-SHA256" was in werkelijkheid `crypto_auth` (M) | **opgelost** | `crypto_auth_hmacsha256` (libsodium-sumo) |
| A6 | One-time prekey wordt nooit verbruikt/geroteerd (M) | **deels** | de code/QR is het enige kanaal waarlangs een sleutel gedeeld wordt; roteren zonder die uitwisseling te breken vraagt een bundel-ophaalroute. Zie §3.3 voor waarom de winst hier klein is zolang de identiteitssleutel in dezelfde kluis staat |
| A7 | `skipped`-sleutelmap onbegrensd (L) | **opgelost** | `MAX_SKIPPED_TOTAL = 2000`, oudste sleutels vallen weg; test "de skipped-key-map blijft begrensd" |
| B1 | PIN was decoratie: elke 4–6 cijfers opende de app (**K**) | **opgelost** | geheim → **Argon2id** (64 MB) → AES-256-GCM-kluis; wachtwoordzin mogelijk; 10 foute pogingen ⇒ wissen |
| B2 | Wissen liet identiteit en accessKey staan (H) | **opgelost** | `wipeLocal()` wist kluis, caches, service worker, pushabonnement |
| B3 | Maar één contact mogelijk (H) | **opgelost** | contactenlijst met per contact een eigen sessie en chat |
| B4 | `Math.random()` voor code en accessKey (H) | **opgelost** | `crypto.getRandomValues` |
| B5 | accessKey in de querystring (M) | **opgelost** | header `x-access-key`; test "accessKey in de querystring wordt niet geaccepteerd" |
| B6 | `b64e` met spread → crash bij grotere blobs (M) | **opgelost** | chunked base64 |
| B7 | "safety number geverifieerd" was tekst (M) | **opgelost** | nu "sleutel geverifieerd ✓" — en dat is waar, de handtekening is gecontroleerd |
| B8 | Inkomend gesprek werd stil opgenomen (M) | **opgelost** | eigen inkomend-scherm met opnemen/weigeren + ringtone; caller-id ondertekend |
| B9 | Media-tab was een emoji-placeholder (M) | **deels** | placeholder verwijderd; spraakberichten werken, bijlagen niet |
| B10 | `peek=1` → replay na reload (L) | **opgelost** | cursor (`since`) + TTL; berichten worden niet meer eindeloos herhaald |
| B11 | "7 dagen inactief ⇒ alles gewist" bestond niet (L) | **opgelost** | valse instelling verwijderd |
| C1 | Iedereen kon een bestaande code overnemen (**K**) | **opgelost** | `/register` geeft 409 bij een andere accessKey; test |
| C2 | Geen persistentie ⇒ "code niet gevonden" (H) | **opgelost (anders)** | zie §2: geen database, maar contact toevoegen werkt zonder serverlookup |
| C3 | queueId = publieke code (H) | **deels** | queueId is nu random en wordt nooit teruggegeven; de relay moet wel code→queue vertalen |
| C4 | Geen rate limiting, onbegrensde bodies (M) | **opgelost** | 600 req/min per IP, 64 kB JSON, 4 MB blob |
| C5 | `/turn` gaf het TURN-wachtwoord aan iedereen (M) | **deels** | kortlevende HMAC-credentials bij `TURN_SECRET`; zonder eigen TURN een publieke fallback |
| C6 | VAPID **private** key in de repo (M) | **opgelost** | alleen uit de omgeving; oude keys zijn openbaar en moeten vervangen worden |
| C7 | `e.message` lekte, geen headers, geen health (L) | **opgelost** | generieke 500, CSP + nosniff + referrer-policy, `/health` |
| D1 | Dockerfile startte een niet-bestaand pad (H) | **opgelost** | `npx tsx combined.ts` |
| D2 | `src/`, `test/`, `docs/`, `ios/`, `swift/`, `brand/` bestonden in geen enkele commit (H) | **deels** | crypto-bron hersteld uit de leesbare bundel (`src/crypto`), 16 tests toegevoegd; iOS/Swift/docs blijven weg |
| D3 | Dubbele bron van waarheid zonder buildstap (H) | **opgelost** | `npm run embed` genereert `webfiles.ts` (idempotent, byte-identiek) |
| D4 | Geen `.gitignore`, geen tests (L) | **opgelost** | `.gitignore`, `npm test` |

Extra, onderweg gevonden en gerepareerd:

- De QR-bundel overschreef zijn eigen global (`var QRCodeLib = (() => { window.QRCodeLib = … })()`),
  waardoor de QR-code **nooit** werkte. Nu opnieuw gebouwd zonder `globalName`.
- De pair-QR was in de praktijk onscanbaar: de code was 450 tekens (QR-versie 17,
  85×85 modules), getekend op 220 px en met één module stilrand, en de browser
  vergrootte dat op een retina-scherm uit. Nu een compacte `OB2:`-payload (279
  tekens, versie 13, 69×69), getekend op 1024 px met vier modules stilrand,
  groter weergegeven en tikbaar voor een volledig wit scherm. `Scan QR-code`
  leunde op `BarcodeDetector` (niet in Safari) en heeft nu een ingebakken
  jsQR-decoder, zodat scannen ook op de iPhone werkt; `OB1:` blijft leesbaar.
- De prekeys' **privésleutels** werden niet opgeslagen, waardoor een toestel geen
  inkomende X3DH kon afronden (alleen de initiator kon iets sturen).
- De same-origin-check weigerde elke POST achter een proxy die de `Host` herschrijft;
  nu met `x-forwarded-host` en `PUBLIC_ORIGIN`.
- Op productie blokkeerde de eigen CSP (`script-src 'self'`) het compileren van de
  libsodium-wasm, waardoor de app op Render een leeg scherm gaf terwijl de lokale
  preview werkte (die proxy stuurt de CSP niet mee). Nu met `'wasm-unsafe-eval'`:
  dat staat geen JavaScript-eval toe, alleen WebAssembly.

---

## 2. Waarom er géén database is (en waarom dat hier klopt)

De klacht was: contact toevoegen werkt niet, "code niet gevonden op de relay".
Dat kwam doordat álles in RAM stond: na een herstart of slaapstand was niemand meer
bekend. Er zijn twee oplossingen:

1. **Een database** (Postgres/SQLite/Redis): gebruikers en sleutels bewaren.
   Nadeel: er ontstaat precies wat deze app níet wil — een lijst van wie er is,
   hoe lang, en van wie welke sleutel is. Bij een inbeslagname of datalek levert
   dat metadata op.
2. **De code bevat de sleutel** (gekozen): de deelbare code/QR is
   `OB1:<base64url>` met identiteit + prekeys + handtekening erin. Toevoegen werkt
   dan zonder dat de relay iets over die persoon hoeft te weten, ook als de
   server net herstart is. De relay kent alleen wat er onderweg is, met een TTL.

De TTL is niet veranderd: berichten verdwijnen, dat is de bedoeling. Wat blijft is
alleen wat op **jouw** toestel staat — versleuteld met je PIN.

De korte code (12 tekens) bestaat nog als instap: die werkt alleen zolang de ander
geregistreerd is, en geeft anders een duidelijke melding in plaats van een crash.

---

## 2b. Niveau A voor VIP-gebruik (ronde 2)

Naar aanleiding van het doel "sterker dan de standaard-apps op GrapheneOS"
(zie `docs/STRATEGY.md`):

- **Argon2id** in plaats van PBKDF2 voor de kluis, plus de keuze voor een
  **wachtwoordzin** (min. 12 tekens) in plaats van 6 cijfers. Oude v2-kluizen
  worden bij de eerste ontgrendeling automatisch omgezet.
- **Safety numbers** per contact (60 cijfers uit beide identiteiten en beide
  signeersleutels), met "vergeleken"-status die **automatisch vervalt** als de
  sleutel van de ander verandert — inclusief waarschuwing bij het opnieuw
  toevoegen van een contact met een andere sleutel.
- **Bellen relay-only** (`iceTransportPolicy: "relay"`) zodra er een eigen TURN
  is: de ander ziet dan je IP-adres niet. Zonder TURN zegt de app het eerlijk.
- **Panic-code** naast de duress-PIN: wissen zonder decoy.
- **QR als link** (`/#add=…`), zodat pairen op iOS met de Camera-app werkt, plus
  een deelknop via de systeem-share.

## 3. Wat blijft open (eerlijk)

1. **OS-niveau bescherming kan een PWA niet leveren.** Geen USB-debugging blokkeren,
   geen "alleen veilig opladen" afdwingen, geen garantie dat het browserprofiel niet
   uit te lezen is door wie het toestel bezit. Wat wél kan en gedaan is: zonder PIN
   of gezicht is de kluis onleesbaar (AES-256-GCM met een DEK, verpakt met
   Argon2id), en wissen wist echt alles.
   Voor GrapheneOS-achtige garanties is een native app met Keystore/Secure Enclave
   nodig; dat is een ander traject.
2. **Een 6-cijferige PIN is offline brute-forcebaar** als iemand de kluis kopieert
   (10^6 × PBKDF2). Wil je dat dichterzetten: langere PIN of een wachtwoordzin, of
   een native keychain met hardware-binding.
3. **One-time prekey-rotatie** (A6). Technisch eerlijk: een aanvaller die de
   kluis heeft, heeft ook de identiteitssleutel — en daarmee kan hij zich toch al
   voordoen als jou en nieuwe sessies opzetten. Prekey-rotatie helpt vooral tegen
   het lekken van één losse prekey, niet tegen kluisdiefstal. Roteren kan pas
   zonder de QR-uitwisseling te breken als de client de bundel bij de relay
   ophaalt (`/pubkey`) en de handtekening daarvan tegen de uit de QR bekende
   `sigPub` controleert; dat is een protocolwijziging met migratiepad, geen
   instelling.
4. **TURN**: zonder eigen `TURN_SECRET` loopt bellen via een publieke relay. Media
   blijft end-to-end versleuteld, maar de relay ziet wel je IP's. Zet voor productie
   je eigen coturn (`turnserver.conf`).
5. **Bijlagen** zijn er (foto's, bestanden, spraakberichten) en gaan versleuteld
   via `/blob`; de grootte is op vaste klassen opgevuld, dus de relay ziet alleen
   de klasse (64 kB t/m 8 MB), niet het echte formaat.
6. **iOS** is niet op een echt toestel getest (push/achtergrondgedrag verschilt).

## 3b. Ronde 3 — dichter bij het plafond van een PWA

Wat in deze ronde is dichtgezet, zonder de werkende app te breken:

- **Meldingen verraden niets meer.** De lokale melding zei "Nieuwe inhoud van
  <naam>"; nu alleen "Nieuwe inhoud". De push was al inhoudsloos.
- **Bijlagen op vaste grootte.** Foto's, bestanden en memo's worden vóór
  encryptie opgevuld naar 64 kB, 128 kB, … 8 MB; de echte lengte staat
  versleuteld in de envelop (`plen`). Oude bijlagen blijven leesbaar. Hiermee
  ziet de relay niet meer of je een foto van 40 kB of 3 MB stuurde.
- **Duress-PIN en panic-code met Argon2id.** Die verificatiehash moet vóór het
  ontgrendelen leesbaar zijn en stond in PBKDF2 (snel te kraken: 10^6 × ~0 ms).
  Nu 64 MB Argon2id per raadpoging; bestaande PBKDF2-records blijven werken en
  worden bij opnieuw instellen vervangen. Vergelijking is byte-voor-byte.
- **Skipped-key-map begrensd** (A7): max. 2000 sleutels, oudste vallen weg.
- **Response-headers**: HSTS (2 jaar, includeSubDomains), `X-Frame-Options: DENY`,
  `Cross-Origin-Resource-Policy: same-origin`, en een `Permissions-Policy` die
  alles behalve camera en microfoon dichtzet.
- **Documentatie gecorrigeerd**: de claim "de relay ziet nooit de afzender" was
  onjuist — de relay kent de access key en de `to`-code. Er staat nu wat hij wél
  ziet (wie-met-wie, tijden, aantallen) en wat niet (inhoud).

## 3c. Native iOS-client (nieuw)

Naast de PWA staat er nu een native client in `ios/`: een Swift-package met het
protocol en een SwiftUI-app. Waarom dit dichter bij het plafond komt:

- **Geen te raden geheim meer.** De kluissleutel is 32 willekeurige bytes in de
  Keychain, achter Face ID/toestelcode (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`),
  en ongeldig zodra iemand nieuwe biometrie inschrijft. Er is geen PIN, dus ook
  geen offline brute-force van 10^6 mogelijkheden.
- **De client is een binary**, geen JavaScript van de relay-origin. Daarmee valt
  het grootste open gat van de PWA (A: client-JS) weg — mits je de app zelf bouwt
  en ondertekent, niet via een omweg installeert.
- **Kluisbestand met `completeFileProtection`** en AES-256-GCM; sessies en
  berichten leven alleen in het geheugen.
- **Geen browser-engine** in de aanvalsketen, en camera/microfoon zijn
  app-rechten in plaats van browserrechten.

Wat er getest is: de kern is op Linux gebouwd en 14 tests zijn groen (handshake,
ratchet, vaste blobgrootte, gemanipuleerde bundel, AAD-binding, tamper, sessie-
export, begrensde skipped-map, contactcode). Daarnaast bewijst `npm run interop`
dat de Swift-kern een bericht van de bestaande web-client ontsleutelt en andersom.

Wat **niet** getest is: de app-laag (SwiftUI, Keychain, camera) is hier alleen
syntactisch geparseerd — er is geen iOS-SDK in deze omgeving. Bouwen en op een
echt toestel proberen moet met Xcode op een Mac. Ook ontbreken nog APNs-push
(web push werkt niet op iOS native), bellen en spraakberichten; zie `ios/README.md`.

## 4. Wat is getest

- `npm test`: 23 tests groen — handshake, ratchet over 10 berichten, vaste
  blobgrootte, te lang bericht, gemanipuleerde bundel, verkeerde signeersleutel,
  AAD-binding, AEAD-tamper, registratie/cursor, hijack-409, querystring-401,
  TTL-verval, blobsizedwang, rate limit, `/turn`, onbekende ontvanger.
- In een echte browser (Chromium): PIN instellen, kluis aangemaakt, contact
  toevoegen via korte code, bericht ontvangen én versturen, QR-code gegenereerd,
  herladen + ontgrendelen en daarna verder chatten met de opgeslagen sessie.
- Niet getest: een echt audiogesprek tussen twee toestellen (geen microfoon in de
  testomgeving), iOS/Safari, en pushmeldingen (geen VAPID-keys in de test).
