# Obscura voor VIP's — wat "sterker dan GrapheneOS" echt betekent

Doel: een communicatieapp die voor zeer kwetsbare gebruikers (VIP's, journalisten,
mensen met een staatsactor als tegenstander) sterker is dan wat ze nu hebben.

Dit document is bewust eerlijk. Een verkeerde belofte is hier gevaarlijker dan een
ontbrekende functie: iemand die denkt dat hij beschermd is, neemt risico's die hij
anders niet zou nemen.

---

## 1. De harde grens: een app kan een OS niet overtreffen

GrapheneOS is een **besturingssysteem** met hardware eronder: verified boot, een
secure element (Titan M), memory tagging waar de hardware dat ondersteunt (Pixel 8
en later), een harde sandbox, per-app netwerk- en sensortoegang, en geen
Play-services in de systeemlaag. Die garanties zitten *onder* elke app.

Wat daaruit volgt:

- Een app **erft** die ondergrens. Op een standaard Android of iOS is de app nooit
  sterker dan het toestel; op GrapheneOS is de ondergrens hoog.
- "Sterker dan GrapheneOS" kan alleen **per laag** waar zijn: de *communicatie*
  (versleuteling, metadata), de *sleutelopslag* (hardware) en de *operatie*
  (provisioning, noodprocedure). Nooit als geheel product.
- Een PWA kan drie dingen principieel niet: screenshots/app-switcher blokkeren
  (`FLAG_SECURE`), sleutels in hardware houden (Keystore/StrongBox), en
  apparaatattestatie leveren. Die drie zijn voor een VIP-dreigingsmodel geen
  detail.

**Advies dat hieruit volgt:** GrapheneOS op een Pixel is de *basis*, Obscura is de
*laag erboven*. Wie "sterker dan GrapheneOS" als verkoopclaim gebruikt, verkoopt
iets wat niet bestaat; wie zegt "de sterkste communicatielaag *op* GrapheneOS"
heeft een verdedigbare claim — mits geaudit.

---

## 2. Waar de app nu staat

| Eis voor een VIP-opstelling | Status |
| --- | --- |
| E2E-versleuteling (X3DH + Double Ratchet) | **ja**, met tests |
| Handtekening op prekey gecontroleerd (geen MITM door de relay) | **ja** |
| Geen account, geen telefoonnummer, geen e-mail | **ja** |
| Relay bewaart geen historie; berichten verlopen | **ja** (TTL) |
| Verdwijnende berichten | **ja** |
| Duress-PIN die alles wist en een decoy toont | **ja** (lokaal) |
| Panic-wipe op afstand / na X pogingen | **deels** (10 pogingen) |
| Sleutels in hardware (StrongBox/Keystore) | **nee** — WebCrypto is software |
| Screenshots / app-switcher / schermopname blokkeren | **nee** — kan niet in een PWA |
| Afzender verborgen voor de relay (sealed sender) | **ja** |
| Ontvanger/timing verborgen voor de relay | **nee** — routing vereist de ontvanger |
| Bellen zonder IP-lek naar de ander | **nee** — WebRTC lekt host-kandidaten |
| Push zonder Google/Apple als metadata-partij | **nee** — push loopt via FCM/APNs |
| Onderlinge sleutelverificatie (safety number vergelijken) | **nee** |
| Post-quantum hybride handshake (harvest-now-decrypt-later) | **nee**, maar de bouwstenen zitten in onze libsodium-build: ML-KEM-768 en X-Wing zijn beschikbaar (gecontroleerd) |
| Multi-device | **nee** |
| Reproduceerbare build | **deels** (esbuild is deterministisch; geen gepinde toolchain) |
| Onafhankelijke audit | **nee** |

De drie zwaarste gaten voor een VIP zijn dus **niet** de inhoud (die is goed
versleuteld) maar: **sleutelopslag zonder hardware**, **metadata** (wie praat met
wie, wanneer, vanaf welk IP) en **verificatie van de persoon** achter een sleutel.

---

## 3. Drie niveaus, in volgorde van opbrengst per euro

### Niveau A — de PWA hardenen (dagen tot weken, geen nieuwe infra)
Doel: alles wat *zonder* native app kan, maximaal dichtzetten.

**Status:** A1 (Argon2id + wachtwoordzin), A2 (safety numbers), A3 (relay-only bellen, mits eigen TURN), A4 (push staat standaard uit en is als minder veilig gelabeld) en A6 (panic-code) zijn gebouwd en in de browser getest. A5 (geen externe fetch) was al zo. Een echt gesprek met relay-only is nog niet getest — daar is een eigen TURN en een tweede toestel voor nodig.

1. **Argon2id i.p.v. PBKDF2** voor de kluis (memory-hard; in onze build gemeten:
   64 MB / 3 iteraties ≈ 230 ms). Plus een langere passphrase in plaats van 6 cijfers.
2. **Safety numbers**: per contact een vingerafdruk tonen die je via een tweede
   kanaal vergelijkt, en "geverifieerd" pas daarna tonen. Nu controleren we de
   handtekening van de sleutel, niet de persoon.
3. **Bellen relay-only**: `iceTransportPolicy: "relay"` + geen host-kandidaten, zodat
   de ander je IP niet ziet. Vereist een eigen TURN (nu valt hij terug op een publieke).
4. **Push uitzetten** voor VIP-profiel: geen FCM/APNs, in plaats daarvan pollen
   terwijl de app open is.
5. **Geen enkele externe fetch** (fonts, analytics, CDN) — nu al zo, en zo houden.
6. **Panic-code** die de kluis verwoest zonder decoy, naast de duress-code.

Eerlijk: dit maakt de app *goed*, maar nog steeds niet bestand tegen een
tegenstander die het toestel heeft.

### Niveau B — native Android op GrapheneOS (maanden)
Dit is de stap die de VIP-eisen echt haalt.

- Kotlin-app, geen Play-services, geen analytics, geen push.
- **Sleutels in StrongBox/Keystore** (hardware, niet exporteerbaar) + SQLCipher
  voor de lokale database.
- **`FLAG_SECURE`**: geen screenshots, geen preview in de app-switcher.
- **Attestatie**: de client kan bewijzen dat hij op een ongewijzigd toestel draait
  (relevant als je met een team werkt).
- **Relay-only WebRTC** met eigen TURN; geen STUN naar derden.
- **Panic/duress** op OS-niveau: wipe van de app-data en het verwijderen van de
  hardware-sleutels, gekoppeld aan een aparte pincode.
- **Reproduceerbare APK** + gepinde dependencies, zodat een derde kan controleren
  dat de binary bij de bron hoort.

### Niveau C — metadata en transport (maanden, onderzoekswerk)
Het moeilijkste en het minst zichtbare deel.

- **Batching en vertraging**: berichten in vaste tijdvakken afleveren, zodat
  timing-analyse veel minder oplevert.
- **Cover traffic** (de oude repo had hier al een begin van).
- **Tor of een mixnet** als transport in plaats van rechtstreeks HTTPS; dan ziet de
  relay niet eens je IP.
- **Post-quantum hybride**: X-Wing (X25519 + ML-KEM-768) als prekey, zodat
  opgenomen verkeer later niet met een quantumcomputer terug te lezen is. Onze
  libsodium-build kan dit al; het is een protocol-uitbreiding met tests.

---

## 4. Wat geen enkele code oplost (en wat VIP's juist nodig hebben)

Dit hoort bij het product, niet bij de repo:

1. **Dreigingsmodel per persoon.** Een activist in een land met netwerk-surveillance
   heeft een ander model dan een zakenman met een stalker. Metadata-verdediging is
   duur en vertraagt de app; niet iedereen heeft die nodig.
2. **Provisioning-ceremonie.** Schone Pixel, GrapheneOS geflasht, geen SIM, geen
   Google-account, geen cloudback-up, schermvergrendeling met lange pincode,
   Obscura geïnstalleerd via een gecontroleerde weg.
3. **Sleutelverificatie in persoon.** De eerste keer samen de safety number
   vergelijken via een ander kanaal. Zonder dat is alle crypto theater.
4. **Noodprocedure.** Wat te doen bij verlies, diefstal, ondervraging of een
   vermoeden van compromittering: wipe, nieuwe identiteit, contacten informeren.
5. **Onafhankelijke audit** vóór het eerste echte gebruik, en een bug bounty.
6. **Operationele hygiëne**: geen namen in contacten, geen groepsapps, geen
   screenshots, geen back-ups.

---

## 5. Aanbevolen pad

1. **Nu**: Niveau A afmaken (Argon2id, safety numbers, relay-only bellen, push uit,
   panic-code). Dit is werk in deze repo en maakt de app direct een stuk sterker.
2. **Daarna**: formeel dreigingsmodel + audit-scope vastleggen (1–2 dagen schrijven,
   daarna een auditpartij zoeken).
3. **Dan**: Niveau B starten (native Android op GrapheneOS). De PWA blijft als
   demo/referentie bestaan; de native app wordt het echte product.
4. **Als laatste**: Niveau C, alleen voor de gebruikers bij wie het dreigingsmodel
   het rechtvaardigt.

## 6. Wat ik als eerste bouw (jouw keuze)

- **A1 — Kluis hardenen**: Argon2id + langere passphrase + panic-code. Klein,
  testbaar, direct winst.
- **A2 — Safety numbers**: verificatie-UI per contact, inclusief het niet-meer
  vertrouwen van een sleutel die verandert.
- **A3 — Bellen relay-only**: geen IP-lek meer, met eigen TURN-configuratie.
- **B — Native Android-skelet**: Gradle-project + StrongBox-sleutelopslag +
  SQLCipher + `FLAG_SECURE`, als startpunt voor het echte product.
