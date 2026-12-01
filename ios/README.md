# Obscura voor iPhone — native client

Dit is de native iOS-client: dezelfde relay en hetzelfde protocol als de PWA,
maar met de sleutel in de Keychain achter Face ID in plaats van een cijfercode in
de browser. De cryptokern is los getest en de interoperabiliteit met de web-client
is bewezen (zie hieronder).

```
ios/
  Core/                      Swift-package met het protocol (geen UIKit)
    Sources/ObscuraCore/     X3DH, Double Ratchet, padding, contactcode, relayclient
    Sources/Interop/         hulptool voor de interop-check
    Tests/                   14 tests
  App/                       de iOS-app (SwiftUI + Security + AVFoundation)
    Obscura/                 bronnen
    project.yml              XcodeGen-projectdefinitie
```

## Wat de app anders doet dan de PWA

| | PWA | deze app |
| --- | --- | --- |
| Kluissleutel | afgeleid uit je PIN (Argon2id) | 32 willekeurige bytes, ingepakt door een Secure Enclave-sleutel |
| Te raden geheim | ja (6 cijfers of wachtwoordzin) | nee |
| Code van de client | JavaScript van de relay | ondertekende binary |
| Opslag op schijf | localStorage | bestand met `completeFileProtection`, AES-GCM |
| Camera/microfoon | browserrechten | iOS-rechten per app |
| Wat de relay kan vervangen | de app zelf | niets: alleen berichten doorgeven |

Deze app heeft **geen PIN, geen duress-code en geen panic-code** nodig: er is
niets om te raden en niets om af te dwingen. Wie het toestel heeft zonder jouw
gezicht komt niet bij de sleutel. De keerzijde is echt: raak je Face ID kwijt
(toestel kapot, gezicht opnieuw ingesteld), dan is de kluis weg. Dat is de prijs
van geen herstel.

## Bouwen

Vereist: macOS met Xcode 15 of nieuwer, en [XcodeGen](https://github.com/yonaskolb/XcodeGen).

```bash
brew install xcodegen
cd ios/App
xcodegen generate
open Obscura.xcodeproj
```

Kies in Xcode je team (Personal Team is genoeg voor eigen toestellen), sluit je
iPhone aan en start. De app heeft geen server-configuratie nodig: de relay staat
in `VaultStore.relayURL`. Zet die op je eigen relay als je self-host.

Eerste keer op het toestel: iOS vraagt om Face ID en om camera-toegang bij het
scannen.

## Testen (zonder Mac)

De kern is platformonafhankelijk en draait op Linux met een Swift-toolchain:

```bash
npm run test:ios     # 14 tests: handshake, ratchet, padding, skipped-cap, contactcode
npm run interop      # web → iOS → web, echte berichten over en weer
```

`npm run interop` bouwt de Swift-hulptool en laat de bestaande web-implementatie
een bericht sturen dat de Swift-kern ontsleutelt, waarna de web-kant het antwoord
weer leest. Slaagt die, dan kunnen een iPhone en de PWA elkaar begrijpen.

## Wat nog niet af is

- **Push (APNs)**: de relay verstuurt web push (VAPID). Een native app heeft APNs
  nodig, met een eigen auth key en een serverstap. Zolang die ontbreekt, haalt de
  app berichten op terwijl hij open is; op de achtergrond gebeurt er niets.
  `UIBackgroundModes: fetch` staat klaar, maar is geen vervanging.
- **Bellen/videobellen**: de signalering (`/signal`) bestaat, de WebRTC-laag in
  Swift nog niet. De app kan dus nog niet ringen.
- **Spraakberichten**: opnemen ontbreekt; foto's en bestanden werken wel.
- **Meldingen bij nieuwe berichten**: idem aan APNs.
- **Multi-device en groepen**: net als in de PWA niet aanwezig.

## Beveiligingskeuzes in de app

- De kluissleutel staat niet los in de Keychain. Hij wordt ingepakt door een
  P-256-sleutel die in de Secure Enclave is gemaakt, met `biometryCurrentSet`
  en `WhenUnlockedThisDeviceOnly`: niet te exporteren, niet in het geheugen van
  de app, alleen te gebruiken na Face ID of Touch ID. Nieuwe biometrie
  inschrijven maakt de sleutel ongeldig — de kluis is dan weg.
- In de Keychain staat alleen de envelop, `WhenUnlockedThisDeviceOnly`, niet
  gesynchroniseerd en niet in een back-up. Zonder Secure Enclave-sleutel en
  zonder jouw gezicht is dat een paar willekeurige bytes.
- De oude versie zette de sleutel nog los in de Keychain; die wordt bij de
  eerste start één keer ingepakt en daarna verwijderd.
- GrapheneOS-niveau is dit niet en wordt het niet: de Secure Enclave is van
  Apple en een app kan de hardware, het geheugen en de netwerkregels van iOS
  niet overnemen.
- Het kluisbestand is AES-256-GCM en heeft `.completeFileProtection`.
- Bij naar de achtergrond gaan roept de app `lock()` aan via de scene-fase (zie
  `RootView`); de sleutel en alle sessies verdwijnen dan uit het geheugen.
- Berichten worden nooit op schijf bewaard: alleen in het geheugen, met dezelfde
  24-uurs TTL als de web-app.
- De relay ziet nog steeds metadata (wie met wie, wanneer, hoeveel). Inhoud nooit.
