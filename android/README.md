# Obscura voor Android (en GrapheneOS)

Dit is de Kotlin-client: dezelfde relay en hetzelfde protocol als de PWA en de
iOS-app, maar met de sleutel in de Android Keystore achter je vingerafdruk of
gezicht. Geen PIN, geen wachtwoordzin, geen account, geen Play Services.

```
android/
  core/               Kotlin-kern (geen Android-afhankelijkheden)
    src/main/kotlin/  X3DH, Double Ratchet, padding, contactcode, relayclient, kluis
    src/test/kotlin/  15 tests
  tools/              hulptool voor de interop-check met de web-client
  app/                de Android-app (Jetpack Compose, CameraX, ZXing)
```

## Waarom Android de GrapheneOS-route is

GrapheneOS is Android met een geharde kernel, geheugenbeveiliging, een
toegangscontrole per app en zonder Google-diensten. Een "eigen besturingssysteem"
op een telefoon is niet te maken of te onderhouden; een Android-app op GrapheneOS
is wél de sterkste combinatie die er is: dezelfde app-code, maar met een OS dat
de app (en de rest van de telefoon) beter binnen de perken houdt dan iOS of
stock-Android kan.

Wat je daarmee echt wint ten opzichte van de PWA:

| | PWA | deze app |
| --- | --- | --- |
| Kluissleutel | afgeleid uit je PIN (Argon2id) | random DEK, verpakt door een AES-256-sleutel in de Keystore (StrongBox als het toestel het heeft) |
| Te raden geheim | ja (6 cijfers of wachtwoordzin) | nee |
| Code van de client | JavaScript van de relay | ondertekende APK |
| Opslag op schijf | localStorage | app-private bestand, AES-256-GCM |
| Back-up | browserprofiel | `allowBackup=false`, sleutel verlaat de hardware nooit |
| Camera/QR | browserrechten | CameraX + ZXing, geen Google-code in het camerabeeld |
| Wat de relay kan vervangen | de app zelf | niets: alleen berichten doorgeven |

Wat het **niet** is: GrapheneOS-niveau krijg je niet van de app alleen. De app
profiteert van het OS, maar vervangt het niet. En de relay ziet nog steeds
metadata: wie met wie, wanneer en hoeveel. Inhoud nooit.

## Bouwen

Vereist: JDK 17, Android Studio (of de Android SDK + Gradle) en een toestel of
emulator met API 30 of hoger.

```bash
cd android
./gradlew :app:assembleDebug      # of: open de map in Android Studio
adb install app/build/outputs/apk/debug/app-debug.apk
```

Op GrapheneOS: installeer de APK via `adb install` of een eigen F-Droid-repo. De
app vraagt geen Google-diensten en gebruikt ze niet.

Eerste keer op het toestel: de app vraagt om je vingerafdruk (of toestelcode) om
de kluis te maken, en om cameratoegang bij het scannen van een QR-code.

De relay staat in `VaultStore.DEFAULT_RELAY` en is in de app bij Instellingen te
wijzigen, zodat je je eigen relay kunt gebruiken.

## Testen zonder Android SDK

De kern heeft geen Android-afhankelijkheden en draait op een gewone JVM:

```bash
npm run test:android        # 15 tests + interop met de web-client
npm run check:android-app   # de hele app compileren (kern + Compose/CameraX)
```

`test:android` compileert `android/core` met `kotlinc`, draait de 15 tests (HKDF
tegen RFC 5869, handshake, ratchet, verkeerde volgorde, skipped-cap, padding,
contactcode, sessie-export, kluis, safety number, JSON) en doet daarna de
interop-check: de web-client versleutelt een bericht, de Kotlin-kern ontsleutelt
het en antwoordt, de web-client leest dat antwoord. Daarbij wordt ook gecontroleerd
dat de safety number precies gelijk is aan die van `app.js`.

`check:android-app` haalt `android.jar` en de echte AndroidX/Compose/CameraX-
bibliotheken op en compileert daarmee de complete app-laag (`VaultStore`,
`VaultKeyStore`, biometrie, Compose-schermen, camera-QR) met de Compose-compiler.
Dat vangt Kotlin- en API-fouten zonder Android SDK. Het is geen APK-build:
resources, manifest-merge, D8 en de verpakking gebeuren alleen met Gradle.

Nodig: een JDK 17+ en de Kotlin-compiler, plus twee jars van Maven Central:

```bash
mkdir -p ~/tools && cd ~/tools
curl -sSL -o jdk.tar.gz 'https://api.adoptium.net/v3/binary/latest/17/ga/linux/x64/jdk/hotspot/normal/eclipse'
mkdir jdk-17 && tar xzf jdk.tar.gz -C jdk-17 --strip-components=1
curl -sSL -o kotlin.zip 'https://github.com/JetBrains/kotlin/releases/download/v2.1.0/kotlin-compiler-2.1.0.zip'
unzip -q kotlin.zip
curl -sSL -o bcprov.jar 'https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.79/bcprov-jdk18on-1.79.jar'
curl -sSL -o junit.jar 'https://repo1.maven.org/maven2/org/junit/platform/junit-platform-console-standalone/1.11.3/junit-platform-console-standalone-1.11.3.jar'
```

`scripts/android-check.sh` gebruikt die paden (of `JAVA_HOME`, `KOTLIN_HOME`,
`OBSCURA_BCPROV`, `OBSCURA_JUNIT`).

## Beveiligingskeuzes

- **Kluissleutel**: 32 random bytes (DEK), verpakt met AES-256-GCM door een
  Keystore-sleutel met `setUserAuthenticationRequired(true)` en
  `AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL`. De keystore-sleutel is niet
  exporteerbaar, zit in geen back-up en werkt alleen op dit toestel. StrongBox
  wordt geprobeerd en anders valt de app terug op de TEE.
- **Waarom een DEK**: de kluis wordt met de DEK versleuteld, zodat niet elke
  wijziging opnieuw om je vingerafdruk vraagt. De DEK staat alleen in het geheugen
  zolang de app ontgrendeld is en wordt bij het vergrendelen met nullen
  overschreven.
- **Kluisbestand**: `filesDir/vault.bin`, `iv || ciphertext || tag` met AES-256-GCM.
  Buiten de app ontoegankelijk; `allowBackup=false` en geen export.
- **Schermafdrukken**: de app vraagt Android geen schermafdruk van de recente
  apps te bewaren (API 33+).
- **Bijlagen**: AES-256-GCM met een verse sleutel per bestand; de sleutel reist in
  het ratchet-bericht mee. De blob wordt op grootteklassen opgevuld (64 kB t/m
  8 MB), zodat de relay de bestandsgrootte niet ziet.
- **Berichten**: alleen in het geheugen, 24 uur (of wat je instelt), nooit op
  schijf.
- **Geen Google**: geen Play Services, geen Firebase, geen ML Kit, geen
  Play Integrity. Biometrie via de platform-API, QR via CameraX + ZXing.

## Wat nog niet af is

- **Push**: de relay verstuurt web push (VAPID). Op Android zou dat FCM zijn —
  en dat is Google, precies wat je op GrapheneOS niet wilt. Zonder push haalt de
  app berichten op terwijl hij open is; op de achtergrond gebeurt er niets.
  Alternatieven (UnifiedPush, een foreground-service) zijn niet gebouwd.
- **Bellen en videobellen**: de signalering (`/signal`) bestaat, de WebRTC-laag
  in de app nog niet. De app kan dus nog niet ringen.
- **Spraakberichten**: ontvangen memo's worden als bericht getoond, maar opnemen
  en afspelen zit er nog niet in. Foto's versturen en bekijken werkt wel.
- **Bestanden openen**: een ontvangen bestand wordt ontsleuteld en als label
  getoond; opslaan of openen in een andere app is niet gebouwd (bewust: dan zou
  het uit de app naar schijf gaan). Foto's worden in het geheugen getoond.
- **Meldingen**: geen (zie push).
- **Multi-device en groepen**: net als in de PWA niet aanwezig.

## Wat hier is getest, en wat niet

Wel: de Kotlin-kern compileert en de 15 tests slagen; de interop met de
web-client slaagt in beide richtingen; de safety number is identiek aan die van
de web-client; en de complete app-laag compileert met `kotlinc` tegen de echte
`android.jar`, Compose 1.7.6, Material3, CameraX 1.4.1, ZXing en de biometrie-
bibliotheek (`npm run check:android-app`).

Niet: er is hier geen Android SDK, dus **geen APK gebouwd** (geen aapt2, geen
manifest-merge, geen D8) en **niets op een toestel of GrapheneOS gedraaid**. Ook
niet gedraaid: het ontgrendelen met een echte vingerafdruk, de camera en de
biometrie-prompt. Doe dat als eerste in Android Studio, en daarna op het toestel:
ontgrendelen, een contact toevoegen via QR, een bericht heen en weer met de PWA,
een foto sturen, en de app naar de achtergrond duwen (hij hoort dan te
vergrendelen).

Twee dingen om op te letten bij de eerste build: `androidx.biometric` moet op
GrapheneOS de platform-prompt gebruiken (het vraagt geen Play Services), en
StrongBox is optioneel — de app valt terug op de TEE als de chip het niet doet.
