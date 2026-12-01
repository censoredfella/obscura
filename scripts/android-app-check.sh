#!/usr/bin/env bash
# Compileert de complete Android-app (kern + app-laag) zonder Android SDK,
# Gradle of aapt2: alleen kotlinc tegen de echte `android.jar` en de echte
# AndroidX/Compose/CameraX-bibliotheken.
#
# Dit vangt fouten in Kotlin en in het gebruik van de API's. Het vervangt geen
# `./gradlew assembleDebug`: resources, het manifest, D8 en de APK-verpakking
# worden hier niet gedaan.
#
#   npm run check:android-app
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="${OBSCURA_TOOLCHAIN:-$HOME/tools}"
JAVA_HOME="${JAVA_HOME:-$TOOLS/jdk-17}"
KOTLIN_HOME="${KOTLIN_HOME:-$TOOLS/kotlinc}"
LIBS="${OBSCURA_ANDROID_LIBS:-$TOOLS/libs}"
OUT="${OBSCURA_OUT:-$ROOT/android/build}"
GOOGLE="https://dl.google.com/dl/android/maven2/androidx"
CENTRAL="https://repo1.maven.org/maven2"

export JAVA_HOME
export PATH="$JAVA_HOME/bin:$PATH"

mkdir -p "$LIBS" "$OUT"

fail() { echo "$1" >&2; echo "zie android/README.md (toolchain zonder Android SDK)" >&2; exit 1; }
[ -x "$JAVA_HOME/bin/java" ] || fail "ontbreekt: $JAVA_HOME"
[ -x "$KOTLIN_HOME/bin/kotlinc" ] || fail "ontbreekt: $KOTLIN_HOME/bin/kotlinc"

# --- platform (android.jar) ---------------------------------------------------
if [ ! -f "$TOOLS/android.jar" ]; then
  echo "== android.jar ophalen =="
  curl -sSL -o "$TOOLS/platform.zip" "https://dl.google.com/android/repository/platform-35_r01.zip"
  (cd "$TOOLS" && mkdir -p platform && unzip -o -q platform.zip '*/android.jar' -d platform)
  cp "$TOOLS"/platform/*/android.jar "$TOOLS/android.jar"
fi

# --- bibliotheken -------------------------------------------------------------
aar() { # group-path artifact version
  local target="$LIBS/$2.jar"
  [ -f "$target" ] && return 0
  echo "   $2 $3"
  curl -sSL -o "$LIBS/$2-$3.aar" "$GOOGLE/$1/$2/$3/$2-$3.aar"
  (cd "$LIBS" && mkdir -p "x-$2" && cd "x-$2" && unzip -o -q "../$2-$3.aar" classes.jar && mv classes.jar "../$2.jar")
}

jar() { # url target
  [ -f "$LIBS/$2" ] && return 0
  echo "   $2"
  curl -sSL -o "$LIBS/$2" "$1"
}

echo "== bibliotheken controleren =="
jar "$CENTRAL/org/bouncycastle/bcprov-jdk18on/1.79/bcprov-jdk18on-1.79.jar" bcprov.jar
jar "$CENTRAL/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.9.0/kotlinx-coroutines-core-jvm-1.9.0.jar" coroutines.jar
jar "$CENTRAL/com/google/zxing/core/3.5.3/core-3.5.3.jar" zxing.jar
jar "$CENTRAL/com/google/guava/listenablefuture/1.0/listenablefuture-1.0.jar" listenablefuture.jar

jar "$GOOGLE/lifecycle/lifecycle-common-jvm/2.8.7/lifecycle-common-jvm-2.8.7.jar" lifecycle-common-jvm.jar
jar "$GOOGLE/annotation/annotation-jvm/1.9.1/annotation-jvm-1.9.1.jar" annotation-jvm.jar

aar fragment fragment 1.8.5
aar activity activity 1.9.3
aar activity activity-compose 1.9.3
aar biometric biometric 1.1.0
aar core core 1.15.0
aar lifecycle lifecycle-runtime-android 2.8.7
aar lifecycle lifecycle-viewmodel-android 2.8.7
aar lifecycle lifecycle-runtime-compose-android 2.8.7
aar savedstate savedstate 1.2.1
aar camera camera-core 1.4.1
aar camera camera-camera2 1.4.1
aar camera camera-lifecycle 1.4.1
aar camera camera-view 1.4.1
aar compose/ui ui-android 1.7.6
aar compose/ui ui-graphics-android 1.7.6
aar compose/ui ui-text-android 1.7.6
aar compose/ui ui-unit-android 1.7.6
aar compose/ui ui-geometry-android 1.7.6
aar compose/ui ui-util-android 1.7.6
aar compose/runtime runtime-android 1.7.6
aar compose/runtime runtime-saveable-android 1.7.6
aar compose/foundation foundation-android 1.7.6
aar compose/foundation foundation-layout-android 1.7.6
aar compose/material3 material3-android 1.3.1

CLASSPATH="$TOOLS/android.jar:$LIBS/bcprov.jar"
for library in "$LIBS"/*.jar; do
  case "$library" in
    *bcprov.jar) continue ;;
    *) CLASSPATH="$CLASSPATH:$library" ;;
  esac
done

echo "== app compileren (kern + Compose, CameraX, biometrie) =="
"$KOTLIN_HOME/bin/kotlinc" \
  "$ROOT/android/core/src/main/kotlin" \
  "$ROOT/android/app/src/main/java" \
  -cp "$CLASSPATH" \
  -Xplugin="$KOTLIN_HOME/lib/compose-compiler-plugin.jar" \
  -d "$OUT/obscura-app.jar"

echo "app compileert: kern + app-laag (geen aapt2/D8, dus geen APK)"
