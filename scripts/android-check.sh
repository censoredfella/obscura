#!/usr/bin/env bash
# Compileert en test de Kotlin-kern zonder Android SDK of Gradle.
#
# Nodig: een JDK 17+ en de Kotlin-compiler. Zet ze in $HOME/tools (of geef
# JAVA_HOME en KOTLIN_HOME mee). Zie android/README.md voor de downloadlinks.
#
#   npm run test:android     # tests + interop met de web-client
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="${OBSCURA_TOOLCHAIN:-$HOME/tools}"
JAVA_HOME="${JAVA_HOME:-$TOOLS/jdk-17}"
KOTLIN_HOME="${KOTLIN_HOME:-$TOOLS/kotlinc}"
BCPROV="${OBSCURA_BCPROV:-$TOOLS/bcprov.jar}"
JUNIT="${OBSCURA_JUNIT:-$TOOLS/junit.jar}"
JAVA_BIN="$JAVA_HOME/bin/java"
export JAVA_HOME
export PATH="$JAVA_HOME/bin:$PATH"

for required in "$JAVA_BIN" "$KOTLIN_HOME/bin/kotlinc" "$BCPROV" "$JUNIT"; do
  if [ ! -e "$required" ]; then
    echo "ontbreekt: $required" >&2
    echo "zie android/README.md (toolchain zonder Android SDK)" >&2
    exit 1
  fi
done

OUT="${OBSCURA_OUT:-$ROOT/android/build}"
mkdir -p "$OUT"
# De runtime heeft de Kotlin-stdlib nodig; de compiler zoekt hem zelf.
KOTLIN_STDLIB="$KOTLIN_HOME/lib/kotlin-stdlib.jar"
CLASSPATH="$BCPROV:$KOTLIN_STDLIB"

echo "== compileren (kern + interop-tool) =="
"$KOTLIN_HOME/bin/kotlinc" \
  "$ROOT/android/core/src/main/kotlin" \
  "$ROOT/android/tools/src/main/kotlin" \
  -cp "$CLASSPATH" -d "$OUT/obscura-core.jar"

echo "== compileren (tests) =="
"$KOTLIN_HOME/bin/kotlinc" \
  "$ROOT/android/core/src/main/kotlin" \
  "$ROOT/android/core/src/test/kotlin" \
  -cp "$CLASSPATH:$JUNIT" -d "$OUT/obscura-test.jar"

echo "== tests =="
"$JAVA_BIN" -jar "$JUNIT" execute \
  --class-path "$CLASSPATH:$OUT/obscura-test.jar" \
  --select-class obscura.core.ProtocolTests \
  --details=summary

echo "== interop met de web-client =="
cd "$ROOT"
OBSCURA_ANDROID_CP="$CLASSPATH:$OUT/obscura-core.jar" \
JAVA_BIN="$JAVA_BIN" \
  npx tsx scripts/interop-android.ts
