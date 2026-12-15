#!/usr/bin/env bash
# Build a minimal native Android HTTP probe APK without an SDK/Gradle.
# Requires java, aapt, zipalign, apksigner, keytool, smali.jar, framework-res.apk
# (all present in the Obsidra container image; run there or translate paths).
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"
SMALI_JAR="${SMALI_JAR:-/usr/share/java/smali.jar}"
FRAMEWORK_RES="${FRAMEWORK_RES:-/usr/share/android-framework-res/framework-res.apk}"
OUT="${OUT:-../../dist/obsidra-vpntest.apk}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
java -jar "$SMALI_JAR" assemble -o "$WORK/classes.dex" smali/
aapt package -f -M AndroidManifest.xml -I "$FRAMEWORK_RES" -F "$WORK/probe-unsigned.apk"
(cd "$WORK" && aapt add probe-unsigned.apk classes.dex >/dev/null)
zipalign -f 4 "$WORK/probe-unsigned.apk" "$WORK/probe-aligned.apk"
keytool -genkeypair -keystore "$WORK/probe.keystore" -alias probe -keyalg RSA -keysize 2048 \
  -validity 10000 -storepass android -keypass android -dname "CN=Obsidra Probe" >/dev/null 2>&1
mkdir -p "$(dirname "$OUT")"
apksigner sign --ks "$WORK/probe.keystore" --ks-pass pass:android --key-pass pass:android \
  --out "$OUT" "$WORK/probe-aligned.apk"
echo "built $OUT"
