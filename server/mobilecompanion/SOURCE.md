# Embedded companion source provenance

The embedded APK `baiz-device.apk` is the unmodified prebuilt artifact from
Baiz (Biaz), commit `472aa1fc006512c210073632669f7896a55e3e5f`
(https://github.com/Seren0721/Biaz), licensed AGPL-3.0 (see `LICENSE`,
`THIRD_PARTY.md`, `NOTICE`).

## Contents

| Path | Purpose |
|---|---|
| `baiz-device.apk` | Embedded companion APK, package `com.baiz.capture` (sha256 `d7dec071...31fc27`) |
| `bundle.json` | Upstream build manifest checked by `server/mobile_companion.go` (sha256 + protocol/capabilities) |
| `LICENSE` | AGPL-3.0 license text for the companion and its source |
| `THIRD_PARTY.md` | HTTP Toolkit / AT&T ARO attribution for the vendored userspace TCP stack |
| `NOTICE` | Obsidra third-party attribution and modification record |
| `source/android-capture/` | Complete source tree of the companion (Java, manifest, resources, `build.py`, vendor stack) |
| `source/web/public/brand/baize-cinnabar-c-v1.png` | Launcher icon `build.py` consumes when rebuilding |

## Reproducing the source digest

`build.py`'s `source_digest()` hashes every file under `android-capture/`
(ignoring `__pycache__`/`.pyc`) plus `web/public/brand/baize-cinnabar-c-v1.png`.
With `server/mobilecompanion/source/` as the project root, that digest equals
`bundle.json`'s `source_sha256`
(`168fc7c40b64b633dbc5fe051e0742221158bf7e81858c4031f5885c26b57d66`).

To rebuild from this tree (not done in this pass; the embedded bytes are the
upstream prebuilt APK):

```bash
# Requires JDK 17+ and Android SDK platforms;android-35 + build-tools;35.0.0.
# Signing password comes from BAIZ_ANDROID_SIGNING_PASSWORD; build.py creates
# work/android-capture-build/capture-signing.p12 on first run (never commit it).
cp bundle.json source/internal/companion/bundle.json        # build.py --check target
cp baiz-device.apk source/internal/companion/baiz-device.apk
python3 source/android-capture/build.py --check
# Or rebuild (writes source/internal/companion/baiz-device.apk + bundle.json):
python3 source/android-capture/build.py
```

`build.py` emits the APK signed with the local key; keep the same keystore for
future upgrades on devices, otherwise Android returns `UPDATE_INCOMPATIBLE`
(the installer refuses to uninstall/clear app data).

## Android / build facts (from the source tree)

- Package `com.baiz.capture`, versionCode 8, versionName 2.3, minSdk 26,
  targetSdk 35. Permissions: `QUERY_ALL_PACKAGES`, `INTERNET`,
  `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`.
  `ConfigActivity`/`ControlReceiver` require `android.permission.DUMP`
  (adb shell); `CaptureService` is a `BIND_VPN_SERVICE` `specialUse` service.
- VPN capture: per-app `addAllowedApplication(target)`, `10.77.0.2/32` +
  `0.0.0.0/0`, `fd77::2/128` + `::/0`, MTU 1500; TCP is relayed over
  `BAIZ-TCP <token> <ip> <port>\n` + raw stream to host `127.0.0.1:<port>`
  (ADB reverse); telemetry over `BAIZ-EVENT <token> <b64url JSON>\n` (host
  replies `OK\n`); heartbeat every 3 s, no ack >15 s stops capture.
- UiRunner: no persistent AccessibilityService; one-shot
  `CLASSPATH=<apk> app_process /system/bin --nice-name=baiz-ui-<nonce>
  com.baiz.capture.UiRunner <b64url(request)>`, hidden `UiAutomation`
  connection, 45 s driver expiry, output `baiz_payload=<JSON>`.
- CA auto-install in the upstream companion only covers API 26–33; Obsidra's
  own system-CA installer (`server/mobile_bootstrap.go`) covers Android 10–17
  and is used instead for root CA bootstrap.

## Licensing

Obsidra is AGPL-3.0; the companion and this source tree are AGPL-3.0
(HTTP Toolkit-derived parts retain AGPL-3.0 and the AT&T Apache-2.0 notices).
Upstream source is public; this vendored copy ensures the corresponding
source travels with the repository and embedded APK.
