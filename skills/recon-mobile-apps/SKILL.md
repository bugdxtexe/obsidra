---
name: recon-mobile-apps
category: reconnaissance
description: Mobile app reconnaissance for in-scope Android/iOS apps - store metadata, APK/IPA acquisition, static decompilation (apktool, jadx, aapt, androguard) for endpoints, secrets, deep links, exported components and Firebase surfaces, then handoff to the mobile class skills.
depends_on: [api-recon, surface-mapping]
---

# Mobile App Recon

Program scope often includes mobile apps (`GOOGLE_PLAY_APP_ID`,
`APPLE_STORE_APP_ID`, `ios`, `android` in `program_intel scope`). A mobile app is
a full API client: its bundle carries endpoints, keys, deep links and exported
components that the web surface never shows. Extract them statically, then hand
the surfaces to the class skills. The full reversing ladder from artifact to
endpoint, secret and protocol hypothesis is owned by **mobile-app-reversing**;
this skill stops at acquisition and triage.

## When to Use

- The program's scope includes an app ID, an iOS/Android asset, or a store URL.
- A web app has a mobile counterpart and the mobile client may call different
  endpoints or skip web-only authorization.
- You need endpoints/keys that are compiled into the app rather than shipped in JS.

## Inputs and Preconditions

1. `program_intel` `action=scope` for the program: app identifiers, store IDs,
   eligibility and max severity. Only in-scope apps are tested.
2. The store listing (name, package/bundle id, version) and, when available, a
   program-provided build or test account.
3. A task work directory for the decoded tree; never commit the APK or decoded
   sources to the repository.

## Phase 1 - Acquire

- **Android**: resolve the package id from the store URL
  (`play.google.com/store/apps/details?id=<pkg>`), then fetch the APK from the
  store's official distribution or a mirror (APKPure, APKMirror). Prefer a
  version the program supports. Split APKs (base + config splits) must all be
  collected: the base APK alone can miss resources and native libs.
- **iOS**: the App Store listing and metadata are public; the IPA itself is
  encrypted on device and cannot be decompiled without decryption tooling, which
  this image does not ship. For iOS, work from the listing, test accounts,
  deep-link behavior and the mobile web surface; record the IPA limitation as a
  fact instead of claiming static coverage.
- Record: package/bundle id, version, signing certificate hash, SHA-256 of the
  artifact, and where it came from.

## Phase 2 - Static analysis

Run in a task work directory:

```bash
aapt dump badging app.apk | head -40          # package, version, permissions
apktool d -f -o decoded app.apk               # manifest, resources, smali
jadx -d jadx-out app.apk                      # decompiled Java/Kotlin
python3 - <<'PY'                              # manifest + strings via androguard
from androguard.core.apk import APK
a = APK("app.apk")
print(a.get_package(), a.get_androidversion_name())
print(a.get_permissions())
print(a.get_activities())
PY
```

Then inspect:

- **Manifest**: exported activities/services/receivers/providers, intent filters
  and deep links (`scheme`, `host`, `pathPrefix`), `usesCleartextTraffic`,
  `networkSecurityConfig`, backup flags, task affinity.
- **Network config**: certificate pinning declarations, allowed cleartext hosts,
  trust anchors (a pinning config is a hint that traffic capture needs a bypass).
- **Endpoints and keys**: grep decoded smali/java and `res/` for
  `https?://`, `/api/`, `firebaseio`, `googleapis`, `amazonaws`,
  `client_id`, `api_key`, `Bearer`, `secret`, `token`. Deduplicate by host+path
  and strip per-build tokens.
- **Firebase/backend config**: `google-services.json` values, Firebase URLs,
  project ids, storage buckets.
- **WebView surfaces**: `setJavaScriptEnabled`, `addJavascriptInterface`,
  `loadUrl` with attacker-influenced input.
- **Native libs**: `lib/*/*.so` — strings for endpoints and keys; do not attempt
  binary exploitation without the class skill.

## Phase 3 - Register and hand off

- Register the app: `insert_assets` type `app` with `app_name` and `bundle_id`
  when available; register extracted HTTP endpoints as `endpoint` assets
  (url+method+params) so they enter the coverage denominator.
- Record a fact per lane with the decoded evidence path, artifact hash and the
  extracted endpoint count.
- Hand off: `mobile-api` (API auth/pinning behavior), `android-exported-components`
  (exported component abuse), `mobile-deep-link-hijacking` (link handling),
  `mobile-webview-security` (WebView bridges), `mobile-runtime-instrumentation`
  (dynamic work — `adb`/Frida/objection ship in this image, but it still needs a
  reachable device with a matching device-side `frida-server`, an opt-in
  bootstrap), `api-recon` (endpoint map),
  `surface-mapping` (surface registration).

## Evidence Bar

- Package/bundle id, version, artifact SHA-256, signing certificate.
- For every claimed endpoint or secret: the decoded file path and the matched
  string (clipped), not a guess from a store description.
- For "not tested": the concrete reason (no IPA decryption, no reachable
  device/frida-server, app
  requires physical device attestation).

## Budget and Stop

Time-box per app (for example 20 minutes static, 10 minutes endpoint triage).
Stop when the decoded tree has been grepped for endpoints/secrets/deep links,
the manifest is reviewed, and the handoff facts are written. Do not keep
decompiling unrelated libraries.

## Pitfalls

- Testing an app that is not in scope, or a mirrored build the program does not
  support.
- Treating an obfuscated/empty base APK as "no endpoints" when split APKs or
  native libs were not collected.
- Claiming dynamic/runtime coverage without a device run (reachable device, plus
  a running frida-server where Frida is claimed).
- Pasting keys or customer data from the decoded tree into reports; record the
  finding, not the secret.
- Redistributing or modifying the app beyond what the program authorizes.

## Composes With

`api-recon`, `surface-mapping`, `mobile-api`, `android-exported-components`,
`mobile-deep-link-hijacking`, `mobile-webview-security`,
`mobile-runtime-instrumentation`, `test-account-provisioning`,
`asset-value-and-duplicate-risk`.
