---
name: mobile-local-storage
category: vulnerabilities
aliases: ["mobile_storage", "insecure_local_storage", "android_storage", "ios_storage"]
description: Tokens, PII, and secrets stored in app-private files, preferences, databases, and backups
depends_on: []
---

# Mobile Local Storage

A mobile app's sandbox is not a vault. Tokens in `SharedPreferences`, SQLite
rows, plist files, logs, clipboard, and backups are readable on a rooted or
jailbroken device, through a debug backup, or by another app when the file is
world-readable. The bug is the storage choice, not the network.

## Image Capability and Fallbacks

Shipped and usable here: `unzip`, `jadx` (1.5.1), `apktool`, `aapt`, `androguard`,
`keytool`, `strings`/`objdump`, `adb`, `frida`/`frida-tools` (frida 17.31.1) and
`objection`, and `python3` with its standard-library `sqlite3`, `plistlib` and
`zipfile` modules. NOT installed: `abe.jar`, MobSF, the `sqlite3` CLI, and `jadx-gui`
(a GUI, and there is no display); device-side `frida-server` is an opt-in bootstrap.
There is no local device; the `mobile` MCP remote fleet is billed and needs operator
approval.

- **Mode S (static, always available):** a program-supplied APK/IPA is a ZIP, so
  `unzip` it, then `apktool d` / `jadx -d` the APK; read `AndroidManifest.xml` for
  `allowBackup` and `debuggable`; grep the decoded tree for `SharedPreferences`,
  `openFileOutput`, `getExternalFilesDir`, token literals and cleartext URLs. For iOS,
  parse the unpacked `Info.plist` with Python `plistlib`.
- **Operator-supplied artifacts (files pulled from a real device by an operator):**
  parse them with shipped tools only - Python `sqlite3` for `.db` files, `plistlib`
  for plists, `unzip`/`tar` after a backup has been unpacked, `strings`/`rg` for raw
  files. `abe.jar` (AB backup), MobSF, `jadx-gui` and the `sqlite3` CLI are
  operator-install only (`adb`, Frida and objection ship in this image); without a
  reachable device record
  `blocked: no device access in this image` and keep the static manifest findings.

## When This Applies

Use this file when any of these are true:

- The app stores an auth token, a refresh token, a password, or a PII record.
- The app uses `SharedPreferences`, `UserDefaults`, SQLite, Realm, or a file.
- The app writes to external storage or a shared container.
- The app logs request or response bodies.
- The app copies data to the clipboard.
- The app has `android:allowBackup="true"` or an iCloud backup.
- The app embeds a WebView with local storage.

## Mechanics and Parser Model

Storage locations:

| Platform | Store | Default protection |
| --- | --- | --- |
| Android | `SharedPreferences` | App-private XML |
| Android | SQLite / Room | App-private DB |
| Android | Files / cache | App-private |
| Android | External storage | World-readable |
| Android | `adb backup` | Full app data if allowed |
| iOS | `UserDefaults` | App container plist |
| iOS | Keychain | Encrypted, accessibility-dependent |
| iOS | Core Data / SQLite | App container |
| iOS | Files / cache | App container |
| iOS | iTunes/iCloud backup | Included unless excluded |

`android:allowBackup="true"` lets `adb backup` extract the app data on a
debuggable or backup-enabled build. `android:debuggable="true"` allows
`run-as`. A rooted device reads the data directory directly.

Keychain accessibility:

- `kSecAttrAccessibleWhenUnlocked` — readable after first unlock.
- `kSecAttrAccessibleAfterFirstUnlock` — readable in the background.
- `kSecAttrAccessibleAlways` — deprecated but still seen.
- `ThisDeviceOnly` — not migrated in a backup.

A token in `UserDefaults` or a plist is not protected by the Keychain.

Platform storage details:

- Android `SharedPreferences` is an XML file in `shared_prefs/`; it is
  app-private but plaintext. `EncryptedSharedPreferences` wraps it with a
  Keystore key.
- Android SQLite is a file in `databases/`; Room does not encrypt by default.
  SQLCipher adds a passphrase.
- Android external storage (`/sdcard`) is readable by other apps with the
  storage permission; scoped storage limits it on newer versions.
- iOS `UserDefaults` is a plist in `Library/Preferences`; it is included in
  backups.
- iOS Keychain items are encrypted; the accessibility attribute decides when
  they are readable.
- iOS files in `Documents` are backed up unless excluded; `Library/Caches`
  is not.
- Logs and the clipboard are shared surfaces on both platforms.

Threat model matters. A token in app-private storage on a non-rooted device
is not readable by another app; the risk is a rooted device, a debug build, a
backup, or a malware with root. A token in external storage or a log is
readable without root and is a higher-severity finding.

Backup details:

- Android `adb backup` includes app data when `allowBackup` is true; a
  debuggable build can also use `run-as`.
- Android auto-backup to Google Drive uses the same flag.
- iOS iCloud backup includes `Documents` and `Library/Preferences` unless the
  app excludes them.
- iTunes backup includes the same; encrypted backup protects it only if the
  user enabled encryption.

A backup is a second copy of the data. Even if the device is not rooted, a
backup can be extracted on a workstation.

Where to look first:

- `shared_prefs/` for auth XML.
- `databases/` for app DB.
- `files/` and `cache/` for JSON or logs.
- `Library/Preferences/` for iOS plists.
- `Library/Caches/` for cached responses.
- The Keychain for tokens.
- `localStorage` for WebView.

A grep for `token`, `auth`, `password`, `email`, and `phone` is faster than
reading every file.

## Target Signals

- The app has a login and stores a token.
- `allowBackup` is true in the manifest.
- The app writes to `/sdcard` or a shared container.
- Logs include `Authorization` or a response body.
- The app has a "remember me" or "stay signed in" feature.
- The app stores a database with user records.
- The app uses a WebView with a login.

## Probes

Use a test device or emulator with a test account. Every row below is Mode D:
`adb`, `objection` and the `sqlite3` CLI are not in this image, so run them in an
operator environment, or substitute the shipped parser on an operator-supplied file
(`python3` `sqlite3`/`plistlib`, `unzip`, `jadx`/`apktool`).

| Probe | Command | Control | What it proves |
| --- | --- | --- | --- |
| App data | `adb shell run-as pkg ls -R` | a fresh install | The sandbox is readable |
| Backup | `adb backup -f app.ab pkg` | backup disabled | The data is extractable |
| SharedPreferences | `run-as pkg cat shared_prefs/*.xml` | empty prefs | Tokens are in plaintext |
| SQLite | `run-as pkg cat databases/app.db` then Python `sqlite3` (no `sqlite3` CLI here) | no DB | PII is in the DB |
| External | `adb shell ls /sdcard/Android/data/pkg` | internal only | Files are world-readable |
| Logs | `adb logcat | grep -i token` | no logs | Secrets are logged |
| Clipboard | copy a token, read the clipboard | empty | The token is exposed |
| Keychain | `objection -g pkg explore` then `ios keychain dump` (Mode D: reachable device) | no items | Keychain items and accessibility |
| WebView | inspect `localStorage` | empty | The token is in the WebView |
| Cache | `run-as pkg ls cache` | empty | The data is cached |

A file that exists is not proof. Show the token or the PII and its use.

Test plan:

1. Install the app on a test device.
2. Log in with a test account.
3. List the app data and the backup flag.
4. Extract prefs, DB, and files.
5. Search for tokens and PII.
6. Test the token against the API.

Use a test account with no real data. A token from a test account is still
live; do not use it against production data.

## Payload Variants

```bash
# Mode D only: needs a reachable device (adb/frida/objection ship in this image)
# Android
adb shell run-as com.example.app ls -R /data/data/com.example.app
adb shell run-as com.example.app cat shared_prefs/auth.xml
adb shell run-as com.example.app cat databases/app.db > app.db
python3 -c "import sqlite3;print(sqlite3.connect('app.db').execute(\"select * from sqlite_master\").fetchall())"
adb backup -f app.ab -noapk com.example.app
adb shell ls /sdcard/Android/data/com.example.app/files

# iOS (jailbroken or a debug build)
objection -g com.example.app explore
ios keychain dump
ios nsuserdefaults get
```

```text
# Look for
access_token
refresh_token
password
email
phone
ssn
```

## Deployment Matrix

| Platform | Store | Risk |
| --- | --- | --- |
| Android | SharedPreferences | Plaintext token |
| Android | SQLite | PII, messages |
| Android | External storage | Any app can read |
| Android | Backup enabled | Full data extraction |
| iOS | UserDefaults | Plaintext plist |
| iOS | Keychain `Always` | Readable after first unlock |
| iOS | Backup included | Data in iTunes/iCloud |
| Both | Logs | Secrets in logcat/console |

## Proof Minimum

A triager accepts this class only with:

1. The device or build and the app version.
2. The file path and the value (redacted).
3. The control: a fresh install or an empty field.
4. The use: the token works against the API, or the PII belongs to a user.
5. The protection state: rooted, debuggable, backup enabled.
6. For a backup, the extracted file and the path.

A screenshot of a file is weak; the token used against the API is strong.

## False-Positive Traps

- **The token is encrypted.** A value encrypted with a hardware-backed key is
  not plaintext storage.
- **The file is app-private and the device is not rooted.** A non-rooted
  device cannot read it; the finding needs a threat model.
- **The token is short-lived.** A 60-second token is lower than a refresh
  token.
- **The data is public.** A cached public page is not a leak.
- **The backup is disabled.** `allowBackup=false` and no iCloud backup.
- **The log is debug-only.** A release build may strip it.

## Impact Ceiling

This class reaches:

- Account takeover through a refresh token.
- PII exposure from a local database.
- Session persistence after logout if the token is not cleared.
- Cross-app data access through external storage.
- Backup extraction of the full app data.

It does not reach the server by itself. A token is the chain to the API.

Severity depends on the token and the data. A short-lived access token is
low; a refresh token or a password is high; a PII database is high; a
backup with both is critical.

A token that survives logout is a session-invalidation bug; pair it with the
API call that still works.

A token in a backup is a copy that survives a device wipe; that is a
persistence finding even if the device is not rooted.

A cached response with PII is a storage finding even if no token is present.

A token in a log is readable by any app with log access on older Android; on
newer versions, only the app's own log is visible.

## Chains

- **Token -> API takeover.** Use the token, then read the victim's data.
- **Refresh token -> persistence.** Refresh after the access token expires.
- **PII -> support takeover.** Use the data to pass a support check.
- **Backup -> offline analysis.** Extract the DB and find more tokens.
- **Clipboard -> other app.** A malicious app reads the copied token.

## Disclosed Anchors

- CWE-312: Cleartext Storage of Sensitive Information.
- CWE-522: Insufficiently Protected Credentials.
- CWE-922: Insecure Storage of Sensitive Information.
- OWASP MASVS-STORAGE: mobile storage requirements.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Encrypted storage.** The value is encrypted with a key in the keystore.
- **No backup.** `allowBackup=false`; `adb backup` returns nothing.
- **Root detection.** A rooted device is blocked; use a debug build.
- **Release build.** Logs are stripped and the app is not debuggable.
- **Token rotation.** The token is short-lived and bound to the device.
- **Keychain ACL.** The item requires biometric authentication.
- **Encrypted prefs.** The value is encrypted with a Keystore key.
- **No backup.** `allowBackup=false` and no iCloud backup.
- **Biometric.** The keychain requires a biometric unlock.
- **Release log.** The release build strips the log line.
- **Backup exclusion.** The app excludes the file from iCloud.
- **Encrypted DB.** SQLCipher or an encrypted Room DB.
- **Keychain bound.** The item is bound to the device and biometric.
- **No cache.** The app does not cache responses.
- **Redacted logs.** The release build logs only a request ID.
- **Token binding.** The token is bound to the device's keypair.
- **Short TTL.** The token expires before it can be reused.
- **Device attestation.** The API rejects a token from an unattested device.
- **Encrypted backup.** The user enabled an encrypted iTunes backup.
- **No clipboard.** The app never copies a secret.
- **Hardware key.** The token is sealed to the secure enclave.

## When Not to Use

- The app stores nothing sensitive.
- The data is encrypted with a hardware-backed key and the device is not
  rooted.
- The device is not in scope or the program excludes mobile testing.
- The token is a test token with no data.
- The only storage is a public cache.

## Tooling Details

`abe.jar` and the `sqlite3` CLI are NOT installed in this image (`adb`, Frida and
objection ship here); the first block is the Mode D procedure (needs a reachable
device), the second is what runs here.

```bash
# Mode D only: Android backup
adb backup -f app.ab -noapk com.example.app
# Extract the backup with abe.jar on the operator host (jar not shipped here)
java -jar abe.jar unpack app.ab app.tar
tar -xf app.tar

# Mode D only: Frida and iOS
frida -U -f com.example.app -l hook.js
objection -g com.example.app explore
ios keychain dump
ios nsuserdefaults get
```

```bash
# Shipped fallback (Mode S, this image): decode the APK and read the storage surface
apktool d base.apk -o base_decoded
grep -iE "allowBackup|debuggable" base_decoded/AndroidManifest.xml
jadx base.apk --no-res -d base_src
rg -n "SharedPreferences|openFileOutput|getExternalFilesDir|MODE_WORLD|setSharedPreferencesName" base_src

# Operator-supplied artifacts: parse with the Python standard library
python3 -c "import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);print([r for r in c.execute(\"select name from sqlite_master where type='table'\")])" app.db
python3 -c "import plistlib,sys;print(plistlib.load(open(sys.argv[1],'rb')))" Library/Preferences/com.example.app.plist
```

A debug build is easier to inspect. A release build may be non-debuggable and
encrypted; report the storage choice, not just the debug artifact.

## Tooling and Lab Setup

```bash
# Android, shipped: the base APK comes from the program or an operator pull
jadx base.apk --no-res -d base_src        # jadx CLI ships; jadx-gui does not
apktool d base.apk -o base_decoded
grep -iE "allowBackup|debuggable" base_decoded/AndroidManifest.xml

# Android, Mode D only: needs a reachable device
adb shell pm path com.example.app
adb pull /data/app/.../base.apk
adb shell run-as com.example.app ls -R

# iOS, Mode D only: needs a reachable device with a running frida-server
frida-ps -U
objection -g com.example.app explore
```

MobSF is operator-install only (not in this image) and its dynamic half still needs a
device; use a test device with a test account, and do not use a real user's phone.

## Detection Engineering

- A token issued to a device that later appears from a different ASN.
- A backup extraction event on a managed device.
- A rooted device accessing the app data.
- A log line with an `Authorization` header.
- A backup file created for the app.
- A rooted or jailbroken device accessing the container.
- A backup created by a user outside the device.
- A token used from two devices at once.
- A backup extracted on a workstation.
- A database file copied off the device.
- A keychain item accessed by an unexpected app.

## Remediation

- Store tokens in the Keychain (iOS) or EncryptedSharedPreferences/Keystore
  (Android).
- Disable backups for sensitive data; exclude files from iCloud.
- Never write tokens or PII to logs.
- Clear tokens on logout and on a new login.
- Avoid external storage for private data.
- Bind tokens to the device where the platform supports it.
- Encrypt the local DB if it stores PII.
- Exclude sensitive files from backups.
- Clear the clipboard after a copy.
- Add a storage review to the mobile release checklist.
- Use a debug-only log level for sensitive fields.
- Add a test that checks the prefs and the DB for tokens.
- Rotate tokens after a backup extraction is suspected.

## Case Shapes

- **Android prefs.** A refresh token is in `auth.xml`; `allowBackup=true`; a
  backup extracts it.
- **iOS UserDefaults.** A session token is in a plist included in an iCloud
  backup.
- **SQLite.** A chat app stores messages in plaintext; a rooted device reads
  the DB.
- **Logs.** A release build logs the `Authorization` header at debug level.
- **External storage.** An app writes a PDF to `/sdcard`; any app can read
  it.
- **iOS backup.** A token is in `UserDefaults` and included in iCloud.
- **WebView storage.** A token is in `localStorage`; the WebView is
  debuggable.
- **Clipboard.** A password manager copies a token; another app reads it.
- **Logcat.** A debug build logs the full request body.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Root detection | Debug build or Frida | The app is debuggable |
| Backup disabled | `run-as` on a debuggable build | Debug only |
| Encryption | Key extraction on a rooted device | Hardware-backed is harder |
| Log stripping | Debug build | Release differs |
| Keychain ACL | Biometric bypass on a rooted device | Device-dependent |

## Operator Checklist

Mode D unless the operator supplies the extracted artifacts. In this image, steps 2-6
shrink to the static pair: manifest `allowBackup`/`debuggable` plus the decoded-tree
grep, with everything device-side recorded as blocked.

1. Install the app on a test device.
2. List the app data and the backup flag.
3. Extract prefs, DB, and files.
4. Search for tokens and PII.
5. Test the token against the API.
6. Record the device, build, and path.
7. Test the token against the API.
8. Check whether the value is encrypted.
9. Check whether the token survives logout.
10. Record the exact file and field.
11. Check the backup and the logout behavior.
12. Record the storage type and the protection.
13. Check the cache and the logs separately.
14. Test the token before and after logout.
