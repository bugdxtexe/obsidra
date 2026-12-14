---
name: android-exported-components
category: vulnerabilities
aliases: ["android_exported_component", "android_intent", "exported_activity"]
description: Exported Android activities, services, receivers, and providers reachable by other apps
depends_on: []
---

# Android Exported Components

Android components are exported when other apps can start them. An exported
activity with no permission, an exported service that returns data, or an
exported content provider with a path traversal is a local attack surface with
the app's permissions. The bug is in the manifest and the component's input
handling, not in the network.

## When This Applies

Use this file when any of these are true:

- The app has an `AndroidManifest.xml` with `android:exported="true"`.
- A deep link or an intent filter launches an internal screen.
- A content provider is exported without a permission.
- A broadcast receiver is exported and trusts the intent extras.
- A service is exported and binds to any caller.
- The app uses pending intents or task affinity.
- The target SDK is below 31 and the component lacks an explicit `exported`.

## Mechanics and Parser Model

The manifest declares components:

```xml
<activity android:name=".AdminActivity" android:exported="true">
  <intent-filter>
    <action android:name="android.intent.action.VIEW"/>
    <category android:name="android.intent.category.DEFAULT"/>
    <data android:scheme="myapp" android:host="admin"/>
  </intent-filter>
</activity>
```

`android:exported` defaults to true when the component has an intent filter
and to false otherwise (for target SDK 31+, it must be explicit). A component
with `android:permission` requires the caller to hold that permission;
without it, any app can invoke.

Component risks:

| Component | Risk |
| --- | --- |
| Activity | Launch internal screens, bypass auth, UI hijack |
| Service | Bind and call methods, leak data |
| Receiver | Forge broadcasts, trigger privileged actions |
| Provider | Query or write data, path traversal |
| PendingIntent | Redirect a privileged action to another component |

Intent redirection is the common chain: an exported activity takes an
`Intent` extra and starts it with the app's identity, letting the attacker
reach a non-exported component.

Manifest extraction:

- `apkanalyzer manifest print app.apk`
- `aapt dump xmltree app.apk AndroidManifest.xml`
- `jadx-gui app.apk` and inspect the manifest
- `adb shell dumpsys package com.example` for the installed components
- `drozer` for exported components and permissions

Look for `exported`, `permission`, `intent-filter`, `grantUriPermissions`,
and `taskAffinity`. A component without a permission and with an intent
filter is the first candidate.

Task hijacking is the UI variant. An activity with `taskAffinity` matching
another app's task can be inserted into the back stack, so the user sees a
fake screen on top of the real app. It requires `allowTaskReparenting` or a
matching affinity and is most useful for phishing.

## Target Signals

- `android:exported="true"` on a component with no permission.
- A deep link that opens an admin or a debug screen.
- A provider with `android:grantUriPermissions="true"`.
- A receiver listening for a custom action.
- An activity that reads `getIntent().getParcelableExtra("intent")`.
- A task affinity that allows task hijacking.
- A WebView with `setJavaScriptEnabled(true)` and a JavaScript bridge.

## Probes

Use a test device or emulator with a debug build. Do not test a production
user's device.

| Probe | Command / intent | Control | What it proves |
| --- | --- | --- | --- |
| Exported activity | `adb shell am start -n pkg/.Activity` | non-exported component | The screen is reachable |
| Deep link | `adb shell am start -d "myapp://admin"` | normal link | The route bypasses auth |
| Exported service | `adb shell am startservice -n pkg/.Service` | non-exported | The service runs |
| Receiver | `adb shell am broadcast -a pkg.ACTION` | protected action | The receiver trusts the broadcast |
| Provider query | `adb shell content query --uri content://pkg/...` | own data | The provider leaks data |
| Provider traversal | `content://pkg/../../files` | normal path | Path traversal |
| Intent redirection | extra `{"intent": ...}` | no extra | The app starts a protected component |
| Pending intent | craft a mutable pending intent | immutable | The intent is hijackable |

`adb` and `drozer` are the standard tools; a rooted device is not required
for exported components.

Test plan:

1. Extract the manifest and list exported components.
2. Launch each exported activity with `am start`.
3. Query each provider with `content query`.
4. Send a broadcast to each receiver.
5. Test intent redirection through any activity that accepts an Intent extra.
6. Verify the protected data or action, then stop.

## Payload Variants

```bash
adb shell am start -n com.example/.AdminActivity
adb shell am start -a android.intent.action.VIEW -d "myapp://admin?debug=1"
adb shell am startservice -n com.example/.SyncService
adb shell am broadcast -a com.example.ACTION_RESET
adb shell content query --uri content://com.example.users
adb shell content query --uri content://com.example/../../files
```

Intent redirection:

```java
Intent next = getIntent().getParcelableExtra("next");
startActivity(next);
```

```bash
adb shell am start -n com.example/.ProxyActivity \
  --es next "intent:#Intent;component=com.example/.AdminActivity;end"
```

Pending intent:

```java
PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE)
```

## Deployment Matrix

| Target SDK | Export default | Practical difference |
| --- | --- | --- |
| < 31 | True with intent filter | Many components are exported implicitly |
| 31+ | Must be explicit | The manifest is clearer; redirection remains |
| Android 12+ | Pending intent mutability | `FLAG_MUTABLE` requires a reason |
| Android 13+ | Notification permissions | Less relevant to export |
| Android 14+ | Implicit intent restrictions | Some redirection paths change |

## Proof Minimum

A triager accepts this class only with:

1. The manifest snippet and the component name.
2. The `adb` command or the intent that reaches it.
3. The screen, data, or action the caller should not reach.
4. A control with a non-exported component.
5. The app version and target SDK.
6. For a provider, the query and the rows returned.

A component that opens but shows no protected data is low. Show the auth
bypass or the data.

## False-Positive Traps

- **The component is public by design.** A launcher activity or a share
  target is exported intentionally.
- **A permission is enforced.** The caller lacks it and the component
  rejects; that is the control.
- **The screen checks auth.** The activity opens but redirects to login; the
  bypass is not there.
- **The data is the tester's.** A provider row for the test account is not a
  leak.
- **The build is debuggable.** A debug-only export may not exist in release.
- **The intent is not reachable.** A deep link that requires a signature or a
  verified app link is protected.

## Impact Ceiling

This class reaches:

- Authentication bypass into internal screens.
- Data access through an exported provider or service.
- Privileged actions through a receiver or a service.
- Intent redirection to non-exported components.
- Task hijacking and UI spoofing.

It does not reach the server by itself. A local bypass that exposes a token
can become account takeover; prove the token and the server action.

Severity depends on the component. A debug screen with no data is low; an
admin action is high; a provider that leaks a token is critical. State the
component, the intent, and the data.

## Chains

- **Exported activity -> auth bypass.** Open the admin screen, then perform
  an action.
- **Provider traversal -> file read.** Read app-private files, including
  tokens.
- **Receiver -> privileged action.** Forge a broadcast that resets a password
  or grants a role.
- **Intent redirection -> non-exported component.** The proxy activity starts
  the protected one.
- **WebView bridge -> local file read.** JavaScript calls a bridge that reads
  a file.

## Disclosed Anchors

- CWE-926: Improper Export of Android Application Components.
- CWE-927: Use of Implicit Intent for Sensitive Communication.
- OWASP MASTG: Android component export and intent redirection tests.
- Android documentation: `android:exported` and intent filters.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Permission.** The component requires a signature permission the caller
  lacks.
- **Auth check.** The screen redirects to login.
- **Release build.** The export is debug-only.
- **App link verification.** The deep link requires a verified domain.
- **Provider path.** The provider sanitizes the path and rejects traversal.
- **Pending intent immutable.** The hijack fails.
- **Signature permission.** The caller cannot hold it.
- **App link verification.** The domain is verified and the link is protected.
- **Release manifest.** The export exists only in a debug build.
- **Task affinity.** The activity does not join another app's task.

## When Not to Use

- The component is intentionally public and exposes no protected data.
- The app is not installed on a test device and no APK is available.
- The program excludes mobile or local testing.
- The component is protected by a signature permission and a verified link.
- The provider enforces a permission and a path allowlist.
- The only component is a launcher activity.
- The target device is a production user's phone.
- The app has no exported components and no deep links.
- The program excludes mobile or local testing.
- The component is protected by a signature permission and a verified link.
- The provider enforces a permission and a path allowlist.

## Detection Engineering

- An exported component with no permission.
- A deep link that opens an admin screen.
- A provider query with a traversal path.
- A receiver that trusts an intent extra.
- A pending intent with `FLAG_MUTABLE`.
- A WebView with a JavaScript bridge.

## Remediation

- Set `android:exported="false"` unless needed.
- Require a signature permission for exported components.
- Validate intent extras and paths.
- Use immutable pending intents.
- Disable JavaScript bridges.
- Add a component-export test.

## Tooling and Lab

```bash
adb shell am start -n com.example/.AdminActivity
adb shell content query --uri content://com.example/../../files
adb shell am broadcast -a com.example.ACTION
```

Use a test device and a debug build.

## Case Shapes

- **Activity.** An admin screen is exported.
- **Provider.** A traversal reads app-private files.
- **Receiver.** A forged broadcast resets a password.
- **Redirection.** A proxy activity starts a protected component.
- **Pending intent.** A mutable intent is hijacked.

## Operator Checklist

1. Extract the manifest.
2. List exported components.
3. Launch each activity.
4. Query each provider.
5. Send a broadcast.
6. Record the data or action.

## Variant Notes

- **Public by design.** A launcher is not a finding.
- **Permission.** A signature permission is the control.
- **Auth check.** A redirect to login is the control.
- **Release build.** A debug export may not ship.
- **App link.** A verified link is the control.

## Evidence Details

- The manifest snippet.
- The adb command.
- The screen or data.
- The control component.
- The app version and SDK.

## Component Review

- Which components are exported?
- Do they have a permission?
- Do they check auth?
- Do they validate extras?
- Do they accept a path?
- Do they start another intent?

## Provider Review

- Is the provider exported?
- Is there a permission?
- Is the path normalized?
- Is `grantUriPermissions` set?
- Is the data scoped?

## Final Checks

- The component is not public.
- The permission is enforced.
- The auth check is present.
- The path is normalized.
- The intent is immutable.

## Remediation Examples

```xml
<activity android:name=".AdminActivity" android:exported="false"/>
```

```xml
<provider android:exported="false" android:grantUriPermissions="false"/>
```

## Lab Notes

Use a test device and a debug build. Launch the component and query the
provider.

## Field Notes

- A launcher is not a finding.
- A signature permission is a control.
- A login redirect is a control.
- A debug export may not ship.
- A verified app link is a control.

## Limits

- One protected screen is enough.
- One data read is enough.
- One token is enough.

## Final Checklist

- The component is not public.
- The permission is enforced.
- The auth check is present.
- The path is normalized.
- The intent is immutable.
- The release manifest is checked.
- The app link is verified.

## Evidence

- The manifest snippet.
- The adb command.
- The screen or data.
- The control component.
- The app version and SDK.
- A launcher is not a finding.
- A signature permission is a control.
- A login redirect is a control.
- A debug export may not ship.
- A verified link is a control.
- A provider read is the impact.
- A token is the impact.
- A release manifest is the test.
- A launcher is not a finding.
- A signature permission is a control.
- A login redirect is a control.
- A debug export may not ship.
- A verified link is a control.
- A launcher is not a finding.
- A signature permission is a control.
- A launcher is not a finding.
- A signature permission is a control.
