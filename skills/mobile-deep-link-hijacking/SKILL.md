---
name: mobile-deep-link-hijacking
aliases: ["mobile-deep-link-hijacking", "deeplink", "deep_link"]
category: vulnerabilities
description: Mobile deep link and URL scheme hijacking — custom URL scheme parameter injection, intent hijacking, universal link takeover, and deferred deep link exploitation
depends_on: []
---

# Mobile Deep Link & URL Scheme Hijacking

Deep links bridge the web and native mobile apps. A URL like `myapp://profile/123` opens the app directly to a specific screen. Every deep link parameter is an entry point that bypasses the app's normal UI validation layer. These are systematically undertested and have produced Critical-severity findings at every major tech company.

## Attack Surface

### Deep Link Types

| Type | Example | Platform |
|------|---------|----------|
| Custom URL scheme | `myapp://open?file=xyz` | iOS + Android |
| Universal Links (iOS) | `https://app.example.com/path` | iOS |
| App Links (Android) | `https://app.example.com/path` | Android |
| Intent URLs (Android) | `intent://scan/#Intent;scheme=myapp;...` | Android |
| Chrome Intents | `intent://host#Intent;package=com.app;scheme=myapp;end` | Android |
| Firebase Dynamic Links | `https://app.page.link/xyz` | Cross-platform |
| Branch / Adjust links | `https://app.adjust.com/xyz` | Cross-platform |
| Deferred deep links | Same as above but with install fallback | Cross-platform |

### Where Deep Links Appear

- **Other apps**: App A opens App B via deep link → App B processes the link
- **Web pages**: `window.location = "myapp://..."` or `<a href="myapp://...">`
- **Push notifications**: Notification payload contains deep link destination
- **SMS / email**: Password reset → deep link → app opens to reset screen
- **QR codes**: Scan → deep link → app opens
- **NFC tags**: Tap → deep link → app opens
- **Clipboard**: App reads clipboard for deep link on foreground
- **App Shortcuts / Siri Shortcuts**: Predefined deep link actions

## Vulnerability Classes

### 1. Parameter Injection

Parameters in deep links reach native code directly:

```
myapp://profile/view?userId=123           → opens profile 123
myapp://profile/view?userId=../../admin   → path traversal in user ID
myapp://profile/view?userId=1 OR 1=1      → SQL injection if userId hits database
myapp://webview?url=https://evil.com      → open arbitrary URL in WebView
myapp://redirect?target=javascript:alert(1) → JS execution in WebView
```

**Testing methodology**:
1. Enumerate all deep link schemes: decompile app, search for URL schemes in AndroidManifest.xml / Info.plist
2. Map each scheme + path to its handler function
3. Test each parameter for: path traversal, SQL injection, XSS (if rendered in WebView), command injection (if passed to shell)
4. Test boundary values: empty, null, MAX_INT, negative, unicode, special characters

### 2. Intent Hijacking (Android)

When an app declares an intent filter but doesn't restrict the source:

```xml
<!-- AndroidManifest.xml — VULNERABLE (no source restriction) -->
<intent-filter>
    <action android:name="android.intent.action.VIEW"/>
    <data android:scheme="myapp" android:host="*"/>
</intent-filter>

<!-- SAFE: requires package verification -->
<intent-filter>
    <action android:name="android.intent.action.VIEW"/>
    <data android:scheme="myapp" android:host="verified.example.com"/>
</intent-filter>
```

**Attack**: Malicious app on the device sends a crafted intent to the target app → target app processes it as if from a trusted source.

```java
// Malicious app sends intent to target app
Intent intent = new Intent(Intent.ACTION_VIEW);
intent.setData(Uri.parse("myapp://transfer?to=attacker&amount=1000"));
intent.setPackage("com.target.app");
startActivity(intent);
```

### 3. Universal Link / App Link Takeover

Universal Links (iOS) and App Links (Android) verify domain ownership via `apple-app-site-association` or `assetlinks.json`. Bypass techniques:

**Subdomain takeover**:
```
app.example.com CNAME → unclaimed S3 bucket
→ Host apple-app-site-association on the S3 bucket
→ iOS validates the link → attacker's content opens as if from the real app
```

**Path confusion**:
```
Apple validates: https://app.example.com/path/*
But the app handles: https://app.example.com/deep/path?bypass=1
→ Attacker claims /deep/ subpath
```

**Downgrade to URL scheme**:
```
If Universal Link fails (no network, AASA not cached), app falls back to custom URL scheme
→ Attacker forces fallback → injects via URL scheme parameters
```

### 4. Deferred Deep Link Vulnerabilities

Deferred deep links (Firebase Dynamic Links, Branch) store the deep link destination and deliver it after app install:

```
User clicks: https://app.page.link/xyz?deep_link=myapp://malicious
→ User doesn't have app installed → Play Store / App Store
→ User installs app → app opens → receives stored deep link
→ App processes myapp://malicious in post-install context
```

**Attack**: The deep link payload is stored server-side and delivered after install. If the app doesn't re-validate the link in the post-install context:
- Link carries payment token from pre-install context → used post-install
- Link carries referral code → attribution fraud
- Link carries malicious parameters → executed in fresh-install context (which may have different auth state)

### 5. WebView Deep Link Routing

When deep links route to a WebView:

```
myapp://browser?url=https://evil.com&showNavBar=false
→ App opens WebView to https://evil.com
→ URL bar hidden (showNavBar=false)
→ User thinks they're in the native app
→ Phishing paradise
```

**WebView JavaScript interface exposure**:
```
myapp://webview?url=https://evil.com&javascriptEnabled=true
→ Attacker's page loads with JS interface methods from the app
→ Attacker calls native functions via JS bridge
```

### 6. Clipboard-Based Attacks

Apps that read deep links from clipboard:

```swift
// iOS — app reads clipboard on foreground
let clipboard = UIPasteboard.general.string
if let url = URL(string: clipboard ?? ""), url.scheme == "myapp" {
    handleDeepLink(url)
}
```

**Attack**: Set clipboard to `myapp://malicious` → victim opens app → app processes clipboard content as deep link.

## Discovery and Enumeration

### From APK/IPA

**Android (APK)**:
```bash
# Decompile
apktool d target.apk -o extracted/

# Find URL schemes in AndroidManifest.xml
grep -r "android:scheme" extracted/AndroidManifest.xml

# Find intent filters
grep -r "<intent-filter>" extracted/AndroidManifest.xml

# Find deep link handling code
grep -rn "getData\|getStringExtra\|getQueryParameter\|intent.data\|onNewIntent" extracted/smali/
```

**iOS (IPA)**:
```bash
# Check Info.plist for CFBundleURLSchemes
plutil -p Payload/App.app/Info.plist | grep -A5 CFBundleURLSchemes

# Find associated domains (Universal Links)
plutil -p Payload/App.app/Info.plist | grep -A5 com.apple.developer.associated-domains
```

### From Web Presence

- Check `apple-app-site-association` at `/.well-known/apple-app-site-association`
- Check `assetlinks.json` at `/.well-known/assetlinks.json`
- Search for app deep link documentation on target's website
- Check app store descriptions for deep link examples

## Testing Methodology

### Phase 1: Scheme Discovery
- [ ] Custom URL schemes from app manifest
- [ ] Universal Link / App Link domains
- [ ] Firebase / Branch / Adjust deep link formats
- [ ] Intent URLs specific to the app

### Phase 2: Handler Mapping
For each scheme+host+path combination found:
- [ ] Which Activity / ViewController handles it?
- [ ] What parameters does it expect?
- [ ] What does it DO with those parameters? (database query? WebView load? file open? API call?)

### Phase 3: Parameter Fuzzing
For each parameter:
- [ ] Path traversal: `../`, `..%2F`, `..\`, encoded variants
- [ ] URL schemes: `javascript:`, `data:`, `file:`, `tel:`, `sms:`
- [ ] SQL injection: `'`, `"`, `OR 1=1`, `UNION SELECT`
- [ ] Command injection: `;`, `|`, `$(...)`, backticks
- [ ] XSS payloads (if rendered in WebView): `<script>`, `<img onerror>`
- [ ] Null/empty, boundary, and overflow values

### Phase 4: Cross-App Testing
- [ ] Can another app on the device trigger the deep link?
- [ ] Can a web page trigger it without user interaction?
- [ ] Can a push notification trigger it?
- [ ] Is the source of the deep link verified?

### Phase 5: Post-Install / Deferred Testing
- [ ] Test deep link in fresh install context
- [ ] Test deep link after app data clear
- [ ] Test deep link in logged-out vs logged-in state
- [ ] Test whether pre-install parameters persist to post-install

## Validation

- **Parameter injection confirmed**: Malicious parameter value reaches sensitive handler
- **Unauthorized action triggered**: Deep link performs action without user consent
- **Cross-app source spoofed**: Another app successfully impersonates trusted deep link source
- **Universal Link bypassed**: Attacker-controlled domain validated as Universal Link
- **Deferred link exploited**: Pre-install payload delivered and executed post-install

## Impact

- Account takeover (deep link auto-logs in with attacker parameters)
- Payment/transaction fraud (deep link with modified payment parameters)
- WebView phishing (deep link opens attacker URL in app's trusted WebView)
- Native code execution (deep link parameter reaches shell/exec)
- Cross-app data theft (intent hijacking steals data from target app)
- Privacy violation (clipboard-deep-link reveals app opens attacker's URL)

## Pro Tips

1. Decompile the app and grep for `getQueryParameter`, `getStringExtra`, `intent.getData` — these are the deep link handler entry points
2. Test Universal Link fallback behavior — that's where custom URL scheme injection happens
3. The clipboard reading pattern is increasingly common and almost never validated
4. Firebase Dynamic Links store the deep link on Google's servers — test whether the link survives sanitization there
5. Test deep links from background, foreground, killed, and fresh-install app states — each has different auth and initialization
6. Android's `intent://` scheme in Chrome bypasses chooser dialogs — higher impact than standard deep links
7. Check if `getQueryParameter` values flow into `webView.loadUrl()` — that's direct XSS in the app's WebView context
8. iOS 14+ clipboard access notifications make clipboard-based attacks noisier, but most users dismiss the notification without reading
