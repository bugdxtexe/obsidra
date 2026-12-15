---
name: mobile-runtime-instrumentation
category: tooling
aliases: ["frida", "objection", "android-instrumentation", "ios-instrumentation", "runtime-hooking"]
description: Use when an authorized Android or iOS build is available on a test device and traffic, storage, or crypto must be observed at runtime - Frida hooking, objection workflows, TLS-unpinning, and keylog/keystore interception with scope discipline
depends_on: []
---

# Mobile Runtime Instrumentation

Static analysis tells you what the app *contains*; runtime instrumentation
tells you what it *does* with your input and your secrets. The full reversing ladder (static modes, framework extraction, device prerequisites and
fallbacks) is owned by **mobile-app-reversing**; this skill covers the runtime session itself.
On an authorized
test device with the engagement's build, hook the process: watch TLS keys
leave the keystore, watch pinning checks succeed or fail, watch token storage
writes, and watch the hidden request-signing step no proxy ever sees. This
skill is the tooling playbook and the discipline; the vulnerability classes
it feeds (`mobile-api`, `mobile-local-storage`, `authentication-jwt`) own the
findings themselves.

## Capability Gate (read before planning)

The host clients ship in this image; everything in it is nevertheless the device
run the mobile skills call Mode D (the static-only mode they call Mode S is the
fallback ladder below), because the device side does not ship. Two prerequisites
must both hold, or the work is blocked:

1. **A reachable device.** Either an operator-supplied device exposed over the
   network (`frida -H <host>:<port> -f <bundle>`, with the operator running a
   matching `frida-server` on the device), or a real device allocated from the
   `mobile` MCP remote fleet (billed, and only after the operator approves the
   allocation). `adb` ships in this image, but there is no local device, emulator
   or USB bridge.
2. **A Frida client on the host.** `frida`, `frida-ps`, `frida-tools` and
   `objection` ARE installed in this image (the pinned `frida` 17.31.1 /
   `frida-tools` / `objection` pip packages) — no install or egress is needed. The
   client version must still match `frida-server` on the device, and that
   device-side server is an opt-in bootstrap, not part of the image.

When either is missing, record the verdict and take the static fallback ladder: do
not write a hook step you cannot run.

```text
blocked: no reachable device or no running frida-server on it -
runtime instrumentation not run; static analysis only
```

## Static Fallback Ladder (when the gate is blocked)

1. `decompilers`: `jadx`/`apktool` on the APK, `unzip` + `jadx` on a JAR/AAR, for the
   class map and the framework seams the hook step would have enumerated.
2. `binutils`: `strings`, `objdump -T`, `readelf -d` on the `.so` files for exported
   JNI symbols and crypto libraries (no decompiler, no debugger, no runtime state).
3. `traffic_search`/`traffic_get`: what the app actually sent, from recorded traffic;
   a captured signing input or an unpinned endpoint needs no hook.
4. `mobile-api` and `mobile-local-storage`: the class questions a hook would answer
   are often answerable from a decoded tree plus the server side.

Only the static steps may be claimed as coverage. Anything that needed the device
stays "not tested: no device" in facts and in the closing summary.

## Preconditions

- An authorized build (the engagement's app, a lab build, or your own test
  app) on a rooted Android emulator/device or jailbroken/developer-mode iOS
  device the engagement provides.
- The device runs inside the engagement scope: instrumentation output is
  reconnaissance on *your* session of the app, never on other users.
- Frida server (matching version) on the device (device-side opt-in bootstrap);
  `frida-tools` and objection ship on the host in this image (see the capability
  gate above), and objection wraps the common flows. Treat the rest of this file as
  the procedure for a gated Mode D run.

## Workflow

### 1. Attach and enumerate

```
# Gate passed only: reachable device with a matching frida-server running
frida-ps -Ua                      # list running apps on the device
objection -g com.target.app explore
```

In the objection REPL: `android hooking list classes`,
`ios hooking list classes`, search for the classes that matter:
`*Pin*`, `*Certificate*`, `*SSL*`, `*KeyStore*`, `*Token*`, `*Sign*`,
`*Encrypt*`, and the app's own namespace (`com.target.*`). The class map is
the menu of what to hook.

### 2. TLS unpinning

```
objection -g com.target.app explore
> android sslpinning disable      # or: ios sslpinning disable
```

Then route the device through the platform's recording proxy and confirm the
app's traffic appears (`traffic_search` after use). When the generic bypass
fails (custom pinning, a second layer), hook the specific check:

```
frida -U -f com.target.app -l unpin.js --no-pause
```

Write `unpin.js` against the enumerated class (override the verify method to
return true) — or start from the shipped scripts below. The finding this
produces is the traffic visibility itself —
and any *unpinned* endpoint you discover (certificate pinning absent on some
hosts) is its own reportable observation.

### Shipped hook library (`mobileanalysis/frida/`, exported at `/app/data/mobile/frida-scripts/`)

These scripts ship embedded in the binary (no download needed). The running
container does not contain the repo source tree, so the platform exports them to
`/app/data/mobile/frida-scripts/` and reports paths + sha256 under
`mobile_doctor.frida_hooks` (and in the `mobile_ensure_device` reply when
`bootstrap_frida=true`). Load the exported paths directly. Full guidance:
`mobileanalysis/frida/README.md`.

Capture wiring is a separate `mobile_doctor.capture` block: `expected` is
configuration, `observed` is the live `adb reverse --list` /
`settings get global http_proxy` answer for connected devices, and
`agent_reported.proxy_relay` is the device-agent's own `/health` report. A hook
that unpins only makes traffic observable; it does not verify the proxy wiring —
check the observed fields before claiming traffic reached the recorder.

| Script | Mode | Use it for |
|---|---|---|
| `network-observer.js` | **Passive** | Request inventory: logs `OBSIDRA_OBSERVE:` {url, method} for `URL.openConnection()` and OkHttp `Request.Builder.build()` calls. No unpinning, no bodies/headers. |
| `okhttp-unpin.js` | **Active** | OkHttp apps: bypasses `CertificatePinner.check` + `TrustManagerImpl.checkServerTrusted` + `OkHostnameVerifier` for MITM capture. |
| `trustmanager-unpin.js` | **Active** | Generic stacks: permissive `X509TrustManager` into `SSLContext.init`, Conscrypt bypass, hostname-verifier swallow, WebView SSL-error proceed. |

`frida-server` comes from the opt-in bootstrap: `mobile_ensure_device` with
`bootstrap_frida=true` installs a version-matched (client 17.31.1), SHA256-verified
server in a private per-device dir on a random device port (never the shared
27042 server) and reports `host.docker.internal:<port>` plus
version/sha256/dir in the bootstrap result. Typical run:

```
frida -H host.docker.internal:<port> -f com.target.app \
  -l /app/data/mobile/frida-scripts/network-observer.js --no-pause    # passive first
frida -H host.docker.internal:<port> -f com.target.app \
  -l /app/data/mobile/frida-scripts/okhttp-unpin.js --no-pause        # or trustmanager-unpin.js
```

Spawn mode (`-f`) for the unpinning scripts, before the first connection.
Evidence discipline: observer output is **diagnostic only** (which URLs the
app built requests for — redact query tokens; never plaintext evidence);
traffic after an unpin script proves things about the API behind the app,
never about its TLS posture — pinning findings come from static analysis.

### 3. Watch the hidden calls (signing, crypto, tokens)

Hook the crypto and storage seams and log arguments/results to the task work
directory:

| Hook seam | What it reveals | Class fed |
|---|---|---|
| `javax.crypto.Cipher.doFinal` / `CCCrypt` | Plaintext before/after encryption: token contents, PII | `cryptographic-weaknesses`, `authentication-jwt` |
| `Mac.doFinal` (HMAC) | The signing input and key material for request signing | `request-signing-replay` |
| `KeyStore`/`SecureKeyChain` get/set | What secrets are stored and under which alias | `mobile-local-storage` |
| `SharedPreferences`/`UserDefaults` writes | Token/flag storage (persisted session state) | `mobile-local-storage` |
| OkHttp/URLSession request builders | Full outbound requests incl. headers no proxy saw | `mobile-api` |
| Root/jailbreak/integrity checks | The tamper-detection surface (and its bypassability) | hygiene/report as defense observation |

objection shortcuts: `android hooking watch class_method <m> --dump-args
--dump-return`, `ios hooking watch ...`; for bulk capture use a small Frida
script per seam rather than dozens of REPL commands.

### 4. Reproduce the server-visible behavior

Every hook discovery becomes a *server-side* test through the proxy: the
signing input you captured lets you forge/replay requests; the token storage
format tells you which leak class applies; the plaintext before encryption
shows what a `insecure-file-uploads`-style export would carry. The device is
the microscope; the findings live on the API side.

## Scope and Safety Discipline

- Instrument only the engagement's build and accounts; hooks run in *your*
  session. Keylog-style hooks on password fields are legitimate for your own
  test account login — the captured artifact is your password and must be
  redacted from reports.
- Frida scripts and hook logs live in the task work directory; referenced by
  findings as evidence pointers.
- Dumping class internals of third-party SDKs is fine; publishing their
  internals is not — findings quote only what the target app does with them.
- Root/jailbreak detection bypass evidence is reported as a *defense*
  observation (detection bypassable) rather than a vulnerability by itself.

## Proof Minimum

- The hook transcript: the seam, arguments/results logged (secrets redacted
  to shapes/lengths in the report body).
- The downstream server-side effect, reproduced through the proxy and bound
  as a finding (e.g., replayed signed request accepted with the captured
  signature input).
- The control: the same flow without the hook showing nothing (proves the
  hook captured app behavior, not framework noise).

## Common Failures and Fixes

| Symptom | Cause | Fix |
|---|---|---|
| App crashes on attach | Anti-tamper on Frida server port/name | Rename server binary, use `frida-server -l 127.0.0.1` + adb reverse, or spawn-mode `-f` with early hook |
| sslpinning disable no effect | Custom pinning implementation | Enumerate and hook the specific class; check native pinning (BoringSSL hooks) |
| No classes found | Obfuscated names (ProGuard/R8) | Hook by framework seams instead; strings/`strings.xml` and native-lib enumeration to find the real names |
| Hooks fire but arguments unreadable | Non-serializable objects | Dump `.toString()`/byte lengths; hook the seam one layer up |
| Emulator detected by app | Integrity checks | Engagement-provided physical test device; report detection as defense observation if it blocks testing |

## Chains

Per `chain-building` per class: captured signing input →
`request-signing-replay`; observed token storage → `mobile-local-storage` →
export/backup leak classes; unpinned endpoint → direct API testing
(`mobile-api`); plaintext pre-encryption → `cryptographic-weaknesses` when
the cipher/mode misuse is the finding.

## Related Skills

- `mobile-api` (the server-side surface this uncovers)
- `mobile-local-storage` (storage findings the hooks reveal)
- `request-signing-replay` (signing-input payoff)
- `android-exported-components`, `android-dast-sast` (the static siblings)
