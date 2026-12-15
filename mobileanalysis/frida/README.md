# Obsidra Frida hook library

Shipped Frida scripts for runtime instrumentation of authorized test builds.
They are embedded in the `obsidra/mobileanalysis/frida` Go package
(`go:embed`) so they travel with the binary; copy them out of the repo (or
extract via the package) to load with a Frida client. Loading is always
explicit — nothing here runs automatically.

## Scripts

| Script | Mode | What it does | When to use |
|---|---|---|---|
| `network-observer.js` | **Passive** | Logs `OBSIDRA_OBSERVE:{kind,url,method}` for every `java.net.URL.openConnection()` and OkHttp `Request.Builder.build()` call. No unpinning, no mutation, no body/header reads. | First look at a new target: which hosts/methods does the app actually build requests for? Safe to load on apps with pinning — traffic content stays encrypted, but the request *inventory* is visible. |
| `okhttp-unpin.js` | **Active** | No-ops every `okhttp3.CertificatePinner.check` overload and both Conscrypt `TrustManagerImpl.checkServerTrusted` overloads (empty list / void), accepts all `OkHostnameVerifier.verify` calls. | App uses OkHttp with pinning and you need its traffic in the recording proxy. Load in spawn mode (`frida -f`) before the first connection. |
| `trustmanager-unpin.js` | **Active** | Installs a permissive `X509TrustManager` into `SSLContext.init`, bypasses Conscrypt `TrustManagerImpl`, swallows `HttpsURLConnection.setDefaultHostnameVerifier`, accepts legacy Apache `AbstractVerifier`, and proceeds past WebView SSL errors. | Non-OkHttp stacks (HttpURLConnection, custom SSLContext, WebView-heavy hybrids). `okhttp-unpin.js` and this script may be loaded together. |

All scripts prefix their log lines (`OBSIDRA_OBSERVE:` / `OBSIDRA_UNPIN:`)
and end with a `{kind:"ready"|"unsupported", …}` summary so hook coverage is
auditable from the transcript alone. Every hook is individually guarded: a
missing class/method degrades to a `status:"unavailable"` line instead of
crashing the target process.

## Usage

frida-server must match the client version exactly (the platform resolves
this — see `mobile_ensure_device` with `bootstrap_frida=true`, which starts
a version- and hash-verified server on a private, random device port). The
running container does not contain this source directory, so `mobile_doctor`
exports the embedded scripts to `/app/data/mobile/frida-scripts/` and reports
their paths + sha256 under `frida_hooks`; use those paths in deployed runs:

```sh
# passive inventory only
frida -H host.docker.internal:<port> -f com.target.app \
  -l /app/data/mobile/frida-scripts/network-observer.js --no-pause

# OkHttp pinning bypass, then drive the app through the recording proxy
frida -H host.docker.internal:<port> -f com.target.app \
  -l /app/data/mobile/frida-scripts/okhttp-unpin.js --no-pause

# generic stack (HttpURLConnection / WebView)
frida -H host.docker.internal:<port> -f com.target.app \
  -l /app/data/mobile/frida-scripts/trustmanager-unpin.js --no-pause
```

Spawn mode (`-f`) matters for the unpinning scripts: pinning checks that ran
before attach stay decided. Use attach mode (`-U <pid>` / `-n <name>`) for
the passive observer when the app is already running.

## Evidence discipline

- **Observer output is diagnostic, not plaintext evidence.** It proves the
  app *constructed* a request for a URL with a method — never what body or
  headers were sent, nor any response. URLs may embed query tokens or IDs:
  redact before quoting in a report. Traffic content belongs to the
  recording proxy, not to this script.
- **Unpinning scripts change what they measure.** Traffic captured after an
  unpin hook is evidence about the API behind the app, not about the app's
  TLS validation. Report pinning/validation posture from static analysis
  (`network_security_config.xml`, `CertificatePinner` usage in the decompiled
  tree); report "endpoint X is reachable through the proxy after unpinning"
  only as a testing method, never as a finding by itself.
- **Active hooks are detectable.** A hardened app may refuse to run (or
  behave differently) under instrumentation. Record the control — the same
  flow without the hook — before claiming hook-observed behavior is app
  behavior.
- Instrument only the engagement's build and accounts; hook transcripts live
  in the task work directory with secrets redacted to shapes/lengths.

## Provenance

`network-observer.js` is ported from Biaz
(`internal/platform/defaults/network-observer.js`), prefix renamed
`BAIZ_OBSERVE` → `OBSIDRA_OBSERVE`. The unpinning scripts use the standard
public Frida patterns (generic overload hooking for `CertificatePinner` /
`TrustManagerImpl`, `registerClass` permissive trust manager for
`SSLContext.init`) written for this library.
