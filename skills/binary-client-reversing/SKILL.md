---
name: binary-client-reversing
category: methodology
description: "Binary-client reversing: triage a shipped binary in Go, Rust, .NET, JAR/WAR or Electron form in minutes with strings and binutils, recover endpoints, versions, secrets, flags and protocol facts, and record an honest stop verdict when HTTP surface mapping is cheaper."
aliases: ["binary-triage", "go-binary-reversing", "rust-binary-reversing", "dotnet-assembly-triage", "desktop-client-reversing", "native-client-reversing"]
depends_on: [decompilers, advisory-evaluation]
---

# Binary Client Reversing

A shipped binary is a distribution channel: it carries the hosts, secrets, contracts and
version pins the web client leaks, plus endpoints the web client never calls. The goal is
recovering the protocol or signing scheme, fingerprinting versions for advisory pivots, or
finding hardcoded secrets, then proving a server-side effect. Triage decides in minutes
whether the artifact repays reversing; most do not.

## When to Use

- The program publishes a desktop client, CLI, agent or plugin that is in scope.
- The web surface is mapped but a host, path, version or header appears only in a binary.
- An embedded component needs an advisory pivot, or a proprietary wire protocol, framing or
  signing scheme must be named before it can be tested.

## When Not to Use

- It is a thin WebView, Cordova or Electron shell around the same web app: map the HTTP
  surface directly.
- The program scopes a host or API only: take endpoints once, then test HTTP authorization.
- It is third-party code with no target-specific constants, an APK, IPA or mobile `.so`
  (`mobile-app-reversing`), or packed past what this image can unpack.

## Inputs

- Program scope plus the artifact, its source URL and `sha256`, recorded with `record_fact`.
- One captured exchange from the same client when one exists (`traffic_search`,
  `traffic_get`, `traffic_blob`); without a recording every protocol claim is a hypothesis.
- The supported client version, so a fingerprint binds to a real deployment.
- Tool reality: `binutils`, `unzip`, `python3`, `node`, `java`, `jadx` 1.5.1 and `rg` are
  here; the Go toolchain, `ghidra`, `radare2`/`rizin`, .NET SDK and ILSpy/dnSpy, `otool`,
  `protoc`, `grpcurl`, `wabt`, `upx`/`binwalk` are absent, each needing a fallback or a
  blocked verdict.

## Step 1 - Triage in Minutes

One artifact, one verdict. Command detail, language fingerprints and parser snippets are in
`references/binary-triage.md`.

Identify (0-2 min): `xxd -l 64`, then `readelf -h` for ELF, `objdump -p` for PE,
`unzip -l` for a ZIP-shaped artifact (JAR, WAR, APK, IPA, `.crx`), a header read for asar.
Record kind, size, architecture and symbol state.

Name the language (2-6 min) from markers that survive: Go buildinfo magic
(`\xff Go buildinf:`), `go1.` strings, gopclntab; Rust `.comment` with `rustc`,
`panicked at`, `_ZN...17h`; .NET PE with a CLR directory and `BSJB`; JAR/WAR
`META-INF/MANIFEST.MF`; Electron `resources/app.asar`. A nonzero `strings | rg -c '::'` count means it was
not virtualized.

Recover build facts (6-10 min). The Go toolchain is absent, so `go version -m` and GoReSym
are operator-environment only; in image, a `python3` parse of the buildinfo blob returns
module path, dependency lines and flags for Go 1.18+. For .NET, `deps.json`, config files
and metadata strings are the in-image facts; C# recovery is blocked here.

Decide (10-15 min): continue when buildinfo or symbols name an in-scope host, path, service
package or protocol constant and a captured exchange exists or can be obtained. Stop when
only a stack fingerprint comes back, the API is already mapped over HTTP, the next fact
needs an absent tool with no operator host, or the artifact wraps the web app. Record the
decision, facts and `sha256` either way.

| Artifact fingerprint | Confirming command (in image) | What it proves | Verdict |
|---|---|---|---|
| Go ELF/PE/Mach-O | buildinfo parse; `rg 'go1\.\|/internal/'` | module path, deps, services | continue if hosts appear |
| Rust ELF | `readelf -p .comment`; `rg 'rustc-\|panicked at'` | crate versions, source layout | fingerprint or continue |
| .NET PE (`MZ`, `BSJB`) | `rg 'BSJB\|System\.Private\.CoreLib'` | managed stack, config, deps | blocked for C#; facts only |
| JAR/WAR | `unzip -l`; manifest; `jadx` | HTTP contract, dependency versions | continue via `decompilers` |
| Electron asar | asar header; `package.json` `main` | main/preload, IPC, updater | continue, then Electron skills |
| Native `.so` | `readelf -h`, `nm -D`, `strings` | symbol survival, hosts | continue if symbols survive |
| Packed/encrypted | `UPX!`, entropy, no strings | unpack tool absent | stop, blocked |

## Step 2 - The Strings and Constants Sweep

Sweep before any disassembly: `strings -a -n 6 -t x`, `objdump -s -j .rodata` for the
readable data section, `strings -el` for UTF-16 on PE. The reference has the full set; the
categories are hosts and versioned API bases, `wss://` and `grpc` endpoints, base-URL
constants, paths the web surface does not have, `X-...` headers, `User-Agent` and client
channels, key and token shapes, `secret`/`salt`/`hmac`/`nonce`, feature flags, and
`stg`/`stage`/`test`/`localhost` build channels.

Then differential against the web surface: `traffic_search` the recovered host and compare
path and header sets. The delta is new surface; a host that appears only in the binary is a
candidate asset, registered only after a live check.

## Step 3 - Language Procedures

Go: buildinfo first, then package paths as service names and module versions as leads
routed to `advisory-evaluation`, never findings. Dump `go:embed` data.

Rust: `.comment` gives the compiler, `panicked at` and `src/*.rs` give source layout,
`_ZN...` symbols give crate names, and dependency versions survive as strings; `rustfilt`
is absent, so read mangled names directly.

.NET: no `dotnet`, ILSpy or dnSpy here, so C# recovery is operator-environment and is
recorded blocked. In-image facts are `deps.json` NuGet versions, config files beside the
assembly, UTF-16 strings and metadata heap names; no `BSJB` means NativeAOT, so treat it as
C++.

JAR/WAR: `jadx` 1.5.1 ships, so this stack is fully readable: `unzip -l`, manifest main
class and implementation version, `BOOT-INF/lib` dependency leads, then decompile. Flag
detail belongs to `decompilers`.

Electron: unpack `resources/app.asar` with `npx @electron/asar` or a short `python3` header
parser, read `package.json` `main`, split main from renderer, and grep preload and main for
IPC channels, `contextBridge`, `ipcMain.handle` and updater URLs; bundled Node and Electron
versions are strings. Remote-debugging attach is operator-environment only: no display here
and the browser tools refuse loopback. Classes and IPC findings belong to
`electron-desktop-security` and `electron-app-testing`.

Mobile: an APK, IPA, AAB or bundled `.so` belongs to `mobile-app-reversing`; only the ELF
and strings triage is shared.

## Step 4 - Protocol Extraction

The exit condition is one captured exchange reproduced by a local script and then mutated;
anything less is a hypothesis. Read raw body bytes from `traffic_blob`: a repeated length
prefix, magic value, or small integer equal to the remaining body length is the framing;
test byte widths and endianness, rebuild in `python3`, compare byte for byte.

protobuf and gRPC: `protoc` and `grpcurl` are absent, so decode schema-lessly. A field tag
is a varint `(field_number << 3) | wire_type`; a gRPC frame is a flag byte, a four-byte
big-endian length and the message; gRPC-Web base64-encodes the same frame; a shipped
descriptor beats guessing. Field numbers are an API contract and a per-operation
authorization surface, not a finding.

WebSocket: recover the upgrade, subprotocol and opcodes from the capture, read payloads per
direction, and test authorization per message; runtime belongs to `js-runtime-audit` and
classes to `websocket-security`.

Auth headers and signing: mutate one field at a time to find what the server validates, and
recover the canonical string and key source from constants near the call site
(`HmacSHA256`, `AES/CBC/PKCS5Padding`, a salt), then reimplement and compare with the
capture. A match is a fuzzing primitive; a permanent mismatch means the missing input is
runtime state (a `.bss` constant, device binding, a timestamp window) and the verdict is
blocked. Methodology belongs to `client-protocol-reversing` and `request-signing-replay`.

Pinning is a gate, never a finding: recognise pin hashes,
`CertificatePinner` or custom verify callbacks and record the blocked state. Read retries,
nonces and timestamp windows from the client so the replay test is honest.

## Step 5 - From Artifact to Assets and Findings

One record per extracted item: artifact `sha256`, kind, source and version, decoded path,
the item with its shape and `file:line`, and a proof state of hypothesis, verified
server-side, or blocked. Write it with `record_fact`.

A host or path from strings becomes an asset only after a live check. `insert_assets` after
the check; `list_assets` and `list_untested_assets` before it to avoid duplicates.

Go module lines, Rust crate versions, JAR and NuGet dependencies and `.so` versions are
leads. `advisory-evaluation` decides whether an advisory applies from fingerprint,
reachability and proof; `differential-archaeology` handles version diffing and fix
reconstruction between two builds.

Route every secret candidate through `source-secret-detection` for the class,
liveness, scope and blast radius. A public-by-design key is not a finding, and
absence of a string proves nothing about a packed artifact.

Recovered framing, signing inputs and per-message contracts feed `api-security` and
`auth-matrix-systematic` per operation; the client differential, the same action through
the app-only and web endpoints, is the cheapest high-yield test. Cite the exchange by
traffic reference, bind it with `bind_finding_traffic`, record facts with `record_fact`,
and report only the server-side effect with `report_finding`.

## Step 6 - Stop Rules

Stop and record when any of these holds. An honest stop is a completed deliverable and
keeps the next worker from repeating the triage.

- Fingerprint is enough. If only stack, version and build flags come back, record the
  fingerprint with the hash and move to HTTP.
- Thin wrapper. If the logic is remote HTML or a service call, map the HTTP surface.
- Tooling absent. When the next fact needs the Go toolchain, a decompiler, an unpacker or
  an SDK and no operator environment is available, record blocked with the exact missing
  tool and the fact it would have recovered. An unrunnable plan is not coverage.
- Tamper is pointless. If signing is bound to app integrity or attestation with a
  per-session key, the offline route is dead; report only a protocol weakness found after
  the gate, never the bypass.
- HTTP is cheaper. If no reproducible request came back and the web surface is mapped, the
  marginal value is on the unsigned endpoints, not on more disassembly.
- Scope. Reversing never widens engagement scope; a host found in strings that is out of
  scope is an observation, and testing it is out of bounds.

A stop verdict names the artifact, decision, facts kept and next owner; `hunting-decision-logic`
arbitrates when skills disagree.

## Worked Example - Go CLI to a Reproduced Private API

Composite example.

1. Artifact: an `acme-cli` release binary, ELF x86-64, 12 MB, from the program's release
   page (in scope), `sha256` recorded.
2. Triage: `readelf -h` and `strings` find `go1.` and the buildinfo magic; the Python parse
   returns path `acme.example/cli/cmd/acme`, dependency versions and `CGO_ENABLED=0`.
   Verdict: continue, 30 minute box.
3. Strings: `/v2/` and `/v3/` roots, `X-Acme-Client`, `X-Acme-Signature`,
   `stage-api.acme.example` (an observation, not tested).
4. Differential: `traffic_search` on the API host shows the web client on `/v3/` with a
   bearer token; the binary adds `/v2/me` and `/v1/internal/status`, and the delta is the
   hypothesis.
5. Protocol: one `GET /v2/me` captured from a test account. The binary names an HMAC
   construction and a salt beside the request builder; a `python3` reimplementation
   reproduces `X-Acme-Signature` for the captured timestamp, proving the scheme.
6. Finding: one field is mutated to another user's identifier and the server returns that
   user's profile. `bind_finding_traffic` attaches both exchanges and `report_finding`
   records the authorization gap; module versions stay leads for `advisory-evaluation`.
7. Stop state: "continued while the signer reproduced; stop condition not reached". The
   staging host stayed an observation and the `/v3/` overlap was dropped as already owned.

## Anti-Patterns

- Opening a disassembler before strings and buildinfo.
- Reporting a version string as a vulnerability; that is a lead for `advisory-evaluation`.
- Reporting a secret string without liveness, scope and data-access proof.
- Reporting pinning, integrity or anti-tamper bypass as a finding.
- Registering every string-shaped host as an asset without a live check and dedupe.
- Concluding "no secrets" from a packed, compressed or encrypted artifact.
- Reversing to confirm a finding already reproduced over HTTP.
- Running absent tools and calling the unrun plan coverage, or letting a staging host found
  in strings become a target.

## False Positives

- Placeholder credentials and `example.com` hosts in docs, fixtures and SDK samples.
- Base64 or encoded fragments that shape-match a key or URL but decode to noise.
- A `go1.` string from an embedded dependency; confirm with buildinfo magic or gopclntab.
- Header names and endpoints inside a bundled UI or HTTP library, not target code.
- A stale client channel or debug flag whose server side was removed; verify behavior.

## Handoff and Related

- `references/binary-triage.md` - parsers, per-language extraction, decode recipes, the
  artifact record and blocked-verdict wording.
- `decompilers` - JAR and .NET decompiler usage and flags; this skill states availability.
- `advisory-evaluation` and `differential-archaeology` - version leads and version diffs.
- `source-secret-detection` - secret class and liveness.
- `api-recon`, `surface-mapping`, `api-security` and `auth-matrix-systematic` - endpoint
  registration and per-operation authorization.
- `client-protocol-reversing` and `request-signing-replay` - signing and anti-abuse work.
- `js-analysis` and `js-runtime-audit` - bundles, source maps and WASM next to a client.
- `electron-desktop-security` and `electron-app-testing` - Electron classes, IPC and CDP.
- `mobile-app-reversing` - APK, IPA and native-library procedure; not duplicated here.
- `coverage-and-stops` and `hunting-decision-logic` - stop vocabulary and arbitration.
