---
name: client-protocol-reversing
category: methodology
description: "Client reversing for JavaScript, WebAssembly, Electron and extension clients: locate the request signing code in minified bundles, recover the algorithm and key through deobfuscation, rebuild the signer to reproduce signed API requests, and decode the client protocol (WebSocket, protobuf, gRPC, binary framing) so requests can be tampered one field at a time."
aliases: ["client_reversing", "protocol_reversing", "request_signer_recovery"]
depends_on: [js-analysis, api-recon]
---

# Client Protocol Reversing

The client is the spec for its own protocol: if the server signs, hides endpoints
or speaks binary, the client that does it is published as a bundle, WASM module,
`app.asar`, extension zip, Hermes bundle or HAR. Reversing means making one request
the client can make, then changing one thing. Three questions
decide every round: what is signed and with what, what is hidden, and what can be
reproduced without the client.

## When to Use

- Replay fails on `SignatureDoesNotMatch`, `InvalidSignature`, `bad_signature`, or
  a `403` after one field changes.
- A value looks derived: 32/40/44/64/88 characters, three dot-separated segments,
  an opaque cookie minted after a challenge script.
- The traffic never shows the endpoints the UI calls, or the protocol is protobuf,
  gRPC-Web, MessagePack, binary WebSocket frames or length-prefixed.
- A feature, plan, role or admin capability is decided client-side.
- The signer sits in an obfuscated bundle, an `app.asar`, or CLI bytecode.

## When Not to Use

- Plain JSON API with no signing, framing or client gates: capture and test it.
- The surface is already inventoried and queued.
- The exchange replays unchanged and only a mutation test is needed:
  `traffic-to-client` plus `api-security`.
- Verifier-side canonicalisation, nonce scope or mTLS: `request-signing-replay`.
  Runtime questions: `js-runtime-audit`.
- The client is a thin shell over server-rendered logic, or the only gap is
  anti-bot clearance the program excludes.

## Inputs and preconditions

| Input | Needed for | Confirm |
|---|---|---|
| Scope, rules, allowed methods, rate limits | every step; hard gate | `program_intel` |
| One captured pair the client sent | reproduction target | `traffic_search`, `traffic_get` |
| Bundles, APK, `app.asar`, extension id, HAR | static reversing | downloaded and hashed |
| `node`, `python3`, `rg`, `binutils`, `java` | decoders, reimplementation, triage | version check |

## Tool reality in this image

Shipped: `node`, `python3`, `rg`, `binutils`, `java`, `unzip`, `curl`. Not
shipped: `wabt`/`wasm2wat`, `asar`, `protoc`, `grpcurl`, any JS deobfuscator CLI.

| Need | Fallback | Blocked when |
|---|---|---|
| unbundle, beautify | `npx webcrack bundle.js -o out/`; else a `node` module-map pass | no egress |
| deobfuscate | `node:vm` string-array recovery, two AST passes | JSVMP or WASM decoder |
| source map | `curl`, parse with Python `json` (`js-analysis` Phase 2) | absent, no `sourcesContent` |
| asar | `npx @electron/asar extract app.asar out/`; else the Python parser | `.jsc` only |
| WASM | `WebAssembly.Module.imports/exports` under `node`, `strings` | no usable export |
| protobuf, gRPC | Python varint decoder; generated `*_pb.js` is the schema | fields opaque |
| extension, Hermes | CRX download, strip `Cr24`, `unzip`; `strings` on the bundle | no string yield |

A gap with no fallback is a recorded blocked state.

## Step 1 - Acquire and inventory the artifact

Collect and hash: every `<script src>` and inline script; `<link
rel="modulepreload">` and `preload as=script`; framework manifests (Next
`_buildManifest.js`, Vite `manifest.json`, webpack `asset-manifest.json`,
service-worker precache); the lazy chunk list from the bundler's own chunk-filename
function (`__webpack_require__.u`, or Vite's literal dynamic-import paths), never a
guessed name; map targets from the per-chunk `sourceMappingURL` directive and the
`SourceMap:` header; archived builds via `recon_run`; a HAR via `browser_session`.

Record URL, sha256, bytes, capture time and role per file;
re-fetch a bundle whose hash differs from the capture's.
Mechanics: `references/js-deobfuscation.md`.

## Step 2 - Unbundle and reach the entry points

| Shape | Tell | Strategy |
|---|---|---|
| webpack 4/5 | `webpackChunk<name>` push array, numeric ids | parse module map, split runtime/vendor/app |
| Vite, Rollup | ESM preserved, hashed assets | beautify; dynamic imports are the feature map |
| Next.js | `_next/static/chunks/`, `__NEXT_DATA__`, `__next_f` | flight data holds props and routes |

One pass extracts the entry, HTTP client construction (`axios.create`, fetch
wrapper, SDK), base URL and env switch, route table including lazy auth-guarded
routes, and build-time values (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`). Prefer
AST or structural extraction to regex: regex drops query parameters and verb
evidence. Map recovery is `js-analysis` Phase 2; `js_pipeline` never downloads
maps. Keys hide in inline constants, the string table, an unauthenticated boot
config (`/config.json`, `window.__ENV__`), SSR payloads.

## Step 3 - Deobfuscate only as far as the signer needs

| Layer | Signature | Cheap route | Stop if |
|---|---|---|---|
| minify | one line, strings readable | reflow | never |
| string array | `_0xabc[idx]`, array fn, rotate IIFE | decoder under `node:vm`, substitute, repeat | two passes add no string |
| encoded table | base64 or RC4 entries | rebuild transform, check known plaintext | no plaintext to check |
| control flow | `while(true)` plus state `switch` | two static passes, then instrument transitions | two passes change nothing |
| JSVMP VM | interpreter over an opcode array | drive as oracle | signer is inside the VM |
| dead code, proxies | wrappers returning their argument | fold by hand while tracing | never |

The string table is the high-value recovery: names, salts, separators and paths
survive flattening even when operation order does not. Run `eval`, `Function`,
JSFuck-style and hex/unicode arrays rather than reading them. Switch to dynamic on
a measurement: two passes with no new identifier, or inputs from runtime state.
Then patch the live client (`js-runtime-audit`) or oracle it.

## Step 4 - Locate the signer

The capture says which value is derived; the code says how. Search the readable
tree, then walk the call graph back from the attachment point.

| Search term | Meaning |
|---|---|
| literal header or param name from the capture | attachment point |
| `sign`, `hmac`, `digest`, `sha`, `md5`, `subtle`, `CryptoJS`, `createHmac` | primitive |
| `canonical`, `sorted`, `join(`, `encodeURIComponent`, `JSON.stringify` | canonicalisation |
| `interceptors`, `beforeSend`, `setRequestHeader`, `transformRequest` | request builder |
| `secret`, `key`, `salt`, `appKey`, `__ENV__`, `config.json` | key source |

| Class | Tell | Route |
|---|---|---|
| MAC over canonical string | fixed length, key in config, deterministic | reimplement byte-exact |
| body encryption | 16-byte blocks, plaintext absent | reimplement or hook as codec |
| server-issued token | minted by an endpoint, session-scoped | capture the mint |
| WASM signer | glue calls an export with pointers | call the export under `node` |
| anti-bot sensor | vendor cookie from a challenge script | classify, do not rebuild |

Read the primitive off the output: 32 hex suggests MD5, 40 SHA-1, 64 SHA-256, 44
base64 is 32 raw bytes, 88 base64 is 64, three dot-separated segments is a JWT,
`AWS4-HMAC-SHA256` is SigV4. Identical input twice gives identical output for a
hash or MAC; a field still in clear text is signed, not encrypted.

Anti-bot tokens get a classification and a validation test, never a rebuild. Send
the request with the token removed, stale from the same session, minted for another
account, and from a fresh cookie jar. All accepted: telemetry. Only same-session
accepted: the server binds it, so test cross-user replay. Fresh token required:
enforced, out of scope, a recorded wall. PoW: find the challenge endpoint, read
difficulty from the solver loop (leading zero hex, iteration count), solve once to
measure cost, then decide whether that is a test or abuse.

WASM signers: read the glue (export name, signature, whether JS copies canonical
bytes into linear memory); calling the export under `node` is cheaper than reading
the module. Decision gate: attachment point, primitive, canonical inputs, key
source and route (reimplement, call module, oracle, blocked). "It uses HMAC" is not
done.

## Step 5 - Reproduce, then tamper

The signing-recovery loop, in five lines:

1. Capture one valid pair and hash the artifact that produced it.
2. Find the value that changes with the request; walk back to the function that computes it.
3. Name the primitive from output shape and behaviour, and the key from where it is read.
4. Rebuild it and match the captured value byte for byte; a near-match is canonicalisation, not the key.
5. Mutate one field at a time, first with the old signature then re-signed; the delta names the signed set and the server's real check.

Validate before tampering: the pair reproduces exactly; the same input twice is
deterministic (or the nonce source is named); one unrelated field changes the
output. A mismatch means bisect the input, not the algorithm.

| Mismatch | Cause |
|---|---|
| right for an empty body only | body hash over raw bytes versus re-serialised JSON |
| right for GET only | method or path prefix omitted |
| prefix differs | salt or app id prepended; key is hex string, not raw bytes |
| every other request matches | a nonce or timestamp is inside the message |
| never matches, server accepts it | the server validates less than the client signs |

Learn the signed set by differential tampering: one field at a time, original
signature kept. Rejection proves the field is covered, success proves it is not.
Cover method, path, each query value, parameter order, duplicate keys, each body
field, `Content-Type`, `Host`, `X-Forwarded-*`, empty body, then repeat with the
rebuilt signer recomputing. A changed field that passes and changes server
behaviour is the fuzzing primitive this skill exists to produce. Record replay
window, nonce reuse, clock skew and timestamp enforcement; the verifier matrix
belongs to `request-signing-replay`.

## Step 6 - Read the wire without a schema

- Protobuf: a varint tag `(field_number << 3) | wire_type`, types 0 varint, 1
  fixed64, 2 length-delimited, 5 fixed32. Walk tags in Python, print numbers and
  payload hex, recurse into length-delimited fields. Never re-encode under a
  different wire type. Generated `*_pb.js` gives the service, method and field
  numbers, the schema without `protoc`; reflection when it is enabled.
- gRPC-Web: `application/grpc-web+proto` or `+text` (base64), `X-Grpc-Web: 1`,
  5-byte frame headers (1 flag byte, 4-byte big-endian length), trailers frame with
  the high bit set. Recompute the length after every edit.
- WebSocket: recover handshake auth first (cookie, token in query, subprotocol,
  first-message frame), then the schema by diffing one message per type. Binary
  frames need a framing hypothesis (length width and endianness, opcode, sequence)
  confirmed by re-encoding.
- Custom binary and MessagePack: fixmap `0x81`-`0x8f`, fixstr `0xa0`-`0xbf`,
  `0xcc`/`0xcd` ints, arrays from `0x90`. Diff two messages of one type, locate
  magic, length, sequence and checksum, round-trip, mutate.
- Batching: an operations array or `multipart/mixed` is an authz surface; decode,
  mutate one operation, hand to `api-security`.

Recipes: `references/signing-and-crypto.md`.

## Step 7 - Hidden surface: flags, entitlements, debug switches

Anything the client decides locally that the server also accepts is a test;
anything the client knows the traffic never shows is an asset.

Harvest `featureFlags`, `flags`, `experiments`, `isAdmin`, `isPro`, `plan`, `tier`,
`entitlements`, `permissions`, `canAccess`, `hasRole` and flag-SDK keys. Record
gate, client behaviour when true, guarded endpoint, default. A flag that hides a
button proves nothing; a flag that hides an endpoint the server serves is the test. Run it with an account the server should refuse, using a reproduced
request: call the gated endpoint with the low and high tier, compare, then flip the
client field and resend; for a role gate, send the admin request with a normal
token. `obsidra_test_account` supplies the account, `traffic_get` keeps the pair.
Data returned is broken function-level authorization; refused is a control.

Debug switches: grep `debug`, `__DEV__`, `staging`, `mock`, `internal`, `override`,
`skipAuth` and URL switches (`?debug=1`, `?env=staging`), then test only what scope
covers. A staging host is an asset candidate, not a target: `record_fact`, check
ownership with `service_intel`, `honeypot_check` anything canary-shaped. Recovered
endpoints become assets only after a live check: one request through the recording
proxy, one capture, then `insert_assets`; `api-recon` owns registration and
`list_untested_assets` is the queue.

## Step 8 - From reversing to findings and assets

| Reversing output | Next owner | Proof state |
|---|---|---|
| reproduced signer, signed set | `request-signing-replay`, `api-security` | primitive; unsigned field is the hypothesis |
| mutated request with a behavioural delta | `api-security`, `auth-matrix-systematic` | capture pair plus effect |
| endpoints, hosts, batch ops, RPC methods | `api-recon`, `surface-mapping` | live-checked asset rows |
| leaked key or credential shape | `source-secret-detection` (class and liveness) | fingerprint first |
| client gate the server ignores | `broken-function-level-authorization` | two-account evidence |
| anti-bot wall, bytecode VM, TEE key | `coverage-and-stops` | recorded blocked state |
| URL-taking parameter | `oob_create`, `oob_hits` | out-of-band interaction |

Record the artefact with `record_fact`.

```json
{"artifact": {"sha256": "<hash>", "kind": "webpack-bundle", "source": "<url>", "build": "<id>"},
 "capture": {"request_id": "<traffic id>", "pair_sha256": "<hash>"},
 "signer": {"primitive": "hmac-sha256", "canonical": "<template>", "key_source": "<path>", "key_fingerprint": "<hash>"},
 "reproduced": {"status": "byte_exact", "signed_fields": ["method","path","body","ts"], "unsigned_fields": ["query"]},
 "proof_state": "hypothesis", "stop_verdict": "reproduced; hand to authz"}
```

Evidence bar: the captured pair, the mutated request, the response showing the
effect, and a negative control. `bind_finding_traffic` attaches the traffic,
`report_finding` writes it up. Reversing is an appendix: "a signature was reversed"
is not a vulnerability, "the signed endpoint returns another tenant's cart after one
body field changes" is.

## Step 9 - Stop rules and scope

| Condition | Response |
|---|---|
| request reproduced byte for byte | stop; hand the signer to authorization testing |
| only a fingerprint is needed (framework, version, build id) | record it; pivot to CVE or behaviour testing |
| server validates less than the client signs | test the gap with `request-signing-replay` |
| signer bound to attested device or app identity | offline route dead; test enforcement, else blocked |
| enforced anti-bot token, program excludes it | record the wall; pivot to mobile, partner or legacy |
| bytecode VM or TEE key, no oracle route | oracle or blocked; do not rewrite the VM |
| client is a thin wrapper, logic server-side | nothing to reverse; use captured traffic |

Anti-bot and attestation are walls, not findings: "blocked by bot mitigation" is a
fact for `coverage-and-stops`, never a submission, and a client-side bypass proves
nothing alone. Scope overrules technique: test only listed hosts, never brute-force a
host found in a bundle, do not touch third-party SDK backends or CDNs, and treat
allowed methods and rate limits as hard constraints.

## Worked example (constructed)

1. A marketplace SPA sends `POST /api/v2/cart/items` with `X-Client-Sig` (44 base64
   chars) and `X-Ts`. `traffic_search` finds the pair and `traffic_get` returns it raw.
2. Three bundles plus a modulepreload are hashed. The chunk-filename function maps
   214 ids to hashed names; `checkout-7f3c.js` never appears in the HTML, so a
   script-tag inventory would have missed the signer. One `node:vm` pass on its
   string table recovers `sign`, `timestamp`, `path`.
3. The builder is an `axios` interceptor calling `buildSig(method, path, body, ts)`,
   keyed from `window.__ENV__.signingKey`, populated by an unauthenticated
   `/config/client.json`. Every user shares that key.
4. Attempt one fails on JSON spacing. A breakpoint prints the preimage
   `method|path|sha256hex(rawBody)|ts`; attempt two matches byte for byte.
5. Tampering names the set: changing `quantity` with the old signature returns
   `401 bad_signature` (body signed); appending `?currency=EUR` returns `200` (query
   unsigned); changing `cart_id` to a second account's cart and re-signing returns
   that cart. Verdict: reproduced, signed `method/path/body/ts`; the finding is the
   access-control failure.

## Anti-patterns and false positives

- Calling base64, hex or a JWT's encoding "encryption"; assuming a signature
  protects anything when any client can mint it from a public boot config.
- Reporting a client gate without the server request that proves enforcement, or
  reporting a scheme, obfuscation layer, pinning bypass or anti-bot bypass as a
  finding. None is a vulnerability.
- Reversing an endpoint already in traffic, re-deriving what `js-analysis`
  extracted, or regex-mining endpoints where structure is available.
- Reading beautified code as truth when a flag, constant or dead branch changes the
  executed path; guessing lazy chunk names; analyzing a CDN-stale bundle.
- Rewriting a bytecode VM, anti-bot sensor or TEE-bound signer instead of using an
  oracle or recording the wall; spending the round on obfuscation first.

## Handoff and Related

- `js-analysis` - collection, `js_pipeline`, source-map script, extraction, secret
  fingerprints; consumed here, never restated. `js-runtime-audit` is runtime work;
  `request-signing-replay` verifier canonicalisation; `traffic-to-client` replay.
- `decompilers`, `electron-app-testing`, `electron-desktop-security`,
  `browser-extension-security` - APK/JAR decode and desktop/extension surfaces; this
  skill only unwraps the artifact.
- `websocket-security`, `grpc` - attack classes for Step 6; `api-recon`,
  `api-security`, `auth-matrix-systematic` register and test the recovered surface;
  `source-secret-detection` takes a secret to a credential;
  `mobile-app-reversing`, `binary-client-reversing` cover the APK/IPA and binary
  lanes; `coverage-and-stops`, `hunting-decision-logic` record a blocked route.
