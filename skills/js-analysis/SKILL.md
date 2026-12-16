---
name: js-analysis
category: reconnaissance
description: "JavaScript bundle reconnaissance: js_pipeline over captured traffic and manifest ids, collection convergence, bundler identification, source-map recovery, endpoint and parameter extraction including relative RTK routes and route tables, SSR data stores, secret fingerprints, AST-or-structural extraction and multi-pass recursion, dependency CVEs, dedup and an exit gate"
depends_on: []
---

# JavaScript Analysis

JavaScript bundles ship more than their authors intend: API endpoints the UI never exposes, hardcoded credentials, internal route tables, framework-injected SSR state, WASM modules holding auth logic, bundled library versions, and client-side validation that mirrors server expectations. This skill is the breadth baseline plus the deep-mining procedure. Runtime execution belongs to `js-runtime-audit`; API inventory recording belongs to `api-recon`. Bundler unpacking, deobfuscation, source-map recovery and request-signing reconstruction are owned by **client-protocol-reversing**; this skill keeps collection and endpoint mining.

## When to Use

- Any modern client that ships JavaScript: React, Vue, Angular, Svelte, Next.js, Nuxt, Remix, Astro, SvelteKit, or a hand-rolled SPA.
- Endpoints are not reachable from the UI, or the UI hides routes behind permissions.
- Hardcoded secrets, SDK configuration, JWTs, internal hostnames or environment names are suspected.
- Client-side validation must be mapped so server-side bypasses can be crafted.
- Shipped library versions may map to known CVEs.
- A source map might recover the original source tree.
- Not this skill when the question is what the page actually sends or stores at runtime: that is `js-runtime-audit`, and captured traffic plus `js_pipeline` covers the network half of it.

## Inputs and preconditions

| Input | Needed for | How to confirm |
|---|---|---|
| Recorded traffic with JavaScript responses | the platform pipeline | recording proxy on and JS exchanges captured; `traffic_search` with `contains=.js` returns rows |
| `js_pipeline` reachable | authoritative analysis and promotion | deferred host tool, worker-bound by default; it fails outside a task run and needs a task id |
| A task context | protected storage, manifest ids | the tool refuses when no task is attached |
| Work directory `bundles/` | local deep analysis | writable under the task workspace, never under `skills/` |
| `node`, `python3`, `jq`, `curl` | structural analysis, decoding, parsing | presence check at the start of Phase 1 |
| `gau`, `waybackurls`, `recon_run` | historical bundle URLs | `gau`/`waybackurls` return URL rows; `recon_run` returns run metadata only |
| Declared budget | stop rules | wall-clock and pass cap, declared before Phase 1 |

## Two collection channels, and when each is used

| Channel | What it does | What it cannot do | Use it for |
|---|---|---|---|
| Platform pipeline (`js_pipeline`) | exports captured JS bodies to protected storage, analyzes them, persists versioned records, promotes body-evidenced endpoints as assets | does not return bodies, does not fetch chunks, does not download remote source maps; local files are analyzed only through `source=run` with `paths` | authoritative extraction, automatic promotion, idempotent re-analysis, provenance |
| Local working copy (`bundles/`) | `curl`/`katana` download of discovered bundles plus recovered source tree | no automatic promotion, no protected-storage provenance, agent must not paste content into context | bundler and deobfuscation work, source maps, structural extraction, library versions, broad secret patterns |

Run the pipeline first. It is the only channel whose output is registered automatically, and its counts tell you how much manual work is left. The local channel then answers questions the analyzer does not cover: recovered source, deobfuscation, version extraction and the relative-route gap.

## The platform pipeline: `js_pipeline`

One synchronous call runs the whole workflow for the current task. Its behavior is fixed; the skill exists to choose inputs and interpret output correctly.

### Input selection

| Input | Values | Rules |
|---|---|---|
| `source` | `traffic` (default), `manifest`, or `run` | traffic exports newly captured JS bodies from recorded traffic; manifest re-analyzes `js_files` already registered for this task; run analyzes `.js`, `.mjs` and `.cjs` files you downloaded into the current intent working directory |
| `limit` | 1 to 1000, default 100 | traffic only; bounds how many captured JS bodies are exported in the run |
| `files` | array of `js_files` ids | manifest only; ids from a previous run for this task |
| `paths` | array of relative paths | run only; at most 200 files, relative to the intent working directory, copied into protected storage before analysis |

Traffic export selects from recorded exchanges whose URL extension or content type is JavaScript, newest first, up to `limit`; it decodes gzip, deflate, br and zstd, verifies the recorded wire hash, and writes the decoded body to `<protected task root>/js/<sha256>.js` with mode 0600. It skips HTML error pages and binary bodies; a body whose recorded hash does not match fails the export with an honest error instead of being analyzed. A body it cannot decode is skipped without a per-file warning, so a short export can mean "no captured JavaScript" or "captured but undecodable": cross-check with `traffic_search` for JavaScript content types before concluding absence.

Manifest selection accepts only ids registered for the current task. Unknown or foreign ids are skipped with a warning, duplicates are collapsed, and an empty effective selection is an error.

Run selection covers the bundles the pipeline did not get from traffic: archived JavaScript fetched with `curl`, chunks recovered from a HAR, or an app's old build. Save them under the intent working directory and pass their relative paths, and they get the same protected storage, provenance and promotion path as traffic input. This is the only way a locally downloaded bundle becomes analyzable by the platform pipeline; the local working copy below remains the place for deobfuscation work the analyzer does not do.

**The limit trap.** The traffic export is a newest-first window, not a cursor. If the task captured more JavaScript bodies than `limit`, one run cannot see the older ones and a second identical run re-exports the same newest window. Estimate the captured count from `traffic_search` pages (up to ten rows per page) and set `limit` above it in one call. `exported < limit` is the completeness signal; `exported == limit` can mean the window was truncated.

### What one run does

1. Registers each body by decoded SHA-256, so one file row per unique body per task, with the URL list unioned when the same body is served under several URLs.
2. Analyzes with analyzer `jsanalysis` version `v1`: string-literal scanning for endpoint and chunk references, method evidence from explicit call/option syntax, parameter names from literal `params`/`data`/`body` objects, chunk-reference reconstruction (references only, nothing fetched), nine secret patterns and nine sink patterns, source-map declarations (inline data URI decoded; local workspace recovery only when trusted; remote candidates recorded and never downloaded), and deterministic JS contract bindings: endpoint parameters, evidenced verbs/CRUD (`IDOR-WRITE` for parameterized writes), client auth flags, GraphQL operation names plus persisted-query hashes/document ids, Next.js server-action ids, tenant headers, hidden request properties, and ranked hypotheses with required negative controls. Recovered source-map files are contract-scanned individually with their original file label.
3. Persists a record per `(file, analyzer, version)` with status `analyzed`, `degraded` or `failed`. A degraded record means a stage lost coverage (inline map unparsable, secret or sink cap reached, chunk budget, redacted credential inside a URL); the counts are a floor, not completeness. A failed analysis is persisted with status `failed` and reported; it is not erased.
4. Promotes candidates through the shared ingestion path only when the body itself evidences an HTTP verb and the reference resolves to an HTTP(S) origin. Promotion is anchored to the producing intent and does not widen task scope for hosts recovered from a bundle. Every other candidate stays a recon observation with a typed reason.

### Output, warnings and idempotency

The result is public metadata only: task id, source, exported/selected/analyzed/failed counts, per-file `id`, `url`, `sha256`, `bytes`, HTTP `status`, `record_id`, `record_status`, counts (`candidates`, `chunks`, `secrets`, `sinks`, plus non-zero contract counts such as `http_calls`, `endpoint_params`, `auth_endpoints`, `hidden_params`, `graphql_ops`, `server_actions`, `hypotheses`), top contract hypotheses, `promoted` asset ids, `unpromoted` entries, `warnings`, plus run `totals`. Bodies and secret values never appear in any field, warning or error; a credential embedded in a candidate URL is redacted before output. `js_inventory` repeats the top hypotheses for already-analyzed bundles. A contract hypothesis is a ranked lead with its required controls, not evidence that the control will fail.

Idempotency is real but not incremental: re-analyzing an unchanged body rewrites the same record in place; a changed body is a new file row because the SHA differs; an analyzer version bump creates a new record beside the old one. Re-running is safe, but it re-does the work, so converge by comparing file id sets and counts between runs rather than by calling the pipeline in a loop.

**Promotion reason codes to act on.** `unproven_method`: the body shows a path but no verb, so runtime must prove it. `hostless_url`: the reference is relative and no origin was resolved, so it needs a base URL from Phase 3 or runtime traffic. `ineligible_url`: not an HTTP(S) endpoint (WebSocket scheme, credentials in URL). A promoted id means the asset already exists; do not insert it again.

## Phase 1 - Collect to convergence

**Goal.** Reach the point where another collection pass adds no new unique body, and prove the platform has seen the whole bundle set.

1. **Inventory the declared surface**: entry document script tags and module preloads, inline scripts, framework manifest (`__NEXT_DATA__`, webpack/Vite manifests, Nuxt, SvelteKit, Remix), `/robots.txt`, sitemap, and any disclosed `.js.map`.
2. **Capture more bodies**: drive routes through the recording proxy when capture is on (an interactive session or `browser_session` navigation; lazy chunks load only when their route renders), or crawl with `katana` for the anonymous crawlable set. A chunk body that was never fetched is surface you cannot analyze.
3. **Estimate and run the pipeline**: count captured JS rows, set `limit` above the count, run `js_pipeline` with `source=traffic`, and record the returned file id set.
4. **Capture the lazy remainder**: open every route that lazy-loads a chunk, then rerun. Repeat independent passes; collection is non-deterministic.
5. **Converge**: per pass record new file ids, new candidates, new chunks and new warnings. Stop when a pass adds no new file id or candidate. A pass that only re-analyzes the same ids is a no-op, not progress.
6. **Historical bundles**: `gau` and `waybackurls` list archived JavaScript URLs the live site no longer links; `recon_run` can run the Wayback/Common Crawl sweep, but it returns persisted run metadata only, so its observations are not a URL list you can read. Fetch archived bundles with `curl` into the intent working directory, then analyze them with `js_pipeline` `source=run` `paths=[...]` so the extraction has provenance and can promote endpoints; keep raw, inline, historical and recovered files separate. Archive observations are not assets; only body-evidenced and resolved references are.
7. **HAR bridge**: an operator-captured HAR imported through `browser_session` (`action=har`) becomes recorded traffic with deterministic `har-<sha8>` ids, so its JavaScript bodies become pipeline input on the next `source=traffic` run.

**Decision gate.** Either a complete pass adds nothing new (with the count evidence), or the remaining gap is named (routes not reachable, captures blocked, capture off). "I crawled once" is not convergence.

**Failure modes and fallbacks.** Capture off: only local crawling is possible; the pipeline will report no captured JavaScript, and that is a recorded limitation, not a negative result. Bodies undecodable: fetch the URL directly with `curl` into `bundles/` if it is in scope. More bodies than the export window: raise `limit` toward 1000 in one call; beyond that the tool has no cursor, so record the unwindowed remainder as a limitation.

**Artifact.** `bundles/` (local copies), the pipeline run summary with file ids and totals, a convergence log (`pass`, new ids, new candidates).

## Phase 1b - Identify the bundler

**Goal.** Know where chunk names, module maps and `publicPath` live before pattern-matching, because each bundler exposes references differently.

```bash
detect_bundler() {
  local f="$1"
  grep -lE 'webpackJsonp|__webpack_require__|webpack/runtime' "$f" && echo webpack
  grep -lE '__vitePreload|/@vite/|vite_legacy_polyfill' "$f" && echo vite
  grep -lE 'ROLLUP_FILE_URL_|@@_HASHED' "$f" && echo rollup
  grep -lE '__commonJS\s*\(\s*\{|__toCommonJS\s*\(' "$f" && echo esbuild
  grep -lE 'parcelRequire' "$f" && echo parcel
  grep -lE 'System\.register\s*\(' "$f" && echo systemjs
}
for f in bundles/*.js; do echo "== $f"; detect_bundler "$f"; done
```

webpack exposes modules through `__webpack_modules__` and a chunk-filename function (`__webpack_require__.u`); Vite uses ESM imports and `import.meta.env`; esbuild wraps with `__commonJS`. The bundler decides where chunk names live, whether `publicPath` prefixes matter, and whether an unbundling script (a `node`-based walker) will work.

**Decision gate.** Bundler named per bundle, or "unknown/self-rolled" recorded. An unknown bundler changes nothing in the later phases except that chunk recursion must come from runtime route loads, not static manifests.

**Failure modes and fallbacks.** Multi-runtime micro-frontends: detect each separately, keep one working directory per public path. Minified one-line bundle: detection still works on tokens; analysis moves to structural extraction.

**Artifact.** `bundler.json` (`file -> bundler`, markers, publicPath).

## Phase 2 - Source-map recovery

**Goal.** Recover the original unminified source, then re-run extraction on it, because original source is far more grep-friendly and carries names, comments and types.

```bash
# Trailing directive inside each bundle
for f in bundles/*.js; do grep -hoE '//[#@][[:space:]]*sourceMappingURL=[^[:space:]]+' "$f" | tail -1; done

# Common guess paths the bundle did not disclose
for f in bundles/*.js; do b=$(basename "$f"); for g in "$f.map" "/$b.map" \
    "/static/$b.map" "/_next/static/chunks/$b.map"; do
  curl -skI "$g" 2>/dev/null | head -1 | grep -q 200 && echo "[map] $g"; done; done
```

The platform analyzer only recovers inline data-URI maps and maps already present in its trusted workspace; it records a remote `sourceMappingURL` as a candidate and never downloads it. Remote map recovery is therefore this phase's job, in the local channel, and only for in-scope URLs.

```bash
curl -sk "https://target/static/js/main.js.map" -o bundles/main.js.map
python3 - <<'PY'
import json, os, posixpath
m = json.load(open("bundles/main.js.map"))
sources, contents = m.get("sources", []), m.get("sourcesContent") or []
for src, body in zip(sources, contents):
    clean = src.replace("webpack://", "").replace("node_modules/", "vendor/")
    clean = posixpath.normpath("/" + clean).lstrip("/")
    if clean.startswith("..") or not clean or body is None:
        continue
    out = os.path.join("recovered", clean)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    open(out, "w", encoding="utf-8").write(body)
    print(clean)
PY
```

If `sourcesContent` is null, fetch the named sources when they resolve in scope; when they do not, the map still yields the file tree and function names, which is useful evidence. Blocked map paths: try `/static/`, `/_next/static/chunks/`, an archive snapshot, or the `.LICENSE.txt` beside the bundle for a build identifier.

Then re-run Phase 3 through Phase 7 against `recovered/` plus `bundles/` together. Partial coverage is normal: process recovered and raw side by side and record which chunks had no map.

**Decision gate.** Every bundle either yielded recovered sources, or its map was absent/blocked with the attempt and status recorded. A source map is never a finding by itself; `source-map-exposure` owns the proof when the exposure is the issue.

**Failure modes and fallbacks.** 403 on `.map`: alternate directories, archive snapshot, or vendor license file build id. Map present but sources missing: use names and line mappings for evidence, keep raw analysis. Malformed JSON: record the hash and move on; do not feed it to a parser twice.

**Artifact.** `recovered/` tree, `maps.json` (bundle, map URL, status, recovered file count).

## Phase 3 - Endpoint and parameter extraction

**Goal.** Turn bodies and recovered source into rows: URL, method where evidenced, parameters where visible, provenance file:line, and a confidence that survives review.

### 3a - Base patterns

```bash
grep -rhoE '"(https?://|/)([a-zA-Z0-9_./-]+)"' bundles/ recovered/ 2>/dev/null | sort -u
grep -rhoE '"(/api/|/v[0-9]+/|/graphql|/rest/|/internal/|/admin/|/service/)[^"[:space:]]+"' bundles/ | sort -u
grep -rhoE '"wss?://[^"]+"' bundles/ | sort -u
grep -rhoE '(fetch|\.open|axios\.[a-z]+)[[:space:]]*\([[:space:]]*["'"'"'`][^"'"'"'`]+' bundles/ | sort -u
grep -rhoE '(path|route|to)[[:space:]]*:[[:space:]]*"[^"]+"' bundles/ | sort -u
```

Template literals need a second pattern, and a `python3` pass for backtick bodies because shell quoting hides them; concatenated strings (`"/api" + "/v3" + "/users"`) are handled in Phase 6. Mark each row with its evidence kind: `absolute`, `path`, `template`, `call-site`, `chunk-ref`, `archive`.

### 3b - Relative and client-resolved routes (the gap that silently loses endpoints)

Generated clients store relative paths and keep the prefix once in a shared base. RTK Query's `createApi` with a `baseQuery`/`baseUrl`, generated OpenAPI clients, and hand-rolled `api.get("users")` helpers match none of the absolute patterns.

```bash
grep -rhoE '(baseUrl|baseQuery|fetchBaseQuery)[^,;)]{0,160}' bundles/ | sort -u
grep -rhoE '(url|query|mutation)[[:space:]]*:[[:space:]]*`[^`]{1,160}' bundles/ | tr -d '`' | sort -u
grep -rlE 'createApi|fetchBaseQuery|baseURL' bundles/
# after writing both extracted lists: rows relative-only vs rows absolute
comm -23 endpoints_relative.txt endpoints_api.txt | head -100   # the gap
```

Resolution rules: prefix each relative entry with the base it belongs to and normalize slashes; resolve multiple bases rather than assuming one; a naive concatenation that 404s is not proof the route is dead, check the other bases and trailing-slash variants before closing it; turn `${id}` template segments into `{id}` placeholders; a `query:` builder is a GET candidate, but a `mutation:` does not prove which verb it uses, so leave the method unproven and let runtime prove it. A bundle with many builders and an extracted list that is all `/api/` paths has dropped its relative routes: investigate the gap rather than calling it noise.

### 3c - Route-table leaks

Router tables enumerate client routes, guards and lazy imports, including admin and debug screens the menu hides.

```bash
grep -rhoE '\{[^{}]{0,80}path[[:space:]]*:[[:space:]]*"[^"]+"[^{}]{0,120}\}' bundles/ recovered/ | head -50
grep -rhoE '(redirect|beforeEnter|canActivate|requiresAuth|permission|roles?)[[:space:]]*:[[:space:]]*[^,}]{1,80}' bundles/ | sort -u | head -40
grep -rhoE '(loadChildren|lazy|import)\([[:space:]]*["'"'"'][^"'"'"']+' bundles/ | sort -u
```

Next.js route manifests, Vue `routes`, Angular `loadChildren`, SvelteKit file routes and Remix route modules all expose the tree. A route is a feature trigger and an authorization surface candidate, not an API endpoint: register it as a frontend route fact, and register an endpoint only when a request path and a method are evidenced.

### 3d - Parameter extraction from static evidence

```bash
grep -rhoE '(params|data|body|payload|variables)[[:space:]]*:[[:space:]]*\{[^{}]{0,300}\}' bundles/ | head -60
grep -rhoE '(yup|zod|joi)\.[a-zA-Z.]+\(|[a-zA-Z]+:[[:space:]]*(string|number|boolean)\(\)' bundles/ | head -40
grep -rhoE 'enum[[:space:]]+[A-Za-z_]+|"[a-z_]+":[[:space:]]*"[a-z_]+"' bundles/ | head -40
grep -rhoE '(useParams|useSearchParams|route\.params|searchParams\.get)\(' bundles/ | head -20
```

Record `{path, field, location: query|body|path|header|graphql-variable, type, source: "static-callsite", confidence}`. Static evidence proves a field name exists in a payload; it does not prove the server requires it. That classification is `api-recon` Phase 5.

### 3e - The method evidence rule

`insert_assets` requires `url` and `method` for an endpoint. Never invent a verb from a route name or a `mutation:` builder. A verb is evidenced when the body explicitly passes it (`.post(`, `method: "PUT"`, generated client signature) or when a captured exchange shows it. Unproven rows stay observations in a fact and are handed to `api-recon` runtime merge; they do not become assets.

### 3f - Contract bindings and ranked hypotheses

`js_pipeline` binds more than names: parameters are classified only from the names themselves and bound to the nearest evidenced endpoint occurrence; client declarations such as `requiresAuth: !1`, `auth: false`, `skipAuth: true`, `allowAnonymous: !0` or `public: true` become `HIGH` auth-endpoint leads; `POST/PUT/PATCH/DELETE` on a parameterized path is tagged `IDOR-WRITE`; GraphQL operations retain nearby persisted-query SHA-256 hashes and `documentId` values; `createServerReference(...)` and `Next-Action` ids are server-action RPC leads. The output hypotheses name the class, test, confidence prior and controls still owed. Use them in this order:

1. **UNAUTH**: repeat without credentials, compare with the owner baseline and a garbage-path control; a client flag never proves the server lacks authorization.
2. **BOLA**: run the six cells `A_own`, `B_own`, invalid-owned control, `ANON`, reverse `B→A`, then one `A→B` crossing with a B-attributable marker.
3. **BOPLA/BAC**: change one privileged property or scope at a time, use a clean second session for the re-read, prove persistence plus an authorization/business effect, then restore.
4. **SSRF**: mint a unique per-`(host,path,param)` callback token; egress alone is not impact. `next`, `redirect`, `returnUrl` and `dest` names are open-redirect leads, not SSRF sinks.
5. **GraphQL/server actions**: vary authorization identity, not just operation spelling; persisted hashes and action ids identify the RPC surface, they do not prove access.

Identifier typing is deliberately exact: `userId`, `account_id` and `objectId` are object carriers; substrings inside words such as `valid` or `provider` are not. Credential-named parameters are excluded from public contract output rather than guessed.

**Decision gate.** Extracted rows are normalized, carry provenance, and are split into three buckets: body-evidenced endpoints (registerable), unproven paths (runtime handoff), frontend routes (facts only).

**Failure modes and fallbacks.** Encrypted or base64 path fragments: decode with the techniques in Phase 6 before concluding a path is opaque. Micro-frontend bases: repeat per runtime. Wayback-only rows: fetch to confirm reachability before registering.

**Artifact.** `endpoints_static.jsonl` (with `evidence`, `method_evidence`, `provenance`), `routes_static.jsonl`, `params_static.jsonl`.

## Phase 4 - SSR data stores and runtime-injected configuration

**Goal.** Read the state the server inlined into HTML and the config the app fetches at load time; both leak auth material, roles, tenants, feature flags and internal base URLs more directly than the bundle.

```bash
curl -sk "$TARGET/" -o entry.html

python3 - <<'PY'
import re
html = open("entry.html", encoding="utf-8", errors="ignore").read()
patterns = {"next_data": r'<script id="__NEXT_DATA__" type="application/json">(.*?)</script>',
  "next_flight": r'self\.__next_f\.push\((.*?)\)\s*</script>', "nuxt": r'window\.__NUXT__\s*=\s*(\{.*?\})\s*</script>',
  "nuxt_data": r'<script[^>]+id="__NUXT_DATA__"[^>]*>(.*?)</script>', "sveltekit": r'__sveltekit_[a-z0-9]+',
  "remix": r'window\.__remixContext\s*=\s*(\{.*?\})\s*</script>', "astro": r'<astro-island[^>]+props="([^"]+)"',
  "preloaded": r'window\.__PRELOADED_STATE__\s*=\s*(\{.*?\})\s*</script>', "apollo": r'window\.__APOLLO_STATE__\s*=\s*(\{.*?\})\s*</script>',
  "rq": r'"dehydratedState"\s*:\s*(\{.*?\})\s*,\s*"'}
for name, pat in patterns.items():
    for m in re.finditer(pat, html, re.S):
        print(name, m.start(), m.group(1)[:120].replace("\n", " "))
PY

for ep in /config /env /runtime-config /_next/static/runtime-config; do
  curl -sk "$TARGET$ep" -H 'Accept: application/json' | head -c 2000; echo
done
grep -rhoE '(window|globalThis|self)\.(__ENV__|__CONFIG__|__SETTINGS__|RUNTIME_CONFIG|APP_CONFIG)' bundles/ | sort -u
```

Extract, per store: user identity shape (id, email domain, roles, permissions, tenant), auth material (tokens, refresh tokens, cookies, signed blobs), feature flags, environment and API base URLs, build/version identifiers, and any internal hostname. Tokens found here are secret material: record `kind + SHA-256 fingerprint + location`, never the value. Decode JWT claims (`alg`, `iss`, `aud`, `exp`, scopes) as evidence of what the token is for; do not attempt verification. The recorded traffic equivalent of a runtime config request is one `traffic_get` away when capture is on.

**Decision gate.** Every store either parsed into `ssr_state.json` with the extracted classes, or failed with the exact reason (absent, encrypted, malformed, blocked). At least the identity shape, roles/tenants and base URLs were checked or explicitly recorded absent.

**Failure modes and fallbacks.** HTML served under a WAF challenge: use captured traffic or an operator session. Next.js flight data split across many `self.__next_f.push` calls: concatenate in order before parsing. Astro props are URL-encoded JSON: `python3 -c "import urllib.parse,sys;print(urllib.parse.unquote(sys.argv[1]))"`. Store absent: a fact, not a failure.

**Artifact.** `ssr_state.json` (`store`, `extracted classes`, `fingerprints`, `base_urls`, `fingerprint_only: true`).

## Phase 5 - Secrets (fingerprint only)

**Goal.** Find hardcoded credential material, classify it, and record fingerprints and locations only. A client-side key is often expected to be public; the finding is what it unlocks, which is triaged and proven separately with `recon-code-leaks`.

The pipeline already scanned every captured body for nine specific kinds (`aws_access_key_id`, `github_token`, `google_api_key`, `slack_token`, `sendgrid_key`, `stripe_secret_key`, `jwt`, `private_key`, `assigned_secret`) and emitted fingerprints, file:line, kind and length. Treat its findings as the authoritative first pass. The local pass covers what the analyzer does not: recovered source, archived bundles, maps, and broader SDK patterns.

```bash
python3 - <<'PY'
import hashlib, os, re
pats = {"aws": r"\bAKIA[0-9A-Z]{16}\b", "google": r"\bAIza[0-9A-Za-z_-]{35}\b",
 "stripe": r"\b[sr]k_live_[0-9a-zA-Z]{16,}\b", "github": r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b",
 "slack": r"\bxox[baprs]-[0-9A-Za-z-]{10,250}\b", "supabase": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
 "private_key": r"-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----", "sentry_dsn": r"https://[0-9a-f]{32}@[a-z0-9.-]+/\d+"}
for root, _, files in os.walk("bundles"):
    for name in files:
        path = os.path.join(root, name)
        try:
            text = open(path, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        for kind, pat in pats.items():
            for m in re.finditer(pat, text):
                line = text.count("\n", 0, m.start()) + 1
                fp = hashlib.sha256(m.group(0).encode()).hexdigest()[:16]
                print(f"{kind} {path}:{line} fingerprint={fp} length={len(m.group(0))}")
PY
```

Rules: never print, store or paste the value; dedupe on `(kind, fingerprint)`; a rotated secret in an archived bundle is a new fingerprint only if it differs; treat `NEXT_PUBLIC_`, `REACT_APP_`, `VITE_`, `NUXT_PUBLIC_` values as public configuration by intent, not automatically as secrets; internal hostnames (`internal`, `admin`, `dev`, `staging`, `preprod`, `mesh`, `k8s`), database URLs and internal npm scopes are extraction targets of their own. Liveness and blast radius belong to `recon-code-leaks`; exposure policy belongs to `recon-information-disclosure`.

**Decision gate.** Every finding has kind, file:line and fingerprint; none has a value; duplicates collapsed; candidate kinds that need liveness are handed off with their fingerprints.

**Failure modes and fallbacks.** Minified one-line bundle: line numbers still work, file:line is enough. Base64-wrapped secrets: decode `atob` literals in Phase 6 first. False positives from SDK placeholders (`YOUR_API_KEY`, `<token>`): record as `placeholder` and move on.

**Artifact.** `secrets.jsonl` (`kind`, `file`, `line`, `fingerprint`, `length`, `source`).

## Phase 6 - AST or structural extraction and multi-pass recursion

**Goal.** Catch what regex misses (concatenation, template assembly, char codes, decoder tables) and then iterate until a full pass adds nothing.

No JavaScript parser is guaranteed in the environment, so do not pretend an AST pass happened. Use three honest layers, escalating only when the previous one is quiet:

1. **Tokenizer pass (`python3` or `node`)**: walk the file respecting strings, template literals, comments and regex literals, then extract string literals and call-site windows with balanced parentheses. This is what recovers `api.get("users")`, `url:` builders and factory calls that the flat regexes miss.
2. **Constant folding via `node:vm`**: evaluate literal expressions only, in an empty context with a timeout, never the bundle itself. This resolves `String.fromCharCode(47,97,112,105)`, `atob("...")`, base64 tables, XOR arrays and `[...].join("")`.
3. **Parser upgrade if already present**: check without installing. `node -e "require.resolve('acorn')"` succeeding means an AST pass is available; otherwise stay at layers 1 and 2 and record that the AST layer was unavailable.

```bash
node --check bundles/main.js >/dev/null 2>&1 && echo "syntax ok" || echo "check failed (ESM detection or real syntax error; keep analyzing)"
node - <<'JS'
const vm = require("node:vm"), fs = require("node:fs");
const src = fs.readFileSync("bundles/main.js", "utf8");
const calls = [...src.matchAll(/\batob\(\s*(["'])([A-Za-z0-9+/=_-]{8,})\1\s*\)/g)];
for (const [, , b64] of calls.slice(0, 200)) {
  try {
    const out = vm.runInNewContext(`atob(${JSON.stringify(b64)})`, Object.create(null), { timeout: 100 });
    if (typeof out === "string" && /^[\x20-\x7e]{4,}/.test(out)) console.log("decoded:", out.slice(0, 120));
  } catch {}
}
JS
```

Then iterate. Each pass has a defined trigger:

1. **Base-URL re-contextualization**: a discovered `baseURL = "https://api-internal.example/v3"` turns every relative `fetch("/users")` into an absolute endpoint; re-walk with the base prepended.
2. **Hostname expansion**: for each new internal host, search every bundle and recovered file for more paths under it.
3. **Environment resolution**: substitute values a config store or SSR state disclosed, then re-extract.
4. **Library conventions**: Apollo/urql `gql` templates, axios instance defaults, generated client method signatures.
5. **Chunk recursion**: follow chunk references from the manifest and from `import()` literals. The analyzer reconstructs references only; the bodies must already have been captured locally or through the pipeline, so a reference to an uncaptured chunk is a collection task, not an extraction task.

Convergence: the loop ends when one complete pass over every bundle and recovered file yields no new endpoint, hostname, parameter, secret fingerprint or env var. Record each pass's new-row count; the process is idempotent and re-runnable after deobfuscation.

**Decision gate.** At least one tokenizer pass and one constant-folding pass ran, plus the recursion passes; a pass with zero new rows closed the loop; the AST-layer status (present or unavailable) is recorded.

**Failure modes and fallbacks.** Parser absent: layers 1-2 still work and are the documented state. `node:vm` refuses a construct: narrow to the literal argument and skip the function wrapper. Massive file: process per 2MB window with a 200-byte overlap so a call split at the boundary is not lost.

**Artifact.** `passes.jsonl` (`pass`, `new_endpoints`, `new_params`, `new_hosts`, `new_secrets`), `endpoints_static.jsonl` updated in place.

## Phase 7 - Dependencies, client logic and WASM

**Goal.** Turn shipped version strings into CVE candidates, and read the client-side gate logic that the server is supposed to mirror.

```bash
grep -rhoE '"[a-z@/-]+":[[:space:]]*"[~^]?[0-9]+\.[0-9]+\.[0-9]+[^"]*"' bundles/ recovered/ | sort -u | head -80
grep -rhoE '(react|vue|angular|jquery|lodash|axios|next|nuxt)[^0-9]{0,40}[0-9]+\.[0-9]+\.[0-9]+' bundles/ | sort -u
grep -rhoE '(isAdmin|hasRole|hasPermission|role[[:space:]]*===?|permissions?\.[a-z]+)[^{;,]{0,80}' bundles/ | sort -u
grep -rhoE '(localStorage|sessionStorage)\.(setItem|getItem)[[:space:]]*\([[:space:]]*["'"'"'`][^"'"'"'`]+' bundles/ | sort -u
grep -rhoE '(redirect_uri|client_id|response_type|scope|code_challenge)[[:space:]]*[:=][[:space:]]*["'"'"'`][^"'"'"'`]+' bundles/ | sort -u
grep -rhoE '(TODO|FIXME|HACK|XXX|SECURITY)[^";]{0,80}' bundles/ recovered/ | head -40
```

Bundled versions plus an accidentally shipped `package.json` (`/package.json`, `/node_modules/package.json`) give exact versions. Query a public advisory source directly rather than guessing:

```bash
curl -s https://api.osv.dev/v1/query -H 'Content-Type: application/json' \
  -d '{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.4"}' | jq -r '.vulns[]? | [.id, .summary] | @tsv'
```

A version match is a lead, not a finding: `advisory-evaluation` decides applicability from reachability and preconditions. Internal npm scopes (`"@company/*"`) are dependency-confusion candidates for the dependency-confusion class skill.

WASM: list modules, then inspect imports and exports through Node's WebAssembly API, which is available without disassembler tooling; extract printable strings with `python3`.

```bash
node - <<'JS'
const fs = require("node:fs");
for (const p of fs.readdirSync("bundles").filter(f => f.endsWith(".wasm"))) {
  try {
    const m = new WebAssembly.Module(fs.readFileSync("bundles/" + p));
    console.log("==", p);
    console.log("imports:", WebAssembly.Module.imports(m).map(i => `${i.module}.${i.name}`).join(", "));
    console.log("exports:", WebAssembly.Module.exports(m).map(e => `${e.name}:${e.kind}`).join(", "));
  } catch (e) { console.log("==", p, "unreadable:", e.message); }
}
JS
python3 - <<'PY'
import re, pathlib
for p in pathlib.Path("bundles").rglob("*.wasm"):
    data = p.read_bytes()
    for s in re.findall(rb"[\x20-\x7e]{8,}", data):
        t = s.decode()
        if any(k in t for k in ("http", "/api", "token", "key", "auth", "license")):
            print(p, t[:120])
PY
```

Deep WASM logic remains static-only here; name the blocked class and hand the dynamic half to `js-runtime-audit`.

**Decision gate.** Every bundled library with a version gets an advisory lookup or a recorded "no version evidence"; client-side gates are listed with file:line; WASM modules are either inspected or recorded as blocked.

**Failure modes and fallbacks.** Versions only in source maps: query recovered `package.json`-shaped files. No OSV reachability: record versions as a fact and hand them to `advisory-evaluation`, which owns the decision. WASM encrypted/packed: static strings may still leak URLs and error text.

**Artifact.** `deps.json` (`library`, `version`, `advisories[]`, `reachability: pending|ruled-out|needs-test`), `client_logic.json`, `wasm.json`.

## Phase 8 - Deobfuscation handoff

**Goal.** Decide quickly whether the bundle is worth deobfuscating, do the cheap layers in place, and hand the expensive ones to the skill that owns them.

Escalate here only when patterns are one-lined, variables are single letters, string tables dominate, and extraction is quiet.

| Situation | Do this | Handoff |
|---|---|---|
| whitespace only | reflow with a local tokenizer script that inserts newlines after `;`, `{`, `}` outside strings | none; re-run Phases 3-6 |
| string-array obfuscation | extract the decoder call sites, evaluate the decoder with `node:vm` in an empty context, substitute results, re-extract | none |
| control-flow flattening | static timebox (two passes); then reason from runtime evidence | `js-runtime-audit` for dynamic observation of the decoded logic |
| JSVMP / custom bytecode | static enumeration stops; name the blocker | `js-runtime-audit` (operator console) or record blocked |
| packed WASM | imports/exports plus strings (Phase 7); logic remains opaque | `js-runtime-audit`, then `source-aware-sast` if source is later obtained |

Rules: keep the deobfuscated tree as the working copy and re-run Phases 3-7 on it; never let an obfuscated bundle consume the whole budget; never claim a deobfuscation that did not happen. There is no guaranteed third-party deobfuscator in this environment, so the handoff is explicit rather than assumed.

**Decision gate.** Each obfuscated bundle is classified (not obfuscated, decoded in place, handed off, or blocked) and the re-extraction either ran or has a recorded reason.

**Failure modes and fallbacks.** A decoder that needs `window` or `document` under `node:vm` gets empty stubs for those globals; if it still refuses, record the class blocked and hand off. A bundle that resists two static passes is not worth a third; the dynamic half answers faster.

**Artifact.** `deobf/` and a line in `passes.jsonl` naming the layer used.

## Phase 9 - Dedup and recording

**Goal.** One canonical row per real endpoint, registered once, with the unresolved items turned into facts and intents.

**Dedup rule, applied to every extraction path.**

- **Endpoints**: key on `(host, normalized path template, method)`. Lowercase the host, collapse duplicate slashes, replace numeric/UUID/template segments with `{id}`, strip query strings (parameters are recorded separately), and keep one trailing-slash form per path family. An unknown method is a distinct key from a known one; when runtime later proves the verb, update that row rather than adding a second endpoint.
- **Parameters**: union field names per normalized route with source (`static` / `runtime` / `archive`); a route seen from two sources is marked `both`. Parameter objects merge per `(location, name)` in the asset store, so do not fight the merge with contradictory values.
- **Bodies**: content addressing already collapses duplicates; one protected file per unique body per task, one record per `(file, analyzer, version)`.
- **Secrets**: dedupe on `(kind, fingerprint)`; fingerprints from an archived bundle count as new only when they differ.
- **Routes**: frontend routes dedupe per `(host, path)` and never share rows with endpoints.
- **Against the store and the pipeline**: promoted ids from `js_pipeline` and existing assets are already registered. Only manual, method-evidenced local findings need `insert_assets`, and `insert_assets` merges repeats by its own identity key.

**Recording contract.**

1. **`insert_assets`** for endpoints found in the local channel that carry body-evidenced verbs: `service` row for the host once, `endpoint` rows with `url` (scheme + host + path, query stripped) and upper-case `method`, `params` with location/name/type, `auth` appended. Hosts from a bundle that are not in task scope stay facts, never assets: manual insertion auto-scopes the host and silently widens authorization.
2. **`record_fact`** one fact per bundle or phase conclusion with the asset ids it concerns: extraction totals, source-map result, SSR store classes, secret fingerprints, CVE leads, blocked classes, and the negative results ("no source map", "no relative routes", "WASM logic not recovered"). One line of evidence: command/tool plus the proving output; `observed` only for what was seen.
3. **`add_intent`** for surface the budget did not resolve, with target `asset_ids` and `parent_ids` naming the facts that justify it, for example "prove the shadow admin route /admin/audit with runtime traffic, parent: the route-table fact, assets: the service".
4. **No `report_finding`** here. Recon writes facts; proof skills write findings.

**Decision gate.** Every row has one canonical key, every manual insert carries evidence, and every unresolved row is a fact or an intent; the artifact is the inserted asset ids plus the fact ids that carry the provenance.

**Failure modes and fallbacks.** A dirty list of variants pollutes the merged parameters: re-normalize before inserting rather than deleting afterwards. A host that fails the scope check keeps its row as a fact. A duplicate insert is a merge, which is success, not a retry.

**Definition of Done.**

- [ ] Every captured JS body in the export window has a file id and a record, or a recorded reason it is not analyzable.
- [ ] Source maps were attempted per bundle; recovered source was re-analyzed or the map status is recorded.
- [ ] Endpoints are extracted, normalized, deduplicated and split into registerable, unproven and route-only buckets.
- [ ] The relative-route gap was checked where client builders exist.
- [ ] SSR stores and runtime config were parsed or recorded absent.
- [ ] Secrets are fingerprints only, deduplicated, with file:line.
- [ ] The structural pass and at least one recursion loop ran to convergence.
- [ ] Library versions have advisory leads or recorded absence; client gates are listed.
- [ ] Obfuscated bundles are decoded, handed off, or blocked with the class named.
- [ ] Recording is done: assets inserted where evidenced, facts written with asset ids, intents opened for the remainder.

## Budgeted stop rules

Declare before Phase 1: wall-clock minutes, collection passes, recursion passes, deobfuscation timebox, and how many library lookups.

Stop a lane when any of these holds, and record which:

- **Collection convergence**: a complete pass adds no new file id or candidate, and `exported < limit` proved the export window covered the captured set.
- **Extraction convergence**: a full structural pass yields zero new endpoints, parameters, hosts, secrets or env vars.
- **Budget**: the pass or time budget is spent; unprocessed bundles become a listed gap, not an unfinished claim.
- **Hard blocker**: capture off and no local fetch possible, tool binding missing, scope denial, or parser/decoder unavailable for the only remaining bundle.
- **Definition of Done met**.

Never treat one pass as completeness. There is no bundle-count cap, because a single overlooked lazy chunk can hide the whole admin API; there is a budget, and the remainder is written down.

## Evidence bar

| Claim | Minimum evidence |
|---|---|
| endpoint, method | file:line with explicit method syntax, or captured exchange id with that method |
| endpoint path only | file:line or chunk reference, labeled `unproven_method` |
| source map recovered | map URL or data URI, status, recovered file count |
| SSR store class | store name, JSON path, fingerprint of the sensitive values |
| secret | kind, file:line, fingerprint, length (never the value) |
| library CVE lead | exact version, evidence file:line, advisory id, applicability still pending |
| chunk reference | parent file id plus the reference literal |
| blocked class | what was tried, what stopped it, which skill would close it |

## Pitfalls and recoveries

| Pitfall | Symptom | Recovery |
|---|---|---|
| Pasting a bundle into context | token budget gone, no artifact | never read a minified bundle; analyze on disk |
| Pipeline limit left at default | old lazy chunks never analyzed | estimate captured JS rows and raise `limit` once |
| Trusting a degraded record as complete | counts lower than the bundle suggests | read warnings; re-run after fixing the degraded stage |
| `sourcesContent` null | recovered tree empty | fetch named sources in scope, or keep what the map gives |
| Relative routes ignored | all endpoints under `/api/` even though builders exist | Phase 3b gap check before closing extraction |
| Out-of-scope host inserted | task scope widened silently | out-of-scope hosts stay facts |
| Obfuscation eats the budget | no endpoints, hours spent | timebox, classify, hand off |
| CVE claimed from version alone | unsupported finding | hand to `advisory-evaluation`; record a lead, not a finding |

## Composes With

| Skill | Direction |
|---|---|
| `recon-archive-intel` | Supplies archived bundle URLs and historical JavaScript; `recon_run` is a metadata-only sweep, so URL rows come from the archive APIs it documents. |
| `recon-content-discovery` | Consumes this skill's endpoint and parameter extracts for the path and parameter grid. |
| `recon-information-disclosure` | Interprets exposed maps, `package.json`, internal hostnames and leaked bundles as findings. |
| `js-runtime-audit` | Dynamic counterpart: in-page execution, storage, postMessage, WebSocket, source-map stepping. |
| `api-recon` | Turns this skill's unproven routes and parameters into a runtime-confirmed inventory. |
| `source-map-exposure` | Proves a recovered map is served and is a finding in its own right. |
| `advisory-evaluation` | Decides whether a bundled library version is reachable and reportable. |
| `recon-code-leaks` | Triages a fingerprinted secret for liveness and registers what it unlocks. |
| `websocket-security` | Tests WebSocket endpoints found in bundles and traffic. |
| `traffic-to-client` | Turns captured exchanges into a replayable client for fuzzing. |

## Exit Gate

Collection and extraction are complete only when all of these hold:

- At least three live passes ran, or the target is static and that is recorded, and the last pass added no new unique JavaScript or candidate; the export window is proven to cover the captured set.
- Every bundle got source-map recovery attempted, and both the pattern and structural extraction passes ran; a parse or parser limitation is recorded rather than assumed away.
- Inline scripts, historical bundles, lazy chunks and relative-route builders were considered, not only the entry bundle.
- Merged bodies are hashed and deduplicated; no fetch left scope.
- Extracted endpoints are deduplicated against the pipeline's promoted ids and the store, and parameters are merged per route.
- Every body-evidenced in-scope endpoint with a resolvable origin is an asset; out-of-scope hosts stay facts with their reason; every unpromoted candidate has its reason documented.
- Blocked classes are named honestly ("WASM auth logic not recovered", "JSVMP prevents static extraction"), each with the handoff that would close it.
- Secrets exist only as fingerprints with file:line provenance; no value appears in any artifact or fact.
- The closing fact lists counts, budget spent, and the explicit not-run list.
