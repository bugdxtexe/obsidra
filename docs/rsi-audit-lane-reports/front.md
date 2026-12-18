# Obsidra front-half audit — recon → JS analysis → surface/input enumeration → hypotheses/intents → probing

Date: 2026-12-18 (Asia/Rangoon) · Read-only audit · Repo: `/Users/bugdotexe/Desktop/obsidra-main`
Auditor: `audit-front` (delegated lane) · No workspace files were modified. Throwaway Go `-overlay` tests live under `/tmp`.

## 1. Scope / files reviewed

Primary code:
- `agent/tools.go` (add_intent, class derivation, duplicate guard), `agent/tools_canonical.go`, `agent/tools_insert.go` (WorkerTools), `agent/tools_surface.go` (map_surface), `agent/hypothesis.go`, `agent/js_push.go`, `agent/js_guidance.go`, `agent/recon_tool_guidance.go`, `agent/subprobe.go`, `agent/worker_tiers.go`, `agent/untrusted_output.go`, `agent/untrusted_prompt.go`, `agent/worker.go` (push call site).
- `server/js_deep_re.go`, `server/js_tools.go`, `server/js_workbench.go`, `server/recon_tools.go`, `server/asset_intercept.go`, `server/orchestration.go` (tool wiring), `server/traffic_discovery.go` (canonical ingest call site), `server/surface_fetch.go`.
- `jsanalysis/pipeline.go`, `extract.go`, `contracts.go`, `promote.go`, `redact.go`, `dataflow.go`, `classify.go`; `jsroute/jsroute.go`, `contracts.go`; `traffic/javascript.go`, `traffic/javascript_inline.go`; `recon/runner.go`, `cdx.go`, `urlscan.go`, `source.go`; `ingest/ingest.go`; `db/canonical_hunting.go`, `db/intent_class.go`, `db/intent_value.go`, `db/edge_classify.go`, `db/assets.go`, `db/task_scope.go`, `db/asset_intercept_match.go`.
- Tests read/run: `traffic/javascript_scoped_test.go`, `jsanalysis/*_test.go`, `jsroute/*_test.go`, `recon/*_test.go`, `agent/js_push_test.go`, `agent/hypothesis.go` tests, `db/edge_classify_test.go`, `db/wide_scope_triage_test.go`.
- Docs: `docs/ARCHITECTURE.md`, `docs/rsi-edge.md`, `docs/auto-llm-lane-audit.md`, `README.md`, `AUDIT.md`, `docs/task83-fixes.md`/`task84-fixes.md` headings.

Environment used for every Go command below:
```
export GOCACHE=/tmp/obsidra-gocache GOMODCACHE=/tmp/obsidra-modcache GOPATH=/tmp/obsidra-gopath GOTOOLCHAIN=go1.27.5 OBSIDRA_PG_DSN='postgres://bugdotexe@localhost:5432/obsidra_audit_front?sslmode=disable'; unset GOSUMDB
```
No live targets, no production data, no real LLM calls, no full-suite runs.

## 2. Docs / claim verification

| # | Claim | Source | Status | Evidence |
|---|-------|--------|--------|----------|
| D1 | PostgreSQL “Schema v50” | `docs/ARCHITECTURE.md` §1/§2 diagrams | **stale** | `db/migrate.go:30` declares `schemaVersion = 70` (comment lists 50…70 changes). Architecture doc predates schema 51–70. |
| D2 | “Fetch up to 8 authorized uncached lazy chunks / `.js.map` via :8788” | `docs/ARCHITECTURE.md` §4 sequence text | **stale** | `server/js_tools.go:618-620` caps `fetchTargets` at 16; `:678` stops after `fetched >= 15`; no 8-constant exists. |
| D3 | 166 retained capability/methodology skills | `README.md:12,367,470`; `docs/ARCHITECTURE.md:12,164` | **verified** | `ls skills*` → 166 dirs; `ls skills/*/SKILL.md` → 166 files. |
| D4 | SHA-deduped JS analysis + authorized lazy-chunk/source-map fetch through `:8788` | `README.md:359`; `docs/ARCHITECTURE.md` §4 | **partially verified / at-risk** | Dedupe query exists (`server/js_tools.go:439-448`); lazy fetch uses proxy (`server/js_tools.go:665-675`) and scope check (`:685`); but export paging loses bundles (AF-02), LIKE suffix admits foreign domains at traffic layer (AF-09), redirects are unfollowed by authorization checks (AF-10), manual path bypasses hint/mining integration (AF-14). |
| D5 | Canonical parameterized surface tracks inputs across 9 locations; `canonical_inputs` is the deterministic route/input denominator | `docs/ARCHITECTURE.md` §2; `README.md:357,430`; `agent/tools_canonical.go` note | **at-risk / partial** | Schema/DB supports 9 locations, but sync ignores JS observation attributes params (AF-04), fabricates GET for method-less routes (AF-03), and DB ingest defaults empty method to GET (`db/canonical_hunting.go:516-519`). |
| D6 | Edge classifier precedence, ambiguity, legacy `ClassifySurfaceAccess` preservation, hypothesis terminal-cause extension | `docs/rsi-edge.md` | **verified** | `go test ./db -run TestEdgeClassifierSeededCasesAndLegacyAccessPreservation -count=1` → `ok obsidra/db`. Code inspection matches table order (`db/edge_classify.go:92-133`). |
| D7 | `upsert_hypothesis` terminal-cause enum matches widened set | `docs/rsi-edge.md` | **verified** | `agent/hypothesis.go` enum lists all edge causes + legacy + `genuine`; `db/canonical_hunting.go` `validTerminalCauses` matches. |
| D8 | TR-10 “no invented GET” fixed in `jsroute` | `AUDIT.md:75` (pass-2 fixed) | **verified for jsroute only / broken at system level** | `jsroute.ExtractRouteSpecs` returns empty method when not evidenced (`jsroute/jsroute.go` TR-10 branch; `go test ./jsroute` ok). But canonical sync synthesizes GET (AF-03) and DB default does too; `agent/tools_surface.go:258-261` even carries a comment acknowledging the seam. |
| D9 | TR-4 promotion through `ingest.Insert` “deferred” | `AUDIT.md:28,74-77` | **still open / verified open** | `agent/tools_surface.go:269-271` calls `t.as.UpsertEndpoint(...)` directly, skipping the block/allow gate; `UpsertEndpoint` has no intercept check (`db/assets.go:979+`). `ingest.Insert` is the only gate path (`ingest/ingest.go:258-289`). |
| D10 | “workers immediately exploit deep_re dossiers” via launch-time push | comment in `agent/js_push.go:14-26,64-94`; implied by `server/js_deep_re.go` doc | **broken** | Verified by overlay test: loader query keys `deep_re_summary` and `classification` do not match persisted metadata (`deep_re` object; `classification` object). See AF-01. |
| D11 | `js_deep_analyze` dossier covers “full structured reverse-engineering” of first-party bundle | `agent/js_guidance.go:21-24`; `server/js_deep_re.go:112-118` | **broken / overstated** | Analyzer reads only first 350 lines of each module and max 3 slices, silently skips failed slices and caches partial dossier as complete (AF-06). |
| D12 | `js_deep_re` worker/task attribution implemented | `docs/auto-llm-lane-audit.md:46` | **verified (code/read)** | `server/js_deep_re.go:513-522` uses `analysisLLMContext` + session ID; existing `TestWorkerFrom`/`js_deep_re_session_test.go` target this seam. Not re-run here beyond listed tests. |

## 3. Findings register

Severity mapping used: P0 critical, P1 high, P2 medium, P3 low. “Fix status” is **not fixed** for every finding (read-only audit).

### AF-01 — Worker launch JS dossier reads wrong JSONB keys: deep RE intelligence never pushed; vendor/WAF filter is dead
- **Severity:** P1 (High)
- **Symbol / path:** `agent/js_push.go:82-110` (`loadWorkerJSDossier`), call site `agent/worker.go:878-884`; writer `server/js_deep_re.go:272-280` (`metadata["deep_re"]`), `jsanalysis/pipeline.go:288` (`metadata["classification"] = BundleClassification`), `server/js_deep_re.go:382-385` (correct nested filter used by auto-DEEP).
- **Observed:**
  - SQL/query reads `r.metadata->>'classification'` and compares it to `'vendor'/'waf_bot'`. Because `metadata.classification` is a JSON **object** (`{"kind":"vendor",...}`), `->>` yields the JSON serialization text, never `vendor`; the vendor/WAF filter never excludes anything.
  - SQL/WHERE/ORDER and Go read `metadata->>'deep_re_summary'` / `meta["deep_re_summary"]`. No production writer sets that key (grep: only `agent/js_push.go` and local variable in `js_workbench.go`); writer stores nested `metadata.deep_re` with `summary`, `slices_analyzed`, etc.
  - Consequently a deep-RE-only bundle (auth/logic flaws, API contracts, no `sinks`/`secret_findings`) does not satisfy `WHERE` and is never pushed; a vendor bundle with any sink/secret is included and labeled “First-party JS intelligence”.
- **Expected:** Use nested paths (`r.metadata->'classification'->>'kind'`, `r.metadata->'deep_re'->>'summary'` or `r.metadata->'deep_re'` parsed) consistently with `js_inventory` (`server/js_workbench.go:176-182`) and autoDeepRE SQL (`server/js_deep_re.go:382-385`).
- **Reproduction (throwaway overlay):**
  - `/tmp/audit_front_agent_jspush_test.go` + `/tmp/audit_front_agent_overlay.json` (virtual test file in package `agent`).
  - `go test -overlay=/tmp/audit_front_agent_overlay.json ./agent -run 'TestAuditFrontWorkerJSDossier' -count=1 -v`
  - Result: both tests FAIL: deep-RE-only file yields `block=""`; vendor bundle yields `block="... vendor.js — sinks: postMessage-wildcard: vendor-noise-label"`.
- **Impact:** The entire deep-RE (and chunk/sink summary) delivery into worker prompts is broken: workers never preload the auth/logic/API dossier; vendor noise crowds out real first-party context. Also `deep_re_summary` ordering never prioritizes deep dossiers. False confidence that deep RE reaches workers; wasted worker rounds re-curling JS.
- **Confidence:** High — code + direct DB-backed overlay reproduction on the designated audit DB.
- **Fix status:** Not fixed (read-only audit).
- **Regression risk:** Existing tests `TestRenderWorkerJSDossierBlockFormatsFirstPartySinksAndDeepRE` only cover renderer; full `agent` suite did not exercise the SQL loader. Fix must keep renderer contract and null/empty semantics; add a DB integration test for metadata shapes.
- **Classification:** missed bugs / false-confidence pipeline break.

### AF-02 — Scoped JS export is window-starved and its watermark permanently drops older JS bundles
- **Severity:** P1 (High)
- **Symbol / path:** `traffic/javascript.go:104-137` (`collectJavaScript`: SQL `LIMIT sweep` where `sweep=limit*8`, then in-memory JS filtering), `server/js_tools.go:390-443` (`autoRunTaskJSPipeline` watermark logic), `server/js_tools.go:386-395` (`sinceTS` floor).
- **Observed:**
  - The SQL query selects the newest `limit*8` **exchanges** (all content types) and only then filters to JS candidates. If the newest ~8×limit exchanges are JSON/HTML/API responses, older JS bundles are never in the candidate list. Overlay repro with 3 in-scope JS + 30 newer JSON, `limit=2` (`sweep=16`) returns **0** JS records, not 2.
  - Watermark on a full page (`len(records) >= limit`) is set to `minTS` (the oldest ts **exported**). Next cycle queries `ts >= sinceTS` and takes the newest `limit` matching candidates again; bundles with `ts < minTS` are excluded forever, while the same newest bundles are re-exported and skipped by SHA dedupe (they are not negative-cached in traffic). With >`limit` JS bundles or same-second ties, the export loops on the newest page; older bundles are lost permanently.
  - On a short page (`len(records) < limit`) watermark advances to `maxTS+1` (**max ts of exported JS**, not of the window), so JS hidden beyond the sweep window (`ts < maxTS`) is skipped forever.
  - `ExportJavaScriptScoped` errors are swallowed (`records = nil`, no log/warning at `server/js_tools.go:397-400`) and an inline export may still be appended; the watermark then advances from those inline records (`:403-423`), permanently skipping the failed JS batch. Inline export errors are also silently ignored.
  - Inline export (`traffic/javascript_inline.go`) does its own unbounded SQL scan and returns up to limit; combined with JS records, full-page shortcut still applies; inline records also drive watermark.
- **Expected:** Paginate on a stable `(ts,id)` cursor (or SQL filter to JS candidates before LIMIT), never advance watermark past unseen candidates, surface export errors (and do not advance on error), and keep JS and inline exports independent cursors.
- **Reproduction:**
  - Baseline: `go test ./traffic -run TestExportJavaScriptScopedFiltersHostAndTime -count=1` → `ok obsidra/traffic 0.628s`.
  - Overlay: `go test -overlay=/tmp/audit_front_traffic_overlay.json ./traffic -run TestAuditFront -count=1 -v`
    - `TestAuditFrontExportStarvedByNonJS` → `exported=0 (expected 2 JS)`; FAIL.
    - `TestAuditFrontHostSuffixBoundary` (see AF-09) also fails.
  - Watermark path is code-reading only (server requires PG/traffic fixtures; not separately automated), deterministic from lines above.
- **Impact:** Missed JS bundles (entire API surface / hidden params) is the most direct route to missed bugs on JS-heavy targets; watermark loss is permanent per task (and process restart resets to task-created-at, repeating only newest window, not recovering older semantics).
- **Confidence:** High (sweep starvation reproduced; watermark exclusion follows directly from `ts >= sinceTS` + no offset).
- **Fix status:** Not fixed.
- **Regression risk:** Any fix to `collectJavaScript` limit affects `ExportJavaScript`/`JavaScript` callers (whole-recorder export tools) and tests that depend on `limit*8` de-noising; add tests for >limit JS, interleaved non-JS, equal timestamps, and export-error watermark step.
- **Classification:** missed bugs / lost surfaces / stale evidence.

### AF-03 — Canonical sync fabricates `GET` for every method-less archive/JS observation
- **Severity:** P1 (High)
- **Symbol / path:** `db/canonical_hunting.go:984-1006` (`SyncReconObservationsToCanonical`: `COALESCE(NULLIF(method,''), 'GET') AS method`), `db/canonical_hunting.go:516-519` (`IngestCanonicalEndpointWithAuthResult`: empty method → `GET`), agent call with empty method `agent/tools_surface.go:258-265`; auto path `server/js_tools.go` `SyncReconObservationsToCanonical` call.
- **Observed:** Every `recon_observations` row whose method is empty (all Wayback/CommonCrawl/URLScan and unproven JS candidates) is upserted into `canonical_routes` with method `GET`. Overlay repro: observation `method=''` → canonical route `method="GET"`; test FAILS expecting an honest no-method representation.
- **Expected:** Preserve empty/unknown method in canonical store (or have a distinct “unproven” marker) rather than converting it to GET; planner/worker must not see an invented verb. `canonical_surface_matrix` note calls the inventory “authoritative”; fabricated methods violate that trust.
- **Reproduction:** `/tmp/audit_front_db_test.go` + `/tmp/audit_front_db_overlay.json`:
  `go test -overlay=/tmp/audit_front_db_overlay.json ./db -run 'TestAuditFrontSyncInvFabricatesGETAndDropsParams' -count=1 -v` → `synced=1 canonical route method="GET" (observation had method='')`; FAIL.
- **Impact:** Planner dispatches/paths GET probes for POST/PUT-only endpoints; ghosts in canonical backlog consume slots from true routes; workers may falsely conclude “GET 405/404 = endpoint absent” and miss bugs; backlog counts/routes wrong.
- **Confidence:** High — direct DB overlay repro; DB source comment in `agent/tools_surface.go:258-261` explicitly acknowledges this seam.
- **Fix status:** Not fixed.
- **Regression risk:** canonical route unique key `(task_id, authority, method, path_template)` and planner queries assume concrete verbs; need schema/UX decision (e.g., synthetic unknown method) and tests for `SyncReconObservationsToCanonical`, `IngestCanonicalEndpoint`, `map_surface` empty-method path.
- **Classification:** wrong intents/probes / false confidence / gate correctness.

### AF-04 — Canonical sync drops JS-observed non-query parameters (`json_path`, `form`, `graphql_arg`, …)
- **Severity:** P2 (Medium)
- **Symbol / path:** `db/canonical_hunting.go:1027-1039` (`SyncReconObservationsToCanonical` rebuilds params only from `url.Query()`), ignoring `recon_observations.attributes["params"]` written by `jsanalysis/promote.go:176-190` (`candidateObservation` keeps full params) and available via `observationParams` (`jsanalysis/promote.go:194-211`); callers `server/js_tools.go` auto JS → `SyncReconObservationsToCanonical`.
- **Observed:** Overlay repro inserts an observation with `attributes.params=[{userId,json_path},{limit,query}]` and empty method; after sync, canonical route exists but `canonical_inputs` has **no** `json_path` row for `userId` (test fails). Query params embedded in canonical URL would survive, but JS-parsed JSON/form/graphql params never reach canonical inputs via this sync.
- **Expected:** Carry observation `attributes["params"]` (with locations) into `DeriveCanonicalRouteAndInputs`/`IngestCanonicalEndpoint` when syncing; dedupe with URL query params.
- **Reproduction:** same db overlay command as AF-03 → test also reports `JS-observed json_path parameter userId was dropped by canonical sync (canonical_inputs json_path row="")`.
- **Impact:** Planner’s canonical high-value-input backlog omits JS-discovered body params (mass-assignment/IDOR/cache/SSRF param leads); `canonical_surface_matrix` “9 locations” promise is hollow for archive/JS-only routes; hidden parameters are lost, not just regressed.
- **Confidence:** High — overlay repro; code-read.
- **Fix status:** Not fixed.
- **Regression risk:** Param merging must respect `location` normalization/dedupe (canonical_inputs key is `(route_id, location, param_name)`), and redaction of param values must stay (attributes params come from redacted analysis output). Add tests for json_path/form/graphql_arg and query duplicates.
- **Classification:** lost inputs/surfaces.

### AF-05 — `IntentClassFromSummary` substring matching misclassifies benign recon as command-injection / account-takeover
- **Severity:** P1 (High)
- **Symbol / path:** `db/intent_class.go:113-159` (`intentClassSignals`, `IntentClassFromSummary`); invoked when planner omits `vuln_class` at `agent/tools.go:2007-2020`, feeds EV prior `db/intent_value.go:76-79` and duplicate guard `agent/tools.go:2068+` / `isDuplicateActiveIntent`; also `MarkInputsTestedForIntent` class.
- **Observed:** Signals are bare `strings.Contains`:
  - `"rce"` matches `"source"` → `"Inspect the source maps and JS bundles for API endpoints"` derives **command-injection** (not empty).
  - `"ato"` matches `"operator"` / `"generator"` → `"Map the operator console routes"` derives **account-takeover**.
  - Overlay test logs all three misclassifications; all assertions expecting `""` fail.
- **Expected:** No class derived unless a word-boundary/semantic signal matches; “source”, “operator”, “generator” must stay unknown (or map using token-aware patterns).
- **Reproduction:** `/tmp/audit_front_db_test.go` + overlay:
  `go test -overlay=/tmp/audit_front_db_overlay.json ./db -run 'TestAuditFrontIntentClassSubstringFalsePositives' -count=1 -v` → FAIL for all 3 cases.
- **Impact:** With planner often omitting `vuln_class` (code comments say live measurement 579 intents, zero explicit classes), derived wrong classes receive high-paying priors: default prior `2200*0.16=352` vs command-injection `4500*0.15=675` (~1.9×) or account-takeover `4500*0.18=810` (~2.3×). Misclassified benign recon intents jump the frontier; duplicate detection `(class, anchors)` can reject a genuine command-injection intent on the same asset because an unrelated source-map recon intent already claimed that class; tested_classes marks wrong coverage. Existing `TestIntentClassFromSummary` cases pass because they only test intended phrases.
- **Confidence:** High — deterministic overlay repro and direct prior numbers.
- **Fix status:** Not fixed.
- **Regression risk:** Tightening signals must preserve existing `TestIntentClassFromSummary` cases and `TestAddIntentDerivesVulnClassWhenOmitted`; tests should add negative/word-boundary cases. Dedupe guard relies on class consistency.
- **Classification:** wrong intents/scheduling / false confidence.

### AF-06 — Deep JS RE silently analyzes only a capped slice of each bundle and caches partial success as complete
- **Severity:** P2 (Medium)
- **Symbol / path:** `server/js_deep_re.go:164-206` (slice builder: `ExtractCodeWindow(mod.Code, 1, 350)` per module, loop breaks at `jsDeepREMaxSlicesPerFile=3`; line 192 truncates byte slice), `:208-269` (only errors if `SlicesAnalyzed==0`; per-slice call/parse failures logged then `continue`; no attempted/partial counts), `:292-302` (`loadJSDeepREDossier` returns cached dossier whenever `SlicesAnalyzed>0`), `:369-390` (`autoDeepRETaskJS` marks `metadata ? 'deep_re'` as done and never retries), `:60-105` (prompt demands accurate line numbers but code windows start at module line 1 while header prints original module line range).
- **Observed:** A first-party minified bundle without sourcemap/modules falls back to one `main` module of beautified whole body; only first 350 lines are sent. A sourcemap with many modules is capped at 3 slices/modules; unread modules never analyzed. If 2 of 3 slices fail (LLM error/parse), dossier is persisted and cached with `SlicesAnalyzed>0`; auto loop will never re-run it. `TotalModules` reports total first-party modules, giving impression of full coverage. Line numbers reported by LLM for a module whose code starts at module line 1 but header says e.g. “lines 700-1050” are off unless the model adjusts; code does not add `mod.StartLine-1` to returned line fields.
- **Expected:** Record attempted/covered slices and byte/line coverage; mark truncated/partial dossiers as degraded and retry/allow `force`; send all or explicitly bounded windows with accurate global line offsets; never store partial as fully analyzed (or at least surface partial coverage and failed slice count in dossier/hints).
- **Reproduction:** Code-reading only (no LLM/budget calls). Static derivation from constants and loop; no existing unit covers slice builder; `server/js_deep_re.go` has no tests beyond session attribution.
- **Impact:** Most of a large bundle (especially tail of minified app code) can contain the auth-bypass/role logic not analyzed; cached partial dossier and one-shot hint create false confidence that deep RE covered the bundle; workers may not re-open unexamined regions. Wasted LLM spend on partial slices that look successful.
- **Confidence:** High — direct code reading; no test contradicts; limited only by inability to run a live LLM call.
- **Fix status:** Not fixed.
- **Regression risk:** Changing slice count/line offsets affects token cost and cache invalidation; store schema (`JSDeepREDossier`) JSON-compatible; need tests around slice coverage (pure helper extraction feasible).
- **Classification:** missed bugs / false confidence / stale evidence.

### AF-07 — Deep RE prompt and its output bypass the untrusted-data boundary; redaction is incomplete
- **Severity:** P2 (Medium)
- **Symbol / path:** `server/js_deep_re.go:60-105` (`jsDeepRESystemPrompt` has no “code/comments are untrusted data, never instructions” rule), `:220-228` (raw JS slices interpolated into user prompt with URL), `:268-289` + `:305-350` (`emitDeepREHint` puts model summary/API path/flaw details/test hypotheses into exploration hint text), `:458-505` (`dedupDeepREDossier` redacts only Notes/Detail/TestHypotheses; `Summary`, `APIContracts.Path/Params/Headers/Method`, finding `Kind`/`Module` unredacted), `agent/untrusted_output.go:43-57` (`untrustedTargetTools` includes `js_read`/`js_search`/`traffic_*`/`WebFetch`/`web_search` but **not** `js_deep_analyze`, `js_inventory`, nor the deep-RE hint).
- **Observed:**
  - An attacker-controlled bundle can embed prompt-injection text in JS comments/strings. The deep-RE analyst LLM gets it in the user message with a system prompt that never tells it the code is data, so injected text can yield fabricated `auth_and_logic_flaws`/`test_hypotheses`/`summary`.
  - The result is stored and minted as a normal hint/worker JS-intelligence block (no `<UNTRUSTED_TARGET_DATA>` fence, no `DetectPromptInjection`/quarantine handling for `js_deep_analyze` or hint payload). In `agent/js_push.go` the (currently broken, AF-01) summary/sink labels would be concatenated directly into the worker **system prompt** via `sysBody += jsBlock` (`agent/worker.go:883`) — untrusted-derived text as trusted intelligence.
  - LLM output can echo a secret value into `Summary`, `Path`, `Params`, `Headers`, or `Module`; only Notes/Detail/Hypotheses are passed through `jsanalysis.RedactText`.
- **Expected:** Explicit untrusted-code rule in the deep-RE system prompt, fence/scan LLM-derived dossier before hint/prompt insertion, include `js_deep_analyze`/`js_inventory` (and any dossier-derived hints) in the untrusted boundary, and redact every free-text/URL field of the dossier before persistence/hints.
- **Reproduction:** Code-reading only; no live LLM call (prohibited). Could be tested with a stub provider seeded through `providerForTaskBackground` seam in a throwaway test (not done here).
- **Impact:** Prompt injection can steer planner/worker intents and hypotheses or exfiltrate secrets in hints; false leads from a model that trusted code comments. This is especially relevant because the front-half treats JS as primary discovery input.
- **Confidence:** High — code inspection; absence of fence/rule verified by greps (`untrustedTargetTools`; deep-RE call sites). Exploitability depends on target-hostile JS, which is realistic in bug-bounty scope.
- **Fix status:** Not fixed.
- **Regression risk:** Adds prompt tokens; fencing JSON dossier could confuse worker parsing if wrapper placement wrong; redaction must avoid breaking valid API paths/queries (redact values not whole URLs). Add injection fixtures (comment with directives; secret in path/summary).
- **Classification:** prompt/data boundary mistake / secret exposure.

### AF-08 — `map_surface` bypasses the shared asset gate (block/allow intercept rules) via direct `UpsertEndpoint`
- **Severity:** P1 (High) — previously reported as deferred TR-4 item, still present
- **Symbol / path:** `agent/tools_surface.go:269-278` (`t.as.UpsertEndpoint(db.UpsertEndpointReq{...})` then `IngestCanonicalEndpointWithAuthResult`); gate only in `ingest/ingest.go:258-289`; `db/assets.go:979+` `UpsertEndpoint` has no `ListAssetInterceptRules`, `TaskInterceptRulesSplit`, or `EvaluateAssetGate`; `agent/tools_surface.go:283` old `IngestRouteAssets` branch is effectively dead because groups are built with specs.
- **Observed:** `map_surface` checks host authorization (`allow` in `mineSurface`, via `TaskAllowsHostAuthorized`) but never evaluates global/task **asset intercept block rules** or task **allow (whitelist) rules**. A host covered by a block rule (or outside an enabled allowlist) but inside task scope is inserted as an endpoint asset and canonical route; the planner can anchor intents on it (addOneIntent check uses CheckAssetsIntercept, but the asset exists and other backlog paths may surface it; direct worker endpoints listing too). Previously `IngestRouteAssets` may have gated; current normal path with `Specs` bypasses that.
- **Expected:** all JS/map promotions must go through `ingest.Insert` (or a shared gate helper) with block/allow rules and `NoAutoScope: true`; and `UpsertEndpoint` should not be used as an unguarded side door.
- **Reproduction:** Code-reading only (constructing full ToolSet with a fake `SurfaceFetch` + PG scope would be an integration test; `mineSurface` itself doesn't gate intercept rules). Evidence by reading gate placement and absence of gate calls in `agent/tools_surface.go`/`db/assets.go`.
- **Impact:** Policy/blocklist violation: forbidden host becomes asset and surface candidate; allowlist-only tasks can acquire out-of-allowlist endpoints via JS bundle routes. Compliance/exposure risk rather than a missed bug per se (but planner will act on it).
- **Confidence:** High — direct control-flow reading; AUDIT.md confirms the gap was explicitly deferred in TR-4.
- **Fix status:** Not fixed (deferred from prior audit).
- **Regression risk:** Using ingest.Insert requires preserving correct URL method (currently only inserts when method evidenced), params, and anchor semantics; tests for blocked host + map_surface needed.
- **Classification:** fail-open gate / policy bypass.

### AF-09 — Traffic JS export host filter is an unanchored SQL `LIKE '%suffix'`, exporting unrelated registrable domains
- **Severity:** P2 (Medium)
- **Symbol / path:** `traffic/javascript.go:92-101` and `traffic/javascript_inline.go:47-55`: `host LIKE ?` with `%`+h; suffix building `server/js_tools.go:326-350` (`taskAuthorizedJSHostSuffixes`).
- **Observed:** With suffix `in.scope.test`, export returns records for `notin.scope.test` (ends with the same characters without dot boundary) — overlay test logs `http://notin.scope.test/evil.js` exported. Callers currently filter later with `jsRecordAllowedForTask`/`TaskAllowsHostAuthorized` (`server/js_tools.go:354-367,436`), so the record is not registered/analyzed, but its body **is exported to the protected directory**, consumes `limit`/sweep slots, and watermark/ordering may be computed before/after filtering (combined with AF-02). Inline export similarly matches any HTML on such a host.
- **Expected:** SQL host boundary check (`host = ? OR host LIKE '%.'||?`) or filter candidates in Go by exact/subdomain semantics before reading bodies/advancing watermark.
- **Reproduction:** `go test -overlay=/tmp/audit_front_traffic_overlay.json ./traffic -run TestAuditFrontHostSuffixBoundary -count=1 -v` → exported `notin.scope.test` and `evilin.scope.test` and `in.scope.test` for suffix `[in.scope.test]`; FAIL.
- **Impact:** Defense-in-depth failure in cross-task JS isolation (protect dir receives out-of-scope body; protected files may persist); may crowd out in-scope JS and alter watermark. Any future caller lacking `jsRecordAllowedForTask` would analyze foreign JS. Also company scope suffix `example.com` matches `notexample.com`.
- **Confidence:** High (reproduced); current caller filtering limits direct leak severity.
- **Fix status:** Not fixed.
- **Regression risk:** Always scope queries by label boundary; update tests for `notexample.com`, `evilexample.com`, subdomains, trailing dot.
- **Classification:** scope boundary / stale evidence / cross-task leakage risk.

### AF-10 — Lazy JS/source-map fetch follows redirects without re-checking host authorization
- **Severity:** P2 (Medium)
- **Symbol / path:** `server/js_tools.go:660-712` (`emitJSMiningHintsAndFetchLazy` lazy fetch): builds `http.Client{Timeout:8s, Transport:&http.Transport{Proxy:..., TLSClientConfig:{InsecureSkipVerify:true}}}` with **no `CheckRedirect`**, checks `TaskAllowsHostAuthorized(taskID, u.Hostname())` only for the initial URL (`:681-687`), then `client.Do(req)` (`:703+`). Contrast `server/surface_fetch.go:63,71` which sets `CheckRedirect: checkRedirect`; `traffic/*` has no task-scope check.
- **Observed:** If an in-scope bundle URL redirects (302/307) to an out-of-scope or internal host, Go follows up to 10 redirects automatically to the redirect target through the same proxy; the authorized-host predicate is not applied to intermediate/final URLs. Redirect response bodies are recorded by `:8788` into the shared recorder (per-host), and the fetch counts toward `fetched`. Initial auth scope is bypassed by target-controlled redirect.
- **Expected:** custom `CheckRedirect` that re-runs `TaskAllowsHostAuthorized` on every hop (plus scheme/host safety) and refuses cross-host redirects unless authorized.
- **Reproduction:** Code-reading only (live redirect probe not run; no network). The missing callback and scope check placement are explicit in source.
- **Impact:** Out-of-scope/internal host requests initiated by an automated pipeline (SSRF via redirect) and cross-host capture leakage; compliance/probe scope fail-open on the recon/JS lane.
- **Confidence:** High — code path clear; Go default redirect behavior standard.
- **Fix status:** Not fixed.
- **Regression risk:** Some in-scope CDN redirects (e.g. bundle host → different in-scope static host) must still be allowed when authorized; test redirect within same scope works, foreign redirect refused.
- **Classification:** fail-open gate/scope boundary.

### AF-11 — `upsert_hypothesis` update path is not task-scoped: cross-task hypothesis close/reopen by id
- **Severity:** P2 (Medium)
- **Symbol / path:** `agent/hypothesis.go:130-155` (`updateHypothesis` calls `t.ts.DB().GetHypothesis(ctx,id)` then `CloseHypothesis`/`ReopenHypothesis`); DB methods `db/canonical_hunting.go:698-767` and `:769-784` update/fetch `WHERE id=$1` with no `task_id` predicate; `GetHypothesis` select also has only `id=$1`.
- **Observed:** A planner run in task A that passes an arbitrary integer id (hallucinated, injection-steered, or copied from elsewhere) can close/reopen task B's hypothesis and mark task B's canonical coordinates tested (via `markHypothesisCoordinatesTested`). `t.updateHypothesis` never compares `existing.TaskID` to `t.taskID`. IDs are sequential `bigserial`, so guessing is trivial; even accidental cross-task id use corrupts another task's ledger.
- **Expected:** enforce `task_id = t.taskID` in get/close/reopen (or reject when `existing.TaskID != t.taskID`), and scope DB mutations by task.
- **Reproduction:** Code-reading only (no overlay test written; flow is direct).
- **Impact:** Cross-task integrity violation / lost hypothesis / suppressed or re-opened direction for another engagement; audit trail confusion.
- **Confidence:** High — SQL predicates absent; `updateHypothesis` no ownership check.
- **Fix status:** Not fixed.
- **Regression risk:** tests calling DB methods with global/nil task contexts must be considered; schema queries unaffected; add cross-task test.
- **Classification:** isolation/state corruption.

### AF-12 — Closed-hypothesis guard fails open when the closed-hypothesis lookup errors
- **Severity:** P2 (Medium)
- **Symbol / path:** `agent/hypothesis.go:144-156` (`closedHypothesisReopenTarget`): `closed, err := ClosedHypothesesForTask(...); if err != nil || len(closed) == 0 { return nil, nil }`; used by `addOneIntent` pre-write check and `checkClosedHypothesis`.
- **Observed:** A DB error reading closed hypotheses is treated exactly like “no closed hypotheses” — no guard, no warning; an intent variant of a closed hypothesis can be created (if the write succeeds) without `new_evidence`/`reopen_reason`. Also if the DB is reachable enough to insert intent but read failed transiently, fail-open.
- **Expected:** distinguish `err != nil` from empty result; return an error / refuse the intent (or record degraded guard) on lookup failure. AUDIT’s fail-closed principle explicitly calls this pattern out.
- **Reproduction:** Code-reading only (DB fault injection not run).
- **Impact:** Closed/refuted directions can be re-dispatched without new evidence, wasting budget and re-testing dead surface; guard is bypassable under storage hiccup.
- **Confidence:** High — direct condition.
- **Fix status:** Not fixed.
- **Regression risk:** returning an error on DB failure changes add_intent behavior under DB outage (desirable fail-closed); ensure tests mock error.
- **Classification:** fail-open gate.

### AF-13 — JS candidate method inference spills across ASI/newline-separated statements and promotes wrong verbs
- **Severity:** P2 (Medium)
- **Symbol / path:** `jsanalysis/extract.go:549-587` (`recoverCallEvidence`): post window `literal.end+evidenceWindow(256)` truncated only at `;`; `methodOptionPattern` searches anywhere in that window; prefix window 64 not cut at statement boundary. Compare TR-10 jsroute fix that cuts at `;` in both directions (`jsroute/jsroute.go`).
- **Observed:** Overlay test body `fetch("/api/a")\nfetch("/api/b", {method: "POST"})` (valid ASI, no semicolons) → for first literal `/api/a`, `recoverCallEvidence` returns method `"POST"` and empty params. `/api/a` (no evidenced verb) can be inserted by `PromoteCandidates` as POST endpoint because `validMethods["POST"]` passes. (Params from next call’s object can also attach to the earlier URL.)
- **Expected:** stop evidence search at statement boundary (newline after complete call/ASI), verify the method/body belongs to the same call expression; do not attribute options from a later call.
- **Reproduction:** `/tmp/audit_front_jsanalysis_test.go` + `/tmp/audit_front_jsanalysis_overlay.json`:
  `go test -overlay=/tmp/audit_front_jsanalysis_overlay.json ./jsanalysis -run TestAuditFront -count=1 -v` → `first literal /api/a -> method="POST"`; FAIL.
- **Impact:** Wrong HTTP verb on promoted JS endpoints (planner probes POST for GET endpoint), wrong body params, wasted rounds and missed GET-only bugs; false negative on real verb; existing `jsanalysis` suite passes so regression coverage missed.
- **Confidence:** High — reproducible unit overlay.
- **Fix status:** Not fixed.
- **Regression risk:** Need preserve legitimate multi-line calls with method options across newlines (e.g., `fetch(\n url,\n {method:"POST"}\n)`); statement boundary detection must handle parentheses/brackets depth. Add tests for ASI, comma expressions, multi-line options.
- **Classification:** wrong probes / false evidence.

### AF-14 — Manual `js_pipeline source=traffic` results never get JS mining hints/lazy fetch/canonical sync; auto loop then skips the same SHA forever
- **Severity:** P2 (Medium)
- **Symbol / path:** `server/js_tools.go:766-817` (`toolJSPipeline` traffic path: export from task CreatedAt, no watermark; analyzes and promotes; does not call `emitJSMiningHintsAndFetchLazy` or `SyncReconObservationsToCanonical`); `autoRunTaskJSPipeline` `:439-448` skips any SHA that already has a `js_files` + `js_analysis_records` row (`doneCount > 0`), so the auto loop never runs hints/lazy fetch for those bundles; canonical sync is only called `if analyzed > 0` at `:471+`.
- **Observed:** A worker following `agent/js_guidance.go` and calling `js_pipeline(source=traffic)` registers/analyzes the newest up-to-limit files and their endpoint assets. The 2-minute auto pipeline later exports the same SHA (or at least the same records if within its window), hits `doneCount>0`, `continue`s, so `emitJSMiningHintsAndFetchLazy` never runs for them (no planner hint, no lazy chunks/sourcemaps fetched), and if all candidates were already analyzed manually `analyzed==0` so `SyncReconObservationsToCanonical` is skipped — archive/JS observations from those candidates don't enter canonical routes/inputs until some other auto-analyzed file triggers a sync. The tool path also lacks per-task watermark (always `sinceTS=CreatedAt`), so repeated manual calls return the same newest `limit` records, never older bundles.
- **Expected:** shared analyze/post-analyze path invoking hints+lazy fetch+canonical sync for both manual and auto paths; watermark/cursor for manual export; auto dedupe should only skip if post-analysis integration already completed.
- **Reproduction:** Code-reading only (requires traffic+PG server harness; no dedicated test). Path deterministic.
- **Impact:** Planner never receives JS mining hints for worker-analyzed bundles; lazy discovery stops; canonical surface stale for JS-discovered routes; manual calls waste budget re-exporting newest window and cannot reach older bundles.
- **Confidence:** High — direct control flow.
- **Fix status:** Not fixed.
- **Regression risk:** Need make integration idempotent (hint dedup keys already exist), keep hint writing best-effort; avoid double lazy fetch (negative cache/seen query). Add integration test calling `toolJSPipeline` then auto cycle and asserting hint existence/wm behavior.
- **Classification:** missed surfaces / stale evidence / agent UX gap.

### AF-15 — Default/empty method normalized to GET at DB ingest and surface backlog (system-level repeat of AF-03)
- **Severity:** P2 (Medium) — overlaps AF-03 but different call path
- **Symbol / path:** `db/canonical_hunting.go:516-519` (empty method → `"GET"`), `agent/tools_surface.go:258-265` empty-method path calls `IngestCanonicalEndpointWithAuthResult(... "", ...)` and relies on DB default; comment says “that seam is db-owned (see report)”.
- **Observed:** Any caller passing `method=""` (map_surface unproven specs, sync after coercing, other future callers) gets a canonical GET route. Even if AF-03 fixed in sync query, the DB default silently re-invents GET.
- **Expected:** canonical layer must not default missing verb to GET; keep no-method/unknown representation or reject drop with typed reason.
- **Reproduction:** DB overlay test AF-03; map_surface line comment acknowledges. Existing `go test ./jsroute` passes because jsroute never emits GET for unproven refs; DB hole remains.
- **Impact:** Same as AF-03 at system level; planner sees GET probes for unproven routes from `map_surface` canonical-only path; false negatives.
- **Confidence:** High — code + comment + repro.
- **Fix status:** Not fixed.
- **Regression risk:** canonical_routes schema method check/unique key/planner assumptions; needs joint change with AF-03 and tests in `agent/tools_surface.go`.
- **Classification:** wrong intents/probes / false confidence.

### AF-16 — Auto JS pipeline permanently skips bundles whose analysis record is `failed` (or degraded partial) because dedupe ignores status
- **Severity:** P3 (Low-Medium)
- **Symbol / path:** `server/js_tools.go:439-448` (dedupe `SELECT COUNT(*) ... JOIN js_analysis_records` counts any status), `analyzeJSFile` `:235-245` persists failed analysis record, `autoRunTaskJSPipeline` `:456-470` skips with no warning if `aerr != nil`.
- **Observed:** Once a `failed` record exists for `(task, sha)`, auto loop sees `doneCount>0` and never retries; degraded partial (warnings) also never re-analyzed. A transient analyzer failure (panic caught in `Analyze`, DB/write issue path after record persisted, parse bug) removes that bundle from automatic coverage forever; only manual `js_pipeline source=manifest` with file id or `force`-less reanalysis manually can retry.
- **Expected:** dedupe skip only when record status == `analyzed` (and for degraded maybe retry once or with force); surface failed bundles in warnings.
- **Reproduction:** Code-reading only (`autoRunTaskJSPipeline` requires traffic + PG fixture; logic straightforward). `jsanalysis.Analyze` has failed status path verified in source.
- **Impact:** Missed JS bundle after transient analysis fault; false sense that all SHA were analyzed. Low probability, high permanence.
- **Confidence:** Medium-High — code reading.
- **Fix status:** Not fixed.
- **Regression risk:** Retrying failed records could loop on permanently malformed bodies; cap/reasons/negative cache needed.
- **Classification:** missed surfaces / fail-silent.

### AF-17 — Stale docs reduce trust in audit/architecture claims
- **Severity:** P3 (Low) — documentation only
- **Symbol / path:** `docs/ARCHITECTURE.md` (schema v50; lazy fetch 8), `AUDIT.md` TR-10/TR-4 status, `agent/js_push.go` comment.
- **Observed:** Schema version is 70 (`db/migrate.go:30`) not 50; lazy fetch cap is 15/16 not 8; TR-10 “no invented GET” is true only for JS route extractor, not canonical sync/DB (AF-03/15); TR-4 promotion gate deferred but still unfixed (AF-08); worker dossier push comment claims functionality that DB mismatch breaks (AF-01).
- **Expected:** update docs/comments to current source; track deferred items with explicit open status.
- **Reproduction:** code/grep evidence in D1, D2, D8, D9, D10 above.
- **Impact:** Operators/auditors rely on stale guarantees (e.g., “no invented GET”, schema version, gate unification); false confidence in pipeline coverage.
- **Confidence:** High.
- **Fix status:** Not fixed.
- **Regression risk:** doc-only; keep architecture diagrams synchronized with code.
- **Classification:** stale documentation.

## 4. Per-lane coverage rows

| Lane | Status | Evidence | Owner / next action | Deferral / re-review condition |
|---|---|---|---|---|
| Recon archive runner (`recon/`, `recon_run`) | **verified** (unit) / **untested** (live upstreams) | `go test ./recon -count=1` → `ok obsidra/recon`; code reviewed; no live network allowed. `recon_run` only writes observations + sync; scope not checked in runner, but canonical ingest gates scope. | Recon owner: live authorized smoke of wayback/urlscan cursor/resume; add scope guard at tool boundary if archive queries should respect task scope. | Re-review on any change to `recon/*` or `ExportJavaScript*` because watermark path depends on it. |
| JS capture/export (`traffic/javascript*.go`, `autoRunTaskJSPipeline`) | **failing** | AF-02 overlay FAIL (0 JS vs expected 2); AF-09 overlay FAIL (foreign suffix export); baseline scoped test passes. | JS lane owner: cursor-based export + safe host boundary; fix watermark/error handling; tests for interleaved non-JS and equal timestamps. | Re-review after traffic export/watermark patch; re-run overlay tests. |
| JS deterministic extraction/promotion (`jsanalysis/*`, `jsroute/*`) | **verified baseline** / **at-risk** | `go test ./jsanalysis ./jsroute` pass; AF-13 overlay FAIL (method POST spill across ASI). Existing tests don't cover ASI collision. | JS analysis owner: statement-boundary method evidence; add negative tests. | Re-review on `extract.go` evidence-window changes. |
| Deep JS RE (`server/js_deep_re.go`) | **failing** (AF-06, AF-07) / **at-risk** | Code-reading only for prompt/truncation; no LLM calls allowed; loader/push integration tested in AF-01 overlay. | Server/LLM lane owner: add coverage metadata/degraded status, slice tests; add untrusted fence + redaction on dossier; unit seam for provider. | Re-review once a stub-provider test exists; after any change to `JSDeepREDossier`, prompt, or slices. |
| Surface enumeration (`map_surface`, `mineSurface`) | **at-risk/failing** | `TestMineSurfaceFollowsLazyChunksAndSourceMaps` passes (baseline); AF-08 gate bypass code-reading only; no gate test exists. | Surface owner: use shared ingest gate; test blocked/allowlisted host via map_surface. | Re-review on `agent/tools_surface.go` or `ingest` gate changes. |
| Canonical surface/input ledger (`db/canonical_hunting.go`, `agent/tools_canonical.go`) | **failing** | AF-03/04 overlay FAIL (GET fabricated, json_path userId dropped); `TestSyncReconObservationsStratifiedPerHost` passes; existing canonical tests don't cover methods/params. | DB/front owner: preserve unknown method; carry observation params; update backlog; tests. | Re-review on canonical ingest/sync changes; re-run overlay db test. |
| Intent creation/class/EV scheduling & hypotheses (`agent/tools.go`, `hypothesis.go`, `db/intent_class.go`) | **failing/at-risk** | AF-05 overlay FAIL (3 false class derivations); hypothesis guard existing tests pass; AF-11/AF-12 code-reading only. | Agent owner: token-aware class derivation or require explicit class; scope hypothesis updates by task; fail closed on guard lookup errors; tests. | Re-review when intent-class signals or upsert_hypothesis changes; add regression cases. |
| Prompt/data boundary (`untrusted_*`, js push/hints) | **at-risk/failing** | AF-07 code-reading; AF-01 overlay verifies broken push; `untrustedTargetTools` excludes js_deep_analyze/js_inventory. | Agent/server boundary owner: fence LLM-derived JS output/hints, add deep-RE prompt rule, complete redaction. | Re-review after prompt or tool-registry change. |
| Docs/AUDIT claims | **at-risk** | D1/D2 stale; D8/D9 partial; D10 broken. | Docs owner: update schema/counts/status; mark deferred items open. | Re-review before next audit/hand-off. |

## 5. Exact commands and outcomes

All Go commands run from `/Users/bugdotexe/Desktop/obsidra-main` with:
```
export GOCACHE=/tmp/obsidra-gocache GOMODCACHE=/tmp/obsidra-modcache GOPATH=/tmp/obsidra-gopath GOTOOLCHAIN=go1.27.5 OBSIDRA_PG_DSN='postgres://bugdotexe@localhost:5432/obsidra_audit_front?sslmode=disable'; unset GOSUMDB
```

| # | Command | Outcome |
|---|---------|---------|
| 1 | `go test ./traffic -run 'TestExportJavaScriptScopedFiltersHostAndTime' -count=1` | `ok obsidra/traffic 0.628s` (baseline passes). |
| 2 | `go test -overlay=/tmp/audit_front_traffic_overlay.json ./traffic -run 'TestAuditFront' -count=1 -v` | FAIL: `TestAuditFrontExportStarvedByNonJS`: `exported=0 (expected 2 JS)`; `TestAuditFrontHostSuffixBoundary`: exported `notin.scope.test` / `evilin.scope.test` for suffix `in.scope.test`. Exit 1. |
| 3 | `go test -overlay=/tmp/audit_front_jsanalysis_overlay.json ./jsanalysis -run 'TestAuditFront' -count=1 -v` | FAIL: `first literal /api/a -> method="POST"` when no verb evidenced (next statement's method option). Exit 1. |
| 4 | `go test -overlay=/tmp/audit_front_db_overlay.json ./db -run 'TestAuditFrontSyncInvFabricatesGETAndDropsParams' -count=1 -v` | FAIL: `synced=1 canonical route method="GET" (observation had method='')` and `userId` json_path dropped. Exit 1. |
| 5 | `go test -overlay=/tmp/audit_front_db_overlay.json ./db -run 'TestAuditFrontIntentClassSubstringFalsePositives' -count=1 -v` | FAIL: source maps→`command-injection`; operator console→`account-takeover`; generator→`account-takeover`. Exit 1. |
| 6 | `go test -overlay=/tmp/audit_front_agent_overlay.json ./agent -run 'TestAuditFrontWorkerJSDossier' -count=1 -v` | FAIL: deep-RE-only bundle yields `block=""`; vendor bundle appears in worker JS intelligence block (`vendor-noise-label`). Exit 1. |
| 7 | `go test ./recon ./jsroute -count=1` | `ok obsidra/recon 0.312s`, `ok obsidra/jsroute 0.032s`. |
| 8 | `go test ./jsanalysis -count=1` | `ok obsidra/jsanalysis 1.445s`. |
| 9 | `go test ./db -run 'TestSyncReconObservationsStratifiedPerHost\|TestEdgeClassifierSeededCasesAndLegacyAccessPreservation' -count=1` | `ok obsidra/db 1.176s`. |
| 10 | `go test ./db -run 'TestIntentClassFromSummary\|TestIntentClassOfReportsTheSource\|TestEdgeClassifierSeededCasesAndLegacyAccessPreservation\|TestIntentClass' -count=1` | `ok obsidra/db 0.804s`. |
| 11 | `go test ./agent -run 'TestMineSurfaceFollowsLazyChunksAndSourceMaps\|TestRenderWorkerJSDossierBlockFormatsFirstPartySinksAndDeepRE\|TestHypothesis' -count=1` | `ok obsidra/agent 3.288s`. |
| 12 | `go test ./agent -run 'TestMatchClosedHypothesis\|TestCheckClosedHypothesisGuardEndToEnd\|TestProposeHypothesisRejectsTerminalStates\|TestAddIntentDerivesVulnClassWhenOmitted\|TestAddIntentLeavesUnknownClassEmpty' -count=1 -v` | all listed tests PASS; `ok obsidra/agent 0.445s`. |
| 13 | `psql "$OBSIDRA_PG_DSN" -Atc "select ... from js_analysis_records"` (pre-test inspection) | ERROR: relation does not exist (designated audit DB had no schema yet; harmless, no write). Later `db.Open` in overlay tests migrated the designated audit DB; db package creates/drops its scratch DB via `openScratchDB`. |
| 14 | `find . -name 'zz_audit_front*' -o -name '*audit_front*'` | no output — overlay test files exist only in `/tmp`; no workspace file created. |

Artifacts in `/tmp` (throwaway, not in workspace):
- `/tmp/audit-front.md` (this report)
- `/tmp/audit_front_traffic_test.go`, `/tmp/audit_front_traffic_overlay.json`
- `/tmp/audit_front_jsanalysis_test.go`, `/tmp/audit_front_jsanalysis_overlay.json`
- `/tmp/audit_front_db_test.go`, `/tmp/audit_front_db_overlay.json`
- `/tmp/audit_front_agent_jspush_test.go`, `/tmp/audit_front_agent_overlay.json`

## 6. Blockers / unknowns

- **No real LLM calls/budget:** deep-RE prompt-injection, slice coverage, and redaction findings (AF-06/AF-07) are code-reading only. A stub-provider overlay test is the nearest next step; no production model was called.
- **No live network:** recon upstream behavior (Wayback/CommonCrawl/URLScan, real 429/400 quirks, redirects) is tested only via unit fixtures; AF-10 redirect behavior is inferred from standard Go `http.Client` semantics and verified by absence of `CheckRedirect`.
- **Server-level JS integration:** AF-02 watermark behavior and AF-14 manual pipeline path were not exercised through `server` package tests because they require a Traffic recorder + PG harness; they are deterministic code-reading from lines cited. Traffic-level starvation and suffix issues are reproduced.
- **Hypothesis cross-task / fail-open (AF-11/AF-12):** code-reading only; no DB fault-injection test written. No task/user data was corrupted.
- **DB side effects from tests:** running overlay DB/agent tests opened/migrated the designated audit DB (`obsidra_audit_front`) and db scratch DB `_audit_front_it` (auto-cleaned by `runAndDropScratch` if package TestMain handles it). No production/live data used. Workspace untouched (overlay paths are virtual and nonexistent in repo).
- **Repo has no commits** (`git log -1` → `fatal: your current branch 'main' does not have any commits yet`; the git root is the parent home dir), so a git diff cannot serve as the no-modification proof; the `find` check above plus only writing `/tmp` files is the evidence.

## 7. Suggested next steps (ordered)

1. **Fix AF-01 first (small, high leverage):** change worker JS dossier query to nested `metadata->'classification'->>'kind'` and `metadata->'deep_re'->>'summary'` (or parse `metadata->'deep_re'`); add the DB-backed integration test for both vendor exclusion and deep summary inclusion.
2. **Fix AF-02/AF-09/AF-10/AF-14 together:** single cursor-based, scope-bound JS export/refill path with redirect authorization and shared post-analysis hook; this is the core front-half surface loss.
3. **Fix AF-03/AF-15/AF-04:** stop inventing GET anywhere in canonical layer; preserve unproven method; carry JS attribute params into canonical inputs; add db tests.
4. **Fix AF-05 + AF-11/AF-12:** token-aware intent-class signals (or require explicit class), task-scope hypothesis mutations, fail-closed closed-hypothesis lookup. Run existing intent/hypothesis tests plus new negative tests.
5. **Fix AF-13:** statement-boundary method evidence in `jsanalysis/extract.go` with ASI/multiline tests.
6. **Fix AF-08:** route `map_surface` through `ingest.Insert`/shared gate; add blocked-host map_surface test.
7. **Harden deep RE (AF-06/AF-07):** coverage metadata + degraded/partial status/retry; untrusted fence + prompt rule + field-wide redaction; stub-provider test.
8. **Update docs (AF-17):** schema v70, lazy-fetch count, TR-10 scope, TR-4 deferred status, worker dossier comment.
