# Obsidra audit — frontend/API integration, RSI console, and build/test/benchmark integrity

- **Auditor:** `audit-web` (read-only lane)
- **Workspace:** `/Users/bugdotexe/Desktop/obsidra-main`
- **Snapshot time:** 2026-12-18 ~03:20 +0630 (Asia/Rangoon)
- **Read-only confirmation:** I made **no modifications** under `/Users/bugdotexe/Desktop/obsidra-main`. Web installs/builds/tests were run in the throwaway copy `/tmp/obsidra-web-overlay/web`; Go caches and repro files are under `/tmp`. No production data, live targets, or real LLM calls were used.
- **Repository caveat:** `git rev-parse --show-toplevel` resolves to `/Users/bugdotexe` and reports no commits; this snapshot has no local commit baseline for diffing. Other agents were editing concurrently during this audit (files outside this lane had newer mtimes); evidence below is from the snapshot time and must be re-read before fixes are applied.

## 1. Scope / files reviewed

**RSI console / frontend**
- `web/src/app/(main)/system/evolution/page.tsx` (full page, 1,190 lines)
- `web/src/components/rsi/evolution-center-model.mjs`
- `web/src/components/rsi/evolution-center-model.test.mjs`
- `web/src/components/rsi/evolution-capability-trend.tsx`
- `web/src/lib/api.ts` — `http()`, auth helpers, `sseBase`/`fetchSseTicket`/`sseUrl`, all `api.rsiOps` methods (lines 149–309, 2185–2267)
- `web/src/lib/auth.ts`, `web/src/app/(main)/layout.tsx` (session probe / SSE priming)
- `web/src/navigation/sidebar/sidebar-items.ts` (sidebar entry search)
- `web/src/lib/mock/{enabled.ts,handler.ts,mode.ts}`, `web/src/lib/mock-contract.test.mjs`
- `web/src/lib/types.ts` (grep: no RSI DTO types present)

**Server RSI handlers / DTOs**
- `server/server.go` — route registration (lines ~1200–1282), `Handler()`/CORS (lines 1343–1366, 5052–5062), auth wiring
- `server/rsi_ops.go`, `server/rsi_evolution.go`, `server/rsi_hardening.go`, `server/rsi_memory.go`, `server/rsi_evaluation.go`, `server/rsi_eval_runner.go`, `server/rsi_benchmark.go` (handler and request/response shapes)
- `server/auth.go`, `server/auth_test.go` (cookie, ticket store, `extractToken`)
- `db/rsi_evaluation.go`, `db/rsi_ops.go`, `db/rsi_evolution.go`, `db/rsi_benchmark.go`, `db/rsi_feedback.go`, `db/target_learnings.go`, `db/legislation.go`, `db/kb.go`, `db/rsi_memory.go`, `db/lessons.go` (JSON tags for DTO comparison)

**Tests / benchmark safeguards**
- `bench/rsi_fixture.go`, `bench/rsi_fixture_test.go`, `bench/rsi_fixture_coverage_test.go`, `bench/evaluator_test.go`, `bench/in22_test.go`
- `server/rsi_sentinel_sweep_test.go`, `server/rsi_test_helpers_test.go`, `server/rsi_ops_test.go`, `server/rsi_evaluation_test.go`, `server/rsi_benchmark_test.go`
- `server/testmain_test.go`, `db/testmain_test.go`, `agent/testmain_test.go`, `intercept/testmain_test.go`
- `server/rsi_fixture_coverage_test.go`

**Build / CI**
- `.github/workflows/ci.yml`, `.github/workflows/release.yml`
- `test.sh`, `build.sh`, `Dockerfile` (referenced paths, runtime COPY/entrypoint, image pin consistency)
- `web/package.json`, `web/next.config.mjs`

**Docs claims checked**
- `docs/rsi-ops.md`, `docs/rsi-evaluation.md`, `docs/rsi-blueprint-assessment.md` (relevant lines)
- `CHANGELOG.md`, `README.md`, `AUDIT.md` (CI/console/SSE claims)
- `db/migrate.go` (schema version)

## 2. Claims verification table

| # | Claim | Source | Status | Evidence |
|---|---|---|---|---|
| 1 | Evolution Center pure model supports 24h/7d/30d periods, KPI states, dashboard mapping; model tests pass (3/3) | `docs/rsi-ops.md:52,67`; `web/src/components/rsi/evolution-center-model.mjs` | **verified** (count stale: 4 tests, not 3) | `node --test web/src/components/rsi/evolution-center-model.test.mjs` → 4 pass / 0 fail. Model is not imported by the page; it is only exercised by its test. |
| 2 | KPI cards show explicit `insufficient` / `partial` states honestly | `docs/rsi-ops.md:53,62`; `CHANGELOG.md:27` | **broken** | Page-local `kpiKind` maps `partial` + `value:null` to `empty` ("No value") at `page.tsx:50-57`; the tested model maps it to `partial` (`evolution-center-model.mjs:31-39`, test `:38-41`). Server really emits partial+null for `cost_per_verified_finding` when verified findings exist but no consumed cost rows (`db/rsi_ops.go:1230-1236`). Node differential: `{"pageKind":"empty","modelKind":"partial","modelLabel":"Partial"}`. |
| 3 | Evolution Center renders capability history with `findings_by_risk_tier` and a capability trend | `docs/rsi-ops.md:83`; `CHANGELOG.md:25,27` | **broken** | History/trend source `panels.snapshots` comes from `/rsi/capability/snapshots?limit=10` (`page.tsx:180`, used at `:431-443,995-1017`), which is not a server route. Server exposes `GET /api/rsi/capability` and `POST /api/rsi/capability/snapshot` only (`server/server.go:1202-1203`). The dashboard snapshot list at `page.tsx:912-922` still works; history/trend remain empty and `panelNote` says the panel is unavailable. |
| 4 | Every wired console action surfaces API errors in-page | `docs/rsi-ops.md:79` | **broken** (for memory-proposal actions) | `actOnProposal` chains `.then(loadProposals)` unconditionally (`page.tsx:314-317`); `loadProposals` overwrites `message` with "Loaded N pending…" (`:252-260`), including after a rejected/failed action. Trigger: clear "Proposal decision reason" then Reject → server requires a reason (`server/rsi_memory.go:188-192`) → 400 error is replaced by a success-looking load message. Other action forms generally show errors. |
| 5 | Full web `npm run check` / `build:static` are not green; console additions were not verified by a Next build | `docs/rsi-ops.md:54,68` | **stale** | In overlay with `npm ci` (722 packages, exit 0): `npm run check` exit 0 (424 warnings, 1,031 infos, no errors); `NEXT_TELEMETRY_DISABLED=1 npm run build:static` exit 0 and emits `/system/evolution`. |
| 6 | Web lint baseline green, `build:static` green, 320/320 node tests pass | `CHANGELOG.md:13` | **verified** | Overlay results: node tests 320 pass / 0 fail; check exit 0; static build exit 0. (`npm run check` is not warning-free; warnings/infos remain.) |
| 7 | Clean-env full `go test ./...` / `./test.sh` green, 47 packages | `CHANGELOG.md:14,19,23-24,28`; `docs/rsi-blueprint-assessment.md:458` | **untested** | Did not run full DB suite (targeted tests only per lane). Locally verified: 18-package CI no-DSN list passes; `go vet ./...` exit 0; `go test ./bench/` exit 0; 3 targeted server DB tests pass. Full 47-package claim cannot be confirmed here. |
| 8 | CI no-DSN package list is safe without a database; DB-backed tests in those packages skip | `.github/workflows/ci.yml:25-34` | **verified** for the 18 listed packages | `env -u OBSIDRA_PG_DSN ... go test -count=1 <18 packages>` → all 18 `ok`, exit 0. Caveat: `jsanalysis` and `ingest` DB tests skip without a DSN and are **not** re-run by the `pg` job (see AUD-CI-01). |
| 9 | Windows traffic cross-build/vet and SDK rooted-test job added; T135/Windows closed | `CHANGELOG.md:13,15`; `docs/rsi-blueprint-assessment.md:460`; `ci.yml:74-98` | **untested** (runtime); build/vet **verified** locally | `GOOS=windows GOARCH=amd64 go build ./traffic/` and `go vet ./traffic/` exit 0 on macOS. Windows runner tests and `third_party/obsidra-sdk` rooted tests were not run. |
| 10 | Schema/version claim is v70 | `docs/rsi-ops.md:3`; `db/migrate.go:30` | **verified** | `const schemaVersion = 70`. |
| 11 | Read-only console panels show targets, rollbacks, learnings, legislation, metric definitions, skills accurately | `docs/rsi-ops.md:83` | **broken** | DTO field drift: targets/rollbacks misreport state; learnings/legislation/metric definitions/effectiveness omit content. See AUD-WEB-02. |
| 12 | T121 complete; full candidate/lesson detail panels remain follow-ups | `CHANGELOG.md:25,30`; `docs/rsi-ops.md:54,79`; `docs/rsi-blueprint-assessment.md:458` | **stale / contradictory**, with **broken** outputs | Docs still say 84-error baseline and unwired forms (`:54`), while later docs say CRUD/actions wired (`:79`) and CHANGELOG says T121/T122 closed. Actual console lacks capability history/trend and misbinds several panels (AUD-WEB-01/02). |
| 13 | `NEXT_PUBLIC_MOCK=1` runs the whole site on mocks; mock preview no backend | `README.md:347`; `web/src/lib/mock/enabled.ts:2` | **broken** for `/system/evolution` | No `/rsi/*` branches in `web/src/lib/mock/handler.ts`; `mockHandle("GET","/rsi/dashboard")` throws `[mock] unhandled ...` in strict mode (`handler.ts` tail; strict `unhandledMock` at `mock.ts`). Overlay test confirmed rejection. `mock-contract.test.mjs:42-79` curated CONTRACT omits all 35 `rsiOps` routes. |
| 14 | Single-use 60s SSE tickets; cross-origin dev SSE never carries the long-lived JWT | `CHANGELOG.md:56`; `web/src/lib/api.ts:262-266`; `README.md:293,318` | **broken** | Credentialled `fetch` to cross-origin `:8787` with wildcard ACAO and no `Access-Control-Allow-Credentials` fails CORS; ticket cache reuses a consumed single-use ticket; fallback appends `?token=<JWT>` when memory token exists. See AUD-SSE-01. |
| 15 | Every console action button is disabled while busy and loading state is shown | `docs/rsi-ops.md:79` | **verified** (with caveat) | All mutation buttons pass `disabled={busy}`; `run()` sets busy in `finally`. Error surfacing caveat in AUD-WEB-04. |

## 3. Findings register

All findings are **not fixed during this read-only audit**. Severity: P0 critical, P1 high, P2 medium, P3 low.

### AUD-WEB-01 — Evolution Center capability/history trend calls a nonexistent API route (P1)

- **Title:** Capability history and capability trend always empty: `api.rsiOps.capabilitySnapshots()` requests `/rsi/capability/snapshots`, but server only exposes `/api/rsi/capability`.
- **Severity:** P1
- **Locations / symbols:**
  - `web/src/lib/api.ts:2261` `rsiOps.capabilitySnapshots`
  - `web/src/app/(main)/system/evolution/page.tsx:180` `loadPanels` → `panels.snapshots`; `:431-443` `trendPoints`; `:995-1017` "Capability history" rendering
  - `server/server.go:1202-1203` route registration; `server/rsi_evolution.go:249` `rsiCapabilityList`
  - `server/server.go:1343-1366` `/api/` root mapping → `mux`; no matching pattern → 404
  - `server/rsi_sentinel_sweep_test.go:54` same wrong path; test invokes handlers directly at `:65-71`
- **Execution path:** page mount/Refresh → `load()` → `loadPanels()` → `api.rsiOps.capabilitySnapshots()` → `GET /api/rsi/capability/snapshots?limit=10` → Go ServeMux 404 ("404 page not found") → `safe()` catches → empty `panels.snapshots`; chart empty; history "No snapshots yet (empty or unavailable)". `panelNote` reports `Some panels unavailable: capability snapshots`.
- **Observed:** route path does not exist; minimal mux repro: `GET /api/rsi/capability` → 200, `GET /api/rsi/capability/snapshots` → 404. The page's `Capability snapshots` section at `:912-922` uses dashboard `data.snapshots` and works, so a user can see snapshots listed while trend/history claim none. Targeted server tests pass because the sentinel sweep calls `s.rsiCapabilityList(rec, req)` directly, bypassing `Server.Handler()`/mux and auth.
- **Expected:** call the registered `GET /api/rsi/capability?limit=10` (or add a server alias) and populate `panels.snapshots`; route-level test should hit the real handler/mux.
- **Repro/test command + result:**
  - Path-set comparison (35 client path literals, including query-template expressions, vs 69 registered `/api/rsi` routes; after accounting for extraction artifacts the only real mismatch is `/rsi/capability/snapshots`).
  - `/tmp/rsi-route-repro/main.go` (Go `http.NewServeMux` with exact registered patterns): `GET /api/rsi/capability -> 200`; `GET /api/rsi/capability/snapshots -> 404 "404 page not found"`.
  - `go test ./server/ -run '^(TestRSIOpsHandlersValidateBeforeDB|TestRSIOpsEndpointsWithDB|TestSentinelSecretAbsentFromRSIReadSurfaces)$' -count=1 -v` → 3 PASS (proves current tests do not catch the route defect).
- **Impact:** RSI capability history/trend operator visibility is broken; `findings_by_risk_tier` history is not shown; the console emits a generic "panel unavailable" and masks the stale route. Full-console claims are overstated and route regressions have no gate.
- **Confidence + basis:** HIGH — code reading + exact route-registration comparison + Go mux repro + targeted tests passing via direct handler calls.
- **Fix status:** Not fixed (read-only audit).
- **Regression risk:** Fix is one path string or route alias; low risk. Add a route-level test to avoid again relying on direct handler calls. Do not simply change sentinel test path without also routing through `Handler()`; the direct-call pattern is what hid this.
- **Classification:** Frontend/API contract mismatch (P1 functional), with a test-coverage blind spot.

### AUD-SSE-01 — Cross-origin SSE ticket auth is broken by wildcard CORS credentials and single-use-ticket cache reuse (P2)

- **Title:** SSE ticket bootstrap fails credentialed CORS; cached single-use tickets are reused for reconnects/second streams, and the fallback leaks the long-lived JWT in a URL.
- **Severity:** P2
- **Locations / symbols:**
  - `web/src/lib/api.ts:253-258` `sseBase` (dev resolves to `<origin>:8787`)
  - `web/src/lib/api.ts:270-293` `fetchSseTicket` (`credentials: "include"`, `POST /api/auth/sse-ticket`)
  - `web/src/lib/api.ts:267,300-308` module cache `sseTicket` and `sseUrl` ticket reuse/`?token=` fallback
  - `web/src/app/(main)/layout.tsx:51-53` calls `primeSseTicket()` on mount after cookie probe
  - `server/server.go:5052-5062` `cors()`: `Access-Control-Allow-Origin: *`; no `Access-Control-Allow-Credentials`
  - `server/auth.go:267-296` ticket `issue`/`consume` (single use); `:318-330` `extractToken` ticket → token → cookie precedence
  - `server/auth_test.go:451-477` proves ticket replay returns empty
  - `README.md:293,318` documents same-origin default and optional separate-origin `NEXT_PUBLIC_SSE_BASE`
- **Execution path:**
  1. Dev browser on `http://localhost:5173` mounts `(main)/layout.tsx` → after `probeSession()` succeeds, `primeSseTicket()` calls `fetch("http://localhost:8787/api/auth/sse-ticket", {credentials:"include"})`. Server replies with `Access-Control-Allow-Origin: *` and no `Allow-Credentials`. Per Fetch/CORS, a credentialled cross-origin response with ACAO `*` is rejected by the browser; `fetchSseTicket` returns null, so no ticket is cached. When `getToken()` is present (same-page login), `sseUrl` falls back to `?token=<7-day JWT>` in the URL (defeating the FE-2 goal). After a reload (`memoryToken` empty), cross-origin EventSource sends no cookie and `sseUrl` has no ticket/token → `/api/logs/stream`, `/api/exploration/activity/stream`, `/api/side-questions/...` return 401. A separate-origin production `NEXT_PUBLIC_SSE_BASE` has the same CORS failure.
  2. Even if CORS is fixed, `fetchSseTicket` caches `sseTicket` for ~55s and `sseUrl` reuses it without clearing; server `consume()` deletes the ticket on first use. EventSource auto-reconnect reuses the same URL (same consumed ticket), and any second stream within 55s uses the same consumed ticket. Cross-origin EventSource cannot fall back to a cookie, and `sseUrl` never appends `?token=` when a cached ticket exists → 401. This is exactly the replay refusal asserted in `auth_test.go:472-473`.
- **Observed:** code-level failure modes above; server ticket replay is explicitly tested and refused. `fetchSseTicket` catch swallows the CORS error; no client test covers `sseUrl`/tickets.
- **Expected:** cross-origin SSE connections use a fresh, unconsumed ticket (or an HttpOnly cookie via a same-origin endpoint); credentialed CORS must echo the trusted origin and set `Access-Control-Allow-Credentials: true` (not `*`); reconnect must obtain a fresh ticket or use cookie/auth; never fall back to a long-lived JWT in the query for normal browser flows.
- **Repro/test command + result:** code reading of exact lines above; server test `TestExtractTokenQueryOnlyOnStreamPaths` passes and asserts second ticket use → `""`; no browser/CORS probe was run (no live server target per read-only constraints). Could be reproduced with a browser dev session: load `/system/logs` after a page reload and observe `/api/logs/stream` 401; or introspect `fetchSseTicket` response rejection in DevTools.
- **Impact:** Dev console live logs/sessions/side questions/mobile feeds fail after reload or after any reconnect; separate-origin production SSE per README is effectively unusable; the fallback exposes the long-lived session JWT in query strings (URL logs/proxies/history), defeating the stated single-use ticket control. Agent workflows relying on live stream updates miss events.
- **Confidence + basis:** HIGH for code-path defects; MEDIUM for exact browser symptom until browser-verified. Basis: Fetch/CORS rules, ticket server semantics, server test, client code.
- **Fix status:** Not fixed (read-only audit).
- **Regression risk:** Medium-high if changing global CORS; do not enable `Allow-Credentials` with wildcard; build origin allowlist and test both dev same-origin proxy and separate-origin. Ticket cache fix is small but EventSource reconnect semantics need browser testing. `?token=` fallback should be retired/limited to non-browser streams.
- **Classification:** Auth/SSE cross-origin reliability + token-in-URL exposure.

### AUD-WEB-02 — RSI read-only panels bind wrong DTO fields, misreporting strategy state and omitting learning/legislation/metric context (P2)

- **Title:** Evolution Center panels use field names absent from server DTOs (`active_version`, `status`, `title`/`summary`, `source`, `window`, `effectiveness`), causing false "builtin"/"—" values and blank entries.
- **Severity:** P2 (misleading strategy state); P3 for blank content-only mismatches.
- **Locations / symbols:**
  - `web/src/app/(main)/system/evolution/page.tsx:1078-1082` Strategy targets: reads `t.active_version`, `t.previous_version`; server DTO `db/rsi_evaluation.go:229-236` emits `active_version_id`, `previous_version_id` → always falls back to `"builtin"`.
  - `page.tsx:1089-1094` Rollbacks: reads `r.status`; server DTO `db/rsi_evaluation.go:254-268` emits `outcome` → always `"—"`.
  - `page.tsx:1161-1165` Target learnings: reads `l.title`, `l.summary`; server DTO `db/target_learnings.go:37-54` emits `line`, `host`, `kind` → learning text blank.
  - `page.tsx:1148-1153` Legislation: reads `p.source_url`, `p.source`; `db/legislation.go:22-44` has neither field → source blank.
  - `page.tsx:1171-1178` Metric definitions: reads `m.window`; server DTO `db/rsi_ops.go:1098-1108` emits `window_rule` → window blank.
  - `page.tsx:1124-1130` Skill effectiveness: reads `sk.effectiveness`; server DTO `db/rsi_feedback.go:932-941` emits `score` → score omitted.
  - Root cause: `web/src/lib/api.ts:2185-2267` returns `Record<string, unknown>` for all RSI responses; `DashboardView`/`PanelData` in `page.tsx:10-48` are loose and compile without field checks. No RSI DTO types exist in `web/src/lib/types.ts`.
- **Execution path:** `loadPanels()` → `swagger`-like JSON DTOs above → JSX `text(...)` fallbacks render wrong/blank values. Examples: a target with `active_version_id: 7` renders `active builtin · previous builtin`; a rollback row with `outcome: "failed"` renders `—`; a target learning row with `line: "..."` renders empty content after scope.
- **Observed vs expected:** observed false state/blank fields; expected use IDs/outcome/line (`host`, `kind`)/description (`description` or `basis`)/`window_rule`/`score` and label builtin only when the ID is null. For study/audit utility, operator cannot inspect the active version or learning text.
- **Repro/test command + result:** static DTO tag comparison; no runtime component test exists. `npm run build:static` passes because loose `Record<string, unknown>` types do not fail. (One can verify by opening `/system/evolution` with seeded rows: JSON field names above are the exact Go tags.)
- **Impact:** Operator sees false strategy state (always builtin active/previous; rollback outcome missing) and blank target-learning/legislation/metric context; this can mislead decisions about active overlays/rollbacks and reduces trust in Evolution Center. RSI operator workflow degraded.
- **Confidence + basis:** HIGH for field-name mismatch (direct struct/JSON and JSX reads).
- **Fix status:** Not fixed (read-only audit).
- **Regression risk:** Low if rendered fields are corrected; adding typed DTOs (`types.ts`) and component tests prevents re-drift. Ensure `null` `active_version_id` renders builtin; `outcome` values (`applied`/`failed`? check DB values) mapped intentionally; do not hide errors.
- **Classification:** Frontend/server DTO drift and misleading read-only data; type/contract test gap.

### AUD-WEB-03 — Partial KPI with null value is rendered "No value" instead of "Partial"; the tested mapping is not used by the page (P2)

- **Title:** `kpiKind` checks null before `status==="partial"`, so server-emitted `partial`+`null` (`cost_per_verified_finding` when cost ledger is empty) loses its partial state; the pure model test that asserts partial mapping is dead code for the UI.
- **Severity:** P2 (operator honesty) / P3 in raw user impact
- **Locations / symbols:**
  - `web/src/app/(main)/system/evolution/page.tsx:50-57` `kpiKind`
  - `db/rsi_ops.go:1228-1236` `ComputeDerivedKPIs` sets `cost_per_verified_finding` status `partial`, `value=nil` when `verified > 0 && costRows == 0`
  - `web/src/components/rsi/evolution-center-model.mjs:31-39` `kpiState` returns `partial` with `display:"—"` for partial+null; test asserts at `evolution-center-model.test.mjs:38-41`
  - `page.tsx:1-8` imports no model; page duplicates mapping; `web/src/lib/api.ts:2185-2186` claims shapes validated by the model (not true)
- **Observed:** Node differential on exact server shape:
  `{metric_key:"cost_per_verified_finding", status:"partial", value:null, reason:"..."}` → page `kpiKind` = `"empty"` → label "No value"; `kpiState` = `"partial"` label "Partial". Also page's `kpiKind` would mark bogus string statuses `ok`; not central.
- **Expected:** partial+null → `partial`/"Partial" (value shown as `—`), preserving the missing-cost-ledger reason; use one shared mapping.
- **Repro/test command + result:** `node --input-type=module -e 'import {kpiState}...'` differential printed `{"pageKind":"empty","modelKind":"partial","modelLabel":"Partial"}`. `node --test web/src/components/rsi/evolution-center-model.test.mjs` passes 4/4 even though page diverges; page has no test.
- **Impact:** Users see "No value" instead of explicit partial state, hiding that the denominator (verified findings) exists but cost ledger inputs are missing. Violates docs' "honest KPI states" and the model test's stated behavior; creates false confidence that model tests cover UI.
- **Confidence + basis:** HIGH — exact code + server emission path + differential output.
- **Fix status:** Not fixed (read-only audit).
- **Regression risk:** Low; either wire `mapDashboard`/`kpiState` into page or reorder `kpiKind` and add a partial-null page test. Beware `mapDashboard` is unused by page and may itself not match `DashboardView` (no `errors` map from server); adapt carefully.
- **Classification:** UI state mapping bug + test-only model (test integrity gap).

### AUD-WEB-04 — Memory-proposal action error message is overwritten by the follow-up load (P3)

- **Title:** `actOnProposal` always calls `loadProposals()` after `run()`, replacing a failure message with a success-looking "Loaded N pending…" message; operator may miss a rejected/failed approval.
- **Severity:** P3
- **Locations / symbols:**
  - `web/src/app/(main)/system/evolution/page.tsx:228-239` `run()` catches errors, sets `message`, resolves
  - `page.tsx:252-260` `loadProposals()` sets `setMessage("Loaded N pending memory proposal(s)")`
  - `page.tsx:314-317` `actOnProposal` → `run(...).then(() => loadProposals())`
  - server-side action requirement `server/rsi_memory.go:188-192`: reject requires non-empty reason → 400
- **Execution path:** clear "Proposal decision reason" (so request body `reason:"\""`/empty) → click Reject → server returns 400 "reason is required to reject a proposal" → `run` sets `message` to error → promise resolves → `.then(loadProposals)` runs → `GET /rsi/memory/proposals?status=pending` succeeds → `setMessage("Loaded N pending…")` overwrites error. Also action success suffix produces "rejectd"/"withdrawd" for two actions (`:314-317`).
- **Observed vs expected:** observed failure hidden; expected action error remains visible (or inline per-proposal error), and reload only after success or without clobbering the message.
- **Repro/test command + result:** code-reading; no UI test. Exact trigger sequence above. Could be reproduced by a browser or component test; static call graph proves `.then` executes regardless because `run` never rethrows.
- **Impact:** Operator cannot tell that an approve/reject/withdraw failed; may retry and hit conflict; contradicts `docs/rsi-ops.md:79` "surfaces API errors in-page". Low blast radius (memory proposals only) but auditability degraded.
- **Confidence + basis:** HIGH (control flow).
- **Fix status:** Not fixed (read-only audit).
- **Regression risk:** Low: change `run` to return success boolean / only `.then(loadProposals)` when action succeeded; preserve error; add test. Also fix past-tense labels.
- **Classification:** Broken action feedback / operator workflow.

### AUD-WEB-05 — Mock preview cannot render Evolution Center; mock contract omits all `rsiOps` routes (P3)

- **Title:** `NEXT_PUBLIC_MOCK=1` (advertised whole-site demo) throws unhandled `/rsi/dashboard`; no mock RSI handlers and no contract coverage.
- **Severity:** P3
- **Locations / symbols:**
  - `web/src/lib/mock/enabled.ts:2` ("run the whole site on mocks")
  - `web/src/lib/api.ts:191-192` `http()` → `mockHandle`
  - `web/src/lib/mock/handler.ts` has no `/rsi/` branches; strict tail calls `unhandledMock` (~line 2597); `web/src/lib/mock/mode.ts` strict mode default
  - `web/src/lib/mock-contract.test.mjs:42-79` curated `CONTRACT` has no `rsiOps` entries
  - `README.md:347` mock preview instruction
  - `web/src/navigation/sidebar/sidebar-items.ts:120` Evolution Center route in sidebar
- **Observed:** overlay Node test `mockHandle("GET","/rsi/dashboard", null)` rejects: `[mock] unhandled GET /rsi/dashboard — no mock handler matched...`. Page catches dashboard error and displays error state; no demo panels.
- **Expected:** either mock `/rsi/*` endpoints/data so demo page renders, or hide/disable Evolution Center in mock mode; add rsiOps routes to mock contract test so drift fails CI.
- **Repro command/result:** temp test in overlay `src/lib/__audit_mock_rsi.test.mjs` (removed after) passed, proving rejection; `node --test` full suite still 320 pass because no RSI mock test exists.
- **Impact:** Demo/screenshot preview of Evolution Center is broken (page shows error); not production data/security. Low.
- **Confidence:** HIGH.
- **Fix status:** Not fixed.
- **Regression risk:** Low; mock data must not imply real RSI actions; guard writes.
- **Classification:** Frontend mock/API contract gap.

### AUD-CI-01 — CI runs only 20 of 47 test-bearing Go packages; benchmark and large subsystems are un-gated (P2)

- **Title:** `.github/workflows/ci.yml` runs a hand-maintained subset; 27 test packages missing, including `bench` (fixture/evaluator safeguards), `browser`, `programs`, `account`, `notify`, `evidence`, `mcpserver`, etc.
- **Severity:** P2
- **Locations / symbols:**
  - `.github/workflows/ci.yml:28-34` (no-DSN `go test` 18 packages)
  - `.github/workflows/ci.yml:71-72` (PG `go test ./db/ ./server/ ./agent/ ./guard/ ./intercept/`)
  - `go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./...` → 47 packages with tests
  - Critical omissions: `obsidra/bench`, `obsidra/browser`, `obsidra/programs`, `obsidra/account`, `obsidra/notify`, `obsidra/evidence`, `obsidra/mcpserver`, `obsidra/recon`, `obsidra/report`, `obsidra/sidequestion`, `obsidra/enrich`, `obsidra/ghidra`, `obsidra/goalspec`, `obsidra/knowledge`, `obsidra/llmpolicy`, `obsidra/mobileanalysis`, `obsidra/mobilereverse`, `obsidra/chatbridge`, `obsidra/egress`, `obsidra/skillcheck`, `obsidra/uapool`, `obsidra/internal/mobilevpn`, `obsidra/cmd/*` test packages
  - `jsanalysis/pipeline_test.go:953-957` and `ingest/ingest_test.go:41-45` skip DB tests when DSN absent; neither package is in the `pg` job with DSN.
- **Observed:** `CI covered 20 / 47 test packages; missing 27` (Python comparison script). `bench` tests (11 test funcs: fixture verdicts, missing/duplicate coverage, precision/recall, etc.) pass locally (`go test ./bench/ -count=1` → `ok obsidra/bench 0.120s`) but CI never runs them. `go vet ./...` compiles all packages (exit 0) but does not execute tests.
- **Expected:** CI should run all test-bearing packages (e.g., `go test ./...` with DSN) or an explicit complete matrix, including pure `bench` tests and DB tests in `jsanalysis`/`ingest`/`evidence`.
- **Repro command/result:** `go list` + CI list comparison script → 47/20/27; no-DSN CI list run → 18/18 pass; bench local pass.
- **Impact:** A large fraction of the codebase can regress without a CI signal. Specifically, benchmark fixture/evaluator safeguards (thresholds, transcript coverage, precision/recall) are not gated; operator/agent bug-finding quality and release safety rely on local runs. Docs/CHANGELOG "CI no-DSN list and Windows ... verified" is true for what it runs but does not disclose this coverage gap.
- **Confidence:** HIGH (static CI list + package inventory + local test results).
- **Fix status:** Not fixed (read-only audit).
- **Regression risk:** Adding all packages may increase CI runtime/flakiness (shared DB races, new dependencies); include targeted groups first, keep no-DSN pure tests, add `bench` immediately. Verify lock/test isolation for newly included DB packages.
- **Classification:** Build/CI/test integrity gap.

### AUD-CI-02 — Release workflow is not gated on CI/tests; web lint/static build not gated in CI (P2)

- **Title:** Tag-triggered `release.yml` builds and publishes binaries/images without depending on tests; `ci.yml` web job runs only node tests, not `npm run check` or `build:static`.
- **Severity:** P2
- **Locations / symbols:**
  - `.github/workflows/release.yml:1-4` `on: push tags v*`; `:9-27` frontend build; `:30-77` binaries; `:99-135` Docker push. No test job/`needs` on `ci`.
  - `.github/workflows/ci.yml:100-119` web job: `npm ci` + `node --test ...`; no `npm run check` / `build:static` (scripts at `web/package.json:8,12`).
  - `CHANGELOG.md:13` claims lint baseline closed but there is no CI lint gate; `docs/rsi-ops.md:68` says check/build not green (now stale).
- **Observed:** release jobs have no dependency on test results; only smoke test is `dist/obsidra-linux-amd64/obsidra -h` (`release.yml:65-67`). CI web job never executes biome or Next static export; release does `build:static` only after tag and does not depend on CI's node tests. A failing test/lint/build can therefore merge (node tests not run at all for some UI regressions; build failure can only surface after tag push).
- **Expected:** release should depend on a green test/vet/build workflow (or run them inline); CI should run `npm run check` and `npm run build:static` (or at least typecheck/build) on PR/push.
- **Repro/result:** YAML inspection; `npm run check` and `npm run build:static` pass locally in overlay, so adding gates would be feasible. No GitHub Actions run available.
- **Impact:** Supply-chain/release integrity: a bad commit/tag can ship without test approval; lint/type drift not gated. Operators relying on CI green can't infer full-suite health.
- **Confidence:** HIGH (workflow YAML).
- **Fix status:** Not fixed.
- **Regression risk:** Medium CI time; add build cache; avoid duplicate frontend build between ci and release or depend on CI.
- **Classification:** Release/CI gating defect.

### AUD-TEST-01 — Sentinel sweep bypasses the router and lists three wrong paths, hiding route bloat (P3)

- **Title:** `TestSentinelSecretAbsentFromRSIReadSurfaces` calls handler functions directly (no mux/auth/CORS) and includes invalid route strings; passes despite the broken `/rsi/capability/snapshots` route.
- **Severity:** P3
- **Locations / symbols:**
  - `server/rsi_sentinel_sweep_test.go:65-71` direct `h.fn(rec, req)` calls; no `s.Handler()`
  - `:54` capability snapshots path `/api/rsi/capability/snapshots` (actual `/api/rsi/capability`, `server/server.go:1202`)
  - `:45` routing decisions path `/api/rsi/skills/routing-decisions` (actual `/api/rsi/skill-routing-decisions`, `server.go:1255`)
  - `:48` cold reviews path `/api/rsi/findings/1/cold-reviews` (actual `/api/exploration/findings/{id}/cold-reviews`, `server.go:1018`)
- **Observed:** test reports 29 read surfaces as `200 OK` while those paths would not route through `Server.Handler()`; only the handler function's own method/path-value handling is checked. No auth/CORS/mux coverage. `go test` targeted run passes (`TestSentinelSecretAbsentFromRSIReadSurfaces` PASS), illustrating the blind spot.
- **Expected:** sentinel sweep through the real router (`s.Handler()`), authenticated cookie/token as appropriate, asserting HTTP status; route table entries should match registered paths.
- **Repro/result:** `go test ./server -run '^TestSentinelSecretAbsentFromRSIReadSurfaces$' -count=1 -v` → PASS; route table diff shows 3 invalid path labels.
- **Impact:** T130 "30+ route sentinel sweep" gives false confidence in route-level contract/auth/404 behavior; allowed AUD-WEB-01 to persist. No data leak demonstrated.
- **Confidence:** HIGH.
- **Fix status:** Not fixed.
- **Regression risk:** Low; route-level tests need DB/auth helpers, may be slightly slower.
- **Classification:** Test integrity / coverage blind spot.

### AUD-BENCH-01 — Explicit zero fixture thresholds are silently replaced by defaults (P3)

- **Title:** `fixtureDefaults` treats `<= 0` as “unset”, weakening/bypassing strict thresholds from a suite manifest.
- **Severity:** P3
- **Locations / symbols:**
  - `bench/rsi_fixture.go:285-298` `fixtureDefaults`:
    - `MinLift <= 0` → 0.02
    - `MaxFalsePositiveRise <= 0` → 0.02 (explicit 0 becomes a **0.02 allowed rise**: weaker)
    - `MaxAcceptanceDrop <= 0` → 0.05 (explicit 0 becomes **0.05 allowed drop**: weaker)
    - `MinSamples <= 0` → 4
  - `bench/rsi_fixture.go:461-480` comparisons (`> baseline + threshold + 1e-9`, `< baseline - threshold - 1e-9`)
  - `bench/rsi_fixture.go:47-52` `FixtureThresholds` JSON fields; custom suite root via `OBSIDRA_RSI_FIXTURE_SUITE_ROOT` (`:145-157`)
  - No tests cover zero thresholds (`grep` in `bench/*_test.go` only finds manifest with 0.02/0.05).
- **Observed vs expected:** a manifest `{"max_false_positive_rise": 0}` intended to forbid any FPR rise is read as 0.02; an explicit `max_acceptance_drop: 0` allows a 5% drop. Expected: distinguish omitted fields from explicit zero (e.g., pointer fields or schema validation), or reject zero with an explicit error; do not silently relax intentionally strict policy.
- **Repro/result:** code reading of exact function; `fixtureDefaults` unexported, could be exercised with a temp test in a throwaway copy; no live benchmark run needed. (Also note `min_lift:0` becomes stricter 0.02; all zeros are inconsistently defaulted.)
- **Impact:** Custom fixture suites can produce "equivalent"/"improved" verdicts despite breaches of the declared stricter policy; benchmark evidence/promotion trust weakened. Docs describe thresholds but not this coercion (`docs/rsi-evaluation.md:48-52`). Not a live-target issue.
- **Confidence:** HIGH for coercion; MEDIUM for whether zero was intended as “unset” (no docs/schema statement). Treat as safeguard/ambiguity defect.
- **Fix status:** Not fixed.
- **Regression risk:** Low; change `FixtureThresholds` to pointer/nullable defaults or explicitly reject non-positive; add tests for zero/threshold boundary and default omission.
- **Classification:** Benchmark evaluation safeguard / threshold semantics.

### AUD-DOC-01 — Stale/contradictory console/CI claims in docs (P3)

- **Title:** `docs/rsi-ops.md` still says lint/build not green, CRUD not wired and 3/3 model tests, while current code/tests/CHANGELOG contradict; blueprint says T135/CI still pending after changelog says closed.
- **Severity:** P3
- **Locations/sources:** `docs/rsi-ops.md:54,67-68,79,83`; `docs/rsi-blueprint-assessment.md:458-460`; `CHANGELOG.md:13-15,25,30`. Evidence in claims table #5–#12.
- **Observed vs expected:** stale claims as tabulated; expected single source of truth matching current test/build status and actual console completeness. Also `docs/rsi-ops.md:79` says "Full candidate/lesson detail panels ... remain follow-ups" while `CHANGELOG.md:13,25` says T121/T122 closed; both can be technically true if "detail panels" means something else, but the docs are contradictory/ambiguous.
- **Impact:** Auditors/operators/agents may misjudge which console features are verified or rerun fixed work; low functional impact.
- **Confidence:** HIGH (claims table).
- **Fix status:** Not fixed (read-only audit).
- **Regression risk:** Low; update docs after code fixes; include command evidence and date.
- **Classification:** Documentation drift.

### AUD-SEC-01 — CSRF/Origin defense is SameSite=Lax only (residual risk; not reproduced) (P3 at-risk)

- **Title:** Cookie-authenticated RSI mutations have no CSRF token or Origin/Referer check; `SameSite=Lax` is the only browser enforcement. No confirmed exploit was reproduced.
- **Severity:** P3 (hardening)
- **Locations:**
  - `server/auth.go:208-220` session cookie: HttpOnly, SameSite=Lax, Secure when TLS/X-Forwarded-Proto=https
  - `server/server.go:5052-5062` CORS wildcard without `Access-Control-Allow-Credentials` (prevents cross-origin credentialed *reads*, but not a CSRF defense)
  - `server/server.go:334-360` `requireAuth` accepts header/cookie for all methods; no Origin/CSRF validation
  - `server/rsi_ops.go` mutation handlers POST/PUT/DELETE, JSON bodies (`json.Unmarshal` doesn't require `Content-Type: application/json`)
  - `web/src/lib/api.ts:191-211` sends bearer/cookie but no CSRF header
- **Observed vs expected:** SameSite=Lax blocks cross-site top-level POST cookies, but **same-site subdomains** share site context; an attacker-controlled sibling subdomain (or same-site XSS) could issue credentialed mutations (e.g., pause automation, rollback target). Expected: Origin allowlist/CSRF token for cookie-auth state changes or strict host/site isolation.
- **Repro/result:** code-reading only; no browser CSRF proof, no same-site subdomain scenario tested; cannot confirm exploitable in typical single-origin self-hosting. Marked **at-risk**, not a confirmed vulnerability.
- **Impact:** If deployed with sibling subdomains or untrusted same-site content, operator actions could be triggered; if single-origin-only, residual risk is low. CSRF protection should not be assumed beyond SameSite=Lax.
- **Confidence:** MEDIUM (design gap; exploitability deployment-dependent).
- **Fix status:** Not fixed (read-only audit).
- **Regression risk:** Medium (Origin policy must allow dev different ports / same-origin proxy; don't break API clients using bearer tokens). Add CSRF token/origin only for cookie-authenticated non-GET requests; keep bearer paths unaffected.
- **Classification:** CSRF/auth hardening gap (unexploited).

## 4. Per-lane coverage rows

| Lane | Status | Evidence | Owner / next action | Deferral / re-review condition |
|---|---|---|---|---|
| Evolution Center route wiring (rsiOps paths vs server mux) | **failing** | Client path literals vs 69 `/api/rsi` routes: only `/rsi/capability/snapshots` is a real mismatch (extraction artifacts excluded); mux repro 404; `AUD-WEB-01` | Frontend/API owner: change to `/rsi/capability?limit=10`; add route-level test | Re-review after path change + test hitting `Server.Handler()`; no need defer |
| Evolution Center read-only DTO mapping | **failing** | `AUD-WEB-02`: targets/rollbacks false state; learnings/legislation/metric/skill blank; no RSI types | Frontend owner: typed DTOs, field fixes, component tests | Re-review after seeded snapshot data or unit mapping tests; verify null IDs render builtin |
| Evolution Center KPI state mapping | **failing** (partial-null) | `AUD-WEB-03`; Node differential empty vs partial; tested model unused by page | Frontend owner: wire model or reorder `kpiKind`; test partial+null | Re-review with `cost_per_verified_finding` partial-nil fixture |
| Evolution Center operator actions/forms | **at-risk** | Most endpoints/verbs match; `AUD-WEB-04` memory-proposal error overwrite; `integer()` truncates decimal IDs (low-risk input validation); no action tests | Frontend owner + server owner: fix error propagation, add form/action tests; validate integer IDs strictly | Re-review after action tests; defer low-risk decimal-ID hardening until UI tests exist |
| RSI types / contract | **at-risk** | All `api.rsiOps` returns `Record<string, unknown>`; no RSI DTO types in `types.ts`; page loose interfaces; DTO drift unnoticed | Frontend/API owner: shared types/contract tests; optionally OpenAPI | Re-review when types added or contract test generated |
| SSE / auth ticket behavior | **failing** | `AUD-SSE-01`: credentialled cross-origin fetch fails wildcard ACAO; cached single-use ticket reused; `?token=` fallback; server single-use test passes | Auth/frontend owner: CORS allowlist + credentials; fresh ticket per URL/reconnect; remove browser JWT query fallback; browser test | Re-review after browser test for dev + `NEXT_PUBLIC_SSE_BASE` same-origin/separate-origin; keep regression for ticket replay |
| Polling / timers in Evolution Center | **verified** (no polling) | No `setInterval`/`setTimeout` in `page.tsx`; manual Refresh only; no hidden poller for RSI | No action; if auto-refresh desired, use existing poller engine and sev | Re-review if refresh polling added |
| XSS / dangerous rendering in RSI page/components | **verified** (code reading/build) | No `dangerouslySetInnerHTML`, `innerHTML`, anchors/hrefs, or `eval`; all server strings interpolated as React text in JSX; Recharts labels/tooltips React-rendered; static build passes | Frontend owner: maintain text-only; add render test for untrusted HTML-like strings (e.g. `<img onerror>`) | Re-review any new raw-HTML/Tooltip renderer; currently no confirmed sink |
| CSRF / origin behavior | **at-risk** | SameSite=Lax cookie only; no CSRF token/Origin check; CORS wildcard no credentials; not reproduced | Server/auth owner: Origin allowlist/CSRF token for cookie-auth mutations; document deployment assumption | Re-review after browser cross-site/same-site test and deployment topology; defer if single-origin only accepted |
| RSI frontend tests | **at-risk** | `evolution-center-model.test.mjs` 4/4 pass; model unused by page; sentinel test only env-not-echoed; no page/component tests; 320/320 full node tests pass but don't exercise page | Frontend owner: import model, add render/interaction tests for partial KPI, panels, actions | Re-review after component tests exist; currently tests give false confidence |
| Sentinel/read-surface test integrity | **at-risk** | `AUD-TEST-01`: direct handler calls, 3 wrong route strings; passes despite route defect | Server test owner: route through `Handler`, auth; fix paths; assert 404/401 negatives | Re-review after router-level sweep passes and would fail if route removed |
| Benchmark/evaluation safeguards (unit) | **verified locally / not CI-gated** | `go test ./bench/ -count=1` → ok, 11 funcs; fixture coverage/duplicate-row/verdict tests pass; `AUD-BENCH-01` zero threshold coercion | Benchmark owner: clarify/fix zero thresholds; test boundaries; add bench to CI | Re-review after threshold test and CI coverage; full DB eval suite untested here |
| CI Go coverage | **failing** | 47 test packages, 20 covered, 27 omitted; includes `bench`, browser/programs/account/notify/evidence; jsanalysis/ingest DB tests skip and not rerun in pg job (`AUD-CI-01`) | CI owner: add missing packages/pure bench, run DB suites with DSN, or full `go test ./...` matrix | Re-review via workflow diff + simulated package list; runtime cost tradeoff to decide |
| CI web gates / release | **failing / at-risk** | `ci.yml` web job only node tests; no `npm run check`/`build:static`; `release.yml` has no test dependency (`AUD-CI-02`) | CI/release owner: add lint/build gate; make release depend on CI or run tests in release | Re-review after workflow dependency/paths; verify tag release behavior in CI, not local |
| Build scripts / static export | **verified (partial)** | `bash -n build.sh`/`test.sh` ok; overlay npm ci + check + build:static pass; `go vet ./...` exit 0; no-DSN CI list pass; Windows traffic build/vet pass; build.sh/Dockerfile static consistency inspected | Build owner: no immediate defect found; keep `build:static` in CI; validate Docker build separately | Re-review if Docker build/Windows runner not yet exercised; `build.sh` full release/Docker not run |
| Dockerfile / release artifact wiring | **untested** | Static review: `release.yml` downloads `dist/<arch>/obsidra` matching Dockerfile `COPY dist/${TARGETARCH}/obsidra`; Dockerfile-referenced files exist; image/release not built in this audit | Release owner: run a Docker buildx dry-run/CI tag; verify pinned digests and smoke test | Re-review after Docker build/CI tag run |
| Docs claims / CHANGELOG | **stale** | Claims #5–#13; `docs/rsi-ops.md:54,68` outdated, test count 3 vs 4, T121/T135 contradictions (`AUD-DOC-01`) | Docs owner: refresh `docs/rsi-ops.md`/blueprint after fixes; date-stamp verification | Re-review after docs update; cross-check against current `npm`/Go commands |
| Mock demo mode (/system/evolution) | **failing** (demo only) | `AUD-WEB-05`: `/rsi/dashboard` unhandled in strict mock; mock contract lacks rsiOps | Frontend/mock owner: add mocks or hide route; extend contract test | Re-review with `NEXT_PUBLIC_MOCK=1` browser or mock-contract test |

## 5. Commands and results

Environment for Go: `GOCACHE=/tmp/obsidra-gocache GOMODCACHE=/tmp/obsidra-modcache GOPATH=/tmp/obsidra-gopath GOTOOLCHAIN=go1.27.5`, `GOSUMDB` unset. Go 1.27.5; Node v24.21.0/npm 11.19.0 locally (CI pins Node 22). Web install/build was done in `/tmp/obsidra-web-overlay/web`—never in the workspace.

| Command | Result |
|---|---|
| `node --test web/src/components/rsi/evolution-center-model.test.mjs` (workspace, no deps) | 4 tests, 4 pass, 0 fail, exit 0 |
| `npm ci --no-audit --no-fund` in overlay | exit 0; 722 packages |
| `node --test $(find src -name '*.test.mjs' \| sort)` in overlay | 320 tests, 320 pass, 0 fail, exit 0 |
| `npm run check` in overlay | exit 0; 424 warnings, 1,031 infos, 0 errors (diagnostics limit note) |
| `NEXT_TELEMETRY_DISABLED=1 npm run build:static` in overlay | exit 0; compiled; `/system/evolution` emitted in static output |
| `env -u OBSIDRA_PG_DSN ... go test -count=1 <18 CI no-DSN packages>` | all 18 `ok`, exit 0 (`/tmp/obsidra-go-ci-nodsn.log`) |
| `go vet ./...` (no DSN) | exit 0, no output (`/tmp/obsidra-go-vet.log`) |
| `go test ./bench/ -count=1` (no DSN) | `ok obsidra/bench 0.120s`, exit 0 |
| `go test ./server/ -run '^(TestRSIOpsHandlersValidateBeforeDB\|TestRSIOpsEndpointsWithDB\|TestSentinelSecretAbsentFromRSIReadSurfaces)$' -count=1 -v` with assigned `OBSIDRA_PG_DSN` | 3 PASS; `ok obsidra/server 3.662s`; sentinel sweep passes via direct handler call |
| `GOOS=windows GOARCH=amd64 go build ./traffic/` and `go vet ./traffic/` | both exit 0; Windows runtime tests not run |
| `/tmp/rsi-route-repro/main.go` (mux with exact route patterns) | `/api/rsi/capability` → 200; `/api/rsi/capability/snapshots` → 404 `404 page not found` |
| Node differential (`kpiState` vs page `kpiKind` for partial+null) | `{"pageKind":"empty","modelKind":"partial","modelLabel":"Partial"}` |
| temp overlay mock test `mockHandle("GET","/rsi/dashboard", null)` | rejects with `[mock] unhandled GET /rsi/dashboard…` (test passed; temp file removed) |
| `go list` + CI list comparison | 47 test packages; 20 covered; 27 missing |
| `bash -n build.sh test.sh`; Dockerfile referenced-file checks | syntax ok; start.sh, skills, wordlists, docker/ua, lock files exist |
| `git` | workspace not its own repo (`git rev-parse --show-toplevel` → `/Users/bugdotexe`; no commits); no diff baseline |

## 6. Blockers / unknowns

- **Full Go/DB suite not run** (lane requires targeted tests only): 47-package `./test.sh`/`go test ./...` claim remains unverified. We ran 18 no-DSN packages, `bench`, `go vet`, and 3 targeted server RSI tests with the assigned DB.
- **No browser/E2E**: SSE/CORS and UI action findings are code-reading/spec-based (CORS/ticket semantics, call graph); a live dev browser or Playwright could confirm 401 responses and action message overwrite. No live target or LLM calls used.
- **No Windows runtime**: only cross-compiled/vetted `traffic` on macOS; Windows lock tests and SDK rooted tests were not executed.
- **No Docker build / release execution**: Dockerfile and `release.yml`/artifact wiring are static checks only; cannot confirm pinned image digests or actual GitHub Actions behavior locally.
- **No route-level server probe by auth**: full `Server.Handler()` wasn't launched for a live 404/auth check; Go mux repro uses exact pattern shapes. Code + path diff is conclusive for the route absence.
- **Concurrent edits**: other agents changed unrelated files during this audit; our cited files had not changed after this review (page/api/ci timestamps 2026-12-17 16:31, docs 00:46; check before applying fixes).
- **No git diff baseline**: repository root is `/Users/bugdotexe` (no commits), so cannot attribute recent changes or prove no other agent modifications; only this auditor made no workspace writes.
- **`npm run check` warnings**: exit 0 but 424 warnings/1031 infos; “lint clean” is interpreted as no errors. Check output is not zero-diagnostic.
- **CSRF exploitability**: no reproduction; depends on whether deployment has untrusted same-site subdomains. Treated as at-risk hardening, not confirmed vulnerability.

## 7. Suggested next steps (owner-oriented, smallest first)

1. **Fix route now:** change `web/src/lib/api.ts:2261` to `/rsi/capability?limit=10`; add a router-level test (authenticated `s.Handler()`) or a route-table assertion; correct `rsi_sentinel_sweep_test.go` paths and call through the router (`AUD-WEB-01`, `AUD-TEST-01`).
2. **Fix DTO bindings/types:** define RSI interfaces shared by page/API (or use server DTO JSON); fix targets (`active_version_id`/`previous_version_id`), rollbacks (`outcome`), learnings (`line`/`host`/`kind`), legislation (`description`/`kind`), metric definitions (`window_rule`), skill effectiveness (`score`); add a component/fixture test with non-builtin versions and rows (`AUD-WEB-02`).
3. **Unify KPI mapping:** have page use `evolution-center-model.mjs` (`mapDashboard`/`kpiState`) or match logic; test partial+null (`AUD-WEB-03`).
4. **Fix memory-proposal feedback:** only reload after successful action or preserve action error message; correct past-tense labels; add rejection-with-empty-reason test (`AUD-WEB-04`).
5. **SSE hardening:** allowlist trusted origins and echo ACAO + `Access-Control-Allow-Credentials: true` for credentialled requests; stop caching/using a single-use ticket across URLs (issue fresh per stream/reconnect); use same-origin cookie/ticket path and remove `?token=` browser fallback; browser-test dev reload, reconnect, second stream, and separate-origin deployment (`AUD-SSE-01`).
6. **CI gates:** add missing Go packages—at minimum `bench`, plus omitted DB-backed packages—and add `npm run check` + `npm run build:static` to web CI; make release depend on tests or run them in release; add `-race` at least on targeted suites (`AUD-CI-01`, `AUD-CI-02`).
7. **Benchmark safeguards:** distinguish omitted vs explicit zero thresholds (pointers/schema validation), add boundary tests; ensure `bench` suite runs in CI (`AUD-BENCH-01`).
8. **Mock and docs:** add RSI mocks or hide the console route in mock mode and extend `mock-contract.test.mjs`; refresh `docs/rsi-ops.md`/blueprint/changelog contradictions and the test-count/verification notes (`AUD-WEB-05`, `AUD-DOC-01`).
9. **CSRF hardening:** add Origin check/CSRF token for cookie-authenticated mutations (or document single-origin deployment assumption); leave bearer clients unaffected (`AUD-SEC-01`).

## 8. Top findings summary

1. **P1 AUD-WEB-01:** Evolution Center’s capability history and trend call a route that does not exist (`/rsi/capability/snapshots` → 404); the sentinel test repeats the same wrong path and bypasses the router, so it passes. Dashboard snapshot list works, hiding the broken panels.
2. **P2 AUD-SSE-01:** Cross-origin SSE tickets are doubly broken: credentialled `fetch` hits wildcard ACAO without credentials, and cached tickets are reused despite server single-use consumption; fallback puts the 7-day JWT in the URL, and after reload dev EventSource has no credential.
3. **P2 AUD-WEB-02:** Multiple Evolution Center panels read fields that do not exist in server DTOs: strategy targets always show `active builtin`, rollbacks always show `—`, target learnings/legislation/metric definitions show blank content, and skill score is omitted.
4. **P2 AUD-WEB-03:** `kpiKind` mislabels server-emitted partial+null KPIs as “No value” instead of “Partial”; model tests pass on a mapping the page never imports.
5. **P2 AUD-CI-01 / AUD-CI-02:** CI runs only 20/47 test packages (including no benchmark fixture tests) and has no release/test gate; web lint/static build are not in PR CI. Release can publish on tag without depending on tests.
6. **Lower-priority (P3):** memory-proposal errors overwritten by follow-up load; mock preview cannot render `/system/evolution`; sentinel sweep bypasses router/wrong paths; zero-valued fixture thresholds silently defaulted; stale console/CI docs; CSRF relies on SameSite=Lax only (not reproduced).

**No workspace files were modified during this audit.**
