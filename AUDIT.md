# Obsidra — full audit (all 7 lanes)

Date: 2026-12-11 · Commit: `cf0ec05` (clean tree, `main`) · Method: adversarial read-only audit,
8 parallel lane auditors + personal verification of every Critical/High headline claim below.
No code was modified by this audit. Finding IDs are stable within each lane
(`SV` server, `AG` agent, `DB` data, `TR` traffic/JS, `GD` guardrails, `FE` frontend,
`IN` infra, `XC` cross-cutting) so they can be used as backlog keys.

## Current remediation status (2026-12-18)

The pass-by-pass notes below are historical: they describe the tree at each pass and are
not a current guarantee. The following source-verified facts supersede the stale claims
identified by the 2026-12-18 RSI lanes:

- **Schema version:** `db/migrate.go` declares **schema v73** (not v50); the architecture
  diagram was updated accordingly.
- **Lazy JS/source-map fetch:** a cycle collects at most **16 candidate URLs** and stops
  after **15 successful fetches**, and `CheckRedirect` re-checks task host authorization on
  every hop (HTTP/HTTPS only, no embedded credentials, no HTTPS→HTTP downgrade).
- **TR-10 / invented verbs:** `jsroute` still never invents GET, and the canonical
  layer now preserves an unevidenced method as empty/`UNKNOWN` through
  `SyncReconObservationsToCanonical` and `IngestCanonicalEndpointWithAuthResult` too.
- **TR-4 promotion gate:** JS/map promotion (`map_surface` specs and JS bundle
  observation promotion) now routes through `ingest.Insert` with `NoAutoScope` and the
  task block/allow rules; the older "deferred pending batched gate" note is historical.
- **Worker JS dossier push:** `loadWorkerJSDossier` reads the persisted nested shapes
  (`metadata.classification.kind`, `metadata.deep_re.summary`) and excludes vendor/WAF
  bundles; deep-RE dossiers include coverage/attempt metadata and partial dossiers are
  retried rather than cached as complete.
- **Web/CI lane (AUD-WEB-01..05, AUD-SSE-01/PLAT-06, AUD-CI-01/PLAT-09, AUD-CI-02,
  AUD-TEST-01, AUD-BENCH-01, AUD-DOC-01, PLAT-07 UI):** Evolution Center calls the registered
  `GET /api/rsi/capability?limit=10` route and imports the tested pure model (partial+null →
  **Partial**; server-DTO panel bindings; payload-aware memory proposals; success-only reload
  preserving errors). `NEXT_PUBLIC_MOCK=1` renders `/system/evolution` from synthetic `rsiOps`
  mocks covered by the 39-row contract test. Browser SSE is cookie-authenticated (credentialed
  `EventSource`, no JWT/ticket query credentials, no cached single-use ticket) with exact-origin
  credentialed CORS via `OBSIDRA_CORS_ORIGINS`; CSRF and JSON Content-Type checks live separately
  in `server/csrf.go`. The CI `pg` job runs `go test ./... -count=1 -p 1` against Postgres (all
  48 test-bearing packages), the web job runs node tests + `npm run check` + static export, and
  `release.yml` reuses `ci.yml` so every publishing job is transitively gated. The sentinel sweep
  drives `Server.Handler()` with a signed JWT (401/200 assertions) and corrects three wrong
  paths; fixture thresholds preserve explicit zeroes while omitted keys default and ambiguous
  non-positive `min_lift`/`min_samples` fail closed. The setup UI sends the optional
  `X-Obsidra-Setup-Token` header. Local verification: 338/338 web node tests, biome check and
  static build exit 0, focused Go suites green; GitHub Actions runtime and browser CORS E2E were
  not executed here.

**Baseline health (verified, not assumed):** `go build ./...` clean (~33s); `go vet` clean on
agent/traffic/jsanalysis/db/server/browser/egress/skillcheck (incl. `-tags embedui`);
PG-free test subsets all pass (jsanalysis, jsroute, scannerparse, ingest, netguard,
honeydetect, pathguard, requestpolicy, archivestore — run twice independently);
zero real TODO/FIXME debt in production Go. **The codebase compiles and its tests pass —
the problems are logic, fail-open defaults, and trust boundaries.** Caveat: most suites
need Postgres (`test.sh` fails rather than skips without `OBSIDRA_PG_DSN`), and
`server/testmain_test.go` exits 0 when PG is unreachable, so a green local run proves little.

---

## Fix status — `audit-fixes` branch (2026-12-11 pass)

Implemented test-first (red → root cause → minimal fix → green) per lane, then integrated and
re-verified end-to-end. **Fixed:** SV-1, SV-2, SV-3*, SV-18 (*true single-TX rotation deferred —
needs a db multi-key tx helper; implemented 503-on-epoch-failure + fail-closed epoch parse instead),
GD-1, GD-2, GD-3, GD-7, GD-10 (generic fetch proxies GD-9 still open), GD-18 (doc), AG-1, AG-2,
AG-3, AG-4 (proof-role URL preference deferred — needs traffic_refs→URL seam; last-URL heuristic +
method + templating + `force_new` shipped), AG-7, AG-13, AG-14, TR-11, TR-12, TR-6, TR-5,
TR-14, TR-4 (scope semantics unified; promotion-through-`ingest.Insert` was deferred at pass 1 —
now wired for JS/map promotion, see Current remediation status), DB-1, DB-9, DB-4 (mobile keys + `task_credentials` + `mail_profile_secret.*` + sealed
`InsertSettingIfAbsent`; MCP `env` sealing deferred — format migration), DB-3 (owned-CAS variants +
heartbeat-aware reset; engine settlement wired to owned CAS; remaining server/agent callers TODO),
DB-17 (value scan + `SetStatusOwned`; server caller threading TODO), IN-1, IN-2, IN-6, IN-10
(verified against SDK `MergeEcho`), IN-13, IN-14, IN-15, IN-26c, IN-27, FE-15, FE-5, FE-9, FE-12,
FE-4 (single-flight 401 only), XC-1 (scrubbed from working tree), XC-2 (`chmod 600` applied on this
host), XC-3, XC-4, XC-5, XC-6, XC-7, XC-13, XC-14.
**Still open (next passes):** SV-4–SV-17, AG-5/6/8/9/10/11/12/15/16/17, DB-2/5/6/7/8/10/11/12/13/14/15/16/18/19/20/21/22/23,
TR-1/2/3/7/8/9/10/13/15/16/17/18/19/20/21/22/23/24, GD-4/5/6/8/9/11/12/13/14/15/16/17/19/20/21/22/23/24/25/26/27,
FE-1/2/3/6/7/8/10/11/13/14, IN-3/4/5/7/8/9/11/12/16/17/18/19/20/21/22/23/24/25/28/29/30, XC-8/10/11/12/15.

**Verification:** `go build ./...` + `go vet ./...` clean; gofmt clean. PG suites run against a real
Postgres (loopback-published test instance): `db` PASS (301s), `agent` PASS, `guard` PASS,
`intercept` PASS. `server` suite: only failures that reproduce **identically on pristine base
commit `cf0ec05`** (TestCoreTaskLifecyclePG, 2× goal-create, 2× program-insights, plus a
suite-ending panic and load-flaky naabu) — zero regressions attributable to this branch;
`ingest` has 1 similarly pre-existing failure (TestInsertNoAutoScopeDoesNotWidenTaskScope).
Web node tests 230/230; device-agent python tests 34/34.

**Operator actions required:** (1) rotate the admin password that was in SETUP.md and purge it from
git history if ever pushed; (2) restart any running device-agent with a ≥32-byte
`OBSIDRA_DEVICE_TOKEN` (the pre-existing :8799 process still runs the old allow-all code);
(3) review/merge branch `audit-fixes`.

**Pass 2 (all remaining items, systematic red→green):** Fixed additionally — SV-4 (advance-on-success
watermarks), SV-5 (lifecycle-snapshot accessors for Goal/Timeout/Jump; residual bare readers noted),
SV-6/7/8/9/10/15/16/17, SV-12 (seed off-lock; Resume+coordinators synchronous, LLM seeding async —
regression-tested via admission suite), SV-13 (post-update settling recheck + rollback), SV-14
(?token= restricted to streaming paths), AG-5 (globals.go synchronized snapshots), AG-6 (evidence-bound
discovery artifact, exact-host match, paginated scan), AG-8 (negative/status-aware chains, hashed IDs,
rune-safe clip), AG-9 (segment matching, per-host suppression), AG-10 (evidence-bearing chunked digests,
fold-before-supersede, paginated load), AG-11 (structured tier authoritative, targeted parent edges,
budget clamps), AG-12 (subprobe allowlist, honest ReadOnly=false), AG-15 (planner stall surfacing,
capture-off downgrade, no invented GET), AG-16 (rune-safe budgets incl. errors, trimmed worker
overview), AG-17 (dead wrappers removed), DB-2 (advisory lock + UNIQUE(prev_hash)), DB-5 (CHECKs/FK/
same-tx events; schema v47→48), DB-6 (lock_timeout, downgrade guard, checksum), DB-7/8 (dbname
validation, Redact "***", sslmode=require off-loopback), DB-10 (atomic principal cap, diverse
selection, ON CONFLICT cells), DB-11 (typed drop reasons; server/agent wiring deferred), DB-12/13
(entropy/date/slug-aware templating + short-ID collapse), DB-14 (LIKE escaping + pg_trgm GIN), DB-15
(portfolio caps, asset-link attribution, scope snapshot), DB-16 (recursive-CTE cancel), DB-18 (bounded
trigger drains + CAS helper; server wiring via SV-4), DB-19 (FK/CHECK gaps, exclusions UNIQUE),
DB-20 (provenance-preserving trigger + soft-delete link cleanup; explicit detach deletes link),
DB-21 (escalation transition guard), DB-22 (stale-only recon supersede), DB-23 (reseal CAS, strict
openJSON), DB-4 MCP env per-value sealing, TR-1 (passthrough TTL+health), TR-2 (CONNECT-handshake
health, fail-closed configured upstream; manager fail-open opt-in removed), TR-3 (lease-loss cancel +
fenced commit/finish), TR-7 (spill truncation markers + FTS outbox), TR-8 (cross-instance flock),
TR-9 (JS export LIMIT/watermarks + negative caches), TR-10 (no invented GET in jsroute; extended to the canonical layer, see Current remediation status), TR-13
(shared per-task host-policy registry), TR-15 (line-index + tier-prioritized caps), TR-16 (oldest-first
paging cursor, param-evidenced 400s, spilled-body mining), TR-17, TR-18 (FTS pending-truth wait +
dead-letter), TR-19, TR-20, TR-21, TR-22, TR-23, TR-24, GD-4 (symlink-safe Grep+pathguard),
GD-5 (sandboxed ripgrep), GD-6 (generic URL-tool egress extraction), GD-8 (Read/Grep/LS/Glob mandatory),
GD-9 (fetch-proxy embedded targets, narrowed recon prefixes), GD-11 (validating dialer in netguard +
WebFetch), GD-12, GD-13 (shell paste/hex surface, Bash protected-path scan, egress dir protected),
GD-14 (fail-loud sandbox, real Windows pathWithin), GD-15 (read-side open-then-verify), GD-16
(redact-by-default, body/URL redaction, opaque blur), GD-17 (no direct retry), GD-20 (no link
guessing, OTP proximity), GD-21 (Reveal audit hook, lease-safe Save, TLS hygiene), GD-22 (fd-hash
OpenBody, SSE-required download), GD-23, GD-24, GD-25, GD-26 (Tools=nil + redactor wired server-side),
GD-27, FE-1/FE-2 (HttpOnly cookie sessions, memory-only client token, cookie-authenticated
browser SSE via exact-origin credentialed CORS, stream-only query/ticket credentials for
non-browser clients, /api/auth/me probe), FE-3 (structured pending_id preferred client-side;
backend already emits it), FE-6 (shared poller; sessions/dashboard/tasks migrated), FE-7 (SSE DB
catch-up, logs db-cursor), FE-8 (request-token guards), FE-10 (strict mock + contract test),
FE-11, FE-13, FE-14, IN-3 (egressgw auth required + fail-closed + TLS upstreams), IN-5 (bench compose
loopback), IN-7 (evidence_read scope, redact-by-default, ctx scopes), IN-8, IN-9 (auto-approve
exclusions), IN-11 (raw-capture scrubbing), IN-12 (capture caps), IN-16, IN-17, IN-18 (private-range
default-deny + Proxy=nil), IN-19 (https-for-credentials), IN-20/21 (positive completeness, empty-scope
removal), IN-22 (bench full-key matching), IN-25, IN-26, IN-27 (pass 1), IN-28 (bounded breaker map),
IN-29 (truncation surfacing + aggregate budget), IN-30 (per-lease approval stripes), IN-4 (docker
socket-proxy service in compose; digest pin + live smoke deferred), IN-23/24 (versions pinned,
signed-by NodeSource, read -s/printf-%q/loopback PG/backup-before-update; pip hash closure + tarball
checksums deferred), XC-8, XC-10 (Server.New returns error), XC-11 (webui fallback handler, no panic),
XC-15 (dup logo removed; GLB kept — referenced), CI workflow (.github/workflows/ci.yml: vet +
`go test ./...` against Postgres + Windows traffic tests + web node tests/biome check/static
export + secret-shape guard; `release.yml` reuses `ci.yml` as a gate).
**Pre-existing failures root-caused and fixed this pass:** goal seeding (paused-ctx bail + burned
claim + global seed lock held across LLM decompose → per-exploration lock; polls widened to 30s for
real-provider latency), insight suite panic (nil deref in test → guards; store() discarding
`written=false` now fails loudly) + board-rank fragility (skipIfOtherBoardPrograms on the three
board-wide tests), ingest/JS-promotion fixture rot vs the intentional AddAutoScope gate (seed
authorized scope in fixtures), canonical-ingest fake-driver exclusion branch, JS-restore global
orphan count, capture-downgrade fake recorder Traffic contract, admission revival (SV-12 ordering),
pollster truncated-listing fall-through (IN-20 regression), naabu flake (3s ctx + swallowed error),
and the intermittent full-suite `panic: assignment to entry in nil map` at `Planner.todoFor`
(zero-value Planner from struct-literal factories; `p.todos` never lazy-initialized unlike
`nextRound`/blindspot — fixed by lazy-init in `todoFor`, commit `e176580`, regression test
`TestPlannerTodoForZeroValue`; full server suite then green with zero panics, 146.5s).
**Verification (fresh, this pass):** `go build ./...`/`go vet ./...` clean; PG suites PASS — db
(schema v47→48 migration on existing DB), agent, guard, intercept, traffic, jsanalysis, ingest,
recon, server (**full suite green**, 194s; insight board tests skip on the shared dev DB by design);
misc batch PASS (llmpool…account clean-env); node 299/299 + `tsc --noEmit` clean; python
device-agent 34 + interactsh 4 OK. Red→green spot-checked fresh (TR-11, SV-1).
**Pass 3 (better-brief: reproduce-first + external verification):** SV-4 scheduler outbox shipped
(schema v49 `scheduler_events` + enqueue/fire/mark/replay wiring; crash between enqueue and fire no
longer loses events), SV-5 residual `Goal` readers routed via snapshot accessors (mcp_server's
db.Task row read documented intentional), AG-4 proof-role fingerprint resolver seam + server wiring
(`SetTrafficURLResolver` via traffic store), AG-10 `EdgesPage` cursor API + paged cold-graph load,
DB-11 wired at traffic_discovery/mobile_tools/tools_surface with aggregated drop reasons, TR-8 real
Windows flock (`LockFileEx`, `GOOS=windows` build/vet/test-compile ✓; runtime needs a Windows host),
TR-13 per-task host-policy provenance (per-host entry lists merged on read) + teardown cleanup wired
(StopTask + DeleteTask), GD-15 write-side TOCTOU closed (`O_NOFOLLOW` writes incl. MultiEdit;
parent-dir swaps + windows fallback race documented), XC-12 material sites fixed in db (44) + server
(8; scopes/tool-masking/conversation/screenshot/js-deep-re now log), FE-6 all fetch-driven polls
migrated (31 raw sites → 7 intentional local ticks, guard test), FE-3 backend emit (audit-JSONB
`intent_id`/`session_key` → pending/approval rows, no migration; client structured-first),
IN-4 socket-proxy digest-pinned (`0.2.0@sha256:083bd0ed…`) + live smoke through the proxy
(create/start/logs fast; `docker run` attach slow via 0.2.0 — launcher path unaffected, EXEC correctly
403), IN-23 pip `--require-hashes` full closure (65 artifacts verified both arches in containers) +
tarball sha256 pins (docker CLI from published `.tgz.sha256`; jadx/apktool locally computed — upstream
publishes none). Verification (fresh): build/vet/GOOS=windows build exit 0; PG suites PASS — db
(v49 migration), server (full suite), agent, guard, intercept, traffic batch, misc batch; node
303/303 + `tsc --noEmit` clean; python 34 + 4 OK. Red→green spot-checked (TR-11, SV-1, purge, expOnly,
todoFor).
**Pass 4 (better-brief: crash-window tests, tuple cursors, live A/B smokes):** SV-4 delete-on-fire +
24h fired-row GC (once-per-tick sweep; residual fire→delete millisecond window documented in code),
AG-10 tuple cursor `(src_id, rel, dst_id)` (`EdgesPageAfter`, no schema change — PK index supports it)
+ single-src fan-out regression test, DB-11 zero wrapper callers remain in server/+agent/ (guard test),
TR-8 Windows lock reviewed correct against MS docs + `traffic-windows` CI job added (runtime proof
pending first CI run), TR-13 doc line for first-registered-wins, GD-15 parent-swap closed on Linux via
`openat2(RESOLVE_BENEATH)` rooted opens (raw syscall, in-root symlinks still work; darwin/windows keep
final-component protection, documented), XC-12 db JSON decodes 31→0 (aggregated discarder) + server
material sites converted (18; counts now: server json 41 classified, Exec 1, Scan 9 — see lane report),
FE-6 program-feed store on shared poller (backoff/visibility/supersede semantics, 54/54 feed tests),
FE-3 client structured session matcher for all roles, IN-4 proxy upgraded 0.2.0→3.4
(`sha256:ce560482…`) after A/B smoke (attach/timeout fixed: 0.58s vs >90s; EXEC stays 403),
IN-23 npm globals tarball+sha256 pinned (registry integrity cross-verified, temp-prefix install OK).
Verification (fresh): build/vet/`GOOS=windows` build exit 0; PG suites PASS — db, server (full),
agent, guard, intercept, traffic batch, misc batch; node 303/303 + tsc clean; python 34 + 4 OK.
**Pass 5 (better-brief: crash-window claims, runtime proofs):** SV-4 claim leases (schema v50
`claimed_at` + atomic `ClaimSchedulerEvent`; pending hides fresh claims, stale claims reclaim after
60s) + delete-on-fire with mark fallback + in-memory recent-fired dedup (cross-restart duplicate
window documented in code), AG-10 tuple cursor consumed by agentcompaction (single-src fan-out
regression test), DB-11 zero wrapper callers remain (guard test), TR-8 LockFileEx reviewed correct
against MS docs + `traffic-windows` CI job (runtime proof pending first push-triggered run; no wine
here), TR-13 per-task policy provenance entry lists + teardown cleanup wired (StopTask/DeleteTask),
GD-15 darwin fd-walk rooted opens (parent-swap reproduced then refused; linux openat2 unchanged;
windows fallback documented), XC-12 db decodes 31→0 + server material sites converted (remaining
classified: validated tool-inputs fail-closed, cosmetic/DTO decodes), FE-6 program-feed store on
shared poller (backoff/visibility/supersede/drop-page semantics, 54/54 feed tests), FE-3 backend
emit shipped (audit-JSONB `intent_id`/`session_key` → pending/approval rows, no migration),
IN-4 proxy upgraded 0.2.0→3.4 (`sha256:ce560482…`, A/B smoke: attach 0.58s vs >90s timeout, EXEC
still 403) + full-stack lease smoke through proxy PASS (live Obscura e2e ×2, launcher-shape
create/inspect/rm), IN-23 full `docker build` PASS (761s; NodeSource fingerprint pin corrected
39→40 chars from the published key) + npm globals lockfile-driven install (142-entry integrity
closure, staged `npm ci` + copy into global root preserving
`/usr/lib/node_modules/playwright` require path), browser `/json/version` startup-flake retry
(bounded 15s, auth fails fast; e2e first-attempt EOF race closed), `TestBrowserSeedDockerfilePinsPlaywright`
updated to the manifest/lock pins. Verification (fresh): build/vet/windows-build exit 0; PG suites
PASS — db (v49→50 migration), server (full), agent, guard, intercept, traffic batch, misc batch;
node 303/303 + tsc clean; python 34 + 4 OK. Red→green spot-checked fresh (TR-11, SV-1, purge, expOnly, todoFor).
**Pass 6 (better-brief: CI-as-proof, consumer dedup):** SV-4 consumer-side dedup — retire flipped
Delete→Mark (fired rows retained as dedup evidence until 24h GC), `GetSchedulerEvent` fired-key
lookup; re-enqueue of a retained fired key skips firing across restarts; residual window is now
fire→mark crash-time only, documented. AG-10 tuple cursor consumed in agent, TR-8 windows job +
SDK rooted tests in CI, TR-13 provenance entries + teardown call sites (StopTask/DeleteTask),
GD-15 windows rooted walk + linux ENOSYS fd-walk fallback (EPERM still fail-closed; windows runtime
pending CI), XC-12 server validated-input decodes now logged via `decodeToolInputLogged`
(fail-closed behavior unchanged; counts server json 41→31, remainder classified cosmetic/DTO),
FE-6 store on shared poller, FE-3 audit-JSONB linkage, IN-4 full-stack lease smoke through proxy
3.4 (live e2e PASS), IN-23 npm lockfile closure + full docker build PASS (image
`obsidra:pass5-verify` kept 4.65GB — remove if unwanted). CI `pg` job added (postgres service,
db+server+agent+guard+intercept suites; shared advisory lock serializes them by design).
Integration fix: SDK harness nil-`CallModel` panic (the server-suite flake root cause — planner
goroutine outliving a closed test DB built a session with empty deps) now returns a terminal
configuration error; regression tests in SDK harness. Verification (fresh): build/vet/windows
build exit 0; PG suites PASS — db, server (full, 0 panics after fix), agent, guard, intercept,
traffic batch, misc batch; node 306/306 + tsc clean; python 34 + 4 OK. Push-triggered CI is the external proof and is now
GREEN on all five jobs (web, guard, go, traffic-windows incl. real TR-8 lock runtime + SDK rooted
opens, pg incl. db/server/agent/guard/intercept on a fresh Postgres service). Getting there surfaced
and fixed: windows reparse-resolution (following-open + loop errno mapping), fresh-DB reporter
binding migration predicate, OOB DNS UDP/TCP shared-port bind race (bounded retry), and a
secret-guard false positive on a setting-key variable name.
**Still deferred (explicit, pass-6 residuals):** SV-4 fire→mark millisecond window (exactly-once
needs StartTriggeredRun-level idempotency keys persisted before side effects), TR-8/GD-15 windows
runtime proof (CI jobs added; first push-triggered run pending/reported in commits), XC-12
classified cosmetic/DTO decodes in server (validated sites now logged), IN-23 periodic lockfile
regeneration (pinned versions age; regenerate manifest+lock together).

---

## 1. The one theme behind most findings: fail-open composition

Individually reasonable choices compose into systems that silently do the wrong thing:
missing data → pass. Confirmed instances across lanes:

- Scope check DB error → host allowed (`db/canonical_hunting.go:821`, DB-1; same pattern ×4 sites).
- Judge timeout/parse failure → allow (`intercept/intercept.go:432`, GD-7); DB rule-load error → no-match → allow.
- Completion gate: every DB error swallowed → counts 0, coverage nil → task "complete" (AG-3).
- Goal-proof: missing finding class/severity → pass (AG-2c); coverage uncomputable → silent (AG-3).
- Blind-OOB gate: lookup error → "gate was not applied" → accept; token-less claim vouched by *any* prior hit (AG-13).
- Discovery artifact self-attested; hostless claim matches any host's artifact (AG-6).
- Proxy upstream dead → dial direct from real IP (TR-2); MITM failure → permanent unrecorded passthrough (TR-1).
- Sandbox `apply()` with euid≠0 → silent no-op (GD-14); WebFetch proxy-shaped error → retry direct, unrecorded (GD-17).
- Session epoch malformed/≤0 → tokens *not* revoked, contradicting the fail-closed comment (SV-18).

**Fix pattern (applies everywhere):** missing/unparseable/error ⇒ deny-or-quarantine + loud log/metric,
never ⇒ allow. Add a CI grep for the idioms (`if aerr != nil { ok = true }`, `_ = SetSchedState`-style
state writes, bare `return true` gates).

Second theme: **keyword/substring classifiers used as ground truth** (capability minting AG-1,
goal severity AG-2, hypothesis exhaustion AG-7, chain primitives AG-8, skill recommendations AG-9,
tier selection AG-11, finding quarantine AG-14, auth-scheme inference TR-17). None handle negation;
several invert on phrases like "low severity findings do NOT close this goal". Third theme:
**prompt-text invariants with no code enforcement** (planner hard-floor AG-15, capture-off evidence
downgrade AG-15, finding-ID convention AG-15/§2).

## 2. P0 — fix now (personally verified unless noted)

### Crash / DoS / data loss

| ID | Sev | Location | Issue → fix |
|---|---|---|---|
| SV-1 | **Critical** | `server/logsink.go:130-193` | `add()` snapshots subscribers, unlocks, then sends; unsubscribe deletes then `close(ch)`. Send-after-close panic crashes the whole process; any `log.Printf` racing a `/api/logs/stream` disconnect triggers it. → Send under lock like `Broadcaster`, or never close subscriber channels. Add churn race test. **Verified by reading.** |
| SV-2 | High | `server/server_mgmt.go:82` (`decode`), `cmd/obsidra/main.go:165` | Bare `json.Decoder` with no `MaxBytesReader` anywhere on auth routes (login/init/change-password are unauthenticated); `http.Server` has only `ReadHeaderTimeout`. → Cap in `decode()` + `ReadTimeout/IdleTimeout`. |
| TR-11 | Med→panic | `scannerparse/lockfiles.go:62-64` | `strings.FieldsFunc(rest,…)[0]` unchecked; `foo==` panics (verified live by auditor + by reading). One malformed untrusted lockfile line kills the importer. → Guard `len>0`. Test `foo==`, `bar>=`, `baz@`. |
| SV-11/TR-19 | Med | `server/conversations.go:666,682`; `traffic/traffic.go` delete/export under `wmu` | Trigger queue unbounded (+`MaxInt` parallel spawns); traffic delete/export hold the writer lock for full GC/VACUUM/all-blob reads → stalls → recorder queue drops. → Cap queues; snapshot under lock, IO outside. |

### Guard / scope bypasses (the RoE promise)

| ID | Sev | Location | Issue → fix |
|---|---|---|---|
| GD-1 | High | `guard/guard.go:429-448` vs `third_party/obsidra-sdk/tool/deferred.go:413-447` | Guard unwraps only `{tool_name, params:object}`; SDK also accepts `params` as JSON string, `params_json`, and flat sibling keys — all verified. `params_json:"{\"command\":\"curl https://excluded/…\"}"` bypasses scope, exclusions, pathguard, self-probe; intercept sees `{}`. → One shared extractor for guard and SDK. **Verified both sides by reading.** |
| GD-2 | High | `guard/guard.go:669-686` | Payload-flag stripping regex has no word boundary: `…/path-d https://evil.com` swallows the evil URL as `-d`'s value (verified). → Shell-tokenize; strip only exact flag tokens in flag position. |
| GD-3 | High | `guard/guard.go:173,224` | Naive host regex: `https://in-scope@evil.com/` reads as in-scope; `http://[fd00::1]/` matches nothing. → Parse with `net/url` `Hostname()`. |
| GD-6 | High | `guard/guard.go:122-145` | Only Bash/shell/WebFetch/browser URLs are scope-checked; `http_request`, custom/MCP tools, bare hosts, `curl $H` unchecked. Explicit program exclusions — the "always hard-block" guarantee — reachable via other tools. → Enforce at recorder layer on parsed destination for every HTTP path. |
| GD-4 | High | `third_party/obsidra-sdk/tool/search.go:233-280` | Go-fallback Grep: no per-file pathguard, symlinks followed, runs in-process as server uid. Plant `link → vault`, Grep content mode returns secrets bypassing pathguard + sandbox. → Skip symlinks / per-file `Blocked` check. |
| GD-5 | Med | `third_party/obsidra-sdk/tool/ripgrep.go:148` | ripgrep child inherits full server env (DSN/keys), no sandbox credential, no timeout; runtime `npm install -g` as root possible. Every other spawn path is sandboxed. → `withEnv`+`apply`+`CommandContext`; bake rg into image. |
| GD-7 | High | `intercept/intercept.go:432,585,646` | Judge fail-action defaults `allow`; DB error → no-match → allow; bad-regex rules silently skipped. → Default deny/ask; validate regexes at save; block on load error (last-good cache). |
| DB-1 | High | `db/canonical_hunting.go:821` (+3 sites) | Scope-check error ⇒ allowed. → Fail closed + surface. **Verified site by reading.** |
| TR-1 | High | `traffic/traffic.go:337,1178-1201` | One malformed response ⇒ host passthrough-tunneled **forever** (process lifetime): no recording, no headers, no RPS, no WAF cooldown. → TTL + re-probe; count in `RecordingHealth`; drop bare `"malformed"` trigger. |
| TR-2 | High | `traffic/traffic.go:706-757`, `server/manager.go:497` | Upstream health = bare TCP dial; unreachable ⇒ direct dial from real IP, still recorded normally. Any listener counts "healthy". → Fail closed when upstream configured; real CONNECT handshake; singleflight probe. |

### Credential exposure

| ID | Sev | Location | Issue → fix |
|---|---|---|---|
| XC-1 | High | `SETUP.md:39` (git-tracked) | Plaintext admin password in a tracked file. → Rotate now; remove line; purge history if ever pushed; gitleaks pre-commit. (Present locally; not quoted in this report.) |
| XC-2 | Med | `.env` (0644 on this host) | World-readable deployment secrets; `.secrets/` is correctly 0700/0600. → `chmod 600`; scripts must create it 0600. **Verified with `ls -l`.** |
| IN-1 | **Critical** | `tools/device-agent/device_agent.py:1918,1923,1862` | Defaults `--host 0.0.0.0`, empty token ⇒ `_allowed()` true for all POSTs (`/ensure` installs arbitrary host APK, `/cloud/register` overwrites VSPhone token, `/cloud/rtc-token` mints tokens); `/health` always open; `==` compare. **Verified by grep+reading.** → Refuse start without ≥32B token; loopback default; `hmac.compare_digest`. |
| IN-2 | High | `device_agent.py:1222-1246` | Re-registering a cloud device to a new SSH host silently retains the stored password → sent to the new host. Same trap `notify` correctly guards. → Drop stored key on host/port change. |
| IN-3 | High | `cmd/egressgw/main.go:242-249` | Gateway performs **zero client auth** (password in `Proxy-Authorization` never verified); deployed as a compose service reachable by agents ⇒ unattributed paid-proxy egress bypassing the capture proxy. → Verify token constant-time; loopback default; fail closed when all upstreams cool (today: use one anyway, line 126). |
| IN-4 | High | `docker-compose.yml:116` | Root container + rw `docker.sock` ≈ host root on any server/agent RCE; no socket-proxy, `read_only`, `cap_drop: ALL`, or limits. → Socket-proxy allowlist (Obscura create/inspect/kill only); hardening bundle. |
| FE-1/FE-2 | High | `web/src/lib/auth.ts:20`, `web/src/lib/api.ts:240` | 7-day JWT in localStorage + JS-readable cookie (no HttpOnly/Secure), and appended `?token=` on every SSE/download URL. Any XSS = full takeover (vault reveal, LLM keys, approvals). → HttpOnly+Secure cookie from Go; memory-only token; short-lived single-use SSE tickets. |
| DB-4 | High | `db/secrets.go:28-45` | Master-key sealing allowlist misses: `mobile_device_agent_token`, VSPhone token/access/secret keys (plaintext even *with* master key), `mcp_servers.env` JSONB keys never sealed, `task_credentials` excluded from count/reseal, `mail_profile_secret.*` missing from reseal queries, `InsertSettingIfAbsent` unsealed. Diagnostics reports OK based on key presence, not coverage. → Pattern-seal secret-shaped keys; seal MCP env; include all in count/reseal. |
| TR-6 | Med | `traffic/traffic.go:262,1845` | Full-capture plaintext incl. Authorization/Cookie at `0644` under `0755` dirs (JS export hardens to 0600/0700 — recorder missed). → 0600/0700 minimum. |
| IN-11 | High | `llmrec/llmrec.go:406,363` | Message redactor scrubs only normalized `request_body`; `raw_request/raw_response` wire captures + error strings stored verbatim (and exported in task archives). → Scrub raw captures too. |
| IN-6 | High | `mcphttp/client.go:532` | Exported `Client.Call()` sends `tools/call` with **no sensitive-call filter** — the bypass the wrapper/stdio paths were built to close. Any in-proc caller can invoke `browser_evaluate` unfiltered. → Enforce filter in `Call`. |
| IN-7 | High | `mcpserver/tools.go:101` | `screenshot_evidence` is read-scope, `Redact` defaults false, scopes never reach the backend via ctx ⇒ any read token renders any finding/traffic PNG with clear Authorization/Cookie. → Dedicated scope; redact-by-default; pass scopes into backend. |

### Hunter correctness (missed bugs, false completion, wasted spend)

| ID | Sev | Location | Issue → fix |
|---|---|---|---|
| AG-4 | High | `agent/finding_fingerprint.go:42-257` | Dedup key ignores **method**, takes the *first* URL in evidence (usually the baseline/control), no numeric-segment normalization, host-key vs id-key mismatch across records, quarantined canonicals block re-filing, and the `force_new` escape isn't in the advertised schema. Distinct bugs silently suppressed as duplicates; true bugs lost. → Method+proof-URL+templated path; unify asset key; non-deliverable doesn't block; advertise `force_new`. |
| AG-2/AG-3 | High | `agent/goalproof.go:91-112`, `agent/tools.go:1846-1871,2032` | Low/info can prove a goal whose text says the opposite ("low severity findings do NOT close…" inverts the substring check); severity-bar inference picks the weaker of critical/high; missing class/severity passes; **every DB error in the completion gate resolves to "complete"**; `goal_met` has no evidence checks at all. → Structured fields only; fail closed on missing/error; same checks in `goal_met` or unbind it. |
| AG-1 | High | `agent/capability.go:262-374` | Negative markers ignored for findings; any finding mentioning bearer/jwt mints a *verified* `admin_session`; with triage agent on, even pending findings auto-record + reopen escalations. Ledger poison feeds bogus chains. → Apply negatives to findings; auto-record only from deliverable/confirmed. |
| AG-7 | High | `agent/tools_canonical.go:61`, `agent/hypothesis.go:186` | Worker `propose_hypothesis` accepts free-form `state=refuted` directly — bypasses exhaustion gate/discovery artifact entirely, marks coordinates tested. One call suppresses a direction task-wide. Reopen happens as a side effect of *validation* (failed intent still mutates ledger). → Terminal states only via planner `upsert` with gate; reopen at commit time. |
| AG-13 | Med | `agent/tools_oob.go:167-199` | Blind-OOB gate fails open on lookup error; token-less claims vouched by *any* historical task hit. → Fail closed/quarantine; require cited token or hit-after-intent-start. |
| AG-14 | Med | `agent/srcstandards.go:94`, `agent/tools.go:2108` | Blocked-class keywords matched against Summary+**Evidence** ⇒ real findings quarantined because PoC quotes "no rate limit / missing CSP… then ATO". → Match class+name only; evidence only for warnings. |
| TR-4/TR-5/TR-10 | High | `server/traffic_discovery.go:96`, `server/js_tools.go:238`, `jsroute/jsroute.go:89` | Promotion bypasses the `ingest` gate (direct `UpsertEndpoint`): blocked hosts become planner targets; scope check broader than the canonical one (subdomain-as-wildcard). JS export: no-scope-rows *or scope-query error* ⇒ **unscoped export of the shared recorder** (cross-task leakage). jsroute invents `GET` methods and promotes them. → One gate (`ingest.Insert`), one scope semantics, fail closed. |
| TR-16 | Med | `traffic/traffic.go:1280`, `server/traffic_discovery.go:53` | 400-responses excluded wholesale; spilled-body params lost; discovery cursor advances past truncated/skipped windows permanently. → Cursor = oldest unprocessed ts; include param-evidenced 400s. |
| IN-10 | High | `llmrec/llmrec.go:242-249` | Usage folded with `Add` on start+delta; SDK uses `MergeEcho` because Anthropic *echoes* input/cache on delta ⇒ Anthropic input/cache roughly **double-counted**, cost/budget decisions poisoned live today. → MergeEcho semantics. (Auditor-reported; verify against SDK before fixing.) |
| DB-3 | High | `db/exploration.go:470,431` | `SetIntentState` unconditional UPDATE (no owner/state CAS) — stale worker clobbers reclaimed intent; `ResetRunningIntents` resets *all* running on startup (second process steals live intents). → Route through owner+CAS; heartbeat-aware reset. |
| SV-3/SV-18 | High | `server/auth.go:359-367,170` | Password change: hash write then epoch bump as separate writes; epoch failure logs-and-returns-200 ⇒ stolen JWTs survive rotation. Malformed epoch ⇒ not revoked. → Single TX; fail 503; fail-closed parse. |
| SV-4 | High | `server/scheduler.go:265,288` | Fire-then-persist watermarks with ignored errors: crash between ⇒ duplicate runs (LLM cost, device contention); start-failure ⇒ lost events. Header claims "no double-fire" — code contradicts. → Persist-then-fire w/ dedup key or outbox; advance only on success. |

## 3. Per-lane findings (condensed; severity/confidence as audited)

### Server (`SV`, [server/](server/))
SV-5 Med: `t.Goal`/`t.TimeoutSeconds` mutated outside the codebase's own snapshot-locking invariant — data races. SV-6 Med: settlement breaks drain loop unconditionally after 90s+3s; final planner round can run against still-live workers. SV-7 Med: aborted delete during settlement leaves `settling=true` forever (task wedged; only restart recovers). SV-8 Med: target-state monitor `LoadOrStore` before deleting-check — one aborted delete permanently disables it. SV-9 Med: SSE broadcaster drops silently; DB-failed activities in neither stream nor DB; replay loop ignores client disconnect. SV-10 Med: hunt-memory "failure" recorded even when intent CAS was lost to another owner (poisons priors). SV-12 Med: `concMu` held across LLM goal decomposition on resume path — pause/delete for *all* tasks freeze. SV-13 Med: timeout-extend vs settlement TOCTOU. SV-14 Med: `?token=` accepted on every route + wildcard CORS. SV-15/16 Low: `SteerWork`/LLM-counter/atomicity races (lost steers, miscounts). SV-17 Low: silent error swallowing (scheduler stalls invisibly, worker spins on DB outage, restore ignores pause state). SV-18 Low: god-files (`server.go` 4,770 lines, 386-line `Handler()`), stale comments, `log.Fatalf` in `Server.New`.

### Agent (`AG`, [agent/](agent/))
AG-5 High(Likely): unsynchronized globals (`TriageAgentEnabled`, `FindingTrafficBindingEnabled`, authorizers, planner/worker setters) — the `hooks.go` fix was never rolled out; mid-task flips = mixed finding states. AG-6 Med: discovery artifact fully self-attested (`entries_tested` is a model-supplied integer; hostless claim matches any host; facts capped at 500). AG-8 Med: chain synthesis negative-blind ("no XSS found" → XSS primitive; one shared token + literal `"target"` default ⇒ 95-score bogus chains; ID collisions drop real ones; byte-clip splits UTF-8). AG-9 Med: skill recommendations substring-noisy (`/returns-policy`→open-redirect, `author.example.com`→oauth) and suppression contradicts its comment (untouched hosts lose recs). AG-10 Med: cold-graph digests built from summaries only (evidence/IDs dropped), mega-blocks into a 4k-token summarizer, stale digests superseded *before* replacement folds. AG-11 Med: tier inference keyword roulette (scout cues checked before chain cues; `"escalate "` needs trailing space; 2000-edge scan misses parents on large tasks; chain_lead duration bump skipped when unset). AG-12 Med: subprobes labeled read-only but inherit write tools (`record_capability`, `insert_assets`, `obsidra_test_account` reveal!) minus 6 names. AG-15 Med: prompt-only invariants (planner hard-floor unenforced — no-op rounds end silently; capture-off HTTP findings file as confirmed). AG-16 Med: byte-based truncation splits UTF-8/mid-JSON; error results bypass budget; worker overview untrimmed (~165KB × workers). AG-17 Low: dead gate wrappers kept alive only by tests that assert prompt strings — illusory coverage.

### Data (`DB`, [db/](db/))
DB-2 High: audit chain serialized by process-local mutex — two replicas fork it forever; unkeyed hash forgeable by DB writer. DB-5 High: `findings` has no status/severity CHECKs, `duplicate_of` bare BIGINT (self/cross-task/cycle allowed), transitions SELECT-then-UPDATE with swallowed event errors, `findings_events` erasable by cascade. DB-6 Med-High: version-skip without schema checksum (edit schema.sql without bump ⇒ silent divergence); bump re-runs everything under exclusive locks, no `lock_timeout`, unique-index creation on dirty data bricks startup retry-loop. DB-7/8 Med: `CREATE DATABASE` string-concat injection via crafted DSN dbname; CWD `config.json` beats exe-dir config; `sslmode=disable` default for remote; `Redact()` returns raw DSN (with password) on parse error. DB-9 Med: master-key decoder accepts any ≥32B file as truncated key (passphrase-as-key, silent). DB-10 Med-High: auth-matrix caps non-atomic (error ⇒ mint forever), oldest-12-principals-forever, per-cell INSERT races the unique index, first-owner freeze mislabels relations. DB-11 Med: canonical ingest silent drops indistinguishable from success. DB-12/13 Med: over-collapse ≥24-char slugs & date segments merge distinct routes (shared `tested_classes` ⇒ falsely tested) while case-sensitivity + short-ID misses under-collapse. DB-14 Med: 11-way ILIKE seq-scans, no pg_trgm anywhere, DSL values unescaped (`%`/`_` wildcards). DB-15 Med: wildcard portfolio unbounded + O(hosts×findings) substring attribution; scope check re-scans program scope per host. DB-16 Med: `CancelIntent` loads whole graph, O(N·E) in-tx. DB-17 Med: browser-lease endpoint guard checks key *names* only — bearer in values (`ws://x/?token=…`) passes; `SetStatus` has no owner predicate. DB-18/22 Med: scheduler event queries unbounded, watermark advance has no CAS (replica double-fire); crashed recon run blocks that source forever (23505 on every retry). DB-19/20/21 Med: FK/CHECK gaps (`goal_proofs`, exclusions no UNIQUE, `duplicate_of` in cold reviews), `assets.task_ids[]` vs links dual-truth with trigger wiping manual provenance, escalation upsert blind-overwrites triager state (self-parent possible). DB-23 Low: reseal CAS/count nits.

### Traffic/JS/recon (`TR`)
TR-3 High: recon lease fencing missing — expired owner keeps committing/finishing over the new owner (cursor corruption, lost pages). TR-7 Med: queue-full drops + spill-failures stored as clean 8KiB previews (no degraded marker) + FTS pending failures never indexed — "complete" captures lie. TR-8 Med: secondary Traffic instances share SQLite/blobs with separate locks — owner GC can delete a just-spilled blob. TR-9 Med: JS export unbounded SQL + re-streaming rejected candidates every 2 min/task; lazy-fetch refetch loops (404 maps) burn cycles. TR-12 Med: camelCase params (`authToken`) evade secret redaction. TR-13 Med: host policies registered only on the main proxy (jump/pool proxies get none), host-keyed only, never deleted (multi-task header bleed). TR-14 Med: RPS bucket keyed case/dot-sensitively (cap multiplied per variant); `penalizeHost` dead by default. TR-15 Med: JS caps in first-appearance order (junk crowds out first-party on 16MiB bundles), O(n) line lookup per finding. TR-17 Low: auth-cookie substring false positives (`author` ⇒ auth). TR-18 Med: FTS `wait()` reports caught-up while pending rows exist. TR-20/21 Low: archive import uncapped/under lock; legacy `Get` path traversal without `IsLocal`. TR-22 Low: scanner parsers trust partial files (nuclei silent line-skips, curl-command evidence may embed Authorization, nmap stateless port ⇒ asset). TR-23 Low: OpenAPI spec host override from untrusted body; `$ref` unresolved. TR-24 Low: `HostDeleteStage` unsynchronized done-flag — double Commit/Rollback panics.

### Guardrails (`GD`, [guard/](guard/))
GD-8 Med: Read/Grep/custom tools not in mandatory intercept floor — operator deny rules on them silently inert. GD-9 Med: generic fetch proxies (allorigins/codetabs/corsproxy) exempt but their embedded targets never extracted; recon prefixes exempt any `dns.*` domain. GD-10 Med: helper-reader unwrapping single-layer only — double-proxy/percent-encoding hides target. GD-11 Med: netguard check-time DNS ≠ dial-time (rebinding); lookup failure ⇒ allow; no validating dialer anywhere. GD-12 Low: trailing-dot loopback evasions (`127.0.0.1.`, `localhost.`). GD-13 Med: pathguard covers 4 file tools only, JSON-parse failure ⇒ allow, `shell_send` paste/hex invisible, egress-creds file unprotected, judge prompt *allows* pure reads of keys by design. GD-14 Med: sandbox no-ops silently (euid≠0, Windows `pathWithin` always true); no netns — children reach host loopback. GD-15 Med: check-then-open symlink TOCTOU (agent controls both sides). GD-16 Med: screenshot redaction opt-in, headers-only (URL token + body passwords leak), blur is plaintext-under-CSS. GD-17 Med: WebFetch retries direct on proxy errors — unrecorded, unsanitized egress contradicting EGRESS-HYGIENE. GD-18 Med: EGRESS-HYGIENE documents a Python gateway + fail-closed env that **nothing in the repo reads**; Go gateway diverges (30s vs 15s, no hot reload). GD-19 Med: `https://` upstreams in egressgw go plaintext CONNECT (creds cleartext). GD-20 Med: verification extractor *guesses* links despite its contract (query-length heuristic; footer years as OTPs). GD-21 Low: plain `Reveal` unaudited; empty-owner `Save` clobbers leases; IMAP clone inherits `InsecureSkipVerify`; mail.tm allows `http://`. GD-22 Low: `OpenBody` verify-then-reopen race; S3 `Delete` unconditional despite "immutable" doc; download `requireEncryption=false`. GD-23 Low: duplicate-UA bypass of sanitization. GD-24 Low: `resolvedPathForm` misses `~/`, `$HOME/…`. GD-25/26/27 Low: honeydetect empty-override disables detection; sidequestion declares tools it can't execute and snapshots unredacted; SDK catastrophic denylist evadable by spelling + spill files 0644.

### Frontend (`FE`, [web/](web/))
FE-3 High: approval Allow/Deny targets parsed **by regex from summary text** — drift or `(#99)` in tool text ⇒ decision applied to the wrong approval. FE-4 Med: 401 handling hard-redirects, no single-flight, expired-token login loop, real login errors masked as "Incorrect password"; device-tab raw fetches swallow 401s. FE-5 Med: target-influenced asset URLs rendered as anchors with no scheme allowlist (`javascript:`/`data:`). FE-6 Med: ~52 ad-hoc `setInterval` pollers — overlaps, stale overwrites, hidden tabs poll forever, no backoff (self-DoS during outages). FE-7/8 Med: SSE drop ⇒ silent transcript gaps (no DB catch-up); cursor races in sessions/intents lists. FE-9 Med: evidence viewer hardcodes one incident's timeline/user/stream ids with fabricated fallbacks — invented steps presented as parsed evidence. FE-10 Med: mock fallback returns `{ok:true}`/`[]` for anything unimplemented (demo teaches wrong behavior, masks drift). FE-11 Med: dev proxy checks cookie *presence* only; embedded build's only gate is client-side. FE-12 Med: SPA fallback can inherit `immutable` cache headers (blank app after deploy); no security headers on embedded handler; `SKIP_FRONTEND` reuses stale `dist` unchecked. FE-15 Low: base64url padding bug, biome errors in subset, no CI lint gate.

### Infra (`IN`)
IN-5 Med: bench compose `network_mode: host` exposes PG 5432 + console on all interfaces. IN-8 High: browser subresource gate allows any host incl. private — engine containers sit on the DB network (browser-as-SSRF if proxy handling lapses). IN-9 High*: `browser_auto_approve` mints signed tokens for `browser_evaluate`/upload with no human (default off; one flag + prompt injection = session takeover). IN-12 Med: llmrec tee capture unbounded (100MB provider body ⇒ OOM + giant TEXT row); sync inserts block hot path. IN-13 High: failover keys off regex `status (\d{3})` in SDK error prose — wording drift ⇒ 400s fail over and burn backup keys, hard-trips never fire. IN-14/15 Med: pool retries known-dead head when all cooling (self-perpetuating outage); breaker `Pass` wipes the backoff ladder (flapping profile cools 1m forever). IN-16 Med: `PreferenceFast` demotes the active profile; alt-vendor family anchored to possibly-rotated head. IN-17 Med: pricing alias nondeterminism, reprice uses configured model not `ActualModel`, cache-write double-charge. IN-18/19 Med: notify SSRF guard allows RFC1918/CGNAT/0/8 + `ProxyFromEnvironment` bypasses dial check; plain-`http` webhook URLs forward URL-embedded credentials in cleartext. IN-20/21 High/Med: program scope sync trusts completeness by default (silent truncation ⇒ real assets deleted after 2 misses — and legitimately-emptied scopes never clear). IN-22 Med: bench evaluator matches on route only (wrong param counts), duplicates inflate precision, empty manifest ⇒ recall 1.0. IN-23 High: supply-chain drift — 18 tools `@latest`, masscan HEAD clone, `curl|bash` NodeSource, unhashed pip/tarballs in an image holding docker.sock. IN-24 High: install/update scripts — `curl get.docker.com|sh`, sed-interpolated passwords corrupt on `|`/`&`, PG published on all interfaces, config overwritten unbacked, updates auto-migrate with no `pg_dump`/rollback. IN-25 Med: interactsh sidecar pgrep pattern never matches its own spawn (duplicate bridge every 5s), hardcoded host paths/container, string-built SQL, same-second dedupe drops hits. IN-26 Med: `addprofile -key` in argv; `sqlitestress` deletes whatever `-db` points at; device-agent APK path containment missing. IN-27 Med: browser checkpoints after every navigation, never pruned — disk exhaustion takes the shared data volume. IN-28/30 Low: MCP breaker map unbounded; approval flow global lock across DB calls.

### Cross-cutting (`XC`)
XC-3 Med: `obscura-mcp` backend (214 lines, fully tested) can never be launched — no planner/registration. XC-4 Med: `egress/` checkpoint detector has **zero importers**; three diverged copies of bot-checkpoint logic. XC-5/6/7 Low: docs stale (schema "v45" vs code v46; SETUP table 71 tables/391 skills/8 agents vs actual 102/410/6; README/ARCH "409 skills" vs 410 on disk vs 402 ratchet). XC-10/11 Low: only `log.Fatal` in library code (`Server.New`), `panic` in webui handler construction. XC-12 Low: 613 `_ =` blank assigns; material subset silently swallows scope/coverage/tool-masking failures. XC-13 Low: `.gitignore` ignores `/docs/` (new docs silently vanish from git) and `/bench/` (bench absent from fresh clones/CI). XC-14 Low: `scripts/mutation_check.go` unwired; **no CI test/vet job exists** (release workflow only). XC-15 Low: 15.8MB tracked GLB + duplicate logos (bloat only). Checked-clean: no tracked binaries/`.env`/`.secrets`/`jwt.key`; EGRESS-HYGIENE UA-pool/naming claims verified true; env-gated live tests correctly skip.

## 4. Roadmap to a better hunter (ordered by leverage)

**P0 — stop the bleeding (days):** SV-1 logsink panic; XC-1/XC-2 credential rotation + `chmod 600`; GD-1 shared deferred unwrap; IN-1 device-agent fail-closed; SV-2 body caps; SV-3 atomic password change; TR-11 one-line panic guard. Add `-race` CI job + gitleaks pre-commit.

**P1 — make the funnel trustworthy (the hunter-quality core):**
1. *Fail-closed gates sweep* (AG-2/3/6/13, DB-1, GD-7): structured severity/class, block on missing/error, quarantine on OOB-lookup failure. This fixes premature task completion — the highest-value correctness bug class.
2. *Fingerprint + dedup rework* (AG-4) and *capability gating* (AG-1): stop suppressing distinct bounty and stop minting fake caps that burn chain-lead budget on bogus chains (AG-8 negatives + overlap rules).
3. *One promotion gate* (TR-4/5/10, TR-13): everything through `ingest.Insert` with `TaskAllowsHostAuthorized`; fail-closed JS export; per-task policy on jump proxies.
4. *Recorder integrity* (TR-1/2/6/7/18): passthrough TTL + health surfacing, fail-closed upstream, 0600/0700, truncation markers, FTS pending honesty. Evidence you can trust is the product.
5. *Recorder/LLM numbers* (IN-10/13/17): MergeEcho usage, typed-status failover, deterministic pricing on `ActualModel`. Budget decisions downstream of these improve automatically.
6. *Secret sealing completion* (DB-4) + *frontend token handling* (FE-1/2/3): HttpOnly cookie + SSE tickets + structured `pending_id` (kills wrong-approval risk).

**P2 — scale & polish:** frontend poller engine (FE-6/7/8, modeled on the program-feed singleton); pg_trgm/FTS indexes + DSL escaping (DB-14); bounded/watermarked JS+recon pipelines (TR-9/15, DB-18/22); settlement/lifecycle hardening (SV-5/6/7/12); supply-chain pinning + script hardening (IN-23/24); docker socket-proxy + egressgw auth (IN-3/4); wire-or-delete dead code (XC-3/4/14) + CI (vet + PG-free subsets + race); doc single-sourcing (schema version, skill/table counts); god-file splits (SV-18) as touched.

**Verified-sound areas (don't churn):** notify masking/destination trap; poller 2-miss/baseline logic; browser supervisor sidecar custody; MCP inbound hashed-token scopes; archivestore upload verification (ETag-pinned read-back, SSE-mandatory); vault flock/0600/strict-load; verify.go anchoring; netguard legacy-IP parsing; sandbox empty-groups credential; requestpolicy UA sanitization; egressgw "never dial direct" property; bench funnel concept (fix its matching per IN-22).

---
*Auditor reports (SV/AG/DB/TR/GD/FE/IN/XC findings above) were produced read-only against commit `cf0ec05`.
Headline items SV-1, GD-1, TR-11, IN-1, DB-1, XC-1, XC-2 were additionally re-verified by direct
code/permission inspection during synthesis. Items marked Likely/Medium-confidence in lane reports
(e.g. IN-10's SDK MergeEcho claim) should be confirmed against the SDK before fixing.*
