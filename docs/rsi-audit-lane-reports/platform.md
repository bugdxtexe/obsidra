# Obsidra platform / server-core read-only audit

> **Post-audit update (2026-12-25).** This report records the tree as audited on
> 2026-12-18. The schema-checksum finding **PLAT-11 has since been fixed**:
> `db/migrate.go` now fails closed on a checksum mismatch at the current
> `schemaVersion` (and refuses a database newer than the binary), covered by
> `db/migrate_checksum_r12_test.go`. PLAT-11 below describes the audited snapshot
> and is historical; current `schemaVersion` is 77. Other findings may also have
> changed since the audit — re-verify against current code before acting.

- Audit date: 2026-12-18 (Asia/Rangoon session time).
- Target: `/Users/bugdotexe/Desktop/obsidra-main` (no `.git` directory / no commits present; provenance pinned by content hash).
- Mode: read-only. No workspace file was written by this agent. Throwaway Go overlay test and logs were written under `/tmp`; all test-owned files used `t.TempDir()`.
- Snapshot: 2,635 files hashed before review to `/tmp/obsidra-platform-baseline.sha256`.
- No live target, production database, or real LLM call was intentionally used. Targeted tests ran against `obsidra_audit_platform` only. One incidental pricing-feed HTTP attempt fired by `NewManager` was observed and failed/canceled (see Commands).

## Scope / files reviewed

Primary lane files (directly inspected unless noted):

- DB/migrations/locking: `db/migrate.go`, `db/schema.sql`, `db/db.go`, `db/tasks.go`, `db/task_archives.go`, `db/task_archives_restore.go`, `db/findings.go` (update/transition locking), `db/finding_traffic.go`, `db/scheduler_events.go`, `db/scratch_test.go`, `db/testmain_test.go`, `db/migrate_test.go`, `db/db_test.go`.
- Server core/auth: `server/auth.go`, `server/setup_token.go`, `server/server.go` (routes, `/api/`/root mux packaging, SSE and auth middleware), `server/server_mgmt.go`, `server/workspace.go`, `server/manager.go`, `server/task_archives.go`, `server/task_archive_package.go`, `server/scheduler.go`, `server/scheduler_outbox.go`, `server/rsi_scheduler.go`, `server/oob.go`, `server/mcp_server.go`, `server/maintenance.go`, `server/slow_request_middleware.go`, `server/gzip_middleware.go`, `server/webui_cache.go`, `server/testmain_test.go`, `server/testmain_failclosed_test.go`, and `cmd/obsidra/main.go` startup/shutdown HTTP configuration.
- Traffic lock interface used by deletion/archive: `traffic/traffic.go` lock-order sections, `traffic/archive.go`, `traffic/evidence.go`.
- Frontend session/SSE consumers needed to validate server claims: `web/src/lib/auth.ts`, `web/src/lib/api.ts`, `web/src/app/(auth)/login/page.tsx`, `web/src/app/(auth)/setup/page.tsx`, `web/src/app/(main)/layout.tsx`, `web/src/app/(main)/_components/sidebar/nav-user.tsx`, `web/src/app/(main)/_components/sidebar/account-switcher.tsx`, `web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx`, `web/src/app/(main)/system/logs/page.tsx`, `web/src/hooks/use-side-questions.ts`, `web/src/proxy.ts`.
- Build/CI/test: `test.sh`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `build.sh`, `Dockerfile`, `.dockerignore`, `docker-compose.yml` (published ports/setup context), `go.mod`, auth/workspace/archive tests (`server/auth_test.go`, `server/testmain_failclosed_test.go`, `server/workspace*_test.go`, `server/task_archive*_test.go`, `server/manager_delete_files_test.go`, `traffic/archive_test.go`).
- Docs claims: `AUDIT.md`, `CHANGELOG.md`, `SETUP.md`, `README.md` (README was concurrently changed by another agent after the baseline; SETUP/CI/AUDIT were unchanged in the lane snapshot), `docs/ARCHITECTURE.md` references where relevant.

Not exhaustively audited: full browser UI behavior, Python/device-agent lanes, dependency CVEs, live S3/archive integration, scheduler/RSI eval semantics beyond loop/outbox paths, and all ~1,000 test files in `server/`/`db/`.

## Claims verification

| Claim | Source | Status | Evidence |
|---|---|---|---|
| PostgreSQL-free package subset passes with no DSN | `AUDIT.md:11-12`, `CHANGELOG.md`, `.github/workflows/ci.yml:25-34` | **verified (scope-limited)** | Exact CI no-DSN command (18 packages) exited 0; DB-backed tests in those packages deliberately skip. Pure tests ran; skips are not counted as DB coverage. |
| `test.sh` fails rather than skips when no DSN is configured | `test.sh:17-29` | **verified** | `env -u OBSIDRA_PG_DSN ./test.sh` printed DSN guidance and exited `2`. |
| Configured-but-unreachable Postgres must fail the suite, never green-skip | `server/testmain_failclosed_test.go:12-39`, `server/testmain_test.go:25-35`, `db/testmain_test.go:27-41` | **partial / broken outside server+db** | `TestTestMainFailsWhenConfiguredDatabaseIsUnreachable` passed for server. `agent` TestMain returns `m.Run()` on Ping/lock failure; targeted KB DB test with unreachable DSN logged `SKIP` and exited 0 (`PASS`). Same pattern in `ingest` and `jsanalysis`; db/server ignore advisory-lock acquisition errors. |
| CI runs vet + PG-free suites + node tests + secret guard | `.github/workflows/ci.yml:23-155` | **verified as stated, but incomplete coverage** | Workflow steps exist; `go vet ./...` type-checks tests; only 20/50 Go packages are covered by any Go test job. 30 packages never executed, and DB tests in ingest/jsanalysis/llmrec skip in the no-DSN job with no DSN job for them. See PLAT-09. |
| Schema versioning prevents steady-state DDL/locks and records one current version | `db/migrate.go:13-30`, `db/migrate.go:100-167`, tests in `db/migrate_test.go` | **verified for versioned path** | Targeted `TestOpenDoesNotBlockBehindALiveTransaction`, `TestOpenRecordsTheSchemaVersion`, `TestSecondOpenDoesNotReapplyTheSchema`, `TestOpenSeed`, `TestApplySchemaRetriesOnlyDeadlocks` all passed. |
| Schema checksum makes a silent schema edit without version bump detectable/blocking | `db/migrate.go:72-79`, `db/migrate.go:123-134` | **fixed after audit — fail-closed now (was warning-only)** | At audit time, `stored == schemaVersion` with a mismatched checksum only called `log.Printf` and returned nil. Since the audit, `db/migrate.go` returns an error and refuses startup on the mismatch; `db/migrate_checksum_r12_test.go` covers it. See the post-audit banner. |
| HttpOnly cookie sessions, memory-only client token, single-use SSE tickets, stream-only query credentials | `AUDIT.md:86-87`, `server/auth.go`, `web/src/lib/auth.ts`, `web/src/lib/api.ts` | **broken / partial** | HttpOnly cookie test passes and memory token is not in storage, but logout does not clear/revoke the server cookie; single-use ticket flow is unusable cross-origin because `credentials:"include"` meets wildcard CORS without ACAC; legacy 7-day `?token=` remains; query token accepted on POST `/api/side-questions/{id}/cancel`. See PLAT-01, PLAT-05, PLAT-06, PLAT-10. |
| Password change revokes every old session and reports failure instead of 200 | `server/auth.go:503-527,595-608`, `server/auth_test.go:219-269,398-406` | **partial / at-risk** | Happy-path test passed and old token is rejected. Rotation is still two separate writes; if epoch write fails after hash write, old tokens remain valid and the new password is already live. Test only asserts the returned error. See PLAT-08. |
| Task archive/delete are coordinated so archive jobs and traffic cleanup cannot deadlock | `server/manager.go:1792-1835`, `db/tasks.go:691-727`, `traffic/traffic.go:3760-3792`, archive tests | **broken (lock inversion)** | Task delete takes traffic wmu *before* DB transaction and holds it while acquiring asset-table locks; archive takes the same asset-table lock first and then, inside its transaction callback, calls `StageDeleteHostsExactForArchive` which takes wmu. Concurrent delete-with-traffic and archive of another task can deadlock. See PLAT-02. |
| Archive snapshot + compaction are safe against concurrent operator edits | `server/task_archives.go:168-238`, `db/task_archives.go:577-618`, `db/task_archives_restore.go:95-125`, `db/findings.go:940-969` | **broken (race reduces to lost update)** | Snapshot uses repeatable-read read-only transaction without row locks; findings status update locks only its finding row. An edit committed after snapshot but before compaction is absent from the package and its row is deleted. See PLAT-03. |
| Task-file deletion staging is crash-recoverable | `server/manager.go:1934-2040`; no recovery routine | **broken / untested** | Archive staging has journals/recovery; traffic deletion has `RecoverHostDeleteStages`; task `.delete-staging` has none. A kill between rename and DB commit/cleanup can lose a live task's files or retain sensitive files indefinitely. See PLAT-04. |
| Setup token protects uninitialized instances while the setup page works for local/proxied operators | `server/setup_token.go:12-28,91-124`, `server/auth.go:440-501`, `SETUP.md:40-48`, `web/src/app/(auth)/setup/page.tsx:43-56` | **broken for non-loopback/proxied UI** | Server requires loopback peer+Host or `X-Obsidra-Setup-Token`; setup page/API has no token field or header support. Any public HTTPS proxy (and Docker port publishing normally seen as bridge gateway rather than loopback) makes UI submit 403; only manual curl with header can initialize. See PLAT-07. |
| Full suite green 47/47 packages / PostgreSQL-free packages pass without DSN | `CHANGELOG.md:14-31`, `AUDIT.md:9-16` | **untested for current tree; subset verified** | Current `go list ./...` has 50 packages. I did not run full `./test.sh` or any skipped suite; do not count the 18-package no-DSN result as full-suite verification. CI does not run 30 packages or DB suites outside its 5-package PG job. |

## Findings register

Severity key: P0 critical, P1 high, P2 medium, P3 low. Confidence is based on code inspection unless a command result is shown. **No finding was fixed during this read-only audit.** No P0 finding was established within this lane.

| ID | Title | Severity | Classification | Confidence |
|---|---|---|---|---|
| PLAT-01 | Logout leaves the 7-day HttpOnly session cookie valid; no server logout endpoint | P1 | Security / session management | High (code + route inventory) |
| PLAT-02 | Archive-vs-task-delete lock inversion can deadlock PostgreSQL/traffic locking and stall archive worker + capture | P1 | Reliability / concurrency / stuck jobs | High (lock-order code) |
| PLAT-03 | Archive snapshot-to-compaction window drops concurrent finding/task edits (data loss) | P1 | Data integrity / data loss | High (MVCC/lock analysis) |
| PLAT-04 | Task-file delete staging has no crash journal/recovery: live files lost or sensitive files retained | P2 | Data integrity / cleanup / confidentiality | High (absence of recovery + code) |
| PLAT-05 | Cookie CSRF: no Origin/CSRF check; wildcard CORS + text/plain JSON parsing lets same-site pages mutate the console | P2 | Security / CSRF | High for server behavior; browser delivery reasoned |
| PLAT-06 | Cross-origin SSE ticket issuance is CORS-blocked by wildcard origin + `credentials:"include"`; client falls back to long-lived `?token=` and caches single-use tickets | P2 | Security / privacy / SSE reliability | High (code + preflight headers) |
| PLAT-07 | First-run setup UI has no way to send the setup token; proxied/Docker operators cannot use the UI to initialize | P2 | Usability / fail-closed lockout | High for proxy path; medium for Docker source address |
| PLAT-08 | Password rotation is two non-atomic writes; epoch failure leaves new password live while old tokens stay valid | P2 | Security / session revocation / availability | High (code), conditional DB write failure |
| PLAT-09 | CI executes tests for only 20/50 Go packages and omits all DB tests outside db/server/agent/guard/intercept | P2 | Test/CI integrity | High (workflow + package inventory) |
| PLAT-10 | `isStreamPath` prefix accepts long-lived `?token=`/SSE tickets on mutating `POST /api/side-questions/{requestID}/cancel` | P3 | Privacy / credential surface | High (code; query token path not tested) |
| PLAT-11 | Schema checksum mismatch at same version only warned at audit time (fixed since — now fails closed) | P2 | Migration reliability | High (code; no mismatch test at audit time) |
| PLAT-12 | TestMain/helper fail-open: agent/ingest/jsanalysis skip DB tests when a configured DB is unreachable; db/server ignore advisory-lock errors | P3 | Test-harness integrity | High (command reproduced for agent; code for others) |
| PLAT-13 | Workspace API validates symlinks with stat/path checks, then reads/writes/uploads through checked paths (TOCTOU → protected-secret read/write under race) | P3 | Security / TOCTOU | Medium (code reading; requires concurrent symlink swap) |
| PLAT-14 | Scheduler outbox remains at-least-once: crash after fire returns but before mark can duplicate an agent run | P3 | Reliability / duplicate work | High by design/comment; acknowledged residual, not new |

### PLAT-01 — Logout does not invalidate the server session (P1)

- **Symbols / execution path:** `auth.clearToken()` (`web/src/lib/auth.ts:22-36`), sidebar `handleLogout()` (`web/src/app/(main)/_components/sidebar/nav-user.tsx:35-39`, `account-switcher.tsx:34-36`), login page post-redirect probe (`web/src/app/(auth)/login/page.tsx:25-37`); server auth route table (`server/server.go:885-891`), cookie set/clear (`server/auth.go:32,205-233,607`), `authInit`/`authLogin` (`server/auth.go:494-500,808-814`).
- **Observed:** `handleLogout()` only does `auth.clearToken(); window.location.href = "/login";`. `clearToken` only nulls the JS-memory variable. The server sets `obsidra_token` with `HttpOnly`, `MaxAge` 7 days (`jwtTTL = 7*24h`), SameSite=Lax. There is no `POST /api/auth/logout` route; `clearSessionCookie` is only called by `authChangePassword` after a successful password change. On `/login`, `probeSession()` calls `/api/auth/me`; the still-valid cookie returns 200 and the page redirects straight back to `/function/tasks`.
- **Expected:** Logout should expire/clear the server cookie (`MaxAge=-1`, same attrs) and, if revocation is promised, invalidate outstanding tokens (epoch bump or per-session revocation). UI should land on `/login` and remain there.
- **Reproduction:** Code-reading only; route inventory:
  `grep -RnE 'HandleFunc\("(GET|POST|PUT|PATCH|DELETE) /api/auth' server --include='*.go' | grep -v _test` shows only status/init/login/change-password/me/sse-ticket; `grep -Rni logout server web/src` shows no server logout. Login page probe lines above confirm the redirect loop.
- **Impact:** Anyone reusing a browser/device after the operator pressed Logout keeps full admin API access for up to seven days (create/delete tasks, read captured credentials, change settings). This is direct unauthorized access on a shared workstation, and XSS post-logout remains powerful because HttpOnly cookie is automatically sent. It also makes session-expiry expectations false for incident response.
- **Confidence / basis:** High; pure server/client code path, no browser run needed to establish absent endpoint/cookie clearing.
- **Fix status:** Not fixed during read-only audit.
- **Regression risk of fix:** Low–medium: add `/api/auth/logout` that clears cookie with same Path/SameSite/Secure derivation; ensure auth exemption/validation; add tests; consider token revocation side effects for API clients.
- **Classification:** Security / session management.

### PLAT-02 — Archive/delete lock inversion deadlock (P1)

- **Symbols / execution path:**
  - `server/task_archives.go:223-235` (`archiveTask` → `CompleteTaskArchivePrepared(..., func(preparation) { s.m.traffic.StageDeleteHostsExactForArchive(...) })`).
  - `db/task_archives_restore.go:59-99` (`coordinateWithSchemaMigration`; `SELECT ... FOR UPDATE OF archive,task`; `LOCK TABLE assets, exploration_anchors, recon_observations IN SHARE ROW EXCLUSIVE MODE` at line 83; then invokes `prepare` at lines 86-99).
  - `traffic/traffic.go:3760-3767` (explicit warning: delete must take `LockHostDeletion()` before DB tx because "a capture writer holds wmu and waits for the DB asset lock, while the delete transaction would hold the DB lock and wait for wmu"), `traffic/traffic.go:3782-3792` (`StageDeleteHostsExactForArchive` → `stageDeleteHostsExact` → `t.wmu.Lock()`).
  - Contrasting correct path: `server/manager.go:1798-1834` takes `m.traffic.LockHostDeletion()` BEFORE `DeleteTaskCascadePrepared`; `db/tasks.go:716-726` then takes the same `LOCK TABLE assets, exploration_anchors, recon_observations IN SHARE ROW EXCLUSIVE MODE`.
- **Observed:** Archive transaction A locks the asset/anchor/observation tables (SHARE ROW EXCLUSIVE) and then calls into traffic staging, which blocks on `t.wmu`. Concurrent task delete B (with `DeleteTraffic=true`) has already acquired `wmu` and is inside `DeleteTaskCascadePrepared`; it tries to acquire the same conflicting table lock and blocks. A holds table locks and waits for `wmu`; B holds `wmu` and waits for A's table locks. Neither path uses a lock timeout, so both goroutines and the single archive worker can hang; capture/recording can stall on the held `wmu`; shutdown waits behind them.
- **Expected:** All callers that need traffic staging inside a PostgreSQL transaction must acquire the traffic write lock before starting the transaction, and use a non-blocking `...Locked` stage variant; archive must match the manager delete ordering (or serialize archive/delete globally).
- **Reproduction:** Code-reading only. No concurrent archive/delete test exists (`grep -RniE 'deadlock|LockHostDeletion|StageDeleteHostsExactForArchive' server/task_archives* traffic/archive_test.go` finds none for archive concurrency). The lock cycle is deterministic given concurrent B delete with traffic enabled and A archive with traffic hosts.
- **Impact:** Stuck archive queue and delete requests; capture proxy backpressure/drop; admin operations that depend on archive/delete never complete; process shutdown/cleanup blocking; could require restart and leave jobs in `archiving`/`deleting` requiring manual retry.
- **Confidence / basis:** High; two explicit lock orders and self-conflicting PostgreSQL table lock mode. Only uncertainty is timing window / whether another capture path already holds wmu, not existence once scheduled concurrently.
- **Fix status:** Not fixed.
- **Regression risk of fix:** Medium: moving `LockHostDeletion` before the PG transaction must be paired with a `...Locked` archive staging call and guaranteed unlock on every error/prepare-empty path; add a concurrent lock-order test under deadlock detector/timeout.
- **Classification:** Reliability / database locking / stuck jobs.

### PLAT-03 — Archive snapshot/compaction race drops concurrent finding edits (P1)

- **Symbols / execution path:**
  - `server/task_archives.go:168-238`: snapshot at line 168, then traffic export, evidence copy, compression, optional S3 upload, and only at line 223 `CompleteTaskArchivePrepared`.
  - `db/task_archives.go:577-589`: `snapshotTaskArchive` uses `BeginTx(..., LevelRepeatableRead, ReadOnly: true)`, coordinates advisory lock, and reads findings at line 615 without row locks; commits snapshot.
  - `db/task_archives_restore.go:83-125`: completion locks archive/task rows, then deletes all task findings (`DELETE FROM findings WHERE task_id=$1` line 125) and related rows based on the pre-built package.
  - `db/findings.go:940-969` (`SetFindingStatus`) locks only the finding row (`SELECT ... FROM findings ... FOR UPDATE`), validates, updates, writes audit; no task-row lock and no archive-state rejection. Same pattern in `setFindingCol` (`db/findings.go:1501-1522`) for name/severity/report edits.
- **Observed:** While an archive job is running (large task can spend seconds–minutes compressing/uploading after the snapshot), an operator changes finding status/severity/name/report. That mutation commits in its own transaction. The archive package contains the earlier snapshot. `CompleteTaskArchivePrepared` checks archive state/snapshot identity and deletes every finding row for the task, so the later edit (and its latest audit event if after snapshot) is not in the package and is lost on compaction/restore. If the mutation starts after the delete but holds a finding lock before delete, it can block archive or commit then be deleted; if archive wins, update affects zero rows and returns success/not-found. Similar window applies to task scope/constraints/goals/other task-owned rows whose mutators do not reject while archiving.
- **Expected:** Task-owned data must be frozen between snapshot and compaction (task row lock held from snapshot through commit, or archive state rejects all mutators, or snapshot and compaction share one consistent serialized transaction/snapshot with change detection). Any rejected mutation must return a clear conflict.
- **Reproduction:** Code-reading only; no test covers concurrent edit during archive (`server/task_archives_test.go` only queues/lists; package tests only roundtrip). Deterministic race by widening the window with a large package/slow S3 copy.
- **Impact:** Silent loss of triage verdicts/severity/report edits and evidence-version state; restored archive can disagree with audit trail; RSI/learning pipeline then learns from stale status (e.g. a finding marked fixed/FP during archiving comes back unmodified or missing its event). Direct data-integrity harm to bug-finding output.
- **Confidence / basis:** High; lock/transaction analysis is explicit. Needs no exotic DB failure, only concurrent operator action during archive.
- **Fix status:** Not fixed.
- **Regression risk of fix:** Medium: simplest robust fix is to lock task row during snapshot (or add task-level archive fence and mutator checks); must avoid reviving the deadlock in PLAT-02 (lock task row → traffic wmu → DB?); design lock ordering carefully and test concurrent PATCH + archive.
- **Classification:** Data integrity / concurrency / data loss.

### PLAT-04 — Task-file delete staging has no crash recovery (P2)

- **Symbols / execution path:** `server/manager.go:1783-1789` (`stageTaskFiles` before DB delete), `server/manager.go:1934-2000` (renames `tasks/<id>`, `data/protected/tasks/<id>`, owned `transcripts/exp<n>-*` into `<dataDir>/.delete-staging/task-<id>-*/`), `server/manager.go:2002-2040` (commit deletes stage dir; rollback restores only on normal error path). Startup initialization in `NewManager` (`server/manager.go:480-545`) recovers traffic stages and finding retests, but contains no `.delete-staging` scan; `grep -Rn 'delete-staging' server` finds only workspace deny docs and the staging code.
- **Observed:** A hard kill/crash after one or more renames but before PostgreSQL delete commits leaves a still-live task row whose workspace/protected browser profile/captured JS/transcripts are missing from their original locations and hidden in `.delete-staging`; no startup recovery puts them back. A crash after DB delete commits but before `fileStage.commit()` removes the staging tree leaves credential-bearing files on disk forever; no cleanup job or workspace visibility (top-level dot path is denied by `wsDeniedPath`) makes them auditable. Compare archive staging journals (`server/task_archive_package.go:403-464`) and traffic stage recovery (`traffic/traffic.go:3846+`, wired at `server/manager.go:506`).
- **Expected:** Journal rename plan before first rename; on startup, restore if the task still exists and is not deleted, otherwise delete staged tree; hold cleanup/retry so no live file loss or dangling credential copy.
- **Reproduction:** Code-reading only. Unit tests cover explicit rollback (`TestStageTaskFilesRollbackRestoresWorkspaceAndTranscripts`) but no crash/restart recovery for this stage. Absence proven by search and startup code.
- **Impact:** Data loss (live task workspace/evidence/transcripts) or confidentiality retention (deleted task's browser cookies/profiles/JS remain on disk). Combined with PLAT-01, stale credentials may outlive session revocation.
- **Confidence / basis:** High; crash-window from rename-before-DB commit is straightforward.
- **Fix status:** Not fixed.
- **Regression risk of fix:** Medium: journal must identify task ID, source/staged paths, and commit status; recover before tasks load/agent execution; test crash prefix at each rename.
- **Classification:** Data integrity / cleanup / confidentiality.

### PLAT-05 — Cookie CSRF via same-site origins, permissive CORS, and Content-Type-agnostic JSON decoding (P2)

- **Symbols / execution path:** Cookie attributes `server/auth.go:211-220` (`SameSiteLaxMode`, `HttpOnly`, MaxAge 7d); route wrapper `server/server.go:1341-1365`; CORS middleware `server/server.go:5052-5063` (wildcard `Access-Control-Allow-Origin: *`, methods all, allowed headers `Content-Type,Authorization`, no `Access-Control-Allow-Credentials`); JSON decode `server/server_mgmt.go:93-99` (`decodeLimit` uses `json.NewDecoder(r.Body)` with no media-type check); sample mutating handler `server/workspace.go:404-430` (`wsWrite`).
- **Observed:** State-changing `/api/*` endpoints authenticate solely from the `obsidra_token` cookie when no Authorization header is sent. A cross-origin POST with `Content-Type: text/plain` and a raw JSON body is a CORS-safelisted request (no preflight), so browsers send it; because the cookie is `SameSite=Lax`, a **same-site** attacker origin still supplies it. Same-site includes different ports on `localhost` (e.g. an untrusted local dev server on `http://localhost:3000` targeting `http://localhost:8787`) and sibling subdomains of the console's registrable domain. The server does not validate `Origin`/`Referer`, has no CSRF token/nonce, and decodes JSON regardless of `Content-Type`. Wildcard ACAO without ACAC blocks attacker *response reading* but does not stop the mutation.
- **Test/reproduction:** Throwaway overlay test (not a workspace file) at `/tmp/platform_audit_tmp_test.go` via `/tmp/platform-audit-overlay.json`:
  `go test -overlay=/tmp/platform-audit-overlay.json ./server -run '^TestPlatformAudit' -count=1 -v`
  Result: PASS. `TestPlatformAuditCSRFAcceptsSameSiteTextPlainCookie`: `status=200 ACAO="*" ACAC="" written="written-by-cross-origin"` on `POST /api/workspace/write` with a valid HttpOnly cookie, `Origin: http://localhost:3000`, `Content-Type: text/plain`; file was written under `t.TempDir()` only. This is a server-handler proof; actual browser enforcement is inferred from CORS/SameSite rules, not a browser run.
- **Expected:** Require `Origin` (and/or CSRF token) on cookie-authenticated state changes, reject non-JSON `Content-Type` for JSON endpoints, and either use exact-origin CORS with credentials for explicit dev origins or avoid cookie auth on cross-origin-capable surfaces.
- **Impact:** An attacker page on a same-site origin can create/modify tasks, write workspace files, change settings, queue archives/deletes, and alter findings with the operator's cookie. Workspace writes could overwrite agent artifacts/config and corrupt RSI/assessment state; destructive POSTs can cause data loss. This is a realistic local-dev threat where multiple localhost services share the site key.
- **Confidence / basis:** High for server acceptance; medium-high for real-browser exploitability (depends on deployment hostname being on a registrable domain with attacker-controlled same-site origin, or localhost multi-port use). SameSite=Lax mitigates classic cross-site form/XHR but is not a complete CSRF control.
- **Fix status:** Not fixed.
- **Regression risk of fix:** Medium: strict JSON content-type and Origin checks may affect API clients/dev proxy; allow explicit `Origin` allowlist/token for non-browser clients, add CSRF header/token to UI fetch wrapper; keep API bearer-token clients working.
- **Classification:** Security / CSRF.

### PLAT-06 — Cross-origin SSE ticket flow is broken by CORS; fallback leaks 7-day JWT in URL; cached single-use ticket is reused (P2)

- **Symbols / execution path:**
  - Server ticket endpoint/flow: `server/server.go:886-891` auth routes; `server/auth.go:239-249` stream paths; `server/auth.go:252-297` ticket issue/consume (60s, delete on consume); `server/auth.go:314-331` `extractToken` (ticket then `?token=` fallback); `server/server.go:5052-5063` CORS wildcard/no ACAC.
  - Client: `web/src/lib/api.ts:250-311` (`sseBase`, `fetchSseTicket`, cached `sseTicket`, `sseUrl`; line 278 `credentials: "include"`; lines 262-265 claims no JWT in URL), `web/src/app/(main)/layout.tsx` calls `primeSseTicket()` at mount; EventSource users in `sessions-tab.tsx:1009`, `logs/page.tsx:107`, `use-side-questions.ts:133`.
- **Observed:** (a) In cross-origin dev, `fetchSseTicket` is a cross-origin request with `credentials:"include"`; the server replies with `Access-Control-Allow-Origin: *` and **no** `Access-Control-Allow-Credentials`, so the browser will reject the response (wildcard origin + credentials). (b) `sseTicket` is cached for `(expires_in 60 - 5)s` and reused by `sseUrl`; the server deletes ticket on first consume (`consume` lines 285-296). Any second EventSource or EventSource auto-reconnect reuses an already-consumed ticket. Same-origin production is masked by cookie fallback (a failed ticket falls through to cookie), so the ticket isn't actually required there; cross-origin with no bearer token after reload has neither usable ticket nor EventSource cookie (`withCredentials` not set), so SSE fails. (c) When ticket issuance fails, `sseUrl` emits `?token=<getToken()>` — the long-lived 7-day JWT in URL, exactly what FE-2 says it avoids. `isStreamPath` also allows this query credential on POST cancellation (PLAT-10).
- **Test/reproduction:** `/tmp/platform_audit_tmp_test.go` `TestPlatformAuditSSEPreflightLacksCredentials` produced `status=204 ACAO="*" ACAC="" methods="GET,POST,PUT,PATCH,DELETE,OPTIONS" headers="Content-Type,Authorization"` for an `OPTIONS /api/auth/sse-ticket` preflight with `Origin: http://localhost:3000` and `Access-Control-Request-Headers: authorization,content-type`. Combined with client `credentials:"include"` this is a browser CORS rejection. No browser run; no frontend tests cover `sseUrl` (`grep` found none).
- **Expected:** For cross-origin dev mode, CORS should echo the configured dev origin and set `Access-Control-Allow-Credentials: true`; mint a fresh ticket per SSE connection/reconnect rather than caching a single-use secret, or make ticket consumption safe across reconnects; do not fall back to a long-lived JWT in a URL. If only same-origin is supported, remove the ticket/fallback claim and rely on cookie.
- **Impact:** Cross-origin dev SSE broken after reload/for ticket flow; teams fall back to long-lived JWT in URLs (proxy logs, browser history, Referer leakage) and lose the FE-2 security property; after a fixed CORS, cached tickets still break second streams/reconnects. Reliability of live activity/logs/side-question streams and security review evidence.
- **Confidence / basis:** High on headers/flow; browser outcome inferred from standard CORS credential rules. Single-use cache issue is direct code reading.
- **Fix status:** Not fixed.
- **Regression risk of fix:** Medium: allowlist dev origin and ACAC carefully (must not combine wildcard with credentials), add SSE tests, refresh ticket before every new EventSource and on error; keep legacy fallback off outside short transitional period.
- **Classification:** Security / privacy / SSE reliability.

### PLAT-07 — Setup UI cannot satisfy setup-token requirement behind proxy/Docker (P2)

- **Symbols / execution path:** `server/setup_token.go:91-100` (`setupAuthorized`: token bypass only if `isLoopbackIP(peerIP(r)) && hostIsLoopback(r.Host)`; otherwise requires `X-Obsidra-Setup-Token` equal to random token); `server/auth.go:440-458` (`authInit` 403 otherwise); `web/src/app/(auth)/setup/page.tsx:43-58` (`handleSubmit` calls `api.initPassword(password)`); `web/src/lib/api.ts:363` (`initPassword` POSTs only `{password}`; generic `post` has no setup-token header parameter); `docker-compose.yml:140-148` publishes `127.0.0.1:8787:8787` through Docker NAT; `SETUP.md:40-48` instructs operators to send the header, but gives no UI path.
- **Observed:** On first run, a browser talking through a same-host reverse proxy carries the public `Host` (so `hostIsLoopback` false) or, via Docker published ports, the container-observed peer is normally the bridge gateway rather than loopback. `/api/auth/init` returns 403 `first-run setup requires the setup token...`. The setup page has only password+confirm fields and `initPassword` cannot add the `X-Obsidra-Setup-Token` header, so the UI cannot complete setup even though the token is in container logs. Manual `curl` with the header is the only documented workaround.
- **Expected:** Setup UI should accept the printed token (or API helper should send it), or the documented deployment should make direct loopback setup actually work; tests should cover proxied and published-port first-run flows.
- **Reproduction:** Code-reading + documented command paths; auth test `TestSetupTokenRequiredForNonLoopback` and `TestSetupFromLoopbackWithoutToken` pass, proving the behavior; no UI/header test exists for setup token. Not run against a live Docker container.
- **Impact:** First-run admin initialization blocked for the documented remote/Docker deployment (availability/support burden); operators may expose a workaround or skip the token, weakening setup security. Does not grant unauthorized access (fail-closed).
- **Confidence / basis:** High that proxied UI cannot send token; Docker source-address detail medium (standard bridge NAT; depends on runtime/userland proxy). The proxied case alone is enough to establish the UI gap.
- **Fix status:** Not fixed.
- **Regression risk of fix:** Low: add a token input to setup page, send via header on `auth/init`; update docs/tests; do not weaken loopback/token policy.
- **Classification:** Usability / setup-integrity / availability.

### PLAT-08 — Password rotation partial failure leaves old sessions valid and password changed (P2)

- **Symbols / execution path:** `server/auth.go:503-527` (`settingStore` comment explicitly notes no multi-key transaction; `rotatePasswordHash` calls `SetSetting(authPassKey,newHash)` then `SetSetting(authSessionEpochKey, now)`); `server/auth.go:595-608` (`authChangePassword` returns 503 on error, clears cookie only on success); `db/config.go` `SetSetting` separate writes.
- **Observed:** If first write succeeds and epoch write fails (transient DB/connection error), handler returns 503 but the new bcrypt hash is already committed. Every token issued before rotation remains valid because the epoch is unchanged; the new password is live, so retrying with the old password fails. User gets neither a completed rotation nor the old state; "never answer 200 unless epoch lands" contract is honored but state machine is half-applied.
- **Expected:** Atomic DB transaction updating both settings (and ideally audit), or compensating rollback of hash; on ambiguous error return actionable state and retry idempotently. Tests should force second-write failure and verify no partial state and old tokens revoked/unchanged atomically.
- **Reproduction:** Code-reading; `TestRotatePasswordHashEpochFailureIsError` and `TestRotatePasswordHashSuccess` only test return value/fake map values, not that hash wasn't persisted on failure. No DB-backed fault injection test.
- **Impact:** Conditional on write failure (DB blip/disk error) but security-relevant: password rotation can leave stolen sessions alive while user believes change failed; user may be locked out of old credential; recovery requires new password + existing session/restart. Session revocation claim is not atomic.
- **Confidence / basis:** High; previously acknowledged residual `SV-3` remains by design, still present in current code.
- **Fix status:** Not fixed (acknowledged residual).
- **Regression risk of fix:** Low–medium: add transaction helper in db layer; need avoid changing external `settingStore` tests; add failure-injection covering both orders.
- **Classification:** Security / session revocation / data consistency.

### PLAT-09 — CI test coverage gap: only 20/50 Go packages are executed (P2)

- **Symbols / execution path:** `.github/workflows/ci.yml:28-35` no-DSN job package list (18 packages); `.github/workflows/ci.yml:71-72` PG job (`./db/ ./server/ ./agent/ ./guard/ ./intercept/`); Windows job only `./traffic/` and SDK rooted opens (`.github/workflows/ci.yml:78-98`); no other `go test` job.
- **Observed:** `go list ./...` reports 50 top-level Go packages. Covered by any Go test job: 20 packages (`agent, archivestore, config, db, guard, honeydetect, ingest, intercept, jsanalysis, jsroute, llmpool, llmrec, mcphttp, netguard, pathguard, requestpolicy, retro, scannerparse, server, traffic`). Never executed by CI: 30 packages, including `evidence`, `recon`, `browser`, `sidequestion`, `notify`, `account`, `chatbridge`, `egress`, `enrich`, `bench`, `mcpserver`, `knowledge`, `mobileanalysis`, `mobilereverse`, `programs`, `report`, `skillcheck`, `goalspec`, `llmpolicy`, `ghidra`, `uapool`, and all `cmd/*` test packages. In the no-DSN job, DB-backed tests in `ingest`, `jsanalysis`, `llmrec` skip; those packages never appear in the PG job. `evidence` requires DSN but is absent from both. `go vet ./...` typechecks test source but runs none of these tests.
- **Reproduction:** `go list ./...` plus comparison script in Commands; output lists 30 uncovered packages. No-DSN subset run passed but with DB tests skipped by design. Full suite claim from CHANGELOG not reproducible from CI config.
- **Expected:** CI should either run `test.sh`-equivalent full suite in a PG job (or matrix covering all packages), include PG-dependent DB tests for each DB package, or explicitly unit-test pure packages and document exclusions; gate changes to `evidence`, `recon`, etc. at least through their package tests.
- **Impact:** High risk of undetected regressions in evidence integrity, recon, browser/session flows, notification, and DB suites outside the five-package PG job; green CI gives false confidence (especially compared with AUDIT/CHANGELOG full-suite claims). This is a test/verification-integrity defect, not runtime bug itself.
- **Confidence / basis:** High; deterministic package list/workflow.
- **Fix status:** Not fixed.
- **Regression risk:** Low code risk, medium runtime/cost; staged addition of packages after fixing existing failures recommended. Add a job or list that runs all packages under DSN rather than silently omitting.
- **Classification:** Test/CI integrity.

### PLAT-10 — Query credential accepted on POST side-question cancel (P3)

- **Symbols / execution path:** `server/auth.go:239-249` `isStreamPath` returns true for any path prefixed `/api/side-questions/`; `server/auth.go:314-331` `extractToken` consumes `?ticket=` or returns `?token=` on those paths; route registration `server/side_questions.go:285-288`: `GET /api/side-questions/{requestID}/events` and `POST /api/side-questions/{requestID}/cancel`.
- **Observed:** A valid long-lived JWT (or SSE ticket) supplied as a query parameter is accepted for `POST /api/side-questions/{requestID}/cancel`, which is a mutating endpoint, not a streaming `GET`. The comment says query credentials are restricted to "streaming endpoints" (`server/auth.go:235-238`), but prefix matching covers the entire side-questions namespace and includes non-GET. Query credentials are more likely to appear in proxy access logs, browser history, and Referer/harness transcripts.
- **Expected:** Match only the specific GET event-stream route(s) (and explicitly allowlisted stream paths) or require header/cookie on cancel; test path matching against mutation routes.
- **Reproduction:** Code-reading; `grep -RnE 'HandleFunc\\(".*side-questions' server` shows cancel; no test asserts `POST` cancel refuses query credentials (`TestExtractTokenQueryOnlyOnStreamPaths` tests only `/api/tasks` vs `/api/exploration/activity/stream`).
- **Impact:** Extends credential-in-URL exposure surface; low severity because attacker still needs a valid JWT/ticket and admin is single-user, and cancel is not privilege escalation. Interacts with PLAT-06's legacy fallback.
- **Confidence / basis:** High from code path; actual query-token exploit not run.
- **Fix status:** Not fixed.
- **Regression risk of fix:** Low: narrow `isStreamPath` predicates and add test table for every registered route/method.
- **Classification:** Privacy / credential surface.

### PLAT-11 — Schema checksum mismatch only warned at audit time (fixed since; see banner) (P2)

- **Symbols / execution path:** `db/migrate.go:76-79` computes SHA-256 of embedded schema; `db/migrate.go:123-134`: when stored version == `schemaVersion`, reads recorded checksum; if `recorded != "" && recorded != current`, only logs `WARNING: schema.sql likely edited without bumping schemaVersion`, then returns nil without running DDL. No test in `db/migrate_test.go` or elsewhere for mismatch/downgrade/checksum behavior; `db/migrate.go:164-166` records checksum only after real migration.
- **Observed:** Editing `db/schema.sql` without bumping `schemaVersion` against an existing DB produces a warning in logs but startup continues. Existing DB keeps old schema while fresh installs get edited schema; missing columns/constraints then cause runtime query failures or subtle behavior differences. The check cannot fail closed because it returns nil. The warning uses `recorded[:minInt(12,...)]`, safe for short but no other enforcement. Downgrade guard (`stored > schemaVersion`) is enforced separately.
- **Expected:** Checksum mismatch at same version should fail startup (unless explicit migration/override), or CI/test should fail if schema hash differs from recorded or version not bumped; at minimum add tests proving mismatch path behavior. Current tests only assert version rows/no DDL.
- **Reproduction:** Code-reading only; no checksum test exists (`grep -RniE 'checksum|downgrade' db/*_test.go` shows no migration checksum tests). `TestOpenRecordsTheSchemaVersion` and `TestSecondOpenDoesNotReapplyTheSchema` pass and demonstrate normal path.
- **Impact:** Release/DB drift risk: deployment with edited schema but stale migration version can pass startup with warning, causing data integrity/availability defects. Hidden by CI not exercising upgrade paths from older DBs with checksum mismatch.
- **Confidence / basis:** High.
- **Fix status:** Not fixed.
- **Regression risk of fix:** Medium: strict fail-closed may block legitimate hotfixes; provide explicit override/migration workflow and clear error; add unit tests.
- **Classification:** Migration reliability / release process.

### PLAT-12 — Test harness fail-open on unreachable DB and advisory-lock errors (P3)

- **Symbols / execution path:** `agent/testmain_test.go:30-44`: if `db.DSN` error returns `m.Run()`; if `sql.Open`/`Ping` fails returns `m.Run()` (no failure); if `pg_advisory_lock` fails returns `m.Run()`. Same pattern in `ingest/ingest_test.go:20-34` and `jsanalysis/pipeline_test.go:28-42`. `db/testmain_test.go:44-46` and `server/testmain_test.go:38-41` also call `os.Exit(m.Run())` when advisory lock acquisition fails. Helpers such as `agent/kb_tool_test.go:17-30` call `t.Skipf` when `db.Open` fails, even with a configured DSN.
- **Observed / reproduced:** `OBSIDRA_PG_DSN='postgres://bugdotexe@127.0.0.1:1/obsidra_nodb?sslmode=disable&connect_timeout=1' go test ./agent -run '^TestKBToolRoundTripAddSearchShow$' -count=1 -v` -> test logs `postgres unavailable: ... connection refused`, `--- SKIP`, `PASS`, exit 0. `-run '^$'` also PASS exit 0. Thus a configured-but-unreachable DSN can silently drop selected DB tests and look green instead of failing the suite; only tests that call `t.Fatal` on DB open fail. Normal no-DSN CI is intentionally skip-based, and `test.sh`/server Ping check are fail-closed; inconsistency remains.
- **Expected:** If `OBSIDRA_PG_DSN` is set and connection/lock fails, TestMain should fail loudly (as server/db Ping does); advisory lock failure should not silently disable serialization. If no DSN, skip is fine.
- **Impact:** False green targeted runs and weakened cross-package serialization; could hide DB-backed regressions/migrations during development and audit. Low direct product impact but high verification-hygiene relevance.
- **Confidence / basis:** High (reproduced agent case; other TestMain code identical; lock-failure path code-read).
- **Fix status:** Not fixed.
- **Regression risk of fix:** Low: mirror server/db fail-closed ping logic; keep no-DSN skip; fail on lock error.
- **Classification:** Test harness integrity / fail-closed policy.

### PLAT-13 — Workspace API symlink TOCTOU after validation (P3)

- **Symbols / execution path:** `server/workspace.go:112-156` `wsResolve` resolves real path including dangling links; handlers then use original `abs`: `wsRead` (`372-400`: `os.Stat`, `os.ReadFile(abs)`), `wsWrite` (`404-430`: `os.Stat`, `os.MkdirAll` then `os.WriteFile(abs)`), `wsDownload` (`527-545`: `http.ServeFile(w,r,abs)`), `wsUpload`/`saveUpload` (`549-612`: `os.Create(dest)`), `wsDelete` (`456-481`). Checks and file I/O are separate syscalls, no `O_NOFOLLOW`/openat/fd-based confinement.
- **Observed (code reading):** An agent with shell access to the shared data directory can continuously swap a checked allowed path (or parent component) with a symlink between validation and syscall; the subsequent `os.ReadFile`/`os.WriteFile`/`os.Create` follows the new link, potentially reading/writing `data/.keys/jwt.key`, `data/master.key`, protected task data, or outside files. Static symlink aliases are correctly rejected by tests, but race window is untested. This is analogous to GD-15's SDK write-side TOCTOU fix, not applied to workspace HTTP API.
- **Expected:** Open resolved path with `O_NOFOLLOW`/`openat2`-style component confinement and operate on the file descriptor; for download serve from verified fd; for mkdir/write use safe parent-dir fd and re-check; add race regression tests (where platform supports).
- **Reproduction:** Code-reading only; tests cover static symlinks, not concurrent swaps. Existing guard's sandbox reduces agent file permissions in production but in Docker agents may share process surface/own task dirs; workspace API runs as server user and dataDir is shared.
- **Impact:** If exploitable by an agent or concurrent local process, secret disclosure/writes beyond workspace policy; low probability/high effort race. Defense-in-depth gap for protected evidence/JWT/master keys.
- **Confidence / basis:** Medium; standard TOCTOU pattern, but no runtime PoC and filesystem semantics vary.
- **Fix status:** Not fixed.
- **Regression risk of fix:** Medium: cross-platform `O_NOFOLLOW` APIs/Windows differences; ensure normal symlink-inside-workspace behavior (currently allowed by test) is intentionally preserved or documented.
- **Classification:** Security / TOCTOU / defense-in-depth.

### PLAT-14 — Scheduler outbox at-least-once duplicate window (acknowledged residual, P3)

- **Symbols / execution path:** `server/scheduler_outbox.go:36-47` documents crash window; replay fires at lines 388-402 and marks fired at 419-421; enqueue dedup checks `FiredAt` (`207-254`); GC retains fired rows 24h (`281-301`). In-process `recentFired` map only protects same process (lines 303-329).
- **Observed:** If process crashes after `startTriggeredRun` returns true and before `MarkSchedulerEventFired` commits, row remains pending/claimed; another process after 60s sees it and can fire again (agent run duplicates), unless merged/deduped downstream. Comments explicitly acknowledge at-least-once residual; no new regression beyond documented design. Also a fire slower than 60s claim lease can be reclaimed and duplicated by a replica.
- **Expected:** If exactly-once cost control is required, idempotency key must be carried into triggered run creation/DB transaction; else document acceptance and bound duplicates. Current behavior is at-least-once by design.
- **Reproduction:** Code reading; no need to reproduce crash. `scheduler_outbox_test.go` likely covers retained dedup, but not crash point. This is listed as a known residual rather than a new defect.
- **Impact:** Duplicate triage/planner runs and duplicate LLM spend after crash/multi-replica slow fire; RSI metrics/actions could double-count. Severity P3 bounded by 24h retention/in-process dedup.
- **Confidence:** High by comments and code.
- **Fix status:** Not fixed (acknowledged residual).
- **Regression risk of fix:** Need transactional outbox with firing state/idempotent consumer, larger change.
- **Classification:** Reliability / exactly-once semantics.

## Per-lane coverage

| Lane | Status | Evidence | Owner / next action | Deferral / re-review condition |
|---|---|---|---|---|
| DB migrations / versioning | **at-risk** | Targeted migration tests pass; checksum mismatch warned only at audit time (PLAT-11, fixed since); schemaVersion 70 at audit time, 77 now; no mismatch/downgrade test at audit time. | DB owner: fail-closed checksum (done since) or explicit migration workflow + tests. | Re-review on next schema bump / any `schema.sql` edit without version bump. |
| DB transactions / locking | **failing** | Archive-vs-delete lock inversion (PLAT-02); archive snapshot race (PLAT-03); delete cascade transactions tested only happy path; `LOCK TABLE assets...` self-conflicts. | DB/server owners: lock ordering + snapshot fencing; add concurrent deadlock/race tests. | Re-review after archive/delete lock-order fix and new concurrency tests. |
| HTTP/auth/session/cookie | **failing** | Logout cookie remains valid (PLAT-01); CSRF (PLAT-05); rotation non-atomic (PLAT-08); auth targeted tests pass but no logout/CSRF/setup-UI tests. | Server/auth + frontend owners: logout endpoint/cookie clear, CSRF protection, transactional rotation, setup token UI. | Re-review after logout endpoint and browser/session tests; verify cookie flags via response. |
| CSRF / CORS / browser auth boundary | **at-risk** | Wildcard ACAO/no ACAC + JSON decode no media check; overlay test 200 cookie POST; preflight 204 headers. | Server owner + frontend owner: origin allowlist + CSRF token; document dev origin. | Re-review when CORS policy or UI fetch wrapper changes. |
| SSE handlers / tests | **at-risk** | Ticket reuse/CORS fallback/legacy JWT (PLAT-06); `isStreamPath` POST cancel (PLAT-10); backend consume test passes, no client SSE tests. | Frontend + server owners: per-connection ticket, fix CORS, narrow stream paths, test EventSource reconnect. | Re-review after ticket/sseUrl fix and dev-origin CORS test. |
| Schedulers / jobs / outbox | **at-risk** | Outbox residual at-least-once (PLAT-14); archive worker deadlock can stop whole queue (PLAT-02); rsi scheduler tick is simple bounded loop (no obvious new bug). | Server/DB owner: address lock inversion; consider idempotent trigger runs; monitor stuck `archiving`/`deleting`. | Re-review with crash/concurrency failure injection. |
| Cleanup paths (task files, archive, traffic) | **failing** | Archive staging recovery exists/tests pass; traffic recovery exists; task-file delete staging lacks recovery (PLAT-04); cleanup locks deadlock (PLAT-02). | Server/traffic owners: add journal/recovery and concurrency ordering. | Re-review after kill/restart tests for `.delete-staging` and concurrent archives. |
| Workspace/task archive cleanup and file API | **at-risk** | Static symlink/protected/secret tests pass; TOCTOU residual (PLAT-13); workspace API auth works only under cookie/CSRF caveats (PLAT-05). | Server owner: fd-based confinement + Origin checks; keep path tests. | Re-review after TOCTOU fix and CSRF changes. |
| Build / CI / test harness | **at-risk** | `go build ./...` exit 0; core `go vet` exit 0; no-DSN 18 packages exit 0; 30/50 packages untested by CI (PLAT-09); TestMain fail-open (PLAT-12); full suite not run. | CI owner: add all-package PG job or explicit exclusions + fail-closed TestMain; run full suite when tree stabilized. | Re-review on workflow change / package additions; require full-suite evidence with DSN and skip counts. |
| Setup / first-run | **at-risk** | Setup token auth tests pass; UI cannot send token behind proxy (PLAT-07). | Server + frontend/docs owner: setup token input or documented loopback path. | Re-review after first-run flow test through proxy/published port. |

## Commands and results

All Go commands used `GOCACHE=/tmp/obsidra-gocache GOMODCACHE=/tmp/obsidra-modcache GOPATH=/tmp/obsidra-gopath GOTOOLCHAIN=go1.27.5`; test DSN was `postgres://bugdotexe@localhost:5432/obsidra_audit_platform?sslmode=disable`. Logs are under `/tmp/platform-*.log`.

| Command | Result |
|---|---|
| `unset OBSIDRA_PG_DSN; go test -count=1 ./jsanalysis/ ... ./retro/` (exact 18-package CI no-DSN list) | **exit 0**; all 18 packages `ok`. DB-backed tests in ingest/jsanalysis/llmrec etc skip by design; pure tests ran. Log `/tmp/platform-no-dsn-ci.log`. |
| `env -u OBSIDRA_PG_DSN ./test.sh` | **exit 2** (expected fail-closed message). Log `/tmp/platform-testsh-nodsn.log`. |
| `go test ./db -run '^(TestOpenDoesNotBlock|TestOpenRecordsTheSchemaVersion|TestSecondOpenDoesNotReapplyTheSchema|TestSchemaDefinesCanonical|TestApplySchemaRetriesOnlyDeadlocks|TestOpenSeed)' -count=1 -v` with audit DSN | **exit 0**; 6 tests PASS in ~0.9s. Log `/tmp/platform-db-migrate.log`. |
| `go test ./server -run '^(TestAuth...|TestLogin...|TestPasswordChange...|TestSetup...|TestExtractToken...|TestRotate...|TestEpoch...|TestTestMainFails...|TestWorkspace...|TestWs...|TestStageTaskFiles...|TestTaskArchive...|TestAuditChainVerifyHTTP)' -count=1 -timeout 10m -v` with audit DSN | **exit 0**; 48 PASS, 0 SKIP, 0 FAIL; includes server fail-closed TestMain child test, auth tests, workspace symlink/secret tests, task archive package/API tests. Log `/tmp/platform-server-targeted.log`. |
| `go test -overlay=/tmp/platform-audit-overlay.json ./server -run '^TestPlatformAudit' -count=1 -v` (no DSN) | **exit 0**; CSRF probe `status=200 ACAO="*" ACAC="" written="written-by-cross-origin"`; SSE preflight probe `status=204 ACAO="*" ACAC="" methods=... headers="Content-Type,Authorization"`. Overlay added no workspace file; source at `/tmp/platform_audit_tmp_test.go`, log `/tmp/platform-audit-overlay.log`. |
| `OBSIDRA_PG_DSN='postgres://bugdotexe@127.0.0.1:1/obsidra_nodb?sslmode=disable&connect_timeout=1' go test ./agent -run '^TestKBToolRoundTripAddSearchShow$' -count=1 -v` | **exit 0 / SKIP** with configured unreachable DB (`postgres unavailable ... connection refused`). Confirms fail-open targeted-test path. Log `/tmp/platform-agent-unreachable-kb.log`. Same `-run '^$'` exit 0 (`/tmp/platform-agent-unreachable.log`). |
| `go build ./...` (no DSN) | **exit 0**; `/tmp/platform-build.log`. |
| `go vet ./db/ ./server/ ./traffic/ ./evidence/ ./guard/ ./intercept/ ./agent/` | **exit 0**; `/tmp/platform-vet.log`. |
| `go list ./...` + Python comparison vs `ci.yml` jobs | 50 packages; 20 covered by any Go test job; 30 not covered (list in PLAT-09). `/tmp/platform-golist.txt`. |
| `find . -type f -not -path './.dsh/*' -print0 | sort -z | xargs -0 shasum -a 256 > /tmp/obsidra-platform-baseline.sha256` and after-review equivalent | Baseline 2,635 files; after diff shows concurrent changes by other agents to `README.md`, `docs/*`, `db/rsi_critic.go`, `server/rsi_*.go` (and new RSI test/doc files). **No platform-lane file reviewed changed**, and no workspace file was written by this agent. Diff `/tmp/obsidra-platform-hash.diff`. |

## Blockers / unknowns

- Full `./test.sh`/`go test ./...` was not run (could be mutating/long; other agents were editing the tree concurrently). All full-suite claims are therefore **untested** for this snapshot; targeted tests and no-DSN subset only are verified.
- Archive/delete deadlock (PLAT-02) and archive snapshot race (PLAT-03) are code/lock-order proofs, not runtime reproductions. No test in the repository exercises concurrent archive + delete or concurrent finding PATCH + archive.
- CSRF browser behavior is inferred from CORS/SameSite rules and server httptest proof, not a real browser run. SameSite-by-port/registrable-domain semantics should be browser-confirmed against the target deployment.
- Setup/Docker source-address behavior was not verified against a live container; reverse-proxy path is proven by code because Host is public and UI cannot send a setup-token header.
- Workspace symlink TOCTOU (PLAT-13) is code-only; platform-specific filesystem and agent permission model affect exploitability.
- An incidental outbound pricing-feed fetch from test startup logged `[pricing] feed fetch failed ... context canceled`; no live target or LLM call was used. No network response was relied on.
- Concurrent agents modified non-lane files during the audit (hash diff); concurrent modifications may invalidate doc claims (README was changed after baseline). Platform-lane files were untouched.
- Advisory-lock/TestMain fail-open for `agent/ingest/jsanalysis` was proven for `agent` with an unreachable DSN; other packages' identical code paths were read, not individually executed with unreachable DSN.

## Suggested next steps (priority order)

1. **P1 session security:** add `POST /api/auth/logout` clearing the `obsidra_token` cookie with same Path/SameSite/Secure attrs, invalidate memory token client-side, and add a browser-level test that logout lands/stays on `/login` and `/api/auth/me` returns 401. Consider server-side token revocation for stolen-cookie response.
2. **P1 lock order:** make archive traffic staging take `traffic.LockHostDeletion()` before `CompleteTaskArchivePrepared` (or add `StageDeleteHostsExactForArchiveLocked` and hold wmu through commit/rollback) so archive and delete-with-traffic use one lock order; add a concurrent archive + delete + capture regression test with timeout/deadlock detection.
3. **P1 archive consistency:** fence task-owned mutations during snapshot→compaction (task row lock held from snapshot through compaction, or archive-state rejection for finding/task-row mutators), and add race tests for finding status/severity/name and task scope edits during archive.
4. **P2 CSRF/SSE/CORS:** enforce Origin or CSRF token on cookie POST/PUT/PATCH/DELETE, reject non-JSON content types, replace wildcard credentialed CORS with explicit dev-origin allowlist + `Access-Control-Allow-Credentials`, mint fresh single-use SSE tickets per EventSource connection/reconnect, stop serving legacy `?token=` long-lived JWTs, and narrow `isStreamPath` to actual GET streams (excluding POST cancel).
5. **P2 setup/rotation/cleanup:** add setup-token input/header support to the setup UI and tests for proxied/public Host; make password hash+epoch rotation a single DB transaction; add journal/recovery for task-file delete staging (restore live task files, purge post-commit leftovers) and crash-prefix tests.
6. **P2/P3 integrity gates:** expand CI to cover all packages and DB suites (or documented exclusions), make TestMain fail closed on configured-unreachable DB/lock errors, and make schema checksum mismatch fail startup (done since — see banner; an explicit migration override remains a product choice). Re-run full suite with DSN and record skip counts before making "all packages green" claims.
7. **P3 follow-ups:** fd-based workspace confinement against symlink swaps; outbox idempotency or documented duplicate bound; review setup loopback/Host residual; add logout, CSRF, archive concurrency, crash-recovery, checksum, and stream-path tests.

## Workspace integrity statement

I did not edit, create, delete, or chmod any file under `/Users/bugdotexe/Desktop/obsidra-main`. The only writes were `/tmp/audit-platform.md`, `/tmp/platform_audit_tmp_test.go`, `/tmp/platform-audit-overlay.json`, and `/tmp/platform-*.log`/hash files. The overlay test used `t.TempDir()` for its probe file. Concurrent agents modified `README.md`, `docs/*`, `db/rsi_critic.go`, and `server/rsi_*.go` during the audit; those changes are outside this lane and were not made by this agent.
