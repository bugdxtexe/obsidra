# Verification: Lease-Scoped Browser Takeover

**Feature**: `003-browser-takeover`
**Date**: 2026-12-27 (Asia/Rangoon)
**Scope**: local automated verification, a real local Obscura CDP + Browser-tab click-through against a local sign-in fixture, and mock/proxy gap remediation. No production target, production database, or real third-party credential was used.

## Environment

- Go toolchain: `go1.27.5`; PostgreSQL 16.15 local scratch databases (`obsidra_takeover_verify`, `obsidra_ui_verify`) created for verification and dropped afterward.
- Frontend: local `web/` workspace; `npm run check`, `npm run build:static`, `npx tsc --noEmit`, and all node tests.
- Real engine: OrbStack Docker 29.8.2 + digest-pinned `h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a`, launched by the local Go server with `OBSIDRA_BROWSER_ENGINES=obscura-cdp` and the same digest image.
- Local target fixture: Python `http.server` serving `/tmp/obsidra-login-fixture/index.html` on port 18082; the page has username/password inputs, a Sign in button, and sets `fixture_auth=ok` cookie, `localStorage.fixture_auth=ok`, `sessionStorage.fixture_step=signed-in`, title `Signed in`, and `#signed-in`.
- Local Go server: `go build -tags embedui -o /tmp/obsidra-ui-verify ./cmd/obsidra`, run at `127.0.0.1:18787` with the scratch database and `/tmp/obsidra-ui-data`; Browser-tab automation via `agent-browser` session `takeover-fad6b2a064a9`.
- Automated tests use a scripted CDP fake, fake `browser.LiveController`, fake checkpoint test seam, and disposable PostgreSQL for deterministic coverage; the real-engine click-through below is separate evidence.

## Commands and Fresh Observed Results

| Check | Command | Result |
|---|---|---|
| Go build | `go build ./...` | **PASS**, exit 0 |
| Go vet | `go vet ./...` | **PASS**, exit 0 |
| Full all-package Go tests | `go test ./... -count=1` | **PASS**, exit 0 (all test-bearing packages ok; no test files for `cmd/checkprofile`, `cmd/retro`, `runctx`) |
| Takeover-focused tests with PostgreSQL | `OBSIDRA_PG_DSN=…/obsidra_takeover_verify go test ./browser ./db ./server -run 'Takeover\|LiveControl\|Checkpoint' -count=1 -v` | **PASS**, exit 0 — 13 browser, 6 db, 15 server matched tests passed (including agent-active read-only stream) |
| Race detector | `OBSIDRA_PG_DSN=… go test -race ./browser ./server -run 'Takeover\|LiveControl' -count=1` | **PASS**, exit 0 |
| Frontend lint/check | `cd web && npm run check` | **PASS**, exit 0 — 0 errors (428 pre-existing warnings, 1073 infos; diagnostics limit configured) |
| Frontend typecheck | `cd web && npx tsc --noEmit` | **PASS**, exit 0 |
| Static export | `cd web && NEXT_TELEMETRY_DISABLED=1 npm run build:static` | **PASS**, exit 0 — 39/39 static pages |
| Frontend node tests | `cd web && node --test $(find src -name '*.test.mjs' \| sort)` | **PASS** — 351 tests, 351 pass, 0 fail (includes 4 takeover wire-helper tests and 2 new takeover mock-contract/flow tests) |
| Whitespace | `git diff --check` | **PASS**, exit 0 |

### Fresh PostgreSQL-backed tests observed passing

Browser: `TestManagerCheckpointRetentionPrunesOldest`, `TestManagerCheckpointWritesSequencedPrivateStorageState`, `TestManagerCheckpointsAfterNavigationBatches`, `TestManagerCheckpointsOnTimerWhileSessionIsOpen`, `TestManagerResumeAfterCrashImportsNewestCheckpoint`, `TestManagerResumeSkipsUnreadableCheckpointAndUsesPrevious`, `TestManagerResumeRejectsForeignCheckpointProvenance`, `TestManagerRecoverWithoutSidecarRestartsFromCheckpoint`, `TestManagerCheckpointWithMetaWritesPageURLAndTakeoverProvenance`, `TestManagerRestoreRejectsInvalidCheckpointPageURL`, `TestManagerRestoreNavigatesToCheckpointPageURL`, `TestObscuraCDPLiveControllerCapabilityFrameAndControls`, `TestCheckpointEnvelopeV2RoundTripAndV1Compatibility`.

Database: `TestBrowserTakeoverStateMachineAndAudit`, `TestBrowserTakeoverRestartInterruptsActiveRows`, `TestBrowserTakeoverSanitizeMetadataAndValidation`, `TestBrowserTakeoverConcurrentStartHasSingleController` plus existing checkpoint tests.

Server: `TestBrowserTakeoverStreamAuthPathAndTicketScope`, `TestBrowserTakeoverAgentGateBlocksEveryNonReleasedState`, `TestBrowserTakeoverGateFailsClosedWhenStateCannotBeRead`, `TestBrowserTakeoverHTTPAuthListStatusEventsAndFailurePaths`, `TestBrowserTakeoverActionMetadataAndScopeHelper`, `TestBrowserTakeoverLiveControlEndToEndAndCheckpointRelease`, `TestBrowserTakeoverPauseReleaseResumeRecoveryAndTimeout`, `TestBrowserTakeoverPausedStreamIsViewOnly`, `TestBrowserTakeoverDisconnectAndEngineFailureFailClosed`, `TestBrowserTakeoverCloseLeaseRequiresCheckpoint`, `TestBrowserTakeoverLeaseExpiryAttemptsCheckpointAndBlocksAgent`, `TestBrowserTakeoverAgentActiveStreamIsReadOnly` plus existing checkpoint tests.

## Real Obscura + Browser-tab Click-Through Evidence

1. Created scratch task `1`, exploration `1`, and browser lease `1` (`obscura-cdp`, `owner=browser_session`, `proxy_policy=lab`, active, future expiry) in `obsidra_ui_verify`; `GET /api/tasks/1/browser/leases` returned the lease with `capabilities.storage_state=true`, `capabilities.live_control=true`, `takeover_eligible=true`.
2. `POST /api/tasks/1/browser/leases/1/takeover` returned **HTTP 200** with `takeover.state=operator_controlled`, `controller=obsidra`; Docker container `obsidra-engine-1` started and the real Obscura CDP server was live.
3. Signed into the embedded UI at `http://127.0.0.1:18787/` with the scratch operator password; opened task detail `?id=1` and clicked the **Browser** tab. The tab showed lease #1, engine `obscura-cdp`, status active, controller `obsidra`, state `operator_controlled`, live frame dimensions **1280×720**, `Live`, and audit events `takeover_started` and `control_action`.
4. Used the Browser-tab Navigate control to load `http://host.docker.internal:18082/index.html`; the live view reported title `Operator Sign in Fixture` and URL `http://host.docker.internal:18082/index.html`; the ack said `Last command acknowledged: navigate`.
5. Clicked the rendered username field in the live viewport, entered `operator` through the Type text control; clicked the rendered password field, entered `Fixture-Pass-42` through Type text; clicked the rendered Sign in button. The real page changed to title **`Signed in`** and URL **`http://host.docker.internal:18082/index.html#signed-in`**, proving click/type and live frame update through the operator UI.
6. Clicked **Release & resume** in the Browser tab. UI showed **`Released — checkpoint verified #1; agent resumed`**; audit timeline showed `release_requested`, `checkpoint_verified`, `state_changed`; DB row: `state=released`, `checkpoint_seq=1`, `checkpoint_status=verified`, `end_reason=operator_resume`; lease status remained `active`.
7. Inspected the protected checkpoint `.../checkpoints/1.json` (mode `0600`, directory `0700`): `version=2`, `lease_id=1`, `task_id=1`, `engine=obscura-cdp`, `seq=1`, `page_url=http://host.docker.internal:18082/index.html#signed-in`, `takeover_id=1`, `operator=obsidra`; storage state contained cookie `fixture_auth` for `host.docker.internal` (and an empty localStorage origin list — see limitations).
8. Secret canary scan for `Fixture-Pass-42` in `/tmp/obsidra-ui-server.log`, `/tmp/obsidra-ui-data`, and the audit events API returned **0** matches; the typed password reached the page but was not persisted/audited/logged.

### Real-engine gap found and fixed

The first real-engine attempt failed with `endpoint is unavailable: dial tcp 127.0.0.1:9222: connect: connection refused`: with no shared Docker network, the launcher publishes an ephemeral loopback port, but `engineEndpoint` pre-filled `127.0.0.1:9222`, so the supervisor ignored the launcher-discovered endpoint. Fixed `server/browser_engines.go` to leave `cfg.Endpoint` empty when `OBSIDRA_BROWSER_NETWORK` is unset (the supervisor then adopts `LiveProcess.Endpoint()`); added `TestEngineEndpointLeavesLocalDockerDiscoveryToLauncher`. After the fix, the real engine launched and the full click-through above passed. Shared-network deployments still dial `http://obsidra-engine-<leaseID>:<port>`.

### Agent-active read-only live view

After the initial click-through, the operator UI still showed `Stream closed` for agent-active leases. The stream now opens for an active/degraded, unexpired lease even when there is no takeover row (`takeover: null` state event), streams bounded frames read-only, and rejects any control command with `invalid_state` without calling the engine. The Browser tab opens the WebSocket for `agent_active` as well as `operator_paused`/`operator_controlled`, displays frames read-only with controls locked, and shows `Read-only: watching the agent live. Take over to enable input.` when agent-active. `TestBrowserTakeoverAgentActiveStreamIsReadOnly` verifies state/frame receipt and control refusal with zero engine control actions; fresh Go build/vet/all-package tests, PostgreSQL-backed takeover tests, race tests, frontend check, typecheck, static build, and 351 node tests all pass after this change.

## Mobile-style Browser Console Redesign

The Browser tab was rebuilt to match the mobile Device tab's streaming-console shape: one lease selector and status chip in the header, primary handoff actions and Sync/History/Hide Panel controls, an always-present live stage with pause/resume/reconnect and honest empty/error states, read-only agent-active streaming, a collapsible Controls/Audit/Session side panel, and expired leases grouped under History. Active leases auto-select on load and existing selection is preserved.

Verification after the redesign: `npm run check` exit 0, `npx tsc --noEmit` exit 0, `npm run build:static` exit 0, and `node --test` 351/351 pass. A mock-mode static preview was opened with `agent-browser`: the Browser tab rendered the lease selector (`Lease #317 · obscura-cdp · active · Agent active`), `Take over`, `Pause`, `Sync (1)`, `Hide Panel`, the Live browser stage with `Read-only` and `Reconnecting…` badges, Pause/Reconnect stream controls, and the Controls/Audit/Session side panel. The mock preview's WebSocket is intentionally absent, so the stage showed the honest reconnecting state. The normal (non-mock) build was restored afterward.

## Reverse Proxy and Mock Gap Remediation

- **Nginx/WebSocket**: `README.md` now includes an `http`-context `map $http_upgrade $connection_upgrade`, a regex location for `^/api/tasks/[^/]+/browser/leases/[^/]+/takeover/stream$` with `proxy_http_version 1.1`, `proxy_set_header Upgrade $http_upgrade`, `proxy_set_header Connection $connection_upgrade`, and disables buffering/cache; `docs/browser-takeover.md` documents the same. No nginx binary was available to run `nginx -t` or deploy behind a proxy in this environment.
- **Mock fixtures**: `web/src/lib/mock/handler.ts` now serves takeover lease list/status/events/pause/takeover/release/resume/recover with in-memory state, checkpoint sequence increments, and safe events; `web/src/lib/mock-contract.test.mjs` adds contract coverage for all eight takeover API methods and a full pause → control → release-only → resume → recovery flow. All 351 node tests pass. The live WebSocket is not emulated in mock mode; the Browser tab honestly shows its disconnected/stale state there.

## Success Criteria Mapping

| Criterion | Status | Evidence / remaining gap |
|---|---|---|
| SC-001 — takeover starts and live view enters operator-controlled state within 5s | **PASS (local real Obscura; no stopwatch)** | Real API returned 200 `operator_controlled`; real container and Browser tab live frame 1280×720 loaded and refreshed; exact wall-clock latency was not instrumented. |
| SC-002 — agent actions refused while paused/controlled/releasing; zero interleaving | **PASS at API/DB/gate; real in-flight agent action not directly tested** | `TestBrowserTakeoverAgentGateBlocksEveryNonReleasedState` covers paused/controlled/releasing/interrupted/blocked/released; `TestBrowserTakeoverConcurrentStartHasSingleController`; per-lease mutex serializes agent actions with operator control. |
| SC-003 — verified checkpoint before agent control; restored session/page | **PARTIAL** | Real checkpoint verified cookie `fixture_auth`, page URL `...#signed-in`, takeover_id/operator, mode 0600; release/resume UI showed verified checkpoint #1. Real engine restart restore was not exercised; fake manager restore tests (`TestManagerRestore*`, `TestManagerCheckpointWithMeta*`) pass. Real checkpoint localStorage was empty because the pinned Obscura lacks DOMStorage (existing code explicitly treats cookies as auth state and empty localStorage as expected). |
| SC-004 — checkpoint failure/disconnect/timeout/lease expiry/engine failure/restart never silently resume | **PASS for tested paths** | Fake/DB tests: checkpoint failure → blocked; disconnect → paused after checkpoint; idle/max timeout → paused; engine failure → blocked on checkpoint failure; lease expiry → released row while expired lease gate refuses agent; restart → interrupted. Real engine failure/restart was not separately driven. |
| SC-005 — auth/cross-task/expired/unauthorized refusals leave state unchanged | **PASS** | 401 unauthenticated, 404 cross-task, DB cross-task/expired/awaiting-approval/ineligible errors, second-operator conflict, paused view-only control rejection, out-of-scope navigation negative ack without engine call. Single operator identity model (one JWT subject). |
| SC-006 — audit every transition/lifecycle with actor/task/lease/prior/new/reason/outcome | **PASS for implemented paths** | DB/HTTP/WS tests plus real UI audit timeline (`takeover_started`, `control_action`, `release_requested`, `checkpoint_verified`, `state_changed`). |
| SC-007 — complete real human-gated sign-in/CAPTCHA/MFA/payment and resume without exporting credentials | **PARTIAL** | Real Obscura + real Browser-tab click/type completed a local username/password sign-in fixture and resumed after verified checkpoint. No real third-party CAPTCHA, MFA, or payment provider/account was used; those provider-specific flows remain unverified. |
| SC-008 — canary secrets never in audit/logs/UI history/non-protected metadata while reaching page | **PASS (real UI canary + tests)** | `Fixture-Pass-42` reached the real fixture page; scan of server log, data tree, and audit events returned 0 matches; UI audit timeline showed no text; DB/WS canary tests and metadata sanitizer pass. Protected checkpoint contains auth cookie, as intended. |
| SC-009 — pause/resume/release reflected in operator and agent status within 3s | **PASS in API/UI tests** | API returns authoritative state immediately; WS pushes state; Browser tab polling set to 2s; real UI showed Released/checkpoint verified immediately after release; agent `browser_session status` fields covered by code/tests (not called via a live agent run in the UI session). |
| SC-010 — UI reports connection loss/engine failure/stale/checkpoint failure/timeout honestly within 5s | **PARTIAL (local UI live; failure states via fake WS/helper tests)** | Browser tab real live view rendered/updated; stale/disconnected overlay and reconnect logic built and parser-tested; fake WS tests cover engine failure/disconnect/timeout; no real browser network-drop timing measurement. |

## Known Limitations / Not Run

- **External human-gated providers**: no real third-party CAPTCHA, MFA, or payment/3-D Secure provider/account was exercised; SC-007 remains partial. The local sign-in fixture proves the real-engine + real-UI takeover path, not provider-specific behavior.
- **Real engine restart restore**: killing the local `obsidra-engine-1` container and immediately re-taking over returned `lease already holds a supervised session`; the real restart-from-checkpoint path was not completed. Checkpoint restore is covered by the browser manager's fake-session tests; the real checkpoint capture itself is verified above.
- **Pinned Obscura DOMStorage**: real checkpoint captured the authentication cookie and page URL but localStorage was empty because pinned Obscura lacks the DOMStorage domain (the existing backend records this honestly and treats cookies as the auth state).
- **Reverse proxy**: README/docs nginx WebSocket upgrade config is updated, but no nginx instance was available to run `nginx -t` or exercise the WebSocket through a proxy.
- **Mock mode**: takeover HTTP fixtures/flows are covered by node tests; the WebSocket live view is not emulated in mock mode and the Browser tab shows its honest disconnected/stale state.
- **Read-only live view E2E**: the new agent-active read-only stream is covered by a real PostgreSQL/WebSocket server test and frontend typecheck/build; it was not re-clicked through in the real-Obscura UI session after the change (the earlier real-Obscura UI click-through covered takeover/pause/control/release).
- **Single operator identity**: existing auth has one operator JWT subject (`obsidra`); second-controller conflict is enforced/tested with distinct operator strings at store level, not two real logged-in accounts.
- **Live frame format**: bounded PNG base64 JSON; UI parser also accepts JPEG/WebP; no JPEG negotiation.
- **Close lease**: optional `close_lease` on release closes engine/releases lease after verified checkpoint; API-tested, not a dedicated Browser-tab button. Agent `browser_session close` is refused while a takeover row is active.
- **Deployment**: feature commit `3882e60` was pushed to `origin/main` and deployed to `research` (`obsidra-obsidra-1`); see Deployment Record below. The push fast-forwarded `origin/main` from `7e3d3a1` and also carried the pre-existing local commit `5d1414a` (`fix(stealth): remove ARTEX detection signatures`, authored by another local committer) that was already on `main`; no unrelated working-tree changes were staged by this feature.

## Deployment Record

- **Feature commit**: `3882e60 feat(browser): add lease-scoped operator takeover`; pushed to `origin/main` (`7e3d3a1..3882e60`).
- **Deploy command**: `./scripts/deploy-remote.sh dist/obsidra-linux-amd64/obsidra` after `OBSIDRA_SKIP_FRONTEND=1 OBSIDRA_SKIP_NPM_CI=1 ./build.sh --target linux/amd64` with the freshly built static frontend synced to the ignored embed directory.
- **Deployed binary SHA-256**: `223457df4516a0be7e2c729c41384a5c0a281f5dfe58747e767b94d2bb2dc3f4` (matches local binary).
- **Remote verification**: `GET http://127.0.0.1:9087/api/health` returned `{"ok":true,"service":"obsidra","version":"backup-pre-thread-index-20261225-26-g3882e60-dirty"}`; remote `/app/obsidra` hash matches; remote PostgreSQL has `browser_takeovers` and `browser_takeover_events`; backup path `/home/research/obsidra-incoming/obsidra.backup-20261227T092159Z`; deploy script reported health 200.
- **Note**: the binary version suffix is `dirty` because pre-existing unrelated working-tree test/bench changes were present; only feature files were committed and the deployed binary was built from `3882e60` production sources.

## Cleanup

Scratch databases `obsidra_takeover_verify` and `obsidra_ui_verify` were dropped after verification; local Go server, fixture server, browser session, and real engine container were stopped/removed; OrbStack was returned to its prior stopped state. Temporary logs and the embedded staging copy under ignored `server/webui/dist` are not committed. Pre-existing unrelated working-tree changes outside this feature were left untouched.
