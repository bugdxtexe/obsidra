# Browser Session Cleanup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop browser engines and release browser leases when a task ends or pauses, and when a browser session has been idle for ten minutes, without disturbing operator takeovers or active live viewers.

**Architecture:** In-memory per-lease activity timestamps sit beside the browser takeover runtime; a small cleanup module scans non-terminal leases, takes each lease's existing operation lock, re-checks eligibility, stops the supervised engine, and only then marks the lease `released` with an explanatory `last_detail`. Terminal/pause hooks trigger prompt cleanup, while the periodic browser reaper retries and handles idle grace periods.

**Tech Stack:** Go server package, PostgreSQL-backed browser stores, existing `browser.Supervisor`/session stack, Go integration tests with the browser E2E and takeover HTTP fixtures.

**Spec:** `docs/superpowers/specs/2026-12-29-browser-worker-cleanup-design.md`

**Execution method:** Native, in-session implementation (the operator approved implementation directly after approving the design).

## Global Constraints

- Idle timeout env: `OBSIDRA_BROWSER_IDLE_TIMEOUT`, default `10m`; invalid or non-positive Go durations are ignored.
- Periodic browser reaper cadence remains two minutes; effective idle close is timeout plus at most one sweep.
- Do not change browser lease TTL, takeover idle/max timing, delete/archive teardown, cloud egress, or database schema.
- Never tear down a lease with a non-released takeover row; never block task-end/pause cleanup for an open read-only live stream, but do block idle cleanup for an open stream.
- Successful cleanup marks the lease `released`; engine teardown failure leaves it non-terminal for the next sweep. Never delete profiles, checkpoints, evidence, or approval rows.
- Tests must be deterministic (no sleeping ten minutes), restore package-level test vars/seams, and run with a disposable PostgreSQL DSN when DB-backed.

## Review Focus

1. **Task resumed/revived before async cleanup runs:** the cleanup must re-check current task state under the lease lock and leave an active lease alone if the task is running again.
2. **Active operator takeover on a stopped or idle lease:** cleanup must skip the lease, then close it on the next sweep after the takeover releases.
3. **Operator watching an agent-active live stream:** idle cleanup must skip the lease while the stream is open, and opening the stream must refresh the idle clock.
4. **Abandoned worker still polling `status`:** status reads must not renew the idle clock, so the session still closes after the idle grace period.
5. **Engine teardown failure:** the lease must remain active/non-terminal when stop fails, then be released on a retry after the failure clears.

---

### Task 1: Activity clock and idle browser cleanup

**Files:**
- Create: `server/browser_cleanup.go`
- Create: `server/browser_cleanup_test.go`
- Modify: `server/browser_takeover.go` (runtime activity map/methods, env application)
- Modify: `server/browser_tools.go` (activity touch points in open, session actions, close)

**Interfaces:**
- Consumes: `browserSessionStack`, `browserTakeoverRuntime.leaseLock`, `BrowserLeases()`, `browserLeaseRowWhere`, existing takeover/stream state.
- Produces:
  - package vars `browserIdleTimeout = 10 * time.Minute`, `browserCleanupNow = time.Now`, `envBrowserIdleTimeout = "OBSIDRA_BROWSER_IDLE_TIMEOUT"`, `applyBrowserCleanupEnv()`
  - constants `browserCleanupReasonTaskEnded = "closed because task ended"`, `browserCleanupReasonTaskPaused = "closed because task paused"`
  - `func (rt *browserTakeoverRuntime) touchLease(leaseID int64)`, `leaseLastActive(leaseID int64) (time.Time, bool)`, `forgetLease(leaseID int64)`
  - `func (s *Server) sweepBrowserCleanup() []int64`
  - `var browserCleanupStopLease = func(s *Server, ctx context.Context, leaseID int64) error { return s.stopBrowserLeaseEngine(ctx, leaseID) }`

- [ ] **Step 1: Write the failing idle-cleanup tests**

Add a test helper and two tests in `server/browser_cleanup_test.go`:

```go
func pinBrowserCleanupClock(t *testing.T) *time.Time {
    t.Helper()
    prevNow, prevIdle := browserCleanupNow, browserIdleTimeout
    t.Cleanup(func() { browserCleanupNow, browserIdleTimeout = prevNow, prevIdle })
    now := time.Now()
    browserCleanupNow = func() time.Time { return now }
    browserIdleTimeout = 10 * time.Minute
    return &now
}
```

`TestBrowserCleanupIdleReleasesLeaseAndStopsEngine`:
- `skipBrowserSessionDB(t)`, `fixture := newBrowserE2EFixture(t)`, `clock := pinBrowserCleanupClock(t)`.
- `leaseID, pid := openLiveEngine(t, fixture)`; advance `*clock` by `browserIdleTimeout + time.Second`; call `cleaned := fixture.server.sweepBrowserCleanup()`.
- Assert `cleaned` contains `leaseID`; `fixture.leaseRow(t, leaseID)` returns status `"released"`; query `last_detail` and assert it contains `"browser inactivity"`; `waitProcessGone(t, pid)`; assert the engine session's `closed` flag is true.

`TestBrowserCleanupIdleHonorsRecentActivityAndStatusPolling`:
- Open a live lease with `pinBrowserCleanupClock`.
- Advance the clock five minutes, call `fixture.call` with `{"action":"navigate","lease_id":<id>,"url":<fixtureURL("/login")>}`; assert it succeeded and touched the clock.
- Advance the clock to `browserIdleTimeout - time.Minute` after that action; `sweepBrowserCleanup()` must return no ids and the lease must remain `"active"`.
- Advance past the idle timeout, call `fixture.call` with `{"action":"status","lease_id":<id>}` (must succeed), then `sweepBrowserCleanup()` must contain the lease id, status must become `"released"`, and the engine process must be gone.

- [ ] **Step 2: Run the new tests to verify failure**

Run with the disposable test DB (`go test ./server -run 'TestBrowserCleanupIdle' -count=1`). Expected: compile failure for missing `browserCleanupNow`, `browserIdleTimeout`, and `sweepBrowserCleanup`.

- [ ] **Step 3: Implement the cleanup runtime and idle path**

In `server/browser_cleanup.go`:
- Define the config constants/vars, parse `OBSIDRA_BROWSER_IDLE_TIMEOUT` with `time.ParseDuration`, accepting only positive values; call `applyBrowserCleanupEnv()` beside `applyBrowserTakeoverEnv()` in `takeoverRuntime()`.
- Define `browserCleanupCandidate {id, taskID int64; taskStatus string; taskPaused bool}` and scan:
  `SELECT l.id, l.task_id, COALESCE(t.status,''), COALESCE(t.paused,false) FROM browser_leases l LEFT JOIN tasks t ON t.id=l.task_id WHERE l.status NOT IN ('expired','released','failed') ORDER BY l.id`.
- `sweepBrowserCleanup()` runs one bounded cleanup pass (context background; 30s overall budget, 10s per engine close) and returns successfully cleaned lease ids:
  - Evaluate candidates using current task state: paused → `browserCleanupReasonTaskPaused`; `pgdb.IsTerminal(status)` → `browserCleanupReasonTaskEnded`; otherwise idle only when the lease has a recorded activity time at least `browserIdleTimeout` old. Idle detail is `fmt.Sprintf("closed after %s of browser inactivity", browserIdleTimeout)`.
  - For each candidate, acquire `s.takeoverRuntime().leaseLock(id)`, re-read the lease with `browserLeaseRowWhere("WHERE id=$1", id)`, skip missing/terminal leases and leases past `expires_at` (the TTL reaper owns those), re-check the task state, then call `browserCleanupStopLease`.
  - `stopBrowserLeaseEngine(ctx, leaseID)` uses `browserSessionStackOf()`: close the cached handle (`closeSession`), close the supervisor lease (`sup.CloseLease`), and when the supervisor does not track the lease attempt `removeOrphanBrowserEngines([]int64{leaseID})`. A stack/session/supervisor error is returned; do not hide it.
  - Only after stop succeeds, mark the lease with `BrowserLeases().SetStatus(id, pgdb.BrowserLeaseStatusReleased, detail)`; log and leave non-terminal on error; on success call `forgetLease(id)` and log `[browser] cleanup lease=... task=... reason=...`.
- In `server/browser_takeover.go`, add the `leaseActivity` map guarded by `rt.mu` on `browserTakeoverRuntime`, implement the three methods, and make `touchLease` use `browserCleanupNow()`.
- Refresh activity at lease open (`browserSessionOpenLease`), and at the top of each locked `browser_session` action with a `lease_id` except `status`; forget activity after an agent `close` releases the lease.

- [ ] **Step 4: Run focused tests and verify pass**

Run `go test ./server -run 'TestBrowserCleanupIdle' -count=1 -v`. Expected: both tests PASS.

- [ ] **Step 5: Commit**

```bash
git add server/browser_cleanup.go server/browser_cleanup_test.go server/browser_takeover.go server/browser_tools.go
git commit -m "feat(browser): release idle browser sessions"
```

---

### Task 2: Task terminal and pause cleanup hooks

**Files:**
- Modify: `server/server.go` (`onTaskTerminal` callback)
- Modify: `server/task_control.go` (pause completion hook)
- Modify: `server/browser_cleanup.go` (task-filtered cleanup entry point)
- Modify: `server/browser_cleanup_test.go`

**Interfaces:**
- Consumes: Task 1 cleanup scan/close helpers and activity clock.
- Produces: `func (s *Server) cleanupStoppedTaskBrowserSessions(taskID string) []int64`; terminal hook starts it asynchronously; pause starts it after the pause commits.

- [ ] **Step 1: Write the failing hook tests**

Add `server/browser_cleanup_test.go` tests using `newQuietServer` (the production `Server.New` path, with canceled service context):

`TestBrowserCleanupTaskHooksReleaseBrowserLeases`:
- Create a manager/server with `newQuietServer(t, m, tempdirs...)`; create a terminal task and a paused task with `m.CreateTask`; insert one active `browser_leases` row per task (owner `browser_session`, `expires_at = now() + interval '1 hour'`, temp artifact root).
- Call `m.SetTaskStatusGuarded(task1.ID, "done")`; poll briefly until lease 1 is `"released"` and assert its `last_detail` equals `"closed because task ended"`.
- Call `s.applyTaskControlWithOptions(task2, "pause", nil, false)`; poll until lease 2 is `"released"` and assert its `last_detail` equals `"closed because task paused"`.

`TestBrowserCleanupTaskHookSkipsResumedTask`:
- Create a task and active lease via the quiet-server fixture; call `m.ApplyTaskPause(task.ID)` and then update the task row to `status='running', paused=false` to simulate a resume before the async cleanup runs.
- Call `s.cleanupStoppedTaskBrowserSessions(task.ID)`; assert it returns no ids and the lease remains `"active"`.

- [ ] **Step 2: Run the hook tests to verify failure**

Run `go test ./server -run 'TestBrowserCleanupTask' -count=1 -v`. Expected: terminal/pause hook tests fail because leases stay active; resume test fails to compile because the entry point is missing.

- [ ] **Step 3: Implement the hooks and task-filtered cleanup**

- In `server/server.go`, change the terminal callback to launch both existing mobile-lease release and `go s.cleanupStoppedTaskBrowserSessions(taskID)`.
- In `server/task_control.go`, after `ApplyTaskPause` succeeds, start `go s.cleanupStoppedTaskBrowserSessions(t.ID)` regardless of `keepMobileLeases` (that flag remains mobile-only).
- Add `cleanupStoppedTaskBrowserSessions(taskID string) []int64`: parse and validate the numeric id, scan only that task's non-terminal leases, and run the same locked per-lease evaluator with idle disabled. The evaluator re-checks the task row under the lease lock; a task that is running and not paused is skipped, which handles the resume race.

- [ ] **Step 4: Run hook and idle tests**

Run `go test ./server -run 'TestBrowserCleanup' -count=1 -v`. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add server/server.go server/task_control.go server/browser_cleanup.go server/browser_cleanup_test.go
git commit -m "feat(browser): clean up sessions when tasks end or pause"
```

---

### Task 3: Takeover, live-stream, and teardown-failure protection

**Files:**
- Modify: `server/browser_cleanup.go` (takeover/stream guards, stop-failure retry)
- Modify: `server/browser_takeover.go` (stream-open/release activity, close cleanup)
- Modify: `server/browser_cleanup_test.go`
- Modify: `server/browser_takeover_ws_test.go` (release clock test; existing fixture)

**Interfaces:**
- Consumes: Task 1/2 cleanup evaluator, `BrowserTakeovers().ActiveForLease`, `browserTakeoverRuntime.hasStream`, `browserCleanupStopLease` seam.
- Produces: cleanup evaluator skips any lease whose `ActiveForLease` row exists; idle path also skips `rt.hasStream(id)`; `streamOpened` refreshes activity; `browserTakeoverReleaseLocked` touches the lease when a handoff becomes `released` without closing, and forgets it when closing.

- [ ] **Step 1: Write the failing protection tests**

In `server/browser_cleanup_test.go`:

`TestBrowserCleanupProtectsTakeoverUntilReleased`:
- E2E fixture + pinned clock; `leaseID, pid := openLiveEngine(t, fixture)`.
- Start a paused takeover via `BrowserTakeovers().Start(ctx, leaseID, fixture.taskID, "obsidra", pgdb.BrowserTakeoverPaused, 15*time.Minute, time.Hour)`; mark the task terminal with `fixture.manager.SetTaskStatusGuarded(fixture.taskRef, "done")`.
- Call cleanup; assert no ids, lease `"active"`, and `pid` still alive.
- Release the takeover through the store (`BeginReleaseAs` then `FinishRelease` to `BrowserTakeoverReleased`); call `fixture.server.sweepBrowserCleanup()`; assert lease becomes `"released"` and `waitProcessGone(t, pid)`.

`TestBrowserCleanupIdleSkipsOpenLiveStreamAndStreamOpenRenewsClock`:
- E2E fixture + pinned clock; open live lease. Advance clock one minute; `fixture.server.takeoverRuntime().streamOpened(leaseID)`.
- Assert `leaseLastActive(leaseID)` equals the pinned clock value.
- Advance to `browserIdleTimeout - time.Second` from stream open; sweep must return no ids and the lease/still-live process remain.
- `streamClosed(leaseID)`, advance past the idle timeout, sweep must release the lease and stop the engine.

`TestBrowserCleanupTeardownFailureRetriesAndKeepsLease`:
- E2E fixture + pinned clock; open live lease; advance past idle timeout.
- Replace `browserCleanupStopLease` with a function returning `errors.New("simulated teardown failure")`, restoring it via `t.Cleanup` or explicit defer.
- Sweep must return no ids, leave the lease `"active"`, and leave the process alive. Restore the seam, sweep again; the lease becomes `"released"` and the process is gone.

In `server/browser_takeover_ws_test.go`:

`TestBrowserTakeoverReleaseRefreshesActivityClock`:
- `newBrowserTakeoverFixture(t)`; set `rt.testCheckpoint` to return `7, nil`; pin `browserCleanupNow` with `pinBrowserCleanupClock`.
- Start a paused takeover for `f.lease` owned by `obsidra`; advance the pinned clock 30 minutes; POST `f.leasePath("/resume")` with `{}`; expect 200.
- Assert `rt.leaseLastActive(f.lease)` exists and equals the current pinned clock.

- [ ] **Step 2: Run the protection tests to verify failure**

Run `go test ./server -run 'TestBrowserCleanupProtectsTakeoverUntilReleased|TestBrowserCleanupIdleSkipsOpenLiveStreamAndStreamOpenRenewsClock|TestBrowserCleanupTeardownFailureRetriesAndKeepsLease|TestBrowserTakeoverReleaseRefreshesActivityClock' -count=1 -v`. Expected: takeover/stream/failure tests fail until guards/touch/seam behavior are complete.

- [ ] **Step 3: Implement the guards and activity hooks**

- In `cleanupOneBrowserLease`, query `BrowserTakeovers().ActiveForLease(ctx, id)` after re-reading the lease; any non-nil row (paused, controlled, releasing, interrupted, or blocked) skips cleanup. Treat lookup errors as fail-closed skips with a log.
- In the idle branch, skip when `rt.hasStream(id)` is true; missing activity remains a skip.
- In `streamOpened`, record the lease activity as now; in `browserTakeoverReleaseLocked`, call `touchLease(leaseID)` on the successful released-without-close branch and `forgetLease(leaseID)` after successful closeLease release. Preserve all existing checkpoint and fail-closed transition behavior.
- The cleanup evaluator already calls `browserCleanupStopLease`; a returned error must log, leave the row untouched, and let the next sweep retry.

- [ ] **Step 4: Run the protection tests and existing takeover tests**

Run `go test ./server -run 'TestBrowserCleanup|TestBrowserTakeoverReleaseRefreshesActivityClock|TestBrowserTakeoverLiveControlEndToEndAndCheckpointRelease|TestBrowserTakeoverPauseReleaseResumeRecoveryAndTimeout' -count=1 -v`. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add server/browser_cleanup.go server/browser_takeover.go server/browser_cleanup_test.go server/browser_takeover_ws_test.go
git commit -m "fix(browser): protect takeovers and live streams during cleanup"
```

---

### Task 4: Periodic reaper integration, documentation, and final verification

**Files:**
- Modify: `server/browser_tools.go` (extract/test one reaper pass that runs TTL reap, cleanup sweep, orphan cleanup)
- Modify: `server/browser_cleanup_test.go` (reaper integration test)
- Modify: `docs/browser-takeover.md` (cleanup behavior and env var)

**Interfaces:**
- Consumes: `sweepBrowserCleanup()`, `reapExpiredBrowserLeases()`, existing `removeOrphanBrowserEngines`.
- Produces: `func (s *Server) reapOrphanBrowserEnginesOnce()`; `reapOrphanBrowserEnginesLoop()` invokes it every two minutes.

- [ ] **Step 1: Write the failing reaper-integration test**

Add `TestBrowserCleanupRunsFromPeriodicReaper` in `server/browser_cleanup_test.go`: E2E fixture with pinned clock and live lease; advance past idle timeout; call `fixture.server.reapOrphanBrowserEnginesOnce()`; assert lease `"released"`, detail contains `"browser inactivity"`, and `waitProcessGone` for the engine pid.

- [ ] **Step 2: Run it to verify failure**

Run `go test ./server -run 'TestBrowserCleanupRunsFromPeriodicReaper' -count=1 -v`. Expected: compile failure because `reapOrphanBrowserEnginesOnce` does not exist.

- [ ] **Step 3: Extract the reaper pass and document**

- In `server/browser_tools.go`, move the existing `reap` closure body into `reapOrphanBrowserEnginesOnce()`; call `s.reapExpiredBrowserLeases()`, then `s.sweepBrowserCleanup()`, then the existing expired-row orphan cleanup. Have the loop call this method on its two-minute ticker (and once before the loop).
- In `docs/browser-takeover.md`, add a short **Cleanup** section: task terminal/pause closes eligible leases; idle cleanup defaults to 10 minutes via `OBSIDRA_BROWSER_IDLE_TIMEOUT`; active takeovers and open live viewers are protected; leases close as `released` with a `last_detail` reason and artifacts are retained.

- [ ] **Step 4: Run the full relevant verification**

Use a disposable PostgreSQL DB and run:

```bash
export OBSIDRA_PG_DSN='postgres://bugdotexe@localhost:5432/obsidra_review_browser_cleanup_20261229?sslmode=disable'
go test ./server -run 'TestBrowserCleanup|TestBrowserLeaseTTLIsEnforcedAndReaped|TestBrowserTakeover|TestDeleteTaskStopsTheBrowserEngine|TestCloseTaskEnginesStopsTheBrowserEngine|TestSetTaskStatusGuardedInvokesTerminalHook' -count=1
go test ./server -run '^TestNonexistent$' -count=1
```

Expected: all selected tests PASS, and the compile-only command exits 0. Also run `git diff --check` and `gofmt -l` on changed Go files.

- [ ] **Step 5: Commit**

```bash
git add server/browser_tools.go server/browser_cleanup_test.go docs/browser-takeover.md
git commit -m "feat(browser): run cleanup from the periodic browser reaper"
```

---

## Self-review notes

- Spec coverage: task terminal/pause hooks (Task 2), idle timeout/config (Task 1), operator takeover protection (Task 3), live-stream protection (Task 3), fail-closed retry (Tasks 1/3), reaper integration and docs (Task 4), no schema/artifact deletion (Global Constraints).
- Type consistency: `browserCleanupStopLease` is defined in Task 1 and used by the evaluator and retry test; `reapOrphanBrowserEnginesOnce` is defined only in Task 4, so Task 3's takeover test uses `sweepBrowserCleanup()` and stays independent.
- Test-step scan: each task names its exact tests and expected pass/fail state; no task relies on unspecified cleanup helpers.
