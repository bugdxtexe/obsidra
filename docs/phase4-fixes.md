# Phase 4 — deterministic fixes and fault-injection tests

> **Historical record (2026-12-15).** Commit `4a0e61f` was pushed but not deployed
> while the Hard arena baseline (task 81) was running. Task 81 ended at 03:13:19 UTC
> on 2026-12-15; the "not deployed" notes below describe that moment only. This is
> not a current deployment instruction or a statement about live server state. All
> figures below are raw DB/log reads from `research` at 2026-12-15 00:55 UTC unless
> marked earlier.

## 1. Duplicate gate across vulnerability classes

**Evidence**
- `findings` 273–275: `#274 task 78 auth-bypass confirmed` and `#275 task 78
  jwt-weakness duplicate→#273 task 76`. Both describe the same partner-API v1
  JWT alg-confusion root cause; the old `canonical.VulnClass != f.VulnClass`
  gate (`server/triage_tools.go:167`) refused linking them, so one survived as
  a separate confirmed finding and the other became a duplicate of another
  task's report.
- Historical duplicates with no canonical: 9/22 `duplicate_of IS NULL` rows
  (older rows); current direct DB path also allowed `status='duplicate'` with
  `duplicate_of=0`.

**Fix**
- `validateDuplicateRelationship` (`server/triage_gates.go`): same class always
  allowed; cross-class allowed only with a shared asset id, shared normalized
  endpoint/host path, or ≥2 overlapping non-generic root-cause mechanism tokens
  (e.g. `hs256`, `pem`, `confusion`); unrelated cross-class findings refused
  with a specific reason. Tool descriptions updated.
- `db.SetFindingTriageWithEvidence` rejects `duplicate` with `duplicate_of<=0`.

**Tests**: `TestValidateDuplicateRelationshipAcrossClasses` (same-class,
#274↔#275 fixture, shared asset, unrelated XSS/IDOR refusal, self, nil);
`db` duplicate-cycle tests.

## 2. Triage latency / permanently pending findings

**Evidence**
- Scheduler state `triage_stale_recovery_attempts`: `142: {"n":2,...}` — stale
  lane `MaxAttempts=2` was exhausted and finding `#142` stayed `pending` for
  10,819 minutes (7.5 days) because the recovery path only `continue`d on
  exhausted marks.
- Recent triage latencies: #273 47m, #274 39m, #275 16m, #276 19m, #278 19m
  (recovery attempts `n=1..2` in `triage_recovery_attempts`); four findings were
  still pending at task ends before recovery fired.

**Fix**
- `db.MarkStuckPendingFindingNeedsReview` guarded transition `pending →
  needs_review` (`triage_actor='scheduler'`, event audit, status notification).
- `Scheduler.recoverTriageWindow` now routes a finding to `needs_review` once
  its lane's attempts are exhausted instead of skipping it forever; a late
  triager verdict still wins because the DB transition requires `pending`.

**Tests**: `TestMarkStuckPendingFindingNeedsReview` (status/actor/reason/event,
second call loses, pending query excludes it); `TestTriageRecoveryExhaustionMoves
StuckPendingToNeedsReview` (scheduler sweep, second sweep no-op).

## 3. Hunt-board dead lane

**Evidence** (`llm_usage`, `worker='hunt-board'`): 7,128 calls, 5,699 `error`
(80.0%); dominant mode `60db — Qwen4 35B Cyber (max)` 3,881 errors, `60db —
Vyas (seat B)` 1,157 errors, recovered DeepSeek 536 errors. Container logs show
`openai: status 409 ... machine_locked ... All 1 60db Token Factory seat is in
use on other machines ... seat frees after 15 idle minutes`. Auto pass queued 2
programs every ~20m and every queued program hit the same locked seat.

**Fix** (`server/programinsights.go`)
- seat-lock (`machine_locked` / `seat is in use`) → 15m provider cooldown;
  quota exhaustion → 5m; cooldown drops remaining queued jobs immediately,
  `afterPollRound` skips while paused, manual `analyze`/`generate` return 429
  with until+reason, `status` exposes `paused` + `cooldown_until`; a successful
  call clears the cooldown.

**Tests**: `TestInsightSeatLockPausesQueueDropsAndRecovers` (1 call then
cooldown, manual 429, auto skipped at +10m, recovery after 21m + verdict),
`TestInsightSeatLockDropsRemainingQueuedJobs` (≤2 worker calls, queued programs
counted failed).

## 4. Error contracts

### prove_goal
**Evidence**: all-time `tool_result` `prove_goal`: 202 errors / 222 calls
(91.0%). Task 80 planner call: `finding 24037 cannot close goal 24015 (traffic
capture verification is unavailable (fail-closed))`. Root cause: only the
separate task registry received `SetTrafficURLResolver`; `NewToolSet` used by
worker/planner left both `trafficProofChecker` and `trafficURLResolver` nil, so
any finding with bound traffic failed closed.

**Fix**: `agent.SetDefaultTrafficURLResolver`; `NewToolSet` inherits it;
`server.wireTrafficURLResolver` installs the live `trafficURLResolverFor`
resolver into the default seam.

**Tests**: `TestDefaultTrafficURLResolverReachesNewToolSets` (planner/worker/
orchestrator tool sets resolve an exchange, missing id false, explicit override
still wins).

### obsidra_test_account
**Evidence**: all-time 957 errors / 4,319 calls (22.2%). Activity rows for
failed calls were the input echo (`{"action":"register","host":"..."}`), with
no error message: account capture replaced every output with secret-free
metadata even when `IsError` was true.

**Fix**: `agent.accountToolResultCapture`: error results keep the redacted
outbound text (account secrets replaced with `[OBSIDRA_TEST_ACCOUNT_SECRET_NOT_RECORDED]`);
successful outputs remain metadata-only.

**Tests**: `TestAccountToolErrorResultKeepsRedactedMessage` (message + host
survive, cookie/password redacted, no input echo; success remains metadata).

### add_hint / hint IDs
**Evidence**: recent tasks 74–81: 44 `add_hint` errors / 146 calls (30.1%),
mostly `text is N runes: gist must be ≤280 runes; move the rest into the detail
field` (all-time 90/2,361); long briefs were dropped on the floor.

**Fix**: `foldHintGist` preserves the full original brief in `payload.detail`
and turns the gist into a ≤280-rune single line (ellipsis) instead of rejecting;
tool description documents folding. `evidence_hint_id` errors now name the
numeric hint node id returned by `add_hint` and distinguish intent/finding/asset
id spaces.

**Tests**: `TestAddOneHintRejectsBadGistBeforeWrite` (empty rejected; fold
behavior), `TestAddHintToolDetailFieldAndFolding` (multiline hint written,
single-line gist ≤280, full detail preserved), `TestValidateGistTable`.

## 5. Task status

**Evidence**: task 81 running (bound traffic, activity, LLM usage flowing) had
`status='created'` in `tasks` while `first_run_at=23:12:24` and
`deadline_at=03:12:24`; tasks 78/79/80 only showed terminal status. Schema note
said DB rows stay `created` until terminal; external observers/bench drivers saw
the wrong state, and `active_since` stayed NULL so active_seconds never accrued.

**Fix**: `db.StampFirstRun` sets non-terminal status to `running`, initialises
`active_since`, keeps clock idempotence, and never regresses a terminal status;
`Manager.StampTaskFirstRun` mirrors `running` on the live handle.

**Tests**: `TestStampFirstRunMarksTaskRunningAndNeverRegressesTerminal`
(created→running, first_run/deadline/active_since set, idempotent deadline,
terminal guard stays done after late stamp).

## 6. Capture drops

**Evidence**: one long run produced 54,646 `[traffic] recording dropped (queue
full): METHOD URL` log lines (per-exchange logging on a full 2,048-slot queue;
URL query strings also logged).

**Fix**: `Traffic.noteQueueDropLog` aggregates drops into at most one line per
10s carrying the count since the previous report and only `host/path` (query
omitted); `recordFailures` still counts every drop and recording health still
shows failures/last error.

**Tests**: `TestQueueFullDropLogIsAggregatedAndQueryFree` (2 reports for 7
drops: 1 then 6; query secret absent; host/path present);
`TestSinkEnqueueDropsWhenQueueFull` continues to pin non-blocking drop counting.

## Test runs (local Postgres `obsidra_wc_test`)

- `go test ./agent -count=1` — pass (39.9s)
- `go test ./traffic -count=1` — pass (15.4s)
- `OBSIDRA_PG_DSN=... go test ./db -count=1` — pass (28.6s)
- `go test ./server -run 'TestTaskAdmission|TestStampFirstRun|TestTriage|TestFinding|TestInsight'` — pass
- `go test ./server -run 'TestCold|TestSecond|TestInsightSeatLock|TestTriageRecoveryExhaustion|TestValidateDuplicate'` — pass
- `go vet ./db ./agent ./server ./traffic` — clean

At the time of this pass this was not deployed; baseline task 81 was still
running on live server `d3a7411`. This is historical and does not describe
current deployment state.
