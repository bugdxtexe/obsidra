# Obsidra — RSI budgets and operations lane audit

- Date: 2026-12-18 (Asia/Rangoon); repo read at `/Users/bugdotexe/Desktop/obsidra-main`
- Mode: **read-only** (no workspace edits, no live targets, no real LLM calls, no production data). Disposable scratch PostgreSQL databases only.
- Lane: RSI budgets/reservations, value-of-information/experiments, task/evaluation feedback (non-skill), alerts, schedules, metrics/KPIs, automation pause, audit/ops reporting.
- Evidence: current source read directly; existing targeted Go tests run; throwaway overlay tests kept under `/tmp/audit-tests/` (mapped into packages with `go test -overlay`; no test files were added to the workspace).
- Severity scale used here: **P0** critical gate/data compromise; **P1** high (core budget/feedback guarantee bypass); **P2** medium correctness/reliability defect with clear reproduction; **P3** low/edge/doc/audit-completeness/hardening. No P0 was found.

## 1. Scope and files reviewed

Production code:
- `db/rsi_budget.go` (full), `db/rsi_experiments.go` (full), `db/rsi_feedback.go` (full), `db/rsi_ops.go` (full), `db/rsi_settings.go`, `db/rsi_audit.go`, `db/intent_value.go` (full)
- `db/exploration.go` (`AddIntent`, frontier, terminal state transitions/settlement calls, reopen/delete paths), `db/findings.go` (follow-up intent creation, finding outcome hooks), `db/intent_admission.go`, `db/task_context.go` (`ReopenIntentsByBlockedReason`), `db/tasks.go` (terminal task lesson outcome), `db/finding_retests.go` (retest outcome hook), `db/schema.sql` (v62/v66/v67/v69/v70 RSI tables, FKs, unique indexes, audit immutability triggers)
- `server/rsi_budget.go`, `server/rsi_ops.go`, `server/rsi_alert_delivery.go`, `server/rsi_scheduler.go`, `server/rsi_feedback.go`, `server/rsi_settings.go`, `server/rsi_memory.go` (pause/health), `server/dreamer.go` (pause gate), `server/rsi_critic_sweeper.go` (pause gate), `server/server.go` (route registration/auth middleware), `server/findings_groups.go` (follow-up admission rollback), `server/manager.go` + `server/server_mgmt.go` (automatic LLM-quota reopen), `server/goals.go` (`admitTask` failure modes)

Agent:
- `agent/tools.go` (`add_intent` batch/single flow, experiment validation/alternatives check, `graphOverviewData` budget/experiment summary), `agent/rsi_experiment_test.go`

Docs claims checked:
- `docs/rsi-experiments.md` (whole), `docs/rsi-ops.md` (whole), `docs/rsi-evaluation.md` (budget/VOI-relevant claims), `docs/rsi-lessons.md` (outcome association claims), `docs/rsi-blueprint-assessment.md` (pause/ops claims)

Tests read/run (existing):
- `db/rsi_budget_test.go`, `db/followup_budget_test.go`, `db/rsi_experiments_test.go`, `db/rsi_experiment_settlement_fixes_test.go`, `db/rsi_metrics_test.go`, `db/rsi_schedules_test.go`, `db/rsi_alerts_test.go`, `db/rsi_ops_alerts_hooks_test.go`, `db/rsi_alert_coalesce_test.go`, `db/rsi_lesson_feedback_test.go`, `db/rsi_lesson_outcome_hooks_test.go`, `db/rsi_skill_feedback_test.go`, `db/rsi_feedback_fixes_test.go`
- `server/rsi_budget_test.go`, `server/rsi_ops_test.go`, `server/rsi_schedule_kinds_test.go`, `server/rsi_alert_delivery_test.go`, `server/rsi_feedback_test.go`, `server/rsi_hardening_test.go`
- `agent/rsi_experiment_test.go`; console model `web/src/components/rsi/evolution-center-model.test.mjs`

Not separately audited (other lanes/boundaries): full benchmark/evaluator fixture semantics, rollback/gate internals (only alert producer strings examined), frontend Evolution Center page rendering, general server auth/CSRF machinery beyond RSI route registration.

Read-only statement: no file under `/Users/bugdotexe/Desktop/obsidra-main` was written. Overlay targets (`db/zz_audit_ops_test.go`, `server/zz_audit_ops_test.go`) do not exist in the workspace; verification test: `test ! -e .../db/zz_audit_ops_test.go && test ! -e .../server/zz_audit_ops_test.go` → confirmed absent.

## 2. Claims verification table

| # | Claim | Source | Status | Evidence |
|---|---|---|---|---|
| C1 | Absent task budget = unlimited and creates no reservation rows | docs/rsi-experiments.md:45,70; db/rsi_budget.go:631-640 | verified | Code + `TestTaskBudgetCRUDAndAudit`, `TestReserveBudgetCapsSettlementAndRefusal` |
| C2 | `ReserveBudget` takes per-task advisory lock, checks task/goal/intent caps, writes no row on refusal, returns structured JSON error | docs/rsi-experiments.md:52; db/rsi_budget.go:397-513 | verified | Existing tests pass (`TestReserveBudgetCapsSettlementAndRefusal`, `TestBudgetGoalAndPerIntentTighterCaps`, `TestBudgetConcurrentReservationInvariant`) |
| C3 | Pre-existing intents count against `max_intents` once a budget is configured later | docs/rsi-experiments.md:53; db/rsi_budget.go:268-298 | verified | `TestAddIntentEnforcesBudgetsAndPreExistingCounts` passes; SQL unbacked-intent count inspected |
| C4 | Cost caps require an explicit positive `cost_estimate_usd` before any node/reservation write | docs/rsi-experiments.md:81; db/exploration.go:349-359 | **broken (race)** | Single-threaded test passes, but a concurrent `SetTaskBudget` can introduce `max_cost_usd` after the pre-check and before the advisory lock; reservation layer does not re-check missing estimate. **OPS-05** reproduced deterministically. |
| C5 | `AddIntent` reserves intent + estimate under one lock before creating the node; failed node write releases; attach after insert | docs/rsi-experiments.md:54; db/exploration.go:296-383 | **at-risk** | Core path verified; release/attach errors are ignored (`_ = ...`), so failure paths can leak/double-count reservations. See OPS-02/OPS-09 notes. |
| C6 | Terminal intent settlement consumes/releases reservations and is wired into all production terminal paths | docs/rsi-experiments.md:80; db/rsi_experiments.go:632-647; db/exploration.go:516-526,744-772,817-831 | **at-risk/broken edges** | Settlement is wired but best-effort AFTER the state commit; both errors are discarded; `SettleIntentBudget` stops at first error. No reconciler exists. `CancelIntent` is the only transactional release. OPS-02. |
| C7 | Reopen clears prior settled outcome; budget capacity released on stop is not re-reserved on reopen (documented residual) | docs/rsi-experiments.md:80,83; db/exploration.go:629-678; db/task_context.go:600-627 | **verified as documented, still-present defect** | Reopen restores no reservation. Cost cap bypass and ledger/outcome divergence reproduced in OPS-01; automatic LLM-quota reopen path also affected. |
| C8 | VOI formula `value * uncertainty * distinguishing_power / cost_units`; uncertainty in [0,1]; default 0.5 | docs/rsi-experiments.md:38; db/intent_value.go:161-216 | **broken for explicit 0** | `applyVOI` maps `unc <= 0` to 0.5. Explicit `uncertainty: 0` produced VOI 315.46, identical to 0.5. OPS-03. |
| C9 | Legacy/absent experiment → VOI 0, EV-only ordering; structured intents rank by EV+VOI; tie fallbacks deterministic | docs/rsi-experiments.md:28,39,41; db/exploration.go:1762-1791; db/rsi_experiments_test.go:77-161 | verified | `TestVOIScoringDistinguishingPowerAndFrontierOrdering` and agent `TestAddIntentStructuredVOIAndLegacyFlagging` pass |
| C10 | Experiment budget example permits `{"max_cost_usd":1.5,"max_tool_calls":20}` | docs/rsi-experiments.md:18 | **broken / stale** | `ParseExperimentPayload` rejects any `budget.max_tool_calls > 0` (db/rsi_experiments.go:250-259); existing test asserts rejection (`db/rsi_experiment_settlement_fixes_test.go:128-134`). Same stale advertisement exists in `agent/tools.go:2136`. |
| C11 | Experiment budget caps `max_intents`, `max_cost_usd`, `max_tool_calls` are enforced tighter caps | docs/rsi-experiments.md:25,53; db/rsi_experiments.go:31-36 | **partly broken/inert** | `max_tool_calls > 0` is refused (not enforced). `max_intents` only compares the single new intent unit (1) against cap; no production code reserves further intents against an experiment, so values ≥1 have no observable effect. `max_cost_usd` only bounds the single estimate at AddIntent. OPS-14. |
| C12 | Outcome settlement idempotent; actual cost defaults to consumed ledger, fallback to estimate only for successful done; blocked/released reports 0; calibration deterministic | docs/rsi-experiments.md:60-65; db/rsi_experiments.go:422-541 | verified (with reopen caveat) | `TestExperimentOutcomeSettlementAndCalibration`, `TestSlice4...` pass. Reopened done intent reports estimate although ledger has no consumed row (OPS-01). |
| C13 | Schedules dispatch three kinds: snapshot / alert_eval / metric_recompute; snapshot no duplicate per (schedule,window); alert/metric persist no snapshot | docs/rsi-ops.md:10-11; db/rsi_ops.go:329-476; server/rsi_schedule_kinds_test.go | verified | Existing `TestScheduleCRUDIdempotentRunsPauseAndUpgrade`, `TestRSIScheduleRunAlertAndMetricKinds` pass; unique partial index present in schema |
| C14 | All successful schedule runs update last_run_at/next_run_at and write `schedule.run` audit | docs/rsi-ops.md:10; db/rsi_ops.go:378-393,443-475 | **broken** | Snapshot replay (`created=false`) returns at db/rsi_ops.go:443-456 without audit. Test observed schedule.run audits 1 → 1 across a successful replay. OPS-09. |
| C15 | Failed schedule runs record last_error + `schedule.failed` audit and advance next_run_at so the next tick retries | docs/rsi-ops.md:10; db/rsi_ops.go:365-375,478-493 | **broken (retry claim)** | Failure advances `next_run_at` to the next daily/weekly occurrence (`ComputeNextRun` strictly after now); `RunDueSchedules(now+30s)` returned 0 due schedules. OPS-06. Snapshot-tx errors bypass `fail()` entirely (OPS-09). |
| C16 | Schedule/alert-rule CRUD mutations audit with actor, object, bounded summary | docs/rsi-ops.md:13,24; server/rsi_ops.go; db/rsi_ops.go:208,249,262,373,611,646,659 | **partial / audit gap** | Updates log only name/enabled(/cadence for schedules); config/channel_ids/cooldown/severity/kind/timezone/window_days omitted; `AppendRSIAudit` errors ignored outside tx. OPS-10. |
| C17 | Pause suppresses scheduler + DB RunSchedule; unreadable pause suppresses and records reason; dreamer/critic sweeper/alert evaluation fail closed | docs/rsi-ops.md:12,46,74; docs/rsi-blueprint-assessment.md:456; db/rsi_ops.go:354-363,1495-1501; server/dreamer.go:43-54; server/rsi_critic_sweeper.go:50-54 | verified for execution paths | Code + tests (`TestEvaluateAlertRulesFromDurableSourcesAndPause`, `TestRSIOpsEndpointsWithDB`, `TestEffectiveDreamerModeFailsClosedOnPauseReadError`, critic tests). Reporting health ignores pause-read error → OPS-13. |
| C18 | Alert events: one firing event per (rule,dedupe); cooldown suppresses; after cooldown same event refires/reset delivery; after resolve new event; disabled rule refused; context allowlisted | docs/rsi-ops.md:18-22; db/rsi_ops.go:749-840 | verified | `TestAlertRulesValidationDedupeCooldownAndRetry`, `TestAlertBurstCoalescingAndCooldown`, `TestAlertCooldownDoesNotDropSourcesThatAgeOutOfWindow` pass |
| C19 | Alert delivery worker sends pending events to enabled channels; sent/failed/skipped + bounded error + attempts cap 10; retry resets; per-channel sent channels skipped; refire resets channel states | docs/rsi-ops.md:23,88-89; server/rsi_alert_delivery.go; db/rsi_ops.go:1023-1093 | verified (single process) | `TestAlertEventChannelDeliveryAndRetry`, `TestAlertEventDeliveryFinalizesAtAttemptCap`, `TestAlertEventMultiChannelRetrySkipsDeliveredChannels` pass against local fake webhook. No DB claim/lock → multi-process duplicate risk (OPS-16). |
| C20 | Alert evaluation sources: rollback / regressed evaluation / schedule failed / budget exhausted / task failed / capability drop; one event per source via monotonic source watermark; coalesce; cooldown | docs/rsi-ops.md:73,87; db/rsi_ops.go:1485-1745 | verified for current single-order cases; **broken for out-of-order evaluation completion** | `TestEvaluateAlertRulesFromDurableSourcesAndPause`, `TestTaskFailedAlertsUseCompletionTime`, coalescing test pass. `evaluation_regressed` watermark is eval id; older-created, later-completed regressed eval is skipped (OPS-07 reproduced). Task_failed was specifically fixed to completion time; evaluation_regressed was not. |
| C21 | Alert config allowlist keys are valid/meaningful (`metric`, `threshold`, `min_samples`, `window_minutes`, `max_drop`, `max_error_rate`, `min_verified_findings`, `reason`) | docs/rsi-ops.md:17; db/rsi_ops.go:563-568 | **broken (most keys inert)** | Evaluator reads only `window_minutes`, `metric`, `max_drop` (db/rsi_ops.go:1511-1518,1650-1660). `threshold`, `min_samples`, `max_error_rate`, `min_verified_findings`, `reason` are never read. OPS-11. |
| C22 | Metric definitions seeded version 1 idempotently; KPI status explicit ok/partial/insufficient_data, never fake zero; insufficient never value | docs/rsi-ops.md:28-41; db/rsi_ops.go:1110-1290 | verified for status semantics; **wrong window column for two KPIs** | `TestMetricDefinitionsSeededIdempotentlyAndDerivedKPIs` passes. `benchmark_lift`/`shadow_acceptance_rate` filter completed evals by `created_at` instead of `completed_at` (OPS-08 reproduced). `calibration_brier` is actually MAE (named Brier in key) but definition text says MAE. |
| C23 | `GET /api/rsi/audit` pages append-only audit log with filters; audit log immutable | docs/rsi-ops.md:45; db/rsi_audit.go; db/schema.sql:3313-3325 | verified | Code/tests; append-only row trigger exists. Query filters validated by handler tests. |
| C24 | Dashboard composites stored records, honest empties, window from/to; counts are true SQL counts | docs/rsi-ops.md:47; db/rsi_ops.go:1358-1464; server/rsi_ops.go:24-67 | verified for empty/normal; **window default bug** | `TestEvolutionDashboardCompositeAndPause` passes. `parseRSIWindow` computes default `from` before parsing supplied `to`; `?to=` older than now-24h → 400. OPS-12 reproduced. |
| C25 | Console model tests pass (3/3 claim) | docs/rsi-ops.md:67 | verified (now 4 tests) | `node --test web/src/components/rsi/evolution-center-model.test.mjs` → 4 pass, 0 fail |
| C26 | "critic/alerts pause wrappers are follow-ups" | docs/rsi-ops.md:46 | **stale internal doc** | Alert pause check exists (`db/rsi_ops.go:1495-1501`), critic sweeper pause check exists (`server/rsi_critic_sweeper.go:50-54`); later doc sections also describe them. |
| C27 | Existing targeted tests pass (`go test ./db/ -run ...`, `go test ./server/ ...`) | docs/rsi-ops.md:66; docs/rsi-experiments.md hardening notes | verified | See §5 command results; all existing targeted tests pass, but they do not cover the failing cases above. |
| C28 | Feedback: only injected/inject rows count toward auto-retirement; shadow rows excluded; restore resets baseline; existing outcomes are not overwritten; hooks are best-effort after commit | docs/rsi-lessons.md:417,422,424,426; db/rsi_feedback.go:90-262,264-316 | verified; non-overwrite is a design defect | Existing tests pass (`TestLessonUsage...`, `TestSlice5...`). The non-overwrite rule causes stale adverse outcomes to survive later improved dispositions and retire good lessons — OPS-04 reproduced. |

## 3. Findings register

Summary (details below):

| ID | Severity | Title | Classification | Fix status |
|---|---|---|---|---|
| OPS-01 | **P1** | Reopened intents lose cost reservations → cost-cap bypass and ledger/outcome divergence | budget bypass / accounting | Not fixed (read-only audit) |
| OPS-02 | **P2** | `DiscardOpenIntent` deletes an intent without releasing reservations; settlement cleanup is best-effort → permanent budget exhaustion/leak | reservation leak | Not fixed |
| OPS-03 | **P2** | Explicit `uncertainty: 0` is treated as 0.5 → VOI over-scoring | VOI mis-scoring | Not fixed |
| OPS-04 | **P2** | Lesson outcome is first-write-wins: transient `needs_evidence` adverse status blocks later `confirmed`/improved status → good lessons auto-retired | feedback corruption | Not fixed |
| OPS-05 | **P2** | `AddIntent` cost-estimate guard is outside the reservation lock → concurrent budget tightening lets zero-estimate intent under a cost cap | budget bypass / race | Not fixed |
| OPS-06 | **P2** | Failed schedules advance to next cadence occurrence; next tick never retries (docs claim wrong) | schedule reliability | Not fixed |
| OPS-07 | **P2** | `evaluation_regressed` alert watermark uses evaluation id → skip older-created, later-completed regressed evaluations (out-of-order async completion) | alert miss | Not fixed |
| OPS-08 | **P2** | `benchmark_lift` / `shadow_acceptance_rate` KPIs window by `created_at`, not `completed_at` → false `insufficient_data`/misattributed evaluations | KPI mis-report | Not fixed |
| OPS-09 | **P3** | Snapshot replay emits no `schedule.run` audit; snapshot transaction failure bypasses `fail()` bookkeeping (last_error/schedule.failed/next_run) | schedule audit/reliability | Not fixed |
| OPS-10 | **P3** | Schedule/alert-rule update audits omit most changed fields and are written outside the mutation transaction (errors ignored) | audit completeness | Not fixed |
| OPS-11 | **P3** | Alert rule config allowlist accepts five keys (`threshold`, `min_samples`, `max_error_rate`, `min_verified_findings`, `reason`) that evaluator never reads | config contract / silent no-op | Not fixed |
| OPS-12 | **P3** | Dashboard window: supplying `to` alone computes default `from` from wall-clock now, rejecting any `to` older than 24h (or yielding wrong window) | API correctness | Not fixed |
| OPS-13 | **P3** | `/api/rsi/memory/health` ignores pause-read error and reports `automation_paused=false` while scheduler etc. fail closed | fail-open reporting | Not fixed |
| OPS-14 | **P3** | Experiment-budget contract exposed to planner is stale/inert: docs + tool schema advertise rejected `max_tool_calls`; `budget.max_intents` has no observable enforcement | docs/tool contract | Not fixed |
| OPS-15 | **P3** | Alert watermark casts any `source_id` context value to bigint; one non-numeric value aborts evaluation for that rule (and all later rules) | risky parsing / alert outage | Not fixed |
| OPS-16 | **P3 (conditional)** | Alert-delivery worker has no DB claim/lock; overlapping server processes can both deliver the same pending event | scheduler concurrency | Not fixed (multi-process only; not reproduced) |

---

### OPS-01 — Reopened intents lose cost reservations; cost cap bypass and ledger/outcome divergence

- **Severity / confidence / classification:** P1 / high confidence (verified reproduction) / budget-accounting, reservation lifecycle.
- **Locations / execution path:**
  - `db/exploration.go:629-649` `ReopenIntent` (and `:652-678` `ReopenBlockedIntents`) set state back to open and delete the prior outcome; they never call `ReserveForIntent`.
  - `db/task_context.go:600-627` `ReopenIntentsByBlockedReason` — automatic production path used when an LLM quota-blocked intent is reopened (`server/manager.go:1378` in `ReplaceTaskLLMProfiles`; `server/server_mgmt.go:2027` in `restoreTasksAfterProfileDelete`).
  - Terminal states `blocked` settle via `db/rsi_experiments.go:632-647` → `SettleIntentBudget` (`db/rsi_budget.go:693-733`) releases reserved rows (`state != "done"` ⇒ released).
  - Ledger usage `budgetUsedTx` counts unbacked open intents only for `kind='intent'` (`db/rsi_budget.go:268-298`); there is no equivalent unbacked accounting for `cost_usd`.
  - Fallback outcome cost `db/rsi_experiments.go:506-513` reports the experiment estimate for a successful intent with no consumed cost row.
  - Docs explicitly call this a residual: `docs/rsi-experiments.md:80,83`.
- **Observed:** After a blocked intent A (estimate 1.5 under `max_cost_usd=2`) is reopened, `used_cost` drops from 1.5 to 0, a second intent B with estimate 1.5 is accepted (total live exposure 3.0 > cap 2.0), and after both finish the consumed ledger is 1.5 while the two outcome rows report `actual_cost_usd=1.5` each (total 3.0). Automatic LLM-quota reopen repeats this without an operator clicking rerun (`used_cost=0`, `used_intents=1` after reopen).
- **Expected:** Reopening an intent should restore/re-establish its reservation (intent + cost estimate) under the task advisory lock, or refuse reopening if the cap can no longer cover it. At minimum, outcome/ledger/KPI accounting must agree and budget usage must include reopened intents' cost estimate until terminal settlement.
- **Reproduction (overlay test, scratch DB):**
  - `go test ./db/ -overlay=/tmp/audit-tests/overlay.json -run '^TestAuditOpsReopen' -count=1 -v`
  - Logs: `/tmp/audit-tests/db-test-final.log` — `after A blocked: used_cost=0`; `after A reopened: used_cost=0`; `add B ... err=<nil>`; `final: budget ledger consumed cost=1.5 (cap 2.0); outcome A actual_cost=1.5 outcome B actual_cost=1.5; outcome-declared total=3`; `usage after automatic LLM-quota reopen: used_cost=0 used_intents=1`.
  - This reproduces with real production functions (`SetIntentState`, `ReopenIntent`, `ReopenIntentsByBlockedReason`, `AddIntent`).
- **Impact on bug-finding/RSI:** `max_cost_usd` is bypassable/reissued after every LLM-quota recovery; spend can exceed the cap by the reopened intents' estimates, while `cost_per_verified_finding` (consumed ledger only) undercounts the reopened work. This undermines the enforced-budget guarantee and lets expensive experiments rerun uncounted.
- **Fix status:** Not fixed during this read-only audit. (Known residual in docs, but still a live defect; docs do not mention the automatic reopen path's exposure.)
- **Regression risk / suggested direction:** Medium-high. Re-reserving must be idempotent and serialize with other reservations; avoid double-reserving on repeated reopens; consider fair accounting when old released rows remain for audit; add tests for both manual and auto reopen plus concurrent reservations. Do not simply copy the estimate into consumption without a reservation state machine.

### OPS-02 — `DiscardOpenIntent` leaks reservations; cleanup is best-effort and unreconciled

- **Severity / confidence / classification:** P2 / high confidence (verified reproduction) / reservation leak, budget exhaustion.
- **Locations / execution path:**
  - `db/intent_admission.go:9-30` `DiscardOpenIntent`: deletes `activity` rows then `exploration_nodes WHERE id=$1 ... kind='intent' AND state='open'`. No `budget_reservations` update. FK `budget_reservations.intent_id ... ON DELETE SET NULL` (`db/schema.sql:3833-3844`, esp. :3836) turns the reservation into an unattached orphan.
  - Caller: `server/findings_groups.go:169-176` (manual finding follow-up endpoint) creates the follow-up via `AddFindingFollowUpIntent` (which reserves intent/goal budget at `db/findings.go:617-642`) and, if `admitTask(t,"resume")` fails (e.g., task being deleted, admission DB error, concurrent terminal transition), calls `DiscardOpenIntent(intentID)` to compensate.
  - Usage accounting `budgetUsedTx` (`db/rsi_budget.go:268-298`) sums all `task_id` intent reservations in `reserved|consumed` regardless of `intent_id`, so orphaned reserved rows keep consuming the task/goal budget.
  - Related best-effort cleanup: `settleExperimentForIntentState` discards both errors (`db/rsi_experiments.go:644-646`), `SettleIntentBudget` stops at the first error (`db/rsi_budget.go:723-731`), and `AddIntent` discards `ReleaseBudgetReservations`/`AttachBudgetReservations` errors (`db/exploration.go:376-383`). There is no reconciliation sweep for reserved rows whose intent is terminal/deleted.
- **Observed (reproduced):** One follow-up intent created under `max_intents=1`; after `DiscardOpenIntent`, the intent row is gone but its reservation remains `state=reserved`, `intent_id=NULL`. `BudgetUsageForTask` reports `used_intents=1`, `exhausted=true`; the next intent is refused with `budget_exhausted` (`used=1`). The only budget unit is permanently consumed by a deleted intent.
- **Expected:** Compensation must release the deleted intent's reserved reservations in the same transaction as the node delete (or the terminal/deletion settlement must be called atomically). Terminal settlement failures should be retried/reconciled so reservations never stay `reserved` with no live intent.
- **Reproduction:** `go test ./db/ -overlay=/tmp/audit-tests/overlay.json -run '^TestAuditOpsDiscardOpenIntentLeaksReservation$' -count=1 -v` → FAIL as expected; log `/tmp/audit-tests/db-test-final.log`: `post-discard reservation: id=1 intent_id=NULL kind=intent amount=1 state=reserved`; `budget usage after discarding the only intent: used_intents=1 ... exhausted=true`; new intent refused `budget_exhausted`.
- **Impact on bug-finding/RSI:** A single failed admission (or any terminal-settle DB error) permanently consumes `max_intents`/goal budget, causing false budget exhaustion and preventing further hunt directions until manually repaired. Repeated follow-up failures exhaust the task entirely.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Medium. Fix `DiscardOpenIntent` to update reservations inside the deletion tx before delete (mirroring `CancelIntent` at `db/exploration.go:1049-1057`); invoke `settleExperimentForIntentState` only after commit or make settlement transactional; add cleanup/retry for terminal intents with reserved rows; add failure-injection tests for settlement errors. Watch idempotency if state transition and settlement both release.

### OPS-03 — Explicit `uncertainty: 0` is scored as 0.5 (VOI over-scored)

- **Severity / confidence / classification:** P2 / high confidence (verified reproduction; formula-level proof) / VOI mis-scoring.
- **Locations / execution path:** `db/intent_value.go:163-216` `applyVOI`:
  - lines 170-176: `unc := voi.Uncertainty; if unc <= 0 { unc = voiDefaultUncertainty }` → explicit zero becomes 0.5.
  - `IntentValueFromPayload` `db/intent_value.go:288-296` sets `Uncertainty` from payload (default 0.5 only when key absent); `ParseExperimentPayload` accepts `uncertainty` in [0,1] (`db/rsi_experiments.go:211-218`), so 0 is a valid explicit value.
  - Stored score used in `AddNode` (`db/exploration.go:238-245`) and Frontier ordering (`db/exploration.go:1762-1791`).
  - Docs formula `docs/rsi-experiments.md:38` says multiply by uncertainty, default 0.5.
- **Observed:** `IntentValueOf(..., VOI: {Value:1000, Uncertainty:0, CompetingHypotheses:3})` → `VOIScore=315.46`, identical to uncertainty 0.5 (expected 0 under the stated formula). `store.AddIntent` with payload `uncertainty: 0.0` persists `exploration_nodes.voi_score=315.46`; total 515.46. Legacy absent-uncertainty path uses 0.5 as designed.
- **Expected:** Absent uncertainty defaults to 0.5; explicit 0 yields zero VOI (`value * 0 * distinguishing_power / cost = 0`). Need presence tracking (`UncertaintyPresent`) or default sentinel; clamping should not conflate 0 with missing.
- **Reproduction:** `go test ./db/ -overlay=/tmp/audit-tests/overlay.json -run '^TestAuditOpsVOIExplicitZeroUncertainty$' -count=1 -v`; log `/tmp/audit-tests/db-test-final.log` lines above.
- **Impact on bug-finding/RSI:** Experiments whose planner honestly reports certainty (uncertainty 0) receive a spurious 0.5× VOI boost, distorting frontier/claim ordering and VOI analytics; over-valuing experiments against measured score semantics.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low-medium. Add `UncertaintyPresent` on `VOIInput` (or carry through from `Experiment`), treat absent as 0.5 and explicit 0 as 0; add tests for absent/0/1 and payload-vs-struct path. Watch JSON-marshal round-trips where 0 must not be dropped.

### OPS-04 — Lesson feedback is first-write-wins, so transient `needs_evidence` poisons final improved outcomes and auto-retires good lessons

- **Severity / confidence / classification:** P2 / high confidence (verified reproduction) / task/evaluation feedback corruption.
- **Locations / execution path:**
  - `db/rsi_feedback.go:264-316` `RecordTaskLessonOutcomes`: selects/updates only rows where `injected AND ($2 OR outcome='')`; production hooks all pass `overwrite=false` (`db/findings.go:1001-1007` status change, `:1207-1215` triage; `db/finding_retests.go:339-341`; `db/tasks.go:608`; `db/rsi_critic.go:428`; `server/triage_tools.go:411`).
  - `db/rsi_feedback.go:1115-1141`: `needs_evidence` and `needs_review` map to **adverse**; `confirmed`/`fixed`/`resolved` map to improved; `inconclusive` retest adverse.
  - Auto-retirement in `db/rsi_feedback.go:221-262`: `adverse >= 3 && adverse > improved` sets `status='retired'`.
  - Docs `docs/rsi-lessons.md:426` explicitly state existing outcomes are not overwritten — implementation matches docs, but the design creates stale feedback when finding status legitimately changes after a temporary disposition.
- **Observed (reproduced):** For 3 tasks, a lesson was injected, then first hook recorded `adverse` for a `needs_evidence`-style triage; later hook with `improved` for confirmed disposition returned `updated=0` each time. Final lesson: `status=retired`, `retired_reason="auto-retired: 3 adverse outcomes vs 0 improved (threshold 3)"` even though all three tasks' final disposition was improved. Lesson usage rows remain `outcome=adverse`.
- **Expected:** The lesson outcome should reflect the final/terminal disposition (or at least promote adverse→improved when later evidence confirms), and auto-retirement should not be driven by transient `needs_evidence`/`needs_review` states. At minimum, distinguish "provisional adverse" from final adverse, or let findings/retest hooks overwrite earlier provisional outcomes.
- **Reproduction:** `go test ./db/ -overlay=/tmp/audit-tests/overlay.json -run '^TestAuditOpsFeedbackFirstOutcomeSticks$' -count=1 -v`; log `/tmp/audit-tests/db-test-final.log`: `adverse hook updated=1, later improved hook updated=0` (×3); `status=retired ... "auto-retired: 3 adverse outcomes vs 0 improved"`.
- **Impact on bug-finding/RSI:** Recommending/ranking lessons is corrupted; useful lessons that helped tasks whose findings first needed more evidence get retired deterministically after 3 such tasks, and later success never repairs the score. This can silently shrink the admissible lesson set and reduce future hunt quality.
- **Fix status:** Not fixed. (Docs and tests codify first-write-wins, so this is a design-level defect requiring a behavior change plus docs/test updates.)
- **Regression risk / suggested direction:** Medium. Allow outcome upgrades/reclassification with ref/kind precedence (e.g., final status/retest overrides provisional), or stop recording adverse for non-terminal needs_* states; adding `overwrite=true` blindly would let later noise overwrite good outcomes—define precedence. Update tests/docs accordingly.

### OPS-05 — Cost-estimate guard runs before the reservation lock → concurrent budget tightening bypass

- **Severity / confidence / classification:** P2 / high confidence (verified deterministic reproduction) / budget race/bypass.
- **Locations / execution path:**
  - `db/exploration.go:349-359`: `GetTaskBudget` (plain read, no lock) → `costCapped := ...` → if missing estimate return ErrExperimentInvalid; then calls `ReserveForIntent`.
  - `db/rsi_budget.go:592-615` `ReserveForIntent` → transaction → `reserveForIntentTx` (`:621-678`) acquires `pg_advisory_xact_lock(taskID)`; inside it re-reads task budget (`getTaskBudgetQ FOR UPDATE`), but **only checks cost caps if `costEstimate > 0`** (lines 666-677). With zero estimate it inserts only the intent reservation and returns success.
  - `db/rsi_budget.go:185-225` `SetTaskBudget` takes the same advisory lock, so a concurrent operator update that wins the lock between AddIntent's pre-check and its reserve call is seen by the reservation transaction but not re-validated for a missing estimate.
- **Observed (reproduced deterministically with a held advisory lock):** Order: hold task advisory lock → `SetTaskBudget(max_intents=10, max_cost_usd=5)` queues → `AddIntent` with `cost_estimate_usd` absent/0 reads the old unrestricted budget and queues behind it → release lock → SetTaskBudget commits cap 5 → AddIntent reserve sees `max_cost_usd=5`, yet succeeds with **0** `cost_usd` reservations. Result: intent id=2 created under `max_cost_usd=5`, no cost reservation.
- **Expected:** The explicit-estimate requirement must be enforced inside `reserveForIntentTx` under the same lock/transaction as the budget read, or AddIntent must re-read/re-check the budget after acquiring the lock and fail closed. A configured cost cap must never produce an intent without cost reservation.
- **Reproduction:** `go test ./db/ -overlay=/tmp/audit-tests/overlay.json -run '^TestAuditOpsAddIntentCostCapRaceViaAdvisoryLock$' -count=1 -v`; log `/tmp/audit-tests/db-test-final.log`: `task budget now: max_intents=10 max_cost_usd=5`; `cost reservations attached to intent 2: 0`; `RACE: intent 2 was created under max_cost_usd=5 without any cost reservation (cost_estimate_usd=0)`.
- **Impact on bug-finding/RSI:** A planner batch racing with an operator enabling/tightening a cost cap can slip an unbudgeted intent into execution; the task then runs spend that is never reserved/accounted. Although the window is narrow, the guarantee is documented as fail-closed and a deterministic interleaving exists.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low-medium. Move the `costCapped && estimate<=0` check into `reserveForIntentTx` after reading the locked task budget; ensure experiment-budget-only cap also checked there; add a concurrency test. Avoid changing single-thread semantics.

### OPS-06 — Failed schedules are rescheduled to the next cadence instead of retried on the next tick

- **Severity / confidence / classification:** P2 / high confidence (verified reproduction; doc contradiction) / schedule reliability.
- **Locations / execution path:** `db/rsi_ops.go:345-375`: `next, _ := ComputeNextRun(... strictly after now)`; `fail` sets `last_run_at=$2, next_run_at=$3` (the next daily/weekly occurrence) and writes `schedule.failed` audit; `RunDueSchedules` (`:478-493`) only selects enabled schedules with `next_run_at <= now`. `ComputeNextRun` docs at `docs/rsi-ops.md:9`; docs retry claim at `docs/rsi-ops.md:10`.
- **Observed (reproduced):** A due daily schedule at 2026-12-17 09:00Z failed (alert evaluation error). `last_error` recorded, `last_run_at=now`, `next_run_at=2026-12-18T09:00Z`. `RunDueSchedules(now+30s)` returned 0 results; next tick is not due. So the failed window is lost until the next daily occurrence, and a transient failure causes a full cadence gap (daily snapshot / alert-emit / KPI recompute).
- **Expected (per docs):** Failures should advance/retry such that the next tick attempts again (e.g., bounded retry/backoff while retaining due-ness, with attempt cap), or docs must explicitly state failures skip to next cadence. If retry is not desired, docs and tests should say so; current doc says "so the next tick retries."
- **Reproduction:** `go test ./db/ -overlay=/tmp/audit-tests/overlay.json -run '^TestAuditOpsScheduleRetryAndAuditOnReplay$' -count=1 -v`; log `/tmp/audit-tests/db-test-final.log`: `failing RunSchedule: err=evaluate alert rules: ERROR: invalid input syntax for type bigint...`; `next_run_at=2026-12-18T15:30:00+06:30 (now=2026-12-17T09:00:00Z)`; `RunDueSchedules(now+30s): results=0`; `isDueAt(now+30s)=false`.
- **Impact on bug-finding/RSI:** A transient DB/compute error at scheduled time loses that day's capability snapshot, alert evaluation or KPI recompute; capability_drop alerts compare snapshots across larger gaps and operators may miss regressions until the next cadence.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low-medium. Add bounded retry scheduling (e.g., next_run_at = min(now+backoff, next_occurrence) with attempt metadata / max retries) and clear on success; update docs/tests. Ensure no tight retry loop and paused semantics remain intact.

### OPS-07 — `evaluation_regressed` alert misses out-of-order async completions (watermark is evaluation id)

- **Severity / confidence / classification:** P2 / high confidence (verified reproduction) / alert miss.
- **Locations / execution path:**
  - `db/rsi_ops.go:1519-1524` computes `maxProcessed` as MAX(`source_id`) across all events for rule/kind.
  - `db/rsi_ops.go:1569-1583` `evaluation_regressed`: `SELECT id,candidate_id FROM rsi_shadow_evaluations WHERE status='completed' AND verdict='regressed' AND COALESCE(completed_at,created_at) >= $1 AND id > $2 ...`; candidate `sourceID` = evaluation id.
  - Async evaluations run in per-request goroutines (`server/rsi_eval_runner.go:535-543`), so completion order can differ from creation id order.
  - Contrast: `task_failed` in the same function was deliberately changed to watermark by completion-time microseconds (`db/rsi_ops.go:1622-1648`) for out-of-order completion.
- **Observed (reproduced):** Eval #1 was created older but pending; eval #2 created later completed regressed first → tick fired a burst with `source_id=2`. Eval #1 then completed regressed (within alert window) → next tick fired 0 events; its id 1 is not > maxProcessed 2, so it is permanently skipped. Alert never fires for #1.
- **Expected:** Every completed regressed evaluation should fire at most once even when completion order differs from creation order. The watermark should use a completion-order monotonic value (e.g., completed_at epoch micros + id tie-break, like `task_failed`), or maintain a per-source fired set/queue rather than MAX(source_id) over creation ids.
- **Reproduction:** `go test ./db/ -overlay=/tmp/audit-tests/overlay.json -run '^TestAuditOpsRegressionAlertSkipsOutOfOrderCompletedEvaluation$' -count=1 -v`; log `/tmp/audit-tests/db-test-eval-order.log`: `first tick fired=1`; `second tick (older eval #1 just completed regressed): fired=0 foundRuleEvent=false (want true)`; `out-of-order completed regressed evaluation #1 did not fire; watermark used max evaluation id (2)`.
- **Impact on bug-finding/RSI:** Operators can miss a regressed strategy evaluation if two async evals complete out of id order across a scheduler tick; the automatic rollback path is separate, but alerting/notification is silently lost. Same watermark pattern for audit-id-based kinds (`rollback`, `schedule_failed`, `budget_exhausted`) has a lower-probability concurrent-transaction ordering variant (audit id allocation vs commit/created_at ordering).
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low-medium. Use completion timestamp-based source id for evaluations (like task_failed), ensure dedupe/count context; or track processed source ids durably per rule/kind. Add out-of-order tests for evaluation and audit-based kinds; watch SQL casts and dedupe key collisions when timestamps tie.

### OPS-08 — `benchmark_lift` / `shadow_acceptance_rate` KPIs window completed evaluations by `created_at` instead of `completed_at`

- **Severity / confidence / classification:** P2 / medium-high confidence (verified reproduction; docs language vs existing test) / KPI mis-report.
- **Locations / execution path:** `db/rsi_ops.go:1250-1276` (`benchmark_lift` query uses `status='completed' AND created_at >= $1 AND created_at < $2`; `shadow_acceptance_rate` same). Definitions at `db/rsi_ops.go:1113-1114` and docs `docs/rsi-ops.md:34-35` say "completed shadow evaluations ... in window". `rsi_shadow_evaluations.created_at` is row insert time; `completed_at` set on completion (`db/rsi_evaluation.go:507`). Alert evaluation uses `COALESCE(completed_at,created_at)` (`db/rsi_ops.go:1570-1571`).
- **Observed (reproduced):** In window [now-2h, now], a completed 'improved' evaluation with `delta.acceptance_rate=0.2`, `completed_at=now-1h`, `created_at=now-48h` was excluded: both KPIs returned `insufficient_data` / `value=null`. Conversely, an evaluation created in window but completed after window end will be counted in the earlier window once it completes (and pending rows are excluded until then), changing historical KPI results.
- **Expected:** Completed-evaluation KPIs should attribute samples to the window by `completed_at` (fallback to `created_at` only when missing), consistent with metrics wording and alert evaluation; or docs/tests should explicitly define creation-window semantics.
- **Reproduction:** `go test ./db/ -overlay=/tmp/audit-tests/overlay.json -run '^TestAuditOpsKpiWindowUsesCreatedAtForCompletedEvaluations$' -count=1 -v`; log `/tmp/audit-tests/db-test-kpi-window.log`: `benchmark_lift: status=insufficient_data value=<nil>`; `shadow_acceptance_rate: status=insufficient_data value=<nil>` for eval completed_at inside window. Note existing `TestMetricDefinitionsSeededIdempotentlyAndDerivedKPIs` inserts `created_at=$2` without setting completed_at, so tests implicitly codify created_at; changing needs test updates.
- **Impact on bug-finding/RSI:** Dashboard/KPI snapshots misreport learning progress and benchmark lift; long-running async evaluations (or delayed completion) are attributed to the wrong period and historical dashboards mutate, undermining RSI measurement trust.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low-medium. Filter `COALESCE(completed_at,created_at)` or require completed_at; update metric definitions/tests; decide whether incomplete rows with null completed_at ever count (they should not). Re-run metric tests and dashboard.

### OPS-09 — Schedule replay audit gap and snapshot-transaction failure bookkeeping gap

- **Severity / confidence / classification:** P3 / high confidence (first part verified; second code-reading only) / schedule audit/reliability.
- **Locations / execution path:** `db/rsi_ops.go:443-456`: when snapshot insert hits `ON CONFLICT DO NOTHING`, the function returns the existing snapshot (`created=false`) after updating the schedule row and committing, without calling `AppendRSIAudit` (`schedule.run`). Also `db/rsi_ops.go:433-470`: after the early alert/metric branches, transaction begin, snapshot insert/update/audit failures `return res, err` directly without invoking `fail(...)`; thus no `last_error`/`schedule.failed` audit/next_run advance for snapshot-persistence failures. Docs claim every successful run writes and every failure records last_error + audit (`docs/rsi-ops.md:10`).
- **Observed (reproduced replay):** First run of daily snapshot created snapshot; second run same window returned `created=false`, `error=""`, still `snapshot_id=1`; `schedule.run` audit count stayed 1 → 1. Existing test only asserts presence of at least one audit, not per-run.
- **Expected:** A successful run (even a no-op replay) should record an audit row (e.g., `schedule.run` with `created=false/replayed=true`), or docs should state replays are unaudited. Snapshot-tx errors should go through `fail()` bookkeeping (or equivalent), unless intentional retry semantics are documented.
- **Reproduction:** `TestAuditOpsScheduleRetryAndAuditOnReplay` in `/tmp/audit-tests/db_audit_ops_test.go`; log `/tmp/audit-tests/db-test-final.log`: `replay result: created=false skipped=false snapshot_id=1 error=""; schedule.run audits before=1 after=1`. Second part is code-reading (inducing a snapshot tx failure without modifying schema is not done).
- **Impact on bug-finding/RSI:** Audit trail cannot distinguish operator replays or count runs; snapshot persistence errors leave schedules due but without durable error/audit evidence; operators lose visibility into KPI/alert failures.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low. Add replay audit row (bounded summary), route snapshot tx errors through fail, test conflict path and simulated tx failure; ensure no duplicate audit semantics needed for idempotent retries.

### OPS-10 — Schedule/alert-rule update audits omit most fields and are outside the mutation transaction

- **Severity / confidence / classification:** P3 / high confidence (code-reading only) / audit completeness.
- **Locations / execution path:**
  - `db/rsi_ops.go:221-250` `UpdateRSISchedule`: audit After only `name`, `enabled`, `cadence`; omitted `kind`, `at_time`, `day_of_week`, `timezone`, `window_days`, and no Before snapshot. `CreateRSISchedule` audit (`:208`) omits kind/timezone/window_days. Delete audit only id.
  - `db/rsi_ops.go:624-648` `UpdateRSIAlertRule`: audit After only `name`, `enabled`; omitted `kind`, `severity`, `config`, `cooldown_seconds`, `channel_ids`, no Before. Create audit (`:611`) omits severity/config/channel_ids/cooldown. Delete audit only id.
  - All these call `AppendRSIAudit(ctx, d, ...)` with returned error discarded (`_, _ = ...`) after the mutation has already committed on the DB handle (autocommit), so an audit failure leaves an unaudited mutation.
- **Observed vs expected:** An operator can change alert rule `channel_ids` to point notifications at a different webhook, change `config`, or change schedule timezone/kind; audit only records name/enabled(/cadence). Expected: transactional before/after summaries of all security-relevant fields (channel_ids, config, cooldown, kind, severity, timezone/window_days/at_time) written atomically with the mutation or mutation rolled back.
- **Reproduction:** Code-reading only: `sed -n 221,250p db/rsi_ops.go`, `sed -n 624,648p db/rsi_ops.go`, `sed -n 199,209p db/rsi_ops.go`, `sed -n 602,612p db/rsi_ops.go`.
- **Impact on bug-finding/RSI:** Audit trail cannot reconstruct alert routing/config changes or schedule dispatch changes; a compromised/operationally changed alert channel or window could not be traced from audit rows alone.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low. Wrap update + audit in a tx, record bounded Before/After (including channel_ids/config digest or sanitized config); don't log secrets (channel configs may contain webhook URLs/tokens—store IDs/hashes, not raw config). Add audit assertions to handler tests.

### OPS-11 — Alert-rule config allowlist accepts five keys the evaluator never reads

- **Severity / confidence / classification:** P3 / high confidence (grep + code-reading; no runtime test) / silent config no-op.
- **Locations / execution path:** `db/rsi_ops.go:563-568` allows `metric`, `threshold`, `min_samples`, `window_minutes`, `max_drop`, `max_error_rate`, `min_verified_findings`, `reason` in any rule. `EvaluateAlertRules` reads only `window_minutes` (`:1511-1518`), `metric` and `max_drop` (`:1650-1660`), and the capability_drop code uses fixed `0.2` default. `threshold`, `min_samples`, `max_error_rate`, `min_verified_findings`, and `reason` never appear as reads. Docs lists these keys (`docs/rsi-ops.md:17`) without marking them unimplemented.
- **Observed vs expected:** An operator can create a rule with `{"threshold":0.9,"min_samples":50}` (accepted, 201) and receive alerts based on default max_drop 0.2 with no min-sample gating; configuration silently has no effect. Expected either reject unsupported keys, document per-kind allowed keys, or implement semantics. For capability_drop specifically, decide whether `threshold` should alias `max_drop`; currently only `max_drop` works.
- **Reproduction:** Code-reading only: `grep -n '"threshold"\|"min_samples"\|"max_error_rate"\|"min_verified_findings"\|"reason"' db/rsi_ops.go` shows only allowlist/context; evaluator reads listed lines. (No runtime test necessary; behavior is absence of any code path.)
- **Impact on bug-finding/RSI:** Operators configuring thresholds/minimum evidence get silently different alerting behavior (possible alert storms or missed/incorrect alerts), reducing trust in alert rules.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low. Add kind-specific config validation and implement or reject unused keys; tests for threshold/min_samples semantics and unknown-key rejection. If these keys were intended for future rule kinds, restrict allowlist by kind and document.

### OPS-12 — Dashboard `to`-only window computes `from` from wall-clock now, rejecting old `to`

- **Severity / confidence / classification:** P3 / high confidence (verified reproduction) / API correctness.
- **Locations / execution path:** `server/rsi_ops.go:24-45` `parseRSIWindow`: sets `to=time.Now().UTC()`, `from=to.Add(-24h)`; then if `to` query present overwrites `to`; only then parses `from`. If only `to` is supplied and it is older than now-24h, `!to.After(from)` → 400 "to must be after from". If `to` is in the future, window starts at now-24h rather than to-24h (wrong 24h window). All default callers pass neither param, so UI path unaffected.
- **Observed (reproduced):** `GET /api/rsi/dashboard?to=<now-48h>` → 400 `to must be after from` (actual `parseRSIWindow` returns zero times). Expected: `from = to-24h` when only `to` is provided.
- **Reproduction:** `go test ./server/ -overlay=/tmp/audit-tests/overlay-server.json -run '^TestAuditOpsDashboardToOnlyWindow$' -count=1 -v`; log `/tmp/audit-tests/server-dashboard-window.log`: `to-only request: to=2026-12-15T20:52:00Z -> computed from=0001-01-01T00:00:00Z to=0001-01-01T00:00:00Z err=to must be after from`.
- **Impact on bug-finding/RSI:** API consumers exporting dashboard windows ending in the past cannot omit `from`; future-dated `to` silently widens window; reporting integrations hit 400s/wrong KPIs.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low. Parse `to` first, default `to=now`, then default `from=to-24h`; add tests for to-only and both params. Preserve inversion error.

### OPS-13 — RSI memory health silently reports `automation_paused=false` on pause-read failure

- **Severity / confidence / classification:** P3 / high confidence (code-reading only) / fail-open reporting.
- **Locations / execution path:** `server/rsi_memory.go:421-424` `rsiMemoryHealth`: `paused, _ := s.rsiAutomationPaused(ctx)` discards the error; health response sets `"automation_paused": paused` (false on error). Execution loops do fail closed (`db/rsi_ops.go:1321-1337` returns true+err; scheduler/dreamer/critic/alert evaluation respect it); `GET /api/rsi/automation` returns 503 on error (`server/rsi_ops.go:551-556`), and dashboard shows `pause_read_error=true` (`db/rsi_ops.go:1375-1380`). Docs say unreadable pause fails closed (`docs/rsi-ops.md:46`).
- **Observed vs expected:** During a settings read error, memory health reports automation unpaused even though loop gates treat the state as paused/unreadable. Expected: omit `automation_paused` or set true/`pause_read_error` and/or return an error status consistent with fail-closed semantics.
- **Reproduction:** Code-reading only: `sed -n 421,425p server/rsi_memory.go`; compare `server/rsi_ops.go:551-556` and `db/rsi_ops.go:1375-1380`. No dedicated failure test for memory health exists.
- **Impact on bug-finding/RSI:** Operator monitoring can misread automation state during a DB/settings failure; not an execution fail-open, but a reporting fail-open that hides suppression and could cause operators to assume automation is running (or paused) incorrectly.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low. Propagate error in the health payload (`pause_read_error`) and/or fail health check; add test simulating settings read failure.

### OPS-14 — Experiment budget contract exposed to the planner is inconsistent: stale `max_tool_calls`, inert `max_intents`

- **Severity / confidence / classification:** P3 / high confidence (code-reading + existing test; `max_intents` semantics partly ambiguous) / docs/tool-contract.
- **Locations / execution path:**
  - `docs/rsi-experiments.md:18` example includes `"budget":{"max_cost_usd":1.5,"max_tool_calls":20}`; `agent/tools.go:2136` advertises `budget:{max_intents?,max_cost_usd?,max_tool_calls?}` with no “must be 0” caveat; `ParseExperimentPayload` rejects any `budget.max_tool_calls > 0` (`db/rsi_experiments.go:250-259`), and docs hardening at `docs/rsi-experiments.md:84` says so. Existing test asserts rejection (`db/rsi_experiment_settlement_fixes_test.go:128-134`). Planner following the example/tool schema gets `ErrExperimentInvalid`.
  - `budget.max_intents`: accepted/validated non-negative (`db/rsi_experiments.go:235-242`), passed as `Limits.MaxIntents` into `reserveForIntentTx` (`db/rsi_budget.go:625`), checked only for the new one-unit intent reservation (`checkBudgetTx` `:420-431` with `req.IntentID == nil` ⇒ `usedIntent=0`); values ≥1 always pass. No production caller calls `ReserveBudget` with an intent-scoped intent reservation after creation, so no observable enforcement exists. (No docs/test explicitly defines what `max_intents` on an experiment should constrain; treat as inert/misleading cap.)
- **Observed vs expected:** Tool/docs tell the planner to use a field that is rejected (max_tool_calls>0) and a cap that never constrains anything (max_intents). Expected: docs/example/tool schema advertise only enforced fields, or parser accepts/enforces the advertised caps with clear semantics; at minimum reject unknown/inert budget fields.
- **Reproduction:** Code-reading + existing test `go test ./db/ -run TestSlice4F2F3F4F5F8BudgetAndExperimentHardening -count=1 -v` passes its max_tool_calls rejection assertion; inspect docs line 18 and parser lines.
- **Impact on bug-finding/RSI:** Planner may waste rounds producing refused experiment intents (batch add_intent returns per-item errors) or believe it configured a cap that doesn't exist; budget trust/UX degradation.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low. Update docs/example and agent tool description to remove `max_tool_calls` (or accept 0-only with note); either remove `max_intents` from ExperimentBudget schema or give it concrete semantics/tests; avoid breaking existing payloads that set it to 0.

### OPS-15 — Alert watermark casting of `source_id` can be poisoned by non-numeric context (aborts evaluation for rule and later rules)

- **Severity / confidence / classification:** P3 / high behavior confidence, current exploitability low (only internal `FireAlertEvent` callers; current caller numeric) / parsing hardening.
- **Locations / execution path:**
  - `db/rsi_ops.go:720-746` `SanitizeAlertContext` accepts strings for any allowlisted key, including `source_id`; `FireAlertEvent` merges context (`:785-787`).
  - `db/rsi_ops.go:1520-1524`: watermark query `MAX(COALESCE((context->>'source_id')::bigint,0))` — cast errors on a string like "not-a-number".
  - `db/rsi_ops.go:1506-1744` `EvaluateAlertRules` returns immediately on the first error; rules after the poisoned rule in `ListEnabledAlertRules` order are never evaluated on that tick. No sanitizer rejects non-numeric source_id; events are append-only and only cascade-delete with rule.
- **Observed (reproduced while inducing OPS-06):** FireAlertEvent stored context `{"reason":"audit probe","source_id":"not-a-number","kind":"rollback"}`; next `EvaluateAlertRules` failed with `ERROR: invalid input syntax for type bigint: "not-a-number" (SQLSTATE 22P02)`, causing the schedule run failure and blocking all subsequent rules that tick. Expected: invalid `source_id` rejected/normalized at write time, watermark query guarded (`CASE WHEN ... ~ '^[0-9]+$' THEN ...`), and one bad rule/event should not abort evaluation of independent rules (continue/log per rule).
- **Reproduction:** `TestAuditOpsScheduleRetryAndAuditOnReplay` (db overlay) logs exact error (see OPS-06 log); code paths as cited. Direct unit test could call `FireAlertEvent` with string source_id and `EvaluateAlertRules` (it is effectively what the overlay test does).
- **Impact on bug-finding/RSI:** A malformed/future event can disable alert evaluation for a rule and prevent later rules from firing; alerts are append-only so recovery requires DB intervention. Current production path only writes numeric source_id, so risk is hardening/defensive rather than currently exploited.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low. Validate `source_id` numeric in `SanitizeAlertContext`/FireAlertEvent or make SQL cast safe; isolate rule evaluation errors per rule and return partial results; add regression test for malformed event.
- **Related note:** Audit-derived `reason` values are allowlisted by key only, not secret-scanned; current producers mostly structural/operator text, but `schedule.failed` can copy DB error text into alert context/delivery summary (observed SQL error text echoed the malformed input). No current secret exposure path confirmed; treat as residual audit/alert hygiene risk.

### OPS-16 — Alert-delivery worker lacks DB claim/lock (duplicate deliveries with overlapping server processes)

- **Severity / confidence / classification:** P3 conditional / medium confidence (code-reading only; not reproduced with two processes) / scheduler concurrency, at-least-once.
- **Locations / execution path:** `server/rsi_alert_delivery.go:62-81` lists up to 20 pending events via `ListPendingAlertEvents` (`db/rsi_ops.go:1777-1797`: plain SELECT `notification_status='pending' AND delivery_attempts <= 10`), then `deliverAlertEvent` sends each; no claim/lease/`FOR UPDATE SKIP LOCKED`, no in-flight status. Each server process starts its own delivery ticker (`server/server.go:376`). `db/rsi_ops.go:1023-1056` MarkAlertDelivery has no fencing/claim check; both processes can send to the same channel before either marks sent. Per-channel `rsi_alert_event_deliveries` prevents resends only after the first process records "sent", not concurrent in-flight sends.
- **Observed vs expected (code-reading):** With one process, ticker loop is serial and existing tests pass. With two overlapping server processes (the repo's dreamer code explicitly anticipates "overlapping server processes", `server/dreamer.go:36`), both can list the same pending row and deliver it twice. Expected: claim pending events atomically per tick (`FOR UPDATE SKIP LOCKED` or notification attempt lease/claim token), or document single-process-only deployment; mark attempts at claim time and fence result updates.
- **Reproduction:** Not reproduced (requires running two server instances or simulating concurrent `runRSIAlertDeliveryTick` calls and noting no DB lock). Code-reading only.
- **Impact on bug-finding/RSI:** Duplicate alert notifications/storms on HA/overlapping deployment; attempts counter increments twice, shortening effective retry budget. Does not lose alerts, but can spam operators.
- **Fix status:** Not fixed.
- **Regression risk / suggested direction:** Low-medium. Add DB claim (`FOR UPDATE SKIP LOCKED`, `delivering` lease timestamp or claim token) and test two concurrent ticks; preserve per-channel skip-sent semantics and retry behavior. If deployment is strictly one server per DB, note that limitation in docs.

## 4. Per-lane coverage

| Lane | Status | Evidence | Owner / next action | Deferral / re-review condition |
|---|---|---|---|---|
| Budgets & reservations (task/goal/per-intent, settlement, reopen, follow-up) | **failing** | OPS-01, OPS-02, OPS-05 reproduced; existing single-thread tests pass; C4 broken under concurrency | Budget owner: fix reopen re-reservation, Discard release, in-lock cost guard; add concurrency/failure-injection tests | Re-review after fixes plus a retry/reconciler for reserved rows; don't defer OPS-01/OPS-02 |
| VOI / experiments (validation, scoring, frontier, outcomes) | **at-risk** | OPS-03 verified; OPS-14 contract stale; validation/frontier/outcome tests pass; C8 docs formula contradicted | Experiment owner: presence-aware uncertainty + explicit-zero tests; update docs/tool schema or implement caps | Re-review after scoring fix; reconsider unverified `competing_hypothesis_ids` as an at-risk score-inflation input (not reported as defect; planner can also set value estimate directly) |
| Task/evaluation feedback (non-skill) | **failing** | OPS-04 reproduced: first adverse outcome sticks, improved ignored, lesson retired after 3 tasks; T082 hooks verified as documented non-overwrite | Feedback owner: define outcome precedence / provisional outcomes; update docs/tests | Re-review after precedence change; ensure retest/critic adverse outcomes still can override earlier improved where appropriate |
| Skill feedback/routing (non-skill parts distinct) | **verified** (existing targeted tests pass; no new reproducible defect found; not exhaustively exercised) | `TestSkillRoutingDecisionRecordingAndLinkage`, `TestSkillFeedbackAdjustmentsAndEffectivenessAggregates`, `TestSlice5...` pass; code review of SkillEffectiveness/Adjustments found no blocking defect | No immediate action; optional follow-up: `SkillFeedbackAdjustmentsChecked` rows.Err handling and all-time vs window behavior | Re-review if skill outcome weighting/usage changes or error paths touched |
| Alerts: dedupe/cooldown/refire | **verified** | Existing alert/coalescing tests pass; out-of-order eval miss OPS-07 | Alert owner: fix OPS-07 watermark; add task/eval out-of-order tests | Re-review after watermark change; check audit-id based kinds ordering too |
| Alerts: delivery/retry/per-channel | **verified single-process / at-risk multi-process** | Channel delivery/attempt-cap/per-channel skip tests pass; OPS-16 code-reading risk | Ops owner: clarify deployment model or add claim/lock; add concurrent-tick test | Re-review when HA/multi-process deployment is confirmed or claimed |
| Alerts: config validation/semantics | **failing** (silent no-op keys) | OPS-11; allowlist at db/rsi_ops.go:563-568 vs reads only 3 keys | Alert owner: reject or implement unused keys; per-kind schema tests | Re-review after config schema change; keep backward compatibility for existing rules with inert keys if any |
| Schedules: validation/timezone/window keys | **verified** | `TestScheduleValidationDueTimeAndTimezone`, `ComputeNextRun`, `ScheduleWindowKey` tests pass | — | — |
| Schedules: dispatch/idempotency/retry/audit/update | **at-risk/failing** | OPS-06 (retry), OPS-09 (replay audit/snapshot tx failure), OPS-10 (update audit); dispatch/idempotency tests pass | Schedule owner: retry/backoff design + audit completeness + transactional mutations | Re-review after retry/audit fixes; verify pause semantics unchanged |
| Metrics/KPIs | **failing for two KPIs / verified status semantics** | OPS-08 reproduced; status tests pass; calibration_brier is MAE (documented as MAE in description; name only); lesson_hit_rate = outcome-recorded 'used' ratio (matches doc but semantically coverage, not hit quality) | Metrics owner: completion-time window; update tests/docs; decide whether lesson_hit_rate name/semantics are acceptable | Re-review after KPI window change; define timestamp column per metric in docs |
| Automation pause | **verified execution gates; at-risk reporting** | RunSchedule/EvaluateAlertRules/dreamer/critic fail closed; scheduler paused advances next_run; memory health ignores pause-read error (OPS-13); alert delivery/legacy GC/legislation are not pause-gated (not claimed by docs) | Ops owner: fix health reporting; explicitly document which background loops pause covers (delivery, legislation, GC) | Re-review after pause reporting fix; confirm whether non-RSI loops must honor pause |
| Audit / ops reporting / dashboard | **at-risk** | Audit append-only trigger + filters verified; OPS-10 incomplete update audits; OPS-12 dashboard window; dashboard empty/partial tests pass; no secret leakage confirmed in audit/alert contexts (free-text reason not secret-scanned) | Ops owner: audit completeness + window parse fix; add tests for update audit fields | Re-review after audit changes; audit payload secret/PII screening remains a residual hygiene item |

## 5. Commands and results

Environment used for every Go command:

```sh
export GOCACHE=/tmp/obsidra-gocache GOMODCACHE=/tmp/obsidra-modcache \
  GOPATH=/tmp/obsidra-gopath GOTOOLCHAIN=go1.27.5 \
  OBSIDRA_PG_DSN='postgres://bugdotexe@localhost:5432/obsidra_audit_ops?sslmode=disable'
unset GOSUMDB
```

Existing targeted tests (all pass):

- `go test ./db/ -run 'TestTaskBudgetCRUDAndAudit|TestReserveBudgetCapsSettlementAndRefusal|TestBudgetGoalAndPerIntentTighterCaps|TestBudgetConcurrentReservationInvariant|TestAddIntentEnforcesBudgetsAndPreExistingCounts|TestAddFindingFollowUpIntent|TestSlice4|TestVOIScoring|TestExperimentValidation|TestExperimentOutcomeSettlementAndCalibration' -count=1` → `ok obsidra/db 6.417s`
- `go test ./db/ -run 'TestSchedule|TestAlert|TestMetric|TestEvolutionDashboard|TestRSIOpsUpgrade|TestSlice4|TestVOI|TestExperiment|TestLesson|TestSkillRouting|TestSkillFeedback|TestRSIFeedback|TestT082FindingStatus|TestAddFindingFollowUp' -count=1` → `ok obsidra/db 18.424s` (`/tmp/audit-tests/db-existing.log`)
- `go test ./server/ -run 'TestRSIOps|TestRSISchedule|TestAlertEvent|TestRSIExperimentBudget|TestRSIFeedback|TestRSIAutomation|TestEffectiveDreamerMode' -count=1` → `ok obsidra/server 0.836s` (`/tmp/audit-tests/server-existing.log`)
- `go test ./agent/ -run 'TestAddIntent(PlannerRequiresExperimentFields|StructuredVOIAndLegacyFlagging|BudgetRefusalAndGraphOverviewBudget)' -count=1` → `ok obsidra/agent 0.437s` (`/tmp/audit-tests/agent-existing.log`)
- `node --test web/src/components/rsi/evolution-center-model.test.mjs` → 4 tests pass, 0 fail.

Audit overlay tests (intentional red tests; throwaway, no workspace test file):

- Overlay: `/tmp/audit-tests/overlay.json` maps virtual `db/zz_audit_ops_test.go` → `/tmp/audit-tests/db_audit_ops_test.go`; `/tmp/audit-tests/overlay-server.json` maps virtual `server/zz_audit_ops_test.go` → `/tmp/audit-tests/server_audit_ops_test.go`.
- `go test ./db/ -overlay=/tmp/audit-tests/overlay.json -run '^TestAuditOps' -count=1 -v` → 9 audit tests, 6 FAIL (intentional defects) / 3 PASS (reproduce observed bug behavior with logged evidence), full log `/tmp/audit-tests/db-test-final.log`:
  - `TestAuditOpsVOIExplicitZeroUncertainty` — FAIL: explicit uncertainty 0 → VOI 315.46 = same as 0.5; stored voi 315.46.
  - `TestAuditOpsDiscardOpenIntentLeaksReservation` — FAIL: post-discard reservation intent_id=NULL state=reserved; usage used_intents=1 exhausted=true; new intent refused.
  - `TestAuditOpsReopenReleasesCostReservationAndAllowsOverspend` — PASS (logs bug): used_cost 1.5→0 after block→0 after reopen; B accepted; final consumed 1.5, outcomes total 3.
  - `TestAuditOpsReopenAutoBlockedReason` — FAIL: automatic `ReopenIntentsByBlockedReason("llm_quota_exhausted")` reopened 1, `used_cost=0 used_intents=1`.
  - `TestAuditOpsScheduleRetryAndAuditOnReplay` — PASS (logs gaps): replay audits 1→1; failed run next_run next day, next tick not due.
  - `TestAuditOpsFeedbackFirstOutcomeSticks` — PASS (logs bug): adverse hook updated=1, later improved updated=0 ×3; lesson retired with reason 3 adverse vs 0 improved.
  - `TestAuditOpsAddIntentCostCapRaceViaAdvisoryLock` — FAIL: budget max_cost_usd=5, intent created with 0 cost reservations.
  - `TestAuditOpsKpiWindowUsesCreatedAtForCompletedEvaluations` — FAIL: completed-inside-window eval excluded; both KPIs insufficient_data.
  - `TestAuditOpsRegressionAlertSkipsOutOfOrderCompletedEvaluation` — FAIL: first tick fired eval #2; older eval #1 completion produced fired=0.
- `go test ./server/ -overlay=/tmp/audit-tests/overlay-server.json -run '^TestAuditOpsDashboardToOnlyWindow$' -count=1 -v` → FAIL: to-only older-than-24h window rejected `to must be after from` (log `/tmp/audit-tests/server-dashboard-window.log`).
- Earlier split runs kept: `/tmp/audit-tests/db-test-run-1.log`, `/tmp/audit-tests/db-test-race-1.log`, `/tmp/audit-tests/db-test-kpi-window.log`, `/tmp/audit-tests/db-test-eval-order.log`.

Environment read-only check:

- `test ! -e /Users/bugdotexe/Desktop/obsidra-main/db/zz_audit_ops_test.go && test ! -e /Users/bugdotexe/Desktop/obsidra-main/server/zz_audit_ops_test.go` → both absent (`OVERLAY TARGETS ABSENT IN WORKSPACE` printed).
- `git -C /Users/bugdotexe/Desktop/obsidra-main rev-parse --show-toplevel` → `/Users/bugdotexe` (workspace is not its own git repo); no files were written by this lane. Scratch databases created by overlay tests are dropped by db `TestMain` (`runAndDropScratch`).

## 6. Blockers and unknowns

- **No fixes applied** — read-only audit. All findings still present.
- **Multi-process alert delivery (OPS-16)** not reproduced; requires two server processes or an intentional concurrent-tick harness. Code-reading only; conditional on deployment model.
- **OPS-10 / OPS-13 / OPS-09 second half / OPS-11 / OPS-14** are code-reading only (no dedicated runtime failure injection), though evidence is direct source/grep.
- **OPS-08** existing KPI test seeds `created_at` and omits `completed_at`, so changing to `completed_at` requires updating existing tests; the defect is based on docs wording "completed ... in window" and consistency with alert evaluation.
- **OPS-14 `max_intents`** semantics are not explicitly specified in docs; reported as inert/misleading cap, not as a proven intended-enforcement violation.
- **OPS-03** may be defended as "0 means default" by code comment, but docs and parser accept 0 in [0,1], formula mathematically yields 0, and no "presence" field exists; confidence high it is a mis-scoring bug.
- **Audit/alert secret leakage:** no current automatic secret/PII path confirmed. Context allowlisting is key-based; free-text `reason`/error values (operator text, DB error strings) are not secret-scanned and can be copied into alert context/delivery summaries. Flag as residual hardening item, not a confirmed leak.
- **Pending/unverified code not covered:** actual frontend Evolution Center page event handling; benchmark fixture semantics; critic/rollback logic beyond alert producer text; backup/archive paths beyond `DiscardOpenIntent` reading.
- **No production/live data touched**, no external network/LLM calls; local PostgreSQL only and local fake webhook for existing delivery tests.

## 7. Suggested next steps (priority order)

1. **Fix OPS-01 and OPS-02 first** (budget enforcement/accounting): restore reservations on reopen (manual + automatic LLM-quota path); release/attach reservations transactionally in `DiscardOpenIntent`/terminal settlement; add reconciliation/retry for reserved rows whose intent is terminal or deleted.
2. **Fix OPS-05** (move cost-estimate guard inside `reserveForIntentTx` under advisory lock) with concurrency test; then re-run all budget tests.
3. **Fix OPS-03** (uncertainty presence) and **OPS-04** (outcome precedence/provisional adverse) with tests and docs updates; re-run VOI/frontier/feedback suites.
4. **Fix OPS-07** (completion-order watermark for evaluation_regressed and check audit-id kinds) and **OPS-08** (completion-time KPI window) with new out-of-order/window tests; update alert/KPI docs.
5. **Fix OPS-06/OPS-09/OPS-10** schedule retry/audit/update gaps and **OPS-11** alert config; add audit assertions.
6. **Fix OPS-12/OPS-13/OPS-14/OPS-15/OPS-16** low-severity items; add docs corrections (example max_tool_calls, pause follow-up line, retry wording).
7. Re-run all targeted existing suites + new regression tests; re-audit only the changed paths and confirm no workspace modification from this lane.
