# RSI experiments, value of information (VOI) and enforced budgets

Status: **Slice 4 (US4) implemented** — schema v66. Additive to EV scoring (frontier order unchanged for legacy intents). See `specs/001-rsi-remaining-backlog/` for the contract.

## Structured experiment metadata

Planner-path `add_intent` calls must include an `experiment` object:

```json
{
  "expected_outcome": "cross-tenant response diff on export",
  "value_estimate_usd": 1000,
  "uncertainty_rationale": "tenant scoping is not documented; export uses a different code path",
  "falsifiers": ["foreign id returns 403", "export response is identical for own account only"],
  "competing_hypothesis_ids": [12, 14],
  "uncertainty": 0.5,
  "cost_estimate_usd": 0.4,
  "budget": {"max_intents": 3, "max_cost_usd": 1.5},
  "question_key": "tenant-boundary-export"
}
```

Validation (`db/rsi_experiments.go`):

- `expected_outcome` 1..500 chars; `value_estimate_usd` required finite >= 0; `uncertainty_rationale` 1..1000 chars; `falsifiers` at least one non-empty item (≤10 items, each ≤300 chars); `competing_hypothesis_ids` positive ids (≤16); optional `uncertainty` in [0,1] (explicit `0` scores VOI 0; absent defaults to 0.5); optional `cost_estimate_usd` finite >= 0; optional `budget` caps non-negative. `budget.max_intents` bounds how many non-deleted intents for the task may share the experiment `question_key` (enforced under the task reservation lock; a different `question_key` has its own cap). `budget.max_cost_usd` bounds the intent's cost estimate when the task or experiment configures a cost cap, and a positive estimate is required in that case. `budget.max_tool_calls` is accepted only as `0` (unlimited/no cap); any positive value is refused fail-closed because per-tool-call metering is not wired, so the planner contract must not advertise a positive tool-call cap. Optional `question_key`.
- When alternatives exist (an intent linked to a hypothesis, or multiple hypotheses share the experiment's `question_key`), `competing_hypothesis_ids` must be present/non-empty; otherwise it must be an array (may be empty).
- Missing/invalid fields on the planner path are refused **before any budget reservation or node write**.
- Legacy/non-planner callers omitting `experiment` are accepted and flagged `legacy_unstructured: true`; malformed experiment objects are still refused. Legacy intents keep `voi_score = 0` and EV-only ordering.
- Hypotheses gained `falsifier`, `question_key`, `predicted_outcome` columns (all default empty; existing rows readable; `question_key` indexed).

## EV and VOI scoring

EV is unchanged: `ev_score = payout * likelihood / cost` (class priors, planner overrides, grounded boost, learned priors).

VOI is deterministic and additive:

- `distinguishing_power = min(1, log2(1 + n) / log2(9))` where `n` is the number of competing hypotheses (`n <= 0 -> 0`).
- `voi_score = round2(value_estimate_usd * uncertainty * distinguishing_power / cost_units)` (uncertainty defaults to 0.5; out of range clamps; legacy/absent experiment -> 0).
- `total_score = ev_score + voi_score`; stored in `exploration_nodes.voi_score` and in payload `ev` as `{..., voi_score, distinguishing_power, total_score}`.

Frontier ordering: operator directives first, Dreamer blindspot gap-fillers second, then `(ev_score + voi_score) DESC, ev_score DESC, priority DESC, id ASC`. Structured experiments therefore lift by VOI while legacy intents keep their exact EV ordering (VOI=0); ties fall back deterministically to EV, priority, id. `graph_overview` adds `budget` (caps/usage/exhausted) and `experiment_intents` (intent_id/state/EV/VOI/total/legacy flag/expected_outcome/falsifiers/distinguishing_power/calibration_signal).

## Budgets and reservations

`task_budgets` (one row per task; absent = unlimited):

- `max_intents`, `max_cost_usd`, `max_tool_calls`, `max_wall_seconds`; `0` = unlimited; `updated_by`/`updated_at`.
- `GET/PUT /api/tasks/{id}/budget`; PUT is a complete replacement (omitted fields become 0/unlimited), validates non-negative finite values and integer caps, and writes a `task_budget.set` audit row with the authenticated operator actor.

`budget_reservations` is the ledger (`kind`: `intent|cost_usd|tool_call|wall_seconds`; `state`: `reserved|consumed|released`; optional `intent_id`/`goal_id`; `amount`; `reason`).

- `ReserveBudget` takes `pg_advisory_xact_lock(task_id)`, evaluates all caps, and inserts a reservation only if every cap allows it. Over-budget returns `*BudgetExhaustedError` whose `Error()` is a compact JSON object `{"error":"budget_exhausted","kind":...,"scope":task|intent|goal,"cap":...,"used":...,"requested":...,"task_id":...}`; no reservation row is written.
- Effective caps: task cap is the task-wide bound; `max_intents` usage counts reserved/consumed intent reservations **plus pre-existing intents with no live intent reservation** (so setting a budget after intents exist cannot be bypassed); goal-level `budget_max_intents` (via intent `goal_id`/goal payload or `GoalID` request) counts only intents for that goal and is checked as a tighter bound; per-intent `budget` caps (`Limits`) are checked against that intent's own usage (`scope:intent`).
- `AddIntent` reserves the intent unit plus the experiment `cost_estimate_usd` under one lock **before** creating the node; reservation ids are attached to the node after insert; a failed node write releases them. Refused intents create no node and no reservation. Terminal intent state consumes/releases its reservations (`SettleIntentBudget`).
- `SettleBudgetReservation(id, consumed|released, actualAmount?, reason?)` transitions reserved→consumed/released (with actual cost/units); double settlement is refused. `BudgetUsageForTask` / `BudgetReservationSummaryForTask` feed the operator view (`budget`, `usage` reserved/consumed per kind + used/exhausted, `effective` caps).
- Cost/tool/wall enforcement boundary: intents and experiment cost estimates are enforced at creation; tool-call and wall-time reservations are enforced through `ReserveBudget`/`SettleBudgetReservation` for callers that reserve them (automated per-tool wrappers are not added in this slice). No target traffic is involved in budget accounting.
- Experiment `budget.max_intents` is enforced at `AddIntent` under the same per-task advisory lock: intents sharing the experiment `question_key` (counted across non-deleted intent nodes in the task) plus the new intent may not exceed the cap; refusal returns `*BudgetExhaustedError` (kind `intent`, scope `intent`, cap/used/requested populated) with no node or reservation written. Without a `question_key` the cap retains its single-intent meaning (`>=1` permits the one intent).

## Experiment outcomes and calibration

`rsi_experiment_outcomes` has one row per intent (unique `intent_id`) with expected snapshot, actual outcome, expected value, VOI at creation, actual cost USD, calibration signal, status (`pending|settled`), created/settled timestamps.

- Settlement is idempotent (`ON CONFLICT (intent_id) DO UPDATE`): `SettleExperimentOutcome(intentID, actualOutcome, actualCost?)` and automatic settlement from `SetNodeState` on terminal intent states (`done|blocked|exhausted|stopped|deleted`); terminal state also settles the intent budget.
- Expected snapshot captures expected outcome/value/falsifiers/rationale/cost estimate; hypothesis ids combine `competing_hypothesis_ids` with `hypothesis_id`.
- Actual cost defaults to consumed cost reservations; for a successful (`done`) run with no consumed cost row it falls back to the experiment cost estimate. Released/blocked/stopped/deleted runs report 0.
- Calibration signal is deterministic: `actualSuccess - expectedProbability`, where expected probability is the payload EV `likelihood` (default 0.5) and actual success is 1 for `done`/`confirmed`/`met` or `actual.success=true`, else 0. Stored rounded to 4 decimals for future prior/EV recalibration; `RefreshLearnedPriors` continues reading existing settled-intent/finding outcomes (outcome rows are additive history).
- `GET /api/rsi/experiments?task_id=&status=&limit=&before_id=` lists structured and legacy-flagged experiment intents with metadata/outcome/VOI; `GET /api/rsi/experiments/{intent_id}` returns detail + outcome; missing/invalid inputs `400/404`, no-DB `503`.

## Upgrade and compatibility

Schema v66 is additive: existing intents keep `voi_score=0` and EV ordering; legacy writes are flagged not refused; hypotheses keep existing rows with empty new fields; absent budgets are unlimited and create no reservation rows; existing outcome/hypothesis tables unchanged. Re-running migrations on an up-to-date database performs no DDL.

## Limits and security notes

- All budget/experiment endpoints are authenticated under `/api`; operator mutations audit with actor `obsidra`; no secrets/credentials are stored in budget, refusal, or outcome fields (only ids, amounts, scores, and bounded reasons/notes).
- Inputs are bounded and validated before DB; SQL is parameterized; `pg_advisory_xact_lock` serializes concurrent reservations per task, and FK constraints keep reservations/intents/goals/tasks consistent.


## Review hardening (slice-4 review fixes, commit 50695ab)

- **Terminal settlement is wired into production paths**: `SettleIntentClaim` (`done|blocked|exhausted|stopped`), `SettleIntentClaimBlocked`, `StopOpenIntents`, `SoftDeleteIntent`, `SetIntentState`, `CompareAndSetIntentState`, `SetNodeState` all settle outcome + reservations. `CancelIntent` releases the removed intents' `reserved` reservations inside the deletion transaction (before `DELETE`, avoiding FK `SET NULL` orphans). Settlement order is budget first, then outcome: `done` consumes intent + cost reservations and the outcome reads the consumed cost (fallback to cost estimate only when successful with no consumed row); every other terminal state (`blocked|exhausted|stopped|deleted`) releases reservations and reports `actual_cost_usd=0`. Reopen clears the prior settled outcome and atomically re-establishes the released experiment cost reservation under the per-task advisory lock; if the cap can no longer cover it, reopen is refused and the intent stays terminal. `max_intents` continues to count the reopened intent via the existing-intent fallback, so no extra intent unit is reserved.
- **Cost caps require explicit cost estimates**: when the task budget or experiment budget sets `max_cost_usd > 0`, `AddIntent` refuses without a positive `cost_estimate_usd` before any node/reservation write.
- **Goal cap attribution**: an intent without explicit `goal_id` is attributed to the task's single open goal (if exactly one exists); when multiple open goals exist attribution is not guessed (goal cap applies only to explicit `goal_id` intents; documented residual). An explicit `goal_id` must belong to the task's exploration as a goal, else refused. Goal-level `budget_max_intents` counts reserved goal-scoped intents.
- **Reopen/rerun**: `ReopenIntent`/`ReopenBlockedIntents`/`ReopenIntentsByBlockedReason` clear a prior settled outcome and restore the released cost reservation transactionally under the task advisory lock; over-cap reopens are refused with `*BudgetExhaustedError` and leave the intent terminal. Intent units remain counted by the unbacked-intent fallback, and a still-live cost reservation left by failed settlement is reused rather than duplicated.
- **Narrowed unenforced caps**: `max_tool_calls` and `max_wall_seconds` are rejected by `SetTaskBudget`/`PUT /budget` and `budget.max_tool_calls > 0` is rejected in experiment metadata (tool-call/wall-time execution metering is not wired; accepting these caps would be a bypass). `budget.max_tool_calls: 0` (or omission) is accepted; planner examples and tool schemas must not advertise a positive tool-call cap. `budget.max_intents > 0` is enforced as the question_key-scoped cap above. `tool_call`/`wall_seconds` reservation rows remain internal bookkeeping primitives.
- `PUT /api/tasks/{id}/budget` uses strict JSON validation (no unknown keys, `null`, duplicate keys, non-integer numbers, or trailing data); `SetTaskBudget` takes the per-task advisory lock; `AddIntent` task lookup fails closed on query errors.
- `GET /api/rsi/experiments?status=` filters in SQL before `LIMIT`/cursor (no empty page with `has_more`); pre-v66/unflagged intents are listed and flagged `legacy_unstructured`; empty `competing_hypothesis_ids` cannot satisfy the alternatives rule and duplicate ids are rejected; VOI math is finite-guarded.
