# RSI Evolution Center and operating cadence

Status: **Slice 7 (US7) implemented (backend + minimal console)** — schema v69. See `specs/001-rsi-remaining-backlog/tasks.md` notes for console/automation-hook partials.

## Capability snapshots and schedules

- Existing manual snapshots (`POST /api/rsi/capability/snapshot`, `GET /api/rsi/capability`) keep their shape; snapshot rows gain additive `schedule_id`, `window_key`, `trigger` (`manual|schedule|retry|api`; legacy/manual rows read `manual` with empty schedule/window).
- `rsi_schedules`: `name`, `kind` (`capability_snapshot|alert_eval|metric_recompute`), `cadence` (`daily|weekly`), `at_time` (`HH:MM`), `day_of_week` (0–6 for weekly), `timezone` (IANA), `window_days` 1–90, `enabled` (default **false**), `last_run_at`, `next_run_at`, `last_error`, `created_by`/`updated_by`, timestamps.
- `ComputeNextRun` computes the next occurrence strictly after now in the schedule timezone; `ScheduleWindowKey` yields `YYYY-MM-DD` (daily) or ISO week `YYYY-Www` (weekly) in that timezone.
- Idempotency: unique partial index `uq_rsi_capability_snapshots_schedule_window(schedule_id, window_key) WHERE schedule_id IS NOT NULL AND window_key <> ''`; `RunSchedule` computes metrics via the existing `ComputeCapabilitySnapshot`, inserts inside a transaction with `ON CONFLICT ... DO NOTHING`, and returns the existing snapshot (`created=false`) on restart/retry/replay. Failures record `last_error` + `schedule.failed` audit and advance `next_run_at` so the next tick retries; manual snapshots coexist unchanged.
- Pause suppression: `RunSchedule` checks `rsi_automation_paused`; an unreadable pause state suppresses the run (fail closed) and records the reason. `RunDueSchedules` runs bounded due schedules; `runRSIScheduler` ticks every 30s (ctx-aware shutdown) and is started with the other server loops.
- Endpoints: `GET/POST /api/rsi/schedules`, `PUT/DELETE /api/rsi/schedules/{id}`, `POST /api/rsi/schedules/{id}/run`; validation before DB/no-DB, 400/404/503, audit.

## Alerts

- `rsi_alert_rules`: `name`, `kind` (`capability_drop|rollback|evaluation_regressed|budget_exhausted|schedule_failed|task_failed`), `severity` (`info|warning|critical`), allowlisted `config` keys (`metric`, `threshold`, `min_samples`, `window_minutes`, `max_drop`, `max_error_rate`, `min_verified_findings`, `reason`), `cooldown_seconds` 0–86400, `channel_ids` (positive, ≤20), `enabled` (default **false**), audit fields.
- `rsi_alert_events`: one firing event per `(rule_id, dedupe_key)` via partial unique index; `FireAlertEvent` under rule row lock:
  - suppressed within cooldown (existing firing event returned, `suppressed=true`, no new row/notification);
  - after cooldown re-fires the same firing event (refreshed context/last_fired, notification reset pending, `alert.fired` audit);
  - after resolution a new firing event is created;
  - disabled rule → `ErrAlertDisabled`; context is allowlisted (`task_id`, `finding_id`, `evaluation_id`, `rollback_id`, `schedule_id`, `metric`, `value`, `threshold`, `reason`, `status`, `count`; strings ≤300 runes; all other keys/nested values dropped; `kind` added).
- Delivery: `MarkAlertDelivery` records `sent|failed|pending|skipped` + bounded error and increments `delivery_attempts`; `RetryAlertEvent` resets pending/increments attempts (cap 10, refuses resolved) with `alert.retry` audit; `ResolveAlertEvent` sets resolved/resolved_at/skipped pending + `alert.resolved` audit. Channel dispatch itself is represented by delivery state (existing channel transport hookup is a follow-up).
- Endpoints: `GET/POST /api/rsi/alert-rules`, `PUT/DELETE /api/rsi/alert-rules/{id}`, `GET /api/rsi/alerts?status=&rule_id=&limit=&before_id=`, `POST /api/rsi/alerts/{id}/retry`, `POST /api/rsi/alerts/{id}/resolve`.

## Metric definitions and derived KPIs

`rsi_metric_definitions` stores versioned definitions (`metric_key`, `display_name`, `description`, `numerator`, `denominator`, `window_rule`, `version`). `SeedMetricDefinitions` is idempotent (insert-on-conflict-do-nothing, version 1); seeded keys:

| key | numerator / denominator | window |
|---|---|---|
| `cost_per_verified_finding` | consumed `budget_reservations.amount` (`kind=cost_usd`) / verified findings | window |
| `calibration_brier` | sum abs `calibration_signal` / settled `rsi_experiment_outcomes` | window |
| `benchmark_lift` | sum `metrics.delta.acceptance_rate` / completed shadow evals with numeric delta | window |
| `shadow_acceptance_rate` | completed shadow evals with verdict `improved` / completed shadow evals | window |
| `lesson_hit_rate` | `rsi_lesson_usage.used` / all usage rows | window |

`ComputeDerivedKPIs(from,to)` returns explicit `status`:
- `ok`: full numerator/denominator present;
- `partial`: some required inputs missing (verified findings without consumed cost rows; some completed evaluations lack numeric delta) — value computed from available samples with reason;
- `insufficient_data`: zero samples — `value=null` with reason (never zero-filled as if real).

## Audit, automation pause and dashboard

- `GET /api/rsi/audit?actor=&action=&object_kind=&object_id=&since=&limit=&before_id=` pages the append-only foundation `rsi_audit_log` with action filtering (`action` added to `RSIAuditFilter`).
- Automation: `GET /api/rsi/automation` reads `rsi_automation_paused`; a read error returns 503 (fail closed). `POST/PUT /api/rsi/automation/pause` with `{paused: bool, reason?}` writes setting + `automation.pause.set` audit in one transaction. Scheduler and DB `RunSchedule` suppress non-safety automation while paused; manual snapshots/rollbacks remain available. Dreamer/critic mode resolution and pause behavior are documented in `docs/rsi-lessons.md`/`docs/rsi-critic.md`; critic/alerts pause wrappers are follow-ups.
- `GET /api/rsi/dashboard?from=&to=` returns a composite (all from stored records, honest empties): `generated_at`, `window_start/end`, `automation` (`paused`, modes, `pause_read_error`), `snapshots`, `kpis`, `risk_tiers`, `schedules`, `alert_rules`, `firing_alerts`, `metric_definitions`, `recent_audit`, `counts` (candidates, benchmark runs, evaluations, memory proposals, blindspots, KB entries, legislation proposals, schedules/alerts/snapshots).

## Console

- `web/src/lib/api.ts` adds `api.rsiOps` (dashboard, schedules CRUD/run, alert rules CRUD, alerts list/retry/resolve, metric definitions, audit, automation get/pause, manual snapshot).
- `web/src/components/rsi/evolution-center-model.mjs`: pure period selection (`24h|7d|30d`), KPI state mapping (`ok|partial|insufficient|empty|error|legacy`), dashboard mapping and action descriptors; covered by `evolution-center-model.test.mjs` (`node --test` passes).
- `web/src/app/(main)/system/evolution/page.tsx`: Evolution Center page with refresh, pause/resume, manual snapshot, KPI cards with explicit insufficient/partial states, snapshots, firing alerts with retry, schedules, recent audit, loading/error/empty states; sidebar entry added under System.
- Partial: full schedule/alert-rule CRUD forms and promote/rollback/proposal/KB/legislation/learning/risk/critic/benchmark actions in the console are not all wired in this slice; `npm run check` has known pre-existing errors (see validation report).

## Operator runbook

1. Enable schedules/alert rules explicitly (`enabled: true`); both default disabled. Set timezone and `window_days`; run a schedule manually (`POST /api/rsi/schedules/{id}/run`) and verify the returned `window_key` before enabling.
2. Pause non-safety automation (`POST /api/rsi/automation/pause {"paused":true,"reason":"..."}`) before maintenance/rollback; manual snapshots and manual rollback APIs remain usable.
3. Roll back: unpause, roll back the active target via existing rollback endpoint; scheduled snapshots resume idempotently (no duplicate for the same window key).
4. Alerts: check `GET /api/rsi/alerts?status=firing`; retry failed delivery (`POST .../retry`, cap 10 attempts); resolve with reason after remediation. Sentinel/secret values are dropped by context allowlisting.
5. KPIs showing `insufficient_data` mean zero samples in the window — do not read them as 0; `partial` shows the computed value plus missing-input reason.

## Verification notes

- `go test ./db/ -run 'TestSchedule|TestAlert|TestMetric|TestEvolutionDashboard|TestRSIOpsUpgrade'` and `go test ./server/ -run 'TestRSIOps'` pass.
- Console model: `node --test web/src/components/rsi/evolution-center-model.test.mjs` passes (3/3).
- Full web `npm run check`/`build:static` are not green due the pre-existing 84-error baseline (see validation report); the new page/API additions were not verified by a full Next build in this environment.
- Alert event hooks (snapshot/eval/rollback/task) and channel dispatch are DB/API primitives only; schedules and alert rules default disabled.

### Evaluator updates (goal round 2)

- `EvaluateAlertRules` now scans all enabled rules (up to 1000) and supports `capability_drop`: compares the two latest capability snapshots on a configured numeric metric (`config.metric`, default `findings_created`; `config.max_drop` default 0.20) and fires once per latest-snapshot id when the relative drop meets the threshold.
- Alert evaluation runs on the scheduler tick and suppresses while automation is paused or the pause state is unreadable.
- `Max`/burst coalescing and channel delivery remain accepted follow-ups (per-source dedupe prevents duplicate incidents; bursts may emit up to 20 events/tick).

### Evolution Center console (T121/T122)

`/system/evolution` renders KPI cards, capability snapshots, firing alerts, schedules, alert rules, recent audit and automation pause state, and wires operator actions through the authenticated API client (`web/src/lib/api.ts` `rsiOps`): pause/resume, manual snapshot, alert retry/resolve, schedule create/run/toggle/delete, alert-rule create/toggle/delete, candidate promotion (candidate id + completed evaluation id + note), target rollback, pending memory proposal load with approve/reject/withdraw, risk-tier classification, and critic mode/challenge forms. Every action has loading/disabled state and surfaces API errors in-page; no secrets or raw provider payloads are rendered. Full candidate/lesson detail panels and browser automation tests remain follow-ups (T121/T123).

#### Read-only panels (round 7)

The console also renders advisory read-only panels: risk-tier counts, capability history with `findings_by_risk_tier`, candidate registry, shadow evaluations, strategy targets, rollbacks, blindspots, lessons and skill effectiveness. Each panel degrades independently (partial data shows an "unavailable" note; empty states are explicit); no panel alters scope/egress or proof gates.

### Alert evaluation and channel delivery (T116 closure)

- `EvaluateAlertRules` now tracks per-rule source progress via the monotonic `source_id` stored in each event context (allowlisted): each source fires at most once even across restarts/resolves; all new sources for a rule/kind in one tick coalesce into a single burst event (`count`, highest `source_id`), and rule cooldown suppresses new bursts until elapsed.
- A server delivery worker (`server/rsi_alert_delivery.go`, 30s tick) drains pending `rsi_alert_events` and sends through the notification channels listed in the rule's `channel_ids` (enabled channels only, bounded 10s send timeout). Outcomes update `notification_status` (`sent|failed|skipped`), `notification_error` and `delivery_attempts`; failed events can be retried with `POST /api/rsi/alerts/{id}/retry`, which resets pending and re-delivers. Rules with no channels are marked `skipped`. Delivery failures/disabled channels are recorded; the event-level cap remains 10 attempts.
- Tests: `TestAlertBurstCoalescingAndCooldown` (db) and `TestAlertEventChannelDeliveryAndRetry` (server, fake local webhook: success, failure + retry, no-channel skip); local webhook delivery requires `OBSIDRA_NOTIFY_ALLOW_LOCAL=1` only in tests.
