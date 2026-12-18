# RSI Evolution Center and operating cadence

Status: **Slice 7 (US7) implemented (backend + console), web/CI audit remediation applied (2026-12-18)** — schema v70. See `specs/001-rsi-remaining-backlog/tasks.md` notes for remaining follow-ups.

## Capability snapshots and schedules

- Existing manual snapshots (`POST /api/rsi/capability/snapshot`, `GET /api/rsi/capability`) keep their shape; snapshot rows gain additive `schedule_id`, `window_key`, `trigger` (`manual|schedule|retry|api`; legacy/manual rows read `manual` with empty schedule/window).
- `rsi_schedules`: `name`, `kind` (`capability_snapshot|alert_eval|metric_recompute`), `cadence` (`daily|weekly`), `at_time` (`HH:MM`), `day_of_week` (0–6 for weekly), `timezone` (IANA), `window_days` 1–90, `enabled` (default **false**), `last_run_at`, `next_run_at`, `last_error`, `created_by`/`updated_by`, timestamps.
- `ComputeNextRun` computes the next occurrence strictly after now in the schedule timezone; `ScheduleWindowKey` yields `YYYY-MM-DD` (daily) or ISO week `YYYY-Www` (weekly) in that timezone.
- `RunSchedule` dispatches on `kind`: `capability_snapshot` computes and stores the snapshot; `alert_eval` calls `EvaluateAlertRules` and returns the fired `alert_events`/`alert_events_fired` without creating a snapshot; `metric_recompute` calls `ComputeDerivedKPIs` for the schedule window and returns `kpis` without creating a snapshot. All successful kinds update `last_run_at`/`next_run_at` and write a `schedule.run` audit; snapshot replays (`created=false`) also write `schedule.run` with `replayed=true`. Failures (including snapshot-transaction/audit failures) route through `fail()`: they record `last_error` + `schedule.failed` audit and leave `next_run_at=now` so the next scheduler tick retries. Manual snapshots coexist unchanged.
- Snapshot idempotency: unique partial index `uq_rsi_capability_snapshots_schedule_window(schedule_id, window_key) WHERE schedule_id IS NOT NULL AND window_key <> ''`; `RunSchedule` inserts inside a transaction with `ON CONFLICT ... DO NOTHING`, and returns the existing snapshot (`created=false`) on restart/retry/replay. Alert evaluation is deduplicated by the event source watermark/cooldown; metric recompute is a pure calculation and persists no snapshot.
- Pause suppression: `RunSchedule` checks `rsi_automation_paused`; an unreadable pause state suppresses the run (fail closed) and records the reason. `RunDueSchedules` runs bounded due schedules; `runRSIScheduler` ticks every 30s (ctx-aware shutdown) and is started with the other server loops.
- Endpoints: `GET/POST /api/rsi/schedules`, `PUT/DELETE /api/rsi/schedules/{id}`, `POST /api/rsi/schedules/{id}/run`; validation before DB/no-DB, 400/404/503, audit.

## Alerts

- `rsi_alert_rules`: `name`, `kind` (`capability_drop|rollback|evaluation_regressed|budget_exhausted|schedule_failed|task_failed`), `severity` (`info|warning|critical`), per-kind validated `config`, `cooldown_seconds` 0–86400, `channel_ids` (positive, ≤20), `enabled` (default **false**), audit fields. Config semantics: common `window_minutes` (1–1440, default 60) and `reason` (operator annotation, 1–300 chars, appended to the event reason). `capability_drop`: `metric` (default `findings_created`), `max_drop` in (0,1] (default 0.20), and `threshold` as an alias for `max_drop` when `max_drop` is absent. `evaluation_regressed` evidence gates (missing evidence fails closed): `threshold` minimum acceptance-rate drop in (0,1], `min_samples` cases ≥1, `max_error_rate` candidate failures/cases in [0,1], `min_verified_findings` ≥1 (from `samples.verified_findings` or `candidate.verified_findings`). `rollback|budget_exhausted|schedule_failed|task_failed`: `threshold` is the minimum matching-source count in the burst (integer 1–1000, default 1); `metric` is an optional context label. Unsupported/inapplicable keys or invalid values are refused with 400 before any write; already-stored legacy rows remain readable.
- `rsi_alert_events`: one firing event per `(rule_id, dedupe_key)` via partial unique index; `FireAlertEvent` under rule row lock:
  - suppressed within cooldown (existing firing event returned, `suppressed=true`, no new row/notification);
  - after cooldown re-fires the same firing event (refreshed context/last_fired, notification reset pending, `alert.fired` audit);
  - after resolution a new firing event is created;
  - disabled rule → `ErrAlertDisabled`; context is allowlisted (`task_id`, `finding_id`, `evaluation_id`, `rollback_id`, `schedule_id`, `metric`, `value`, `threshold`, `reason`, `status`, `count`; strings ≤300 runes; all other keys/nested values dropped; `kind` added).
- Delivery: the 30-second worker sends each pending event to its rule's enabled notification channels and records `sent|failed|skipped` + bounded error via `MarkAlertDelivery`, incrementing `delivery_attempts` (capped at 10; a pending row at the cap can be finalized once). Overlapping server processes cannot both deliver the same pending event: each worker atomically claims an event with a per-event PostgreSQL session advisory lock on a pinned connection (`ClaimPendingAlertEvent`) and re-checks pending status/attempt cap under the claim; an unclaimed event is skipped until the holder releases the lock. `RetryAlertEvent` resets pending/increments attempts (cap 10, refuses resolved) with `alert.retry` audit; `ResolveAlertEvent` sets resolved/resolved_at/skipped pending + `alert.resolved` audit. `rsi_alert_event_deliveries` stores durable per-channel outcomes (`event_id, channel_id, status, attempts, last_error`): a retry skips channels already `sent` and re-sends only failed channels, and refiring an event after its cooldown clears those rows for a fresh notification cycle (retry itself preserves them). Rule channel ids are deduplicated per fan-out.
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
- `partial`: some required inputs missing (verified findings without consumed cost rows; some completed evaluations lack numeric delta) — value computed from available samples with reason, or `value=null`/display `—` when no cost rows exist while verified findings do; the console labels this state **Partial**, never "No value";
- `insufficient_data`: zero samples — `value=null` with reason (never zero-filled as if real).

`benchmark_lift` and `shadow_acceptance_rate` window completed shadow evaluations by `COALESCE(completed_at, created_at)` (fallback to creation time only when completion time is absent); the alert evaluator uses the same completion-time attribution.

## Audit, automation pause and dashboard

- `GET /api/rsi/audit?actor=&action=&object_kind=&object_id=&since=&limit=&before_id=` pages the append-only foundation `rsi_audit_log` with action filtering (`action` added to `RSIAuditFilter`).
- Automation: `GET /api/rsi/automation` reads `rsi_automation_paused`; a read error returns 503 (fail closed). `POST/PUT /api/rsi/automation/pause` with `{paused: bool, reason?}` writes setting + `automation.pause.set` audit in one transaction. Scheduler and DB `RunSchedule` suppress non-safety automation while paused; manual snapshots/rollbacks remain available. `GET /api/rsi/memory/health` reports `automation_paused=true` and a `pause_read_error` message when the pause setting cannot be read (reporting fails closed like execution). Dreamer/critic mode resolution and pause behavior are documented in `docs/rsi-lessons.md`/`docs/rsi-critic.md`; critic/alerts pause wrappers are follow-ups.
- `GET /api/rsi/dashboard?from=&to=` returns a composite (all from stored records, honest empties): `generated_at`, `window_start/end`, `automation` (`paused`, modes, `pause_read_error`), `snapshots`, `kpis`, `risk_tiers`, `schedules`, `alert_rules`, `firing_alerts`, `metric_definitions`, `recent_audit`, `counts` (candidates, benchmark runs, evaluations, memory proposals, blindspots, KB entries, legislation proposals, schedules/alerts/snapshots).

## Console

- `web/src/lib/api.ts` exposes `api.rsiOps`: dashboard; schedules CRUD/run; alert rules CRUD; alerts list/retry/resolve; metric definitions; audit; automation get/pause; manual snapshot; critic mode/challenge; risk-tier classification; candidate promotion/evidence; target rollback; pending memory-proposal load and approve/reject/withdraw; and read-only panel feeds. `capabilitySnapshots()` calls the registered `GET /api/rsi/capability?limit=10` route (not the removed `/capability/snapshots` path).
- `web/src/components/rsi/evolution-center-model.mjs`: pure period selection (`24h|7d|30d`), KPI state mapping (`ok|partial|insufficient|empty|error|legacy`; partial+null → **Partial**/`—`), dashboard mapping, action descriptors, server-DTO panel mappers (`active_version_id`/`previous_version_id` → builtin only when null; `outcome`; learning `line`/`host`/`kind`; legislation `description`/`basis`; metric `window_rule`; skill `score`; payload-aware memory proposals) and `runOperatorAction`/`proposalActionDoneMessage` (reload only after success, keep action errors, grammatical past tense). Covered by `evolution-center-model.test.mjs` and `evolution-center-contract.test.mjs` (`node --test` passes).
- `web/src/app/(main)/system/evolution/page.tsx` uses those pure mappings for every read-only panel and KPI state (no page-local duplicate `kpiKind`), and surfaces API errors from memory-proposal actions without the follow-up pending-list load overwriting them. The console renders KPIs, snapshots, firing alerts, schedules, alert rules, recent audit, automation pause state, candidate evidence, and all read-only panels listed below; sidebar entry is under System.
- Mock preview (`NEXT_PUBLIC_MOCK=1`) covers `/system/evolution` with synthetic `rsiOps` data in `web/src/lib/mock/rsi-mock.ts`: the page renders (no unhandled route) and `mock-contract.test.mjs` enumerates every `rsiOps` route, plus the memory-proposal rejection error. Demo values are explicitly synthetic and never imply real RSI evidence.

## Operator runbook

1. Enable schedules/alert rules explicitly (`enabled: true`); both default disabled. Set timezone and `window_days`; run a schedule manually (`POST /api/rsi/schedules/{id}/run`) and verify the returned `window_key` before enabling.
2. Pause non-safety automation (`POST /api/rsi/automation/pause {"paused":true,"reason":"..."}`) before maintenance/rollback; manual snapshots and manual rollback APIs remain usable.
3. Roll back: unpause, roll back the active target via existing rollback endpoint; scheduled snapshots resume idempotently (no duplicate for the same window key).
4. Alerts: check `GET /api/rsi/alerts?status=firing`; retry failed delivery (`POST .../retry`, cap 10 attempts); resolve with reason after remediation. Sentinel/secret values are dropped by context allowlisting.
5. KPIs showing `insufficient_data` mean zero samples in the window — do not read them as 0; `partial` shows the computed value plus missing-input reason.

## Verification notes

- `go test ./db/ -run 'TestSchedule|TestAlert|TestMetric|TestEvolutionDashboard|TestRSIOpsUpgrade'` and `go test ./server/ -run 'TestRSIOps'` pass.
- Focused web/CI remediation checks (2026-12-18): `node --test web/src/components/rsi/evolution-center-model.test.mjs web/src/components/rsi/evolution-center-contract.test.mjs` (9/9), `node --test web/src/lib/mock-contract.test.mjs` (6/6, includes 39 `rsiOps` contract rows and the Evolution Center render/reject flows), `node --test web/src/lib/sse-url.test.mjs` (5/5), `node --test web/src/lib/setup-token.test.mjs` (4/4), `node --test web/src/lib/ci-workflow.test.mjs` (3/3). The full web suite (338/338), `npm run check` exit 0 (no errors) and `npm run build:static` exit 0 were run in a throwaway overlay with installed dependencies; see CHANGELOG for the dated verification record.
- The earlier claims that the console was only partially wired and that `npm run check`/`build:static` were not green are stale: the console now wires the workflow above, and the 2026-12-18 overlay run of `npm run check` and `NEXT_TELEMETRY_DISABLED=1 npm run build:static` exited 0 (`/system/evolution` emitted). `npm run check` still reports non-blocking warnings/infos; it is error-free.
- CI/release: `.github/workflows/ci.yml` `pg` job runs `go test ./... -count=1 -p 1 -timeout 45m` against Postgres (all test-bearing packages, including `bench`, `browser`, `evidence`, `recon`, and DB-backed `jsanalysis`/`ingest` tests), the `web` job runs node tests + `npm run check` + `npm run build:static`, and `.github/workflows/release.yml` calls `ci.yml` as a reusable workflow so every release job is transitively gated on it. GitHub Actions runtime itself was not executed in this environment; YAML parsing and workflow contract tests passed.
- Sentinel read-surface sweep (`server/rsi_sentinel_sweep_test.go`) now drives `s.Handler()` with a signed JWT and asserts 401 without auth / 200 with auth for every surface; the three stale paths (`/api/rsi/skill-routing-decisions`, `/api/exploration/findings/{id}/cold-reviews`, `/api/rsi/capability?limit=10`) were corrected, so the sweep fails if a read route is missing from the mux.
- Benchmark thresholds: omitted threshold keys keep documented defaults, explicit `0` for `max_false_positive_rise`/`max_acceptance_drop` is preserved as a strict zero-tolerance policy, explicit non-positive `min_lift`/`min_samples` or null thresholds fail manifest loading, and tests cover zero-tolerance regression detection (`TestFixtureThresholdDefaultsHonorExplicitZero`, `TestFixtureExplicitZeroThresholdsAreEnforced`, `TestFixtureZeroMinGuardsAreRejected`).
- Alert event hooks (snapshot/eval/rollback/task) are wired; multi-channel delivery records durable per-channel state. Schedules and alert rules default disabled.

### Evaluator updates (goal round 2)

- `EvaluateAlertRules` now scans all enabled rules (up to 1000) and supports `capability_drop`: compares the two latest capability snapshots on a configured numeric metric (`config.metric`, default `findings_created`; `config.max_drop` default 0.20) and fires once per latest-snapshot id when the relative drop meets the threshold.
- Alert evaluation runs on the scheduler tick and suppresses while automation is paused or the pause state is unreadable.
- `Max`/burst coalescing and channel delivery remain accepted follow-ups (per-source dedupe prevents duplicate incidents; bursts may emit up to 20 events/tick).

### Evolution Center console (T121/T122)

`/system/evolution` renders KPI cards, capability snapshots, firing alerts, schedules, alert rules, recent audit and automation pause state, and wires operator actions through the authenticated API client (`web/src/lib/api.ts` `rsiOps`): pause/resume, manual snapshot, alert retry/resolve, schedule create/run/toggle/delete, alert-rule create/toggle/delete, candidate promotion (candidate id + completed evaluation id + note), target rollback, pending memory proposal load with approve/reject/withdraw, risk-tier classification, and critic mode/challenge forms. Every action has loading/disabled state and surfaces API errors in-page; no secrets or raw provider payloads are rendered. Full candidate/lesson detail panels and browser automation tests remain follow-ups (T121/T123).

#### Read-only panels (round 7)

The console also renders advisory read-only panels: risk-tier counts, capability history with `findings_by_risk_tier`, candidate registry, shadow evaluations, strategy targets, rollbacks, blindspots, lessons and skill effectiveness. Each panel degrades independently (partial data shows an "unavailable" note; empty states are explicit); no panel alters scope/egress or proof gates.

### Alert evaluation and channel delivery (T116 closure)

- `EvaluateAlertRules` now tracks per-rule source progress via the monotonic `source_id` stored in each event context (allowlisted): each source fires at most once even across restarts/resolves; all new sources for a rule/kind in one tick coalesce into a single burst event (`count`, highest `source_id`), and rule cooldown suppresses new bursts until elapsed. `evaluation_regressed` uses completion time (epoch microseconds) as its watermark so older-created/later-completed regressions still fire; `source_id` is sanitized to a non-negative integer at write time and the watermark SQL guards legacy non-numeric values; evaluation is isolated per rule so one bad rule/row does not abort independent rules (errors are aggregated and returned after the others are evaluated).
- A server delivery worker (`server/rsi_alert_delivery.go`, 30s tick) drains pending `rsi_alert_events` and sends through the notification channels listed in the rule's `channel_ids` (enabled channels only, bounded 10s send timeout). Outcomes update `notification_status` (`sent|failed|skipped`), `notification_error` and `delivery_attempts`; failed events can be retried with `POST /api/rsi/alerts/{id}/retry`, which resets pending and re-delivers. Rules with no channels are marked `skipped`. Delivery failures/disabled channels are recorded; the event-level cap remains 10 attempts.
- Tests: `TestAlertBurstCoalescingAndCooldown` (db) and `TestAlertEventChannelDeliveryAndRetry` (server, fake local webhook: success, failure + retry, no-channel skip); local webhook delivery requires `OBSIDRA_NOTIFY_ALLOW_LOCAL=1` only in tests.
