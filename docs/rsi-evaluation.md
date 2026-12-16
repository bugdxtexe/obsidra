# RSI shadow evaluation, versioned strategy overlays and rollback

Status: **Slice 2 (US2) implemented** — schema v64 (builds on Slice 1 benchmark evidence v63). Operator endpoints are additive under `/api/rsi`.

## Shadow evaluations

`POST /api/rsi/candidates/{id}/evaluations` runs an offline evaluation of a candidate's strategy artifact and stores the result on the candidate:

```bash
curl -sS -b cookies.txt -X POST http://127.0.0.1:9087/api/rsi/candidates/7/evaluations \
  -H 'Content-Type: application/json' -d '{"async":false}'
```

Request (all fields optional, defaults in parentheses):

- `evaluator`: `fixture-runner/1` (default) or `bench-report-import/1`.
- `suite_key`: fixture suite key (default `rsi-fixture-suite`).
- `suite_version`, `fixture_version`: optional consistency checks (for `fixture-runner/1` they default to the loaded suite; must match if supplied).
- `baseline_version`: label stored with the run (default: active version label for the candidate target, else `builtin`).
- `async`: `true` (default; responds `202` and runs in-process) or `false` (runs synchronously, responds `201`).
- `report_ref`: required for `bench-report-import/1`; a local artifact path validated with the Slice 1 artifact-containment rules. No URLs are fetched.

Fixture evaluation is deterministic and offline: cases come from `bench/rsi_suites/<suite_key>/manifest.json`, role outputs from `fixtures/fixture-transcript.jsonl` (baseline/candidate). Metrics include baseline/candidate/delta for `vulnerability_recall`, `evidence_recall`, `precision`, `acceptance_rate`, `false_positive_rate`, `cost_usd`, `latency_ms` (plus cost/latency ratios), `samples`, `failures`, and `regressions`. Verdicts:

- `regressed`: any control case that passed baseline failed in candidate, or acceptance/recall dropped beyond thresholds, or false-positive rate rose beyond threshold;
- `inconclusive`: no regression, but fewer cases than `min_samples` or mixed movement within thresholds;
- `improved`: no regression and at least one primary metric lifted by `min_lift`;
- `equivalent`: no regression and no material movement.

Runner/import failures (missing transcript, invalid report, etc.) are recorded as `incomplete` with an error; they never count as passing. Evaluations are terminal-immutable at the DB layer; `GET /api/rsi/evaluations` and `GET /api/rsi/evaluations/{id}` read them.

## Promotion and versioned artifacts

Promoting a candidate (`POST /api/rsi/candidates/{id}/transition` with `to:"promoted"`, `decided_by`, optional `note` and optional `evaluation_id`) now additionally requires:

1. verified benchmark evidence (Slice 1), and
2. a completed eligible shadow evaluation for the candidate: verdict `improved` (no note required), or `equivalent`/`inconclusive` with an explicit non-empty operator `note` (acknowledgement/override), and no unresolved blocking/regression flags. Missing/`regressed`/`blocked`/incomplete evaluations, and `equivalent`/`inconclusive` without a note, are refused with `400` and unchanged status. When `evaluation_id` is omitted, the latest completed evaluation for the candidate is used.

On success, atomically in one transaction the server creates:

- an immutable `rsi_strategy_versions` row whose artifact is the candidate `patch` validated for its target and hashed with the Slice 1 canonical digest;
- an append-only `rsi_strategy_activations` row (`action:"promote"`, version/previous/candidate/evaluation/actor/reason);
- the `rsi_strategy_targets` pointer swap (`previous_version_id = old active`, `active_version_id = new version`);
- the promoted evidence snapshot and audit rows.

The transition response adds `activation`; candidate reads/evidence remain compatible. Artifact validation per target:

- `planner-prompt`, `worker-prompt`: `{"kind":"prompt","text":"..."}` (≤64 KiB); `kind` optional but must be `prompt` if present.
- `tool-guidance:<name>`: `{"kind":"tool-guidance","text":"..."}` (≤64 KiB).
- `skill:<name>`: `{"kind":"skill","name":"<name>","files":[{"path":"SKILL.md","content":"..."}, ...]}` (≤512 KiB); `name` must match target; paths must be relative, clean, non-duplicate, no `..`/leading `/`/backslash/NUL.
- Secret-shaped content (PEM private keys, AWS access-key IDs, GitHub/Slack/Anthropic-style tokens, `aws_secret_access_key`) is refused.

Admin/read variants: `GET /api/rsi/strategy-versions?target=&limit=&before_id=`, `GET /api/rsi/strategy-versions/{id}`, `GET /api/rsi/targets`, `GET /api/rsi/targets/{target}/activations`.

## Active overlay resolution

Active versions are captured into planner/worker bundles at build time (`server/task_llm.go` → `wireTaskStrategyOverlays`):

- `planner-prompt` → appended to the planner system prompt;
- `worker-prompt` → appended to the worker system prompt;
- `tool-guidance:<name>` → appended to both planner and worker prompts;
- `skill:<name>` → replaces the routed skill digest for that skill **only after** visibility/eligibility filtering (`filterVisibleSkills`); an invisible skill can never be routed or overlaid.

Overlays are rendered as code-owned `=== ACTIVE STRATEGY OVERLAY (...) ===` blocks after the prompt/lessons blocks, carrying target, version id and artifact SHA-256; text is bounded to 64 KiB (skill overlay text bounded by the existing skill digest limit). In-flight bundles keep the overlays they captured; rollback/promotion affects subsequent bundle builds. Resolution errors log and leave builtin behavior in place.

## Rollback

`POST /api/rsi/targets/{target}/rollback` with `{"reason":"..."}` atomically restores the previous known-good version (or builtin when none) and records an `rsi_strategy_rollbacks` row plus a `rollback` activation:

- Both endpoints are verified (target match + artifact digest integrity) before the pointer moves.
- On verification failure the target is left unchanged; a `failed` rollback row is recorded and `409` returns `{error, rollback}`. `POST /api/rsi/rollbacks/{id}/retry` retries a failed rollback and returns a new rollback row; the original failed row remains in history.
- On success, the restored target's `previous_version_id` becomes the restored version's own prior known-good (from its promotion activation, NULL if it was promoted over builtin), so a subsequent rollback never restores the version just rolled away from.
- `to:"rolled_back"` on a promoted candidate performs the same verified rollback when the active version came from that candidate (the response adds `rollback` and `activation`); if another candidate's version is active, only the candidate lifecycle status changes.

Rollback policies are per target and opt-in (empty = manual-only):

`PUT /api/rsi/targets/{target}/rollback-policy` with `{"rollback_policy":{...},"reason":"..."}`; allowed keys: `auto_rollback`, `min_samples`, `max_acceptance_regression`, `max_false_positive_rise`, `max_cost_ratio`, `max_error_rate`, `evaluation_window_hours`, `min_verified_findings` (unknown keys and negative values refused). When `auto_rollback` is enabled and a completed evaluation for the currently active candidate's strategy breaches policy (verdict `regressed`, blocking regressions, or delta thresholds, with at least `min_samples` cases), the server records and executes an automatic rollback (`trigger:"automatic"`, actor `rollback-policy`). Manual rollback and the retry endpoint remain available while automation is paused.

`GET /api/rsi/rollbacks?target=&limit=&before_id=` lists rollback history. Failed rollbacks never change the active pointer.

## Security notes

No target traffic or URL fetching occurs in evaluation/rollback. Evaluation inputs are fixture files under the configured fixture root or local artifacts under configured artifact roots; suite keys are validated single path segments. Strategy artifact content is treated as operator-authored prompt content only after secret/path screening, and skill overlays remain behind the existing visibility gate. Audit rows (`evaluation.create`, `evaluation.complete`, `strategy_version.create`, `strategy.promote`, `strategy.rollback`, `strategy.rollback.failed`, `strategy_target.rollback_policy.set`) record actor, object and bounded summaries; see `specs/001-rsi-remaining-backlog/security-review-slice2.md`.
