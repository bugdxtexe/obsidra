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
- `suite_key`: fixture suite key (default `rsi-fixture-suite`); bounded to the fixture-key pattern.
- `suite_version`, `fixture_version`: optional consistency checks (for `fixture-runner/1` they default to the loaded suite; must match if supplied). In import mode they are bounded (≤200 runes, control chars rejected) and default to `imported`; pass explicit values matching the report when importing fixture reports.
- `baseline_version`: label stored with the run (default: active version label for the candidate target, else `builtin`); ≤200 runes.
- `async`: `true` (default; responds `202` and runs in-process) or `false` (runs synchronously, responds `201`).
- `report_ref`: required for `bench-report-import/1`; a local artifact path validated with the Slice 1 artifact-containment rules. No URLs are fetched.

### Imported bench report schema (`bench-report-import/1`)

The local report must be a JSON object binding to the evaluated candidate:

```json
{
  "suite_key": "rsi-fixture-suite", "suite_version": "1.0", "fixture_version": "fx-1.0",
  "evaluator": "bench-report-import/1",
  "subject_kind": "candidate", "subject_version": "candidate-7-v1",
  "subject_sha256": "<candidate canonical artifact sha256>",
  "verdict": "improved",
  "metrics": {
    "vulnerability_recall": 0.8, "evidence_recall": 0.8, "precision": 0.9,
    "acceptance_rate": 0.9, "false_positive_rate": 0.05, "cost_usd": 1.2, "latency_ms": 1000,
    "samples": {"cases": 6, "positive": 3, "negative": 1, "control": 2, "verified_findings": 3},
    "failures": {"candidate": 0, "baseline": 1},
    "regressions": []
  }
}
```

Validation is fail-closed: `subject_kind` must be `candidate`, `subject_version` non-empty, and `subject_sha256` must equal the evaluation's `candidate_sha256`; `suite_key`/`suite_version` must match the evaluation (and `fixture_version` if present); `metrics` must be a non-empty object with at least one allowlisted numeric metric; `samples.cases` must be a positive integer (missing/zero/string/non-numeric → evaluation `incomplete`, never eligible for promotion). Only allowlisted metric keys (`vulnerability_recall`, `evidence_recall`, `precision`, `acceptance_rate`, `false_positive_rate`, `cost_usd`, `latency_ms`, `cost_ratio`, `latency_ratio`, `verified_findings`; `baseline_*` variants), allowlisted integer sample/failure keys (`cases`, `positive`, `negative`, `control`, `baseline`, `candidate`, `verified_findings`), and sanitized `regressions` entries (`metric`/`baseline`/`candidate`/`threshold`/`severity`) are copied. The fixture `sample-benchmark-report.json` uses a placeholder `subject_sha256` (`000…001`); it is illustrative and will be rejected until its subject fields match the target candidate.

Fixture evaluation is deterministic and offline: cases come from `bench/rsi_suites/<suite_key>/manifest.json`, role outputs from `fixtures/fixture-transcript.jsonl` (baseline/candidate). Samples include `cases`, `positive`, `negative`, `control`, `baseline`, `candidate` and `verified_findings` (candidate positive cases with finding+verified), so `min_verified_findings` rollback policies are satisfiable by both fixture and imported evaluations. Metrics include baseline/candidate/delta for `vulnerability_recall`, `evidence_recall`, `precision`, `acceptance_rate`, `false_positive_rate`, `cost_usd`, `latency_ms` (plus cost/latency ratios), `samples`, `failures`, and `regressions`. Verdicts:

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

`PUT /api/rsi/targets/{target}/rollback-policy` with `{"rollback_policy":{...},"reason":"..."}`; allowed keys (unknown keys and negative values refused):

- `auto_rollback` (bool): enable automatic evaluation-driven rollback; default false.
- `min_samples` (int): evaluation must carry integer `samples.cases >= min_samples`; missing/zero/non-integer/string cases fail closed (no rollback).
- `max_acceptance_regression` (float): breach if `delta.acceptance_rate < -threshold`.
- `max_false_positive_rise` (float): breach if `delta.false_positive_rate > threshold`.
- `max_cost_ratio` (float): breach if `delta.cost_ratio > threshold`.
- `max_error_rate` (float): breach if candidate failure rate exceeds threshold; the rate is `failures.candidate / samples.cases` when present, else `1 - candidate.acceptance_rate`; missing/non-numeric evidence fails closed.
- `evaluation_window_hours` (int): evaluation must have completed within the window; old evaluations or missing `completed_at` fail closed.
- `min_verified_findings` (int): requires `samples.verified_findings` or `candidate.verified_findings >= threshold`; missing/below fails closed.

Metrics are decoded strictly; malformed metrics or missing policy-required evidence never trigger a rollback. When `auto_rollback` is enabled and a completed evaluation for the currently active candidate's strategy breaches policy (verdict `regressed`, blocking/regression severity entries, or the delta/error-rate thresholds), the server locks the target row, verifies the expected active version/candidate, enforces per-`(target,evaluation)` idempotency, records and executes an automatic rollback (`trigger:"automatic"`, actor `rollback-policy`), and audits it. Concurrent evaluations can produce at most one successful rollback; a stale evaluation never rolls back a further/unrelated version. Manual rollback and the retry endpoint remain available while automation is paused.

`GET /api/rsi/rollbacks?target=&limit=&before_id=` lists rollback history. Failed rollbacks never change the active pointer. Retrying a failed rollback pins the original transition: retry is refused (`409`) unless the locked target still has `active == from_version_id` and `previous == to_version_id`; this prevents an old retry from rolling back a version that became active later. Operator retries of an automatic failure are recorded with `trigger:"operator"` (original trigger retained in evidence as `retry_of_trigger`). Nested `promoted → rolled_back` verification failures roll back the candidate transaction and persist the failed rollback row + audit in a short independent transaction, leaving candidate status and active pointer unchanged.

Append-only/terminal-immutable tables have statement-level `BEFORE TRUNCATE` guards (`rsi_benchmark_runs`, `rsi_shadow_evaluations`, `rsi_strategy_versions`, `rsi_strategy_activations`, `rsi_strategy_rollbacks`, `rsi_candidate_evidence_snapshots`, `rsi_audit_log`). Fixture suite directories are resolved through `EvalSymlinks` and must remain inside the configured fixture root (symlinked escapes are refused). Strategy artifacts are decoded and secret-screened on all string values (JSON unicode escapes included), with JWT/PEM/AWS/GitHub/Slack/OpenAI/Bearer patterns; skill file paths reject control characters.

## Security notes

No target traffic or URL fetching occurs in evaluation/rollback. Evaluation inputs are fixture files under the configured fixture root or local artifacts under configured artifact roots; suite keys are validated single path segments. Strategy artifact content is treated as operator-authored prompt content only after secret/path screening, and skill overlays remain behind the existing visibility gate. Audit rows (`evaluation.create`, `evaluation.complete`, `strategy_version.create`, `strategy.promote`, `strategy.rollback`, `strategy.rollback.failed`, `strategy_target.rollback_policy.set`) record actor, object and bounded summaries; see `specs/001-rsi-remaining-backlog/security-review-slice2.md`.
