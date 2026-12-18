# RSI shadow evaluation, versioned strategy overlays and rollback

Status: **Slice 2 (US2) implemented** — schema v64 (builds on Slice 1 benchmark evidence v63). Operator endpoints are additive under `/api/rsi`.

## Shadow evaluations

`POST /api/rsi/candidates/{id}/evaluations` runs one of two offline evaluators and stores the result on the candidate.

> **Measurement limitation (audit 2026-12-18; registry gate added after R-02):** the default `fixture-runner/1` reads the static synthetic `fixture-transcript.jsonl` baseline/candidate labels; it does **not** execute the candidate strategy artifact and its "candidate" metrics are identical for every patch. It is a deterministic mechanics smoke test, not candidate-efficacy evidence. The runner remains available to inspect evaluation mechanics and coverage, but it is **not registered strategy evidence**: candidate promotion refuses a `fixture-runner/1` evaluation even when its verdict is `improved` and the request has an explicit `evaluation_id` or operator note, and automatic rollback policies ignore its verdict. `bench-report-import/1` is currently the only registered evaluator. It fails closed on subject/suite/evaluator/schema binding, validates finite range-checked baseline+candidate metrics and count consistency, requires explicit baseline evidence for comparative verdicts, validates regression severities, and accepts a verdict only when it matches the threshold-derived verdict (audit R-09/EVAL-03; see below). It still does not attest that an independent evaluator executed the candidate, so operator-authored metrics remain a trusted-input boundary rather than proof of independent measurement; the historical BlackboxArena corpus is not recall evidence (R-10). The campaign evaluator (`bench.EvaluateCampaign`) now has a deterministic local producer (`server.RunLocalBenchmarkCampaign`, exposed by the `-benchmark-campaign` CLI flag) that scores the four executable benchmark-target bugs from persisted task records and writes a snapshot/report JSON; it is a scripted local reference campaign, not an LLM-driven autonomous-agent recall measurement and not a strategy-promotion evaluator. See `docs/rsi-benchmark.md`. Do not cite fixture `improved` as measured recall lift.

```bash
curl -sS -b cookies.txt -X POST http://127.0.0.1:9087/api/rsi/candidates/7/evaluations \
  -H 'Content-Type: application/json' -d '{"async":false}'
```

Request (all fields optional, defaults in parentheses):

- `evaluator`: `fixture-runner/1` (default synthetic smoke run) or `bench-report-import/1` (the registered subject-bound evaluator for promotion and automatic rollback).
- `suite_key`: fixture suite key (default `rsi-fixture-suite`); bounded to the fixture-key pattern.
- `suite_version`, `fixture_version`: optional consistency checks (for `fixture-runner/1` they default to the loaded suite; must match if supplied). In import mode they are bounded (≤200 runes, control chars rejected) and default to `imported`; pass explicit values matching the report when importing fixture reports.
- `baseline_version`: label stored with the run (default: active version label for the candidate target, else `builtin`); ≤200 runes.
- `async`: `true` (default; responds `202` and runs in-process) or `false` (runs synchronously, responds `201`).
- `report_ref`: required for `bench-report-import/1`; a local artifact path validated with the Slice 1 artifact-containment rules. No URLs are fetched.

### Imported bench report schema (`bench-report-import/1`)

The local report must be a JSON object binding to the evaluated candidate:

```json
{
  "schema": "obsidra.bench-report/1",
  "suite_key": "rsi-fixture-suite", "suite_version": "1.0", "fixture_version": "fx-1.0",
  "evaluator": "bench-report-import/1",
  "subject_kind": "candidate", "subject_version": "candidate-7-v1",
  "subject_sha256": "<candidate canonical artifact sha256>",
  "verdict": "improved",
  "metrics": {
    "vulnerability_recall": 0.8, "baseline_vulnerability_recall": 0.5,
    "evidence_recall": 0.8, "baseline_evidence_recall": 0.5,
    "precision": 0.95, "baseline_precision": 0.9,
    "acceptance_rate": 1, "baseline_acceptance_rate": 0.833333,
    "false_positive_rate": 0, "baseline_false_positive_rate": 0.1,
    "samples": {"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6, "verified_findings": 3},
    "failures": {"baseline": 1, "candidate": 0},
    "regressions": []
  }
}
```

Validation is fail-closed: `subject_kind` must be `candidate`, `subject_version` non-empty, and `subject_sha256` must equal the evaluation's `candidate_sha256`; `suite_key`/`suite_version` must match the evaluation (and `fixture_version` if present); envelope `evaluator` is required and must match the evaluation (`bench-report-import/1`), and `schema` is required when present to be `obsidra.bench-report/1` (absent schema is accepted only for legacy flat reports). `metrics` must be a non-empty object and `samples.cases` a positive integer. Two metrics shapes are accepted: legacy flat candidate metrics with `baseline_*` companions, or the fixture runner's canonical nested shape (`schema_version: "obsidra.benchmark-metrics/1"`, `baseline`, `candidate`, `delta`, `samples`, `failures`, `regressions`, `thresholds`); both normalize to the canonical nested shape. Allowlisted metrics are the five core values (`vulnerability_recall`, `evidence_recall`, `precision`, `acceptance_rate`, `false_positive_rate`), optional recall dimensions (`surface_recall`, `input_recall`, `matrix_recall`, `class_recall`), `cost_usd`, `latency_ms`, `cost_ratio`, `latency_ratio` and `verified_findings`. Values must be finite; recall-like metrics are in `[0,1]`, costs/latencies/ratios non-negative, and `verified_findings` an integer. For any comparative verdict, all five core metrics need explicit baseline and candidate values; any other supplied candidate metric also needs its baseline companion (except explicit cost/latency ratios). Evidence recall cannot exceed vulnerability recall. `samples` must satisfy `positive + negative = cases`, `control <= negative`, role counts `<= cases`, and `verified_findings <= positive`/`candidate`; `failures` role counts are `<= cases`, `total` equals `baseline + candidate` when all are supplied, and acceptance must equal `1 - failures/cases` when the role's failures are supplied. Regression entries accept only `metric`, `baseline`, `candidate`, `threshold`, `severity`, with severity in `blocking|regression|warning|info`; unknown/omitted severities fail closed. Thresholds may be declared once at envelope or metrics level (otherwise fixture defaults `min_lift=0.02`, `max_false_positive_rise=0.02`, `max_acceptance_drop=0.05`, `min_samples=4`), preserve explicit zero rise/drop tolerances, and reject non-positive `min_lift`/`min_samples`. The importer recomputes a canonical delta and the threshold-derived verdict; a contradictory verdict (for example `improved` while recall collapses `0.9 → 0.1`), a comparative verdict without baseline evidence, or a delta that does not match baseline/candidate derivation makes the evaluation `incomplete` with an error and it can never promote. The shipped `sample-benchmark-report.json` is a `schema: obsidra.bench-report/1` envelope whose nested metrics are generated exactly from the shipped fixture suite; its placeholder `subject_sha256` (`000…001`) is rejected until replaced with the evaluated candidate's digest.

Fixture evaluation is deterministic and offline: cases come from `bench/rsi_suites/<suite_key>/manifest.json`, role outputs from the static `fixtures/fixture-transcript.jsonl` (baseline/candidate), independent of any candidate patch. Samples include `cases`, `positive`, `negative`, `control`, `baseline`, `candidate` and `verified_findings` (candidate positive cases that carry structured evidence). A positive `verified` row earns evidence recall only with non-trivial evidence text, a recognized proof modality matching any declared seeded-bug modality, and a case-bound `fixture:` evidence reference; a bare boolean no longer counts (R-06). Metrics include the schema version, effective thresholds, baseline/candidate/delta for `surface_recall`, `input_recall`, `matrix_recall`, `class_recall` (from seeded-bug route/input/matrix/class ground truth), `vulnerability_recall`, `evidence_recall`, `precision`, `acceptance_rate`, `false_positive_rate`, `cost_usd`, `latency_ms` (plus cost/latency ratios), samples, failures and regressions. Empty denominators are undefined: NaN in memory and explicit JSON `null`, so precision with zero predictions is not `1.0` or `0.0` (R-04); expected labels are trimmed at load before scoring (R-05). Manifest loading rejects empty/duplicate seeded bug IDs, seeded bugs without a unique matching positive case, case→bug ambiguity, undeclared bug IDs and class mismatches (R-03). These outcomes are smoke diagnostics only: the evaluator registry excludes `fixture-runner/1` from strategy evidence, so its verdict does not satisfy promotion and its metrics do not trigger automatic rollback. Completed evaluations record this in `reproducibility.evidence_class` (`synthetic_fixture_smoke`, `strategy_evidence_registered:false`; imported reports use `subject_bound_benchmark_report`, `strategy_evidence_registered:true`). The DB evaluator registry, not the descriptive marker, is authoritative. Verdicts:

- `regressed`: any control case that passed baseline failed in candidate, or acceptance/recall dropped beyond thresholds, or false-positive rate rose beyond threshold;
- `inconclusive`: no regression, but fewer cases than `min_samples`; or recall/acceptance declined (within regression threshold) or false-positive rate rose (within threshold), so improvement is not unambiguous even if precision/acceptance also lifted; or no lift;
- `improved`: no regression, at least `min_samples`, no adverse recall/acceptance/FPR movement, and at least one of vulnerability recall, evidence recall, precision or acceptance lifted by `min_lift`;
- `equivalent`: no regression and no material movement.

Runner/import failures (missing transcript, invalid report, etc.) are recorded as `incomplete` with an error; they never count as passing. Evaluations are terminal-immutable at the DB layer; `GET /api/rsi/evaluations` and `GET /api/rsi/evaluations/{id}` read them.

## Promotion and versioned artifacts

Promoting a candidate (`POST /api/rsi/candidates/{id}/transition` with `to:"promoted"`, `decided_by`, optional `note` and optional `evaluation_id`) now additionally requires:

1. verified benchmark evidence (Slice 1), and
2. a completed eligible candidate-bound shadow evaluation for the candidate from a registered evaluator: verdict `improved` (no note required), or `equivalent`/`inconclusive` with an explicit non-empty operator `note` (acknowledgement/override), and no unresolved blocking/regression flags. Missing/`regressed`/`blocked`/incomplete evaluations, and `equivalent`/`inconclusive` without a note, are refused with `400` and unchanged status. `fixture-runner/1` is not registered: its completed `improved` smoke result is refused for both default selection and an explicit `evaluation_id`; operator notes cannot override the evaluator registry. When `evaluation_id` is omitted, the latest completed evaluation from a registered candidate-bound evaluator is used, so a newer synthetic fixture run does not mask an earlier eligible report. Automatic rollback applies the same registry check and ignores unregistered synthetic verdicts. If the candidate `patch` declares `suite_key`/`suite_version`/`fixture_version`/`evaluator`, creation and promotion both require the shadow evaluation to match those expectations (EVAL-04), and at promotion the stored registered metrics are revalidated against the shared metrics/verdict contract.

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
- Numeric literals are normalized to PostgreSQL JSONB's decimal representation (`1e-1` → `0.1`, `1e2` → `100`, `-0.0` → `0.0`, decimal scale preserved) before `artifact_sha256` is computed and are stored in that normalized form. A version created through `CreateStrategyVersion` therefore stays digest-valid and resolvable after the JSONB round-trip; out-of-range numeric literals are refused with `ErrInvalidStrategyVersion`.

Admin/read variants: `GET /api/rsi/strategy-versions?target=&limit=&before_id=`, `GET /api/rsi/strategy-versions/{id}`, `GET /api/rsi/targets`, `GET /api/rsi/targets/{target}/activations`.

## Active overlay resolution

Active versions are captured into planner/worker bundles at build time (`server/task_llm.go` → `wireTaskStrategyOverlays`):

- `planner-prompt` → appended to the planner system prompt;
- `worker-prompt` → appended to the worker system prompt;
- `tool-guidance:<name>` → appended to both planner and worker prompts;
- `skill:<name>` → replaces the routed skill digest for that skill **only after** visibility/eligibility filtering (`filterVisibleSkills`); an invisible skill can never be routed or overlaid. The replacement is a bounded code-owned provenance block (not raw overlay text) carrying the skill target, immutable version id and artifact SHA-256.

Prompt/tool overlays are rendered as code-owned `=== ACTIVE STRATEGY OVERLAY (...) ===` blocks after the prompt/lessons blocks, carrying target, version id and artifact SHA-256; text is bounded to 64 KiB. Skill overlays render the same `=== ACTIVE STRATEGY OVERLAY (skill:<name>, version <id>, sha256 <artifact_sha256>) ===` header/preamble/footer **inside the routed skill digest slot**, with the whole block bounded to the existing `workerSkillDigestChars` limit so provenance always fits; the captured bundle's `StrategySkillOverlayProvenance` records the same target, version id, SHA-256 and text. In-flight bundles keep the overlays they captured; rollback/promotion affects subsequent bundle builds. Resolution errors log and leave builtin behavior in place.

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
