# RSI benchmark evidence

Status: **Slice 1 (US1) implemented** — schema v63. Shadow evaluation and rollback (Slice 2) build on this registry; see the feature docs under `specs/001-rsi-remaining-backlog/` for the full design.

## What a benchmark run is

A benchmark run is an immutable record of one evaluation used as strategy-promotion evidence:

- identity: unique single-segment `run_key` (3–160 chars, `[A-Za-z0-9][A-Za-z0-9._:-]*`)
- subject: `target` (`planner-prompt`, `worker-prompt`, `skill:<name>`, `tool-guidance:<name>`), `subject_kind` (`candidate` / `baseline` / `other`), optional `candidate_id`, `subject_version`, `subject_sha256`
- evaluation: `evaluator`, `suite_key`, `suite_version`, `fixture_version`, `baseline_version`, structured `metrics`, `result_summary`, `verdict`, `status`
- artifact: local `artifact_ref` under configured artifact roots plus `artifact_sha256`
- lifecycle: `withdrawn_at` / `withdrawn_by` / `withdraw_reason` (the only mutable fields, and only once, and only when unreferenced)

A `subject_kind=candidate` run must match the candidate's target and artifact digest. `subject_sha256` for a candidate is the canonical SHA-256 of its `patch` JSON (sorted keys, no insignificant whitespace); `metrics_digest` in resolved evidence uses the same canonical JSON digest.

## Recording a run

```bash
# Operator-authenticated request; fixture values only.
curl -sS -b cookies.txt -X POST http://127.0.0.1:9087/api/rsi/benchmarks \
  -H 'Content-Type: application/json' -d '{
    "run_key": "bbarena-rsi-fixture-2026-12-16-001",
    "target": "planner-prompt",
    "subject_kind": "candidate",
    "candidate_id": 7,
    "subject_version": "candidate-7-v1",
    "subject_sha256": "<candidate canonical patch sha256>",
    "evaluator": "bench-report-import/1",
    "suite_key": "rsi-fixture-suite",
    "suite_version": "2026-12-16.1",
    "fixture_version": "fixture-2026-12-16.1",
    "baseline_version": "builtin",
    "metrics": {
      "vulnerability_recall": 0.8, "baseline_vulnerability_recall": 0.5,
      "evidence_recall": 0.8, "baseline_evidence_recall": 0.5,
      "precision": 0.95, "baseline_precision": 0.9,
      "acceptance_rate": 1, "baseline_acceptance_rate": 0.833333,
      "false_positive_rate": 0, "baseline_false_positive_rate": 0.1,
      "samples": {"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6, "verified_findings": 3},
      "failures": {"baseline": 1, "candidate": 0},
      "regressions": []
    },
    "result_summary": "candidate improves recall on explicit baseline evidence",
    "verdict": "improved",
    "status": "completed",
    "artifact_ref": "reports/rsi-fixture-2026-12-16-001.json",
    "artifact_sha256": "<artifact sha256>"
  }'
```

- `artifact_ref` must be a local relative file that resolves inside a configured root (`OBSIDRA_RSI_ARTIFACT_ROOTS`, default `bench/results` and `data`). URLs, absolute paths, traversal, and symlink escapes are refused; the server never fetches remote artifacts.
- Completed runs require a verdict, a resolvable artifact and metrics that pass the shared benchmark metrics contract below; failed/incomplete runs carry a reason in `result_summary` and cannot satisfy candidate evidence. Recording normalizes metrics to the canonical nested `obsidra.benchmark-metrics/1` shape.
- Duplicate `run_key` → `409`; invalid input → `400`; recording writes an `rsi_audit_log` row in the same transaction with the authenticated operator actor (`obsidra`).
- Withdrawal (`POST /api/rsi/benchmarks/{run_key}/withdraw`) requires a reason and is refused (`409`) while any candidate in `shadow`/`promoted`/`rolled_back` or any frozen evidence snapshot references the run. Content is immutable at the database layer (`rsi_benchmark_run_immutable` trigger); `DELETE` is always rejected.

## Candidate references and verification

`benchmark_refs` remains a JSON array (backwards compatible). Each element is:

- a run-key string: `"bbarena-rsi-fixture-2026-12-16-001"`, or
- an object: `{"run_key": "...", "expected_digest": "<optional 64-hex>"}`.

Any other shape (for example legacy `{"evaluator":"blackboxarena","score":0.42}` entries) is flagged `legacy_unverified` and blocks shadow/promotion until replaced.

Verification runs when moving a candidate to `shadow` or `promoted`, and is shown as additive `benchmark_evidence` on candidate reads:

- each reference must resolve to an existing, non-withdrawn, `completed` run for this candidate (`subject_kind=candidate`, matching `candidate_id`, `target`, and `subject_sha256`),
- optional `expected_digest` must match `subject_sha256` or `artifact_sha256`,
- if the candidate `patch` declares `suite_key` / `suite_version` / `fixture_version` / `evaluator`, the run must match those expectations,
- the run's evaluator must be registered candidate-bound strategy evidence. `bench-report-import/1` is the only registered evaluator; diagnostics recorded with `fixture-runner/1` or an unknown evaluator are not verified and report an `unregistered_evaluator` reason (audit R-09),
- the run's stored metrics must revalidate against the shared contract (schema, finite ranges, baseline/candidate evidence, sample/failure counts, regression severity vocabulary) and its verdict must equal the threshold-derived verdict,
- at most 64 references; duplicates are verified independently; every failing reference is named with its reason.

A refusal returns `400` wrapping `ErrBenchmarkEvidenceRequired` and leaves candidate status unchanged. Success writes an immutable `rsi_candidate_evidence_snapshots` row (resolved refs, `refs_digest`, verifier, timestamps) and the transition response adds `evidence_snapshot`. Evidence snapshots are append-only (`UPDATE`/`DELETE` rejected).

## Endpoints

| Method / path | Purpose |
|---|---|
| `POST /api/rsi/benchmarks` | Record a run (`201 {"run":...}`) |
| `GET /api/rsi/benchmarks?candidate_id=&target=&suite_key=&limit=&before_id=` | List runs newest first (`{"runs":[...],"has_more":bool,"next_before_id":N}`) |
| `GET /api/rsi/benchmarks/{run_key}` | Get one run |
| `POST /api/rsi/benchmarks/{run_key}/withdraw` | Withdraw an unreferenced run (`{"reason":"..."}`) |
| `GET /api/rsi/candidates/{id}/evidence` | Derived verification state + frozen snapshots |

Existing candidate endpoints keep their fields; candidate objects add `benchmark_evidence: {verified, refs:[...], errors?}`.

## Local campaign producer and recall report (audit R-01)

`server.RunLocalBenchmarkCampaign` is the production entry point for one deterministic, local benchmark campaign. The operator-facing form is:

```bash
OBSIDRA_PG_DSN='<disposable postgres DSN>' go run ./cmd/obsidra \
  -proxy '' -data /tmp/obsidra-bench-campaign \
  -benchmark-campaign bench/results/rsi-campaign-local.json
```

The run:

1. serves `bench.NewBenchmarkTargetHandler()` on an ephemeral `127.0.0.1` listener and sends HTTP requests through a local-only dialer (the benchmark authority is the HTTP Host, never a live target);
2. creates a task and recorded scope, canonical routes and inputs, auth-matrix cells, scheduled intents, hypotheses, observations, findings and a rendered deliverable report through the production DB/evidence/report APIs — no snapshot map is hand-built from the manifest;
3. binds the proof and negative/control exchanges as evidence, derives POE and verification through the server's existing quote/differential verifier, and confirms a finding only when that verifier returns `verified`;
4. calls `CollectBenchmarkCampaignSnapshot` to derive the funnel maps from persisted rows, scores them with `bench.EvaluateCampaign` against `DefaultGroundTruthManifest(authority)`, and atomically writes JSON with `schema: "obsidra.benchmark-campaign-report/1"`, the manifest digest, measured metrics (undefined values are `null` with `metrics.status: "insufficient_data"`), first-loss traces, snapshot, and rendered report.

Scope and limits: this is a **scripted local reference campaign**, not an LLM-driven run of the autonomous agent. It currently covers the four executable benchmark-target bugs (`BUG-1`..`BUG-4`); the three fixture-suite bugs are still static transcript fixtures evaluated only by `fixture-runner/1` and must carry their own synthetic-evidence label. The report records latency and request count but no LLM calls and `cost_usd: null`. The captured exchanges are stored in the evidence store with `campaign:` source ids (they do not exist in the traffic proxy's SQLite store) and request credentials are redacted before persistence. The artifact is recall audit evidence, not a registered promotion evaluator: `bench-report-import/1` remains the only evaluator accepted for candidate strategy evidence.

## Legacy data and compatibility

Candidates created before schema v63 remain readable; their refs are never deleted or silently verified. They are reported as `legacy_unverified` and cannot enter `shadow`/`promoted` until valid benchmark runs are recorded. Existing `benchmark_refs` strings/objects remain accepted on write; only verification is stricter. See `specs/001-rsi-remaining-backlog/contracts/evaluation-and-artifacts.md` and `data-model.md` for the full contract and schema.

## Benchmark metric validation and evaluator trust (audit R-09, R-13)

`RecordBenchmarkRun` (and verification at shadow/promotion) validates completed metrics with the same `bench.ValidateBenchmarkMetrics` contract used by `bench-report-import/1`:

- verdict is one of `improved`, `regressed`, `inconclusive`, `equivalent`, `blocked`; `blocked` is retained as an honest non-passing outcome and never satisfies promotion;
- flat legacy report metrics (`vulnerability_recall`, `baseline_vulnerability_recall`, …) and the canonical nested fixture shape (`schema_version`, `baseline`, `candidate`, `delta`, `samples`, `failures`, `regressions`, `thresholds`) are both accepted and normalize to the nested shape;
- allowlisted finite metrics only (all recall/precision/acceptance/false-positive values in `[0,1]`; costs/latencies non-negative; `verified_findings` a non-negative integer), with explicit baseline+candidate evidence for all core verdict metrics (`vulnerability_recall`, `evidence_recall`, `precision`, `acceptance_rate`, `false_positive_rate`) and baseline companions for other supplied metrics except explicit cost/latency ratios;
- evidence recall cannot exceed vulnerability recall; candidate acceptance must agree with integer failures over `samples.cases` when failures are supplied;
- `samples` are internally consistent: positive+negative=cases, control is a subset of negative, role counts do not exceed cases, and verified findings do not exceed positive/candidate counts; failure counts do not exceed their role's cases and `total` equals baseline+candidate when all are supplied;
- regression entries use only `blocking`, `regression`, `warning` or `info`; an omitted or unknown severity fails closed instead of slipping past the promotion gate;
- thresholds default to `min_lift=0.02`, `max_false_positive_rise=0.02`, `max_acceptance_drop=0.05`, `min_samples=4`; a report may declare thresholds once (in the envelope or nested metrics), with explicit zero FPR/acceptance allowances preserved and non-positive `min_lift`/`min_samples` refused;
- the verdict is recomputed from baseline/candidate metrics and thresholds. Contradictory combinations (for example recall collapsing from `0.9` to `0.1` while asserting `improved`, or a comparative verdict without baseline evidence) are rejected as `incomplete` and cannot promote.

The stored canonical metrics include `schema_version: "obsidra.benchmark-metrics/1"`, baseline/candidate/delta maps, samples, failures, regressions and thresholds. `bench-report-import/1` reports additionally carry envelope `schema: "obsidra.bench-report/1"` (optional for legacy flat reports) and a required `evaluator` matching the evaluation. Unknown schema/evaluator values fail closed.

Residual trust boundary: these checks prove that stored numbers are finite, count-consistent and support their claimed verdict; artifact SHA-256 binds the bytes. They do **not** cryptographically attest that an independent evaluator executed the candidate against targets, and operator-authored metric values remain operator-supplied inputs. Promotion still relies on the registered evaluator identity, so treat benchmark evidence as validated registry evidence, not a substitute for the deterministic recall producer below.

## Ground-truth manifest provenance and missing telemetry (audit R-08, R-12)

`DefaultGroundTruthManifest(authority)` now carries `schema_version: "obsidra.ground-truth-manifest/1"`, `corpus_id: "obsidra-default-benchmark-target"`, `version: "2026-12-18.1"` and `digest`, a SHA-256 over the manifest content excluding the digest field. Changing any denominator/authority changes the digest. `EvaluateCampaign` copies `corpus_id`, `manifest_version` and `manifest_digest` into `EvaluationReport`; campaign artifacts also include those fields in their manifest/corpus record.

`CampaignSnapshot` distinguishes an uncollected field (`nil` map/slice) from a collector that measured an empty result (non-nil empty map/slice). A missing field makes the report `status: "insufficient_data"`, lists it in `missing_telemetry`, leaves affected recall metrics as JSON `null` and marks unreachable bugs `unmeasured` instead of fabricating zero recall or attributing `scope` loss. A collected empty snapshot remains a measured zero and attributes bugs to the first measured-loss stage. `EvaluationReport.MarshalJSON` encodes NaN/Infinity as `null`, so an insufficient-data report is always serializable.

## Historical BlackboxArena artifact boundary (audit R-10)

The checked-in `bench/results/blackboxarena-*.jsonl` files are historical arena flag-total artifacts and are **not** the seven-bug recall ground-truth corpus, fresh proof evidence, or a causal A/B/recall baseline. They cover only two arena labs (ids 17 and 26), contain mixed git SHAs, many lack read-summary/cost provenance, and their `flag_solved` events record `response_status: "already_solved"` without finding/proof identifiers. `bench/blackboxarena_eval.py compare` now treats any artifact with `already_solved` or finding/proof-unbound flag events as non-authoritative, prints an explicit historical-evidence-boundary warning, and exits non-zero even if solve totals differ. Use fresh finding/proof-bound captures for any future A/B claim; do not cite the historical solve-count delta as improvement, proof or recall. See `bench/results/README.md`.
