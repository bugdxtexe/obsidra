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
    "evaluator": "fixture-runner/1",
    "suite_key": "rsi-fixture-suite",
    "suite_version": "2026-12-16.1",
    "fixture_version": "fixture-2026-12-16.1",
    "baseline_version": "builtin",
    "metrics": {"vulnerability_recall": 0.75, "samples": {"cases": 6}},
    "result_summary": "candidate improves evidence recall",
    "verdict": "improved",
    "status": "completed",
    "artifact_ref": "reports/rsi-fixture-2026-12-16-001.json",
    "artifact_sha256": "<artifact sha256>"
  }'
```

- `artifact_ref` must be a local relative file that resolves inside a configured root (`OBSIDRA_RSI_ARTIFACT_ROOTS`, default `bench/results` and `data`). URLs, absolute paths, traversal, and symlink escapes are refused; the server never fetches remote artifacts.
- Completed runs require a verdict, non-empty metrics object, and a resolvable artifact; failed/incomplete runs carry a reason in `result_summary` and cannot satisfy candidate evidence.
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

## Legacy data and compatibility

Candidates created before schema v63 remain readable; their refs are never deleted or silently verified. They are reported as `legacy_unverified` and cannot enter `shadow`/`promoted` until valid benchmark runs are recorded. Existing `benchmark_refs` strings/objects remain accepted on write; only verification is stricter. See `specs/001-rsi-remaining-backlog/contracts/evaluation-and-artifacts.md` and `data-model.md` for the full contract and schema.
