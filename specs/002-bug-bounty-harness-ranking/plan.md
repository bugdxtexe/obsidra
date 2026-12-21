# Implementation Plan: Bug-Bounty Harness Ranking (rows 1, 2, 4, 6)

## Context

Obsidra is an ARTEX fork for black-box bug bounty hunting. The OpenHack pentest engine was analysed for recall levers; only bug-bounty-relevant ones are ported. No schema change, no live setting change, no benchmark threshold change.

## Files

| File | Change |
|---|---|
| `db/auth_matrix_sweep.go` | `AuthMatrixUntestedCell` + `ListUntestedAuthMatrixCells` join of `auth_matrix_cells` with canonical route / observed object / test principal, task-scoped, untested first by object presence. |
| `agent/authz_sweep.go` | `buildAuthzSweepPlan` + `authz_sweep_plan` read tool (toolset registration is in `tools.go` / `tools_insert.go`). |
| `agent/coverage_worklist.go` | `CoverageWorkItem`, `dispatchedClassesForWorklist`, `BuildCoverageWorklist`, `coverage_worklist` read tool. |
| `agent/bug_bounty_harness.go` | Code-owned prompt constants: `authzSweepProcedure`, `bugBountyPlannerGuidance`, `bugBountyWorkerProofGuidance`. |
| `agent/planner.go` | Append `bugBountyPlannerGuidance` after the planner body. |
| `agent/worker.go` | Append `bugBountyWorkerProofGuidance` after the worker body. |
| `agent/tools.go` | Register both tools on `PlannerTools`; inject `bug_bounty_worklist` top-10 into `class_coverage`; inject `untested_cells_top` (<=8) into `auth_matrix_summary`. |
| `agent/tools_insert.go` | Register both tools on `WorkerTools`. |
| `agent/output_budget.go` | Add both reads to `isDeltaEligibleTool`. |
| `agent/subprobe.go` | Allow both reads for subprobes. |
| `agent/bug_bounty_harness_test.go` | Unit tests for the new pure functions, registrations, prompt guidance and payload parsing. |

## Design notes

- Reuse existing signal-driven class recommendations (`RecommendUntestedClassesForSurfaceDispatched`) and EV priors (`db.IntentValueOf`) so the worklist is consistent with the planner's frontier ordering.
- The authorization backlog is read-only: executing the sweep and writing verdicts stays with workers (`propose_hypothesis` / existing auth-matrix probe ledgers) — no new write path.
- The guidance is appended after editable prompt bodies (same seam as `evGuidance` / `jsGuidance`), so operator prompt edits cannot drop it.
- Not changed: benchmark thresholds, scoring rules, fixtures, checklists, task-timeout budgets, engine timeouts.

## Verification

- `gofmt -l` clean on changed files.
- `go vet ./agent ./db` exit 0.
- `go test ./agent ./db -count=1` (ok).
- `go build ./...` exit 0.
