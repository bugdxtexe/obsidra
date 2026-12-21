# Tasks — Bug-Bounty Harness Ranking (rows 1, 2, 4, 6)

- [X] T001 Add `db.ListUntestedAuthMatrixCells` + `AuthMatrixUntestedCell` join query (`db/auth_matrix_sweep.go`).
- [X] T002 Add `buildAuthzSweepPlan` / `authz_sweep_plan` read tool carrying the untested cells and `authzSweepProcedure` (`agent/authz_sweep.go`).
- [X] T003 Add `BuildCoverageWorklist` + `coverage_worklist` read tool: EV-ranked classes + untested object-ID inputs (`agent/coverage_worklist.go`).
- [X] T004 Add code-owned guidance constants (`agent/bug_bounty_harness.go`) and append to planner (`agent/planner.go`) and worker (`agent/worker.go`) prompts.
- [X] T005 Register both tools on planner and worker toolsets; add to delta-eligible and subprobe allowlists (`agent/tools.go`, `agent/tools_insert.go`, `agent/output_budget.go`, `agent/subprobe.go`).
- [X] T006 Inject deterministic top worklist into `graph_overview.class_coverage.bug_bounty_worklist` and untested cells into `auth_matrix_summary.untested_cells_top` (`agent/tools.go`).
- [X] T007 Add unit tests (`agent/bug_bounty_harness_test.go`).
- [X] T008 Run gofmt, go vet, `go test ./agent ./db -count=1`, `go build ./...`.
