package db

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// Opening an upgraded (v64) database keeps all v63 benchmark/evidence data
// readable, starts strategy targets empty (builtin behavior), accepts legacy
// transition requests for non-promotion moves, and performs no duplicate
// migration on a second open.
func TestRSIStrategyEvaluationUpgradePreservesV63Data(t *testing.T) {
	d := openScratchDB(t, "_rsi_eval_upgrade_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)

	if schemaVersion < 64 {
		t.Fatalf("schemaVersion = %d, want >= 64", schemaVersion)
	}
	// v64 tables exist and start empty.
	for _, table := range []string{"rsi_shadow_evaluations", "rsi_strategy_versions", "rsi_strategy_targets", "rsi_strategy_activations", "rsi_strategy_rollbacks"} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
			t.Fatalf("table %s missing: %v", table, err)
		}
	}
	targets, err := d.ListStrategyTargets(ctx)
	if err != nil || len(targets) != 0 {
		t.Fatalf("fresh targets = %+v err=%v, want empty", targets, err)
	}
	if active, err := d.ResolveActiveStrategy(ctx, "planner-prompt"); err != nil || active != nil {
		t.Fatalf("fresh active strategy = %+v err=%v, want builtin nil", active, err)
	}
	if _, _, _, err := d.RollbackTarget(ctx, "planner-prompt", RollbackTriggerOperator, "operator", "nothing active", nil); !errors.Is(err, ErrNothingToRollback) {
		t.Fatalf("rollback on fresh target err = %v, want ErrNothingToRollback", err)
	}
	if rollbacks, _, err := d.ListStrategyRollbacks(ctx, "planner-prompt", 10, 0); err != nil || len(rollbacks) != 0 {
		t.Fatalf("fresh rollbacks = %+v err=%v", rollbacks, err)
	}

	// v63-style candidate + verified benchmark evidence still round-trip.
	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "v63-style-candidate", Target: "planner-prompt", Hypothesis: "pre-v64 flow",
		Patch: json.RawMessage(`{"kind":"prompt","text":"pre-v64 strategy prompt"}`), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	run := rsiRecordTestBenchmarkRun(t, d, cid, "bench:upgrade-v64")
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["`+run.RunKey+`"]`), "v63-style ref"); err != nil {
		t.Fatal(err)
	}
	// Old transition wrapper (no evaluation_id) still works for benchmarked and
	// shadow, and writes a v63-compatible evidence snapshot.
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusBenchmarked, "operator", ""); err != nil {
		t.Fatalf("benchmarked: %v", err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusShadow, "operator", "shadow"); err != nil {
		t.Fatalf("shadow: %v", err)
	}
	snaps, err := d.ListCandidateEvidenceSnapshots(ctx, cid)
	if err != nil || len(snaps) != 1 || snaps[0].Transition != CandidateStatusShadow {
		t.Fatalf("v63-style shadow snapshot = %+v err=%v", snaps, err)
	}
	c, err := d.GetStrategyCandidate(ctx, cid)
	if err != nil || c.BenchmarkEvidence == nil || !c.BenchmarkEvidence.Verified {
		t.Fatalf("candidate evidence after shadow = %+v err=%v", c, err)
	}
	// Old transition wrapper for promotion is refused without an evaluation,
	// and accepted once a completed improved evaluation exists.
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusPromoted, "operator", "no eval"); !errors.Is(err, ErrPromotionEvaluationRequired) {
		t.Fatalf("promote without evaluation err = %v", err)
	}
	ev := rsiRecordTestEvaluation(t, d, cid, BenchmarkVerdictImproved)
	res, err := d.TransitionStrategyCandidateWithResult(ctx, cid, CandidateStatusPromoted, "operator", "promoted")
	if err != nil {
		t.Fatalf("promote after evaluation: %v", err)
	}
	if res.Activation == nil || res.Activation.EvaluationID == nil || *res.Activation.EvaluationID != ev.ID {
		t.Fatalf("promotion activation = %+v", res.Activation)
	}

	// Second open of the upgraded database adds no duplicate migration row.
	d2 := openScratchDB(t, "_rsi_eval_upgrade_it")
	var rows int
	if err := d2.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=$1`, schemaVersion).Scan(&rows); err != nil {
		t.Fatalf("schema version rows: %v", err)
	}
	if rows != 1 {
		t.Fatalf("schema_migrations rows for version %d = %d, want exactly 1", schemaVersion, rows)
	}
}
