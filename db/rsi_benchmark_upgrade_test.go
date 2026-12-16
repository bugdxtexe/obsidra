package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Pre-v63 candidates keep their rows and legacy benchmark_refs. They remain
// readable (with additive evidence showing legacy_unverified) but cannot enter
// shadow/promotion until resolvable benchmark runs are recorded. Opening the
// upgraded schema again performs no additional migration rows.
func TestRSIBenchmarkUpgradeLegacyCandidateContract(t *testing.T) {
	d := openScratchDB(t, "_rsi_benchmark_upgrade_it")
	ctx := context.Background()

	var cid int64
	if err := d.QueryRow(`INSERT INTO rsi_strategy_candidates(title,target,hypothesis,status,benchmark_refs,benchmark_notes)
VALUES('legacy-candidate','planner-prompt','legacy pre-v63 row','benchmarked','[{"evaluator":"blackboxarena","score":0.42}]'::jsonb,'legacy notes')
RETURNING id`).Scan(&cid); err != nil {
		t.Fatalf("seed legacy candidate: %v", err)
	}
	c, err := d.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatalf("legacy candidate must stay readable: %v", err)
	}
	if c.Title != "legacy-candidate" || c.Status != CandidateStatusBenchmarked || c.BenchmarkNotes != "legacy notes" {
		t.Fatalf("legacy candidate fields changed: %+v", c)
	}
	if c.BenchmarkEvidence == nil || c.BenchmarkEvidence.Verified {
		t.Fatalf("legacy evidence must be unverified: %+v", c.BenchmarkEvidence)
	}
	if len(c.BenchmarkEvidence.Refs) != 1 || c.BenchmarkEvidence.Refs[0].Status != "legacy_unverified" || !strings.Contains(c.BenchmarkEvidence.Refs[0].Reason, "legacy") {
		t.Fatalf("legacy ref status = %+v", c.BenchmarkEvidence.Refs)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusShadow, "operator", "legacy row"); !errors.Is(err, ErrBenchmarkEvidenceRequired) {
		t.Fatalf("legacy candidate shadow err = %v, want ErrBenchmarkEvidenceRequired", err)
	}
	// Original JSON field names remain present for older clients.
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"id"`, `"title"`, `"target"`, `"hypothesis"`, `"patch"`, `"status"`, `"benchmark_refs"`, `"benchmark_notes"`, `"created_by"`, `"decided_by"`, `"decision_note"`, `"created_at"`, `"updated_at"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("candidate JSON lost legacy field %s: %s", key, raw)
		}
	}

	// Opening the same upgraded database a second time does not add another
	// schema_migrations row (idempotent no-DDL second open).
	d2 := openScratchDB(t, "_rsi_benchmark_upgrade_it")
	var rows int
	if err := d2.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=$1`, schemaVersion).Scan(&rows); err != nil {
		t.Fatalf("schema version rows: %v", err)
	}
	if rows != 1 {
		t.Fatalf("schema_migrations rows for version %d = %d, want exactly 1", schemaVersion, rows)
	}
	if schemaVersion < 63 {
		t.Fatalf("schemaVersion = %d, want >= 63", schemaVersion)
	}
}
