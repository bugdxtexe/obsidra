package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Schema v61 contract: the two shadow-only evolution tables exist with their
// invariants (candidate status set, pending-title uniqueness, snapshot window
// ordering) so later tasks can rely on them without re-checking DDL behavior.
func TestRSIEvolutionSchemaV61Contract(t *testing.T) {
	if schemaVersion != 61 {
		t.Fatalf("schemaVersion = %d, want 61 (RSI evolution registry + capability snapshots)", schemaVersion)
	}
	d := openScratchDB(t, "_rsi_schema_it")

	for _, tbl := range []string{"rsi_strategy_candidates", "rsi_capability_snapshots"} {
		var exists bool
		if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, tbl).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Fatalf("table %s does not exist", tbl)
		}
	}

	// Candidate status CHECK rejects an unknown status.
	if _, err := d.Exec(`INSERT INTO rsi_strategy_candidates(title,target,hypothesis,status)
		VALUES('bad-status','planner-prompt','h','bogus')`); err == nil {
		t.Fatal("candidate status CHECK must reject bogus status")
	}
	// Valid pending candidate inserts; a second pending row with the same title
	// violates the partial unique index.
	if _, err := d.Exec(`INSERT INTO rsi_strategy_candidates(title,target,hypothesis)
		VALUES('pending-dup','planner-prompt','hypothesis')`); err != nil {
		t.Fatalf("insert valid candidate: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO rsi_strategy_candidates(title,target,hypothesis)
		VALUES('pending-dup','planner-prompt','hypothesis')`); err == nil {
		t.Fatal("duplicate pending title must be rejected by partial unique index")
	}

	// Snapshot window CHECK requires window_end > window_start.
	if _, err := d.Exec(`INSERT INTO rsi_capability_snapshots(window_start,window_end,metrics)
		VALUES(now(), now(), '{}'::jsonb)`); err == nil {
		t.Fatal("snapshot CHECK must reject window_end <= window_start")
	}
	if _, err := d.Exec(`INSERT INTO rsi_capability_snapshots(window_start,window_end,metrics)
		VALUES(now()-interval '1 hour', now(), '{}'::jsonb)`); err != nil {
		t.Fatalf("insert valid snapshot: %v", err)
	}
}

func TestStrategyCandidateRegistry(t *testing.T) {
	d := openScratchDB(t, "_rsi_candidates_it")
	ctx := context.Background()

	// Validation: hypothesis, title, oversized patch, caller-supplied status.
	if _, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{Title: "x", Target: "planner-prompt"}); err == nil {
		t.Fatal("empty hypothesis must be rejected")
	}
	big := `{"x":"` + strings.Repeat("a", 65*1024) + `"}`
	if _, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "too-big", Target: "planner-prompt", Hypothesis: "h", Patch: json.RawMessage(big),
	}); err == nil {
		t.Fatal("oversized patch must be rejected")
	}
	if _, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "pre-promoted", Target: "planner-prompt", Hypothesis: "h", Status: "promoted",
	}); err == nil {
		t.Fatal("new candidates must not accept a non-proposed status")
	}

	c := StrategyCandidate{
		Title:      "  tighten idor probe  ",
		Target:     "planner-prompt",
		Hypothesis: "stop spending chain_lead budget on non-discriminating probes",
		Patch:      json.RawMessage(`{"summary":"add a benign-path control first"}`),
		CreatedBy:  "operator",
	}
	id1, inserted, err := d.InsertStrategyCandidate(ctx, c)
	if err != nil || !inserted || id1 == 0 {
		t.Fatalf("insert candidate: id=%d inserted=%v err=%v", id1, inserted, err)
	}
	rows, err := d.ListStrategyCandidates(ctx, CandidateStatusProposed, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != id1 || rows[0].Title != "tighten idor probe" || rows[0].Status != CandidateStatusProposed {
		t.Fatalf("listed candidate = %+v", rows)
	}
	if string(rows[0].BenchmarkRefs) != "[]" {
		t.Fatalf("normalized benchmark_refs = %q", rows[0].BenchmarkRefs)
	}
	var patchObj map[string]string
	if err := json.Unmarshal(rows[0].Patch, &patchObj); err != nil || patchObj["summary"] != "add a benign-path control first" {
		t.Fatalf("patch = %q err=%v", rows[0].Patch, err)
	}

	// Duplicate pending title resolves to the existing row instead of erroring.
	id2, inserted2, err := d.InsertStrategyCandidate(ctx, c)
	if err != nil || inserted2 || id2 != id1 {
		t.Fatalf("duplicate pending title: id=%d inserted=%v err=%v", id2, inserted2, err)
	}

	// Illegal transitions: skip stages, same-state, unknown-status, blank decider.
	for _, step := range []struct{ to, by, note string }{
		{"promoted", "operator", "skip stages"},
		{"proposed", "operator", "same state"},
		{"bogus", "operator", "unknown"},
		{"benchmarked", "  ", "no decider"},
	} {
		err := d.TransitionStrategyCandidate(ctx, id1, step.to, step.by, step.note)
		if step.to == "benchmarked" {
			if err == nil {
				t.Fatal("blank decided_by must be rejected")
			}
			continue
		}
		if !errors.Is(err, ErrInvalidCandidateTransition) {
			t.Fatalf("transition %q: err=%v want ErrInvalidCandidateTransition", step.to, err)
		}
	}

	// Legal walk through the whole lifecycle.
	for _, to := range []string{CandidateStatusBenchmarked, CandidateStatusShadow, CandidateStatusPromoted, CandidateStatusRolledBack} {
		if err := d.TransitionStrategyCandidate(ctx, id1, to, "operator", "note for "+to); err != nil {
			t.Fatalf("transition to %s: %v", to, err)
		}
	}
	all, err := d.ListStrategyCandidates(ctx, "", 10)
	if err != nil || len(all) != 1 || all[0].Status != CandidateStatusRolledBack || all[0].DecidedBy != "operator" || all[0].DecisionNote != "note for "+CandidateStatusRolledBack {
		t.Fatalf("after walk: err=%v rows=%+v", err, all)
	}

	// Rejected candidates free the pending title: a later proposal with the
	// same title is allowed as a new row.
	c2 := StrategyCandidate{Title: "retry-new", Target: "skill:idor", Hypothesis: "first try", CreatedBy: "operator"}
	cid, _, err := d.InsertStrategyCandidate(ctx, c2)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusRejected, "operator", "no measurable gain"); err != nil {
		t.Fatalf("reject: %v", err)
	}
	cid2, inserted3, err := d.InsertStrategyCandidate(ctx, c2)
	if err != nil || !inserted3 || cid2 == cid {
		t.Fatalf("re-insert after reject: id=%d inserted=%v err=%v", cid2, inserted3, err)
	}

	if err := d.TransitionStrategyCandidate(ctx, 99999999, CandidateStatusBenchmarked, "operator", ""); !errors.Is(err, ErrStrategyCandidateNotFound) {
		t.Fatalf("missing candidate transition err=%v want ErrStrategyCandidateNotFound", err)
	}
	if _, err := d.ListStrategyCandidates(ctx, "bogus", 10); err == nil {
		t.Fatal("invalid status filter must error")
	}
}

func TestStrategyCandidateInsertRace(t *testing.T) {
	d := openScratchDB(t, "_rsi_candidates_race_it")
	ctx := context.Background()
	c := StrategyCandidate{Title: "race-title", Target: "worker-prompt", Hypothesis: "race hypothesis", CreatedBy: "test"}
	type result struct {
		id       int64
		inserted bool
		err      error
	}
	const n = 4
	results := make(chan result, n)
	for range n {
		go func() {
			id, inserted, err := d.InsertStrategyCandidate(ctx, c)
			results <- result{id, inserted, err}
		}()
	}
	ids := map[int64]bool{}
	insertedCount := 0
	for range n {
		r := <-results
		if r.err != nil {
			t.Fatalf("concurrent insert error: %v", r.err)
		}
		ids[r.id] = true
		if r.inserted {
			insertedCount++
		}
	}
	if len(ids) != 1 || insertedCount != 1 {
		t.Fatalf("concurrent duplicate inserts: ids=%v insertedCount=%d, want 1 distinct id and 1 inserted", ids, insertedCount)
	}
}
