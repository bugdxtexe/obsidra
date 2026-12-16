package db

import "testing"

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
