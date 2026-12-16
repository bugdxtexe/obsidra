package db

import (
	"context"
	"encoding/json"
	"testing"
)

// Upgraded v66 databases keep legacy intents EV-only (voi_score=0, ordering
// unchanged), accept legacy-shaped writes flagged legacy_unstructured, keep
// existing hypotheses readable with empty experiment fields, and default absent
// budgets to unlimited. Second open performs no additional DDL.
func TestRSIExperimentsUpgradeCompatV66(t *testing.T) {
	d := openScratchDB(t, "_rsi_experiments_upgrade_it")
	ctx := context.Background()
	if schemaVersion < 66 {
		t.Fatalf("schemaVersion = %d, want >= 66", schemaVersion)
	}
	task, err := d.CreateTask("experiments upgrade task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Absent budget: unlimited, no reservation rows created by intent writes.
	if b, err := d.GetTaskBudget(ctx, task.ID); err != nil || b != nil {
		t.Fatalf("fresh task budget = %+v err=%v", b, err)
	}
	// Legacy intent rows (pre-v66 shape without experiment) are accepted, flagged,
	// keep voi_score=0 and remain ordered by ev_score DESC.
	store := d.Exploration(task.ExplorationID)
	legacyLow, err := store.AddIntent(map[string]any{"summary": "legacy low ev", "vuln_class": "xss", "expected_payout_usd": 100, "likelihood": 0.1, "cost_units": 1}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("legacy low intent: %v", err)
	}
	legacyHigh, err := store.AddIntent(map[string]any{"summary": "legacy high ev", "vuln_class": "idor", "expected_payout_usd": 1000, "likelihood": 0.5, "cost_units": 1}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("legacy high intent: %v", err)
	}
	var voi float64
	var payloadRaw []byte
	if err := d.QueryRow(`SELECT voi_score, payload FROM exploration_nodes WHERE id=$1`, legacyHigh).Scan(&voi, &payloadRaw); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	_ = json.Unmarshal(payloadRaw, &payload)
	if payload["legacy_unstructured"] != true || voi != 0 {
		t.Fatalf("legacy high intent payload=%#v voi=%v", payload, voi)
	}
	frontier, err := store.Frontier(10)
	if err != nil || len(frontier) != 2 || frontier[0].ID != legacyHigh || frontier[1].ID != legacyLow {
		t.Fatalf("legacy frontier order = %+v err=%v", frontier, err)
	}
	// Existing hypotheses readable; new columns default empty.
	hypID, err := d.ProposeHypothesis(ctx, Hypothesis{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "idor", ClaimSummary: "legacy hypothesis", Confidence: 0.5})
	if err != nil {
		t.Fatal(err)
	}
	h, err := d.GetHypothesis(ctx, hypID)
	if err != nil || h.ClaimSummary != "legacy hypothesis" || h.Falsifier != "" || h.QuestionKey != "" || h.PredictedOutcome != "" {
		t.Fatalf("legacy hypothesis = %+v err=%v", h, err)
	}
	if list, err := d.TaskHypotheses(ctx, task.ID, 10); err != nil || len(list) != 1 || list[0].ID != hypID {
		t.Fatalf("task hypotheses = %+v err=%v", list, err)
	}
	// No reservation rows were created for unlimited legacy intents.
	var reservations int
	_ = d.QueryRow(`SELECT count(*) FROM budget_reservations WHERE task_id=$1`, task.ID).Scan(&reservations)
	if reservations != 0 {
		t.Fatalf("unlimited intents created %d reservations", reservations)
	}
	// Second open adds no duplicate migration row.
	d2 := openScratchDB(t, "_rsi_experiments_upgrade_it")
	var rows int
	if err := d2.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=$1`, schemaVersion).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("schema_migrations rows for %d = %d err=%v", schemaVersion, rows, err)
	}
}
