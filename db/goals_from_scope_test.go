package db

import "testing"

// TestCreateGoalsFromScope: imported program scope becomes one structured goal per
// eligible declared host, with success criteria and evidence bar; no default intent
// cap is invented. Re-running adds nothing.
func TestCreateGoalsFromScope(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("scope-goals", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, programID := seedProgramScope(t, d, false, pavilionDeclared)
	if _, err := d.ImportProgramScope(task.ID, programID); err != nil {
		t.Fatal(err)
	}
	n, err := d.CreateGoalsFromScope(task.ID)
	if err != nil || n != 2 { // one goal per domain family, not per host
		t.Fatalf("goals created = %d, err=%v want 2", n, err)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'`, task.ExplorationID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("goal nodes = %d, want 2", count)
	}
	var host, criteria, proof string
	var budget int
	if err := d.QueryRow(`SELECT payload->'target'->>0, payload->>'success_criteria', payload->>'proof_required',
COALESCE((payload->>'budget_max_intents')::int,0)
FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' ORDER BY id LIMIT 1`, task.ExplorationID).
		Scan(&host, &criteria, &proof, &budget); err != nil {
		t.Fatal(err)
	}
	if host == "" || len(criteria) < 20 || proof == "" || budget != 0 {
		t.Fatalf("structured goal = host %q criteria %q proof %q budget %d", host, criteria, proof, budget)
	}
	if n2, err := d.CreateGoalsFromScope(task.ID); err != nil || n2 != 0 {
		t.Fatalf("re-run created %d goals err=%v, want 0", n2, err)
	}
}
