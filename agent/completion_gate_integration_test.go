package agent

import (
	"context"
	"encoding/json"
	"testing"

	"obsidra/db"
)

// TestCompletionGateBlocksProveGoalWithOpenWork is the regression for the AtomStore
// completion: with a broad goal and an open intent, prove_goal used to mark the goal met
// and the task complete. Now the last-goal proof is refused until the intent is closed.
func TestCompletionGateBlocksProveGoalWithOpenWork(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("completion gate integration", "Find as many exploitable security issues as possible.", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)

	goalID, err := store.AddNode(db.KindGoal, map[string]any{"text": "Find as many exploitable security issues as possible."}, 0, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "test fact", "detail": "evidence"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "untested direction"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	prove := ts.proveGoal()

	in, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factID, "reason": "test"})
	res, err := prove.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("prove_goal completed while an intent was still open")
	}
	if g, _ := store.GetNode(goalID); g == nil || g.State == "met" {
		t.Fatalf("goal was marked met despite the open intent")
	}

	// Close the open intent: now the last-goal proof may complete.
	if err := store.SetNodeState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	res, err = prove.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("prove_goal still refused after the intent closed: %s", res.Flatten())
	}
	if !ts.GoalMet {
		t.Fatal("last goal met but GoalMet not set")
	}
}

// TestCompletionGateBlocksLastGoalWithStuckHighFinding: a critical finding
// parked in quarantined/needs-evidence at completion is unfinished work —
// the last-goal proof must refuse until it is released or revived, even when
// intents are closed and coverage is complete/disabled.
func TestCompletionGateBlocksLastGoalWithStuckHighFinding(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("stuck high completion gate", "Find as many exploitable security issues as possible.", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)

	goalID, err := store.AddNode(db.KindGoal, map[string]any{"text": "Find as many exploitable security issues as possible."}, 0, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "test fact", "detail": "evidence"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingNodeID, err := store.AddNode(db.KindFinding, map[string]any{"summary": "SQLi in search", "severity": "critical", "vulnclass": "sqli"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := store.AddStandaloneFinding(task.ID, findingNodeID, "sqli", "SQLi in search", "critical", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, db.FindingQuarantined); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	prove := ts.proveGoal()

	in, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factID, "reason": "test"})
	res, err := prove.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("last-goal proof completed while a critical finding sat quarantined")
	}
	if g, _ := store.GetNode(goalID); g == nil || g.State == "met" {
		t.Fatalf("goal was marked met despite the stuck critical finding")
	}

	// Release the finding: verification + report first (the confirmed
	// transition requires both), then confirm — the same proof completes.
	if _, err := d.Exec(`UPDATE findings SET verification_status='verified', report='# report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	res, err = prove.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("prove_goal still refused after stuck finding released: %s", res.Flatten())
	}
	if !ts.GoalMet {
		t.Fatal("last goal met but GoalMet not set")
	}
}
