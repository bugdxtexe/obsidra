package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// Regression (Folionook 1974): a capture goal was closed with a fact saying the target
// instance had STOPPED (HTTP 410) and testing was blocked — the planner marked the
// all-flags goal "met" and the task completed with 1 of 4 flags. A proof whose reason or
// evidence declares the goal unreachable/blocked/not achieved must be refused: the goal
// stays open so an operator can restart the target and resume.
func TestProveGoalRejectsEvidenceDeclaringGoalBlocked(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("blocked proof regression", "Capture all four flags on the lab and report each exact value.", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)
	goalID, _ := store.AddNode(db.KindGoal, map[string]any{"text": "Capture all four flags on the lab and report each exact value."}, 0, "open", "system", nil)
	blockedFact, _ := store.AddNode(db.KindFact, map[string]any{"summary": "The lab instance stopped (HTTP 410 instance_stopped); all further in-app testing is blocked until the operator restarts it."}, 0, "confirmed", "worker", nil)

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	prove := ts.proveGoal()
	in, _ := json.Marshal(map[string]any{
		"goal_id": goalID, "evidence_id": blockedFact,
		"reason": "Hard-blocked by platform instance shutdown: since 14:53Z every route returns HTTP 410.",
	})
	res, err := prove.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatal("prove_goal accepted an instance-stopped/blocked fact as proof of a capture goal")
	}
	if g, _ := store.GetNode(goalID); g == nil || g.State == "met" {
		t.Fatal("goal was marked met on blocked evidence")
	}
}

// Regression (Gablewrick 1971 / Ferrymoor 1967 settlement): the final settlement planner
// round runs with the task's already-expired deadline on ctx, so RecordGoalProof's
// transaction fails with "context deadline exceeded" and valid proofs are lost at the very
// moment they matter. The DB write must be detached from the expired run clock.
func TestProveGoalWritesThroughExpiredRunContext(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("expired ctx proof regression", "Confirm the auth bypass.", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)
	goalID, _ := store.AddNode(db.KindGoal, map[string]any{"text": "Confirm the auth bypass.", "vulnclass": "auth-bypass"}, 0, "open", "system", nil)
	findingID, _ := store.AddNode(db.KindFinding, map[string]any{"summary": "JWT alg confusion forges partner tokens", "severity": "critical", "vulnclass": "auth-bypass", "status": "confirmed"}, 0, "confirmed", "worker", nil)

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	prove := ts.proveGoal()
	in, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": findingID, "reason": "forged token accepted by the API"})

	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Minute))
	defer cancel()
	res, err := prove.Call(expired, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError && strings.Contains(res.Flatten(), "context deadline exceeded") {
		t.Fatalf("proof write died with the expired run clock: %s", res.Flatten())
	}
	if g, _ := store.GetNode(goalID); g == nil || g.State != "met" {
		t.Fatalf("valid proof was not recorded under an expired run context: %+v", g)
	}
}

// Regression (Tarnblisset 1980): three "Capture the Nth flag" goals were marked met with a
// broad discovery sweep as evidence and the reason "Exhausted: the entire in-scope surface
// has been tested... found no new handlers". A capture goal is proven only by evidence
// that CONTAINS the captured artifact — exhaustion vocabulary is a class-goal concept and
// must never close a capture goal.
func TestProofDeclaresBlockedCatchesExhaustionVocabulary(t *testing.T) {
	if !proofDeclaresBlocked(
		"Exhausted: the entire in-scope surface has been tested. A 5,300+ request REST discovery sweep found no new handlers.",
		[]byte(`{"summary":"Broad REST content-discovery sweep found NO new handlers beyond the known surface"}`),
	) {
		t.Fatal("exhaustion vocabulary was not recognized as a blocked proof marker")
	}
	if proofDeclaresBlocked(
		"goal achieved: the flag BBCTF{90643d7c48901ebca7d25126af0d6593} is returned by the import receipt",
		[]byte(`{"summary":"import receipt returns flag BBCTF{90643d7c48901ebca7d25126af0d6593}"}`),
	) {
		t.Fatal("a genuine capture proof was falsely blocked")
	}
}

// Area (non-capture) goals may close as exhausted with a negative summary: the
// exhaustion declaration IS the proof, and the blocked-marker scan must not
// reject it. Capture goals keep the guard (see the tests above).
func TestProveGoalAreaExhaustedAllowsNegativeSummary(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("area exhausted proof", "Find exploitable issues across the API.", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)
	goalID, _ := store.AddNode(db.KindGoal, map[string]any{"text": "Find critical-severity vulnerabilities in the API"}, 0, "open", "system", nil)
	negFact, _ := store.AddNode(db.KindFact, map[string]any{"summary": "Exhausted: every in-scope endpoint was tested across all applicable classes; nothing was found."}, 0, "confirmed", "worker", nil)

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	in, _ := json.Marshal(map[string]any{
		"goal_id": goalID, "evidence_id": negFact,
		"reason": "Exhausted: the entire in-scope surface was tested with no finding.", "exhausted": true,
	})
	res, err := ts.proveGoal().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("area goal exhausted proof refused: %s", res.Flatten())
	}
	if g, _ := store.GetNode(goalID); g == nil || g.State != "met" {
		t.Fatalf("area goal not marked met after exhausted proof: %+v", g)
	}
}
