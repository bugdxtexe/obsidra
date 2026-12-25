package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// A goal was closed with a fact saying the target instance had STOPPED (HTTP 410) and
// testing was blocked. A proof whose reason or evidence declares the goal
// unreachable/blocked/not achieved must be refused: the goal stays open so an operator
// can restart the target and resume.
func TestProveGoalRejectsEvidenceDeclaringGoalBlocked(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("blocked proof regression", "Find and report the exploitable vulnerabilities on the lab target.", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)
	goalID, _ := store.AddNode(db.KindGoal, map[string]any{"text": "Find and report the exploitable vulnerabilities on the lab target."}, 0, "open", "system", nil)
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
		t.Fatal("prove_goal accepted an instance-stopped/blocked fact as proof of a goal")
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

// A goal was marked met with a broad discovery sweep as evidence and the reason
// "Exhausted: the entire in-scope surface has been tested... found no new handlers".
// Exhaustion vocabulary must be recognized as a blocked-proof marker when the proof is
// not an explicit exhausted area-goal declaration.
func TestProofDeclaresBlockedCatchesExhaustionVocabulary(t *testing.T) {
	if !proofDeclaresBlocked(
		"Exhausted: the entire in-scope surface has been tested. A 5,300+ request REST discovery sweep found no new handlers.",
		[]byte(`{"summary":"Broad REST content-discovery sweep found NO new handlers beyond the known surface"}`),
	) {
		t.Fatal("exhaustion vocabulary was not recognized as a blocked proof marker")
	}
	if proofDeclaresBlocked(
		"goal achieved: the import receipt confirms the cross-tenant read",
		[]byte(`{"summary":"import receipt confirms the cross-tenant read"}`),
	) {
		t.Fatal("a genuine positive proof was falsely blocked")
	}
}

// Area goals may close as exhausted with a negative summary: the
// exhaustion declaration IS the proof, and the blocked-marker scan must not
// reject it.
func TestProveGoalAreaExhaustedAllowsNegativeSummary(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("area exhausted proof", "Find exploitable issues across the API.", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)
	goalID, _ := store.AddNode(db.KindGoal, map[string]any{"text": "Find as many vulnerabilities as possible in the API", "goal_mode": "open_ended"}, 0, "open", "system", nil)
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

func TestProveGoalLegacyFiniteRefusesExhaustion(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("legacy finite proof", "Find critical vulnerabilities in the API.", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)
	// No explicit goal_mode and no success_criteria: legacy finite wording must
	// still be inferred and refused an exhaustion-only close.
	goalID, _ := store.AddNode(db.KindGoal, map[string]any{"text": "Find critical vulnerabilities in the API"}, 0, "open", "system", nil)
	negFact, _ := store.AddNode(db.KindFact, map[string]any{"summary": "Exhausted: every endpoint was tested; nothing was found."}, 0, "confirmed", "worker", nil)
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
	if !res.IsError || !strings.Contains(res.Flatten(), "finite goal cannot be closed by exhaustion") {
		t.Fatalf("legacy finite goal must refuse exhaustion, got isErr=%v: %s", res.IsError, res.Flatten())
	}
	if g, _ := store.GetNode(goalID); g == nil || g.State == "met" {
		t.Fatalf("legacy finite goal was marked met by exhaustion: %+v", g)
	}
}
