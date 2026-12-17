package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func TestOpenHuntProofIssueRules(t *testing.T) {
	full := &db.Coverage{Denominator: 10, Tested: 10}
	partial := &db.Coverage{Denominator: 10, Tested: 6}
	if got := openHuntProofIssue(DefaultHuntGoal, "", full, false, false, 0); !strings.Contains(got, "open-ended") {
		t.Fatalf("single-finding proof of the default goal must be refused, got %q", got)
	}
	if got := openHuntProofIssue(DefaultHuntGoal, "", full, false, true, 2); !strings.Contains(got, "intent") {
		t.Fatalf("exhausted proof with active intents must be refused, got %q", got)
	}
	if got := openHuntProofIssue(DefaultHuntGoal, "", partial, false, true, 0); !strings.Contains(got, "coverage") {
		t.Fatalf("exhausted proof with partial coverage must be refused, got %q", got)
	}
	if got := openHuntProofIssue(DefaultHuntGoal, "", partial, true, true, 0); got != "" {
		t.Fatalf("coverage-disabled exhausted proof must be accepted, got %q", got)
	}
	if got := openHuntProofIssue(DefaultHuntGoal, "", full, false, true, 0); got != "" {
		t.Fatalf("exhausted proof after drain and coverage must be accepted, got %q", got)
	}
	if got := openHuntProofIssue("Find IDOR in acme.test", "", full, false, false, 0); got != "" {
		t.Fatalf("finite goal must not be treated as an open-ended hunt, got %q", got)
	}
	if got := openHuntProofIssue("Find as many RCE vulnerabilities as possible", "", full, false, false, 0); !strings.Contains(got, "open-ended") {
		t.Fatalf("open-ended phrasing must require exhaustion, got %q", got)
	}
	if got := openHuntProofIssue("Capture as many flags as possible", "", full, false, false, 0); got != "" {
		t.Fatalf("capture objective must keep its own proof rules, got %q", got)
	}
}

// TestOpenEndedHuntGoalCannotBeProvenByOneFinding reproduces the php.testsparker
// premature-completion bug: the default hunt goal is open-ended, so a single
// confirmed finding must not mark it met while hunting work is still active.
func TestOpenEndedHuntGoalCannotBeProvenByOneFinding(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("open-ended hunt", "http://php.testsparker.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)

	goalID, err := store.AddNode(db.KindGoal, map[string]any{
		"text": DefaultHuntGoal, "source": "default",
	}, 0, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingNodeID, err := store.AddNode(db.KindFinding, map[string]any{
		"summary": "Reflected XSS", "severity": "medium", "vulnclass": "xss",
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := store.AddStandaloneFinding(task.ID, findingNodeID, "xss", "Reflected XSS", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET verification_status='verified', report='# report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	prove := ts.proveGoal()

	call := func(payload map[string]any) (string, bool) {
		t.Helper()
		in, _ := json.Marshal(payload)
		res, err := prove.Call(context.Background(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}

	// A confirmed finding must not prove the open-ended hunt goal.
	msg, isErr := call(map[string]any{
		"goal_id": goalID, "evidence_id": findingNodeID, "reason": "found a medium XSS",
	})
	if !isErr || !strings.Contains(msg, "open-ended") {
		t.Fatalf("open-ended hunt goal must refuse a single-finding proof, got isErr=%v: %s", isErr, msg)
	}
	if g, _ := store.GetNode(goalID); g == nil || g.State == "met" {
		t.Fatalf("goal was marked met by a single finding: %+v", g)
	}

	// Even an exhausted proof must wait for the active hunt to drain.
	intentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "keep hunting"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	msg, isErr = call(map[string]any{
		"goal_id": goalID, "evidence_id": findingNodeID, "reason": "hunt exhausted", "exhausted": true,
	})
	if !isErr || !strings.Contains(msg, "intent") {
		t.Fatalf("exhausted open-ended goal must wait for active intents, got isErr=%v: %s", isErr, msg)
	}

	// Once the frontier is drained, the exhausted proof closes the goal.
	if err := store.SetNodeState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	msg, isErr = call(map[string]any{
		"goal_id": goalID, "evidence_id": findingNodeID, "reason": "all directions drained", "exhausted": true,
	})
	if isErr {
		t.Fatalf("exhausted proof after drain was refused: %s", msg)
	}
	if !ts.GoalMet {
		t.Fatal("exhausted open-ended goal was proven but GoalMet was not set")
	}
}

func TestPlannerPromptMarksOpenEndedHuntAsExhaustive(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "Open-ended hunt goals are never proven by one finding") {
		t.Fatal("planner prompt must forbid proving an open-ended hunt goal from one finding")
	}
}
