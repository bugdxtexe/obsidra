package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A7: running intents carry elapsed_min so the planner can steer or cut a
// worker that has been running most of its budget without new facts.
func TestGraphOverviewRunningIntentsCarryElapsedMin(t *testing.T) {
	ts, d, _ := discoveryToolSet(t)
	if out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "Long-running idor sweep on the records endpoint", "vuln_class": "idor",
	}); isErr {
		t.Fatalf("add_intent failed: %s", out)
	}
	ints, err := ts.ts.ListByKind("intent", 5)
	if err != nil || len(ints) == 0 {
		t.Fatalf("intent not listed: %v", err)
	}
	if _, err := d.Exec(`UPDATE exploration_nodes SET state='running', created_at=now()-interval '42 minutes' WHERE id=$1`, ints[0].ID); err != nil {
		t.Fatal(err)
	}
	ov, err := ts.graphOverview().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := ov.Flatten()
	i := strings.Index(text, `"running_intents"`)
	if i < 0 {
		t.Fatalf("running_intents missing from graph_overview")
	}
	seg := text[i:]
	if j := strings.Index(seg, `"elapsed_min"`); j < 0 || j > 600 {
		t.Fatalf("running intent has no elapsed_min: %s", seg[:min(600, len(seg))])
	}
	if !strings.Contains(seg[:600], `"elapsed_min":42`) && !strings.Contains(seg[:600], `"elapsed_min":41`) {
		t.Fatalf("elapsed_min not ~42: %s", seg[:300])
	}
}

// B5: the worker budget block tells the worker to bank conclusions at ~70% of
// its wall clock instead of hitting the deadline with nothing written.
func TestWorkerBudgetBlockHasSeventyPercentCloseout(t *testing.T) {
	txt := workerBudgetBlock(35 * time.Minute)
	for _, want := range []string{"70%", "bank every confirmed fact", "loses its work"} {
		if !strings.Contains(txt, want) {
			t.Errorf("workerBudgetBlock missing %q: %s", want, txt)
		}
	}
}

// A2/A7 guidance: the planner guidance carries the post-finding depth rule and
// the steering rule (running_intents.elapsed_min -> steer_work).
func TestPlannerGuidancePostFindingAndSteering(t *testing.T) {
	for _, want := range []string{"After a finding.", "switch from breadth to depth", "Pacing and steering.", "elapsed_min", "steer_work"} {
		if !strings.Contains(bugBountyPlannerGuidance, want) {
			t.Errorf("planner guidance missing %q", want)
		}
	}
}

// A8: triage feedback hints are rendered once (structured block), not repeated
// in the generic hints list.
func TestTriageFeedbackHintNotDuplicatedInGenericHints(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()
	fid, err := d.AddFinding(taskID, 0, "idor", "Cross-tenant record read", "high", "summary", "evidence", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingTriageWithEvidence(fid, "needs_evidence", "missing control", []string{"negative control request"}, "triager", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.ts.AddNode("hint", map[string]any{
		"text": "Triager marked finding as needs_evidence", "finding_id": fid, "triage_feedback": true, "verdict": "needs_evidence",
		"missing_evidence": []string{"negative control request"}, "suggested_next_test": "Replay as account B", "reason": "missing control",
	}, 0, "active", "triager", nil); err != nil {
		t.Fatal(err)
	}
	ov, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := ov.Flatten()
	if !strings.Contains(text, `"triage_feedback"`) || !strings.Contains(text, "Replay as account B") {
		t.Fatalf("structured triage_feedback block missing")
	}
	hi := strings.Index(text, `"hints"`)
	if hi >= 0 {
		seg := text[hi:]
		if end := strings.Index(seg, `"triage_feedback"`); end > 0 {
			seg = seg[:end]
		}
		if strings.Contains(seg, "Triager marked finding as needs_evidence") {
			t.Fatalf("triage feedback hint duplicated in generic hints block: %s", seg[:min(400, len(seg))])
		}
	}
}
