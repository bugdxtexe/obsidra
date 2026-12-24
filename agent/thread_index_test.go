package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func TestThreadIndexProjectsOpenResearchState(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()
	for _, name := range []string{"thread_index", "thread_detail"} {
		if findTool(ts.PlannerTools(), name) == nil {
			t.Fatalf("PlannerTools missing %s", name)
		}
	}
	// Open hypothesis.
	res, err := ts.upsertHypothesis().Call(ctx, json.RawMessage(`{"hypothesis":"Cross-tenant order read via id swap","vuln_class":"idor","falsifier":"account B gets 403"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("upsert_hypothesis: %v %s", err, res.Flatten())
	}
	// Open intent.
	if out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "Probe order id swap as account B", "vuln_class": "idor",
	}); isErr {
		t.Fatalf("add_intent failed: %s", out)
	}
	// Lead fact.
	leadID, err := ts.ts.AddNode(db.KindFact, map[string]any{
		"summary": "Handoff lead: check /api/orders/export for cross-tenant rows",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Open triage feedback.
	fid, err := d.AddFinding(taskID, 0, "idor", "Cross-tenant record read", "high", "summary", "evidence", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingTriageWithEvidence(fid, "needs_evidence", "missing control", []string{"negative control request"}, "triager", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.ts.AddNode(db.KindHint, map[string]any{
		"text": "Triager marked finding as needs_evidence", "finding_id": fid, "triage_feedback": true,
		"verdict": "needs_evidence", "missing_evidence": []string{"negative control request"},
		"suggested_next_test": "Replay GET /api/orders/42 as account B", "reason": "missing control",
	}, 0, "active", "triager", nil); err != nil {
		t.Fatal(err)
	}

	out, err := ts.threadIndex().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || out.IsError {
		t.Fatalf("thread_index: %v %s", err, out.Flatten())
	}
	text := out.Flatten()
	for _, want := range []string{
		`"threads"`, `"hypothesis:`, `"intent:`, `"lead:` + jsonInt(leadID) + `"`,
		`"triage:` + jsonInt(fid) + `"`, `"next_action"`, `"evidence_refs"`, `"reopen_condition"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("thread_index missing %q: %s", want, text[:min(1200, len(text))])
		}
	}
	if !strings.Contains(text, "Cross-tenant order read via id swap") || !strings.Contains(text, "Replay GET /api/orders/42 as account B") {
		t.Fatalf("thread_index lost thread questions/next actions: %s", text[:min(1200, len(text))])
	}
	hyps, err := d.TaskHypotheses(ctx, taskID, 10)
	if err != nil || len(hyps) == 0 {
		t.Fatalf("TaskHypotheses: %v %v", hyps, err)
	}
	detail, err := ts.threadDetail().Call(ctx, json.RawMessage(`{"id":"hypothesis:`+jsonInt(hyps[0].ID)+`"}`), nil)
	if err != nil || detail.IsError || !strings.Contains(detail.Flatten(), "Cross-tenant order read via id swap") {
		t.Fatalf("thread_detail hypothesis: %v %s", err, detail.Flatten())
	}
	detail, err = ts.threadDetail().Call(ctx, json.RawMessage(`{"id":"triage:`+jsonInt(fid)+`"}`), nil)
	if err != nil || detail.IsError || !strings.Contains(detail.Flatten(), "negative control request") {
		t.Fatalf("thread_detail triage: %v %s", err, detail.Flatten())
	}
	if got := renderThreadIndex(ts.threadIndexData()); !strings.Contains(got, "Research thread index") || !strings.Contains(got, "thread_index") {
		t.Fatalf("renderThreadIndex missing block: %q", got)
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
