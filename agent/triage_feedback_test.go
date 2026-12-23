package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// TestGraphOverviewSurfacesStructuredTriageFeedback: the triager's structured
// feedback (missing proof + suggested next test) reaches graph_overview as a
// first-class triage_feedback block; only the newest entry per finding shows
// while the finding is in needs_evidence/quarantined, and an accepted finding
// drops out.
func TestGraphOverviewSurfacesStructuredTriageFeedback(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	fid, err := d.AddFinding(taskID, 0, "idor", "Cross-tenant record read", "high", "summary", "evidence", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingTriageWithEvidence(fid, db.FindingNeedsEvidence, "missing negative control", []string{"negative control request"}, "triager", 0); err != nil {
		t.Fatal(err)
	}
	add := func(payload map[string]any) {
		if _, err := ts.ts.AddNode(db.KindHint, payload, 0, "active", "triager", nil); err != nil {
			t.Fatal(err)
		}
	}
	add(map[string]any{
		"text": "old feedback", "finding_id": fid, "evidence_version": 0, "missing_evidence": []string{"old item"},
		"triage_feedback": true, "verdict": "needs_evidence", "suggested_next_test": "old test", "reason": "old",
	})
	add(map[string]any{
		"text": "new feedback", "finding_id": fid, "evidence_version": 1, "missing_evidence": []string{"negative control request"},
		"triage_feedback": true, "verdict": "needs_evidence", "suggested_next_test": "Replay as account B and capture the 403", "reason": "missing control",
	})
	out, err := ts.graphOverview().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("graph_overview: %v", err)
	}
	text := out.Flatten()
	for _, want := range []string{"triage_feedback", "Replay as account B and capture the 403", "negative control request", "needs_evidence"} {
		if !strings.Contains(text, want) {
			t.Fatalf("graph_overview triage_feedback missing %q", want)
		}
	}
	if strings.Contains(text, "old test") {
		t.Fatalf("older feedback for the same finding must be superseded by the newest hint")
	}
	// Once the finding moves out of needs_evidence/quarantined (here: re-triaged
	// to needs_review) the feedback block disappears.
	if _, err := d.SetFindingTriageWithEvidence(fid, db.FindingNeedsReview, "re-triaged", nil, "triager", 0); err != nil {
		t.Fatal(err)
	}
	out, err = ts.graphOverview().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("graph_overview after accept: %v", err)
	}
	if strings.Contains(out.Flatten(), "triage_feedback") {
		t.Fatalf("accepted finding still shows triage_feedback")
	}
}
