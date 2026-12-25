package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"obsidra/db"
)

// A4: a dismissed escalation candidate can be re-opened with a materially new
// hypothesis, but not with the same one and not once the finding is escalated.
func TestReopenEscalationCandidate(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	if err := pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationCandidateStatus,
		Hypothesis: "old chain via cross-centre import", FromSeverity: "medium", Model: "triager",
	}); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolDismissEscalationCandidate(), map[string]any{
		"finding_id": f.FindingID, "reason": "refuted: cross-centre import is 403",
	}, false)
	e, err := pg.GetFindingEscalation(f.FindingID)
	if err != nil || e == nil || e.Status != db.EscalationNotEscalatable {
		t.Fatalf("after dismiss: %+v err=%v", e, err)
	}
	// Same hypothesis is not a new mechanism.
	out := workflowCall(t, ctx, s.toolReopenEscalationCandidate(), map[string]any{
		"finding_id": f.FindingID, "hypothesis": "old chain via cross-centre import", "reason": "retry",
	}, true)
	if !strings.Contains(out, "unchanged") {
		t.Fatalf("same hypothesis must be refused, got: %s", out)
	}
	// New hypothesis re-opens the candidate.
	workflowCall(t, ctx, s.toolReopenEscalationCandidate(), map[string]any{
		"finding_id": f.FindingID, "hypothesis": "use the new capability to reach the standing gate",
		"reason": "new verified capability makes a higher impact reachable",
	}, false)
	e, err = pg.GetFindingEscalation(f.FindingID)
	if err != nil || e == nil || e.Status != db.EscalationCandidateStatus || !strings.Contains(e.Hypothesis, "standing gate") {
		t.Fatalf("after reopen: %+v err=%v", e, err)
	}
	if e.Model != "planner" || !strings.Contains(e.Result, "re-opened by planner") {
		t.Fatalf("reopen provenance wrong: %+v", e)
	}
	// Already open: not an error, no duplicate work.
	out = workflowCall(t, ctx, s.toolReopenEscalationCandidate(), map[string]any{
		"finding_id": f.FindingID, "hypothesis": "another new hypothesis", "reason": "x",
	}, false)
	if !strings.Contains(out, "already open") {
		t.Fatalf("already-open candidate should say so, got: %s", out)
	}
	// Escalated findings cannot be re-opened.
	if err := pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationEscalated, Hypothesis: "confirmed chain",
		FromSeverity: "medium", Model: "triager",
	}); err != nil {
		t.Fatal(err)
	}
	out = workflowCall(t, ctx, s.toolReopenEscalationCandidate(), map[string]any{
		"finding_id": f.FindingID, "hypothesis": "yet another chain", "reason": "x",
	}, true)
	if !strings.Contains(out, "already escalated") {
		t.Fatalf("escalated finding must refuse reopen, got: %s", out)
	}
}

// A5: dismiss_triage_feedback closes an open triage_feedback entry with a
// reason, and the tool is seeded + bound to the planner.
func TestDismissTriageFeedbackTool(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	expID := findingExplorationID(t, pg, f.FindingID)
	workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "needs_evidence", "reason": "control missing",
		"missing_evidence": []string{"negative control request"}, "suggested_next_test": "Replay as B and capture the 403",
	}, false)
	dedup := triageFeedbackDedupKey(pg, f.FindingID, 0, db.FindingNeedsEvidence)
	payload, count := hintByDedupKey(t, pg, expID, dedup)
	if count != 1 || payload == nil || payload["triage_feedback"] != true {
		t.Fatalf("feedback hint missing: count=%d payload=%v", count, payload)
	}
	if payload["disposition"] != nil {
		t.Fatalf("new feedback should have no disposition yet: %v", payload["disposition"])
	}
	// Missing reason is refused.
	out := workflowCall(t, ctx, s.toolDismissTriageFeedback(), map[string]any{"finding_id": f.FindingID}, true)
	if !strings.Contains(out, "reason") {
		t.Fatalf("expected reason refusal, got: %s", out)
	}
	workflowCall(t, ctx, s.toolDismissTriageFeedback(), map[string]any{
		"finding_id": f.FindingID, "reason": "the missing control is already covered by fact 123",
	}, false)
	payload, _ = hintByDedupKey(t, pg, expID, dedup)
	if payload["disposition"] != "dismissed" || !strings.Contains(fmt.Sprint(payload["disposition_reason"]), "already covered") {
		t.Fatalf("after dismiss: %v", payload)
	}
	// Unknown finding is refused.
	out = workflowCall(t, ctx, s.toolDismissTriageFeedback(), map[string]any{"finding_id": 999999, "reason": "x"}, true)
	if !strings.Contains(out, "finding not found") {
		t.Fatalf("expected finding-not-found refusal, got: %s", out)
	}
	// The tool is seeded and bound to the planner.
	s.seedPlannerTriageFeedbackTools()
	tool, err := pg.GetTool("dismiss_triage_feedback")
	if err != nil || tool == nil {
		t.Fatalf("dismiss_triage_feedback not seeded: %v", err)
	}
	bound := false
	for _, a := range tool.Agents {
		if a == "planner" {
			bound = true
		}
	}
	if !bound {
		t.Fatalf("dismiss_triage_feedback not bound to planner: %v", tool.Agents)
	}
}
