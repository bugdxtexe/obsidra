package server

import (
	"context"
	"fmt"
	"testing"

	"obsidra/db"
)

func TestAcceptedFindingBecomesEscalationCandidate(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	stubColdReviewAccept(t)
	ctx := context.Background()
	if _, err := s.m.pg.SetFindingReportByNodeID(f.NodeID, "# report"); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "valid",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
		"escalation_hypothesis": "chain the low-severity leak into account takeover",
	}, false)
	e, err := s.m.pg.GetFindingEscalation(f.FindingID)
	if err != nil || e == nil || e.Status != db.EscalationCandidateStatus {
		t.Fatalf("escalation candidate = %+v err=%v", e, err)
	}
	if e.Hypothesis == "" || e.FromSeverity == "" {
		t.Fatalf("candidate lacks hypothesis/severity: %+v", e)
	}
}

// The worker's escalation is a PROPOSAL: the canonical finding is untouched until the
// triager independently confirms (see confirm_finding_escalation). Before this split a
// worker-declared critical rewrote the finding immediately.
func TestUpdateFindingEscalationRecordsProposalOnly(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	seedEscalationCheckpoint(t, s, f.FindingID)
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationCandidateStatus,
		Hypothesis: "chain to admin", FromSeverity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolUpdateFindingEscalation(), map[string]any{
		"finding_id": f.FindingID, "status": "escalated", "severity": "critical",
		"report": "# escalated report", "evidence": "proof of each hop", "result": "ATO",
	}, false)
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row.Severity != "low" || row.Report != "" {
		t.Fatalf("proposal changed the canonical finding: %+v err=%v", row, err)
	}
	e, err := s.m.pg.GetFindingEscalation(f.FindingID)
	if err != nil || e == nil || e.Status != db.EscalationEscalated || e.ProposedSeverity != "critical" || e.ProposedReport == "" {
		t.Fatalf("proposal not recorded: %+v err=%v", e, err)
	}

	workflowCall(t, ctx, s.toolConfirmFindingEscalation(), map[string]any{
		"finding_id": f.FindingID, "status": "escalated", "severity": "critical",
		"report": "# verified chain", "evidence": "independently verified", "result": "ATO",
	}, false)
	row, err = s.m.pg.GetFinding(f.FindingID)
	if err != nil || row.Severity != "critical" || row.Report != "# verified chain" {
		t.Fatalf("confirmation did not apply: %+v err=%v", row, err)
	}
}

func TestTriagerConfirmsEscalation(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	seedEscalationCheckpoint(t, s, f.FindingID)
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationCandidateStatus,
		Hypothesis: "chain to admin", FromSeverity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolConfirmFindingEscalation(), map[string]any{
		"finding_id": f.FindingID, "status": "escalated", "severity": "critical",
		"report": "# verified chain", "evidence": "verified hop evidence", "result": "ATO",
	}, false)
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row.Severity != "critical" || row.Report != "# verified chain" {
		t.Fatalf("verified canonical: %+v err=%v", row, err)
	}
	e, err := s.m.pg.GetFindingEscalation(f.FindingID)
	if err != nil || e == nil || e.Status != db.EscalationEscalated || e.Model != "triager" {
		t.Fatalf("confirmation = %+v err=%v", e, err)
	}
}

// seedEscalationCheckpoint satisfies the hard chain-checkpoint gate on escalated
// proposals/confirmations for task-bound findings.
func seedEscalationCheckpoint(t *testing.T, s *Server, findingID int64) {
	t.Helper()
	var taskID, expID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		t.Fatalf("finding task id: %v", err)
	}
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatalf("task exploration id: %v", err)
	}
	if _, err := s.m.pg.Exploration(expID).AddNode(db.KindFact, map[string]any{
		"subtype": "chain_checkpoint", "summary": "rung 1 checkpoint: verified primitive, next hop prepared",
		"current_rung": 1, "confidence": "observed",
	}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatalf("seed chain checkpoint: %v", err)
	}
}

func TestTriagerEscalationTriggerExists(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	triggers, err := s.m.pg.ListTriggersFor("triager")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tr := range triggers {
		if !tr.Enabled || !tr.OnToolCall {
			continue
		}
		for _, name := range tr.ToolNames {
			if name == "update_finding_escalation" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("triager has no escalation verification trigger")
	}
}

func TestTaskEscalationMetricsRoute(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationCandidateStatus,
		Hypothesis: "chain", FromSeverity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row == nil || row.TaskID == nil {
		t.Fatalf("finding task: %v", err)
	}
	rec := request("GET", fmt.Sprintf("/api/tasks/%d/escalations", *row.TaskID), "")
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// TestPlannerDismissesEscalationCandidate: the planner must be able to close a
// candidate it declines to dispatch, recording the reason, without touching the
// canonical finding or claiming an escalation.
func TestPlannerDismissesEscalationCandidate(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationCandidateStatus,
		Hypothesis: "chain to admin", FromSeverity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolDismissEscalationCandidate(), map[string]any{
		"finding_id": f.FindingID, "reason": "the hypothesis needs admin-api access this task does not have",
	}, false)
	e, err := s.m.pg.GetFindingEscalation(f.FindingID)
	if err != nil || e == nil || e.Status != db.EscalationNotEscalatable {
		t.Fatalf("escalation after dismiss = %+v err=%v", e, err)
	}
	if e.Result != "the hypothesis needs admin-api access this task does not have" || e.Hypothesis != "chain to admin" {
		t.Fatalf("dismissal must keep the hypothesis and record the reason: %+v", e)
	}
}

// TestDismissRefusesEscalatedCandidateAndEmptyReason: dismiss is bounded - it cannot
// rewrite a confirmed escalation and it cannot be called with no reason.
func TestDismissRefusesEscalatedCandidateAndEmptyReason(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationEscalated, Hypothesis: "proven chain",
	}); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolDismissEscalationCandidate(), map[string]any{
		"finding_id": f.FindingID, "reason": "trying to undo",
	}, true)
	if e, _ := s.m.pg.GetFindingEscalation(f.FindingID); e == nil || e.Status != db.EscalationEscalated {
		t.Fatalf("escalated state was overwritten: %+v", e)
	}
	workflowCall(t, ctx, s.toolDismissEscalationCandidate(), map[string]any{
		"finding_id": f.FindingID, "reason": "   ",
	}, true)
}
