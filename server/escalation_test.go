package server

import (
	"context"
	"fmt"
	"testing"

	"obsidra/agent"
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

func TestConfirmedEscalationRequeuesPrimitiveFinding(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	if _, err := s.m.pg.SetFindingTriageWithEvidence(f.FindingID, db.FindingPrimitive, "proven low mechanic", nil, "triager", 0); err != nil {
		t.Fatal(err)
	}
	seedEscalationCheckpoint(t, s, f.FindingID)
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationCandidateStatus,
		Hypothesis: "chain to cross-tenant read", FromSeverity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolConfirmFindingEscalation(), map[string]any{
		"finding_id": f.FindingID, "status": "escalated", "severity": "high",
		"report": "# verified chain", "evidence": "verified hop evidence", "result": "cross-tenant read",
	}, false)
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row == nil {
		t.Fatalf("reload finding: %v", err)
	}
	if row.Status != db.FindingPending {
		t.Fatalf("confirmed escalation status = %q, want pending (re-queued for triage)", row.Status)
	}
	events, err := s.m.pg.FindingEvents(f.FindingID, 20)
	if err != nil {
		t.Fatal(err)
	}
	reopened := false
	for _, ev := range events {
		if ev.Kind == "status_change" && ev.FromStatus == db.FindingPrimitive && ev.ToStatus == db.FindingPending {
			reopened = true
		}
	}
	if !reopened {
		t.Fatalf("primitive -> pending escalation requeue not audited: %+v", events)
	}
}

// seedEscalationCheckpoint satisfies the hard chain-checkpoint gate on escalated
// proposals/confirmations for task-bound findings with a valid explicit
// checkpoint fact linked from the intent that recorded it.
func seedEscalationCheckpoint(t *testing.T, s *Server, findingID int64) {
	t.Helper()
	var taskID, expID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		t.Fatalf("finding task id: %v", err)
	}
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatalf("task exploration id: %v", err)
	}
	st := s.m.pg.Exploration(expID)
	intentID, err := st.AddNode(db.KindIntent, map[string]any{
		"summary": "escalate accepted finding", "escalation_finding_id": findingID,
	}, 5, "running", "test", nil)
	if err != nil {
		t.Fatalf("seed escalation intent: %v", err)
	}
	factID, err := st.AddNode(db.KindFact, map[string]any{
		"subtype": agent.FactSubtypeChainCheckpoint,
		"checkpoint": map[string]any{
			"intent_id": intentID, "current_rung": 1,
			"proven_rungs": []string{"verified primitive with paired negative control"},
			"traffic_ids":  []string{"ex-1"},
			"live_state":   "authenticated session retained",
			"next_hop":     "chain the primitive into cross-tenant impact",
		},
		"summary":      "rung 1 checkpoint: verified primitive, next hop prepared",
		"current_rung": 1, "confidence": "observed",
	}, 7, "confirmed", "worker", nil)
	if err != nil {
		t.Fatalf("seed chain checkpoint: %v", err)
	}
	if err := st.Link(intentID, db.RelYields, factID); err != nil {
		t.Fatalf("link chain checkpoint to intent: %v", err)
	}
}

func TestEscalationCheckpointGateRequiresValidLinkedNonAutoCheckpoint(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationCandidateStatus,
		Hypothesis: "chain to admin", FromSeverity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	var taskID, expID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	st := s.m.pg.Exploration(expID)
	intentID, err := st.AddNode(db.KindIntent, map[string]any{
		"summary": "escalate finding", "escalation_finding_id": f.FindingID,
	}, 5, "running", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	validCheckpoint := func(auto bool) map[string]any {
		return map[string]any{
			"subtype": agent.FactSubtypeChainCheckpoint, "auto": auto,
			"checkpoint": map[string]any{
				"intent_id": intentID, "current_rung": 1,
				"proven_rungs": []string{"verified primitive"},
				"next_hop":     "next hop",
			},
			"summary": "chain checkpoint", "confidence": "observed",
		}
	}
	propose := func(wantErr bool) {
		t.Helper()
		workflowCall(t, ctx, s.toolUpdateFindingEscalation(), map[string]any{
			"finding_id": f.FindingID, "status": "escalated", "severity": "critical",
			"report": "# escalated report", "evidence": "proof of each hop", "result": "ATO",
		}, wantErr)
	}

	// 1. A subtype-only fact (malformed: no checkpoint payload) must not pass.
	if _, err := st.AddNode(db.KindFact, map[string]any{
		"subtype": "chain_checkpoint", "summary": "rung 1 checkpoint, no payload",
		"current_rung": 1, "confidence": "observed",
	}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	propose(true)
	if esc, _ := s.m.pg.GetFindingEscalation(f.FindingID); esc == nil || esc.Status != db.EscalationCandidateStatus {
		t.Fatalf("malformed checkpoint allowed escalation proposal: %+v", esc)
	}

	// 2. Auto-harvested fallback checkpoint must not satisfy the hard gate.
	autoID, err := st.AddNode(db.KindFact, validCheckpoint(true), 6, "confirmed", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Link(intentID, db.RelYields, autoID); err != nil {
		t.Fatal(err)
	}
	propose(true)

	// 3. Valid explicit payload without the yields link must not pass.
	orphanID, err := st.AddNode(db.KindFact, validCheckpoint(false), 7, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	propose(true)

	// 4. Valid explicit payload linked from a different intent than the one it
	// names must not pass.
	otherIntent, err := st.AddNode(db.KindIntent, map[string]any{"summary": "unrelated intent"}, 5, "running", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Link(otherIntent, db.RelYields, orphanID); err != nil {
		t.Fatal(err)
	}
	propose(true)

	// 5. Valid explicit payload linked from its named intent passes.
	if err := st.Link(intentID, db.RelYields, orphanID); err != nil {
		t.Fatal(err)
	}
	propose(false)
	esc, err := s.m.pg.GetFindingEscalation(f.FindingID)
	if err != nil || esc == nil || esc.Status != db.EscalationEscalated {
		t.Fatalf("valid linked explicit checkpoint was rejected: %+v err=%v", esc, err)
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

// Re-triaging a finding must never downgrade a terminal escalated row back to
// candidate (the old unconditional Upsert overwrote status and proposal fields).
func TestAcceptedTriageDoesNotOverwriteEscalatedRow(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	stubColdReviewAccept(t)
	ctx := context.Background()
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationCandidateStatus,
		Hypothesis: "confirmed chain", FromSeverity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationEscalated,
		ProposedSeverity: "critical", ProposedReport: "# verified chain report",
		Result: "confirmed ATO", Model: "triager",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.SetFindingReportByNodeID(f.NodeID, "# accepted report"); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "valid",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
		"business_intent": "security_bug", "escalation_hypothesis": "a fresh retriage hypothesis",
	}, false)
	esc, err := s.m.pg.GetFindingEscalation(f.FindingID)
	if err != nil || esc == nil {
		t.Fatalf("GetFindingEscalation: %+v err=%v", esc, err)
	}
	if esc.Status != db.EscalationEscalated {
		t.Fatalf("accepted retriage downgraded terminal escalation to %q", esc.Status)
	}
	if esc.Hypothesis != "confirmed chain" || esc.ProposedSeverity != "critical" || esc.ProposedReport != "# verified chain report" {
		t.Fatalf("accepted retriage erased terminal escalation fields: %+v", esc)
	}
}

// A primitive retriage must likewise preserve an already-confirmed escalation.
func TestPrimitiveTriageDoesNotOverwriteEscalatedRow(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationCandidateStatus,
		Hypothesis: "confirmed chain", FromSeverity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: f.FindingID, Status: db.EscalationEscalated,
		ProposedSeverity: "critical", ProposedReport: "# verified chain report",
		Result: "confirmed ATO", Model: "triager",
	}); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "primitive",
		"reason": "re-triage as a chain input", "escalation_hypothesis": "new primitive hypothesis",
	}, false)
	esc, err := s.m.pg.GetFindingEscalation(f.FindingID)
	if err != nil || esc == nil {
		t.Fatalf("GetFindingEscalation: %+v err=%v", esc, err)
	}
	if esc.Status != db.EscalationEscalated || esc.Hypothesis != "confirmed chain" || esc.ProposedReport != "# verified chain report" {
		t.Fatalf("primitive retriage overwrote terminal escalation: %+v", esc)
	}
}
