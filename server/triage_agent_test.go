package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"obsidra/agent"
	"obsidra/db"
)

func TestTriagerSeededAndReporterTriggerDisabled(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg

	if !agent.TriageAgentEnabled {
		t.Fatal("triager mode is not enabled after server seed")
	}
	a, err := pg.GetAgentByKey("triager")
	if err != nil || a == nil {
		t.Fatalf("triager agent missing: %v", err)
	}
	triggers, err := pg.ListTriggersFor("triager")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tr := range triggers {
		if !tr.Enabled || !tr.OnToolCall {
			continue
		}
		for _, name := range tr.ToolNames {
			if name == "report_finding" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("triager has no enabled report_finding trigger")
	}
	reporterTriggers, err := pg.ListTriggersFor("reporter")
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range reporterTriggers {
		if tr.Enabled {
			t.Fatal("reporter trigger still enabled; it would write before triage")
		}
	}
	for _, key := range []string{"find_finding_candidates", "set_finding_triage", "update_finding_report", "get_finding_traffic"} {
		tool, err := pg.GetTool(key)
		if err != nil || tool == nil {
			t.Fatalf("tool %s missing: %v", key, err)
		}
		bound := false
		for _, name := range tool.Agents {
			if name == "triager" {
				bound = true
			}
		}
		if !bound {
			t.Fatalf("tool %s is not bound to triager: %v", key, tool.Agents)
		}
	}
}

func TestSetFindingTriageRequiresReportForAccepted(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	stubColdReviewAccept(t)
	ctx := context.Background()
	tool := s.toolSetFindingTriage()
	// The shared fixture seeds severity "low", but the submission-readiness gate
	// floors accepted findings at Medium (below_medium_submission_floor) — a gate
	// added after this test was written. This test exercises the report/verification
	// requirement, not the severity floor, so raise the finding to Medium first.
	if _, err := s.m.pg.SetFindingSeverity(f.FindingID, "medium"); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "looks valid",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
	}, true)
	if _, err := s.m.pg.SetFindingReportByNodeID(f.NodeID, "# Detailed report\n\nVerified proof."); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "valid and evidenced",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
	}, false)
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row.Status != "confirmed" {
		t.Fatalf("accepted did not confirm: %+v err=%v", row, err)
	}
	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "needs_evidence", "reason": "control missing",
		"missing_evidence": []string{"negative control request"},
	}, false)
	row, err = s.m.pg.GetFinding(f.FindingID)
	if err != nil || row.Status != "needs_evidence" {
		t.Fatalf("needs_evidence not stored: %+v err=%v", row, err)
	}
}

func TestReportFindingWaitsForTriagerInsteadOfQuarantining(t *testing.T) {
	s, seed, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	f, err := pg.GetFinding(seed.FindingID)
	if err != nil || f == nil || f.TaskID == nil {
		t.Fatalf("seed finding missing task: %+v err=%v", f, err)
	}
	task := s.m.ResolveTask(fmt.Sprint(*f.TaskID))
	if task == nil {
		t.Fatal("seed task not resolvable")
	}
	ts := agent.NewToolSet(task.Store, "worker")
	ts.SetTaskID(*f.TaskID)
	ts.SetFindingRecorder(s.evidenceStore())
	tools, _, cleanup := agent.AugmentTools(ctx, "worker", ts.WorkerTools())
	defer cleanup()

	agent.TriageAgentEnabled = true
	defer func() { agent.TriageAgentEnabled = false }()
	result := workflowCall(t, ctx, workflowTool(t, tools, "report_finding"), map[string]any{
		"vulnclass": "info-disclosure", "severity": "high", "name": "Triage gate fixture",
		"summary":    "username enumeration of existing users would normally be quarantined by the legacy keyword gate",
		"evidence":   "GET /fixture returns 200; request and response captured",
		"conditions": "fixture target state and accounts", "controls": "fixture baseline and negative control",
		"observed": "fixture raw observation", "inference": "fixture security inference", "unknowns": "fixture remaining unknowns",
	}, false)
	var recorded struct {
		FindingID string `json:"finding_id"`
	}
	if err := json.Unmarshal([]byte(result[strings.Index(result, "{"):]), &recorded); err != nil || recorded.FindingID == "" {
		t.Fatalf("cannot read finding_id from result: %s err=%v", result, err)
	}
	findingID, _ := strconv.ParseInt(recorded.FindingID, 10, 64)
	row, err := pg.GetFinding(findingID)
	if err != nil || row == nil {
		t.Fatal(err)
	}
	if row.Status != "pending" {
		t.Fatalf("triage-mode finding status = %q, want pending (legacy gate must not decide)", row.Status)
	}
}

// T098: optional risk_tier on set_finding_triage classifies the finding in the
// shared advisory projection; invalid tiers are refused before any write.
func TestSetFindingTriageOptionalRiskTier(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	tool := s.toolSetFindingTriage()
	// Invalid tier refused before triage write.
	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "needs_review", "reason": "needs look", "risk_tier": "R9",
	}, true)
	row, err := s.m.pg.GetFinding(f.FindingID)
	tier, terr := s.m.pg.FindingRiskTier(ctx, f.FindingID)
	if err != nil || terr != nil || row.Status == "needs_review" || tier != "" {
		t.Fatalf("invalid risk_tier wrote state: %+v tier=%q terr=%v err=%v", row, tier, terr, err)
	}
	// Valid tier applied with the verdict.
	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "needs_review", "reason": "needs look", "risk_tier": "R3",
	}, false)
	row, err = s.m.pg.GetFinding(f.FindingID)
	tier, terr = s.m.pg.FindingRiskTier(ctx, f.FindingID)
	if err != nil || terr != nil || tier != "R3" {
		t.Fatalf("triage risk_tier = %q terr=%v err=%v", tier, terr, err)
	}
	if row.Status != "needs_review" {
		t.Fatalf("triage status = %q, want needs_review", row.Status)
	}
}
