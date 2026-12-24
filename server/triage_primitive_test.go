package server

import (
	"context"
	"encoding/json"
	"testing"

	"obsidra/db"
)

func TestSetFindingTriagePrimitiveKeepsChainInputAlive(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "primitive",
		"reason":                "proven self-only workflow effect; keep as chain input",
		"escalation_hypothesis": "chain the self-only workflow skip into cross-tenant certificate installation",
		"suggested_next_test":   "test whether the workflow skip reaches another tenant's certificate",
	}, false)
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row == nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if row.Status != db.FindingPrimitive {
		t.Fatalf("status = %q, want primitive", row.Status)
	}
	esc, err := s.m.pg.GetFindingEscalation(f.FindingID)
	if err != nil || esc == nil || esc.Status != db.EscalationCandidateStatus {
		t.Fatalf("primitive escalation candidate = %+v err=%v", esc, err)
	}
	if esc.Hypothesis == "" || esc.Hypothesis != "chain the self-only workflow skip into cross-tenant certificate installation" {
		t.Fatalf("primitive hypothesis lost: %+v", esc)
	}
	// The primitive must emit triage feedback so the planner sees the chain input.
	full, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || full == nil || full.TaskID == nil {
		t.Fatalf("finding task id unavailable: %+v err=%v", full, err)
	}
	taskID := *full.TaskID
	var expID int64
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	hints, err := s.m.pg.Exploration(expID).ListByKind(db.KindHint, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range hints {
		var p map[string]any
		if json.Unmarshal(h.Payload, &p) == nil && p["verdict"] == db.FindingPrimitive && p["triage_feedback"] == true {
			found = true
		}
	}
	if !found {
		t.Fatal("primitive verdict did not emit triage feedback hint")
	}
}
