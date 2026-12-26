package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestUpdateFindingReportCanCorrectStructuredClaim(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	before, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || before == nil {
		t.Fatalf("load finding before claim update: %v", err)
	}
	wantVersion := before.EvidenceVersion + 1
	tool := s.toolUpdateFindingReport()
	bad := workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.NodeID, "report": "# corrected report", "conditions": "only one field",
	}, true)
	if !strings.Contains(bad, "requires all five") {
		t.Fatalf("partial claim update was not refused clearly: %s", bad)
	}
	claim := map[string]any{
		"conditions": "corrected conditions", "controls": "corrected controls",
		"observed": "corrected observation", "inference": "corrected inference", "unknowns": "corrected unknowns",
	}
	args := map[string]any{"finding_id": f.NodeID, "report": "# corrected report"}
	for k, v := range claim {
		args[k] = v
	}
	workflowCall(t, ctx, tool, args, false)
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row == nil {
		t.Fatalf("reload finding: %v", err)
	}
	if row.EvidenceVersion != wantVersion || row.ReportEvidenceVersion != wantVersion || row.Report != "# corrected report" {
		t.Fatalf("claim correction did not bump report/evidence version: %+v", row)
	}
	var taskID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	var expID int64
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	node, err := s.m.pg.Exploration(expID).GetNode(f.NodeID)
	if err != nil || node == nil {
		t.Fatalf("reload finding node: %v", err)
	}
	var payload struct {
		Claim map[string]string `json:"claim"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	for k, v := range claim {
		if payload.Claim[k] != v {
			t.Fatalf("claim[%s] = %q, want %q", k, payload.Claim[k], v)
		}
	}
	events, err := s.m.pg.FindingEvents(f.FindingID, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range events {
		if ev.Kind == "claim" && ev.Field == "claim" {
			found = true
		}
	}
	if !found {
		t.Fatalf("claim correction not audited: %+v", events)
	}
}
