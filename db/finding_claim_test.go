package db

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestSetFindingReportAndClaimVersionByNodeID(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("claim fixture", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(task.ExplorationID)
	nodeID, err := st.AddNode(KindFinding, map[string]any{
		"name": "stale claim", "summary": "stale claim",
		"claim": map[string]any{"conditions": "old", "controls": "old", "observed": "old", "inference": "old", "unknowns": "old", "new_information": "new proof answers the prior dismissal"},
	}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,status,report)
VALUES($1,$2,'idor','claim fixture','high','summary','evidence','test','needs_evidence','old report') RETURNING id`, task.ID, nodeID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	version := int64(0)
	claim := map[string]string{
		"conditions": "new conditions", "controls": "new controls", "observed": "new observed",
		"inference": "new inference", "unknowns": "new unknowns",
	}
	n, err := d.SetFindingReportAndClaimVersionByNodeID(ctx, nodeID, "new report", claim, &version)
	if err != nil || n != 1 {
		t.Fatalf("claim update n=%d err=%v", n, err)
	}
	var evidenceVersion, reportVersion int64
	var report string
	if err := d.QueryRow(`SELECT evidence_version,report_evidence_version,report FROM findings WHERE id=$1`, id).Scan(&evidenceVersion, &reportVersion, &report); err != nil {
		t.Fatal(err)
	}
	if evidenceVersion != 1 || reportVersion != 1 || report != "new report" {
		t.Fatalf("finding versions/report = %d/%d/%q, want 1/1/new report", evidenceVersion, reportVersion, report)
	}
	node, err := st.GetNode(nodeID)
	if err != nil || node == nil {
		t.Fatalf("reload node: %v", err)
	}
	var payload struct {
		Claim map[string]string `json:"claim"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	for k, want := range claim {
		if payload.Claim[k] != want {
			t.Fatalf("claim[%s] = %q, want %q", k, payload.Claim[k], want)
		}
	}
	if got := payload.Claim["new_information"]; got != "new proof answers the prior dismissal" {
		t.Fatalf("claim update erased new_information: %q", got)
	}
	events, err := d.FindingEvents(id, 10)
	if err != nil {
		t.Fatal(err)
	}
	sawClaim := false
	for _, ev := range events {
		if ev.Kind == "claim" && ev.Field == "claim" {
			sawClaim = true
		}
	}
	if !sawClaim {
		t.Fatalf("claim update not audited: %+v", events)
	}
	// A stale evidence_version must not overwrite the newer claim.
	old := int64(0)
	if _, err := d.SetFindingReportAndClaimVersionByNodeID(ctx, nodeID, "stale overwrite", claim, &old); !errors.Is(err, ErrEvidenceConflict) {
		t.Fatalf("stale claim update err=%v, want ErrEvidenceConflict", err)
	}
}
