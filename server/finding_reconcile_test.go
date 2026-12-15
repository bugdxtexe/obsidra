package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// Reconciliation restores only refs carried by explicitly persisted provenance
// (the recorded hint node + capability facts whose proving_ids cite the finding
// node), discloses missing refs, and leaves bindings/evidence_version untouched.
func TestFindingEvidenceReconciliationRestoresAndDiscloses(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	ctx := context.Background()

	var taskID, expID int64
	if err := s.m.pg.QueryRow(`SELECT f.task_id, t.exploration_id FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$1`, f.FindingID).Scan(&taskID, &expID); err != nil {
		t.Fatal(err)
	}
	_ = taskID
	seedServerEvidenceFlow(t, s, "recon-proof", []byte("proof-body"))
	seedServerEvidenceFlow(t, s, "recon-cap", []byte("cap-body"))
	// A missing id is disclosed as stripped, never restored.
	hintPayload := `{"text":"handoff hint","traffic_refs":[{"traffic_id":"recon-proof","role":"proof","note":"verified proof"},{"traffic_id":"recon-missing","role":"supporting","note":"pruned"}]}`
	var hintID int64
	if err := s.m.pg.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin)
		VALUES($1,'hint',$2,'consumed','test') RETURNING id`, expID, hintPayload).Scan(&hintID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence_hint_node_id=$2 WHERE id=$1`, f.FindingID, hintID); err != nil {
		t.Fatal(err)
	}
	capPayload := `{"subtype":"capability","summary":"possession proof","proving_ids":[` + jsonInt(f.NodeID) + `],"traffic_refs":["recon-cap"]}`
	if _, err := s.m.pg.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin)
		VALUES($1,'fact',$2,'confirmed','test')`, expID, capPayload); err != nil {
		t.Fatal(err)
	}

	before, err := s.m.pg.GetFindingTraffic(ctx, f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	recon, err := s.reconcileFindingEvidence(ctx, f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(recon.Restored) != 2 {
		t.Fatalf("restored = %+v, want recon-proof + recon-cap", recon.Restored)
	}
	byID := map[string]string{}
	for _, r := range recon.Restored {
		byID[r.TrafficID] = r.Role
	}
	if byID["recon-proof"] != "proof" || byID["recon-cap"] != "supporting" {
		t.Fatalf("restored roles = %v", byID)
	}
	if len(recon.Stripped) != 1 || recon.Stripped[0].TrafficID != "recon-missing" || recon.Stripped[0].Reason != "missing_exchange" {
		t.Fatalf("stripped = %+v, want recon-missing missing_exchange", recon.Stripped)
	}
	joined := strings.Join(recon.Notes, " ")
	if !strings.Contains(joined, "Not added to finding bindings") && !strings.Contains(joined, "restored") {
		t.Fatalf("notes lack disclosure: %v", recon.Notes)
	}
	// Projection only: no bindings and no evidence_version change.
	after, err := s.m.pg.GetFindingTraffic(ctx, f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Bindings) != len(after.Bindings) || before.Version != after.Version || len(after.Bindings) != 0 {
		t.Fatalf("reconciliation mutated bindings/version: before=%+v after=%+v", before, after)
	}

	// get_finding_traffic HTTP surface includes the projection.
	w := request("GET", "/api/exploration/findings/"+jsonInt(f.FindingID)+"/traffic", "")
	if w.Code != 200 {
		t.Fatalf("GET finding traffic = %d %s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	rec, _ := body["reconciliation"].(map[string]any)
	if rec == nil || len(rec["restored"].([]any)) != 2 {
		t.Fatalf("traffic API missing reconciliation projection: %s", w.Body.String())
	}
}

func TestRecordFindingPersistsEvidenceHintNodeID(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	// Reuse the fixture's task/exploration; create a hint and a finding citing it.
	var taskID, expID int64
	if err := s.m.pg.QueryRow(`SELECT f.task_id, t.exploration_id FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$1`, f.FindingID).Scan(&taskID, &expID); err != nil {
		t.Fatal(err)
	}
	var hintID int64
	if err := s.m.pg.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin)
		VALUES($1,'hint','{"text":"h"}','active','test') RETURNING id`, expID).Scan(&hintID); err != nil {
		t.Fatal(err)
	}
	rec, err := s.m.pg.Exploration(expID).RecordFinding(ctx, db.RecordFindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "TEST", Name: "hint provenance",
		Severity: "low", Summary: "linked via evidence_hint_id", Evidence: "text", Worker: "test",
		EvidenceHintNodeID: hintID,
	})
	if err != nil {
		t.Fatal(err)
	}
	var stored int64
	if err := s.m.pg.QueryRow(`SELECT COALESCE(evidence_hint_node_id,0) FROM findings WHERE id=$1`, rec.FindingID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != hintID {
		t.Fatalf("evidence_hint_node_id = %d, want %d", stored, hintID)
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
