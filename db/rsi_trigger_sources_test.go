package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

// T099: durable counterevidence events and contradiction edges linked to a
// deliverable finding become sweeper candidates once per evidence version.
func TestCriticCounterevidenceAndContradictionTriggers(t *testing.T) {
	d := openScratchDB(t, "_rsi_trigger_sources_it")
	ctx := context.Background()
	task, err := d.CreateTask("trigger sources task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	exp := d.Exploration(task.ExplorationID)
	mkDeliverable := func(nodeID *int64, name string) int64 {
		node := int64(0)
		if nodeID != nil {
			node = *nodeID
		}
		fid, err := d.AddFinding(task.ID, node, "idor", name, "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		return fid
	}
	// Counterevidence trigger.
	fid := mkDeliverable(nil, "counterevidence finding")
	eventID, err := d.RecordFindingCounterevidence(ctx, fid, "replay shows the endpoint rejected the payload", "operator")
	if err != nil || eventID <= 0 {
		t.Fatalf("record counterevidence: event=%d err=%v", eventID, err)
	}
	if n := countSQL(t, d, `SELECT count(*) FROM rsi_audit_log WHERE action='finding.counterevidence' AND object_kind='finding' AND object_id=$1`, itoa64(fid)); n != 1 {
		t.Fatalf("counterevidence audit count = %d, want 1", n)
	}
	since := time.Now().UTC().Add(-time.Hour)
	cands, err := d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundCounter := false
	for _, c := range cands {
		if c.FindingID == fid && c.Trigger == CriticTriggerCounterevidence {
			foundCounter = true
			if !strings.Contains(c.Reason, "replay shows") {
				t.Fatalf("counterevidence reason = %q", c.Reason)
			}
		}
	}
	if !foundCounter {
		t.Fatalf("counterevidence candidate missing: %+v", cands)
	}
	// Once a review at the current evidence version exists, it is not selected again.
	if _, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerCounterevidence, EvidenceVersion: 0, Verdict: CriticVerdictUpheld,
		PreviousStatus: FindingConfirmed, NewStatus: FindingConfirmed, Evidence: map[string]any{"reason": "counterevidence reviewed"},
		Reason: "records still support the finding", Actor: "critic", Mode: "on",
	}); err != nil || !created {
		t.Fatalf("record counterevidence review created=%v err=%v", created, err)
	}
	cands2, err := d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cands2 {
		if c.FindingID == fid && c.Trigger == CriticTriggerCounterevidence {
			t.Fatalf("reviewed counterevidence finding still selected: %+v", c)
		}
	}
	// Contradiction trigger: a contradicts edge linked to the finding node.
	nodeID, err := exp.AddNode(KindFinding, map[string]any{"summary": "contradicted finding"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid2 := mkDeliverable(&nodeID, "contradiction finding")
	factID, err := exp.AddNode(KindFact, map[string]any{"summary": "contradicting fact"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Link(factID, EdgeRelContradicts, nodeID); err != nil {
		t.Fatal(err)
	}
	cands3, err := d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundContra := false
	for _, c := range cands3 {
		if c.FindingID == fid2 && c.Trigger == CriticTriggerContradiction {
			foundContra = true
		}
	}
	if !foundContra {
		t.Fatalf("contradiction candidate missing: %+v", cands3)
	}
}
