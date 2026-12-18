package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// EVAL-05: a settled same-trigger review must settle only the durable
// evidence it reviewed. New counterevidence recorded at the same finding
// evidence_version (and a new contradicting edge at the same version) must
// become a sweeper candidate again, and the new review must supersede the
// prior review row for that key instead of returning the stale verdict.
func TestCriticSecondCounterevidenceAtSameVersionAfterReviewIsSelected(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_same_evidence_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic same evidence task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mkDeliverable := func(name string) int64 {
		fid, err := d.AddFinding(task.ID, 0, "idor", name, "high", "summary", "evidence", "worker", nil)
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
	findCounter := func(cands []CriticSweepCandidate, fid int64) *CriticSweepCandidate {
		for i := range cands {
			if cands[i].FindingID == fid && cands[i].Trigger == CriticTriggerCounterevidence {
				return &cands[i]
			}
		}
		return nil
	}
	since := time.Now().UTC().Add(-time.Hour)
	fid := mkDeliverable("second counterevidence at same version")

	firstID, err := d.RecordFindingCounterevidence(ctx, fid, "first replay rejected the payload", "operator")
	if err != nil || firstID <= 0 {
		t.Fatalf("first counterevidence = id %d err=%v", firstID, err)
	}
	cands, err := d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	first := findCounter(cands, fid)
	if first == nil {
		t.Fatalf("first counterevidence candidate missing: %+v", cands)
	}
	if !strings.Contains(first.Reason, "first replay rejected") {
		t.Fatalf("first candidate reason = %q", first.Reason)
	}
	// Review the first event. This settles the trigger for that evidence.
	firstReview, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerCounterevidence, EvidenceVersion: first.EvidenceVersion,
		Verdict: CriticVerdictUpheld, PreviousStatus: FindingConfirmed, NewStatus: FindingConfirmed,
		Evidence: first.Evidence, Reason: "first counterevidence reviewed", Actor: "critic", Mode: "on",
	})
	if err != nil || !created {
		t.Fatalf("first counterevidence review created=%v err=%v", created, err)
	}
	cands, err = d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	if got := findCounter(cands, fid); got != nil {
		t.Fatalf("reviewed first counterevidence still selected: %+v", got)
	}

	// New durable counterevidence arrives at the same finding evidence_version.
	secondID, err := d.RecordFindingCounterevidence(ctx, fid, "second replay rejected the payload too", "operator")
	if err != nil || secondID <= firstID {
		t.Fatalf("second counterevidence = id %d err=%v (first id %d)", secondID, err, firstID)
	}
	ev, status, _, err := d.FindingEvidenceVersion(ctx, fid)
	if err != nil {
		t.Fatal(err)
	}
	if ev != first.EvidenceVersion || status != FindingConfirmed {
		t.Fatalf("counterevidence changed finding evidence version/status: version=%d status=%q", ev, status)
	}
	cands, err = d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	second := findCounter(cands, fid)
	if second == nil {
		t.Fatalf("second counterevidence at same evidence version hidden after same-trigger review: %+v", cands)
	}
	if !strings.Contains(second.Reason, "second replay rejected") {
		t.Fatalf("second candidate reason does not identify latest counterevidence: %q", second.Reason)
	}
	if got, ok := second.Evidence["counterevidence_event_id"]; !ok || fmt.Sprint(got) != fmt.Sprint(secondID) {
		t.Fatalf("second candidate evidence does not carry latest event id %d: %+v", secondID, second.Evidence)
	}
	// Re-reviewing the newer evidence must persist the new verdict rather than
	// replaying the prior settled review for the same key.
	secondReview, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerCounterevidence, EvidenceVersion: second.EvidenceVersion,
		Verdict: CriticVerdictOverturn, PreviousStatus: FindingConfirmed, NewStatus: FindingFalsePositive,
		Evidence: second.Evidence, Reason: "second counterevidence falsifies the finding", Actor: "critic", Mode: "on",
	})
	if err != nil || !created {
		t.Fatalf("second counterevidence review created=%v err=%v (first review id=%d)", created, err, firstReview.ID)
	}
	if secondReview.Verdict != CriticVerdictOverturn {
		t.Fatalf("second counterevidence review verdict = %q, want overturn; review=%+v", secondReview.Verdict, secondReview)
	}
	cands, err = d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	if got := findCounter(cands, fid); got != nil {
		t.Fatalf("newly reviewed second counterevidence still selected: %+v", got)
	}
}

func TestCriticNewContradictionEdgeAfterReviewIsSelected(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_same_edge_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic same edge task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	exp := d.Exploration(task.ExplorationID)
	nodeID, err := exp.AddNode(KindFinding, map[string]any{"summary": "contradicted finding"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, nodeID, "idor", "contradicted finding", "high", "summary", "evidence", "worker", nil)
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
	findContradiction := func(cands []CriticSweepCandidate) *CriticSweepCandidate {
		for i := range cands {
			if cands[i].FindingID == fid && cands[i].Trigger == CriticTriggerContradiction {
				return &cands[i]
			}
		}
		return nil
	}
	since := time.Now().UTC().Add(-time.Hour)
	fact1, err := exp.AddNode(KindFact, map[string]any{"summary": "first contradicting fact"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Link(fact1, EdgeRelContradicts, nodeID); err != nil {
		t.Fatal(err)
	}
	cands, err := d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	first := findContradiction(cands)
	if first == nil {
		t.Fatalf("first contradiction candidate missing: %+v", cands)
	}
	firstReview, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerContradiction, EvidenceVersion: first.EvidenceVersion,
		Verdict: CriticVerdictUpheld, PreviousStatus: FindingConfirmed, NewStatus: FindingConfirmed,
		Evidence: first.Evidence, Reason: "first contradiction reviewed", Actor: "critic", Mode: "on",
	})
	if err != nil || !created {
		t.Fatalf("first contradiction review created=%v err=%v", created, err)
	}
	cands, err = d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	if got := findContradiction(cands); got != nil {
		t.Fatalf("reviewed contradiction still selected: %+v", got)
	}

	// A second contradicting edge arrives after the review. Timestamp order
	// distinguishes it from the edge the review already settled.
	time.Sleep(5 * time.Millisecond)
	fact2, err := exp.AddNode(KindFact, map[string]any{"summary": "second contradicting fact"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Link(fact2, EdgeRelContradicts, nodeID); err != nil {
		t.Fatal(err)
	}
	cands, err = d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	second := findContradiction(cands)
	if second == nil {
		t.Fatalf("new contradiction edge hidden after same-trigger review: %+v", cands)
	}
	secondReview, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerContradiction, EvidenceVersion: second.EvidenceVersion,
		Verdict: CriticVerdictDowngrade, PreviousStatus: FindingConfirmed, NewStatus: FindingNeedsReview,
		Evidence: second.Evidence, Reason: "second contradiction weakens the claim", Actor: "critic", Mode: "on",
	})
	if err != nil || !created {
		t.Fatalf("second contradiction review created=%v err=%v (first review id=%d)", created, err, firstReview.ID)
	}
	if secondReview.Verdict != CriticVerdictDowngrade {
		t.Fatalf("second contradiction review verdict = %q, want downgrade; review=%+v", secondReview.Verdict, secondReview)
	}
	cands, err = d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	if got := findContradiction(cands); got != nil {
		t.Fatalf("newly reviewed contradiction still selected: %+v", got)
	}
}
