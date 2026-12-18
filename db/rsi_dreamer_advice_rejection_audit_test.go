package db

import (
	"context"
	"strings"
	"testing"
)

// F-L03 regression: rejecting an applied Dreamer advice proposal must persist.
// It has to withdraw the Dreamer-source lesson evidence (retiring a lesson with no
// live evidence left), close the corresponding blindspot, and block later Dreamer
// batches from re-queueing/re-admitting the rejected advice.
func TestDreamerAdviceProposalRejectionWithdrawsLessonAndClosesBlindspot(t *testing.T) {
	d := openScratchDB(t, "_audit_dreamer_advice_it")
	ctx := context.Background()
	task, claim := rsiDreamerClaim(t, d)
	adviceText := "reported exploit lacked replay proof"
	action := lessonText(adviceText, lessonActionMax)
	payload := dreamerTestPayload(task.ID, map[string]any{"kind": "advice", "text": adviceText})
	writebacks := []DreamerWriteback{{Kind: KindFact, Payload: map[string]any{"summary": adviceText, "confidence": "inferred"}}}
	if ok, err := d.PublishDreamerPass(ctx, claim, 0, strings.Repeat("a", 64), payload, writebacks); err != nil || !ok {
		t.Fatalf("first publish ok=%v err=%v", ok, err)
	}
	props, _, err := d.ListMemoryProposals(ctx, MemoryProposalFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(props) != 1 || props[0].Kind != MemoryProposalKindBlindspot || props[0].Status != MemoryProposalStatusApplied {
		t.Fatalf("first proposals=%+v err=%v, want one applied blindspot/advice proposal", props, err)
	}
	var lessonID int64
	if err := d.QueryRow(`SELECT id FROM rsi_lessons WHERE kind='caution' AND action=$1 ORDER BY id DESC LIMIT 1`, action).Scan(&lessonID); err != nil {
		t.Fatalf("find advice lesson: %v", err)
	}
	if _, err := d.ReviewMemoryProposal(ctx, props[0].ID, MemoryProposalReject, "operator", "advice was wrong"); err != nil {
		t.Fatalf("reject proposal: %v", err)
	}

	var lessonStatus string
	if err := d.QueryRow(`SELECT status FROM rsi_lessons WHERE id=$1`, lessonID).Scan(&lessonStatus); err != nil {
		t.Fatal(err)
	}
	if lessonStatus != "retired" {
		t.Fatalf("after rejecting applied advice: lesson status=%q, want retired (no live evidence left)", lessonStatus)
	}
	var liveEvidence int
	if err := d.QueryRow(`SELECT count(*) FROM rsi_lesson_evidence WHERE lesson_id=$1 AND source_kind='dreamer' AND withdrawn_at IS NULL`, lessonID).Scan(&liveEvidence); err != nil {
		t.Fatal(err)
	}
	if liveEvidence != 0 {
		t.Fatalf("after rejecting applied advice: live dreamer evidence=%d, want 0", liveEvidence)
	}
	bs, _, err := d.ListBlindspots(ctx, BlindspotFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(bs) != 1 {
		t.Fatalf("blindspots after reject = %+v err=%v", bs, err)
	}
	if bs[0].Status != BlindspotStatusDismissed {
		t.Fatalf("blindspot status after reject = %q, want dismissed", bs[0].Status)
	}

	// A later Dreamer window with the same advice must not re-queue the proposal,
	// bump the blindspot occurrence count, or re-add lesson evidence.
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim2, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim2 == nil {
		t.Fatalf("second claim: %v %+v", err, claim2)
	}
	payload2 := dreamerTestPayload(task.ID, map[string]any{"kind": "advice", "text": adviceText})
	if ok, err := d.PublishDreamerPass(ctx, *claim2, 0, strings.Repeat("b", 64), payload2, writebacks); err != nil || !ok {
		t.Fatalf("second publish ok=%v err=%v", ok, err)
	}
	all, _, err := d.ListMemoryProposals(ctx, MemoryProposalFilter{TaskID: task.ID}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].ID != props[0].ID || all[0].Status != MemoryProposalStatusRejected {
		t.Fatalf("after second same-advice batch: proposals=%+v, want only the rejected proposal", all)
	}
	bs2, _, err := d.ListBlindspots(ctx, BlindspotFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(bs2) != 1 {
		t.Fatalf("blindspots after second batch = %+v err=%v", bs2, err)
	}
	if bs2[0].Status != BlindspotStatusDismissed || bs2[0].Occurrences != 1 {
		t.Fatalf("rejected advice was re-queued: status=%q occurrences=%d, want dismissed/1", bs2[0].Status, bs2[0].Occurrences)
	}
	if err := d.QueryRow(`SELECT count(*) FROM rsi_lesson_evidence WHERE lesson_id=$1 AND source_kind='dreamer' AND withdrawn_at IS NULL`, lessonID).Scan(&liveEvidence); err != nil {
		t.Fatal(err)
	}
	if liveEvidence != 0 {
		t.Fatalf("second same-advice batch re-admitted %d live dreamer evidence row(s)", liveEvidence)
	}
}

// Rejecting a still-pending (shadow-mode) advice proposal must close its open
// blindspot and suppress later same-advice batches just like applied advice.
func TestDreamerPendingAdviceRejectionClosesBlindspotAndBlocksRequeue(t *testing.T) {
	d := openScratchDB(t, "_audit_dreamer_pending_advice_it")
	ctx := context.Background()
	task, claim := rsiDreamerClaim(t, d)
	adviceText := "pending advice about missing evidence"
	payload := dreamerTestPayload(task.ID, map[string]any{"kind": "advice", "text": adviceText})
	if ok, err := d.PublishDreamerPass(ctx, claim, 0, strings.Repeat("c", 64), payload, nil); err != nil || !ok {
		t.Fatalf("shadow publish ok=%v err=%v", ok, err)
	}
	props, _, err := d.ListMemoryProposals(ctx, MemoryProposalFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(props) != 1 || props[0].Kind != MemoryProposalKindBlindspot || props[0].Status != MemoryProposalStatusPending {
		t.Fatalf("shadow proposals=%+v err=%v, want one pending blindspot", props, err)
	}
	if _, err := d.ReviewMemoryProposal(ctx, props[0].ID, MemoryProposalReject, "operator", "bad pending advice"); err != nil {
		t.Fatalf("reject pending advice: %v", err)
	}
	bs, _, err := d.ListBlindspots(ctx, BlindspotFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(bs) != 1 || bs[0].Status != BlindspotStatusDismissed {
		t.Fatalf("blindspot after pending rejection = %+v err=%v, want dismissed", bs, err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim2, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim2 == nil {
		t.Fatalf("second claim: %v %+v", err, claim2)
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim2, 0, strings.Repeat("d", 64), payload, nil); err != nil || !ok {
		t.Fatalf("second shadow publish ok=%v err=%v", ok, err)
	}
	all, _, err := d.ListMemoryProposals(ctx, MemoryProposalFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(all) != 1 || all[0].ID != props[0].ID || all[0].Status != MemoryProposalStatusRejected {
		t.Fatalf("after second batch proposals=%+v err=%v, want only the rejected proposal", all, err)
	}
	bs2, _, err := d.ListBlindspots(ctx, BlindspotFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(bs2) != 1 || bs2[0].Status != BlindspotStatusDismissed || bs2[0].Occurrences != 1 {
		t.Fatalf("rejected pending advice was re-queued: %+v err=%v", bs2, err)
	}
}
