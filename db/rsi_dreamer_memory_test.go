package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func rsiDreamerClaim(t *testing.T, d *DB) (*Task, DreamerClaim) {
	t.Helper()
	ctx := context.Background()
	task, err := d.CreateTask(t.Name()+" task", "review target records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET created_at=now()-($2::bigint * interval '1 second') WHERE id=$1`, task.ID, int64(DreamerStartDelay/time.Second)+60); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "target responded 200"}); err != nil {
		t.Fatal(err)
	}
	claim, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatalf("claim: %v %+v", err, claim)
	}
	return task, *claim
}

func dreamerTestPayload(taskID int64, proposals ...map[string]any) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{"task_id": taskID, "origin": "dreamer", "status": "candidate", "proposals": proposals})
	return raw
}

func TestDreamerShadowStoresPendingProposalsAndBlindspots(t *testing.T) {
	d := openScratchDB(t, "_rsi_dreamer_shadow_it")
	ctx := context.Background()
	task, claim := rsiDreamerClaim(t, d)

	payload := dreamerTestPayload(task.ID,
		map[string]any{"kind": "candidate_fact", "text": "admin route returns stack trace", "evidence": []map[string]any{{"kind": "activity", "id": 1, "quote": "target responded 200"}}},
		map[string]any{"kind": "advice", "text": "missing second-account replay for reported idor", "evidence": []map[string]any{{"kind": "activity", "id": 1, "quote": "target responded 200"}}},
	)
	// Shadow mode: no graph writebacks, payload published. Note: the agent
	// validation normally checks citations; DB publication validates proposal
	// shape only, so this exercises storage semantics directly.
	if ok, err := d.PublishDreamerPass(ctx, claim, 0, strings.Repeat("c", 64), payload, nil); err != nil || !ok {
		t.Fatalf("shadow publish ok=%v err=%v", ok, err)
	}
	props, hasMore, err := d.ListMemoryProposals(ctx, MemoryProposalFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(props) != 2 || hasMore {
		t.Fatalf("shadow proposals = %+v hasMore=%v err=%v", props, hasMore, err)
	}
	for _, p := range props {
		if p.Status != MemoryProposalStatusPending || p.AutoApplied || p.AppliedFactNodeID != nil {
			t.Fatalf("shadow proposal must be pending/not applied: %+v", p)
		}
	}
	// No Dreamer facts were written in shadow mode (only the task origin fact).
	facts, _, err := d.ListFacts(ctx, FactListFilter{ExplorationID: task.ExplorationID})
	if err != nil || len(facts) != 0 {
		t.Fatalf("shadow mode wrote facts: %+v err=%v", facts, err)
	}
	// Advice produced a deduped blindspot queue entry.
	bs, _, err := d.ListBlindspots(ctx, BlindspotFilter{TaskID: task.ID, Source: BlindspotSourceDreamer}, 10, 0)
	if err != nil || len(bs) != 1 || bs[0].Status != BlindspotStatusOpen || bs[0].Occurrences != 1 || bs[0].FirstSeenAt.IsZero() || bs[0].LastSeenAt.IsZero() {
		t.Fatalf("shadow blindspots = %+v err=%v", bs, err)
	}
	// Repeat publication of the same window is idempotent (no duplicate rows).
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim2, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim2 == nil {
		t.Fatalf("second claim: %v", err)
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim2, 0, strings.Repeat("c", 64), payload, nil); err != nil || !ok {
		t.Fatalf("repeat publish ok=%v err=%v", ok, err)
	}
	if again, _, _ := d.ListMemoryProposals(ctx, MemoryProposalFilter{TaskID: task.ID}, 10, 0); len(again) != 2 {
		t.Fatalf("repeat publish duplicated proposals: %d", len(again))
	}
}

func TestDreamerOnAutoAppliesEligibleProposalsAndNeverOverridesEvidence(t *testing.T) {
	d := openScratchDB(t, "_rsi_dreamer_on_it")
	ctx := context.Background()
	task, claim := rsiDreamerClaim(t, d)
	expID := task.ExplorationID

	// Verified/observed evidence that must never be superseded by Dreamer.
	verified, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "api returns 500 on export", Confidence: "verified", Source: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	// Relation endpoints: two inferred facts A (older) and B (newer) where B supersedes A.
	aRes, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "old inferred route behavior", ClaimKey: "old route", Confidence: "inferred"})
	if err != nil {
		t.Fatal(err)
	}
	bRes, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "new inferred route behavior", ClaimKey: "old route", Confidence: "inferred"})
	if err != nil {
		t.Fatal(err)
	}

	payload := dreamerTestPayload(task.ID,
		map[string]any{"kind": "candidate_fact", "text": "api returns 500 on export", "evidence": []map[string]any{{"kind": "activity", "id": 1, "quote": "target responded 200"}}},
		map[string]any{"kind": "relation", "text": "newer fact supersedes older route fact", "relation": "supersedes", "from_fact_id": bRes.ID, "to_fact_id": aRes.ID, "evidence": []map[string]any{{"kind": "fact", "id": aRes.ID, "quote": "q1"}, {"kind": "fact", "id": bRes.ID, "quote": "q2"}}},
		map[string]any{"kind": "advice", "text": "missing second-account replay for export", "evidence": []map[string]any{{"kind": "activity", "id": 1, "quote": "target responded 200"}}},
	)
	writebacks := []DreamerWriteback{
		{Kind: KindFact, Payload: map[string]any{"summary": "api returns 500 on export", "confidence": "inferred", "source": "inference", "provenance": "unverified"}},
		{Kind: KindFact, Payload: map[string]any{"summary": "newer fact supersedes older route fact", "confidence": "inferred", "source": "inference", "provenance": "unverified", "relation": "supersedes", "from_fact_id": bRes.ID, "to_fact_id": aRes.ID}},
		{Kind: KindFact, Payload: map[string]any{"summary": "missing second-account replay for export", "confidence": "inferred", "source": "inference", "provenance": "unverified"}},
	}
	if ok, err := d.PublishDreamerPass(ctx, claim, 0, strings.Repeat("d", 64), payload, writebacks); err != nil || !ok {
		t.Fatalf("on publish ok=%v err=%v", ok, err)
	}
	// Proposals: fact + relation + blindspot auto-applied and linked to writeback nodes.
	props, _, err := d.ListMemoryProposals(ctx, MemoryProposalFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(props) != 3 {
		t.Fatalf("on proposals = %+v err=%v", props, err)
	}
	for _, p := range props {
		if p.Status != MemoryProposalStatusApplied || !p.AutoApplied || p.ReviewedBy != "dreamer-auto" || p.ReviewedAt == nil {
			t.Fatalf("on proposal not auto-applied: %+v", p)
		}
		if p.Kind == MemoryProposalKindFact && (p.AppliedFactNodeID == nil || *p.AppliedFactNodeID == 0) {
			t.Fatalf("fact proposal not linked to writeback node: %+v", p)
		}
		if p.Kind == MemoryProposalKindRelation && (p.SupersedesFactID == nil || *p.SupersedesFactID != aRes.ID) {
			t.Fatalf("relation proposal supersedes id = %+v", p.SupersedesFactID)
		}
	}
	// Supersession edge/annotation landed on the target inferred fact...
	arow, _ := getFactRowTx(ctx, d, expID, aRes.ID)
	if factSupersededBy(arow.Payload) != bRes.ID {
		t.Fatalf("relation supersedes not applied to aRes: %+v", arow.Payload)
	}
	// ...but verified evidence is untouched (no superseded_by, remains current).
	vrow, _ := getFactRowTx(ctx, d, expID, verified.ID)
	if factSupersededBy(vrow.Payload) != 0 {
		t.Fatalf("Dreamer superseded verified evidence: %+v", vrow.Payload)
	}
	cur, _, err := d.ListFacts(ctx, FactListFilter{ExplorationID: expID})
	if err != nil {
		t.Fatal(err)
	}
	seenVerified, seenA := false, false
	for _, n := range cur {
		if n.ID == verified.ID {
			seenVerified = true
		}
		if n.ID == aRes.ID {
			seenA = true
		}
	}
	if !seenVerified || seenA {
		t.Fatalf("current facts after on-mode: verified=%v oldA=%v nodes=%+v", seenVerified, seenA, cur)
	}
	// Blindspot queued from advice.
	bs, _, err := d.ListBlindspots(ctx, BlindspotFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(bs) != 1 || bs[0].Occurrences != 1 {
		t.Fatalf("on blindspots = %+v err=%v", bs, err)
	}
	// No duplicate Dreamer facts beyond the 3 writebacks (origin excluded).
	var dreamerNodes int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND origin='dreamer'`, expID).Scan(&dreamerNodes); err != nil || dreamerNodes != 3 {
		t.Fatalf("dreamer nodes = %d err=%v", dreamerNodes, err)
	}
	// Audit rows exist for auto-apply.
	auditRows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "memory_proposal"})
	if err != nil || len(auditRows) < 3 {
		t.Fatalf("auto-apply audit rows = %d err=%v", len(auditRows), err)
	}
}

func TestDreamerRejectedClaimNeverAutoReapplies(t *testing.T) {
	d := openScratchDB(t, "_rsi_dreamer_reject_it")
	ctx := context.Background()
	task, claim := rsiDreamerClaim(t, d)

	payload := dreamerTestPayload(task.ID, map[string]any{"kind": "candidate_fact", "text": "rejected claim about admin route"})
	writebacks := []DreamerWriteback{{Kind: KindFact, Payload: map[string]any{"summary": "rejected claim about admin route", "confidence": "inferred"}}}
	if ok, err := d.PublishDreamerPass(ctx, claim, 0, strings.Repeat("e", 64), payload, writebacks); err != nil || !ok {
		t.Fatalf("first publish ok=%v err=%v", ok, err)
	}
	props, _, _ := d.ListMemoryProposals(ctx, MemoryProposalFilter{TaskID: task.ID}, 10, 0)
	if len(props) != 1 || props[0].Status != MemoryProposalStatusApplied {
		t.Fatalf("first proposal = %+v", props)
	}
	// Operator rejects applied proposal: inferred fact is retracted (history kept),
	// proposal becomes rejected.
	rejected, err := d.ReviewMemoryProposal(ctx, props[0].ID, MemoryProposalReject, "operator", "claim was wrong")
	if err != nil || rejected.Status != MemoryProposalStatusRejected {
		t.Fatalf("reject applied = %+v err=%v", rejected, err)
	}
	factID := *props[0].AppliedFactNodeID
	frow, _ := getFactRowTx(ctx, d, task.ExplorationID, factID)
	if frow == nil || !factRetracted(frow.Payload) {
		t.Fatalf("applied fact not retracted: %+v", frow)
	}
	if cur, _, _ := d.ListFacts(ctx, FactListFilter{ExplorationID: task.ExplorationID}); len(cur) != 0 {
		t.Fatalf("retracted fact still current: %+v", cur)
	}
	// A new Dreamer window proposing the same claim must not auto-apply again.
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim2, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim2 == nil {
		t.Fatalf("second claim: %v", err)
	}
	payload2 := dreamerTestPayload(task.ID, map[string]any{"kind": "candidate_fact", "text": "rejected claim about admin route", "evidence": []map[string]any{{"kind": "activity", "id": 1, "quote": "target responded 200"}}})
	// New window (different hash) with same claim.
	if ok, err := d.PublishDreamerPass(ctx, *claim2, 0, strings.Repeat("f", 64), payload2, writebacks); err != nil || !ok {
		t.Fatalf("second publish ok=%v err=%v", ok, err)
	}
	all, _, _ := d.ListMemoryProposals(ctx, MemoryProposalFilter{TaskID: task.ID}, 10, 0)
	if len(all) != 2 {
		t.Fatalf("second window proposals = %+v", all)
	}
	var second *MemoryProposal
	for i := range all {
		if all[i].ID != props[0].ID {
			second = &all[i]
		}
	}
	if second == nil || second.Status != MemoryProposalStatusPending || second.AutoApplied || second.AppliedFactNodeID != nil {
		t.Fatalf("rejected claim auto-reapplied: %+v", second)
	}
	// No second Dreamer fact node for the rejected claim.
	var count int
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND origin='dreamer'`, task.ExplorationID).Scan(&count)
	if count > 1 {
		t.Fatalf("rejected claim wrote a second dreamer node: %d", count)
	}
}

func TestMemoryProposalReviewLifecycle(t *testing.T) {
	d := openScratchDB(t, "_rsi_memory_proposals_it")
	ctx := context.Background()
	task, err := d.CreateTask("proposal lifecycle", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"summary": "manual proposal fact", "claim_key": "manual proposal fact"})
	p, created, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Kind: "fact", Payload: raw, ProposalIndex: 0})
	if err != nil || !created || p.Status != MemoryProposalStatusPending || p.Confidence != FactConfidenceInferred {
		t.Fatalf("create proposal = %+v created=%v err=%v", p, created, err)
	}
	// Idempotent per (batch_id, index) only; without batch a second call creates a new row.
	if _, created2, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Kind: "fact", Payload: raw, ProposalIndex: 0}); err != nil || !created2 {
		t.Fatalf("second batchless proposal created=%v err=%v", created2, err)
	}
	if _, _, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, Kind: "bogus", Payload: raw}); !errors.Is(err, ErrMemoryProposalInvalid) {
		t.Fatalf("bogus kind err = %v", err)
	}
	if _, _, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, Kind: "fact", Payload: json.RawMessage(`[]`)}); !errors.Is(err, ErrMemoryProposalInvalid) {
		t.Fatalf("non-object payload err = %v", err)
	}
	// Approve creates an inferred fact and links the proposal.
	approved, err := d.ReviewMemoryProposal(ctx, p.ID, MemoryProposalApprove, "operator", "reviewed")
	if err != nil || approved.Status != MemoryProposalStatusApplied || approved.AutoApplied || approved.AppliedFactNodeID == nil || approved.ReviewedBy != "operator" {
		t.Fatalf("approve = %+v err=%v", approved, err)
	}
	fact, _ := getFactRowTx(ctx, d, task.ExplorationID, *approved.AppliedFactNodeID)
	if fact == nil || fact.Conf != FactConfidenceInferred {
		t.Fatalf("approved fact = %+v", fact)
	}
	if _, err := d.ReviewMemoryProposal(ctx, p.ID, MemoryProposalApprove, "operator", "again"); !errors.Is(err, ErrInvalidMemoryProposalTransition) {
		t.Fatalf("re-approve err = %v", err)
	}
	if _, err := d.ReviewMemoryProposal(ctx, p.ID, MemoryProposalWithdraw, "operator", "nope"); !errors.Is(err, ErrInvalidMemoryProposalTransition) {
		t.Fatalf("withdraw applied err = %v", err)
	}
	// Rejecting an applied inferred proposal retracts the fact but keeps history.
	retracted, err := d.ReviewMemoryProposal(ctx, p.ID, MemoryProposalReject, "operator", "wrong conclusion")
	if err != nil || retracted.Status != MemoryProposalStatusRejected {
		t.Fatalf("reject applied = %+v err=%v", retracted, err)
	}
	if _, err := d.ReviewMemoryProposal(ctx, p.ID, MemoryProposalApprove, "operator", "retry"); !errors.Is(err, ErrInvalidMemoryProposalTransition) {
		t.Fatalf("approve rejected err = %v", err)
	}
	// Pending withdraw keeps no graph mutation.
	p2, _, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Kind: "caution", Payload: json.RawMessage(`{"text":"caution note"}`)})
	if err != nil {
		t.Fatal(err)
	}
	w, err := d.ReviewMemoryProposal(ctx, p2.ID, MemoryProposalWithdraw, "operator", "no longer needed")
	if err != nil || w.Status != MemoryProposalStatusWithdrawn {
		t.Fatalf("withdraw = %+v err=%v", w, err)
	}
	if _, err := d.ReviewMemoryProposal(ctx, 99999999, MemoryProposalApprove, "operator", ""); !errors.Is(err, ErrMemoryProposalNotFound) {
		t.Fatalf("missing proposal err = %v", err)
	}
}

func TestDreamerAdviceRespectsRetiredLessonAndClosedBlindspot(t *testing.T) {
	d := openScratchDB(t, "_rsi_dreamer_lessonrules_it")
	ctx := context.Background()
	task, claim := rsiDreamerClaim(t, d)
	// Pre-create a retired caution lesson with the dedupe key Dreamer would use.
	categoryID, companyIDs, err := taskLessonScopeQ(ctx, d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	companyID := lessonExtractCompanyID(companyIDs)
	const cue = "a target claim lacks recorded evidence or triage review (dreamer review)"
	adviceText := "reported exploit lacked replay proof"
	action := lessonText(adviceText, lessonActionMax)
	key := lessonDedupeKey("caution", categoryID, companyID, cue, action)
	var lessonID int64
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,status) VALUES($1,'caution',$2,$3,'retired') RETURNING id`, key, cue, action).Scan(&lessonID); err != nil {
		t.Fatal(err)
	}
	// Also seed a dismissed blindspot for a second advice item.
	dismissedText := "second advice already dismissed"
	if _, _, err := d.UpsertBlindspot(ctx, db_BlindspotInput(task.ID, task.ExplorationID, dismissedText)); err != nil {
		t.Fatal(err)
	}
	bs, _, _ := d.ListBlindspots(ctx, BlindspotFilter{TaskID: task.ID}, 10, 0)
	if len(bs) == 0 {
		t.Fatal("blindspot not created")
	}
	if _, err := d.TransitionBlindspot(ctx, bs[0].ID, BlindspotStatusDismissed, "operator", "already handled"); err != nil {
		t.Fatal(err)
	}
	payload := dreamerTestPayload(task.ID,
		map[string]any{"kind": "advice", "text": adviceText},
		map[string]any{"kind": "advice", "text": dismissedText},
	)
	writebacks := []DreamerWriteback{
		{Kind: KindFact, Payload: map[string]any{"summary": adviceText, "confidence": "inferred"}},
		{Kind: KindFact, Payload: map[string]any{"summary": dismissedText, "confidence": "inferred"}},
	}
	if ok, err := d.PublishDreamerPass(ctx, claim, 0, strings.Repeat("9", 64), payload, writebacks); err != nil || !ok {
		t.Fatalf("publish ok=%v err=%v", ok, err)
	}
	// Neither advice item was admitted as a lesson (retired or dismissed).
	var admitted int
	if err := d.QueryRow(`SELECT count(*) FROM rsi_lessons WHERE id <> $3 AND (action=$1 OR action=$2)`, action, lessonText(dismissedText, lessonActionMax), lessonID).Scan(&admitted); err != nil {
		t.Fatal(err)
	}
	var lessonRows int
	_ = d.QueryRow(`SELECT count(*) FROM rsi_lessons WHERE id=$1 AND status='retired'`, lessonID).Scan(&lessonRows)
	if admitted != 0 || lessonRows != 1 {
		t.Fatalf("advice re-admitted: admitted=%d retiredLessonRows=%d", admitted, lessonRows)
	}
}

func db_BlindspotInput(taskID, expID int64, summary string) BlindspotInput {
	return BlindspotInput{TaskID: taskID, ExplorationID: expID, Source: BlindspotSourceDreamer, Category: BlindspotCategoryGap, Summary: summary, Actor: "dreamer"}
}
