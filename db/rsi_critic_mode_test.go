package db

import (
	"context"
	"testing"
	"time"
)

func criticHasCandidate(cands []CriticSweepCandidate, fid int64, trigger string) bool {
	for _, c := range cands {
		if c.FindingID == fid && c.Trigger == trigger {
			return true
		}
	}
	return false
}

// M11: critic review idempotency is scoped by mode. A shadow review at an
// evidence version must not suppress a later on-mode review, and blocked
// reviews (which are excluded from the unique index) remain retryable in both
// modes without caching over a real verdict.
func TestCriticRecordIdempotencyIsModeScoped(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_mode_scope_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic mode scope task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "cross tenant read", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	shadow, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerPeriodic, EvidenceVersion: 0, Verdict: CriticVerdictDowngrade,
		Reason: "shadow says weaker", Actor: "critic", Mode: "shadow",
	})
	if err != nil || !created || shadow.Mode != "shadow" {
		t.Fatalf("shadow review = %+v created=%v err=%v", shadow, created, err)
	}
	shadowReplay, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerPeriodic, EvidenceVersion: 0, Verdict: CriticVerdictUpheld,
		Reason: "shadow replay", Actor: "critic", Mode: "shadow",
	})
	if err != nil || created || shadowReplay.ID != shadow.ID || shadowReplay.Verdict != CriticVerdictDowngrade {
		t.Fatalf("shadow replay = %+v created=%v err=%v", shadowReplay, created, err)
	}

	on, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerPeriodic, EvidenceVersion: 0, Verdict: CriticVerdictOverturn,
		Reason: "on-mode review after shadow", Actor: "critic", Mode: "on",
	})
	if err != nil || !created || on.ID == shadow.ID || on.Mode != "on" || on.Verdict != CriticVerdictOverturn {
		t.Fatalf("on review after shadow = %+v created=%v err=%v", on, created, err)
	}
	onReplay, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerPeriodic, EvidenceVersion: 0, Verdict: CriticVerdictDowngrade,
		Reason: "on replay", Actor: "critic", Mode: "on",
	})
	if err != nil || created || onReplay.ID != on.ID || onReplay.Verdict != CriticVerdictOverturn {
		t.Fatalf("on replay = %+v created=%v err=%v", onReplay, created, err)
	}

	// Blocked rows are outside the partial unique index, so they persist and can
	// be retried repeatedly; a later non-blocked verdict in the same mode still
	// creates its own row and then becomes the idempotent winner.
	var blockedIDs []int64
	for i := 0; i < 2; i++ {
		b, ok, err := d.RecordCriticReview(ctx, CriticReviewInput{
			FindingID: fid, Trigger: CriticTriggerCounterevidence, EvidenceVersion: 0, Verdict: CriticVerdictBlocked,
			Reason: "provider_error: retry", Actor: "critic", Mode: "on",
		})
		if err != nil || !ok || b.Verdict != CriticVerdictBlocked {
			t.Fatalf("blocked on review #%d = %+v created=%v err=%v", i, b, ok, err)
		}
		blockedIDs = append(blockedIDs, b.ID)
	}
	if blockedIDs[0] == blockedIDs[1] {
		t.Fatalf("blocked retry reused row: %v", blockedIDs)
	}
	afterBlocked, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerCounterevidence, EvidenceVersion: 0, Verdict: CriticVerdictUpheld,
		Reason: "provider recovered", Actor: "critic", Mode: "on",
	})
	if err != nil || !created || afterBlocked.Verdict != CriticVerdictUpheld {
		t.Fatalf("on review after blocked = %+v created=%v err=%v", afterBlocked, created, err)
	}
	afterBlockedReplay, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerCounterevidence, EvidenceVersion: 0, Verdict: CriticVerdictOverturn,
		Reason: "on replay after recovery", Actor: "critic", Mode: "on",
	})
	if err != nil || created || afterBlockedReplay.ID != afterBlocked.ID || afterBlockedReplay.Verdict != CriticVerdictUpheld {
		t.Fatalf("on replay after blocked = %+v created=%v err=%v", afterBlockedReplay, created, err)
	}

	// Shadow blocked retries behave the same way and do not cache over a shadow
	// non-blocked verdict (nor over the on-mode row at the same key).
	shadowBlocked, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerContradiction, EvidenceVersion: 0, Verdict: CriticVerdictBlocked,
		Reason: "provider_error: retry", Actor: "critic", Mode: "shadow",
	})
	if err != nil || !created {
		t.Fatalf("shadow blocked = %+v created=%v err=%v", shadowBlocked, created, err)
	}
	shadowAfterBlocked, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerContradiction, EvidenceVersion: 0, Verdict: CriticVerdictUpheld,
		Reason: "shadow provider recovered", Actor: "critic", Mode: "shadow",
	})
	if err != nil || !created || shadowAfterBlocked.ID == shadowBlocked.ID || shadowAfterBlocked.Verdict != CriticVerdictUpheld {
		t.Fatalf("shadow review after blocked = %+v created=%v err=%v", shadowAfterBlocked, created, err)
	}
	shadowReplayAfterBlocked, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerContradiction, EvidenceVersion: 0, Verdict: CriticVerdictDowngrade,
		Reason: "shadow replay", Actor: "critic", Mode: "shadow",
	})
	if err != nil || created || shadowReplayAfterBlocked.ID != shadowAfterBlocked.ID || shadowReplayAfterBlocked.Verdict != CriticVerdictUpheld {
		t.Fatalf("shadow replay after blocked = %+v created=%v err=%v", shadowReplayAfterBlocked, created, err)
	}
}

// M11: candidate selection follows the active critic mode. Shadow and blocked
// reviews must stay retryable for on-mode sweeps, while shadow sweeps still
// settle their own reviewers to avoid duplicate records.
func TestCriticSweepCandidatesModeScopedRetry(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_mode_sweep_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic mode sweep task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "retest downgraded finding", "high", "summary", "evidence", "worker", nil)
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
	r, _, _, err := d.CreateFindingRetest(ctx, fid, "recheck")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "inconclusive", "summary", "evidence"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(2 * time.Second)
	since := now.Add(-time.Hour)
	has := func(cands []CriticSweepCandidate, want bool) {
		t.Helper()
		if got := criticHasCandidate(cands, fid, CriticTriggerRetestDowngrade); got != want {
			t.Fatalf("retest_downgrade candidate present=%v, want %v: %+v", got, want, cands)
		}
	}
	record := func(verdict, mode string) {
		t.Helper()
		if _, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
			FindingID: fid, Trigger: CriticTriggerRetestDowngrade, EvidenceVersion: 0, Verdict: verdict,
			Reason: "mode scoped retry", Actor: "critic", Mode: mode,
		}); err != nil || !created {
			t.Fatalf("record %s/%s review created=%v err=%v", mode, verdict, created, err)
		}
	}
	onCands := func() []CriticSweepCandidate {
		t.Helper()
		c, err := d.CriticSweepCandidates(ctx, since, 20)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	shadowCands := func() []CriticSweepCandidate {
		t.Helper()
		c, err := d.CriticSweepCandidates(ctx, since, 20, "shadow")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	has(onCands(), true)
	record(CriticVerdictBlocked, "shadow")
	has(onCands(), true)      // blocked shadow does not settle on-mode retry
	has(shadowCands(), false) // shadow settles its own blocked review
	record(CriticVerdictUpheld, "shadow")
	has(onCands(), true) // non-blocked shadow still does not suppress on
	has(shadowCands(), false)
	record(CriticVerdictBlocked, "on")
	has(onCands(), true) // blocked on-mode reviews remain retryable
	record(CriticVerdictUpheld, "on")
	has(onCands(), false)
	has(shadowCands(), false) // a non-blocked on-review also settles shadow mode
}

// M11: a review recorded for a different trigger at the same evidence version
// must not suppress new counterevidence (or contradiction edges). Only a
// settled review for the same trigger closes that trigger.
func TestCriticNewCounterevidenceNotSuppressedByOtherTriggerReview(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_trigger_scope_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic trigger scope task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	exp := d.Exploration(task.ExplorationID)
	mkDeliverable := func(nodeID int64, name string) int64 {
		fid, err := d.AddFinding(task.ID, nodeID, "idor", name, "high", "summary", "evidence", "worker", nil)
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
	since := time.Now().UTC().Add(-time.Hour)

	// Counterevidence after an unrelated prior on-mode review must still surface.
	fid := mkDeliverable(0, "counterevidence after unrelated review")
	if _, err := d.RecordFindingCounterevidence(ctx, fid, "replay rejected the payload", "operator"); err != nil {
		t.Fatal(err)
	}
	unrelated, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerRetestDowngrade, EvidenceVersion: 0, Verdict: CriticVerdictUpheld,
		Reason: "unrelated trigger review", Actor: "critic", Mode: "on",
	})
	if err != nil || !created {
		t.Fatalf("unrelated review = %+v created=%v err=%v", unrelated, created, err)
	}
	cands, err := d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	if !criticHasCandidate(cands, fid, CriticTriggerCounterevidence) {
		t.Fatalf("counterevidence suppressed by unrelated trigger review: %+v", cands)
	}
	reviewed, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerCounterevidence, EvidenceVersion: 0, Verdict: CriticVerdictUpheld,
		Reason: "counterevidence reviewed", Actor: "critic", Mode: "on",
	})
	if err != nil || !created {
		t.Fatalf("counterevidence review = %+v created=%v err=%v", reviewed, created, err)
	}
	cands, err = d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	if criticHasCandidate(cands, fid, CriticTriggerCounterevidence) {
		t.Fatalf("reviewed counterevidence still selected: %+v", cands)
	}
	// A shadow review for an unrelated trigger does not suppress counterevidence
	// in shadow mode either; the same-trigger shadow review does.
	fidShadow := mkDeliverable(0, "shadow counterevidence after unrelated review")
	if _, err := d.RecordFindingCounterevidence(ctx, fidShadow, "shadow replay rejected the payload", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fidShadow, Trigger: CriticTriggerPostAcceptEvidence, EvidenceVersion: 0, Verdict: CriticVerdictDowngrade,
		Reason: "unrelated shadow trigger review", Actor: "critic", Mode: "shadow",
	}); err != nil || !created {
		t.Fatalf("unrelated shadow review created=%v err=%v", created, err)
	}
	shadowCands, err := d.CriticSweepCandidates(ctx, since, 20, "shadow")
	if err != nil {
		t.Fatal(err)
	}
	if !criticHasCandidate(shadowCands, fidShadow, CriticTriggerCounterevidence) {
		t.Fatalf("shadow counterevidence suppressed by unrelated trigger review: %+v", shadowCands)
	}
	if _, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fidShadow, Trigger: CriticTriggerCounterevidence, EvidenceVersion: 0, Verdict: CriticVerdictUpheld,
		Reason: "shadow counterevidence reviewed", Actor: "critic", Mode: "shadow",
	}); err != nil || !created {
		t.Fatalf("shadow counterevidence review created=%v err=%v", created, err)
	}
	shadowCands, err = d.CriticSweepCandidates(ctx, since, 20, "shadow")
	if err != nil {
		t.Fatal(err)
	}
	if criticHasCandidate(shadowCands, fidShadow, CriticTriggerCounterevidence) {
		t.Fatalf("reviewed shadow counterevidence still selected: %+v", shadowCands)
	}

	// Contradiction edge: same semantics, an unrelated settled review must not
	// suppress the edge-triggered candidate at the current evidence version.
	nodeID, err := exp.AddNode(KindFinding, map[string]any{"summary": "contradicted finding"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fidContra := mkDeliverable(nodeID, "contradiction after unrelated review")
	factID, err := exp.AddNode(KindFact, map[string]any{"summary": "contradicting fact"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Link(factID, EdgeRelContradicts, nodeID); err != nil {
		t.Fatal(err)
	}
	if _, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fidContra, Trigger: CriticTriggerCounterevidence, EvidenceVersion: 0, Verdict: CriticVerdictUpheld,
		Reason: "unrelated trigger review", Actor: "critic", Mode: "on",
	}); err != nil || !created {
		t.Fatalf("unrelated contradiction review created=%v err=%v", created, err)
	}
	cands, err = d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	if !criticHasCandidate(cands, fidContra, CriticTriggerContradiction) {
		t.Fatalf("contradiction suppressed by unrelated trigger review: %+v", cands)
	}
	if _, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fidContra, Trigger: CriticTriggerContradiction, EvidenceVersion: 0, Verdict: CriticVerdictUpheld,
		Reason: "contradiction reviewed", Actor: "critic", Mode: "on",
	}); err != nil || !created {
		t.Fatalf("contradiction review created=%v err=%v", created, err)
	}
	cands, err = d.CriticSweepCandidates(ctx, since, 20)
	if err != nil {
		t.Fatal(err)
	}
	if criticHasCandidate(cands, fidContra, CriticTriggerContradiction) {
		t.Fatalf("reviewed contradiction still selected: %+v", cands)
	}
}
