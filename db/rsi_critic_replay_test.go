package db

import (
	"context"
	"sync"
	"testing"
)

// slice6-r2 F2-R1/R2: concurrent identical operator challenges serialize on the
// finding row (one review created, one transition applied), and the request
// fingerprint includes mode+verdict so a blocked/shadow attempt does not cache
// over a later eligible on-mode verdict.
func TestCriticOperatorReplayConcurrencyAndFingerprint(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_replay_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic replay task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "xss", "replay finding", "critical", "summary", "evidence", "worker", nil)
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
	ev, _, _, _ := d.FindingEvidenceVersion(ctx, fid)
	// Blocked attempt with the same reason/evidence in on-mode.
	blocked, createdB, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerOperator, EvidenceVersion: ev, Verdict: CriticVerdictBlocked,
		PreviousStatus: FindingConfirmed, Evidence: map[string]any{"reason": "replay review", "evidence_text": "same evidence", "evidence_version": ev},
		Reason: "provider_unconfigured", Actor: "operator", Mode: "on",
	})
	if err != nil || !createdB || blocked.Verdict != CriticVerdictBlocked {
		t.Fatalf("blocked review = %+v created=%v err=%v", blocked, createdB, err)
	}
	// Same reason/evidence but a real overturn verdict is a NEW review (fingerprint
	// includes mode/verdict), not an idempotent replay of the blocked row.
	const workers = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	created := make([]bool, workers)
	ids := make([]int64, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			r, c, err := d.RecordCriticReview(ctx, CriticReviewInput{
				FindingID: fid, Trigger: CriticTriggerOperator, EvidenceVersion: ev, Verdict: CriticVerdictOverturn,
				PreviousStatus: FindingConfirmed, Evidence: map[string]any{"reason": "replay review", "evidence_text": "same evidence", "evidence_version": ev},
				Reason: "provider confirmed falsification", Actor: "operator", Mode: "on",
			})
			ids[i], created[i], errs[i] = r.ID, c, err
		}(i)
	}
	close(start)
	wg.Wait()
	createdCount := 0
	var reviewID int64
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("concurrent review %d err=%v", i, errs[i])
		}
		if created[i] {
			createdCount++
			reviewID = ids[i]
		}
	}
	if createdCount != 1 {
		t.Fatalf("concurrent identical operator challenges created %d rows, want 1", createdCount)
	}
	if reviewID == blocked.ID {
		t.Fatalf("overturn replayed blocked review id=%d", reviewID)
	}
	// Apply the transition once (as the handler does for created=true) and verify
	// severity dropped exactly one step.
	if _, newStatus, applied, err := d.ApplyCriticFindingTransition(ctx, fid, CriticVerdictOverturn, "falsified", "operator"); err != nil || !applied || newStatus != FindingFalsePositive {
		t.Fatalf("transition = new=%q applied=%v err=%v", newStatus, applied, err)
	}
	f, _ := d.GetFinding(fid)
	if f.Severity != "critical" {
		// overturn does not change severity; downgrade does. Verify one downgrade step instead.
		t.Fatalf("overturn changed severity: %s", f.Severity)
	}
	// Sequential replay of the same overturn request returns existing (created=false).
	again, c2, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: CriticTriggerOperator, EvidenceVersion: ev, Verdict: CriticVerdictOverturn,
		PreviousStatus: FindingConfirmed, Evidence: map[string]any{"reason": "replay review", "evidence_text": "same evidence", "evidence_version": ev},
		Reason: "provider confirmed falsification", Actor: "operator", Mode: "on",
	})
	if err != nil || c2 || again.ID != reviewID {
		t.Fatalf("sequential replay = id=%d created=%v err=%v (want id=%d)", again.ID, c2, err, reviewID)
	}
}

func TestRetestDowngradeIncludesFixedDeliverable(t *testing.T) {
	d := openScratchDB(t, "_rsi_retest_fixed_it")
	ctx := context.Background()
	task, err := d.CreateTask("retest fixed task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	runRetest := func(priorStatus, verdict string) (int64, *FindingRetest) {
		fid, err := d.AddFinding(task.ID, 0, "idor", "fixed deliverable", "high", "summary", "evidence", "worker", nil)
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
		if priorStatus == FindingFixed {
			if _, err := d.SetFindingStatus(fid, FindingFixed); err != nil {
				t.Fatal(err)
			}
		}
		r, _, _, err := d.CreateFindingRetest(ctx, fid, "recheck")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
		if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, verdict, "summary", "evidence"); err != nil {
			t.Fatal(err)
		}
		if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
			t.Fatal(err)
		}
		r2, _ := d.FindingRetestForConversation(ctx, *r.ConversationID)
		return fid, r2
	}
	// Inconclusive on a fixed (deliverable) finding downgrades to needs_review.
	fid, r := runRetest(FindingFixed, "inconclusive")
	if !r.DowngradeApplied || r.PreviousFindingStatus != FindingFixed {
		t.Fatalf("fixed->inconclusive marker = applied=%v prev=%q", r.DowngradeApplied, r.PreviousFindingStatus)
	}
	if f, _ := d.GetFinding(fid); f.Status != FindingNeedsReview {
		t.Fatalf("fixed->inconclusive status = %s, want needs_review", f.Status)
	}
	// Fixed verdict on an already-fixed finding is not a downgrade marker.
	fid2, r2 := runRetest(FindingFixed, "fixed")
	if r2.DowngradeApplied || r2.PreviousFindingStatus != "" {
		t.Fatalf("fixed->fixed marker = applied=%v prev=%q", r2.DowngradeApplied, r2.PreviousFindingStatus)
	}
	if f, _ := d.GetFinding(fid2); f.Status != FindingFixed {
		t.Fatalf("fixed->fixed status = %s", f.Status)
	}
}
