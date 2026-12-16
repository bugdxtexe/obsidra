package db

import (
	"context"
	"testing"
	"time"
)

func TestCriticSweepCandidatesAndRetraction(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_sweep_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic sweep task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Finding with a lesson whose only evidence is this finding.
	seedLesson := func(key string, findingID int64) int64 {
		lid, err := upsertLessonQ(ctx, d, key, "caution", "critic retraction cue", "critic retraction action", 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES($1,'finding',$2,'fixture')`, lid, findingID); err != nil {
			t.Fatal(err)
		}
		return lid
	}
	mkConfirmed := func(name string) int64 {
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
	// 1) Retest downgrade retracts lesson evidence and retires the lesson.
	fid1 := mkConfirmed("sweep retest finding")
	lid1 := seedLesson("fb:sweep:retest", fid1)
	r, _, _, err := d.CreateFindingRetest(ctx, fid1, "recheck")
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
	l1, _ := d.GetLesson(ctx, lid1)
	if l1.Status != "retired" || l1.Support != 0 {
		t.Fatalf("retest downgrade did not retract lesson claims: %+v", l1)
	}
	var live int
	_ = d.QueryRow(`SELECT count(*) FROM rsi_lesson_evidence WHERE lesson_id=$1 AND withdrawn_at IS NULL`, lid1).Scan(&live)
	if live != 0 {
		t.Fatalf("live finding evidence after retest downgrade = %d", live)
	}
	// Sweep candidate picks the downgrading retest and excludes it after a review.
	now := time.Now().UTC().Add(2 * time.Second)
	cands, err := d.CriticSweepCandidates(ctx, now.Add(-time.Hour), 20)
	if err != nil {
		t.Fatal(err)
	}
	foundRetest := false
	for _, c := range cands {
		if c.FindingID == fid1 && c.Trigger == CriticTriggerRetestDowngrade && c.EvidenceVersion == 0 {
			foundRetest = true
			if c.Evidence["retest_id"] == nil || c.Evidence["verdict"] != "inconclusive" {
				t.Fatalf("retest candidate evidence = %+v", c.Evidence)
			}
		}
	}
	if !foundRetest {
		t.Fatalf("retest downgrade candidate missing: %+v", cands)
	}
	if _, created, err := d.RecordCriticReview(ctx, CriticReviewInput{FindingID: fid1, Trigger: CriticTriggerRetestDowngrade, EvidenceVersion: 0, Verdict: CriticVerdictBlocked, Reason: "provider_unconfigured", Actor: "critic", Mode: "shadow"}); err != nil || !created {
		t.Fatalf("record sweep review = %v err=%v", created, err)
	}
	cands2, _ := d.CriticSweepCandidates(ctx, now.Add(-time.Hour), 20)
	for _, c := range cands2 {
		if c.FindingID == fid1 {
			t.Fatalf("reviewed finding still selected as candidate: %+v", c)
		}
	}
	// 2) Critic overturn retracts lesson claims and transitions finding.
	fid2 := mkConfirmed("sweep overturn finding")
	lid2 := seedLesson("fb:sweep:overturn", fid2)
	prev, newStatus, applied, err := d.ApplyCriticFindingTransition(ctx, fid2, CriticVerdictOverturn, "falsified", "critic")
	if err != nil || !applied || prev != FindingConfirmed || newStatus != FindingFalsePositive {
		t.Fatalf("overturn transition = prev=%q new=%q applied=%v err=%v", prev, newStatus, applied, err)
	}
	l2, _ := d.GetLesson(ctx, lid2)
	if l2.Status != "retired" || l2.Support != 0 {
		t.Fatalf("critic overturn did not retract lesson claims: %+v", l2)
	}
	// 3) Post-accept evidence audit selects the finding for review.
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "system", Action: "finding.cold_acceptance.invalidated", ObjectKind: "finding", ObjectID: itoa64(fid2), Reason: "evidence version changed"}); err != nil {
		t.Fatal(err)
	}
	fid3 := mkConfirmed("sweep post accept finding")
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "system", Action: "finding.cold_acceptance.invalidated", ObjectKind: "finding", ObjectID: itoa64(fid3), Reason: "report changed"}); err != nil {
		t.Fatal(err)
	}
	cands3, err := d.CriticSweepCandidates(ctx, now.Add(-time.Minute), 20)
	if err != nil {
		t.Fatal(err)
	}
	foundPost := false
	for _, c := range cands3 {
		if c.FindingID == fid3 && c.Trigger == CriticTriggerPostAcceptEvidence {
			foundPost = true
		}
	}
	if !foundPost {
		t.Fatalf("post-accept evidence candidate missing: %+v", cands3)
	}
}
