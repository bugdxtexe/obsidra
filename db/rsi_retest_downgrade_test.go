package db

import (
	"context"
	"testing"
)

func TestFindingRetestDowngradePropagation(t *testing.T) {
	d := openScratchDB(t, "_rsi_retest_downgrade_it")
	ctx := context.Background()
	task, err := d.CreateTask("retest downgrade", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	runRetest := func(verdict string) (findingID int64, retest *FindingRetest) {
		fid, err := d.AddFinding(task.ID, 0, "idor", "retest target", "high", "summary", "evidence", "worker", nil)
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
			t.Fatalf("create retest: %v", err)
		}
		if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
		if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, verdict, "retest summary", "retest evidence"); err != nil {
			t.Fatalf("record result: %v", err)
		}
		if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
			t.Fatalf("finish retest: %v", err)
		}
		r2, err := d.FindingRetestForConversation(ctx, *r.ConversationID)
		if err != nil {
			t.Fatal(err)
		}
		return fid, r2
	}
	// Fixed verdict on confirmed finding: downgrade marker + previous status retained, finding fixed.
	fid, r := runRetest("fixed")
	if !r.DowngradeApplied || r.PreviousFindingStatus != FindingConfirmed {
		t.Fatalf("fixed retest downgrade fields = applied=%v prev=%q", r.DowngradeApplied, r.PreviousFindingStatus)
	}
	f, _ := d.GetFinding(fid)
	if f.Status != FindingFixed {
		t.Fatalf("fixed finding status = %s", f.Status)
	}
	// Inconclusive verdict on confirmed finding: needs_review + downgrade marker.
	fid2, r2 := runRetest("inconclusive")
	if !r2.DowngradeApplied || r2.PreviousFindingStatus != FindingConfirmed {
		t.Fatalf("inconclusive retest downgrade fields = applied=%v prev=%q", r2.DowngradeApplied, r2.PreviousFindingStatus)
	}
	f2, _ := d.GetFinding(fid2)
	if f2.Status != FindingNeedsReview {
		t.Fatalf("inconclusive finding status = %s, want needs_review", f2.Status)
	}
	// Reproduced verdict: no downgrade.
	fid3, r3 := runRetest("reproduced")
	if r3.DowngradeApplied || r3.PreviousFindingStatus != "" {
		t.Fatalf("reproduced retest downgrade fields = applied=%v prev=%q", r3.DowngradeApplied, r3.PreviousFindingStatus)
	}
	f3, _ := d.GetFinding(fid3)
	if f3.Status != FindingConfirmed {
		t.Fatalf("reproduced finding status = %s", f3.Status)
	}
	// History retained: older retests still listed, audit rows exist.
	list, err := d.ListFindingRetests(fid2)
	if err != nil || len(list) != 1 || list[0].Verdict != "inconclusive" {
		t.Fatalf("retest history = %+v err=%v", list, err)
	}
	audits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "finding"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range audits {
		if a.Action == "finding.retest_downgrade" && a.ObjectID == itoa64(fid2) {
			found = true
		}
	}
	if !found {
		t.Fatalf("retest downgrade audit missing: %+v", audits)
	}
}
