package db

import "testing"

// A completed "fixed" retest may move a live finding through its remediation
// lifecycle, but it must never turn a dismissed/quarantined/needs-evidence
// finding into a deliverable "fixed" finding. Those states were judged not
// deliverable; a retester conclusion is not a promotion path around triage.
func TestAuditRetestFixedDoesNotPromoteDismissedFinding(t *testing.T) {
	for _, prior := range []string{
		FindingFalsePositive,
		FindingQuarantined,
		FindingNeedsEvidence,
		FindingDuplicate,
		FindingIgnored,
		FindingNeedsReview,
	} {
		t.Run(prior, func(t *testing.T) {
			d, fid := retestDB(t)
			if _, err := d.SetFindingStatus(fid, prior); err != nil {
				t.Fatal(err)
			}
			r, _, _, err := d.CreateFindingRetest(t.Context(), fid, "audit retest")
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := d.StartFindingRetest(t.Context(), r.ID); err != nil || !ok {
				t.Fatalf("start retest: ok=%v err=%v", ok, err)
			}
			if err := d.RecordFindingRetestResult(t.Context(), *r.ConversationID, "fixed", "fix verified", "control case still works, original trigger no longer fires"); err != nil {
				t.Fatal(err)
			}
			if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
				t.Fatal(err)
			}
			after, err := d.GetFinding(fid)
			if err != nil || after == nil {
				t.Fatalf("load finding: %+v %v", after, err)
			}
			if after.Status != prior {
				t.Fatalf("fixed retest promoted dismissed %q finding to %q (deliverable=%v)", prior, after.Status, DeliverableFindingStatus(after.Status))
			}
			if DeliverableFindingStatus(after.Status) {
				t.Fatalf("dismissed %q finding became deliverable as %q", prior, after.Status)
			}
		})
	}
}
