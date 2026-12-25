package db

import (
	"context"
	"strings"
	"testing"
)

// Consolidating a verified duplicate must carry the artifact receipt that
// proves it. Copying verification_status without the backing receipt leaves
// the canonical finding "verified" with no evidence the deterministic checks
// can replay.
func TestAuditDuplicateMergeCarriesReceipt(t *testing.T) {
	d := openScratchDB(t, "_audit_merge_it")
	ctx := context.Background()
	canonical, err := d.AddFinding(0, 0, "ssrf", "canonical", "high", "canonical summary", "canonical evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	dup, err := d.AddFinding(0, 0, "ssrf", "duplicate", "high", "duplicate summary", "duplicate evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFinding(canonical)
		_, _ = d.DeleteFinding(dup)
	})
	sha := strings.Repeat("a", 64)
	receiptID, err := d.CreateFindingReceipt(ctx, FindingReceipt{
		FindingID: dup, ArtifactURL: "https://target.example/artifact.bin",
		ArtifactSHA256: sha, Command: "sha256sum $ARTIFACT_FILE",
		Expected: "canary-output", OutputDigest: strings.Repeat("b", 64),
		OutputExcerpt: "canary-output", ControlOK: true, CreatedBy: "operator",
	})
	if err != nil || receiptID == 0 {
		t.Fatalf("create receipt: id=%d err=%v", receiptID, err)
	}
	if err := d.SetFindingVerification(dup, VerificationVerified, 3, "artifact receipt"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingTriageWithDuplicate(dup, FindingDuplicate, "same root cause", canonical); err != nil {
		t.Fatal(err)
	}
	canon, err := d.GetFinding(canonical)
	if err != nil || canon == nil {
		t.Fatalf("load canonical: %+v %v", canon, err)
	}
	if canon.Verification != VerificationVerified {
		t.Fatalf("canonical verification=%q, want inherited verified", canon.Verification)
	}
	receipts, err := d.FindingReceipts(ctx, canonical)
	if err != nil {
		t.Fatal(err)
	}
	if len(receipts) != 1 || receipts[0].ArtifactSHA256 != sha || receipts[0].OutputDigest != strings.Repeat("b", 64) || !receipts[0].ControlOK {
		t.Fatalf("canonical receipts=%+v, want the duplicate's receipt carried across", receipts)
	}
	ok, rid, err := d.HasPassingReceipt(ctx, canonical)
	if err != nil || !ok || rid != receipts[0].ID {
		t.Fatalf("HasPassingReceipt canonical ok=%v id=%d err=%v; receipts=%+v", ok, rid, err, receipts)
	}
	events, err := d.FindingEvents(canonical, 100)
	if err != nil {
		t.Fatal(err)
	}
	mergedAudit, verifiedAudit := false, false
	for _, e := range events {
		if e.Kind == "duplicate_merge" {
			mergedAudit = true
			if e.Field == "verification_status" {
				verifiedAudit = true
			}
		}
	}
	if !mergedAudit || !verifiedAudit {
		t.Fatalf("canonical merge audit missing: events=%+v", events)
	}
}
