package db

import (
	"context"
	"errors"
	"testing"
)

func seedAuditColdReviews(t *testing.T, d *DB, fid int64) {
	t.Helper()
	ctx := context.Background()
	for _, r := range []struct{ role, verdict string }{
		{ColdRoleValidator, "accept"},
		{ColdRoleComponentOwner, "accept"},
		{ColdRoleSecondAccountReplay, "replay_stable"},
	} {
		if _, err := d.RecordFindingColdReview(ctx, FindingColdReview{
			FindingID: fid, Role: r.role, Verdict: r.verdict, Confidence: "high", Summary: "audit fixture",
		}); err != nil {
			t.Fatalf("record cold review %s: %v", r.role, err)
		}
	}
}

// Acceptance binding must prove that the current packet was reviewed. A
// historical rejecting review from an older evidence version/hash must not be
// stamped onto the current packet (nor may a stale review pass just because a
// cold-review row exists).
func TestAuditColdBindingRejectsStaleReview(t *testing.T) {
	d := openScratchDB(t, "_audit_cold_it")
	ctx := context.Background()
	fid, err := d.AddFinding(0, 0, "idor", "audit stale cold", "high", "summary", "old evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFinding(fid) })
	if _, err := d.RecordFindingColdReview(ctx, FindingColdReview{
		FindingID: fid, Role: ColdRoleValidator, Verdict: "needs_evidence", Summary: "reject old packet",
	}); err != nil {
		t.Fatal(err)
	}
	// A concurrent writer changes the evidence and report after the old review.
	if _, err := d.Exec(`UPDATE findings SET evidence_version=evidence_version+1, report='new report body', evidence='new evidence' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordColdAcceptanceBinding(ctx, fid, "operator", "stale review must not bind"); !errors.Is(err, ErrCriticInvalid) {
		t.Fatalf("stale review binding err=%v, want ErrCriticInvalid", err)
	}
	b, err := d.GetColdAcceptanceBinding(ctx, fid)
	if err != nil || b.Valid {
		t.Fatalf("binding after stale review = %+v err=%v, want invalid", b, err)
	}
}

// A current packet requires all three passing cold roles; a rejecting latest
// verdict for any role wins over an earlier accept.
func TestAuditColdBindingRequiresAllCurrentPassingRoles(t *testing.T) {
	d := openScratchDB(t, "_audit_cold_it")
	ctx := context.Background()
	fid, err := d.AddFinding(0, 0, "ssrf", "audit cold roles", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFinding(fid) })
	seedAuditColdReviews(t, d, fid)
	b, err := d.RecordColdAcceptanceBinding(ctx, fid, "operator", "all current roles passed")
	if err != nil || !b.Valid || b.EvidenceVersion != 0 {
		t.Fatalf("valid current cold binding = %+v err=%v", b, err)
	}
	// Latest validator verdict for the same packet is now a reject. It must
	// override the earlier accept and prevent a fresh binding.
	if _, err := d.RecordFindingColdReview(ctx, FindingColdReview{
		FindingID: fid, Role: ColdRoleValidator, Verdict: "needs_evidence", Confidence: "high", Summary: "newer reject",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordColdAcceptanceBinding(ctx, fid, "operator", "newer reject must not bind"); !errors.Is(err, ErrCriticInvalid) {
		t.Fatalf("binding with newer rejecting validator err=%v, want ErrCriticInvalid", err)
	}
}

func readyAuditAcceptedFinding(t *testing.T, d *DB, label string) int64 {
	t.Helper()
	fid, err := d.AddFinding(0, 0, "idor", label, "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFinding(fid) })
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET report='# proof report\n\nbound proof body' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	return fid
}

// The acceptance transaction itself must verify the packet it is accepting and
// write the binding atomically. This covers the race between a finished cold
// review and the status write: if evidence changed, status must not become
// confirmed and no stale binding may be written.
func TestAuditColdAcceptanceTransactionChecksPacket(t *testing.T) {
	d := openScratchDB(t, "_audit_cold_it")
	ctx := context.Background()
	fid := readyAuditAcceptedFinding(t, d, "audit atomic accept")
	seedAuditColdReviews(t, d, fid)
	hash, version, err := d.ColdAcceptancePacketHash(ctx, fid)
	if err != nil {
		t.Fatal(err)
	}
	// The evidence changes after the cold review but before the status write.
	if _, err := d.Exec(`UPDATE findings SET evidence_version=evidence_version+1, report='# newer report\n\nnew evidence' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingTriageWithEvidenceForColdAcceptance(ctx, fid, FindingConfirmed, "accepted from stale review", nil, "triager", 0, version, hash, "finding accepted with cold review"); !errors.Is(err, ErrFindingTransitionConflict) {
		t.Fatalf("acceptance with changed packet err=%v, want ErrFindingTransitionConflict", err)
	}
	after, err := d.GetFinding(fid)
	if err != nil || after == nil || after.Status == FindingConfirmed {
		t.Fatalf("stale acceptance committed status: %+v err=%v", after, err)
	}
	b, err := d.GetColdAcceptanceBinding(ctx, fid)
	if err != nil || b.Valid {
		t.Fatalf("stale acceptance left a valid binding: %+v err=%v", b, err)
	}
}

// In the matching-packet case the same transaction confirms the finding and
// writes a binding that is valid for the post-acceptance row.
func TestAuditColdAcceptanceTransactionWritesValidBinding(t *testing.T) {
	d := openScratchDB(t, "_audit_cold_it")
	ctx := context.Background()
	fid := readyAuditAcceptedFinding(t, d, "audit atomic accept valid")
	seedAuditColdReviews(t, d, fid)
	hash, version, err := d.ColdAcceptancePacketHash(ctx, fid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingTriageWithEvidenceForColdAcceptance(ctx, fid, FindingConfirmed, "accepted after cold review", nil, "triager", 0, version, hash, "finding accepted with cold review"); err != nil {
		t.Fatalf("atomic acceptance failed: %v", err)
	}
	after, err := d.GetFinding(fid)
	if err != nil || after == nil || after.Status != FindingConfirmed {
		t.Fatalf("finding after acceptance: %+v err=%v", after, err)
	}
	b, err := d.GetColdAcceptanceBinding(ctx, fid)
	if err != nil || !b.Valid || b.EvidenceVersion != version || b.AcceptedAt == nil {
		t.Fatalf("binding after atomic acceptance = %+v err=%v", b, err)
	}
}
