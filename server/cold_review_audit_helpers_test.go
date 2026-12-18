package server

import (
	"context"
	"fmt"
	"testing"

	"obsidra/db"
)

// seedServerColdReviews records a complete, passing, current-packet cold
// review set through the production DB helper so acceptance-binding tests
// exercise the same packet identity contract as RunColdReview.
func seedServerColdReviews(t *testing.T, pg *db.DB, fid int64) {
	t.Helper()
	ctx := context.Background()
	for _, r := range []struct{ role, verdict string }{
		{db.ColdRoleValidator, "accept"},
		{db.ColdRoleComponentOwner, "accept"},
		{db.ColdRoleSecondAccountReplay, "replay_stable"},
	} {
		if _, err := pg.RecordFindingColdReview(ctx, db.FindingColdReview{
			FindingID: fid, Role: r.role, Verdict: r.verdict, Confidence: "high", Summary: "audit fixture",
		}); err != nil {
			t.Fatalf("record cold review %s: %v", r.role, err)
		}
	}
}

// persistStubColdOutcome writes the verdicts returned by a test hook through
// the production DB helper. The acceptance transaction verifies persisted
// current-packet cold reviews even when the LLM call itself was stubbed, so a
// hook that only returns structs would silently bypass or fail that contract.
func persistStubColdOutcome(ctx context.Context, s *Server, out ColdReviewOutcome) (ColdReviewOutcome, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return out, nil
	}
	f, err := s.m.pg.GetFinding(out.FindingID)
	if err != nil {
		return ColdReviewOutcome{}, err
	}
	if f == nil {
		return ColdReviewOutcome{}, fmt.Errorf("stub cold review: finding %d not found", out.FindingID)
	}
	validatorPacket, ownerPacket, siblingPacket := s.buildColdReviewPackets(ctx, f)
	packetHash := s.coldContextHashFrom(ctx, f, validatorPacket, ownerPacket, siblingPacket)
	for _, item := range []struct {
		role string
		rec  *db.FindingColdReview
	}{
		{db.ColdRoleValidator, out.Validator},
		{db.ColdRoleComponentOwner, out.Owner},
		{db.ColdRoleSecondAccountReplay, out.CleanReplay},
	} {
		rec := item.rec
		if rec == nil {
			continue
		}
		cp := *rec
		cp.FindingID = out.FindingID
		cp.Role = item.role
		if cp.Confidence == "" {
			cp.Confidence = "high"
		}
		if cp.Summary == "" {
			cp.Summary = "stubbed cold review"
		}
		details := make(map[string]any, len(cp.Details)+2)
		for k, v := range cp.Details {
			details[k] = v
		}
		details["evidence_version"] = f.EvidenceVersion
		details["packet_hash"] = packetHash
		cp.Details = details
		if _, err := s.m.pg.RecordFindingColdReview(ctx, cp); err != nil {
			return ColdReviewOutcome{}, err
		}
	}
	return out, nil
}
