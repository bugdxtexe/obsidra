package server

import (
	"context"
	"testing"

	"obsidra/db"
)

// stubColdReviewAccept makes the cold-review lane return a clean accept for any
// finding, for tests that exercise acceptance mechanics unrelated to cold
// review itself (cold review is fail-closed since 2026-12-16).
func stubColdReviewAccept(t *testing.T) {
	t.Helper()
	old := coldReviewRunHook
	coldReviewRunHook = func(ctx context.Context, s *Server, findingID int64) (ColdReviewOutcome, error) {
		out := ColdReviewOutcome{
			FindingID:   findingID,
			Validator:   &db.FindingColdReview{Verdict: "accept", Confidence: "high", Summary: "test stub: independent validator accepts"},
			Owner:       &db.FindingColdReview{Verdict: "accept", Confidence: "high", Summary: "test stub: component owner accepts"},
			CleanReplay: &db.FindingColdReview{Verdict: "replay_stable", Confidence: "high", Summary: "test stub: clean replay stable"},
		}
		return persistStubColdOutcome(ctx, s, out)
	}
	t.Cleanup(func() { coldReviewRunHook = old })
}
