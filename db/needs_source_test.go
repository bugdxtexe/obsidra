package db

import "testing"

// needs_source is the value-gated terminal cause: the direction was not
// disproven, it is waiting on a value whose source is unknown. It closes as
// blocked (coordinates are NOT marked tested) and the variant guard skips it.
func TestNeedsSourceTerminalCause(t *testing.T) {
	if !validTerminalCauses["needs_source"] {
		t.Fatal("needs_source missing from validTerminalCauses")
	}
	if !blockingTerminalCauses["needs_source"] {
		t.Fatal("needs_source must be a blocking cause (closes blocked, not refuted)")
	}
	if got := CloseStateForCause("needs_source"); got != "blocked" {
		t.Fatalf("CloseStateForCause(needs_source) = %q, want blocked", got)
	}
	if shouldMarkHypothesisCoordinatesTested(CloseStateForCause("needs_source")) {
		t.Fatal("needs_source must not mark canonical coordinates tested")
	}
}
