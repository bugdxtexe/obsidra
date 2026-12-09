package agent

import (
	"strings"
	"testing"

	"obsidra/db"
)

func gatePct(v float64) *float64 { return &v }

// TestCompletionBlockReason: bug-bounty completion is refused while work or untested scope
// remains; a covered scope with no open intents passes; coverage-off tasks are not blocked
// by coverage (their operator turned the denominator off).
func TestCompletionBlockReason(t *testing.T) {
	open := &db.Coverage{Denominator: 10, Tested: 4, Pct: gatePct(0.4)}
	done := &db.Coverage{Denominator: 10, Tested: 10, Pct: gatePct(1)}
	noScope := &db.Coverage{Denominator: 0}

	if got := completionBlockReason(0, open, false); got == "" {
		t.Fatal("open coverage must block completion")
	}
	if got := completionBlockReason(3, done, false); got == "" {
		t.Fatal("open intents must block completion")
	}
	if got := completionBlockReason(0, done, false); got != "" {
		t.Fatalf("covered scope should allow completion, got %q", got)
	}
	if got := completionBlockReason(0, open, true); got != "" {
		t.Fatalf("coverage-disabled task should not be blocked by coverage, got %q", got)
	}
	if got := completionBlockReason(0, noScope, false); got != "" {
		t.Fatalf("empty denominator (scope not anchored) should not invent a failure, got %q", got)
	}
}

func TestCompletionBlockReasonBlocksWhileRunningIntentsRemain(t *testing.T) {
	done := &db.Coverage{Denominator: 10, Tested: 10, Pct: gatePct(1)}
	if got := completionBlockReasonWithRunning(0, 2, done, false); got == "" {
		t.Fatal("running sibling intents must block completion so active workers are not cancelled prematurely")
	}
	if got := completionBlockReasonWithRunning(0, 0, done, false); got != "" {
		t.Fatalf("0 open and 0 running intents with full coverage should allow completion, got %q", got)
	}
}

func TestCompletionBlockReasonFullStuckHigh(t *testing.T) {
	done := &db.Coverage{Denominator: 10, Tested: 10, Pct: gatePct(1)}
	stuck := []db.StuckFinding{{FindingID: 77, NodeID: 5, Status: db.FindingQuarantined, Severity: "critical", AgeDays: 3}}
	if got := completionBlockReasonFull(0, 0, done, false, stuck); got == "" {
		t.Fatal("stuck high finding must block completion")
	} else if !strings.Contains(got, "finding #77") {
		t.Fatalf("block message should name the stuck finding, got %q", got)
	}
	if got := completionBlockReasonFull(0, 0, done, false, nil); got != "" {
		t.Fatalf("no stuck findings should allow completion, got %q", got)
	}
	// Coverage-disabled does not disable the evidence-quality leg.
	openCov := &db.Coverage{Denominator: 10, Tested: 2}
	if got := completionBlockReasonFull(0, 0, openCov, true, stuck); got == "" {
		t.Fatal("stuck high must block even when coverage is disabled")
	}
	if got := completionBlockReasonFull(0, 0, openCov, true, nil); got != "" {
		t.Fatalf("coverage-disabled with no stuck highs should allow completion, got %q", got)
	}
	// Open intents still outrank the stuck-high leg.
	if got := completionBlockReasonFull(2, 0, done, false, stuck); got == "" {
		t.Fatal("open intents must block completion")
	}
}
