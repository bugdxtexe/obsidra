package agent

import (
	"errors"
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

	if got := completionBlockReasonFull(0, 0, open, false, nil); got == "" {
		t.Fatal("open coverage must block completion")
	}
	if got := completionBlockReasonFull(3, 0, done, false, nil); got == "" {
		t.Fatal("open intents must block completion")
	}
	if got := completionBlockReasonFull(0, 0, done, false, nil); got != "" {
		t.Fatalf("covered scope should allow completion, got %q", got)
	}
	if got := completionBlockReasonFull(0, 0, open, true, nil); got != "" {
		t.Fatalf("coverage-disabled task should not be blocked by coverage, got %q", got)
	}
	if got := completionBlockReasonFull(0, 0, noScope, false, nil); got != "" {
		t.Fatalf("empty denominator (scope not anchored) should not invent a failure, got %q", got)
	}
}

func TestCompletionBlockReasonBlocksWhileRunningIntentsRemain(t *testing.T) {
	done := &db.Coverage{Denominator: 10, Tested: 10, Pct: gatePct(1)}
	if got := completionBlockReasonFull(0, 2, done, false, nil); got == "" {
		t.Fatal("running sibling intents must block completion so active workers are not cancelled prematurely")
	}
	if got := completionBlockReasonFull(0, 0, done, false, nil); got != "" {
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

// Behavior through the production wiring (AG-17): ToolSet.completionBlock
// composes the injected data-source seams the way prove_goal/goal_met call
// it, including fail-closed on lookup errors — not just the pure gate table.
func TestCompletionBlockThroughToolSet(t *testing.T) {
	full := &db.Coverage{Denominator: 10, Tested: 10, Pct: gatePct(1)}
	ts := &ToolSet{}
	ts.countOpenIntentsFn = func() (int, error) { return 0, nil }
	ts.countRunningIntentsFn = func() (int, error) { return 2, nil }
	ts.taskCoverageFn = func() (*db.Coverage, error) { return full, nil }
	ts.stuckHighFn = func() ([]db.StuckFinding, error) { return nil, nil }
	if got := ts.completionBlock(); !strings.Contains(got, "running") {
		t.Fatalf("running siblings must block via completionBlock, got %q", got)
	}

	ts.countRunningIntentsFn = func() (int, error) { return 0, nil }
	if got := ts.completionBlock(); got != "" {
		t.Fatalf("drained + covered must allow completion, got %q", got)
	}

	ts.taskCoverageFn = func() (*db.Coverage, error) { return nil, errors.New("coverage store down") }
	if got := ts.completionBlock(); !strings.Contains(got, "cannot verify completion") {
		t.Fatalf("coverage lookup failure must fail closed, got %q", got)
	}
}
