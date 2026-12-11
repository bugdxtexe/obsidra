package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"obsidra/db"
)

// completionSeamsOK builds a ToolSet whose completion-gate data sources all
// answer cleanly: no open/running intents, full coverage, no stuck
// findings, and one already-met goal.
func completionSeamsOK() *ToolSet {
	ts := &ToolSet{taskID: 7}
	ts.countOpenIntentsFn = func() (int, error) { return 0, nil }
	ts.countRunningIntentsFn = func() (int, error) { return 0, nil }
	ts.taskCoverageFn = func() (*db.Coverage, error) {
		return &db.Coverage{Enabled: true, Denominator: 10, Tested: 10}, nil
	}
	ts.stuckHighFn = func() ([]db.StuckFinding, error) { return nil, nil }
	ts.listGoalsFn = func() ([]*db.Node, error) {
		return []*db.Node{{ID: 1, Kind: db.KindGoal, State: "met"}}, nil
	}
	return ts
}

// AG-3: every DB lookup error in the completion gate must produce a block
// reason (fail closed), never silently resolve to "complete".
func TestCompletionBlockFailsClosedOnLookupErrors(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		name     string
		sabotage func(ts *ToolSet)
	}{
		{"open intents", func(ts *ToolSet) { ts.countOpenIntentsFn = func() (int, error) { return 0, boom } }},
		{"running intents", func(ts *ToolSet) { ts.countRunningIntentsFn = func() (int, error) { return 0, boom } }},
		{"coverage", func(ts *ToolSet) { ts.taskCoverageFn = func() (*db.Coverage, error) { return nil, boom } }},
		{"stuck findings", func(ts *ToolSet) { ts.stuckHighFn = func() ([]db.StuckFinding, error) { return nil, boom } }},
	}
	for _, tc := range cases {
		ts := completionSeamsOK()
		tc.sabotage(ts)
		if got := ts.completionBlock(); got == "" {
			t.Errorf("%s lookup error: completionBlock() = \"\", want a fail-closed block reason", tc.name)
		} else if !strings.Contains(got, "cannot verify") {
			t.Errorf("%s lookup error: block reason %q must say completion cannot be verified", tc.name, got)
		}
	}

	// No stores and no seams: nothing can be verified, so completion blocks.
	if got := (&ToolSet{}).completionBlock(); got == "" {
		t.Error("completionBlock with no data sources must block (fail closed), got \"\"")
	}

	// All sources healthy and clear: completion is allowed.
	if got := completionSeamsOK().completionBlock(); got != "" {
		t.Errorf("healthy gate must allow completion, got %q", got)
	}
}

// AG-3: goal_met must not skip per-goal proof. It refuses while any goal is
// unmet or unverifiable, and only succeeds once every goal is already met
// and the completion gate is clear.
func TestGoalMetRequiresEveryGoalProven(t *testing.T) {
	call := func(ts *ToolSet) (bool, string) {
		res, err := ts.goalMet().Call(context.Background(), json.RawMessage(`{"reason":"done"}`), nil)
		if err != nil {
			t.Fatalf("goal_met transport error: %v", err)
		}
		return res.IsError, res.Flatten()
	}

	// An unmet goal blocks goal_met.
	ts := completionSeamsOK()
	ts.listGoalsFn = func() ([]*db.Node, error) {
		return []*db.Node{{ID: 9, Kind: db.KindGoal, State: "open"}}, nil
	}
	if isErr, text := call(ts); !isErr || ts.GoalMet {
		t.Fatalf("goal_met with an open goal must refuse (isErr via call=%v, GoalMet=%v, text=%q)", isErr, ts.GoalMet, text)
	}

	// A goal-listing error blocks goal_met.
	ts = completionSeamsOK()
	ts.listGoalsFn = func() ([]*db.Node, error) { return nil, errors.New("boom") }
	if isErr, _ := call(ts); !isErr || ts.GoalMet {
		t.Fatalf("goal_met with an erroring goal lookup must refuse (isErr=%v, GoalMet=%v)", isErr, ts.GoalMet)
	}

	// Every goal met + clear gate: goal_met succeeds.
	ts = completionSeamsOK()
	if isErr, text := call(ts); isErr || !ts.GoalMet {
		t.Fatalf("goal_met with all goals met must succeed (isErr=%v, GoalMet=%v, text=%q)", isErr, ts.GoalMet, text)
	}
}
