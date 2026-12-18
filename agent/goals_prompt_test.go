package agent

import (
	"strings"
	"testing"
)

// TestGoalsPromptDemandsExecutableSpecs: the decomposer must produce structured goals
// (target / success criterion / evidence bar / budget) grounded in the description's test
// plan, because unstructured goals are why most goals never close.
func TestGoalsPromptDemandsExecutableSpecs(t *testing.T) {
	for _, want := range []string{"executable spec", "success_criteria (REQUIRED)", "proof_required", "budget_max_intents", "goal_mode", "open_ended", "finite", "test plan", "X-HackerOne-Research", "Never use a marketplace host", "product/deliverable AREA", "At most 3 targets", "NEVER list vulnerability classes", "1-3 area goals", "severity tiers"} {
		if !strings.Contains(goalsDefaultTmpl, want) {
			t.Fatalf("goals prompt lacks %q", want)
		}
	}
}
