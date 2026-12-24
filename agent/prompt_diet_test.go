package agent

import "testing"

// The planner's code-owned guidance is appended to every planner prompt. It
// grew to 12.5KB by accumulating one paragraph per postmortem; the harness
// audit's context-selection finding requires a compact decision contract, with
// detailed procedures returned by the tools/skills that need them.
func TestPlannerGuidanceFitsContextBudget(t *testing.T) {
	const maxChars = 4500
	if n := len(bugBountyPlannerGuidance); n > maxChars {
		t.Fatalf("bugBountyPlannerGuidance is %d chars, budget is %d", n, maxChars)
	}
}

// The prefetched graph_overview is re-injected every planner/worker round.
// 64KB is still a full context window of state re-read per round; the compact
// budget keeps only decision-critical state and names every cut.
func TestOverviewRenderBudgetIsCompact(t *testing.T) {
	const maxBudget = 16000
	if overviewRenderBudgetBytes > maxBudget {
		t.Fatalf("overviewRenderBudgetBytes = %d, budget is %d", overviewRenderBudgetBytes, maxBudget)
	}
}
