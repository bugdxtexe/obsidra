package agent

import "testing"

// A 5-minute planning round ran 8-12.5 min in r5 because the wrap-up phase kept
// taking 10 more model turns with the wall-clock deadline lifted. The planner and
// mainagent wrap-up prompts only ask for conclusions already worked out, so their
// turn budget is small; workers still need room to write facts back.
func TestWrapupTurnBudgets(t *testing.T) {
	if got := WrapupTurnsDefault("planner"); got < 1 || got > 4 {
		t.Fatalf("planner wrap-up turns = %d, want 1..4", got)
	}
	if got := WrapupTurnsDefault("mainagent"); got < 1 || got > 4 {
		t.Fatalf("mainagent wrap-up turns = %d, want 1..4", got)
	}
	if got := WrapupTurnsDefault("worker"); got != 10 {
		t.Fatalf("worker wrap-up turns = %d, want 10 (workers write back many facts)", got)
	}
	if got := WrapupTurnsDefault("unknown-agent"); got != genericWrapupTurns {
		t.Fatalf("unknown agent wrap-up turns = %d, want %d", got, genericWrapupTurns)
	}
}
