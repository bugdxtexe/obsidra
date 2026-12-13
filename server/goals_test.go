package server

import (
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestCreateGoalsNilTask(t *testing.T) {
	if got := (&Server{}).createGoals(context.Background(), nil, nil); len(got) != 0 {
		t.Fatalf("nil task produced goals: %+v", got)
	}
}

// P1-18: when LLM goal decomposition produces nothing usable and createGoals
// falls back, the failure is logged at error level with structured fields
// (tag=goals) — loudly, but the fallback goal is still seeded (availability
// preserved; structuredFallbackGoal itself is unchanged).
func TestLogGoalDecompositionFallbackIsErrorLevelStructured(t *testing.T) {
	var buf strings.Builder
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	logGoalDecompositionFallback("4242", "provided", "structured_fallback_goal")

	out := buf.String()
	for _, want := range []string{"level=ERROR", "tag=goals", "event=goal_decomposition_fallback", "task_id=4242", "plan_mode=provided", "fallback=structured_fallback_goal"} {
		if !strings.Contains(out, want) {
			t.Fatalf("fallback log %q must contain %q", out, want)
		}
	}

	// The fallback the log announces must still exist: the operator's text is
	// preserved verbatim with executable fields attached.
	payload := structuredFallbackGoal("  steal the flag from https://example.test/lab  ", "fallback")
	if payload["text"] != "steal the flag from https://example.test/lab" {
		t.Fatalf("fallback goal text must be preserved verbatim, got %v", payload["text"])
	}
	if payload["source"] != "fallback" || payload["success_criteria"] == nil {
		t.Fatalf("fallback goal lost its structured fields: %+v", payload)
	}
}
