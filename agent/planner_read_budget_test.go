package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestPlannerReadBudgetBlocksAfterBudgetAndResetsOnAction(t *testing.T) {
	h := newPlannerReadBudgetHooks()
	ctx := context.Background()
	for i := 0; i < plannerReadBudgetDefault; i++ {
		block, msg, _ := h.PreToolUse(ctx, "node_detail", []byte(fmt.Sprintf(`{"id":%d}`, i+1)))
		if block {
			t.Fatalf("read %d/%d blocked before budget: %s", i+1, plannerReadBudgetDefault, msg)
		}
	}
	block, msg, _ := h.PreToolUse(ctx, "list_facts", []byte(`{}`))
	if !block || !strings.Contains(msg, "read-only tool budget") {
		t.Fatalf("read past budget must be blocked with a read-budget message, got block=%v msg=%q", block, msg)
	}
	if block, msg, _ := h.PreToolUse(ctx, "add_intent", []byte(`{}`)); block {
		t.Fatalf("action tool must not be blocked by read budget: %s", msg)
	}
	if block, msg, _ := h.PreToolUse(ctx, "node_detail", []byte(`{"id":999}`)); block {
		t.Fatalf("read budget must reset after an action tool: %s", msg)
	}
}

func TestPlannerReadBudgetBlocksRepeatedIdenticalReads(t *testing.T) {
	h := newPlannerReadBudgetHooks()
	ctx := context.Background()
	input := []byte(`{"id":42}`)
	for i := 0; i < plannerSameReadLimit; i++ {
		if block, msg, _ := h.PreToolUse(ctx, "node_detail", input); block {
			t.Fatalf("identical read %d/%d blocked early: %s", i+1, plannerSameReadLimit, msg)
		}
	}
	block, msg, _ := h.PreToolUse(ctx, "node_detail", input)
	if !block || !strings.Contains(msg, "repeated") {
		t.Fatalf("identical read past cap must be blocked with a repeated-read message, got block=%v msg=%q", block, msg)
	}
	// A different read is still allowed within the total budget.
	if block, msg, _ := h.PreToolUse(ctx, "node_detail", []byte(`{"id":43}`)); block {
		t.Fatalf("distinct read blocked after a repeated-read block: %s", msg)
	}
}
