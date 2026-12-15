package server

import (
	"context"
	"testing"

	"obsidra/llmrec"
)

// Background LLM lanes must carry their task id and lane label, otherwise their
// spend lands in the llm_usage <NO_TASK_ID>/<empty worker> bucket — measured live
// as 11,799 calls and $8.66 that could not be attributed to any engagement or
// subsystem, which hid the js-deep-re retry loop behind a generic "other" line.
func TestAnalysisLLMContextCarriesTaskAndWorker(t *testing.T) {
	ctx := analysisLLMContext(context.Background(), 2524, "js_deep_re")
	if got := llmrec.TaskIDFrom(ctx); got != "2524" {
		t.Fatalf("TaskIDFrom = %q, want 2524", got)
	}
	if got := llmrec.WorkerFrom(ctx); got != "js_deep_re" {
		t.Fatalf("WorkerFrom = %q, want js_deep_re", got)
	}

	// A zero task id (global, non-task caller) keeps the lane label but no task.
	ctx = analysisLLMContext(context.Background(), 0, "cold_owner")
	if got := llmrec.TaskIDFrom(ctx); got != "" {
		t.Fatalf("TaskIDFrom for task 0 = %q, want empty", got)
	}
	if got := llmrec.WorkerFrom(ctx); got != "cold_owner" {
		t.Fatalf("WorkerFrom = %q, want cold_owner", got)
	}
}

func TestConversationLLMContextCarriesWorkerAndTask(t *testing.T) {
	ctx := conversationLLMContext(context.Background(), "triager", 82)
	if got := llmrec.WorkerFrom(ctx); got != "triager" {
		t.Fatalf("WorkerFrom = %q, want triager", got)
	}
	if got := llmrec.TaskIDFrom(ctx); got != "82" {
		t.Fatalf("TaskIDFrom = %q, want 82", got)
	}
	// runConversationTurn re-tags worker with taskID=0; it must not erase the
	// task id already attached by runConversationSyncWithTask.
	ctx = conversationLLMContext(ctx, "triager", 0)
	if got := llmrec.TaskIDFrom(ctx); got != "82" {
		t.Fatalf("TaskIDFrom after turn re-tag = %q, want 82", got)
	}
	// Manual chat has no task: worker label only.
	manual := conversationLLMContext(context.Background(), "mainagent", 0)
	if got := llmrec.WorkerFrom(manual); got != "mainagent" {
		t.Fatalf("manual WorkerFrom = %q, want mainagent", got)
	}
	if got := llmrec.TaskIDFrom(manual); got != "" {
		t.Fatalf("manual TaskIDFrom = %q, want empty", got)
	}
}
