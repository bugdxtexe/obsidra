package agentcore

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"obsidra-sdk/harness"
	"obsidra-sdk/llm"
	"obsidra-sdk/permission"
	"obsidra-sdk/tool"
)

func deferredEcho() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "echo",
		Description: "Echoes msg.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"msg": map[string]any{"type": "string"}},
			"required":   []any{"msg"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var a struct {
				Msg string `json:"msg"`
			}
			_ = json.Unmarshal(in, &a)
			return tool.Text("echo:" + a.Msg), nil
		},
	})
}

// TestDeferredToolsWithheldButCallable proves the deferred mechanism end-to-end:
// the deferred tool's schema is NOT sent to the model, the two access tools ARE,
// and the model can still invoke the deferred tool via ExecuteExtraTool.
func TestDeferredToolsWithheldButCallable(t *testing.T) {
	turns := [][]llm.StreamEvent{
		toolTurn("e1", tool.ExecuteExtraToolName, `{"tool_name":"echo","params":{"msg":"hi"}}`),
		textTurn("done"),
	}
	var sentSchemas []llm.ToolSchema
	var n int
	callModel := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		if n == 0 {
			sentSchemas = req.Tools // capture what the model was offered on turn 1
		}
		evs := turns[n]
		n++
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, e := range evs {
				if !yield(e, nil) {
					return
				}
			}
		}
	}

	sess := NewSession(Options{
		SystemPrompt:   []string{"sys"},
		Tools:          []tool.CoreTool{deferredEcho()},
		DeferredTools:  []string{"echo"},
		PermissionMode: permission.ModeBypass,
		Deps:           harness.QueryDeps{CallModel: callModel},
	})

	var results []llm.ContentBlock
	for ev, err := range sess.Prompt(context.Background(), "echo hi") {
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if ev.Kind == harness.KindToolResult {
			results = append(results, *ev.ToolResult)
		}
	}

	// Schema list: echo withheld; the two access tools present.
	has := func(name string) bool {
		for _, s := range sentSchemas {
			if s.Name == name {
				return true
			}
		}
		return false
	}
	if has("echo") {
		t.Fatal("deferred tool 'echo' schema should be withheld from the model")
	}
	if !has(tool.SearchExtraToolsName) || !has(tool.ExecuteExtraToolName) {
		t.Fatalf("access tools missing from schema list: %+v", sentSchemas)
	}

	// The deferred tool still ran via ExecuteExtraTool.
	if len(results) == 0 || results[0].IsError || results[0].Content[0].Text != "echo:hi" {
		t.Fatalf("ExecuteExtraTool should have run echo, got %+v", results)
	}
}

// TestDeferredLockedToolRejected proves unlock-set gating: a deferred tool not in
// the unlock set is refused by ExecuteExtraTool.
func TestDeferredLockedToolRejected(t *testing.T) {
	turns := [][]llm.StreamEvent{
		toolTurn("e1", tool.ExecuteExtraToolName, `{"tool_name":"echo","params":{"msg":"hi"}}`),
		textTurn("done"),
	}
	var n int
	callModel := func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		evs := turns[n]
		n++
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, e := range evs {
				if !yield(e, nil) {
					return
				}
			}
		}
	}

	sess := NewSession(Options{
		SystemPrompt:   []string{"sys"},
		Tools:          []tool.CoreTool{deferredEcho()},
		DeferredTools:  []string{"echo"},
		UnlockSet:      tool.NewUnlockSet(), // echo deferred but LOCKED
		PermissionMode: permission.ModeBypass,
		Deps:           harness.QueryDeps{CallModel: callModel},
	})

	var results []llm.ContentBlock
	for ev, err := range sess.Prompt(context.Background(), "echo hi") {
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if ev.Kind == harness.KindToolResult {
			results = append(results, *ev.ToolResult)
		}
	}
	if len(results) == 0 || !results[0].IsError {
		t.Fatalf("locked deferred tool should be rejected, got %+v", results)
	}
}

// TestSearchExtraToolsPromotesUnlockedToolForDirectCall proves the core fix:
// discovering an unlocked deferred tool via SearchExtraTools appends its real
// flat schema to the model's tool list on the next turn (preserving existing
// prefix order), so the model can call it directly without ExecuteExtraTool.
func TestSearchExtraToolsPromotesUnlockedToolForDirectCall(t *testing.T) {
	turns := [][]llm.StreamEvent{
		toolTurn("s1", tool.SearchExtraToolsName, `{"query":"select:echo"}`),
		toolTurn("d1", "echo", `{"msg":"direct-ok"}`),
		textTurn("done"),
	}
	var schemasPerTurn [][]string
	var n int
	callModel := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		names := make([]string, len(req.Tools))
		for i, s := range req.Tools {
			names[i] = s.Name
		}
		schemasPerTurn = append(schemasPerTurn, names)
		evs := turns[n]
		n++
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, e := range evs {
				if !yield(e, nil) {
					return
				}
			}
		}
	}

	sess := NewSession(Options{
		SystemPrompt:   []string{"sys"},
		Tools:          []tool.CoreTool{deferredEcho()},
		DeferredTools:  []string{"echo"},
		PermissionMode: permission.ModeBypass,
		Deps:           harness.QueryDeps{CallModel: callModel},
	})

	var results []llm.ContentBlock
	for ev, err := range sess.Prompt(context.Background(), "discover and call echo") {
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if ev.Kind == harness.KindToolResult {
			results = append(results, *ev.ToolResult)
		}
	}

	if len(schemasPerTurn) < 2 {
		t.Fatalf("expected >=2 turns, got %d", len(schemasPerTurn))
	}
	contains := func(list []string, target string) bool {
		for _, s := range list {
			if s == target {
				return true
			}
		}
		return false
	}
	if contains(schemasPerTurn[0], "echo") {
		t.Fatalf("turn 1 must withhold deferred 'echo', got %v", schemasPerTurn[0])
	}
	if !contains(schemasPerTurn[1], "echo") {
		t.Fatalf("turn 2 after SearchExtraTools must promote 'echo' into req.Tools, got %v", schemasPerTurn[1])
	}
	// Prefix order must be preserved (newly promoted tool appended at the end).
	for i, name := range schemasPerTurn[0] {
		if schemasPerTurn[1][i] != name {
			t.Fatalf("turn 2 reordered existing tool prefix at %d: turn1=%v turn2=%v", i, schemasPerTurn[0], schemasPerTurn[1])
		}
	}
	if len(results) < 2 || results[1].IsError || results[1].Content[0].Text != "echo:direct-ok" {
		t.Fatalf("direct call to promoted tool failed: %+v", results)
	}
}

// TestSearchExtraToolsDoesNotPromoteLockedTool ensures skill-gated tools stay
// unpromoted and cannot be called directly before being unlocked.
func TestSearchExtraToolsDoesNotPromoteLockedTool(t *testing.T) {
	turns := [][]llm.StreamEvent{
		toolTurn("s1", tool.SearchExtraToolsName, `{"query":"select:echo"}`),
		toolTurn("d1", "echo", `{"msg":"sneak"}`),
		textTurn("done"),
	}
	var schemasPerTurn [][]string
	var n int
	callModel := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		names := make([]string, len(req.Tools))
		for i, s := range req.Tools {
			names[i] = s.Name
		}
		schemasPerTurn = append(schemasPerTurn, names)
		evs := turns[n]
		n++
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, e := range evs {
				if !yield(e, nil) {
					return
				}
			}
		}
	}

	sess := NewSession(Options{
		SystemPrompt:   []string{"sys"},
		Tools:          []tool.CoreTool{deferredEcho()},
		DeferredTools:  []string{"echo"},
		UnlockSet:      tool.NewUnlockSet(), // locked!
		PermissionMode: permission.ModeBypass,
		Deps:           harness.QueryDeps{CallModel: callModel},
	})

	var results []llm.ContentBlock
	for ev, err := range sess.Prompt(context.Background(), "try locked tool") {
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if ev.Kind == harness.KindToolResult {
			results = append(results, *ev.ToolResult)
		}
	}

	for _, name := range schemasPerTurn[1] {
		if name == "echo" {
			t.Fatalf("locked deferred tool must NOT be promoted into turn 2 schemas: %v", schemasPerTurn[1])
		}
	}
	if len(results) < 2 || !results[1].IsError || !strings.Contains(results[1].Content[0].Text, "not unlocked") {
		t.Fatalf("direct call to locked deferred tool must be rejected, got %+v", results)
	}
}

// TestExecuteExtraToolPromotesOnEmptyParamsFailure verifies that if a model
// calls ExecuteExtraTool and its provider drops params, ExecuteExtraTool
// promotes the target tool immediately so the next turn CAN call it directly.
func TestExecuteExtraToolPromotesOnEmptyParamsFailure(t *testing.T) {
	turns := [][]llm.StreamEvent{
		toolTurn("e1", tool.ExecuteExtraToolName, `{"tool_name":"echo"}`),
		toolTurn("d1", "echo", `{"msg":"recovered"}`),
		textTurn("done"),
	}
	var turn2Names []string
	var n int
	callModel := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		if n == 1 {
			for _, s := range req.Tools {
				turn2Names = append(turn2Names, s.Name)
			}
		}
		evs := turns[n]
		n++
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, e := range evs {
				if !yield(e, nil) {
					return
				}
			}
		}
	}

	sess := NewSession(Options{
		SystemPrompt:   []string{"sys"},
		Tools:          []tool.CoreTool{deferredEcho()},
		DeferredTools:  []string{"echo"},
		PermissionMode: permission.ModeBypass,
		Deps:           harness.QueryDeps{CallModel: callModel},
	})

	var results []llm.ContentBlock
	for ev, err := range sess.Prompt(context.Background(), "call echo") {
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if ev.Kind == harness.KindToolResult {
			results = append(results, *ev.ToolResult)
		}
	}

	found := false
	for _, name := range turn2Names {
		if name == "echo" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ExecuteExtraTool empty-params failure must promote 'echo' into turn 2 req.Tools, got %v", turn2Names)
	}
	if len(results) < 2 || !results[0].IsError || results[1].IsError || results[1].Content[0].Text != "echo:recovered" {
		t.Fatalf("expected turn 1 error + turn 2 direct recovery, got %+v", results)
	}
}
