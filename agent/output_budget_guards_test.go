package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	actool "obsidra-sdk/tool"
)

// Head/tail spill clipping must stay on UTF-8 rune boundaries (AG-16).
func TestSpillOversizedOutputRuneSafe(t *testing.T) {
	raw := strings.Repeat("€", 5000) // 3-byte runes; byte caps land mid-rune
	summary := SpillOversizedOutput(raw, t.TempDir(), "some_tool", "abc123", 4096)
	if !utf8.ValidString(summary) {
		t.Fatalf("spill summary split a UTF-8 rune (invalid UTF-8, %d bytes)", len(summary))
	}
	if !strings.Contains(summary, "some_tool-abc123.txt") {
		t.Fatalf("spill summary must carry the spill path: %q", summary[:200])
	}
}

// A failed spill must say where it tried and why, not silently degrade to a
// generic cap note (AG-16).
func TestSpillOversizedOutputFailureNoteIncludesPathAndError(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	spillDir := filepath.Join(blocker, "spill") // parent is a file: MkdirAll must fail
	raw := strings.Repeat("y", 9000)
	summary := SpillOversizedOutput(raw, spillDir, "some_tool", "abc123", 4096)
	for _, want := range []string{"spill", "failed", filepath.Join(spillDir, "some_tool-abc123.txt")} {
		if !strings.Contains(summary, want) {
			t.Fatalf("spill-failure note missing %q:\n%s", want, summary)
		}
	}
}

// Error results must go through the same size budget as successes (AG-16),
// keeping their error flag.
func TestSinglePageBudgetAppliesToErrorResults(t *testing.T) {
	inner := actool.Build(actool.Spec{
		Name: "big_error_tool", Description: "x", Schema: obj(nil),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Errorf(strings.Repeat("e", 20_000)), nil
		},
	})
	wrapped := WrapSinglePageOutputBudget([]actool.CoreTool{inner}, t.TempDir(), 4096)[0]
	res, err := wrapped.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !res.IsError {
		t.Fatal("error flag lost through the output budget")
	}
	if len(res.Flatten()) > 6000 {
		t.Fatalf("error result bypassed the size budget: %d bytes", len(res.Flatten()))
	}
}

// The worker's prefetched overview must be trimmed to the render budget just
// like the planner's (AG-16), instead of embedding ~165KB per worker launch.
func TestRenderWorkerGraphOverviewIsTrimmed(t *testing.T) {
	hints := make([]map[string]any, 50)
	for i := range hints {
		hints[i] = map[string]any{"id": i, "text": strings.Repeat("h", 2000)}
	}
	data := map[string]any{
		"hints":        hints,
		"task":         map[string]any{"description": strings.Repeat("x", 5000), "goal": strings.Repeat("g", 3000)},
		"coverage":     map[string]any{"pct": 42},
		"goals":        []map[string]any{{"id": 1, "summary": "g"}},
		"open_intents": []map[string]any{{"id": 9, "summary": "keep me"}},
	}
	out := renderWorkerGraphOverview(data)
	if len(out) > overviewRenderBudgetBytes+8192 {
		t.Fatalf("worker overview not trimmed: %d bytes (budget %d)", len(out), overviewRenderBudgetBytes)
	}
	if strings.Contains(out, `"coverage"`) {
		t.Fatal("worker overview must still drop the coverage section")
	}
}
