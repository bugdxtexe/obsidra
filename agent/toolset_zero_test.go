package agent

import (
	"context"
	"encoding/json"
	"testing"

	actool "obsidra-sdk/tool"
)

// A zero-value ToolSet (expOnly == nil) must not panic in readExpTool /
// writeExpTool: both write sites (tools.go:377,385) lazy-initialize the map.
// Regression coverage for the nil-map class fixed in Planner.todoFor.
func TestToolSetZeroValueExpOnlyWrites(t *testing.T) {
	ts := &ToolSet{}
	if ts.expOnly != nil {
		t.Fatal("precondition: zero-value ToolSet expOnly must start nil")
	}
	run := func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text("ok"), nil
	}
	_ = ts.readExpTool("zero_read_tool", "read", map[string]any{"type": "object"}, run)
	_ = ts.writeExpTool("zero_write_tool", "write", map[string]any{"type": "object"}, run)
	if !ts.RequiresExploration("zero_read_tool") {
		t.Fatal("readExpTool must mark the tool exploration-only")
	}
	if !ts.RequiresExploration("zero_write_tool") {
		t.Fatal("writeExpTool must mark the tool exploration-only")
	}
	if ts.RequiresExploration("never_registered") {
		t.Fatal("unregistered tool must not report exploration-only")
	}
	// Second ToolSet built through the constructor keeps working identically.
	ts2 := NewToolSet(nil, "worker")
	_ = ts2.readExpTool("zero_ctor_tool", "read", map[string]any{"type": "object"}, run)
	if !ts2.RequiresExploration("zero_ctor_tool") {
		t.Fatal("constructor-built ToolSet must track expOnly writes")
	}
}
