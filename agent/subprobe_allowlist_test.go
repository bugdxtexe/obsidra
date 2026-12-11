package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	actool "obsidra-sdk/tool"
)

func fakeNamedTool(name string, readOnly bool) actool.CoreTool {
	spec := actool.Spec{
		Name: name, Description: name, Schema: obj(nil),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	}
	if readOnly {
		spec.ReadOnly = func(json.RawMessage) bool { return true }
	}
	return actool.Build(spec)
}

// Subprobes inherit only an explicit allowlist (AG-12): graph writes,
// credential tools, and ingest tools must never reach a subprobe, however
// the parent's tool list evolves.
func TestSubprobeToolsAllowlistExcludesWrites(t *testing.T) {
	base := []actool.CoreTool{
		fakeNamedTool("record_capability", false),
		fakeNamedTool("insert_assets", false),
		fakeNamedTool("obsidra_test_account", false),
		fakeNamedTool("record_fact", false),
		fakeNamedTool("ingest_nmap_xml", false),
		fakeNamedTool("record_chain_checkpoint", false),
		fakeNamedTool("propose_hypothesis", false),
		fakeNamedTool("admit_learning", false),
		fakeNamedTool("oob_create", false),
		fakeNamedTool("map_surface", false),
		fakeNamedTool("spawn_subprobe", false),
		fakeNamedTool("analyze_image", true),
		fakeNamedTool("some_future_write_tool", false),
		fakeNamedTool("Bash", false),
		fakeNamedTool("Read", true),
		fakeNamedTool("node_detail", true),
		fakeNamedTool("traffic_search", true),
		fakeNamedTool("traffic_get", true),
		fakeNamedTool("hunt_memory", true),
		fakeNamedTool("recall_learnings", true),
		fakeNamedTool("oob_hits", true),
		fakeNamedTool("list_assets", true),
	}
	got := map[string]bool{}
	for _, tool := range subprobeTools(base) {
		got[tool.Name()] = true
	}
	for _, banned := range []string{
		"record_capability", "insert_assets", "obsidra_test_account", "record_fact",
		"ingest_nmap_xml", "record_chain_checkpoint", "propose_hypothesis",
		"admit_learning", "oob_create", "map_surface", "spawn_subprobe",
		"analyze_image", "some_future_write_tool",
	} {
		if got[banned] {
			t.Fatalf("subprobe allowlist leaked banned tool %q", banned)
		}
	}
	for _, want := range []string{"Bash", "Read", "node_detail", "traffic_search", "traffic_get", "hunt_memory", "oob_hits", "list_assets"} {
		if !got[want] {
			t.Fatalf("subprobe allowlist dropped needed read tool %q (kept %v)", want, got)
		}
	}
}

// spawn_subprobe itself runs a shell sub-agent, so it must not claim to be
// read-only (AG-12 honesty): schedulers that serialize or batch by
// IsReadOnly would otherwise treat it as a harmless read.
func TestSpawnSubprobeIsNotReadOnly(t *testing.T) {
	tool := NewSubprobeTool(func(context.Context, string, time.Duration) (string, error) { return "", nil })
	if tool.IsReadOnly(json.RawMessage(`{"task":"x"}`)) {
		t.Fatal("spawn_subprobe claims read-only but runs a shell sub-agent")
	}
}
