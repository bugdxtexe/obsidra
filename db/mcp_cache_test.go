package db

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPToolCachePersistsSchemaAndFreshness(t *testing.T) {
	d := openScratchDB(t, "_mcp_cache_it")
	name := "cache-test-" + strings.ReplaceAll(t.Name(), "/", "-")
	if _, err := d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	m := &MCPServer{Name: name, Transport: "stdio", Command: "x", Enabled: true}
	id, err := d.SaveMCP(m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })

	schema := json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}}}`)
	if err := d.SaveMCPTools(id, []MCPTool{{Name: "tool_a", Description: "desc", Schema: schema}}); err != nil {
		t.Fatalf("SaveMCPTools: %v", err)
	}
	tools, err := d.MCPToolsDetailed(id)
	if err != nil || len(tools) != 1 {
		t.Fatalf("MCPToolsDetailed = %v (%v)", tools, err)
	}
	if canonical := canonicalJSONTest(tools[0].Schema); !strings.Contains(canonical, `"url"`) {
		t.Fatalf("cached schema lost: %s", tools[0].Schema)
	}
	if strings.TrimSpace(string(tools[0].Schema)) == "{}" {
		t.Fatalf("cached schema is empty: %s", tools[0].Schema)
	}
	servers, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	var got *MCPServer
	for _, s := range servers {
		if s.ID == id {
			got = s
		}
	}
	if got == nil || got.ToolsCheckedAt == nil || got.ToolsCheckError != "" {
		t.Fatalf("freshness after save = %+v", got)
	}
	firstChecked := *got.ToolsCheckedAt

	if err := d.MarkMCPToolsCheckError(id, "dial refused"); err != nil {
		t.Fatalf("MarkMCPToolsCheckError: %v", err)
	}
	servers, _ = d.ListMCP()
	for _, s := range servers {
		if s.ID == id {
			got = s
		}
	}
	if got == nil || got.ToolsCheckError != "dial refused" || got.ToolsCheckedAt == nil {
		t.Fatalf("error freshness = %+v", got)
	}
	toolsAfterErr, _ := d.MCPToolsDetailed(id)
	if len(toolsAfterErr) != 1 {
		t.Fatalf("failed check must preserve cached tools, got %d", len(toolsAfterErr))
	}

	if err := d.MarkMCPToolsChecked(id); err != nil {
		t.Fatalf("MarkMCPToolsChecked: %v", err)
	}
	servers, _ = d.ListMCP()
	for _, s := range servers {
		if s.ID == id {
			got = s
		}
	}
	if got == nil || got.ToolsCheckError != "" || got.ToolsCheckedAt == nil || got.ToolsCheckedAt.Before(firstChecked) {
		t.Fatalf("recovered freshness = %+v", got)
	}
}

func canonicalJSONTest(raw json.RawMessage) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	out, _ := json.Marshal(v)
	return string(out)
}
