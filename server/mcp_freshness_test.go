package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

func findMCPServer(t *testing.T, pg *db.DB, id int64) *db.MCPServer {
	t.Helper()
	all, err := pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range all {
		if m.ID == id {
			return m
		}
	}
	return nil
}

func TestSameMCPToolSetDetectsSchemaAndDescriptionDrift(t *testing.T) {
	a := []db.MCPTool{{Name: "t", Description: "d", Schema: json.RawMessage(`{"type":"object","properties":{"a":{"type":"string"}}}`)}}
	b := []db.MCPTool{{Name: "t", Description: "d", Schema: json.RawMessage(`{"properties": {"a": {"type": "string"}}, "type": "object"}`)}}
	if !sameMCPToolSet(a, b) {
		t.Fatal("semantically identical schema with different JSON whitespace/order reported as drift")
	}
	schemaDrift := []db.MCPTool{{Name: "t", Description: "d", Schema: json.RawMessage(`{"type":"object","properties":{"b":{"type":"string"}}}`)}}
	if sameMCPToolSet(a, schemaDrift) {
		t.Fatal("schema-only drift not detected")
	}
	descDrift := []db.MCPTool{{Name: "t", Description: "changed", Schema: a[0].Schema}}
	if sameMCPToolSet(a, descDrift) {
		t.Fatal("description drift not detected")
	}
}

func TestSyncMCPToolCachePersistsSchemaAndFreshnessEvenWhenUnchanged(t *testing.T) {
	e := newInsightEnv(t)
	name := "fresh-test-" + strings.ReplaceAll(t.Name(), "/", "-")
	id, err := e.pg.SaveMCP(&db.MCPServer{Name: name, Transport: "stdio", Command: "x", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })
	m := findMCPServer(t, e.pg, id)
	ts := e.s.platformTools()
	if len(ts) == 0 {
		t.Fatal("platformTools returned no tools")
	}
	syncMCPToolCache(e.pg, m, ts)
	cached, err := e.pg.MCPToolsDetailed(id)
	if err != nil || len(cached) != len(ts) {
		t.Fatalf("cached tools = %d (%v), want %d", len(cached), err, len(ts))
	}
	for _, tool := range cached {
		if len(tool.Schema) == 0 || string(tool.Schema) == "{}" {
			t.Fatalf("cached tool %q schema empty: %q", tool.Name, tool.Schema)
		}
	}
	got := findMCPServer(t, e.pg, id)
	if got.ToolsCheckedAt == nil || got.ToolsCheckError != "" {
		t.Fatalf("freshness after sync = %+v", got)
	}

	// No-op sync must still stamp a fresh verification time when the previous
	// check is old (or absent).
	if _, err := e.pg.Exec(`UPDATE mcp_servers SET tools_checked_at=NULL WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	m = findMCPServer(t, e.pg, id)
	syncMCPToolCache(e.pg, m, ts)
	got = findMCPServer(t, e.pg, id)
	if got.ToolsCheckedAt == nil {
		t.Fatal("unchanged sync did not record verification freshness")
	}

	// Schema-only drift in the cache must be repaired by the next sync.
	drift := `{"type":"object","properties":{"drifted":{"type":"boolean"}}}`
	if _, err := e.pg.Exec(`UPDATE mcp_tools_cache SET schema=$2::jsonb WHERE server_id=$1 AND tool_name=$3`, id, drift, ts[0].Name()); err != nil {
		t.Fatal(err)
	}
	m = findMCPServer(t, e.pg, id)
	syncMCPToolCache(e.pg, m, ts)
	cached, _ = e.pg.MCPToolsDetailed(id)
	live := mcpToolCacheLive(ts)
	liveByName := make(map[string]db.MCPTool, len(live))
	for _, tool := range live {
		liveByName[tool.Name] = tool
	}
	for i := range cached {
		if cached[i].Name == ts[0].Name() {
			if canonicalJSON(cached[i].Schema) == canonicalJSON(json.RawMessage(drift)) {
				t.Fatalf("schema drift was not repaired: %s", cached[i].Schema)
			}
			want, ok := liveByName[cached[i].Name]
			if !ok {
				t.Fatalf("live tool %q not found in platform tool list", cached[i].Name)
			}
			if canonicalJSON(cached[i].Schema) != canonicalJSON(want.Schema) {
				t.Fatalf("restored schema = %s, want %s", cached[i].Schema, want.Schema)
			}
		}
	}
}

func TestDiscoverAndCacheMCPFailurePreservesCacheAndRecordsError(t *testing.T) {
	e := newInsightEnv(t)
	name := "fail-test-" + strings.ReplaceAll(t.Name(), "/", "-")
	id, err := e.pg.SaveMCP(&db.MCPServer{Name: name, Transport: "stdio", Command: "/nonexistent-obsidra-mcp-binary-xyz", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })
	// Seed a good cache first, as if from an earlier successful discovery.
	if err := e.pg.SaveMCPTools(id, []db.MCPTool{{Name: "kept", Description: "still here", Schema: json.RawMessage(`{"type":"object"}`)}}); err != nil {
		t.Fatal(err)
	}
	m := findMCPServer(t, e.pg, id)
	if derr := e.s.discoverAndCacheMCP(context.Background(), m); derr == nil {
		t.Fatal("discovery with nonexistent stdio command unexpectedly succeeded")
	}
	got := findMCPServer(t, e.pg, id)
	if got == nil || got.ToolsCheckError == "" || got.ToolsCheckedAt == nil {
		t.Fatalf("failed discovery freshness = %+v", got)
	}
	cached, err := e.pg.MCPToolsDetailed(id)
	if err != nil || len(cached) != 1 || cached[0].Name != "kept" {
		t.Fatalf("failed discovery altered last good cache: %v (%v)", cached, err)
	}
}

func TestMcpCacheStaleLogic(t *testing.T) {
	now := time.Now()
	recent := now.Add(-time.Hour)
	old := now.Add(-25 * time.Hour)
	if mcpCacheStale(&db.MCPServer{Enabled: true, ToolsCheckedAt: &recent}, now) {
		t.Fatal("recent verification reported stale")
	}
	if !mcpCacheStale(&db.MCPServer{Enabled: true, ToolsCheckedAt: &old}, now) {
		t.Fatal("old verification reported fresh")
	}
	if !mcpCacheStale(&db.MCPServer{Enabled: true, ToolsCheckedAt: nil}, now) {
		t.Fatal("never-verified server reported fresh")
	}
	if !mcpCacheStale(&db.MCPServer{Enabled: true, ToolsCheckedAt: &recent, ToolsCheckError: "failed"}, now) {
		t.Fatal("server with last-check error reported fresh")
	}
	if mcpCacheStale(&db.MCPServer{Enabled: false, ToolsCheckedAt: nil}, now) {
		t.Fatal("disabled server reported stale")
	}
}

func TestPgSaveMCPTriggersDiscoveryOnConfigChangeAndReenable(t *testing.T) {
	e := newInsightEnv(t)
	name := "save-test-" + strings.ReplaceAll(t.Name(), "/", "-")
	if _, err := e.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	save := func(body map[string]any) map[string]any {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/mcp", bytes.NewReader(raw))
		rec := httptest.NewRecorder()
		e.s.pgSaveMCP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("save mcp = %d (%s)", rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	out := save(map[string]any{"name": name, "transport": "stdio", "command": "/nonexistent-obsidra-a", "enabled": true})
	id := int64(out["id"].(float64))
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })
	got := findMCPServer(t, e.pg, id)
	if got == nil || got.ToolsCheckError == "" {
		t.Fatalf("create with broken command did not record discovery failure: %+v", got)
	}
	// Clear the error; a config-identical update while disabling must not re-discover.
	if _, err := e.pg.Exec(`UPDATE mcp_servers SET tools_check_error='' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	save(map[string]any{"id": id, "name": name, "transport": "stdio", "command": "/nonexistent-obsidra-a", "enabled": false})
	got = findMCPServer(t, e.pg, id)
	if got.ToolsCheckError != "" {
		t.Fatalf("disabling with unchanged config unexpectedly ran discovery: %+v", got)
	}
	// Re-enabling is a change and must trigger discovery (and record failure).
	save(map[string]any{"id": id, "name": name, "transport": "stdio", "command": "/nonexistent-obsidra-a", "enabled": true})
	got = findMCPServer(t, e.pg, id)
	if got.ToolsCheckError == "" {
		t.Fatalf("re-enable did not trigger discovery: %+v", got)
	}
}
