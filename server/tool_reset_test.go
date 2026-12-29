package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestToolResetRegistryCoversEveryCodeSystemTool(t *testing.T) {
	e := newInsightEnv(t)
	defs := e.s.allSystemToolDefinitions()
	if len(defs) != 155 {
		t.Fatalf("code system tool definitions = %d, want 155", len(defs))
	}
	agents, err := e.pg.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	live := map[string]bool{}
	for _, a := range agents {
		live[a.Key] = true
	}
	for key := range defs {
		defaults, ok := toolResetAgents[key]
		if !ok {
			t.Errorf("code tool %q has no registered reset default", key)
			continue
		}
		for _, a := range defaults {
			if !live[a] {
				t.Errorf("tool %q default references missing agent %q", key, a)
			}
		}
	}
	for key := range toolResetAgents {
		if _, ok := defs[key]; !ok {
			t.Errorf("reset default %q has no code definition", key)
		}
	}
}

func TestPgResetToolRestoresNonOrchestrationDefaults(t *testing.T) {
	e := newInsightEnv(t)
	for _, tc := range []struct {
		key      string
		expected []string
	}{
		{"browser_session", []string{"triager", "planner", "worker"}},
		{"wide_scope_triage", []string{"worker", "planner", "recon_hunter"}},
		{"js_pipeline", []string{"worker", "planner"}},
	} {
		original, err := e.pg.GetTool(tc.key)
		if err != nil || original == nil {
			t.Fatalf("tool %q row: %v", tc.key, err)
		}
		t.Cleanup(func() {
			_ = e.pg.UpsertToolForce(original.Key, original.Description, original.Schema, mustJSON(original.Agents))
		})
		if err := e.pg.UpdateTool(tc.key, "EDITED DESCRIPTION", json.RawMessage(`{"type":"object","properties":{}}`), mustJSON([]string{"auto"}), true); err != nil {
			t.Fatalf("corrupt %q: %v", tc.key, err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/tools/"+tc.key+"/reset", nil)
		req.SetPathValue("key", tc.key)
		rec := httptest.NewRecorder()
		e.s.pgResetTool(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("reset %q = %d (%s)", tc.key, rec.Code, rec.Body.String())
		}
		row, err := e.pg.GetTool(tc.key)
		if err != nil || row == nil {
			t.Fatalf("reload %q: %v", tc.key, err)
		}
		def := e.s.allSystemToolDefinitions()[tc.key]
		if row.Description != def.Desc {
			t.Errorf("%s description not restored to code default", tc.key)
		}
		if len(row.Schema) == 0 || string(row.Schema) == `{"type":"object","properties":{}}` {
			t.Errorf("%s schema not restored to code default", tc.key)
		}
		if !reflect.DeepEqual(row.Agents, tc.expected) {
			t.Errorf("%s agents = %v, want %v", tc.key, row.Agents, tc.expected)
		}
	}
}
