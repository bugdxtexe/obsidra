package server

import (
	"context"
	"testing"
)

func TestTaskPreflightReportsActionableAccountAndOOBBlockers(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("test https://app.example.test for idor", "find vulnerabilities", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteTask(task.ID) })
	if err := f.pg.SetSetting("oob_public_url", ""); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	out := s.runTaskPreflight(context.Background(), task.ID)
	if ok, _ := out["ok"].(bool); ok {
		t.Fatalf("preflight reported ok with missing account/OOB capability: %+v", out)
	}
	blockers, _ := out["blockers"].([]map[string]any)
	components := map[string]bool{}
	for _, b := range blockers {
		if c, _ := b["component"].(string); c != "" {
			components[c] = true
		}
		if action, _ := b["action"].(string); action == "" {
			t.Fatalf("blocker has no action: %+v", b)
		}
	}
	if !components["account"] || !components["oob"] {
		t.Fatalf("preflight blockers = %+v, want account and oob components", blockers)
	}
	mobile, _ := out["mobile"].(map[string]any)
	if mobile["applicable"] != false {
		t.Fatalf("non-mobile task must not run mobile preflight: %+v", mobile)
	}
}
