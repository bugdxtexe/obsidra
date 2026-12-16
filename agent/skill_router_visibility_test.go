package agent

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/db"
)

func TestFilterVisibleSkills(t *testing.T) {
	slugs := []string{"a", "b", "c"}
	if got := filterVisibleSkills(slugs, nil); len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("nil visible map must keep order, got %v", got)
	}
	got := filterVisibleSkills(slugs, map[string]bool{"a": true, "c": true})
	if len(got) != 2 || got[0] != "a" || got[1] != "c" {
		t.Fatalf("filtered = %v, want [a c]", got)
	}
	if got := filterVisibleSkills(slugs, map[string]bool{}); len(got) != 0 {
		t.Fatalf("empty non-nil visibility must filter everything, got %v", got)
	}
}

// Worker.SetVisibleSkills must distinguish "unrestricted" (nil) from
// "nothing enabled" (empty slice): disabled skills must not be auto-routed,
// while a failed/unavailable agent lookup keeps legacy unrestricted behavior.
func TestWorkerVisibleSkillsSemantics(t *testing.T) {
	w := NewWorker(nil, "test-model", t.TempDir(), nil, 1000, 1)
	if got := w.currentVisibleSkills(); got != nil {
		t.Fatalf("default worker must be unrestricted (nil), got %v", got)
	}
	w.SetVisibleSkills([]string{})
	if got := w.currentVisibleSkills(); got == nil || len(got) != 0 {
		t.Fatalf("empty enabled list must be a non-nil empty map, got %#v", got)
	}
	w.SetVisibleSkills([]string{"idor-playbook", "oauth-oidc"})
	got := w.currentVisibleSkills()
	if !got["idor-playbook"] || !got["oauth-oidc"] || len(got) != 2 {
		t.Fatalf("visible map = %v", got)
	}
	w.SetVisibleSkills(nil)
	if got := w.currentVisibleSkills(); got != nil {
		t.Fatalf("nil names must restore unrestricted, got %#v", got)
	}
}

func TestRouteWorkerSkillsBlockHonoursVisibility(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatal(err)
	}
	SetSkillRoot(root)
	t.Cleanup(func() { SetSkillRoot("") })

	payload, _ := json.Marshal(map[string]any{
		"summary": "Test cross-tenant BOLA on /v1/orders/{id}",
		"ev":      map[string]any{"class": "idor"},
	})
	intent := &db.Node{Payload: payload}

	// Nil visibility keeps the legacy unrestricted route.
	block := routeWorkerSkillsBlock(intent, nil)
	if !strings.Contains(block, "[Skill: auth-matrix-systematic]") {
		t.Fatalf("nil visibility must keep auto-routing the matched skill, got len=%d", len(block))
	}

	// Nothing enabled ⇒ no skill digest block at all.
	if disabled := routeWorkerSkillsBlock(intent, map[string]bool{}); disabled != "" {
		t.Fatalf("disabled skills must not be auto-routed, got %q", disabled[:min(len(disabled), 120)])
	}

	// Only the enabled slug renders.
	enabled := routeWorkerSkillsBlock(intent, map[string]bool{"auth-matrix-systematic": true})
	if !strings.Contains(enabled, "[Skill: auth-matrix-systematic]") {
		t.Fatalf("enabled skill must still route, got len=%d", len(enabled))
	}
	other := routeWorkerSkillsBlock(intent, map[string]bool{"oauth-oidc": true})
	if strings.Contains(other, "[Skill: auth-matrix-systematic]") {
		t.Fatalf("disabled matched skill leaked into block: %q", other[:min(len(other), 120)])
	}
}
