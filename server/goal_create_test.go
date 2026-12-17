package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"obsidra/agent"
	"obsidra/db"
)

type goalCreateFixture struct {
	t   *testing.T
	m   *Manager
	h   http.Handler
	tok string
}

func newGoalCreateFixture(t *testing.T) *goalCreateFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newLiveServer(t, m, td, td, td)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &goalCreateFixture{t: t, m: m, h: s.Handler(), tok: tok}
}

func (f *goalCreateFixture) post(path string, body any) (int, map[string]any) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+f.tok)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (f *goalCreateFixture) goals(expID int64) []*db.Node {
	f.t.Helper()
	var goals []*db.Node
	var err error
	// Seeding is async and (with a provider configured) first attempts an
	// LLM decomposition before the deterministic fallback write, which can
	// take well over 3s on a dev DB with a real profile. Poll up to 30s.
	for i := 0; i < 300; i++ {
		goals, err = f.m.pg.Exploration(expID).ListByKind("goal", 10)
		if err == nil && len(goals) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		f.t.Fatalf("list goals: %v", err)
	}
	return goals
}

func goalText(node *db.Node) string {
	var payload struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(node.Payload, &payload)
	return payload.Text
}

func TestCreateTaskRequiresDescriptionOrGoal(t *testing.T) {
	f := newGoalCreateFixture(t)
	code, out := f.post("/api/tasks", map[string]string{"description": ""})
	if code != http.StatusBadRequest {
		t.Fatalf("empty create = %d (%v), want 400", code, out)
	}
	code, out = f.post("/api/tasks", map[string]string{"description": "acme.test"})
	if code != http.StatusCreated {
		t.Fatalf("description-only create = %d (%v), want 201 (server stays permissive; UI requires the goal)", code, out)
	}
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM tasks WHERE id = $1`, out["id"].(string)) })
}

func TestCreateTaskWithProvidedGoalFallsBackToGoalNode(t *testing.T) {
	f := newGoalCreateFixture(t)
	const goal = "Find IDOR in https://acme.test/login and prove it with a working PoC request-response pair"
	code, out := f.post("/api/tasks", map[string]string{"description": "acme.test", "goal": goal})
	if code != http.StatusCreated {
		t.Fatalf("create = %d (%v)", code, out)
	}
	expID := int64(out["exploration_id"].(float64))
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM tasks WHERE id = $1`, out["id"].(string)) })
	goals := f.goals(expID)
	if len(goals) == 0 {
		t.Fatal("no goal nodes for a provided goal")
	}
	for _, node := range goals {
		if goalText(node) == goal {
			return
		}
	}
	t.Fatalf("provided goal %q not stored; got %q", goal, goalText(goals[0]))
}

// A prose description whose derivation fails must still end with a goal ON THE ROW
// (backfilled), not only as a node: readers/UI use tasks.goal.

// TestCreateTaskGoalOnlyStoresStructuredGoal: with no description at all, an explicit
// goal is preserved verbatim AND gets actionable fields (target/success criterion/budget)
// instead of raw prose.
func TestCreateTaskGoalOnlyStoresStructuredGoal(t *testing.T) {
	f := newGoalCreateFixture(t)
	const goal = "Prove IDOR on https://acme.test/api/orders by reading another user's order"
	code, out := f.post("/api/tasks", map[string]string{"goal": goal})
	if code != http.StatusCreated {
		t.Fatalf("create = %d (%v)", code, out)
	}
	expID := int64(out["exploration_id"].(float64))
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM tasks WHERE id = $1`, out["id"].(string)) })
	goals := f.goals(expID)
	if len(goals) != 1 {
		t.Fatalf("goal nodes = %d, want 1", len(goals))
	}
	node := goals[0]
	if goalText(node) != goal {
		t.Fatalf("goal text = %q, want operator text preserved", goalText(node))
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["success_criteria"] == nil || payload["budget_max_intents"] == nil {
		t.Fatalf("structured fields missing: %v", payload)
	}
	targets, _ := payload["target"].([]any)
	if len(targets) == 0 || targets[0] != "acme.test/api" {
		t.Fatalf("target = %v, want acme.test/api", payload["target"])
	}
}

// TestCreateTaskTargetOnlyUsesDefaultHuntGoal: a target-only task (no description prose)
// must fall back to the canonical hunt goal, not to derived or empty goals.
func TestCreateTaskTargetOnlyUsesDefaultHuntGoal(t *testing.T) {
	f := newGoalCreateFixture(t)
	code, out := f.post("/api/tasks", map[string]string{"description": "https://acme.test"})
	if code != http.StatusCreated {
		t.Fatalf("create = %d (%v)", code, out)
	}
	expID := int64(out["exploration_id"].(float64))
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM tasks WHERE id = $1`, out["id"].(string)) })
	goals := f.goals(expID)
	if len(goals) != 1 {
		t.Fatalf("goal nodes = %d, want 1", len(goals))
	}
	if got := goalText(goals[0]); got != agent.DefaultHuntGoal {
		t.Fatalf("target-only fallback goal = %q, want the default hunt goal", got)
	}
	var payload map[string]any
	if err := json.Unmarshal(goals[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["success_criteria"] != agent.DefaultHuntSuccessCriteria {
		t.Fatalf("default hunt goal lacks structured fields: %v", payload)
	}
	if v, ok := payload["budget_max_intents"]; ok && v != nil {
		t.Fatalf("default open-ended hunt goal must not carry an intent cap, got %v", v)
	}
}
