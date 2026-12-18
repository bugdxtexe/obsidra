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
	"obsidra/goalspec"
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
	if payload["goal_mode"] != "finite" {
		t.Fatalf("goal_mode = %v, want finite for a concrete deliverable", payload["goal_mode"])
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
	if payload["goal_mode"] != "open_ended" {
		t.Fatalf("goal_mode = %v, want open_ended for the default hunt goal", payload["goal_mode"])
	}
}

// TestStructuredFallbackGoalSetsGoalMode: the deterministic fallback must stamp
// an explicit goal_mode instead of leaving it to wording inference. Exhaustive
// wording is open_ended (and drops the finite intent cap); finite and negated
// wording stay finite and keep their budget. Capture objectives stay finite.
func TestGoalStructuredFallbackSetsGoalMode(t *testing.T) {
	cases := []struct {
		name       string
		text       string
		wantMode   string
		wantBudget bool
	}{
		{"default hunt goal", agent.DefaultHuntGoal, "open_ended", false},
		{"find all exploitable wording", "Find all exploitable vulnerabilities across acme.test", "open_ended", false},
		{"as many as possible wording", "Find as many RCE vulnerabilities as possible", "open_ended", false},
		{"negated as many wording", "Do not hunt for as many issues as possible; verify the IDOR on acme.test", "finite", true},
		{"finite deliverable", "Prove IDOR on https://acme.test/api/orders by reading another user's order", "finite", true},
		{"capture objective", "Capture as many flags as possible", "finite", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := structuredFallbackGoal(tc.text, "fallback")
			if payload["goal_mode"] != tc.wantMode {
				t.Fatalf("goal_mode = %v, want %q (payload %v)", payload["goal_mode"], tc.wantMode, payload)
			}
			_, hasBudget := payload["budget_max_intents"]
			if hasBudget != tc.wantBudget {
				t.Fatalf("budget_max_intents present = %v, want %v (payload %v)", hasBudget, tc.wantBudget, payload)
			}
		})
	}
}

// TestGoalDescriptionDerivedPayloadCarriesMode: description-derived fallback
// goals must carry an explicit goal_mode too. A finite derived goal keeps its
// budget cap; an open-ended derivation (exhaustive operator description) drops
// the finite intent cap and uses the exhaustion success criterion.
func TestGoalDescriptionDerivedPayloadCarriesMode(t *testing.T) {
	draft := goalspec.Draft{
		Text:             "On acme.test, demonstrate and reproduce at least one exploitable vulnerability.",
		Target:           []string{"acme.test"},
		SuccessCriteria:  "A verified finding on acme.test reproduced with recorded traffic and demonstrated impact",
		ProofRequired:    "reproducible PoC with recorded HTTP evidence",
		BudgetMaxIntents: 12,
	}
	finite := descriptionDerivedGoalPayload(draft, agent.GoalModeFinite)
	if finite["goal_mode"] != "finite" {
		t.Fatalf("finite description-derived goal_mode = %v, want finite", finite["goal_mode"])
	}
	if finite["budget_max_intents"] == nil {
		t.Fatalf("finite description-derived goal lost its budget cap: %v", finite)
	}
	if finite["success_criteria"] != draft.SuccessCriteria {
		t.Fatalf("finite description-derived success_criteria changed: %v", finite["success_criteria"])
	}

	open := descriptionDerivedGoalPayload(draft, agent.GoalModeOpenEnded)
	if open["goal_mode"] != "open_ended" {
		t.Fatalf("open-ended description-derived goal_mode = %v, want open_ended", open["goal_mode"])
	}
	if v, ok := open["budget_max_intents"]; ok && v != nil {
		t.Fatalf("open-ended description-derived goal must not carry an intent cap, got %v", v)
	}
	if open["success_criteria"] != agent.DefaultHuntSuccessCriteria {
		t.Fatalf("open-ended description-derived goal must use the exhaustion criterion, got %v", open["success_criteria"])
	}
}
