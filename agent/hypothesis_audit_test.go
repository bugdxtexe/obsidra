package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// AG-7: a worker's propose_hypothesis must not set terminal states. Filing
// state=refuted directly bypassed the planner's exhaustion gate and marked
// the direction's coordinates tested task-wide in one call. Terminal
// states belong to upsert_hypothesis (planner, gated); propose accepts
// only non-terminal states and no terminal cause.
func TestProposeHypothesisRejectsTerminalStates(t *testing.T) {
	// A zero-value (non-nil) store passes the expOnly wrapper so handler
	// validation runs; the handler's own store check then produces the
	// task-context error for accepted states.
	ts := NewToolSet(&db.ExplorationStore{}, "worker")
	ts.SetTaskID(1)
	prop := findTool(ts.WorkerTools(), "propose_hypothesis")
	if prop == nil {
		t.Fatal("WorkerTools() missing propose_hypothesis")
	}
	for _, state := range []string{"refuted", "confirmed", "blocked"} {
		body, _ := json.Marshal(map[string]any{
			"vuln_class": "idor", "claim_summary": "cross-tenant invoice read",
			"state": state,
		})
		res, err := prop.Call(context.Background(), body, nil)
		if err != nil {
			t.Fatalf("state=%s: transport error: %v", state, err)
		}
		if !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "terminal") {
			t.Errorf("state=%q: propose_hypothesis must reject terminal states, got IsError=%v %q", state, res.IsError, res.Flatten())
		}
	}
	// A terminal cause on a non-terminal proposal is likewise a close
	// attempt wearing a propose costume.
	body, _ := json.Marshal(map[string]any{
		"vuln_class": "idor", "claim_summary": "cross-tenant invoice read",
		"state": "proposed", "terminal_cause": "clean_negative",
	})
	res, err := prop.Call(context.Background(), body, nil)
	if err != nil {
		t.Fatalf("terminal_cause: transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "terminal_cause") {
		t.Errorf("propose_hypothesis with terminal_cause must refuse, got IsError=%v %q", res.IsError, res.Flatten())
	}
	// Non-terminal states pass validation (and then hit the store check on
	// this nil-store ToolSet, proving the state itself was accepted).
	for _, state := range []string{"proposed", "testing", "queued", ""} {
		body, _ := json.Marshal(map[string]any{
			"vuln_class": "idor", "claim_summary": "cross-tenant invoice read",
			"state": state,
		})
		res, err := prop.Call(context.Background(), body, nil)
		if err != nil {
			t.Fatalf("state=%q: transport error: %v", state, err)
		}
		if !strings.Contains(res.Flatten(), "requires an active task") {
			t.Errorf("state=%q must pass state validation (reach the store check), got %q", state, res.Flatten())
		}
	}
	// The advertised schema must not offer terminal states either.
	raw, _ := json.Marshal(prop.InputSchema())
	if strings.Contains(string(raw), `"refuted"`) || strings.Contains(string(raw), `"confirmed"`) {
		t.Errorf("propose_hypothesis schema must not advertise terminal states, got: %s", raw)
	}
}
