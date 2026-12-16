package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// Extended edge terminal causes are accepted through the planner's
// upsert_hypothesis close path and map to blocked (blocking) rather than
// refuted; unknown causes are refused. Risk-tier definitions stay advisory-only
// (no execution/scope gating helpers are consulted by the proof gate).
func TestUpsertHypothesisExtendedEdgeTerminalCauses(t *testing.T) {
	ts, d, task := rsiExperimentToolSet(t)
	ctx := context.Background()
	hid, err := d.ProposeHypothesis(ctx, db.Hypothesis{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "idor", ClaimSummary: "edge terminal cause hypothesis", Confidence: 0.4})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"id": hid, "status": "closed", "close_reason": "edge gateway blocked the request", "terminal_cause": "edge_gateway_error",
	})
	res, err := ts.upsertHypothesis().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("extended edge terminal cause refused: %s", res.Flatten())
	}
	h, err := d.GetHypothesis(ctx, hid)
	if err != nil || h.State != "blocked" || h.TerminalCause != "edge_gateway_error" {
		t.Fatalf("closed hypothesis = %+v err=%v", h, err)
	}
	// Unknown terminal cause is refused through the tool as well (no mutation).
	hid2, _ := d.ProposeHypothesis(ctx, db.Hypothesis{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "idor", ClaimSummary: "bad cause hypothesis", Confidence: 0.4})
	raw, _ = json.Marshal(map[string]any{"id": hid2, "status": "closed", "close_reason": "bad", "terminal_cause": "made_up_cause"})
	res, err = ts.upsertHypothesis().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "terminal_cause") {
		t.Fatalf("unknown terminal cause result = isError=%v text=%s", res.IsError, res.Flatten())
	}
	// Risk tiers remain advisory-only metadata: definitions carry Advisory=true.
	for _, def := range db.RiskTiers() {
		if !def.Advisory {
			t.Fatalf("risk tier %s not advisory-only: %+v", def.ID, def)
		}
	}
	// Edge result maps cleanly to the extended causes accepted above.
	edge := db.ClassifyEdge(db.EdgeInput{StatusCode: 502, Body: "bad gateway"})
	if edge.TerminalCause != "edge_gateway_error" || !strings.Contains(strings.Join(db.EdgeTerminalCauses, ","), edge.TerminalCause) {
		t.Fatalf("edge classification = %+v", edge)
	}
}
