package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

func rsiExperimentToolSet(t *testing.T) (*ToolSet, *db.DB, *db.Task) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("rsi experiment agent test", "probe api.lab.local", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	return ts, d, task
}

func rsiAgentIntentPayload(summary string, experiment bool) map[string]any {
	p := map[string]any{"summary": summary, "vuln_class": "idor", "expected_payout_usd": 1000.0, "likelihood": 0.2, "cost_units": 1.0}
	if experiment {
		p["experiment"] = map[string]any{
			"expected_outcome": "cross-tenant response diff", "value_estimate_usd": 1000.0,
			"uncertainty_rationale": "tenant scoping unclear", "falsifiers": []any{"403 on foreign id"},
			"competing_hypothesis_ids": []any{1, 2, 3}, "uncertainty": 0.5,
		}
	}
	return p
}

func TestAddIntentPlannerRequiresExperimentFields(t *testing.T) {
	ts, _, task := rsiExperimentToolSet(t)
	ctx := context.Background()
	// Missing experiment on planner path: refused before any write.
	raw, _ := json.Marshal(rsiAgentIntentPayload("missing experiment planner intent", false))
	res, err := ts.addIntent().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "experiment metadata required") {
		t.Fatalf("planner missing experiment result: isError=%v text=%s", res.IsError, res.Flatten())
	}
	var intents int
	_ = ts.ts.DB().QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&intents)
	if intents != 0 {
		t.Fatalf("refused planner intent still wrote %d node(s)", intents)
	}
	// Missing falsifiers is also refused.
	bad := rsiAgentIntentPayload("bad falsifiers planner intent", true)
	bad["experiment"].(map[string]any)["falsifiers"] = []any{}
	raw, _ = json.Marshal(bad)
	res, err = ts.addIntent().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "falsifier") {
		t.Fatalf("bad falsifiers result: isError=%v text=%s", res.IsError, res.Flatten())
	}
	_ = ts.ts.DB().QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&intents)
	if intents != 0 {
		t.Fatalf("refused planner intent wrote %d node(s)", intents)
	}
}

func TestAddIntentLowYieldRequiresNegativeControl(t *testing.T) {
	ts, _, _ := rsiExperimentToolSet(t)
	ctx := context.Background()
	p := rsiAgentIntentPayload("Open redirect sweep on the login return parameter", true)
	p["vuln_class"] = "open-redirect"
	raw, _ := json.Marshal(p)
	res, err := ts.addIntent().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "negative_control") {
		t.Fatalf("low-yield planner intent without negative_control must be refused: isError=%v text=%s", res.IsError, res.Flatten())
	}
	p["experiment"].(map[string]any)["negative_control"] = "same login request with the return parameter removed returns 200 without a redirect"
	raw, _ = json.Marshal(p)
	res, err = ts.addIntent().Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("low-yield planner intent with negative_control must succeed: err=%v text=%s", err, res.Flatten())
	}
}

func TestAddIntentStructuredVOIAndLegacyFlagging(t *testing.T) {
	ts, d, task := rsiExperimentToolSet(t)
	ctx := context.Background()
	raw, _ := json.Marshal(rsiAgentIntentPayload("structured experiment intent", true))
	res, err := ts.addIntent().Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("structured add_intent: err=%v res=%s", err, res.Flatten())
	}
	var intentID int64
	var payloadRaw []byte
	var voiScore float64
	if err := d.QueryRow(`SELECT id, payload, voi_score FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' ORDER BY id DESC LIMIT 1`, task.ExplorationID).Scan(&intentID, &payloadRaw, &voiScore); err != nil {
		t.Fatalf("load structured intent: %v", err)
	}
	var payload map[string]any
	_ = json.Unmarshal(payloadRaw, &payload)
	ev, _ := payload["ev"].(map[string]any)
	if ev == nil || ev["voi_score"].(float64) != 315.46 || ev["distinguishing_power"].(float64) != 0.6309 || ev["total_score"].(float64) != 515.46 {
		t.Fatalf("structured ev payload = %#v", ev)
	}
	if voiScore != 315.46 {
		t.Fatalf("stored voi_score = %v", voiScore)
	}
	if _, ok := payload["experiment"].(map[string]any); !ok {
		t.Fatalf("experiment metadata missing from payload: %#v", payload)
	}
	if payload["legacy_unstructured"] == true {
		t.Fatal("structured intent flagged legacy")
	}

	// Legacy-shaped call from a non-planner legacy client: accepted + flagged, EV-only.
	legacyTS := NewToolSet(ts.ts, "worker")
	legacyTS.SetTaskID(task.ID)
	raw, _ = json.Marshal(rsiAgentIntentPayload("legacy unstructured intent", false))
	res, err = legacyTS.addIntent().Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("legacy add_intent refused: err=%v res=%s", err, res.Flatten())
	}
	var legacyID int64
	if err := d.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND payload->>'summary'='legacy unstructured intent'`, task.ExplorationID).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	var legacyPayloadRaw []byte
	var legacyVOI float64
	_ = d.QueryRow(`SELECT payload, voi_score FROM exploration_nodes WHERE id=$1`, legacyID).Scan(&legacyPayloadRaw, &legacyVOI)
	var legacyPayload map[string]any
	_ = json.Unmarshal(legacyPayloadRaw, &legacyPayload)
	if legacyPayload["legacy_unstructured"] != true || legacyVOI != 0 {
		t.Fatalf("legacy intent payload=%#v voi=%v", legacyPayload, legacyVOI)
	}
	// Frontier ranks structured (total 515.46) before legacy (EV 200).
	frontier, err := ts.ts.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(frontier) != 2 || frontier[0].ID != intentID || frontier[1].ID != legacyID {
		t.Fatalf("frontier order = %+v", frontier)
	}
}

func TestAddIntentBudgetRefusalAndGraphOverviewBudget(t *testing.T) {
	ts, d, task := rsiExperimentToolSet(t)
	ctx := context.Background()
	if _, err := d.SetTaskBudget(ctx, db.TaskBudget{TaskID: task.ID, MaxIntents: 1}, "operator", "cap one"); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rsiAgentIntentPayload("first within budget", true))
	res, err := ts.addIntent().Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("first add_intent: err=%v res=%s", err, res.Flatten())
	}
	// Second intent refused with structured budget_exhausted reason and no node.
	raw, _ = json.Marshal(rsiAgentIntentPayload("second over budget", true))
	res, err = ts.addIntent().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := res.Flatten()
	if !res.IsError || !strings.Contains(text, "budget_exhausted") || !strings.Contains(text, `"kind":"intent"`) || !strings.Contains(text, `"cap":1`) {
		t.Fatalf("over-budget result: isError=%v text=%s", res.IsError, text)
	}
	var intents int
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&intents)
	if intents != 1 {
		t.Fatalf("intent nodes after budget refusal = %d, want 1", intents)
	}
	// Graph overview exposes budget state/caps.
	ov := ts.graphOverviewData()
	budget, ok := ov["budget"].(map[string]any)
	if !ok || budget["configured"] != true || budget["max_intents"] != 1 || budget["used_intents"] != float64(1) || budget["exhausted"] != true {
		t.Fatalf("graph_overview budget = %#v", ov["budget"])
	}
	_ = fmt.Sprint(time.Now())
}
