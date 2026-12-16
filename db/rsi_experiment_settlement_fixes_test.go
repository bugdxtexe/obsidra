package db

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestSlice4F1SettlementThroughProductionPaths(t *testing.T) {
	d := openScratchDB(t, "_rsi_s4_settle_it")
	ctx := context.Background()
	task, err := d.CreateTask("settle paths", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(task.ExplorationID)
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 10, MaxCostUSD: 10}, "operator", ""); err != nil {
		t.Fatal(err)
	}
	payload := func(summary string) map[string]any {
		p := rsiStructuredIntentPayload(summary, 100, []int64{1})
		p["experiment"].(map[string]any)["cost_estimate_usd"] = 0.5
		return p
	}
	// 1) Worker completion via ClaimIntentToken + SettleIntentClaim("done").
	idDone, err := st.AddIntent(payload("settle via claim done"), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.ClaimIntentToken(idDone, "work#1")
	if err != nil || tok == "" {
		t.Fatalf("claim token = %q err=%v", tok, err)
	}
	if err := st.SettleIntentClaim(idDone, tok, "done"); err != nil {
		t.Fatalf("settle claim done: %v", err)
	}
	out, _ := d.GetExperimentOutcome(ctx, idDone)
	if out == nil || out.Status != "settled" || out.ActualCostUSD != 0.5 {
		t.Fatalf("outcome after SettleIntentClaim(done) = %+v", out)
	}
	var consumed int
	_ = d.QueryRow(`SELECT count(*) FROM budget_reservations WHERE intent_id=$1 AND state='consumed'`, idDone).Scan(&consumed)
	if consumed != 2 {
		t.Fatalf("consumed reservations after done = %d, want 2 (intent+cost)", consumed)
	}
	// 2) SettleIntentClaimBlocked: outcome settled with 0 actual cost, reservations released.
	idBlocked, err := st.AddIntent(payload("settle via claim blocked"), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	tokB, _ := st.ClaimIntentToken(idBlocked, "work#2")
	if err := st.SettleIntentClaimBlocked(idBlocked, tokB, "waf blocked"); err != nil {
		t.Fatalf("settle claim blocked: %v", err)
	}
	outB, _ := d.GetExperimentOutcome(ctx, idBlocked)
	if outB == nil || outB.ActualCostUSD != 0 {
		t.Fatalf("blocked outcome = %+v, want actual cost 0", outB)
	}
	var released int
	_ = d.QueryRow(`SELECT count(*) FROM budget_reservations WHERE intent_id=$1 AND state='released'`, idBlocked).Scan(&released)
	if released != 2 {
		t.Fatalf("released reservations after blocked = %d, want 2", released)
	}
	// 3) StopOpenIntents settles open intents.
	idStop, err := st.AddIntent(payload("settle via stop open"), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := st.StopOpenIntents("task stopped"); err != nil || n != 1 {
		t.Fatalf("stop open intents = %d err=%v", n, err)
	}
	if outS, _ := d.GetExperimentOutcome(ctx, idStop); outS == nil || outS.ActualCostUSD != 0 {
		t.Fatalf("stopped outcome = %+v", outS)
	}
	// 4) SoftDeleteIntent settles (actual cost 0, reservations released).
	idDel, err := st.AddIntent(payload("settle via soft delete"), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SoftDeleteIntent(idDel, "cleanup"); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if outD, _ := d.GetExperimentOutcome(ctx, idDel); outD == nil || outD.ActualCostUSD != 0 {
		t.Fatalf("soft-deleted outcome = %+v", outD)
	}
	// 5) CancelIntent releases reservations before physical delete (no orphaned reserved rows).
	idCancel, err := st.AddIntent(payload("settle via cancel"), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CancelIntent(idCancel); err != nil {
		t.Fatalf("cancel intent: %v", err)
	}
	var orphanReserved int
	_ = d.QueryRow(`SELECT count(*) FROM budget_reservations WHERE task_id=$1 AND state='reserved' AND intent_id IS NULL`, task.ID).Scan(&orphanReserved)
	if orphanReserved != 0 {
		t.Fatalf("cancel left %d orphaned reserved reservations", orphanReserved)
	}
}

func TestSlice4F2F3F4F5F8BudgetAndExperimentHardening(t *testing.T) {
	d := openScratchDB(t, "_rsi_s4_hardening_it")
	ctx := context.Background()
	task, err := d.CreateTask("hardening budgets", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(task.ExplorationID)
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxCostUSD: 1.0}, "operator", ""); err != nil {
		t.Fatal(err)
	}
	// F2: cost cap requires an explicit cost estimate before any write.
	legacy := map[string]any{"summary": "legacy intent without estimate", "vuln_class": "idor"}
	if _, err := st.AddIntent(legacy, 5, nil, "planner"); err == nil || !strings.Contains(err.Error(), "cost_estimate_usd is required") {
		t.Fatalf("cost-capped AddIntent without estimate err = %v", err)
	}
	var n int
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&n)
	if n != 0 {
		t.Fatalf("refused cost-capped intent wrote %d nodes", n)
	}
	// Structured estimate within cap accepted and reserved.
	p := rsiStructuredIntentPayload("cost estimate intent", 0, []int64{1})
	p["experiment"].(map[string]any)["cost_estimate_usd"] = 0.4
	if _, err := st.AddIntent(p, 5, nil, "planner"); err != nil {
		t.Fatalf("within-cap intent: %v", err)
	}
	// F2: experiment max_tool_calls cap rejected (not silently bypassed).
	badCap := rsiStructuredIntentPayload("tool cap experiment", 0, []int64{1})
	badCap["experiment"].(map[string]any)["budget"] = map[string]any{"max_tool_calls": 2}
	if _, err := PrepareIntentExperimentPayload(badCap, true, false); err == nil || !strings.Contains(err.Error(), "max_tool_calls") {
		t.Fatalf("experiment max_tool_calls err = %v", err)
	}
	// F2: goal cap applies to intents without explicit goal_id (single open goal attribution).
	task2, _ := d.CreateTask("goal attribution", "goal", nil, 0, 0)
	st2 := d.Exploration(task2.ExplorationID)
	if _, err := st2.AddNode(KindGoal, map[string]any{"text": "capped goal", "budget_max_intents": 1}, 0, "open", "planner", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task2.ID, MaxIntents: 10}, "operator", ""); err != nil {
		t.Fatal(err)
	}
	p2 := rsiStructuredIntentPayload("goal one", 0, []int64{1})
	if _, err := st2.AddIntent(p2, 5, nil, "planner"); err != nil {
		t.Fatalf("first attributed goal intent: %v", err)
	}
	_, err = st2.AddIntent(rsiStructuredIntentPayload("goal two", 0, []int64{1}), 5, nil, "planner")
	var be *BudgetExhaustedError
	if !errors.As(err, &be) || be.Scope != "goal" {
		t.Fatalf("second attributed goal intent err = %v, want goal budget_exhausted", err)
	}
	// F3: empty competing array with alternatives and duplicate ids are refused.
	alt := rsiStructuredIntentPayload("alternatives empty", 0, []int64{})
	if _, err := PrepareIntentExperimentPayload(alt, true, true); err == nil {
		t.Fatal("empty competing list accepted with alternatives")
	}
	dup := rsiStructuredIntentPayload("duplicates", 0, []int64{1, 1})
	if _, err := PrepareIntentExperimentPayload(dup, true, false); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate competing ids err = %v", err)
	}
	// F4: pre-v66-shaped rows without legacy flag are listed and flagged legacy.
	raw := `{"summary":"pre v66 intent","vuln_class":"xss"}`
	var oldID int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin) VALUES($1,'intent',$2,5,'open','planner') RETURNING id`, task.ExplorationID, raw).Scan(&oldID); err != nil {
		t.Fatal(err)
	}
	list, _, err := d.ListExperimentIntents(ctx, task.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundOld := false
	for _, it := range list {
		if it.IntentID == oldID {
			foundOld = true
			if !it.LegacyUnstructured {
				t.Fatalf("pre-v66 intent not flagged legacy: %+v", it)
			}
		}
	}
	if !foundOld {
		t.Fatalf("pre-v66 intent missing from experiment list: %+v", list)
	}
	// F8: status filter applied before LIMIT (settled older row not hidden by pending newer rows).
	task3, _ := d.CreateTask("status pagination", "goal", nil, 0, 0)
	st3 := d.Exploration(task3.ExplorationID)
	for i := 0; i < 3; i++ {
		id, err := st3.AddIntent(rsiStructuredIntentPayload("pagination intent", 0, []int64{1}), 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if err := st3.SetNodeState(id, "done"); err != nil {
				t.Fatal(err)
			}
			items, hasMore, err := d.ListExperimentIntentsByStatus(ctx, task3.ID, "settled", 1, 0)
			if err != nil || len(items) != 1 || items[0].IntentID != id || hasMore {
				t.Fatalf("settled status page = %+v hasMore=%v err=%v", items, hasMore, err)
			}
		}
	}
}
