package db

import (
	"context"
	"errors"
	"testing"
)

// A manual "deepen finding" follow-up is still an intent creation: it must
// consume the same task budget and carry its reservation so max_intents and
// later usage accounting cannot be bypassed through the operator endpoint.
func TestAddFindingFollowUpIntentRespectsTaskBudget(t *testing.T) {
	d := openScratchDB(t, "_followup_budget_it")
	ctx := context.Background()
	task, err := d.CreateTask("finding follow-up budget", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	findingNodeID, err := store.AddNode(KindFinding, map[string]any{"summary": "budgeted source"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, findingNodeID, "test", "source", SeverityHigh, "source", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 1}, "operator", "follow-up cap"); err != nil {
		t.Fatal(err)
	}
	audit := Activity{Worker: "system", Kind: "text", Summary: "Manual follow-up intent"}
	intentID, _, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "first budgeted follow-up", audit)
	if err != nil {
		t.Fatalf("first follow-up within budget: %v", err)
	}
	var reservations int
	if err := d.QueryRow(`SELECT count(*) FROM budget_reservations WHERE intent_id=$1 AND kind='intent' AND state='reserved'`, intentID).Scan(&reservations); err != nil {
		t.Fatal(err)
	}
	if reservations != 1 {
		t.Fatalf("follow-up reservation rows = %d, want 1", reservations)
	}
	var nodesBefore int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&nodesBefore); err != nil {
		t.Fatal(err)
	}
	_, _, err = store.AddFindingFollowUpIntent(findingID, findingNodeID, "second follow-up over budget", audit)
	if err == nil {
		t.Fatalf("second follow-up succeeded past max_intents=1")
	}
	var be *BudgetExhaustedError
	if !errors.As(err, &be) {
		t.Fatalf("second follow-up error = %v, want *BudgetExhaustedError", err)
	}
	if be.Kind != "intent" || be.Cap != 1 || be.Used < 1 {
		t.Fatalf("budget refusal = %+v", be)
	}
	var nodesAfter int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&nodesAfter); err != nil {
		t.Fatal(err)
	}
	if nodesAfter != nodesBefore {
		t.Fatalf("refused follow-up still created an intent: nodes %d -> %d", nodesBefore, nodesAfter)
	}
	usage, err := d.BudgetUsageForTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.UsedIntents != 1 || !usage.Exhausted {
		t.Fatalf("budget usage after follow-up = %+v", usage)
	}
}

// A task with a max_cost_usd cap cannot estimate a manual follow-up's cost.
// Rather than silently creating an unbudgeted intent, the endpoint fails closed
// (ErrExperimentInvalid -> HTTP 409); once the cost cap is removed the same
// follow-up succeeds and consumes the task's intent budget.
func TestAddFindingFollowUpIntentFailsClosedUnderCostCap(t *testing.T) {
	d := openScratchDB(t, "_followup_cost_cap_it")
	ctx := context.Background()
	task, err := d.CreateTask("finding follow-up cost cap", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	findingNodeID, err := store.AddNode(KindFinding, map[string]any{"summary": "cost-capped source"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, findingNodeID, "test", "source", SeverityHigh, "source", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxCostUSD: 10}, "operator", "cost cap"); err != nil {
		t.Fatal(err)
	}
	audit := Activity{Worker: "system", Kind: "text", Summary: "Manual follow-up intent"}
	if _, _, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "cost-capped follow-up", audit); !errors.Is(err, ErrExperimentInvalid) {
		t.Fatalf("follow-up under max_cost_usd err = %v, want ErrExperimentInvalid", err)
	}
	var nodes, reservations int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM budget_reservations WHERE task_id=$1`, task.ID).Scan(&reservations); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 || reservations != 0 {
		t.Fatalf("cost-cap refusal still wrote side effects: nodes=%d reservations=%d", nodes, reservations)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 1}, "operator", "remove cost cap"); err != nil {
		t.Fatal(err)
	}
	intentID, _, err := store.AddFindingFollowUpIntent(findingID, findingNodeID, "uncapped follow-up", audit)
	if err != nil || intentID <= 0 {
		t.Fatalf("follow-up after removing cost cap: intent=%d err=%v", intentID, err)
	}
}
