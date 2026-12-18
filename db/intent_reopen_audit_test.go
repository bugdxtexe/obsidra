package db

import (
	"context"
	"errors"
	"testing"
)

// OPS-01 regression: reopening a blocked/exhausted/stopped intent must re-establish
// its budget reservation (intent unit + experiment cost estimate) under the per-task
// advisory lock, rather than leaving its released reservation uncounted.
func TestReopenIntentReestablishesReservationAndRejectsOverspend(t *testing.T) {
	d := openScratchDB(t, "_audit_reopen_budget_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit reopen budget", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 10, MaxCostUSD: 2.0}, "operator", "cost cap 2"); err != nil {
		t.Fatal(err)
	}
	mk := func(name string) map[string]any {
		p := rsiStructuredIntentPayload(name, 100, []int64{1})
		p["experiment"].(map[string]any)["cost_estimate_usd"] = 1.5
		return p
	}
	aID, err := store.AddIntent(mk("experiment A"), 5, nil, "planner")
	if err != nil {
		t.Fatalf("intent A: %v", err)
	}
	if usage, _ := d.BudgetUsageForTask(ctx, task.ID); usage.UsedCostUSD != 1.5 || usage.UsedIntents != 1 {
		t.Fatalf("after A reserved: used_cost=%v used_intents=%v, want 1.5/1", usage.UsedCostUSD, usage.UsedIntents)
	}
	if err := store.SetIntentState(aID, "blocked"); err != nil {
		t.Fatal(err)
	}
	if usage, _ := d.BudgetUsageForTask(ctx, task.ID); usage.UsedCostUSD != 0 || usage.UsedIntents != 1 {
		// max_intents counts the existing intent even after its reservations are
		// released (unbacked-intent fallback); only its cost estimate is freed.
		t.Fatalf("after A blocked: used_cost=%v used_intents=%v, want released cost 1.5->0 with intent still counted 1", usage.UsedCostUSD, usage.UsedIntents)
	}
	reopened, err := store.ReopenIntent(aID)
	if err != nil || !reopened {
		t.Fatalf("reopen A: reopened=%v err=%v", reopened, err)
	}
	usage3, err := d.BudgetUsageForTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if usage3.UsedCostUSD != 1.5 || usage3.UsedIntents != 1 || usage3.Exhausted {
		t.Fatalf("after A reopened: used_cost=%v used_intents=%v exhausted=%v, want 1.5/1/false", usage3.UsedCostUSD, usage3.UsedIntents, usage3.Exhausted)
	}
	// Reopening an already-open intent is a no-op and must not reserve a second time.
	again, err := store.ReopenIntent(aID)
	if err != nil || again {
		t.Fatalf("second reopen A: reopened=%v err=%v, want false/nil", again, err)
	}
	if usage, _ := d.BudgetUsageForTask(ctx, task.ID); usage.UsedCostUSD != 1.5 {
		t.Fatalf("repeat reopen changed used_cost to %v", usage.UsedCostUSD)
	}
	// B would make live exposure 3.0 > cap 2.0; reopening A restored the cap.
	var be *BudgetExhaustedError
	if _, err := store.AddIntent(mk("experiment B"), 5, nil, "planner"); !errors.Is(err, ErrBudgetExhausted) || !errors.As(err, &be) || be.Scope != "task" {
		t.Fatalf("adding B after reopened A err=%v, want task budget_exhausted", err)
	}
	if usage, _ := d.BudgetUsageForTask(ctx, task.ID); usage.UsedCostUSD != 1.5 {
		t.Fatalf("refused B changed used_cost: %v", usage.UsedCostUSD)
	}
	if err := store.SetIntentState(aID, "done"); err != nil {
		t.Fatal(err)
	}
	outcome, err := d.GetExperimentOutcome(ctx, aID)
	if err != nil || outcome == nil || outcome.ActualCostUSD != 1.5 {
		t.Fatalf("settled outcome=%+v err=%v, want actual cost 1.5", outcome, err)
	}
	if usage, _ := d.BudgetUsageForTask(ctx, task.ID); usage.UsedCostUSD != 1.5 {
		t.Fatalf("final used_cost=%v, want 1.5", usage.UsedCostUSD)
	}
}

// Automatic LLM-quota reopen (production path) must also restore the cost reservation.
func TestReopenIntentsByBlockedReasonReestablishesReservation(t *testing.T) {
	d := openScratchDB(t, "_audit_reopen_auto_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit reopen auto", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxCostUSD: 2.0}, "operator", "cost cap"); err != nil {
		t.Fatal(err)
	}
	p := rsiStructuredIntentPayload("quota blocked experiment", 100, []int64{1})
	p["experiment"].(map[string]any)["cost_estimate_usd"] = 1.5
	id, err := store.AddIntent(p, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(id, "blocked"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentTerminalReason(id, IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}
	n, err := store.ReopenIntentsByBlockedReason(IntentBlockedLLMQuota)
	if err != nil || n != 1 {
		t.Fatalf("ReopenIntentsByBlockedReason reopened=%d err=%v, want 1/nil", n, err)
	}
	u, err := d.BudgetUsageForTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u.UsedCostUSD != 1.5 || u.UsedIntents != 1 {
		t.Fatalf("usage after automatic LLM-quota reopen: used_cost=%v used_intents=%v, want 1.5/1", u.UsedCostUSD, u.UsedIntents)
	}
	node, err := store.GetNode(id)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("reopened node=%+v err=%v, want open", node, err)
	}
}

// The manual batch path (POST rerun-blocked) must restore each reopened intent's reservations.
func TestReopenBlockedIntentsRestoresReservations(t *testing.T) {
	d := openScratchDB(t, "_audit_reopen_batch_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit reopen batch", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxCostUSD: 4.0}, "operator", "cost cap 4"); err != nil {
		t.Fatal(err)
	}
	mk := func(name string) map[string]any {
		p := rsiStructuredIntentPayload(name, 100, []int64{1})
		p["experiment"].(map[string]any)["cost_estimate_usd"] = 1.5
		return p
	}
	aID, err := store.AddIntent(mk("batch A"), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	bID, err := store.AddIntent(mk("batch B"), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{aID, bID} {
		if err := store.SetIntentState(id, "blocked"); err != nil {
			t.Fatal(err)
		}
	}
	if usage, _ := d.BudgetUsageForTask(ctx, task.ID); usage.UsedCostUSD != 0 || usage.UsedIntents != 2 {
		t.Fatalf("blocked batch usage = cost %v intents %v, want cost 0 with 2 unbacked intents", usage.UsedCostUSD, usage.UsedIntents)
	}
	n, err := store.ReopenBlockedIntents()
	if err != nil || n != 2 {
		t.Fatalf("ReopenBlockedIntents reopened=%d err=%v, want 2/nil", n, err)
	}
	u, _ := d.BudgetUsageForTask(ctx, task.ID)
	if u.UsedCostUSD != 3.0 || u.UsedIntents != 2 {
		t.Fatalf("batch reopened usage: used_cost=%v used_intents=%v, want 3.0/2", u.UsedCostUSD, u.UsedIntents)
	}
}

// If the cap can no longer cover the intent, reopening is refused and the intent stays blocked
// with no partial reservation left behind.
func TestReopenIntentRefusedWhenCapCannotCover(t *testing.T) {
	d := openScratchDB(t, "_audit_reopen_refuse_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit reopen refuse", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxCostUSD: 2.0}, "operator", "cost cap 2"); err != nil {
		t.Fatal(err)
	}
	mk := func(name string) map[string]any {
		p := rsiStructuredIntentPayload(name, 100, []int64{1})
		p["experiment"].(map[string]any)["cost_estimate_usd"] = 1.5
		return p
	}
	aID, err := store.AddIntent(mk("refuse A"), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(aID, "blocked"); err != nil {
		t.Fatal(err)
	}
	bID, err := store.AddIntent(mk("refuse B"), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if bID == 0 {
		t.Fatal("B not created")
	}
	var be *BudgetExhaustedError
	reopened, err := store.ReopenIntent(aID)
	if reopened || !errors.Is(err, ErrBudgetExhausted) || !errors.As(err, &be) || be.Scope != "task" {
		t.Fatalf("reopen over cap: reopened=%v err=%v, want false/task budget_exhausted", reopened, err)
	}
	node, _ := store.GetNode(aID)
	if node == nil || node.State != "blocked" {
		t.Fatalf("refused intent state=%+v, want blocked", node)
	}
	u, _ := d.BudgetUsageForTask(ctx, task.ID)
	if u.UsedCostUSD != 1.5 || u.UsedIntents != 2 {
		t.Fatalf("usage after refused reopen: used_cost=%v used_intents=%v, want B cost only 1.5 and both intents counted 2", u.UsedCostUSD, u.UsedIntents)
	}
	var live int
	if err := d.QueryRow(`SELECT count(*) FROM budget_reservations WHERE intent_id=$1 AND state IN ('reserved','consumed')`, aID).Scan(&live); err != nil {
		t.Fatal(err)
	}
	if live != 0 {
		t.Fatalf("refused reopen left %d live reservations on A", live)
	}
}

// Reopening a goal-attributed intent must restore its cost reservation and keep the
// goal's lifetime intent cap enforced.
func TestReopenGoalIntentRestoresCostAndKeepsGoalCap(t *testing.T) {
	d := openScratchDB(t, "_audit_reopen_goal_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit reopen goal", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 10, MaxCostUSD: 2.0}, "operator", "intent cap"); err != nil {
		t.Fatal(err)
	}
	goalID, err := store.AddNode(KindGoal, map[string]any{"text": "goal with cap", "budget_max_intents": 1}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(name string) map[string]any {
		p := rsiStructuredIntentPayload(name, 0, []int64{1})
		p["goal_id"] = goalID
		p["experiment"].(map[string]any)["cost_estimate_usd"] = 1.5
		return p
	}
	g1, err := store.AddIntent(mk("goal intent one"), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(g1, "blocked"); err != nil {
		t.Fatal(err)
	}
	if usage, _ := d.BudgetUsageForTask(ctx, task.ID); usage.UsedCostUSD != 0 {
		t.Fatalf("blocked goal intent still reserves cost %v", usage.UsedCostUSD)
	}
	reopened, err := store.ReopenIntent(g1)
	if err != nil || !reopened {
		t.Fatalf("reopen goal-attributed intent: reopened=%v err=%v, want true/nil", reopened, err)
	}
	usage, err := d.BudgetUsageForTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.UsedCostUSD != 1.5 || usage.UsedIntents != 1 {
		t.Fatalf("usage after goal-attributed reopen: used_cost=%v used_intents=%v, want 1.5/1", usage.UsedCostUSD, usage.UsedIntents)
	}
	var be *BudgetExhaustedError
	if _, err := store.AddIntent(mk("goal intent two"), 5, nil, "planner"); !errors.Is(err, ErrBudgetExhausted) || !errors.As(err, &be) || be.Scope != "goal" {
		t.Fatalf("second goal intent err=%v, want goal budget_exhausted", err)
	}
}
