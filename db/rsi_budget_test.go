package db

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestTaskBudgetCRUDAndAudit(t *testing.T) {
	d := openScratchDB(t, "_rsi_budget_crud_it")
	ctx := context.Background()
	task, err := d.CreateTask("budget crud", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Absent budget = unlimited; AddIntent remains unblocked and reserves nothing.
	if b, err := d.GetTaskBudget(ctx, task.ID); err != nil || b != nil {
		t.Fatalf("absent budget = %+v err=%v", b, err)
	}
	u, err := d.BudgetUsageForTask(ctx, task.ID)
	if err != nil || u.Configured || u.Exhausted {
		t.Fatalf("absent usage = %+v err=%v", u, err)
	}
	// Validate inputs.
	for _, bad := range []TaskBudget{
		{TaskID: task.ID, MaxIntents: -1},
		{TaskID: task.ID, MaxCostUSD: -0.01},
		{TaskID: task.ID, MaxToolCalls: -1},
		{TaskID: 0, MaxIntents: 1},
	} {
		if _, err := d.SetTaskBudget(ctx, bad, "operator", "bad"); !errors.Is(err, ErrBudgetInvalid) {
			t.Fatalf("bad budget %+v err = %v", bad, err)
		}
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: 99999999, MaxIntents: 1}, "operator", ""); !errors.Is(err, ErrBudgetInvalid) {
		t.Fatalf("missing task budget err = %v", err)
	}
	// F2 narrowing: caps without execution metering (tool calls / wall seconds)
	// are refused explicitly rather than silently bypassed.
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxToolCalls: 20}, "operator", ""); !errors.Is(err, ErrBudgetInvalid) {
		t.Fatalf("tool call cap accepted: %v", err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxWallSeconds: 60}, "operator", ""); !errors.Is(err, ErrBudgetInvalid) {
		t.Fatalf("wall cap accepted: %v", err)
	}
	set, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 10, MaxCostUSD: 5.5}, "operator", "initial budget")
	if err != nil || set.MaxIntents != 10 || set.MaxCostUSD != 5.5 || set.MaxToolCalls != 0 || set.MaxWallSeconds != 0 || set.UpdatedBy != "operator" {
		t.Fatalf("set budget = %+v err=%v", set, err)
	}
	got, _ := d.GetTaskBudget(ctx, task.ID)
	if got == nil || got.MaxIntents != 10 || got.MaxCostUSD != 5.5 {
		t.Fatalf("get budget = %+v", got)
	}
	u, _ = d.BudgetUsageForTask(ctx, task.ID)
	if !u.Configured || u.MaxIntents != 10 || u.UsedIntents != 0 || u.Exhausted {
		t.Fatalf("usage after set = %+v", u)
	}
	// Replacement updates caps; audit has two rows.
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 3}, "operator-2", "tighten"); err != nil {
		t.Fatal(err)
	}
	rows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "task", ObjectID: jsonNum(task.ID)})
	if err != nil || len(rows) != 2 || rows[0].Action != "task_budget.set" || rows[0].Actor != "operator-2" || rows[1].Actor != "operator" {
		t.Fatalf("budget audit rows = %+v err=%v", rows, err)
	}
}

func TestReserveBudgetCapsSettlementAndRefusal(t *testing.T) {
	d := openScratchDB(t, "_rsi_budget_reserve_it")
	ctx := context.Background()
	task, err := d.CreateTask("budget reserve", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 2, MaxCostUSD: 1.0}, "operator", "caps"); err != nil {
		t.Fatal(err)
	}
	// Reserve within caps.
	r1, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "intent", Reason: "intent"})
	if err != nil || r1.State != "reserved" || r1.Amount != 1 {
		t.Fatalf("r1 = %+v err=%v", r1, err)
	}
	r2, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "intent"})
	if err != nil {
		t.Fatalf("r2: %v", err)
	}
	// Third intent exceeds max_intents=2; refusal carries structured fields and adds no row.
	_, err = d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "intent"})
	var be *BudgetExhaustedError
	if !errors.Is(err, ErrBudgetExhausted) || !errors.As(err, &be) {
		t.Fatalf("third intent err = %v, want *BudgetExhaustedError", err)
	}
	if be.Kind != "intent" || be.Cap != 2 || be.Used != 2 || be.Requested != 1 || be.Scope != "task" {
		t.Fatalf("refusal fields = %+v", be)
	}
	var n int
	_ = d.QueryRow(`SELECT count(*) FROM budget_reservations WHERE task_id=$1`, task.ID).Scan(&n)
	if n != 2 {
		t.Fatalf("reservation rows after refusal = %d, want 2", n)
	}
	// Cost cap: reserve 0.6, then 0.5 fails with cost_usd cap 1.0.
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "cost_usd", Amount: 0.6}); err != nil {
		t.Fatalf("cost reserve: %v", err)
	}
	_, err = d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "cost_usd", Amount: 0.5})
	if !errors.Is(err, ErrBudgetExhausted) || !errors.As(err, &be) || be.Kind != "cost_usd" || be.Used != 0.6 || be.Requested != 0.5 {
		t.Fatalf("cost refusal = %v / %+v", err, be)
	}
	// Tool/wall reservations remain bookkeeping primitives (no task cap accepted);
	// they settle normally without enforcing execution caps.
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "tool_call"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "tool_call"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "wall_seconds", Amount: 30}); err != nil {
		t.Fatalf("wall reserve 30: %v", err)
	}
	// Settlement: consume with actual cost; usage moves from reserved to consumed.
	settled, err := d.SettleBudgetReservation(ctx, r1.ID, "consumed", nil, "done")
	if err != nil || settled.State != "consumed" || settled.SettledAt == nil {
		t.Fatalf("settle consumed = %+v err=%v", settled, err)
	}
	if _, err := d.SettleBudgetReservation(ctx, r1.ID, "released", nil, "again"); !errors.Is(err, ErrBudgetInvalid) {
		t.Fatalf("double settle err = %v", err)
	}
	released, err := d.SettleBudgetReservation(ctx, r2.ID, "released", nil, "failed")
	if err != nil || released.State != "released" {
		t.Fatalf("settle released = %+v err=%v", released, err)
	}
	// Released intent frees capacity: another intent reservation succeeds again.
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "intent"}); err != nil {
		t.Fatalf("reserve after release: %v", err)
	}
	sum, err := d.BudgetReservationSummaryForTask(ctx, task.ID)
	if err != nil || sum.IntentsConsumed != 1 || sum.IntentsReserved != 1 || sum.CostReserved != 0.6 || sum.ToolCallsReserved != 2 || sum.WallSecondsReserved != 30 {
		t.Fatalf("reservation summary = %+v err=%v", sum, err)
	}
	// Invalid kind/amount.
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "bogus"}); !errors.Is(err, ErrBudgetInvalid) {
		t.Fatalf("bogus kind err = %v", err)
	}
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "cost_usd", Amount: 0}); !errors.Is(err, ErrBudgetInvalid) {
		t.Fatalf("zero cost err = %v", err)
	}
}

func TestBudgetGoalAndPerIntentTighterCaps(t *testing.T) {
	d := openScratchDB(t, "_rsi_budget_tighter_it")
	ctx := context.Background()
	task, err := d.CreateTask("budget tighter", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 10}, "operator", ""); err != nil {
		t.Fatal(err)
	}
	// Goal-level cap 2 wins over task max_intents 10 (counted against this goal only).
	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddNode(KindGoal, map[string]any{"text": "capped goal", "budget_max_intents": 4}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, GoalID: goalID, Kind: "intent", GoalMaxIntents: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, GoalID: goalID, Kind: "intent", GoalMaxIntents: 2}); err != nil {
		t.Fatal(err)
	}
	_, err = d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, GoalID: goalID, Kind: "intent", GoalMaxIntents: 2})
	var be *BudgetExhaustedError
	if !errors.Is(err, ErrBudgetExhausted) || !errors.As(err, &be) || be.Scope != "goal" || be.Cap != 2 {
		t.Fatalf("goal cap refusal = %v / %+v", err, be)
	}
	// Per-intent cost cap 0.5: same intent 0.4 then 0.2 refused (scope intent); another intent 0.2 allowed.
	iid1, err := store.AddIntent(map[string]any{"summary": "per-intent cost probe one"}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("create probe intent 1: %v", err)
	}
	iid2, err := store.AddIntent(map[string]any{"summary": "per-intent cost probe two"}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("create probe intent 2: %v", err)
	}
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, IntentID: &iid1, Kind: "cost_usd", Amount: 0.4, Limits: BudgetLimits{MaxCostUSD: 0.5}}); err != nil {
		t.Fatalf("first per-intent cost: %v", err)
	}
	_, err = d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, IntentID: &iid1, Kind: "cost_usd", Amount: 0.2, Limits: BudgetLimits{MaxCostUSD: 0.5}})
	if !errors.Is(err, ErrBudgetExhausted) || !errors.As(err, &be) || be.Scope != "intent" || be.Cap != 0.5 || be.Used != 0.4 {
		t.Fatalf("per-intent refusal = %v / %+v", err, be)
	}
	if _, err := d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, IntentID: &iid2, Kind: "cost_usd", Amount: 0.2, Limits: BudgetLimits{MaxCostUSD: 0.5}}); err != nil {
		t.Fatalf("other intent cost: %v", err)
	}
}

func TestBudgetConcurrentReservationInvariant(t *testing.T) {
	d := openScratchDB(t, "_rsi_budget_race_it")
	ctx := context.Background()
	task, err := d.CreateTask("budget race", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 5}, "operator", ""); err != nil {
		t.Fatal(err)
	}
	const workers = 20
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = d.ReserveBudget(ctx, BudgetReservationRequest{TaskID: task.ID, Kind: "intent", Reason: "race"})
		}(i)
	}
	close(start)
	wg.Wait()
	ok, exhausted, other := 0, 0, 0
	for _, e := range errs {
		switch {
		case e == nil:
			ok++
		case errors.Is(e, ErrBudgetExhausted):
			exhausted++
		default:
			other++
		}
	}
	if ok != 5 || exhausted != 15 || other != 0 {
		t.Fatalf("concurrent reservations: ok=%d exhausted=%d other=%d errs=%v", ok, exhausted, other, errs)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM budget_reservations WHERE task_id=$1 AND kind='intent'`, task.ID).Scan(&count); err != nil || count != 5 {
		t.Fatalf("intent reservations = %d err=%v, want 5", count, err)
	}
}

func TestAddIntentEnforcesBudgetsAndPreExistingCounts(t *testing.T) {
	d := openScratchDB(t, "_rsi_budget_addintent_it")
	ctx := context.Background()
	task, err := d.CreateTask("budget addintent", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	// Pre-existing intents count against a budget configured later.
	if _, err := store.AddIntent(map[string]any{"summary": "pre one"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddIntent(map[string]any{"summary": "pre two"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 2}, "operator", ""); err != nil {
		t.Fatal(err)
	}
	_, err = store.AddIntent(rsiStructuredIntentPayload("over budget intent", 10, []int64{1}), 5, nil, "planner")
	var be *BudgetExhaustedError
	if !errors.Is(err, ErrBudgetExhausted) || !errors.As(err, &be) || be.Kind != "intent" {
		t.Fatalf("over-budget AddIntent err = %v, want BudgetExhaustedError", err)
	}
	// No intent node was created for the refused write.
	var count int
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&count)
	if count != 2 {
		t.Fatalf("intent nodes after refusal = %d, want 2", count)
	}
	// Raise intents cap; experiment cost estimate 1.5 exceeds max_cost_usd=1.0 -> refused before node.
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 10, MaxCostUSD: 1.0}, "operator", ""); err != nil {
		t.Fatal(err)
	}
	costly := rsiStructuredIntentPayload("costly experiment", 10, []int64{1})
	costly["experiment"].(map[string]any)["cost_estimate_usd"] = 1.5
	_, err = store.AddIntent(costly, 5, nil, "planner")
	if !errors.Is(err, ErrBudgetExhausted) || !errors.As(err, &be) || be.Kind != "cost_usd" || be.Cap != 1.0 || be.Requested != 1.5 {
		t.Fatalf("cost-over-budget AddIntent err = %v / %+v", err, be)
	}
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&count)
	if count != 2 {
		t.Fatalf("intent nodes after cost refusal = %d, want 2", count)
	}
	// A fitting experiment reserves intent + cost and attaches both reservations.
	ok := rsiStructuredIntentPayload("fitting experiment", 10, []int64{1})
	ok["experiment"].(map[string]any)["cost_estimate_usd"] = 0.4
	id, err := store.AddIntent(ok, 5, nil, "planner")
	if err != nil {
		t.Fatalf("fitting intent: %v", err)
	}
	var attached int
	if err := d.QueryRow(`SELECT count(*) FROM budget_reservations WHERE intent_id=$1 AND state='reserved'`, id).Scan(&attached); err != nil || attached != 2 {
		t.Fatalf("attached reservations = %d err=%v, want 2 (intent+cost)", attached, err)
	}
	u, _ := d.BudgetUsageForTask(ctx, task.ID)
	if u.UsedIntents != 3 || u.UsedCostUSD != 0.4 {
		t.Fatalf("usage = %+v", u)
	}
	// Goal cap tighter (goal budget_max_intents=1) refuses the second goal-linked intent.
	goalID, err := store.AddNode(KindGoal, map[string]any{"text": "goal with cap", "budget_max_intents": 1}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	g1 := rsiStructuredIntentPayload("goal intent one", 0, []int64{1})
	g1["goal_id"] = goalID
	g1["experiment"].(map[string]any)["cost_estimate_usd"] = 0.1
	if _, err := store.AddIntent(g1, 5, nil, "planner"); err != nil {
		t.Fatalf("first goal intent: %v", err)
	}
	g2 := rsiStructuredIntentPayload("goal intent two", 0, []int64{1})
	g2["goal_id"] = goalID
	g2["experiment"].(map[string]any)["cost_estimate_usd"] = 0.1
	_, err = store.AddIntent(g2, 5, nil, "planner")
	if !errors.Is(err, ErrBudgetExhausted) || !errors.As(err, &be) || be.Scope != "goal" {
		t.Fatalf("goal cap AddIntent err = %v / %+v", err, be)
	}
}
