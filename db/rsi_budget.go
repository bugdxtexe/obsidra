package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

// Enforced task/goal/intent budgets (US4 / schema v66).
//
// A task with no task_budgets row is unlimited. Reservations are the ledger:
// ReserveBudget takes a per-task advisory transaction lock, validates every
// configured cap before inserting anything, and returns a structured
// BudgetExhaustedError (no reservation written) when over budget. Settlement
// converts a reservation to consumed/released atomically.

var (
	// ErrBudgetExhausted is wrapped by *BudgetExhaustedError.
	ErrBudgetExhausted = errors.New("budget_exhausted")
	// ErrBudgetInvalid marks invalid budget input/transitions.
	ErrBudgetInvalid = errors.New("invalid budget input")
)

// BudgetExhaustedError is the structured over-budget refusal. Its Error string
// is a compact JSON object so agent/API callers can surface kind/cap/used/
// requested deterministically without parsing prose.
type BudgetExhaustedError struct {
	TaskID    int64   `json:"task_id"`
	Kind      string  `json:"kind"`
	Scope     string  `json:"scope"` // task | intent | goal
	Cap       float64 `json:"cap"`
	Used      float64 `json:"used"`
	Requested float64 `json:"requested"`
}

func (e *BudgetExhaustedError) Error() string {
	raw, _ := json.Marshal(map[string]any{
		"error": "budget_exhausted", "kind": e.Kind, "scope": e.Scope,
		"cap": e.Cap, "used": e.Used, "requested": e.Requested, "task_id": e.TaskID,
	})
	return string(raw)
}

// Unwrap lets errors.Is(err, ErrBudgetExhausted) match.
func (e *BudgetExhaustedError) Unwrap() error { return ErrBudgetExhausted }

// TaskBudget is the per-task budget row (zero values = unlimited).
type TaskBudget struct {
	TaskID         int64     `json:"task_id"`
	MaxIntents     int       `json:"max_intents"`
	MaxCostUSD     float64   `json:"max_cost_usd"`
	MaxToolCalls   int       `json:"max_tool_calls"`
	MaxWallSeconds int       `json:"max_wall_seconds"`
	UpdatedBy      string    `json:"updated_by,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// BudgetLimits are tighter optional caps (goal/per-intent) applied in addition
// to the task budget. Effective cap = min(non-zero configured caps).
type BudgetLimits struct {
	MaxIntents   int     `json:"max_intents,omitempty"`
	MaxCostUSD   float64 `json:"max_cost_usd,omitempty"`
	MaxToolCalls int     `json:"max_tool_calls,omitempty"`
}

// BudgetReservation is one reserved/consumed/released budget unit.
type BudgetReservation struct {
	ID        int64      `json:"id"`
	TaskID    int64      `json:"task_id"`
	IntentID  *int64     `json:"intent_id,omitempty"`
	GoalID    *int64     `json:"goal_id,omitempty"`
	Kind      string     `json:"kind"`
	Amount    float64    `json:"amount"`
	State     string     `json:"state"`
	Reason    string     `json:"reason,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	SettledAt *time.Time `json:"settled_at,omitempty"`
}

// BudgetReservationRequest asks to reserve one budget kind.
type BudgetReservationRequest struct {
	TaskID         int64
	IntentID       *int64
	GoalID         int64
	Kind           string
	Amount         float64
	Reason         string
	Limits         BudgetLimits
	GoalMaxIntents int
}

// BudgetUsage summarizes configured caps and current usage for a task.
type BudgetUsage struct {
	TaskID          int64    `json:"task_id"`
	Configured      bool     `json:"configured"`
	MaxIntents      int      `json:"max_intents"`
	MaxCostUSD      float64  `json:"max_cost_usd"`
	MaxToolCalls    int      `json:"max_tool_calls"`
	MaxWallSeconds  int      `json:"max_wall_seconds"`
	UsedIntents     float64  `json:"used_intents"`
	UsedCostUSD     float64  `json:"used_cost_usd"`
	UsedToolCalls   float64  `json:"used_tool_calls"`
	UsedWallSeconds float64  `json:"used_wall_seconds"`
	Exhausted       bool     `json:"exhausted"`
	ExhaustedKinds  []string `json:"exhausted_kinds,omitempty"`
}

const (
	budgetKindIntent     = "intent"
	budgetKindCostUSD    = "cost_usd"
	budgetKindToolCall   = "tool_call"
	budgetKindWallSecond = "wall_seconds"
)

func validBudgetKind(kind string) bool {
	switch kind {
	case budgetKindIntent, budgetKindCostUSD, budgetKindToolCall, budgetKindWallSecond:
		return true
	}
	return false
}

func validateTaskBudget(b TaskBudget) error {
	if b.TaskID <= 0 {
		return fmt.Errorf("%w: task_id must be positive", ErrBudgetInvalid)
	}
	if b.MaxIntents < 0 || b.MaxToolCalls < 0 || b.MaxWallSeconds < 0 {
		return fmt.Errorf("%w: budget caps must be >= 0 (0 = unlimited)", ErrBudgetInvalid)
	}
	if b.MaxCostUSD < 0 || math.IsNaN(b.MaxCostUSD) || math.IsInf(b.MaxCostUSD, 0) {
		return fmt.Errorf("%w: max_cost_usd must be a finite value >= 0", ErrBudgetInvalid)
	}
	return nil
}

// GetTaskBudget returns the task's budget row, or (nil, nil) when absent
// (unlimited).
func (d *DB) GetTaskBudget(ctx context.Context, taskID int64) (*TaskBudget, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: task_id must be positive", ErrBudgetInvalid)
	}
	var b TaskBudget
	err := d.QueryRowContext(ctx, `SELECT task_id,max_intents,max_cost_usd,max_tool_calls,max_wall_seconds,COALESCE(updated_by,''),updated_at
FROM task_budgets WHERE task_id=$1`, taskID).Scan(&b.TaskID, &b.MaxIntents, &b.MaxCostUSD, &b.MaxToolCalls, &b.MaxWallSeconds, &b.UpdatedBy, &b.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// SetTaskBudget upserts a task's budget with actor/reason audit.
func (d *DB) SetTaskBudget(ctx context.Context, b TaskBudget, actor, reason string) (TaskBudget, error) {
	if d == nil {
		return TaskBudget{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > 2000 {
		return TaskBudget{}, fmt.Errorf("%w: reason too long", ErrBudgetInvalid)
	}
	if err := validateTaskBudget(b); err != nil {
		return TaskBudget{}, err
	}
	// F2 (slice-4 review): only caps with real enforcement are accepted. Tool-call
	// and wall-time metering are not wired into execution yet, so accepting those
	// caps would be a silent bypass; reject them explicitly.
	if b.MaxToolCalls > 0 || b.MaxWallSeconds > 0 {
		return TaskBudget{}, fmt.Errorf("%w: max_tool_calls and max_wall_seconds are not yet enforced; set them to 0 (unlimited)", ErrBudgetInvalid)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return TaskBudget{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	// F9: serialize budget creation/lowering with reservation checks for this task.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, b.TaskID); err != nil {
		return TaskBudget{}, err
	}
	var taskExists int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id=$1`, b.TaskID).Scan(&taskExists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TaskBudget{}, fmt.Errorf("%w: task %d not found", ErrBudgetInvalid, b.TaskID)
		}
		return TaskBudget{}, err
	}
	old, _ := getTaskBudgetQ(ctx, tx, b.TaskID)
	if _, err := tx.ExecContext(ctx, `
INSERT INTO task_budgets(task_id,max_intents,max_cost_usd,max_tool_calls,max_wall_seconds,updated_by,updated_at)
VALUES($1,$2,$3,$4,$5,$6,now())
ON CONFLICT(task_id) DO UPDATE SET max_intents=EXCLUDED.max_intents, max_cost_usd=EXCLUDED.max_cost_usd,
  max_tool_calls=EXCLUDED.max_tool_calls, max_wall_seconds=EXCLUDED.max_wall_seconds,
  updated_by=EXCLUDED.updated_by, updated_at=now()`,
		b.TaskID, b.MaxIntents, b.MaxCostUSD, b.MaxToolCalls, b.MaxWallSeconds, actor); err != nil {
		return TaskBudget{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "task_budget.set", ObjectKind: "task", ObjectID: fmt.Sprintf("%d", b.TaskID), Reason: reason,
		Before: map[string]any{"budget": taskBudgetSummary(old)},
		After:  map[string]any{"budget": map[string]any{"max_intents": b.MaxIntents, "max_cost_usd": b.MaxCostUSD, "max_tool_calls": b.MaxToolCalls, "max_wall_seconds": b.MaxWallSeconds}},
	}); err != nil {
		return TaskBudget{}, err
	}
	updated, err := getTaskBudgetQ(ctx, tx, b.TaskID)
	if err != nil {
		return TaskBudget{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskBudget{}, err
	}
	return *updated, nil
}

func taskBudgetSummary(b *TaskBudget) map[string]any {
	if b == nil {
		return map[string]any{"configured": false}
	}
	return map[string]any{"configured": true, "max_intents": b.MaxIntents, "max_cost_usd": b.MaxCostUSD, "max_tool_calls": b.MaxToolCalls, "max_wall_seconds": b.MaxWallSeconds}
}

func getTaskBudgetQ(ctx context.Context, q rsiQueryer, taskID int64) (*TaskBudget, error) {
	var b TaskBudget
	err := q.QueryRowContext(ctx, `SELECT task_id,max_intents,max_cost_usd,max_tool_calls,max_wall_seconds,COALESCE(updated_by,''),updated_at
FROM task_budgets WHERE task_id=$1 FOR UPDATE`, taskID).Scan(&b.TaskID, &b.MaxIntents, &b.MaxCostUSD, &b.MaxToolCalls, &b.MaxWallSeconds, &b.UpdatedBy, &b.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

func minPositiveInt(vals ...int) int {
	out := 0
	for _, v := range vals {
		if v > 0 && (out == 0 || v < out) {
			out = v
		}
	}
	return out
}

func minPositiveFloat(vals ...float64) float64 {
	out := 0.0
	for _, v := range vals {
		if v > 0 && (out == 0 || v < out) {
			out = v
		}
	}
	return out
}

func budgetUsedTx(ctx context.Context, tx rsiQueryer, taskID int64, kind string, intentID *int64) (float64, error) {
	var used float64
	if kind == budgetKindIntent {
		// Reserved/consumed intent reservations plus pre-existing intents that
		// have no live intent reservation (so setting a budget after intents
		// already exist cannot be bypassed).
		var reservations float64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(amount),0) FROM budget_reservations
WHERE task_id=$1 AND kind='intent' AND state IN ('reserved','consumed')`, taskID).Scan(&reservations); err != nil {
			return 0, err
		}
		var unbacked int
		if err := tx.QueryRowContext(ctx, `
SELECT count(*) FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE t.id=$1 AND n.kind='intent' AND n.state NOT IN ('deleted')
  AND NOT EXISTS (SELECT 1 FROM budget_reservations r WHERE r.intent_id=n.id AND r.kind='intent' AND r.state IN ('reserved','consumed'))`, taskID).Scan(&unbacked); err != nil {
			return 0, err
		}
		return reservations + float64(unbacked), nil
	}
	q := `SELECT COALESCE(SUM(amount),0) FROM budget_reservations WHERE task_id=$1 AND kind=$2 AND state IN ('reserved','consumed')`
	args := []any{taskID, kind}
	if intentID != nil && *intentID > 0 {
		q += ` AND intent_id=$3`
		args = append(args, *intentID)
	}
	if err := tx.QueryRowContext(ctx, q, args...).Scan(&used); err != nil {
		return 0, err
	}
	return used, nil
}

// reconcileIntentReservationsTx repairs reserved rows left behind by a failed
// or best-effort terminal settlement. It only touches rows tied to an intent
// whose state is already terminal (non-done -> released, done -> consumed) and
// internal intent-creation rows that were never attached to a node and are
// older than the attach grace window. Callers serialize this under the task's
// reservation lock or run it before reporting usage.
func reconcileIntentReservationsTx(ctx context.Context, tx *sql.Tx, taskID int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE budget_reservations r
SET state='released', settled_at=now(), reason='reconciled terminal intent'
FROM exploration_nodes n
WHERE r.intent_id=n.id AND r.task_id=$1 AND r.state='reserved'
  AND n.kind='intent' AND n.state IN ('blocked','exhausted','stopped','deleted')`, taskID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE budget_reservations r
SET state='consumed', settled_at=now(), reason='reconciled terminal intent'
FROM exploration_nodes n
WHERE r.intent_id=n.id AND r.task_id=$1 AND r.state='reserved'
  AND n.kind='intent' AND n.state='done'`, taskID); err != nil {
		return err
	}
	// AddIntent reserves before inserting and attaching the node. A crash or
	// failed attach can leave internal reservations unattached; release only
	// those internal reasons after a generous grace period so a live creation
	// transaction is never raced.
	_, err := tx.ExecContext(ctx, `UPDATE budget_reservations
SET state='released', settled_at=now(), reason='reconciled unattached reservation'
WHERE task_id=$1 AND state='reserved' AND intent_id IS NULL
  AND reason IN ('intent creation','experiment cost estimate')
  AND created_at < now() - interval '10 minutes'`, taskID)
	return err
}

func (d *DB) reconcileIntentReservations(ctx context.Context, taskID int64) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := reconcileIntentReservationsTx(ctx, tx, taskID); err != nil {
		return err
	}
	return tx.Commit()
}

// budgetGoalUsedTx computes goal-scoped intent usage: reservations carrying the
// goal id plus unbacked existing intents whose payload names that goal.
func budgetGoalUsedTx(ctx context.Context, q rsiQueryer, taskID, goalID int64) (float64, error) {
	if goalID <= 0 {
		return 0, nil
	}
	var reservations float64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(SUM(amount),0) FROM budget_reservations
WHERE task_id=$1 AND goal_id=$2 AND kind='intent' AND state IN ('reserved','consumed')`, taskID, goalID).Scan(&reservations); err != nil {
		return 0, err
	}
	var unbacked int
	if err := q.QueryRowContext(ctx, `
SELECT count(*) FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE t.id=$1 AND n.kind='intent' AND n.state <> 'deleted'
  AND (n.payload->>'goal_id') = $2
  AND NOT EXISTS (SELECT 1 FROM budget_reservations r WHERE r.intent_id=n.id AND r.kind='intent' AND r.state IN ('reserved','consumed'))`, taskID, fmt.Sprintf("%d", goalID)).Scan(&unbacked); err != nil {
		return 0, err
	}
	return reservations + float64(unbacked), nil
}

// BudgetUsageForTask aggregates configured caps and usage for a task.
func (d *DB) BudgetUsageForTask(ctx context.Context, taskID int64) (BudgetUsage, error) {
	u := BudgetUsage{TaskID: taskID}
	if d == nil {
		return u, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := d.reconcileIntentReservations(ctx, taskID); err != nil {
		return u, err
	}
	b, err := d.GetTaskBudget(ctx, taskID)
	if err != nil {
		return u, err
	}
	if b != nil {
		u.Configured = true
		u.MaxIntents, u.MaxCostUSD, u.MaxToolCalls, u.MaxWallSeconds = b.MaxIntents, b.MaxCostUSD, b.MaxToolCalls, b.MaxWallSeconds
	}
	for _, kind := range []string{budgetKindIntent, budgetKindCostUSD, budgetKindToolCall, budgetKindWallSecond} {
		used, uerr := budgetUsedTx(ctx, d, taskID, kind, nil)
		if uerr != nil {
			return u, uerr
		}
		switch kind {
		case budgetKindIntent:
			u.UsedIntents = used
		case budgetKindCostUSD:
			u.UsedCostUSD = used
		case budgetKindToolCall:
			u.UsedToolCalls = used
		case budgetKindWallSecond:
			u.UsedWallSeconds = used
		}
	}
	check := func(kind string, cap, used float64) {
		if cap > 0 && used >= cap {
			u.Exhausted = true
			u.ExhaustedKinds = append(u.ExhaustedKinds, kind)
		}
	}
	check(budgetKindIntent, float64(u.MaxIntents), u.UsedIntents)
	check(budgetKindCostUSD, u.MaxCostUSD, u.UsedCostUSD)
	check(budgetKindToolCall, float64(u.MaxToolCalls), u.UsedToolCalls)
	check(budgetKindWallSecond, float64(u.MaxWallSeconds), u.UsedWallSeconds)
	return u, nil
}

func budgetCapForKind(b *TaskBudget, kind string) float64 {
	if b == nil {
		return 0
	}
	switch kind {
	case budgetKindIntent:
		return float64(b.MaxIntents)
	case budgetKindCostUSD:
		return b.MaxCostUSD
	case budgetKindToolCall:
		return float64(b.MaxToolCalls)
	case budgetKindWallSecond:
		return float64(b.MaxWallSeconds)
	}
	return 0
}

func budgetLimitForKind(l BudgetLimits, kind string) float64 {
	switch kind {
	case budgetKindIntent:
		return float64(l.MaxIntents)
	case budgetKindCostUSD:
		return l.MaxCostUSD
	case budgetKindToolCall:
		return float64(l.MaxToolCalls)
	}
	return 0
}

func checkBudgetTx(ctx context.Context, tx *sql.Tx, req BudgetReservationRequest, kind string, amount float64) (*BudgetExhaustedError, error) {
	b, err := getTaskBudgetQ(ctx, tx, req.TaskID)
	if err != nil {
		return nil, err
	}
	taskCap := budgetCapForKind(b, kind)
	limitCap := budgetLimitForKind(req.Limits, kind)
	goalCap := 0.0
	if kind == budgetKindIntent && req.GoalMaxIntents > 0 && req.GoalID > 0 {
		goalCap = float64(req.GoalMaxIntents)
	}
	// Goal-level cap is counted against this goal's intents only (tighter bound).
	if goalCap > 0 {
		goalUsed, gerr := budgetGoalUsedTx(ctx, tx, req.TaskID, req.GoalID)
		if gerr != nil {
			return nil, gerr
		}
		if goalUsed+amount > goalCap+1e-9 {
			return &BudgetExhaustedError{TaskID: req.TaskID, Kind: kind, Scope: "goal", Cap: goalCap, Used: goalUsed, Requested: amount}, nil
		}
	}
	// Per-intent caps (Limits) bound usage for this intent only; the task cap
	// remains the task-wide bound (effective cap = task cap; zero = unlimited).
	if limitCap > 0 {
		usedIntent := 0.0
		if req.IntentID != nil && *req.IntentID > 0 {
			usedIntent, err = budgetUsedTx(ctx, tx, req.TaskID, kind, req.IntentID)
			if err != nil {
				return nil, err
			}
		}
		if usedIntent+amount > limitCap+1e-9 {
			return &BudgetExhaustedError{TaskID: req.TaskID, Kind: kind, Scope: "intent", Cap: limitCap, Used: usedIntent, Requested: amount}, nil
		}
	}
	effectiveCap := taskCap
	if effectiveCap <= 0 {
		return nil, nil // unlimited for this kind
	}
	used, uerr := budgetUsedTx(ctx, tx, req.TaskID, kind, nil)
	if uerr != nil {
		return nil, uerr
	}
	if used+amount > effectiveCap+1e-9 {
		return &BudgetExhaustedError{TaskID: req.TaskID, Kind: kind, Scope: "task", Cap: effectiveCap, Used: used, Requested: amount}, nil
	}
	return nil, nil
}

// ReserveBudget atomically validates all caps under a per-task advisory lock
// and inserts one reservation. Over-budget returns *BudgetExhaustedError and
// writes nothing.
func (d *DB) ReserveBudget(ctx context.Context, req BudgetReservationRequest) (BudgetReservation, error) {
	if d == nil {
		return BudgetReservation{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if req.TaskID <= 0 {
		return BudgetReservation{}, fmt.Errorf("%w: task_id must be positive", ErrBudgetInvalid)
	}
	req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
	if !validBudgetKind(req.Kind) {
		return BudgetReservation{}, fmt.Errorf("%w: kind must be intent, cost_usd, tool_call or wall_seconds", ErrBudgetInvalid)
	}
	if req.Amount == 0 && req.Kind != budgetKindCostUSD {
		req.Amount = 1
	}
	if req.Amount <= 0 || math.IsNaN(req.Amount) || math.IsInf(req.Amount, 0) {
		return BudgetReservation{}, fmt.Errorf("%w: amount must be a finite positive value", ErrBudgetInvalid)
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(req.Reason) > 500 {
		return BudgetReservation{}, fmt.Errorf("%w: reason too long", ErrBudgetInvalid)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return BudgetReservation{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, req.TaskID); err != nil {
		return BudgetReservation{}, err
	}
	var taskExists int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id=$1`, req.TaskID).Scan(&taskExists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return BudgetReservation{}, fmt.Errorf("%w: task %d not found", ErrBudgetInvalid, req.TaskID)
		}
		return BudgetReservation{}, err
	}
	if err := reconcileIntentReservationsTx(ctx, tx, req.TaskID); err != nil {
		return BudgetReservation{}, err
	}
	exhausted, err := checkBudgetTx(ctx, tx, req, req.Kind, req.Amount)
	if err != nil {
		return BudgetReservation{}, err
	}
	if exhausted != nil {
		return BudgetReservation{}, exhausted
	}
	var res BudgetReservation
	var intentArg, goalArg any
	if req.IntentID != nil && *req.IntentID > 0 {
		intentArg = *req.IntentID
	}
	if req.GoalID > 0 {
		goalArg = req.GoalID
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO budget_reservations(task_id,intent_id,goal_id,kind,amount,state,reason)
VALUES($1,$2,$3,$4,$5,'reserved',$6) RETURNING id,task_id,intent_id,goal_id,kind,amount,state,reason,created_at`,
		req.TaskID, intentArg, goalArg, req.Kind, req.Amount, req.Reason).Scan(&res.ID, &res.TaskID, &res.IntentID, &res.GoalID, &res.Kind, &res.Amount, &res.State, &res.Reason, &res.CreatedAt)
	if err != nil {
		return BudgetReservation{}, err
	}
	if err := tx.Commit(); err != nil {
		return BudgetReservation{}, err
	}
	return res, nil
}

// SettleBudgetReservation transitions a reserved reservation to consumed
// (optionally replacing amount with actual cost/units) or released.
func (d *DB) SettleBudgetReservation(ctx context.Context, id int64, state string, actualAmount *float64, reason string) (BudgetReservation, error) {
	if d == nil {
		return BudgetReservation{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	state = strings.ToLower(strings.TrimSpace(state))
	if state != "consumed" && state != "released" {
		return BudgetReservation{}, fmt.Errorf("%w: settle state must be consumed or released", ErrBudgetInvalid)
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > 500 {
		reason = string([]rune(reason)[:500])
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return BudgetReservation{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var r BudgetReservation
	err = tx.QueryRowContext(ctx, `SELECT id,task_id,intent_id,kind,amount,state,reason,created_at FROM budget_reservations WHERE id=$1 FOR UPDATE`, id).Scan(
		&r.ID, &r.TaskID, &r.IntentID, &r.Kind, &r.Amount, &r.State, &r.Reason, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return BudgetReservation{}, fmt.Errorf("%w: reservation %d not found", ErrBudgetInvalid, id)
	}
	if err != nil {
		return BudgetReservation{}, err
	}
	if r.State != "reserved" {
		return r, fmt.Errorf("%w: reservation %d is already %s", ErrBudgetInvalid, id, r.State)
	}
	amount := r.Amount
	if actualAmount != nil {
		a := *actualAmount
		if a < 0 || math.IsNaN(a) || math.IsInf(a, 0) {
			return BudgetReservation{}, fmt.Errorf("%w: actual amount must be finite and >= 0", ErrBudgetInvalid)
		}
		amount = a
	}
	if reason == "" {
		reason = r.Reason
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `UPDATE budget_reservations SET state=$2, amount=$3, reason=$4, settled_at=$5 WHERE id=$1`, id, state, amount, reason, now); err != nil {
		return BudgetReservation{}, err
	}
	r.State, r.Amount, r.Reason, r.SettledAt = state, amount, reason, &now
	if err := tx.Commit(); err != nil {
		return BudgetReservation{}, err
	}
	return r, nil
}

// ReleaseBudgetReservations releases a set of reservations (used when intent
// creation fails after budget reservation).
func (d *DB) ReleaseBudgetReservations(ctx context.Context, ids []int64, reason string) error {
	if d == nil || len(ids) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > 500 {
		reason = string([]rune(reason)[:500])
	}
	_, err := d.ExecContext(ctx, `UPDATE budget_reservations SET state='released', settled_at=now(), reason=CASE WHEN $2<>'' THEN $2 ELSE reason END
WHERE id = ANY($1) AND state='reserved'`, ids, reason)
	return err
}

// ReserveForIntent reserves the intent unit plus any experiment cost estimate
// under one lock and tighter caps (experiment budget/goal cap). Returns the
// reservation ids so the caller can attach them to the new intent node.
func (d *DB) ReserveForIntent(ctx context.Context, taskID int64, exp *Experiment, goalID int64, goalMaxIntents int) ([]int64, error) {
	if d == nil {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if taskID <= 0 {
		return nil, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	ids, err := reserveForIntentTx(ctx, tx, taskID, exp, goalID, goalMaxIntents)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

// reserveForIntentTx is ReserveForIntent's transaction body. Keeping it
// transaction-aware lets other intent-creation paths (such as manual follow-up
// intents) reserve under the same per-task advisory lock and commit atomically
// with their graph writes.
func reserveForIntentTx(ctx context.Context, tx *sql.Tx, taskID int64, exp *Experiment, goalID int64, goalMaxIntents int) ([]int64, error) {
	limits := BudgetLimits{}
	var costEstimate float64
	if exp != nil {
		limits = BudgetLimits{MaxIntents: exp.Budget.MaxIntents, MaxCostUSD: exp.Budget.MaxCostUSD, MaxToolCalls: exp.Budget.MaxToolCalls}
		costEstimate = exp.CostEstimateUSD
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, taskID); err != nil {
		return nil, err
	}
	// If there is no task budget and no tighter cap, leave the intent unbacked:
	// unlimited tasks do not accumulate reservation rows.
	b, err := getTaskBudgetQ(ctx, tx, taskID)
	if err != nil {
		return nil, err
	}
	if err := reconcileIntentReservationsTx(ctx, tx, taskID); err != nil {
		return nil, err
	}
	// Enforce the explicit-estimate requirement inside the reservation lock:
	// a concurrent SetTaskBudget that tightens max_cost_usd after AddIntent's
	// pre-check must still be observed and refused here.
	if ((b != nil && b.MaxCostUSD > 0) || limits.MaxCostUSD > 0) && costEstimate <= 0 {
		return nil, fmt.Errorf("%w: cost_estimate_usd is required when a cost cap is configured", ErrExperimentInvalid)
	}
	// Experiment max_intents bounds the number of intents sharing the
	// experiment question_key inside this task (serialized by the task lock
	// above, so concurrent AddIntent calls cannot exceed it). Without a
	// question_key it retains the single-intent cap checked by checkBudgetTx.
	if exp != nil && exp.Budget.MaxIntents > 0 && strings.TrimSpace(exp.QuestionKey) != "" {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM exploration_nodes n
JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE t.id=$1 AND n.kind='intent' AND n.state <> 'deleted'
  AND (n.payload->'experiment'->>'question_key')=$2`, taskID, strings.TrimSpace(exp.QuestionKey)).Scan(&used); err != nil {
			return nil, err
		}
		if used+1 > exp.Budget.MaxIntents {
			return nil, &BudgetExhaustedError{TaskID: taskID, Kind: budgetKindIntent, Scope: "intent", Cap: float64(exp.Budget.MaxIntents), Used: float64(used), Requested: 1}
		}
	}
	hasCaps := b != nil || limits.MaxIntents > 0 || limits.MaxCostUSD > 0 || limits.MaxToolCalls > 0 || (goalMaxIntents > 0 && goalID > 0)
	if !hasCaps && costEstimate <= 0 {
		return nil, nil
	}
	var ids []int64
	insert := func(kind string, amount float64, reason string) error {
		var id int64
		var goalArg any
		if goalID > 0 {
			goalArg = goalID
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO budget_reservations(task_id,goal_id,kind,amount,state,reason) VALUES($1,$2,$3,$4,'reserved',$5) RETURNING id`, taskID, goalArg, kind, amount, reason).Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
		return nil
	}
	// Reserve the intent unit first.
	req := BudgetReservationRequest{TaskID: taskID, GoalID: goalID, Kind: budgetKindIntent, Amount: 1, Limits: limits, GoalMaxIntents: goalMaxIntents, Reason: "intent creation"}
	exh, err := checkBudgetTx(ctx, tx, req, budgetKindIntent, 1)
	if err != nil {
		return nil, err
	}
	if exh != nil {
		return nil, exh
	}
	if err := insert(budgetKindIntent, 1, "intent creation"); err != nil {
		return nil, err
	}
	if costEstimate > 0 {
		creq := BudgetReservationRequest{TaskID: taskID, GoalID: goalID, Kind: budgetKindCostUSD, Amount: costEstimate, Limits: limits, Reason: "experiment cost estimate"}
		cexh, err := checkBudgetTx(ctx, tx, creq, budgetKindCostUSD, costEstimate)
		if err != nil {
			return nil, err
		}
		if cexh != nil {
			return nil, cexh
		}
		if err := insert(budgetKindCostUSD, costEstimate, "experiment cost estimate"); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// AttachBudgetReservations associates reservations with the intent node.
func (d *DB) AttachBudgetReservations(ctx context.Context, ids []int64, intentID int64) error {
	if d == nil || len(ids) == 0 || intentID <= 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE budget_reservations SET intent_id=$2 WHERE id = ANY($1) AND intent_id IS NULL`, ids, intentID)
	return err
}

// SettleIntentBudget consumes or releases the intent's reserved cost and marks
// the intent reservation consumed; used at terminal intent settlement.
func (d *DB) SettleIntentBudget(ctx context.Context, intentID int64, actualCostUSD *float64, released bool) error {
	if d == nil || intentID <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	state := "consumed"
	if released {
		state = "released"
	}
	if actualCostUSD != nil && !released {
		a := *actualCostUSD
		if a < 0 || math.IsNaN(a) || math.IsInf(a, 0) {
			return fmt.Errorf("%w: actual amount must be finite and >= 0", ErrBudgetInvalid)
		}
	}
	// Settle every reserved row for the intent in one transaction so a partial
	// failure cannot leave the intent reservation consumed while cost rows stay
	// reserved (or vice versa).
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	rows, err := tx.QueryContext(ctx, `SELECT id, kind, amount FROM budget_reservations WHERE intent_id=$1 AND state='reserved' ORDER BY id`, intentID)
	if err != nil {
		return err
	}
	type item struct {
		id     int64
		kind   string
		amount float64
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.kind, &it.amount); err != nil {
			rows.Close()
			return err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, it := range items {
		amount := it.amount
		if it.kind == budgetKindCostUSD && actualCostUSD != nil && !released {
			amount = *actualCostUSD
		}
		if _, err := tx.ExecContext(ctx, `UPDATE budget_reservations SET state=$2, amount=$3, reason=$4, settled_at=now() WHERE id=$1 AND state='reserved'`,
			it.id, state, amount, "intent settled"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BudgetReservationSummary aggregates reservation ledger amounts by kind/state
// for operator budget views.
type BudgetReservationSummary struct {
	IntentsReserved     float64 `json:"intents_reserved"`
	IntentsConsumed     float64 `json:"intents_consumed"`
	CostReserved        float64 `json:"cost_usd_reserved"`
	CostConsumed        float64 `json:"cost_usd_consumed"`
	ToolCallsReserved   float64 `json:"tool_calls_reserved"`
	ToolCallsConsumed   float64 `json:"tool_calls_consumed"`
	WallSecondsReserved float64 `json:"wall_seconds_reserved"`
	WallSecondsConsumed float64 `json:"wall_seconds_consumed"`
}

// BudgetReservationSummaryForTask reads reservation totals for a task.
func (d *DB) BudgetReservationSummaryForTask(ctx context.Context, taskID int64) (BudgetReservationSummary, error) {
	var sum BudgetReservationSummary
	if d == nil {
		return sum, fmt.Errorf("no database")
	}
	rows, err := d.QueryContext(ctx, `SELECT kind, state, COALESCE(SUM(amount),0) FROM budget_reservations WHERE task_id=$1 GROUP BY kind, state`, taskID)
	if err != nil {
		return sum, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, state string
		var amount float64
		if err := rows.Scan(&kind, &state, &amount); err != nil {
			return sum, err
		}
		switch kind {
		case budgetKindIntent:
			if state == "reserved" {
				sum.IntentsReserved += amount
			} else if state == "consumed" {
				sum.IntentsConsumed += amount
			}
		case budgetKindCostUSD:
			if state == "reserved" {
				sum.CostReserved += amount
			} else if state == "consumed" {
				sum.CostConsumed += amount
			}
		case budgetKindToolCall:
			if state == "reserved" {
				sum.ToolCallsReserved += amount
			} else if state == "consumed" {
				sum.ToolCallsConsumed += amount
			} else {
				sum.WallSecondsReserved += 0
			}
		case budgetKindWallSecond:
			if state == "reserved" {
				sum.WallSecondsReserved += amount
			} else if state == "consumed" {
				sum.WallSecondsConsumed += amount
			}
		}
	}
	return sum, rows.Err()
}
