package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

type reopenIntentCandidate struct {
	id      int64
	payload []byte
}

// reopenIntentsWhere atomically reopens matching intent rows and re-establishes
// any released experiment cost reservation. Intent-unit reservations are not
// re-created: max_intents already counts every non-deleted existing intent via
// the unbacked-intent fallback, so re-adding an intent reservation would both
// double-count and be refused by the cap check that counts the reopened intent
// itself. The released cost reservation has no such fallback, which is why a
// reopen used to free its cost estimate and admit over-cap work.
//
// where is a static predicate fragment; placeholders start at $2 because $1 is
// the exploration id. The task budget row is locked FOR UPDATE and all
// reservations run under the same pg_advisory_xact_lock(task_id) used by
// AddIntent/ReserveBudget, so concurrent reopen and new-intent paths serialize.
func (s *ExplorationStore) reopenIntentsWhere(ctx context.Context, where string, whereArgs ...any) (int64, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	args := append([]any{s.expID}, whereArgs...)
	rows, err := tx.QueryContext(ctx, `SELECT id, payload FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND `+where+`
ORDER BY id FOR UPDATE`, args...)
	if err != nil {
		return 0, err
	}
	var candidates []reopenIntentCandidate
	for rows.Next() {
		var c reopenIntentCandidate
		if err := rows.Scan(&c.id, &c.payload); err != nil {
			rows.Close()
			return 0, err
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	if len(candidates) == 0 {
		if err := tx.Commit(); err != nil {
			return 0, err
		}
		return 0, nil
	}

	var taskID int64
	terr := tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE exploration_id=$1`, s.expID).Scan(&taskID)
	if terr != nil && !errors.Is(terr, sql.ErrNoRows) {
		return 0, fmt.Errorf("reopen budget task lookup failed: %w", terr)
	}
	if taskID > 0 {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, taskID); err != nil {
			return 0, err
		}
		tb, err := getTaskBudgetQ(ctx, tx, taskID)
		if err != nil {
			return 0, err
		}
		for _, c := range candidates {
			payload := map[string]any{}
			if len(c.payload) > 0 {
				if err := json.Unmarshal(c.payload, &payload); err != nil {
					return 0, fmt.Errorf("reopen intent %d: parse payload: %w", c.id, err)
				}
			}
			exp, _, perr := ParseExperimentPayload(payload)
			if perr != nil {
				return 0, fmt.Errorf("reopen intent %d: %w", c.id, perr)
			}
			if exp != nil {
				if verr := ValidateExperiment(exp, true, false); verr != nil {
					return 0, fmt.Errorf("reopen intent %d: %w", c.id, verr)
				}
			}
			goalID := payloadInt64(payload, "goal_id")
			if goalID > 0 {
				var goalRaw []byte
				gerr := tx.QueryRowContext(ctx, `SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='goal'`, goalID, s.expID).Scan(&goalRaw)
				if errors.Is(gerr, sql.ErrNoRows) {
					// The goal was deleted after the intent was created; its FK has
					// already been nulled, so there is no goal scope left to attach.
					goalID = 0
				} else if gerr != nil {
					return 0, fmt.Errorf("reopen intent %d goal lookup: %w", c.id, gerr)
				}
			}

			// A previously reserved cost row may still be live if terminal
			// settlement failed. Reopening must reuse that backing rather than
			// creating a second reservation for the same estimate.
			var liveCost int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM budget_reservations
WHERE intent_id=$1 AND kind='cost_usd' AND state IN ('reserved','consumed')`, c.id).Scan(&liveCost); err != nil {
				return 0, err
			}
			if liveCost > 0 {
				continue
			}
			costCapped := (tb != nil && tb.MaxCostUSD > 0) || (exp != nil && exp.Budget.MaxCostUSD > 0)
			estimate := 0.0
			if exp != nil {
				estimate = exp.CostEstimateUSD
			}
			if costCapped && estimate <= 0 {
				return 0, fmt.Errorf("%w: cost_estimate_usd is required to reopen cost-capped intent %d", ErrExperimentInvalid, c.id)
			}
			if estimate <= 0 {
				continue
			}
			limits := BudgetLimits{}
			if exp != nil {
				limits = BudgetLimits{MaxIntents: exp.Budget.MaxIntents, MaxCostUSD: exp.Budget.MaxCostUSD, MaxToolCalls: exp.Budget.MaxToolCalls}
			}
			req := BudgetReservationRequest{TaskID: taskID, GoalID: goalID, Kind: budgetKindCostUSD, Amount: estimate, Limits: limits, Reason: "reopened intent cost estimate"}
			exh, cerr := checkBudgetTx(ctx, tx, req, budgetKindCostUSD, estimate)
			if cerr != nil {
				return 0, cerr
			}
			if exh != nil {
				return 0, exh
			}
			var goalArg any
			if goalID > 0 {
				goalArg = goalID
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO budget_reservations(task_id,intent_id,goal_id,kind,amount,state,reason)
VALUES($1,$2,$3,$4,$5,'reserved',$6)`, taskID, c.id, goalArg, budgetKindCostUSD, estimate, "reopened intent cost estimate"); err != nil {
				return 0, err
			}
		}
	}

	var n int64
	for _, c := range candidates {
		res, err := tx.ExecContext(ctx, `UPDATE exploration_nodes
SET state='open', completed_at=NULL, blocked_reason=NULL
WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, c.id, s.expID)
		if err != nil {
			return 0, err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		if affected != 1 {
			return 0, fmt.Errorf("reopen intent %d: state changed concurrently", c.id)
		}
		// Clear the prior settled outcome so rerun settlement records the new result
		// instead of a stale one; doing it in the same transaction as reopening keeps
		// "open intent has no old outcome" atomic.
		if _, err := tx.ExecContext(ctx, `DELETE FROM rsi_experiment_outcomes WHERE intent_id=$1`, c.id); err != nil {
			return 0, err
		}
		n += affected
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}
