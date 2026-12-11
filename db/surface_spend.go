package db

import "fmt"

// AutoOutOfBudgetIntents is how many intents one surface may consume without a
// verified finding before it is closed as out_of_budget. A var so tests can shrink it.
var AutoOutOfBudgetIntents = 32

// RecordSurfaceIntentSpend adds one intent to a surface's spend and closes the surface
// as out_of_budget once the threshold is reached, unless a verdict already exists.
// Returns the spend and whether an auto verdict was written.
func (s *AssetStore) RecordSurfaceIntentSpend(taskID int64, surface string) (spend int, autoClosed bool, err error) {
	if s == nil || s.db == nil || taskID <= 0 || surface == "" {
		return 0, false, nil
	}
	if err := s.db.QueryRow(`INSERT INTO surface_spend (task_id, surface, intents, updated_at)
VALUES ($1,$2,1,now())
ON CONFLICT (task_id, surface) DO UPDATE SET intents = surface_spend.intents + 1, updated_at = now()
RETURNING intents`, taskID, surface).Scan(&spend); err != nil {
		return 0, false, fmt.Errorf("record surface spend: %w", err)
	}
	threshold := AutoOutOfBudgetIntents
	if threshold <= 0 {
		threshold = 8
	}
	if spend < threshold {
		return spend, false, nil
	}
	var hasVerdict bool
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM surface_verdict WHERE task_id=$1 AND surface=$2)`, taskID, surface).Scan(&hasVerdict); err != nil {
		return spend, false, err
	}
	if hasVerdict {
		return spend, false, nil
	}
	_, _, err = s.SetSurfaceVerdict(taskID, surface, VerdictOutOfBudget,
		fmt.Sprintf("%d intents spent with no verified finding", spend))
	if err != nil {
		return spend, false, err
	}
	return spend, true, nil
}

// SurfaceSpendFor returns the intents spent on one surface.
func (s *AssetStore) SurfaceSpendFor(taskID int64, surface string) int {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0
	}
	var n int
	logDiscarded(fmt.Sprintf("SurfaceSpendFor task_id=%d surface=%s", taskID, surface), s.db.QueryRow(`SELECT intents FROM surface_spend WHERE task_id=$1 AND surface=$2`, taskID, surface).Scan(&n))
	return n
}
