package agent

import (
	"context"
	"encoding/json"

	"obsidra/db"
)

// Target lifecycle awareness for the reasoning agents.
//
// server/target_state.go detects instance resets and records an epoch fact. The
// planner must both SEE that epoch and be unable to close goals with evidence that
// predates it: a "we found nothing" sweep from the previous epoch describes a state
// that no longer exists.

// latestTargetEpoch returns the newest epoch-reset fact of this task (0 = none).
func latestTargetEpoch(ts *db.ExplorationStore) (id int64, summary string, epoch float64) {
	if ts == nil {
		return 0, "", 0
	}
	if ts.DB() == nil {
		return 0, "", 0
	}
	var payload []byte
	// Query by the epoch payload key instead of scanning a fixed newest-N
	// window: a long task can record >200 later facts and hide its latest epoch.
	err := ts.DB().QueryRowContext(context.Background(), `SELECT id, payload FROM exploration_nodes
		WHERE exploration_id=$1 AND kind=$2 AND jsonb_exists(payload,'target_epoch')
		ORDER BY id DESC LIMIT 1`, ts.ID(), db.KindFact).Scan(&id, &payload)
	if err != nil {
		return 0, "", 0
	}
	var p map[string]any
	if json.Unmarshal(payload, &p) != nil {
		return id, "", 0
	}
	if f, ok := p["target_epoch"].(float64); ok {
		epoch = f
	}
	s, _ := p["summary"].(string)
	return id, s, epoch
}
