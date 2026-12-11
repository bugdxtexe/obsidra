package db

import (
	"fmt"

	"obsidra/goalspec"
)

// CreateGoalsFromScope seeds one structured goal per eligible declared in-scope host,
// so a task created from a program starts with executable specs instead of generic
// app-level wishes. Idempotent per host (skips hosts already targeted by a goal).
func (d *DB) CreateGoalsFromScope(taskID int64) (int, error) {
	if d == nil || taskID <= 0 {
		return 0, fmt.Errorf("task id is required")
	}
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		return 0, fmt.Errorf("read task %d: %w", taskID, err)
	}
	if expID <= 0 {
		return 0, fmt.Errorf("task %d has no exploration", taskID)
	}
	rows, err := d.Query(`SELECT DISTINCT COALESCE(domain,'') FROM task_scope
WHERE task_id=$1 AND source='program' AND kind IN ('subdomain','root_domain') AND COALESCE(domain,'') <> ''
ORDER BY 1 LIMIT 15`, taskID)
	if err != nil {
		return 0, err
	}
	var hosts []string
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			rows.Close()
			return 0, err
		}
		hosts = append(hosts, host)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	ts := d.Exploration(expID)
	var desc string
	logDiscarded(fmt.Sprintf("CreateGoalsFromScope task description task_id=%d", taskID), d.QueryRow(`SELECT COALESCE(description,'') FROM tasks WHERE id=$1`, taskID).Scan(&desc))
	drafts := goalspec.DeriveAreaGoals(hosts, desc)
	created := 0
	for _, draft := range drafts {
		primary := ""
		if len(draft.Target) > 0 {
			primary = draft.Target[0]
		}
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id=$1 AND kind='goal' AND payload->'target' ? $2)`, expID, primary).Scan(&exists); err != nil {
			return created, err
		}
		if exists {
			continue
		}
		payload := map[string]any{
			"text":               draft.Text,
			"target":             draft.Target,
			"success_criteria":   draft.SuccessCriteria,
			"proof_required":     draft.ProofRequired,
			"budget_max_intents": draft.BudgetMaxIntents,
			"source":             "scope",
		}
		if _, err := ts.AddGoal(payload, "system"); err != nil {
			return created, err
		}
		created++
	}
	return created, nil
}
