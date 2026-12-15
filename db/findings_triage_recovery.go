package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PendingFinding is one finding that is still waiting for a triage verdict, with the
// task context the retry trigger message needs.
type PendingFinding struct {
	FindingID int64
	NodeID    int64
	TaskID    int64
	CreatedAt time.Time
	TaskDesc  string
	TaskGoal  string
}

// PendingFindingsForTriageRecovery returns findings still pending after minAge (and
// no older than maxAge) whose task is not deleted, oldest first. It is the recovery
// input for triage runs that were interrupted: a one-shot finding trigger never
// retries, so without this a restart mid-triage leaves the finding pending forever.
func (d *DB) PendingFindingsForTriageRecovery(minAge, maxAge time.Duration, limit int) ([]PendingFinding, error) {
	if limit <= 0 || limit > 50 {
		limit = 5
	}
	rows, err := d.Query(`
SELECT f.id, COALESCE(f.node_id,0), f.task_id, f.created_at,
       COALESCE(t.description,''), COALESCE(t.goal,'')
FROM findings f
JOIN tasks t ON t.id = f.task_id
WHERE f.status = 'pending'
  AND f.task_id IS NOT NULL
  AND t.deleted_at IS NULL
  AND COALESCE(t.paused, false) = false
  AND COALESCE(t.queued, false) = false
  AND f.created_at < now() - $1::interval
  AND f.created_at > now() - $2::interval
ORDER BY f.created_at ASC
LIMIT $3`,
		fmt.Sprintf("%d seconds", int(minAge.Seconds())),
		fmt.Sprintf("%d seconds", int(maxAge.Seconds())),
		limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingFinding
	for rows.Next() {
		var p PendingFinding
		if err := rows.Scan(&p.FindingID, &p.NodeID, &p.TaskID, &p.CreatedAt, &p.TaskDesc, &p.TaskGoal); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// MarkStuckPendingFindingNeedsReview terminates a pending finding whose
// recovery attempts are exhausted. Bounded retries stop storms, but without a
// terminal fallback a finding can sit in 'pending' forever (one production row
// stayed pending for 7 days after the stale lane hit MaxAttempts). The
// transition is guarded by status='pending' under a row lock; the event audit
// records the scheduler actor and reason. It returns false when the finding
// already moved on (triager verdict raced in).
func (d *DB) MarkStuckPendingFindingNeedsReview(findingID int64, note string) (bool, error) {
	if findingID <= 0 {
		return false, errors.New("finding id must be positive")
	}
	note = strings.TrimSpace(note)
	if note == "" {
		note = "triage recovery attempts exhausted; needs operator review"
	}
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	var current string
	if err := tx.QueryRow(`SELECT COALESCE(status,'') FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if current != FindingPending {
		return false, nil
	}
	res, err := tx.Exec(`UPDATE findings SET status=$1, acceptance_reason=$2, triage_actor='scheduler', triage_at=now()
WHERE id=$3 AND status=$4`, FindingNeedsReview, note, findingID, FindingPending)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return false, nil
	}
	if err := appendFindingEventTx(context.Background(), tx, FindingEvent{
		FindingID: findingID, Kind: "triage", Actor: "scheduler",
		FromStatus: FindingPending, ToStatus: FindingNeedsReview, Note: note,
	}); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	d.emitFindingTriageStatusNotification(findingID, FindingPending, FindingNeedsReview)
	return true, nil
}
