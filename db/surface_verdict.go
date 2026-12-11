package db

import (
	"fmt"
	"strings"
)

// Surface verdicts close an explored surface so planning does not keep spending on it.
const (
	VerdictVerified     = "verified"
	VerdictNotConfirmed = "not_confirmed"
	VerdictOutOfBudget  = "out_of_budget"
	VerdictBlocked      = "blocked"
)

// SetSurfaceVerdict records (or updates) the closure state of one surface and reports
// the previous verdict so a transition is visible to the caller.
func (s *AssetStore) SetSurfaceVerdict(taskID int64, surface, verdict, note string) (prev string, changed bool, err error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return "", false, fmt.Errorf("task id is required")
	}
	surface = strings.ToLower(strings.Trim(strings.TrimSpace(surface), "/"))
	if surface == "" {
		return "", false, fmt.Errorf("surface is required (e.g. host/path-prefix)")
	}
	switch verdict {
	case VerdictVerified, VerdictNotConfirmed, VerdictOutOfBudget, VerdictBlocked:
	default:
		return "", false, fmt.Errorf("invalid verdict %q", verdict)
	}
	logDiscarded(fmt.Sprintf("SetSurfaceVerdict prev verdict task_id=%d surface=%s", taskID, surface), s.db.QueryRow(`SELECT verdict FROM surface_verdict WHERE task_id=$1 AND surface=$2`, taskID, surface).Scan(&prev))
	changed = prev != verdict
	_, err = s.db.Exec(`INSERT INTO surface_verdict (task_id, surface, verdict, note, updated_at)
VALUES ($1,$2,$3,$4,now())
ON CONFLICT (task_id, surface) DO UPDATE SET verdict=$3, note=$4, updated_at=now()`,
		taskID, surface, verdict, strings.TrimSpace(note))
	return prev, changed, err
}

// SurfaceVerdictRow is one verdict in the planner digest.
type SurfaceVerdictRow struct {
	Surface string `json:"surface"`
	Verdict string `json:"verdict"`
	Note    string `json:"note,omitempty"`
	Intents int    `json:"intents"`
}

// SurfaceVerdictDigest lists closed surfaces, most restrictive first, bounded.
func (s *AssetStore) SurfaceVerdictDigest(taskID int64, limit int) ([]SurfaceVerdictRow, int, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, 0, nil
	}
	var total int
	if err := s.db.QueryRow(`SELECT count(*) FROM surface_verdict WHERE task_id=$1`, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 50 {
		limit = 15
	}
	rows, err := s.db.Query(`SELECT v.surface, v.verdict, v.note, COALESCE(sp.intents,0)
FROM surface_verdict v
LEFT JOIN surface_spend sp ON sp.task_id = v.task_id AND sp.surface = v.surface
WHERE v.task_id=$1
ORDER BY CASE v.verdict WHEN 'verified' THEN 0 WHEN 'not_confirmed' THEN 1 WHEN 'blocked' THEN 2
    WHEN 'out_of_budget' THEN 3 ELSE 4 END, v.updated_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []SurfaceVerdictRow{}
	for rows.Next() {
		var r SurfaceVerdictRow
		if err := rows.Scan(&r.Surface, &r.Verdict, &r.Note, &r.Intents); err != nil {
			return nil, 0, err
		}
		if len(r.Note) > 200 {
			r.Note = r.Note[:200]
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}
