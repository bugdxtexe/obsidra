package db

import (
	"context"
	"fmt"
	"strings"
)

// Access states recorded per host/path. They distinguish "the route is not served"
// from "the gateway demands a subscription" from "policy forbids it", which a bare
// 404/403 does not.
const (
	AccessReachable = "reachable"
	AccessGatedKey  = "gated_subscription"
	AccessGatedAuth = "gated_auth"
	AccessForbidden = "forbidden_policy"
	AccessNotRouted = "not_routed"
	AccessError     = "server_error"
	AccessOther     = "other"
)

// ClassifySurfaceAccess derives an access state from one response. The challenge text
// is preserved when the edge advertises what it wants (e.g. Azure APIM names the
// subscription-key header), so a later run can retry with the right contract.
func ClassifySurfaceAccess(status int, headers map[string][]string, body []byte) (state, challenge string) {
	for key, vals := range headers {
		if !strings.EqualFold(key, "www-authenticate") {
			continue
		}
		for _, v := range vals {
			if i := strings.Index(strings.ToLower(v), "realm="); i >= 0 {
				challenge = strings.TrimSpace(v)
			}
		}
	}
	lowerBody := strings.ToLower(string(body))
	switch {
	case status >= 200 && status < 300:
		return AccessReachable, challenge
	case status == 401:
		if strings.Contains(strings.ToLower(challenge), "azureapimanagementkey") ||
			strings.Contains(lowerBody, "subscription key") {
			return AccessGatedKey, challenge
		}
		return AccessGatedAuth, challenge
	case status == 403:
		return AccessForbidden, challenge
	case status == 404:
		return AccessNotRouted, challenge
	case status >= 500:
		return AccessError, challenge
	}
	return AccessOther, challenge
}

// RecordSurfaceAccess upserts one host/path access state and reports whether the state
// changed from the previously recorded one (a new row counts as a change).
func (s *AssetStore) RecordSurfaceAccess(ctx context.Context, taskID int64, host, path string, status int, headers map[string][]string, body []byte) (state string, changed bool, prev string, err error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return "", false, "", nil
	}
	state, challenge := ClassifySurfaceAccess(status, headers, body)
	host = DomainKey(host)
	if host == "" {
		host = "unknown"
	}
	if path == "" {
		path = "/"
	}
	evidence := strings.TrimSpace(string(body))
	if len(evidence) > 4000 {
		evidence = evidence[:4000]
	}
	logDiscarded(fmt.Sprintf("RecordSurfaceAccessState prev state task_id=%d host=%s path=%s", taskID, host, path), s.db.QueryRowContext(ctx, `SELECT state FROM surface_access_state WHERE task_id=$1 AND host=$2 AND path=$3`,
		taskID, host, path).Scan(&prev))
	changed = prev != state
	if _, err = s.db.ExecContext(ctx, `INSERT INTO surface_access_state
(task_id, host, path, state, http_status, challenge, evidence, checked_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,now())
ON CONFLICT (task_id, host, path) DO UPDATE
SET state=$4, http_status=$5, challenge=$6, evidence=$7, checked_at=now()`,
		taskID, host, path, state, status, challenge, evidence); err != nil {
		return state, false, prev, err
	}
	return state, changed, prev, nil
}

// AccessStateChangeNote is a short human note for a recorded state transition.
func AccessStateChangeNote(prev, next string) string {
	if prev == "" || prev == next {
		return ""
	}
	return "access state changed: " + prev + " -> " + next
}

// SurfaceAccessRow is one recorded access state, shaped for the planner digest.
type SurfaceAccessRow struct {
	Host      string `json:"host"`
	Path      string `json:"path"`
	State     string `json:"state"`
	Status    int    `json:"status"`
	Challenge string `json:"challenge,omitempty"`
}

// SurfaceAccessDigest returns the access states worth showing the planner, worst and
// most actionable first (gated subscription before forbidden before not-routed before
// reachable), newest first within a state. Bounded by limit.
func (s *AssetStore) SurfaceAccessDigest(taskID int64, limit int) ([]SurfaceAccessRow, int, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, 0, nil
	}
	var total int
	if err := s.db.QueryRow(`SELECT count(*) FROM surface_access_state WHERE task_id=$1`, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 50 {
		limit = 12
	}
	rows, err := s.db.Query(`SELECT host, path, state, http_status, challenge
FROM surface_access_state WHERE task_id=$1
ORDER BY CASE state
    WHEN 'gated_subscription' THEN 0
    WHEN 'gated_auth' THEN 1
    WHEN 'forbidden_policy' THEN 2
    WHEN 'server_error' THEN 3
    WHEN 'not_routed' THEN 4
    WHEN 'reachable' THEN 5
    ELSE 6 END, checked_at DESC
LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []SurfaceAccessRow{}
	for rows.Next() {
		var r SurfaceAccessRow
		if err := rows.Scan(&r.Host, &r.Path, &r.State, &r.Status, &r.Challenge); err != nil {
			return nil, 0, err
		}
		if len(r.Challenge) > 160 {
			r.Challenge = r.Challenge[:160]
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}
