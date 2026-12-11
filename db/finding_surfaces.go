package db

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// SurfaceForURL derives the planner surface key for one URL: host plus the first path
// segment (e.g. host/mfa, host/DCPAdmin). It matches the granularity the planner uses
// in set_surface_verdict, so auto-closed and manually-closed surfaces agree.
func SurfaceForURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := DomainKey(u.Hostname())
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) > 0 && segs[0] != "" {
		return host + "/" + strings.ToLower(segs[0])
	}
	return host
}

// autoVerifyFindingSurfaces closes the surfaces a confirmed finding proved. Without
// this, the planner keeps opening new work on a tree that already produced a finding
// (task 499: 188 intents after the last finding).
func (d *DB) autoVerifyFindingSurfaces(ctx context.Context, taskID, findingID int64, assetIDs []int64) {
	if d == nil || taskID <= 0 || len(assetIDs) == 0 {
		return
	}
	rows, err := d.QueryContext(ctx, `SELECT COALESCE(url,'') FROM assets WHERE id = ANY($1)`, assetIDs)
	if err != nil {
		return
	}
	defer rows.Close()
	seen := map[string]bool{}
	as := d.Assets()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return
		}
		surface := SurfaceForURL(raw)
		if surface == "" || seen[surface] {
			continue
		}
		seen[surface] = true
		if _, _, err := as.SetSurfaceVerdict(taskID, surface, VerdictVerified, fmt.Sprintf("finding #%d proved this surface", findingID)); err != nil {
			logDiscarded(fmt.Sprintf("markFindingSurfacesVerified task_id=%d surface=%s finding_id=%d", taskID, surface, findingID), err)
		}
	}
}
