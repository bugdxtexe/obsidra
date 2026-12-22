package server

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/traffic"
)

// driftSample is one GET 200 response body observed for a URL template.
type driftSample struct {
	Template string
	Body     []byte
}

// summarizeDrift groups GET 200 response bodies by URL template and reports the
// templates whose body changed during the run: state drift. A template with one
// distinct body hash is stable; two or more means the resource changed between
// reads (other workers, the operator's own writes, or a reset) and baselines
// taken earlier are no longer valid. Pure so it can be tested without a store.
func summarizeDrift(samples []driftSample, limit int) []map[string]any {
	type acc struct {
		hashes map[string]struct{}
		n      int
	}
	by := map[string]*acc{}
	for _, s := range samples {
		a := by[s.Template]
		if a == nil {
			a = &acc{hashes: map[string]struct{}{}}
			by[s.Template] = a
		}
		sum := sha256.Sum256(s.Body)
		a.hashes[hex.EncodeToString(sum[:])] = struct{}{}
		a.n++
	}
	type row struct {
		template string
		distinct int
		samples  int
	}
	rows := make([]row, 0, len(by))
	for tpl, a := range by {
		if len(a.hashes) > 1 {
			rows = append(rows, row{template: tpl, distinct: len(a.hashes), samples: a.n})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].distinct != rows[j].distinct {
			return rows[i].distinct > rows[j].distinct
		}
		return rows[i].template < rows[j].template
	})
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, map[string]any{"template": r.template, "distinct_bodies": r.distinct, "samples": r.samples})
	}
	return out
}

// trafficTaskStats returns run-level HTTP traffic totals for one task's scope
// hosts (status classes, 404 share, distinct templates) and the state_drift
// list: URL templates whose GET 200 response body changed during the run. The
// traffic store is the recording proxy's index; nil store / unknown task yields
// nil so the graph_overview block is simply omitted.
func trafficTaskStats(pg *db.DB, tr *traffic.Traffic, taskID int64) (map[string]any, error) {
	if pg == nil || tr == nil || taskID <= 0 {
		return nil, nil
	}
	tdb := tr.DB()
	if tdb == nil {
		return nil, nil
	}
	var start time.Time
	if err := pg.QueryRow(`SELECT created_at FROM tasks WHERE id=$1`, taskID).Scan(&start); err != nil {
		return nil, err
	}
	var hosts []string
	if pg.Assets() != nil {
		if scopes, err := pg.Assets().ListTaskScope(taskID); err == nil {
			for _, h := range taskScopeHosts(scopes) {
				hosts = append(hosts, strings.ToLower(strings.TrimSpace(h)))
			}
		}
	}
	if len(hosts) == 0 {
		// No scope hosts recorded for this task: counting every exchange since
		// task start would mix in other tasks' traffic. Omit the block rather
		// than report numbers that look task-scoped but are not.
		return nil, nil
	}
	where := "ts >= ?"
	args := []any{start.Unix()}
	{
		ph := make([]string, len(hosts))
		for i, h := range hosts {
			ph[i] = "?"
			args = append(args, h)
		}
		where += " AND lower(host) IN (" + strings.Join(ph, ",") + ")"
	}
	var total, n404, n2xx, n401403, n5xx, templates int
	q := `SELECT count(*),
	       coalesce(sum(CASE WHEN status=404 THEN 1 ELSE 0 END),0),
	       coalesce(sum(CASE WHEN status BETWEEN 200 AND 299 THEN 1 ELSE 0 END),0),
	       coalesce(sum(CASE WHEN status IN (401,403) THEN 1 ELSE 0 END),0),
	       coalesce(sum(CASE WHEN status >= 500 THEN 1 ELSE 0 END),0),
	       count(distinct url_template)
	FROM exchanges WHERE ` + where
	if err := tdb.QueryRow(q, args...).Scan(&total, &n404, &n2xx, &n401403, &n5xx, &templates); err != nil {
		return nil, err
	}
	out := map[string]any{
		"total":               total,
		"ok_2xx":              n2xx,
		"not_found_404":       n404,
		"auth_denied_401_403": n401403,
		"server_errors_5xx":   n5xx,
		"distinct_templates":  templates,
		"scope_hosts":         len(hosts),
	}
	if total > 0 {
		out["not_found_share"] = float64(n404) / float64(total)
	}

	// state_drift: GET 200 response bodies per URL template, hashed.
	dq := `SELECT e.url_template, b.resp_body FROM exchanges e JOIN exchange_bodies b ON b.id = e.id
	WHERE e.ts >= ?`
	dargs := []any{start.Unix()}
	{
		ph := make([]string, len(hosts))
		for i, h := range hosts {
			ph[i] = "?"
			dargs = append(dargs, h)
		}
		dq += " AND lower(e.host) IN (" + strings.Join(ph, ",") + ")"
	}
	dq += " AND e.method='GET' AND e.status=200 AND e.resp_len BETWEEN 30 AND 120000"
	rows, err := tdb.Query(dq, dargs...)
	if err == nil {
		samples := make([]driftSample, 0, 256)
		for rows.Next() {
			var tpl string
			var body []byte
			if rows.Scan(&tpl, &body) == nil && len(body) > 0 {
				samples = append(samples, driftSample{Template: tpl, Body: body})
			}
		}
		rows.Close()
		drift := summarizeDrift(samples, 10)
		out["state_drift"] = drift
		out["state_drift_templates"] = len(drift)
		out["state_samples"] = len(samples)
	}
	out["note"] = "Run-level HTTP traffic for this task's scope hosts since task start. A high not_found_share means the round is spending its budget on enumeration; state_drift lists URL templates whose GET 200 body changed during the run (other workers or your own writes) - baselines taken before the change are stale, snapshot before/after any mutation."
	return out, nil
}

// trafficStatsFor adapts trafficTaskStats to the agent ToolSet seam.
func trafficStatsFor(pg *db.DB, tr *traffic.Traffic) func(taskID int64) (map[string]any, error) {
	return func(taskID int64) (map[string]any, error) {
		return trafficTaskStats(pg, tr, taskID)
	}
}
