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

// driftSample is one GET 200 response body observed for a host + URL template.
type driftSample struct {
	Host     string
	Template string
	Body     []byte
}

// summarizeDrift groups GET 200 response bodies by (host, URL template) and
// reports the pairs whose body changed during the run: state drift. A pair
// with one distinct body hash is stable; two or more means the resource changed
// between reads (other workers, the operator's own writes, or a reset) and
// baselines taken earlier are no longer valid. Pure so it can be tested without
// a store.
func summarizeDrift(samples []driftSample, limit int) []map[string]any {
	type acc struct {
		hashes map[string]struct{}
		n      int
	}
	type key struct{ host, template string }
	by := map[key]*acc{}
	for _, s := range samples {
		k := key{host: s.Host, template: s.Template}
		a := by[k]
		if a == nil {
			a = &acc{hashes: map[string]struct{}{}}
			by[k] = a
		}
		sum := sha256.Sum256(s.Body)
		a.hashes[hex.EncodeToString(sum[:])] = struct{}{}
		a.n++
	}
	type row struct {
		host     string
		template string
		distinct int
		samples  int
	}
	rows := make([]row, 0, len(by))
	for k, a := range by {
		if len(a.hashes) > 1 {
			rows = append(rows, row{host: k.host, template: k.template, distinct: len(a.hashes), samples: a.n})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].distinct != rows[j].distinct {
			return rows[i].distinct > rows[j].distinct
		}
		if rows[i].host != rows[j].host {
			return rows[i].host < rows[j].host
		}
		return rows[i].template < rows[j].template
	})
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, map[string]any{"host": r.host, "template": r.template, "distinct_bodies": r.distinct, "samples": r.samples})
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
	as := pg.Assets()
	if as == nil {
		return nil, nil
	}
	scopes, err := as.ListTaskScope(taskID)
	if err != nil {
		return nil, err
	}
	if len(scopes) == 0 {
		// No scope hosts recorded for this task: counting every exchange since
		// task start would mix in other tasks' traffic. Omit the block rather
		// than report numbers that look task-scoped but are not.
		return nil, nil
	}
	// Resolve observed hosts through the task's declared scope semantics instead
	// of an exact apex-host IN list: root_domain covers its subtree, ip/cidr
	// cover addresses in range, company/icp rows resolve via the canonical gate,
	// and subdomain/dependency rows stay exact.
	hostRows, err := tdb.Query(`SELECT DISTINCT lower(host) FROM exchanges WHERE ts >= ? AND COALESCE(host,'') <> ''`, start.Unix())
	if err != nil {
		return nil, err
	}
	var observedHosts []string
	for hostRows.Next() {
		var h string
		if hostRows.Scan(&h) == nil {
			h = strings.ToLower(strings.TrimSpace(h))
			if h != "" {
				observedHosts = append(observedHosts, h)
			}
		}
	}
	if err := hostRows.Err(); err != nil {
		hostRows.Close()
		return nil, err
	}
	hostRows.Close()
	hasExclusions := true
	if err := pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_scope_exclusion WHERE task_id=$1)`, taskID).Scan(&hasExclusions); err != nil {
		return nil, err
	}
	hosts := make([]string, 0, len(observedHosts))
	for _, h := range observedHosts {
		if evidenceScopeAllows(scopes, h) && !hasExclusions {
			hosts = append(hosts, h)
			continue
		}
		if allowed, aerr := as.TaskAllowsHostAuthorized(taskID, h); aerr == nil && allowed {
			hosts = append(hosts, h)
		}
	}
	where := "ts >= ?"
	args := []any{start.Unix()}
	if len(hosts) == 0 {
		where += " AND 1=0"
	} else {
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
	dq := `SELECT lower(e.host), e.url_template, b.resp_body FROM exchanges e JOIN exchange_bodies b ON b.id = e.id
	WHERE e.ts >= ?`
	dargs := []any{start.Unix()}
	if len(hosts) == 0 {
		dq += " AND 1=0"
	} else {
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
			var host, tpl string
			var body []byte
			if rows.Scan(&host, &tpl, &body) == nil && len(body) > 0 {
				samples = append(samples, driftSample{Host: strings.ToLower(strings.TrimSpace(host)), Template: tpl, Body: body})
			}
		}
		rows.Close()
		allDrift := summarizeDrift(samples, 0)
		totalDrift := len(allDrift)
		drift := allDrift
		if len(drift) > 10 {
			drift = drift[:10]
		}
		out["state_drift"] = drift
		out["state_drift_templates"] = totalDrift
		out["state_samples"] = len(samples)
	}
	out["note"] = "Run-level HTTP traffic for this task's authorized scope since task start. A high not_found_share means the round is spending its budget on enumeration; state_drift lists (host, URL template) pairs whose GET 200 body changed during the run (other workers or your own writes) - baselines taken before the change are stale, snapshot before/after any mutation."
	return out, nil
}

// trafficStatsFor adapts trafficTaskStats to the agent ToolSet seam.
func trafficStatsFor(pg *db.DB, tr *traffic.Traffic) func(taskID int64) (map[string]any, error) {
	return func(taskID int64) (map[string]any, error) {
		return trafficTaskStats(pg, tr, taskID)
	}
}
