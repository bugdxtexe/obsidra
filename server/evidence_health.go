package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"obsidra/db"
)

// evidenceHealth answers the operator question the UI could not: is the current hunt
// producing verifiable evidence? It combines the capture toggle, the newest recorded
// exchange, in-scope exchange counts for the last hour and program UA compliance.
type evidenceHealth struct {
	CaptureEnabled       bool       `json:"capture_enabled"`
	UASuffix             string     `json:"ua_suffix,omitempty"`
	LastCaptureAt        *time.Time `json:"last_capture_at,omitempty"`
	ZeroCaptureMinutes   int        `json:"zero_capture_minutes,omitempty"`
	InScopeExchanges     int        `json:"in_scope_exchanges_1h"`
	UACompliantExchanges int        `json:"ua_compliant_exchanges_1h"`
	UAMissingExchanges   int        `json:"ua_missing_exchanges_1h"`
	ActiveIntents        int        `json:"active_intents"`
	RecordingFailures    int64      `json:"recording_failures"`
	RecordingLastError   string     `json:"recording_last_error,omitempty"`
	RecordingLastErrorAt *time.Time `json:"recording_last_error_at,omitempty"`
	RecordingDegraded    bool       `json:"recording_degraded"`
	// TR-1: hosts currently tunneled transparently (unrecorded) after a
	// proxy-caused MITM failure, and the cumulative flag count.
	PassthroughHosts int    `json:"passthrough_hosts"`
	PassthroughFlags int64  `json:"passthrough_flags"`
	FTSPending       int64  `json:"fts_pending"`
	FTSDeadLetter    int64  `json:"fts_dead_letter"`
	Status           string `json:"status"`
	Reason           string `json:"reason,omitempty"`
}

func (s *Server) taskEvidenceHealth(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, 500, "task id: "+err.Error())
		return
	}
	h := evidenceHealth{CaptureEnabled: s.m.TrafficEnabled()}
	h.UASuffix = resolveTaskUASuffix(s.m.pg, t.Description)
	if tr := s.m.Traffic(); tr != nil {
		rh := tr.RecordingHealth()
		h.RecordingFailures = rh.Failures
		h.PassthroughHosts = rh.PassthroughHosts
		h.PassthroughFlags = rh.PassthroughFlags
		h.FTSPending = rh.FTSPending
		h.FTSDeadLetter = rh.FTSDeadLetter
		h.RecordingLastError = rh.LastError
		if rh.LastErrorAt > 0 {
			at := time.Unix(rh.LastErrorAt, 0)
			h.RecordingLastErrorAt = &at
			// A failure after the last successful capture is an active incident; an old
			// failure followed by newer successful records is degraded-but-recovered.
			h.RecordingDegraded = rh.Failures > 0 && rh.LastErrorAt >= rh.LastRecordAt
		}
	}
	if s.m.pg != nil {
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE kind='intent' AND state='running' AND exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1)`, taskID).Scan(&h.ActiveIntents); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	var scopes []db.TaskScope
	if as := s.m.Assets(); as != nil {
		scopes, _ = as.ListTaskScope(taskID)
	}
	if tr := s.m.Traffic(); tr != nil && tr.DB() != nil {
		rows, err := tr.DB().Query(`SELECT ts,host,COALESCE(req_ua,'') FROM exchanges WHERE ts > strftime('%s','now')-3600`)
		if err == nil {
			now := time.Now()
			var newest time.Time
			for rows.Next() {
				var ts int64
				var host, ua string
				if rows.Scan(&ts, &host, &ua) != nil {
					continue
				}
				if !evidenceScopeAllows(scopes, host) {
					continue
				}
				h.InScopeExchanges++
				if h.UASuffix == "" || strings.HasSuffix(ua, h.UASuffix) {
					h.UACompliantExchanges++
				} else {
					h.UAMissingExchanges++
				}
				if ts > 0 {
					if at := time.Unix(ts, 0); at.After(newest) {
						newest = at
					}
				}
			}
			rows.Close()
			if !newest.IsZero() {
				h.LastCaptureAt = &newest
				h.ZeroCaptureMinutes = int(now.Sub(newest).Minutes())
			}
		}
	}
	switch {
	case !h.CaptureEnabled:
		h.Status, h.Reason = "capture_off", "traffic capture is disabled; HTTP evidence is not being recorded"
	case h.RecordingDegraded:
		h.Status = "recording_degraded"
		h.Reason = fmt.Sprintf("traffic recorder dropped at least one exchange (%d failure(s)); recent evidence may be missing: %s", h.RecordingFailures, h.RecordingLastError)
	case h.PassthroughHosts > 0:
		// TR-1: passthrough is a deliberate, bounded fallback (TTL + re-probe),
		// but those hosts produce no recorded evidence while it lasts.
		h.Status = "passthrough_hosts"
		h.Reason = fmt.Sprintf("%d host(s) are currently tunneled without recording after MITM failures (%d flag(s) total); they are re-probed automatically", h.PassthroughHosts, h.PassthroughFlags)
	case h.ActiveIntents > 0 && h.InScopeExchanges == 0:
		h.Status, h.Reason = "no_evidence", "in-scope intents run but no in-scope exchange was captured in the last hour"
	case h.UAMissingExchanges > 0:
		h.Status, h.Reason = "ua_noncompliant", "some captured requests do not carry the program-required User-Agent suffix"
	default:
		h.Status = "ok"
	}
	writeJSON(w, 200, h)
}

// evidenceScopeAllows reports whether host is authorized by any declared
// task scope row, mirroring the canonical gate
// (db.AssetStore.TaskAllowsHostAuthorized) for the row kinds a pure
// in-memory check can decide:
//
//   - root_domain authorizes the host and its whole subtree;
//   - subdomain and dependency authorize exactly the declared host —
//     "app.example.com" does NOT make "evil.app.example.com" in scope
//     (the previous wildcard-suffix matching here was broader than the
//     gate every other path enforces);
//   - ip/cidr authorize addresses inside the declared prefix;
//   - keyword rows authorize host-shaped globs (path.Match), as canonical.
//
// Rows accumulated automatically from discovery (source="auto") never
// authorize, matching the canonical gate's authorized-only filter. Note
// the deliberate asymmetry when ONLY auto rows exist: the canonical gate
// falls back to the task's declared targets, which this pure predicate
// cannot see, so it fails closed (false) instead.
//
// company and icp rows are decided by DB lookups in the canonical gate
// and have no pure equivalent; they never match here. Callers needing
// those must use TaskAllowsHostAuthorized directly.
func evidenceScopeAllows(scopes []db.TaskScope, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	for _, sc := range scopes {
		if strings.EqualFold(strings.TrimSpace(sc.Source), "auto") {
			continue
		}
		switch sc.Kind {
		case "root_domain":
			d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sc.Domain), "."))
			if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
				return true
			}
		case "subdomain", "dependency":
			d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sc.Domain), "."))
			if d != "" && host == d {
				return true
			}
		case "ip", "cidr":
			if _, network, err := net.ParseCIDR(strings.TrimSpace(sc.Net)); err == nil && ip != nil && network.Contains(ip) {
				return true
			}
		case "keyword":
			v := sc.Value
			if v == "" || strings.ContainsAny(v, " \t") || !strings.Contains(v, ".") {
				continue
			}
			if ok, err := path.Match(v, host); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// taskCanonicalSurface serves the task's canonical route inventory
// (authority × method × path_template), typed input vectors across all 9
// parameter locations, and active hypotheses for the Overview tab matrix.
func (s *Server) taskCanonicalSurface(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, 500, "task id: "+err.Error())
		return
	}
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{
			"routes":     []db.CanonicalRoute{},
			"inputs":     []db.CanonicalInput{},
			"hypotheses": []db.Hypothesis{},
			"summary": map[string]any{
				"total_routes":       0,
				"total_inputs":       0,
				"object_id_inputs":   0,
				"state_token_inputs": 0,
				"open_hypotheses":    0,
				"by_location":        map[string]int{},
				"by_method":          map[string]int{},
			},
		})
		return
	}
	// Refresh recon_observations -> canonical surface asynchronously at most once
	// every 60s per task so GET /api/tasks/{id}/canonical-surface never blocks for
	// 7-11s re-syncing tens of thousands of rows on every UI read.
	s.triggerAsyncCanonicalSync(taskID)
	routes, inputs, hypotheses, err := s.m.pg.ListTaskCanonicalSurface(r.Context(), taskID, 300)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if routes == nil {
		routes = []db.CanonicalRoute{}
	}
	if inputs == nil {
		inputs = []db.CanonicalInput{}
	}
	if hypotheses == nil {
		hypotheses = []db.Hypothesis{}
	}
	byLocation := map[string]int{}
	byMethod := map[string]int{}
	objectIDs := 0
	stateTokens := 0
	for _, rt := range routes {
		byMethod[db.CanonicalMethodLabel(rt.Method)]++
	}
	for _, in := range inputs {
		byLocation[in.Location]++
		if in.IsObjectID {
			objectIDs++
		}
		if in.IsStateToken {
			stateTokens++
		}
	}
	openHyps := 0
	for _, h := range hypotheses {
		if h.State == "proposed" || h.State == "claimed" || h.State == "open" {
			openHyps++
		}
	}
	// The route list is capped at 300 rows; report the task's true canonical route
	// count so the UI never presents the page size as the surface size (task 144:
	// 559 canonical routes shown as "300 routes / ALL 300").
	routesTotal := len(routes)
	if n, cerr := s.m.pg.CountTaskCanonicalRoutes(r.Context(), taskID); cerr == nil {
		routesTotal = n
	} else {
		fmt.Printf("[canonical-surface] route total task=%d: %v\n", taskID, cerr)
	}
	if routesTotal > len(routes) {
		// The per-method counts above only saw the capped page; replace them with
		// the full task counts so filter chips do not undercount.
		if full, merr := s.m.pg.CountTaskCanonicalRoutesByMethod(r.Context(), taskID); merr == nil && len(full) > 0 {
			byMethod = full
		}
	}
	writeJSON(w, 200, map[string]any{
		"routes":     routes,
		"inputs":     inputs,
		"hypotheses": hypotheses,
		"summary": map[string]any{
			"total_routes":       len(routes),
			"routes_total":       routesTotal,
			"routes_shown":       len(routes),
			"total_inputs":       len(inputs),
			"object_id_inputs":   objectIDs,
			"state_token_inputs": stateTokens,
			"open_hypotheses":    openHyps,
			"by_location":        byLocation,
			"by_method":          byMethod,
		},
	})
}

var (
	canonicalSyncMu   sync.Mutex
	canonicalSyncLast = map[int64]time.Time{}
)

func (s *Server) triggerAsyncCanonicalSync(taskID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return
	}
	canonicalSyncMu.Lock()
	if time.Since(canonicalSyncLast[taskID]) < 60*time.Second {
		canonicalSyncMu.Unlock()
		return
	}
	canonicalSyncLast[taskID] = time.Now()
	canonicalSyncMu.Unlock()

	pg := s.m.pg
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	go func() {
		ctx, cancel := context.WithTimeout(baseCtx, 30*time.Second)
		defer cancel()
		_, _ = pg.SyncReconObservationsToCanonical(ctx, taskID)
	}()
}
