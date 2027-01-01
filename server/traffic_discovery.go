package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/jsanalysis"
	"obsidra/traffic"
)

// trafficDiscoveryInterval runs every 2 minutes so newly captured routes, auth
// principals, observed objects, capability gates, and JS bundles reach active hunts
// promptly instead of lagging 10+ minutes behind live workers.
const trafficDiscoveryInterval = 2 * time.Minute

// startTrafficDiscoveryLoop turnes captured traffic into endpoint assets for
// tasks whose authorized scope contains the observed host. This is the missing
// bridge behind "39k captured exchanges, 1.3k endpoint assets": the proxy saw
// surfaces the asset graph never learned about.
func (s *Server) startTrafficDiscoveryLoop(ctx context.Context) {
	// Re-analyze existing protected JS bodies with a newer analyzer version in
	// the background. This is separate from the active-task discovery loop so
	// paused hunts also get the broader extraction without being resumed.
	go func() {
		timer := time.NewTimer(30 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		s.backfillJSAnalysisVersions(ctx)
	}()
	go func() {
		// Do not compete with startup restores or the first planner round.
		timer := time.NewTimer(20 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		last := time.Now().Add(-24 * time.Hour)
		for {
			promoted, skipped, ok, cursor := s.promoteCapturedEndpointsWithStatus(ctx, last)
			hints := s.extractSchemaOraclesIntoHints(ctx, last)
			identities := s.captureCreatedIdentities(ctx, last, 1000)
			gates, principals := s.extractCapabilityGatesAndPrincipals(ctx, last)
			authP, obsObjs, cells := s.extractAuthMatrixArtifacts(ctx, last)
			expiredLearnings := s.expireContradictedTargetLearnings(ctx, last)
			jsAnalyzed, jsPromoted := s.autoAnalyzeCapturedJS(ctx, 25)
			if identities > 0 || gates > 0 || principals > 0 || authP > 0 || obsObjs > 0 || cells > 0 || expiredLearnings > 0 {
				log.Printf("[discovery] provenance: %d identity row(s), %d gate(s), %d seeded principal(s), %d auth principal(s), %d observed object(s), %d auth matrix cell(s), %d expired learning(s)",
					identities, gates, principals, authP, obsObjs, cells, expiredLearnings)
			}
			if promoted > 0 || skipped > 0 || hints > 0 || jsAnalyzed > 0 || jsPromoted > 0 {
				log.Printf("[discovery] surface: %d endpoint(s) upserted, %d outside scope, %d schema-oracle hint(s), %d JS bundle(s) auto-analyzed (%d route(s) promoted)",
					promoted, skipped, hints, jsAnalyzed, jsPromoted)
			}
			if ok {
				// TR-16: cursor is the oldest-unprocessed boundary from the
				// ASC page walk, never a wall-clock jump past a truncated
				// window (which permanently skipped unprocessed exchanges).
				last = cursor
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(trafficDiscoveryInterval):
			}
		}
	}()
}

// backfillJSAnalysisVersions upgrades js_files whose latest analysis record is
// missing or from an older analyzer version. It processes tasks independently
// and persists a completion flag so restarts do not redo finished work.
func (s *Server) backfillJSAnalysisVersions(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	// The _r2 suffix re-runs the corrected LEFT JOIN upgrade once on
	// deployments that already recorded the older v3 completion flag.
	flagKey := "js_backfill_" + jsanalysis.DefaultAnalyzerVersion + "_r2"
	if v, _, _ := s.m.pg.GetSetting(flagKey); v == "true" {
		return
	}
	// Give each file one bounded retry budget for the new analyzer version,
	// even if an older version previously exhausted its attempts. The reset
	// only applies when the latest record is still from another version, so a
	// failed v3 record is not retried forever across restarts.
	if _, rerr := s.m.pg.ExecContext(ctx, `
UPDATE js_files f
SET metadata = jsonb_set(COALESCE(f.metadata, '{}'::jsonb), '{auto_retry_attempts}', '0'::jsonb, true)
WHERE COALESCE((f.metadata->>'auto_retry_attempts')::int, 0) >= $2
  AND (
    SELECT r.version
    FROM js_analysis_records r
    WHERE r.file_id = f.id
    ORDER BY r.updated_at DESC, r.id DESC
    LIMIT 1
  ) IS DISTINCT FROM $1`, jsanalysis.DefaultAnalyzerVersion, jsPipelineAutoRetryMaxAttempts); rerr != nil {
		log.Printf("[js-backfill] retry attempt reset failed: %v", rerr)
	}
	rows, err := s.m.pg.QueryContext(ctx, `
SELECT f.task_id, t.exploration_id,
       count(*) AS files,
       count(*) FILTER (WHERE lower(split_part(f.url,'?',1)) LIKE '%.map') AS maps
FROM js_files f
JOIN tasks t ON t.id = f.task_id
LEFT JOIN LATERAL (
  SELECT version
  FROM js_analysis_records
  WHERE file_id = f.id
  ORDER BY updated_at DESC, id DESC
  LIMIT 1
) r ON true
WHERE f.task_id IS NOT NULL
  AND t.exploration_id > 0
  AND t.deleted_at IS NULL
  AND (r.version IS NULL OR r.version <> $1)
GROUP BY f.task_id, t.exploration_id
ORDER BY maps DESC, files DESC`, jsanalysis.DefaultAnalyzerVersion)
	if err != nil {
		log.Printf("[js-backfill] task query failed: %v", err)
		return
	}
	type target struct{ taskID, expID int64 }
	var targets []target
	for rows.Next() {
		var t target
		var files, maps int64
		if rows.Scan(&t.taskID, &t.expID, &files, &maps) == nil {
			targets = append(targets, t)
		}
	}
	rows.Close()
	total := 0
	for ctx.Err() == nil {
		progressed := false
		for _, t := range targets {
			if ctx.Err() != nil {
				return
			}
			unlock := lockJSTask(t.taskID)
			n, _, attempted, rerr := s.retryFailedJSAnalysesProgress(ctx, t.taskID, t.expID, jsPipelineAutoRetryPerCycle)
			unlock()
			if rerr != nil {
				log.Printf("[js-backfill] task %d retry failed, aborting upgrade without completion flag: %v", t.taskID, rerr)
				return
			}
			if attempted == 0 {
				continue
			}
			progressed = true
			total += n
			_, _ = s.m.PG().SyncReconObservationsToCanonical(ctx, t.taskID)
			log.Printf("[js-backfill] task %d attempted %d JS bundle(s), re-analyzed %d with %s (total %d)", t.taskID, attempted, n, jsanalysis.DefaultAnalyzerVersion, total)
		}
		if !progressed {
			break
		}
	}
	if ctx.Err() == nil {
		if err := s.m.pg.SetSetting(flagKey, "true"); err != nil {
			log.Printf("[js-backfill] completion flag failed: %v", err)
		}
		log.Printf("[js-backfill] analyzer %s upgrade complete: %d bundle(s)", jsanalysis.DefaultAnalyzerVersion, total)
	}
}

// promoteCapturedEndpoints reads parameterized exchanges captured since `since`
// and upserts them as endpoint assets attached to every matching active task.
func (s *Server) promoteCapturedEndpoints(ctx context.Context, since time.Time) (promoted, skipped int) {
	promoted, skipped, _, _ = s.promoteCapturedEndpointsWithStatus(ctx, since)
	return promoted, skipped
}

// TR-4 (partial, ingest routing deferred): promotion still upserts via
// AssetStore.UpsertEndpoint directly instead of the ingest.Insert gate.
// Routing through Insert is not a drop-in swap here: Insert reloads the
// asset intercept rules on every call, and promotion runs per
// (candidate × task) at up to 50k candidates per cycle, so each pair
// would re-load global + task rules; the canonical-route ingest must
// also be sequenced from Insert's per-item Outcome IDs, and Insert's
// source attribution (Worker/OwnerNode intent anchoring) has no
// equivalent for a background loop with no intent. That needs a batched
// gate API in ingest/ (rules loaded once per cycle) — outside this
// change's ownership. What does match the canonical gate now is which
// tasks a candidate may promote into: captureCandidateTasks routes via
// evidenceScopeAllows, whose semantics mirror
// TaskAllowsHostAuthorized (exact subdomain/dependency, root_domain
// tree, ip/cidr prefix, auto rows ignored). The residual delta versus
// Insert is the intercept-rule gate only.
// promoteCapturedEndpointsWithStatus walks captured endpoints oldest-first
// in bounded pages (TR-16) and returns a cursor at the oldest-unprocessed
// boundary: the max exchange ts scanned. The caller must advance its `since`
// only to this cursor — the previous DESC+LIMIT read followed by a
// wall-clock jump permanently skipped every exchange older than the
// truncated window's edge.
func (s *Server) promoteCapturedEndpointsWithStatus(ctx context.Context, since time.Time) (promoted, skipped int, ok bool, cursor time.Time) {
	cursor = since
	if s == nil || s.m == nil {
		return 0, 0, false, cursor
	}
	tr := s.m.Traffic()
	as := s.m.Assets()
	if tr == nil || as == nil || s.m.pg == nil {
		return 0, 0, false, cursor
	}
	scopes := s.trafficDiscoveryScopes(ctx)
	if len(scopes) == 0 {
		// No active tasks to promote into: advance past the window (as the
		// pre-TR-16 loop did) rather than rescanning it every cycle. New
		// tasks still get the 24h provenance rescans in the other extractors.
		return 0, 0, true, time.Unix(time.Now().Unix(), 0)
	}
	// DB-11: typed canonical-ingest drops aggregate per cycle and log once
	// (deferred summary), instead of silent success or per-row spam.
	drops := ingestDropCounts{}
	defer drops.logSummary("traffic promotion")

	const pageLimit = 5000
	const maxPages = 20
	cursorTS := since.Unix()
	for page := 0; page < maxPages; page++ {
		if ctx.Err() != nil {
			return promoted, skipped, false, time.Unix(cursorTS, 0)
		}
		candidates, nextSince, truncated, err := tr.CapturedEndpointsPage(ctx, cursorTS, pageLimit)
		if err != nil {
			log.Printf("[discovery] captured endpoint read: %v", err)
			return promoted, skipped, false, time.Unix(cursorTS, 0)
		}
		for _, c := range candidates {
			tasks := captureCandidateTasks(c, scopes)
			if len(tasks) == 0 {
				skipped++
				continue
			}
			if !upsertCandidateAcrossTasksWithCanonical(
				c,
				tasks,
				func(req db.UpsertEndpointReq) (int64, error) {
					return as.UpsertEndpoint(req)
				},
				func(taskID int64, assetID *int64, rawURL, method string, params []map[string]any) (db.IngestDropReason, error) {
					_, reason, err := s.m.pg.IngestCanonicalEndpointWithAuthResult(ctx, taskID, assetID, rawURL, method, "traffic", params, c.AuthScheme)
					return reason, err
				},
				drops,
			) {
				skipped++
				continue
			}
			promoted++
		}
		if !truncated {
			if len(candidates) == 0 {
				// Window drained: advance to now so an idle recorder does
				// not rescan a growing empty window every cycle.
				return promoted, skipped, true, time.Unix(time.Now().Unix(), 0)
			}
			return promoted, skipped, true, time.Unix(nextSince, 0)
		}
		if nextSince <= cursorTS {
			nextSince = cursorTS + 1 // same-second saturation: force progress
		}
		cursorTS = nextSince
	}
	// Page budget exhausted: cursor stays at the oldest-unprocessed boundary
	// (max ts scanned; rows after it remain for the next cycle).
	return promoted, skipped, true, time.Unix(cursorTS, 0)
}

// ingestDropCounts aggregates DB-11 canonical-ingest drop reasons over one
// promotion cycle (or one mobile pipeline run) so drops are visible in a
// single summary line instead of being indistinguishable from success
// (per-row logging at promotion scale would drown the log).
type ingestDropCounts map[db.IngestDropReason]int

// ingestDropErrorKey buckets real ingest errors (non-nil err) separately from
// typed silent drops so a broken store cannot masquerade as noise filtering.
const ingestDropErrorKey = db.IngestDropReason("error")

func (c ingestDropCounts) record(reason db.IngestDropReason, err error) {
	if c == nil {
		return
	}
	if err != nil {
		c[ingestDropErrorKey]++
		return
	}
	if reason != db.IngestDropNone {
		c[reason]++
	}
}

func (c ingestDropCounts) logSummary(cycle string) {
	if len(c) == 0 {
		return
	}
	reasons := make([]string, 0, len(c))
	for r := range c {
		reasons = append(reasons, string(r))
	}
	sort.Strings(reasons)
	parts := make([]string, 0, len(reasons))
	for _, r := range reasons {
		parts = append(parts, fmt.Sprintf("%s=%d", r, c[db.IngestDropReason(r)]))
	}
	log.Printf("[discovery] canonical ingest drops (%s): %s", cycle, strings.Join(parts, " "))
}

// upsertCandidateAcrossTasks attaches a discovered endpoint candidate to every
// active task whose authorized scope covers the host, rather than only tasks[0].
func upsertCandidateAcrossTasks(c traffic.CapturedEndpoint, tasks []int64, upsert func(db.UpsertEndpointReq) error) bool {
	return upsertCandidateAcrossTasksWithCanonical(
		c,
		tasks,
		func(req db.UpsertEndpointReq) (int64, error) {
			return 0, upsert(req)
		},
		nil,
		nil,
	)
}

func upsertCandidateAcrossTasksWithCanonical(
	c traffic.CapturedEndpoint,
	tasks []int64,
	upsert func(db.UpsertEndpointReq) (int64, error),
	ingestCanonical func(taskID int64, assetID *int64, rawURL, method string, params []map[string]any) (db.IngestDropReason, error),
	drops ingestDropCounts,
) bool {
	anyOK := false
	for _, taskID := range tasks {
		assetID, err := upsert(db.UpsertEndpointReq{
			URL:    c.URL,
			Method: c.Method,
			Params: c.Params,
			TaskID: taskID,
		})
		if err != nil {
			log.Printf("[discovery] upsert %s %s for task %d: %v", c.Method, c.URL, taskID, err)
			continue
		}
		if ingestCanonical != nil {
			var aidPtr *int64
			if assetID > 0 {
				aid := assetID
				aidPtr = &aid
			}
			// DB-11: record into the per-cycle aggregate (summary logged once
			// by the promotion loop); no per-row logging at this scale. The
			// db layer already logs scope-lookup failures with context.
			reason, cerr := ingestCanonical(taskID, aidPtr, c.URL, c.Method, c.Params)
			drops.record(reason, cerr)
		}
		anyOK = true
	}
	return anyOK
}

// trafficDiscoveryScopes returns the authorized scope rows of active (non-terminal,
// non-paused) tasks so background discovery and deep JS RE never burn LLM calls on paused tasks.
func (s *Server) trafficDiscoveryScopes(ctx context.Context) map[int64][]db.TaskScope {
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id FROM tasks
WHERE deleted_at IS NULL
  AND COALESCE(paused, false) = false
  AND COALESCE(status,'created') NOT IN ('done','failed','timeout','cancelled')`)
	if err != nil {
		log.Printf("[discovery] task list: %v", err)
		return nil
	}
	defer rows.Close()
	out := map[int64][]db.TaskScope{}
	as := s.m.Assets()
	for rows.Next() {
		var id int64
		if rows.Scan(&id) != nil {
			continue
		}
		if scopes, err := as.ListTaskScope(id); err == nil && len(scopes) > 0 {
			out[id] = scopes
		}
	}
	return out
}

// captureCandidateTasks returns every active task whose authorized scope contains
// the captured host. Deterministic order makes promotion reproducible.
func captureCandidateTasks(c traffic.CapturedEndpoint, scopes map[int64][]db.TaskScope) []int64 {
	host := strings.TrimSpace(c.Host)
	if host == "" {
		return nil
	}
	out := make([]int64, 0, 2)
	for taskID, rows := range scopes {
		if evidenceScopeAllows(rows, host) {
			out = append(out, taskID)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// extractSchemaOraclesIntoHints turns captured 4xx field oracles into per-task hint
// nodes so every sibling worker sees "POST /group/appointments/transfers requires
// transfer_authorisation" without digging through another worker's transcript. This is
// the cross-worker channel that was missing when three workers re-derived the same
// schema one 422 at a time. Deduped by (route, field, kind) per task.
func (s *Server) extractSchemaOraclesIntoHints(ctx context.Context, since time.Time) int {
	tr := s.m.Traffic()
	if tr == nil || s.m.pg == nil {
		return 0
	}
	oracles, err := tr.CapturedSchemaOracles(ctx, since, 5000)
	if err != nil {
		log.Printf("[discovery] schema oracle read: %v", err)
		return 0
	}
	if len(oracles) == 0 {
		return 0
	}
	scopes := s.trafficDiscoveryScopes(ctx)
	if len(scopes) == 0 {
		return 0
	}
	written := 0
	for _, o := range oracles {
		tasks := captureCandidateTasks(traffic.CapturedEndpoint{Host: o.Host}, scopes)
		for _, taskID := range tasks {
			var expID int64
			if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil || expID <= 0 {
				continue
			}
			dedup := fmt.Sprintf("oracle|%s|%s|%s|%s|%s", o.Host, o.Method, o.URLTemplate, o.OracleKind, o.Field)
			var existing int
			_ = s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, expID, dedup).Scan(&existing)
			if existing > 0 {
				continue
			}
			kindNote := "is REQUIRED"
			if o.OracleKind != "field_required" {
				kindNote = "exists and its value was rejected once (" + o.OracleKind + ")"
			}
			text := fmt.Sprintf("Schema oracle from captured traffic: %s %s on %s — field %q %s. The server named this field in a %s error; include it in requests to this route instead of re-deriving the schema one 422 at a time.",
				o.Method, o.URLTemplate, o.Host, o.Field, kindNote, o.OracleKind)
			payload := map[string]any{
				"text": text, "dedup_key": dedup,
				"host": o.Host, "method": o.Method, "url_template": o.URLTemplate,
				"field": o.Field, "oracle_kind": o.OracleKind,
			}
			if _, err := s.m.pg.Exploration(expID).AddNode("hint", payload, 0, "active", "discovery", nil); err == nil {
				written++
			}
		}
	}
	return written
}

// captureCreatedIdentities feeds the target-identities ledger from captured traffic:
// every successful signup/centre-creation POST is an identity THIS RUN minted. The
// existence oracle (409 email_taken) becomes self-poisoned after the first such write,
// so the ledger is what keeps "already registered" from being read as "seeded tenant".
func (s *Server) captureCreatedIdentities(ctx context.Context, since time.Time, limit int) int {
	tr := s.m.Traffic()
	if tr == nil || tr.DB() == nil || s.m.pg == nil {
		return 0
	}
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	rows, err := tr.DB().Query(`
SELECT e.host, e.url, e.status, CAST(b.req_body AS TEXT), CAST(b.resp_body AS TEXT)
FROM exchanges e JOIN exchange_bodies b ON b.id = e.id
WHERE e.ts >= ? AND e.method = 'POST' AND e.status IN (200, 201)
  AND (e.url LIKE '%/accounts%' OR e.url LIKE '%/signup%' OR e.url LIKE '%/register%'
       OR e.url LIKE '%/centres%' OR e.url LIKE '%/tenants%' OR e.url LIKE '%/stores%')
ORDER BY e.ts DESC LIMIT ?`, since.Unix(), limit)
	if err != nil {
		log.Printf("[identities] capture read: %v", err)
		return 0
	}
	defer rows.Close()

	scopes := s.trafficDiscoveryScopes(ctx)
	if len(scopes) == 0 {
		return 0
	}
	type candidate struct {
		taskIDs []int64
		kind    string
		ident   string
		host    string
	}
	var found []candidate
	for rows.Next() {
		var host, rawURL, body, respBody string
		var status int
		if rows.Scan(&host, &rawURL, &status, &body, &respBody) != nil {
			continue
		}
		// A POST to /accounts/search or /tenants/find is a read, not an identity
		// creation. Only explicit creation endpoints may feed the minted-identity
		// ledger, and the response must confirm the identifier (or be a 201).
		if !identityCreationPathAllowed(rawURL) {
			continue
		}
		tasks := captureCandidateTasks(traffic.CapturedEndpoint{Host: host}, scopes)
		if len(tasks) == 0 {
			continue
		}
		for _, id := range identityCandidates([]byte(body)) {
			if status != http.StatusCreated && !strings.Contains(strings.ToLower(respBody), strings.ToLower(id.Identifier)) {
				continue
			}
			found = append(found, candidate{tasks, id.Kind, id.Identifier, host})
		}
	}
	written := 0
	for _, f := range found {
		for _, taskID := range f.taskIDs {
			if _, err := s.m.pg.RecordTargetIdentity(ctx, db.TargetIdentity{
				TaskID: taskID, Kind: f.kind, Identifier: f.ident, Host: f.host, Source: "traffic",
			}); err == nil {
				written++
			}
		}
	}
	if written > 0 {
		log.Printf("[identities] recorded %d engine-minted identity row(s) from captured signup traffic", written)
	}
	return written
}

// identityCreationPathAllowed reports whether a captured POST path is an
// explicit account/tenant/store creation endpoint rather than a search/query
// endpoint that happens to share a noun.
func identityCreationPathAllowed(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	p := strings.ToLower(strings.Trim(strings.TrimSpace(u.Path), "/"))
	if p == "" {
		return false
	}
	segs := strings.Split(p, "/")
	for _, s := range segs {
		switch s {
		case "search", "query", "list", "find", "lookup", "filter", "check", "validate", "availability", "exists":
			return false
		}
	}
	last := segs[len(segs)-1]
	switch last {
	case "signup", "sign-up", "register", "registration", "accounts", "account", "users", "user", "centres", "centre", "centers", "center", "tenants", "tenant", "stores", "store", "members", "member":
		return true
	}
	return strings.Contains(p, "/signup") || strings.Contains(p, "/register")
}

// identityCandidate is one engine-minted identity parsed from a successful signup or
// centre-creation request body.
type identityCandidate struct {
	Kind       string
	Identifier string
}

// identityCandidates extracts the account e-mail and centre/tenant name a successful
// registration request minted. Pure so the parsing rules are testable without a target.
func identityCandidates(body []byte) []identityCandidate {
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return nil
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	var out []identityCandidate
	if email := str("email", "username", "user_email", "address"); email != "" && strings.Contains(email, "@") {
		out = append(out, identityCandidate{Kind: "account", Identifier: email})
	}
	if name := str("name", "centre", "centre_name", "store_name", "domain_prefix", "tenant"); name != "" && !strings.Contains(name, "@") {
		out = append(out, identityCandidate{Kind: "centre", Identifier: name})
	}
	return out
}

// extractCapabilityGatesAndPrincipals turns captured 401/403 capability-gate bodies and
// existence-oracle hits into per-task provenance: gates recorded in capability_gates,
// pre-existing accounts in seeded_principals (filtered against target_identities so
// identifiers THIS RUN registered are never mistaken for seeded tenants), plus one
// deduped hint per (gate, route) so every sibling worker sees the capability demand
// and the named principal to pivot on.
func (s *Server) extractCapabilityGatesAndPrincipals(ctx context.Context, since time.Time) (gates int, principals int) {
	tr := s.m.Traffic()
	if tr == nil || s.m.pg == nil {
		return 0, 0
	}
	scopes := s.trafficDiscoveryScopes(ctx)
	if len(scopes) == 0 {
		return 0, 0
	}
	// Provenance is a property of the TARGET, not of task time: "this host demands
	// registrar_only" and "this account already existed" are true whenever they were
	// observed. A task scoped to a host inherits ALL of that host's captured gates
	// and oracle-proven principals in the 24h window, regardless of when the traffic
	// was recorded relative to the task's creation (captured gates predate the
	// verification task entirely). Both tables are UNIQUE-deduped, so the full-window
	// rescan every cycle is idempotent.
	earliest := time.Now().Add(-24 * time.Hour)

	if gs, err := tr.CapturedCapabilityGates(ctx, earliest, 5000); err == nil {
		for _, g := range gs {
			for _, taskID := range captureCandidateTasks(traffic.CapturedEndpoint{Host: g.Host}, scopes) {
				if err := s.m.pg.RecordCapabilityGate(ctx, db.CapabilityGateRow{
					TaskID: taskID, Host: g.Host, Method: g.Method, URLTemplate: g.URLTemplate,
					GateCode: g.GateCode, Principal: g.Principal,
				}); err != nil {
					continue
				}
				gates++
				// One hint per gate+route so workers pivot to the producer instead of
				// re-fuzzing the consumer gate.
				var expID int64
				if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil || expID <= 0 {
					continue
				}
				dedup := fmt.Sprintf("capgate|%s|%s|%s|%s", g.Host, g.Method, g.URLTemplate, g.GateCode)
				var existing int
				_ = s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, expID, dedup).Scan(&existing)
				if existing > 0 {
					continue
				}
				principalNote := ""
				if g.Principal != "" {
					principalNote = fmt.Sprintf(" The gate NAMES its holder: %q.", g.Principal)
				}
				text := fmt.Sprintf("Capability gate from captured traffic: %s %s on %s demands %q.%s Do NOT fuzz this consumer gate; enumerate the routes that PRODUCE this capability (role/plan/membership/accreditation grants, approvals, ceremonies, admin workflows) or authenticate as the named principal.",
					g.Method, g.URLTemplate, g.Host, g.GateCode, principalNote)
				_, _ = s.m.pg.Exploration(expID).AddNode("hint", map[string]any{
					"text": text, "dedup_key": dedup,
					"host": g.Host, "method": g.Method, "url_template": g.URLTemplate,
					"gate_code": g.GateCode, "principal": g.Principal,
				}, 0, "active", "discovery", nil)
			}
		}
	}

	if ps, err := tr.CapturedSeededPrincipals(ctx, earliest, 5000); err == nil {
		for _, p := range ps {
			for _, taskID := range captureCandidateTasks(traffic.CapturedEndpoint{Host: p.Host}, scopes) {
				// The seeded-principal filter: an oracle hit on an identifier this
				// run minted itself is its own registration, never a seeded principal.
				if own, err := s.m.pg.WeOwnIdentity(ctx, taskID, p.Identifier); err == nil && own {
					continue
				}
				if err := s.m.pg.RecordSeededPrincipal(ctx, db.SeededPrincipalRow{
					TaskID: taskID, Host: p.Host, Identifier: p.Identifier, OracleCode: p.OracleCode,
				}); err == nil {
					principals++
				}
			}
		}
	}
	return gates, principals
}

// extractAuthMatrixArtifacts passively populates test_principals, observed_objects, and
// auth_matrix_cells from captured 200/201 traffic so cross-worker BOLA/BFLA chaining no
// longer depends on workers manually calling bookkeeping tools.
func (s *Server) extractAuthMatrixArtifacts(ctx context.Context, since time.Time) (principalsAdded, objectsAdded, cellsPlanned int) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, 0, 0
	}
	tr := s.m.Traffic()
	if tr == nil {
		return 0, 0, 0
	}
	scopes := s.trafficDiscoveryScopes(ctx)
	if len(scopes) == 0 {
		return 0, 0, 0
	}
	arts, err := tr.CapturedAuthArtifacts(ctx, since, 1000)
	if err != nil || len(arts) == 0 {
		return 0, 0, 0
	}
	for _, art := range arts {
		tasks := captureCandidateTasks(traffic.CapturedEndpoint{Host: art.Host}, scopes)
		if len(tasks) == 0 {
			continue
		}
		ids := make([]db.ObservedIDInput, 0, len(art.ObservedIDs))
		for _, r := range art.ObservedIDs {
			ids = append(ids, db.ObservedIDInput{ObjectType: r.ObjectType, Identifier: r.Identifier})
		}
		for _, taskID := range tasks {
			p, o, c, rerr := s.m.pg.RecordTrafficAuthArtifact(
				ctx, taskID, art.Host, art.ExchangeID,
				art.AuthFingerprint, art.AuthScheme, art.PrincipalLabel, art.RoleLabel, ids,
			)
			if rerr == nil {
				principalsAdded += p
				objectsAdded += o
				cellsPlanned += c
			}
		}
	}
	return principalsAdded, objectsAdded, cellsPlanned
}

// autoAnalyzeCapturedJS runs the built-in js_pipeline automatically for active tasks
// against newly captured in-scope JavaScript bundles (deduplicated by SHA-256 so each
// bundle is analyzed at most once), promoting hidden SPA routes into canonical_routes.
func (s *Server) autoAnalyzeCapturedJS(ctx context.Context, perTaskLimit int) (analyzed, promoted int) {
	if s == nil || s.m == nil || s.m.pg == nil || s.m.Traffic() == nil {
		return 0, 0
	}
	scopes := s.trafficDiscoveryScopes(ctx)
	if len(scopes) == 0 {
		return 0, 0
	}
	for taskID := range scopes {
		if ctx.Err() != nil {
			break
		}
		var expID int64
		if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil || expID <= 0 {
			continue
		}
		a, p := s.autoRunTaskJSPipeline(ctx, taskID, expID, perTaskLimit)
		analyzed += a
		promoted += p
	}
	return analyzed, promoted
}

// verifyTrafficExchange confirms that an exchange ID exists in the recording store
// before code admits a target learning citing it.
func (s *Server) verifyTrafficExchange(ctx context.Context, exchangeID string) bool {
	if s == nil || s.m == nil || s.m.Traffic() == nil {
		return false
	}
	return s.m.Traffic().HasExchange(ctx, exchangeID)
}

// expireContradictedTargetLearnings evaluates newly captured HTTP exchanges
// against active target_learnings death conditions so contradicted facts and
// failing setup recipes expire automatically.
func (s *Server) expireContradictedTargetLearnings(ctx context.Context, since time.Time) int {
	if s == nil || s.m == nil || s.m.pg == nil || s.m.Traffic() == nil {
		return 0
	}
	scopes := s.trafficDiscoveryScopes(ctx)
	if len(scopes) == 0 {
		return 0
	}
	sigs, err := s.m.Traffic().RecentExchangeSignals(ctx, since, 500)
	if err != nil || len(sigs) == 0 {
		return 0
	}
	obs := make([]db.ObservedExchangeSignal, 0, len(sigs))
	for _, sig := range sigs {
		obs = append(obs, db.ObservedExchangeSignal{
			ExchangeID:  sig.ExchangeID,
			Host:        sig.Host,
			Method:      sig.Method,
			Path:        sig.Path,
			StatusCode:  sig.StatusCode,
			BodySnippet: sig.BodySnippet,
		})
	}
	totalExpired := 0
	// Working controls are host-keyed and cross-run; evaluate the new signals
	// against them once, independent of which task is active on the host.
	if n, eerr := s.m.pg.ExpireWorkingControlsAgainst(ctx, obs); eerr == nil {
		totalExpired += n
	}
	for taskID := range scopes {
		if ctx.Err() != nil {
			break
		}
		if n, eerr := s.m.pg.ExpireTargetLearningsAgainst(ctx, taskID, obs); eerr == nil {
			totalExpired += n
		}
	}
	return totalExpired
}
