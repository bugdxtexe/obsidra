package agent

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"

	"obsidra/db"
)

const (
	// Every unprobed route is asked about once, a bounded batch at a time, so a
	// target that keeps showing new routes cannot hold the end of a task forever.
	// Only routes known when an epoch starts hold the task, for this many epochs.
	frontierGateMaxRouteEpochs = db.MaxCoverageEpochs
	frontierGateMaxItems       = 5
	frontierGateMaxEndpoints   = 250
	frontierGateField          = "uncovered_frontier_gate"

	frontierDispositionUntestedAtFinish = "untested_at_finish"

	// FrontierBlindSpotUnprobedRoute: a known non-static in-scope application
	// route (per HTTP method) with zero structured verified probes.
	FrontierBlindSpotUnprobedRoute = "unprobed_route"
	// FrontierBlindSpotAnonOnlySensitive: a sensitive or mutating route/method
	// tested only as anon while a valid authenticated principal exists on the
	// same host.
	FrontierBlindSpotAnonOnlySensitive = "anon_only_sensitive"
)

// FrontierBlindSpot is one deterministic uncovered surface cell computed in
// pure Go from structured task state (canonical routes and structured probes).
// All target-derived strings are sanitized before rendering and wrapped in a
// dataEnvelope by callers that put them in prompts.
type FrontierBlindSpot struct {
	Key           string `json:"key"`
	Kind          string `json:"kind"` // unprobed_route | anon_only_sensitive
	Host          string `json:"host"`
	Route         string `json:"route"`
	Method        string `json:"method,omitempty"`
	MissingVector string `json:"missing_vector"`
	Priority      int    `json:"-"`
	decoyHost     bool
}

// FrontierCompletenessVetoError is returned when a conclusion is attempted
// while deterministic uncovered blind spots remain and have not yet been
// retried. The caller surfaces Payload to the planner and refuses early stop.
type FrontierCompletenessVetoError struct {
	Spots   []FrontierBlindSpot
	Payload string
}

func (e *FrontierCompletenessVetoError) Error() string {
	return fmt.Sprintf("frontier completeness gate vetoed early stop: %d uncovered blind spot(s)", len(e.Spots))
}

// FrontierEndpoint describes one in-scope canonical route known to the task.
type FrontierEndpoint struct {
	Host   string
	Route  string
	Method string
}

// FrontierGateInput bundles the structured, deterministic state evaluated by
// ComputeUncoveredBlindSpots. Only structured probes (for example recorded
// auth_matrix_cells rows) count as coverage; free-text facts/ledger prose do
// not mark a route probed.
type FrontierGateInput struct {
	Endpoints      []FrontierEndpoint
	Probes         []db.FrontierProbe
	UnhealthyHosts map[string]bool
	DecoyRoutes    map[string]bool // canonical "host|route" (or "|route", "host|")
	StalledKeys    map[string]bool
}

var frontierStaticAssetExtensions = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".cjs": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".ico": true, ".webp": true, ".avif": true, ".bmp": true, ".woff": true,
	".woff2": true, ".ttf": true, ".eot": true, ".otf": true, ".mp4": true,
	".webm": true, ".mp3": true, ".wav": true,
}

func isFrontierStaticNonAppPath(route string) bool {
	r := strings.ToLower(strings.TrimSpace(route))
	if r == "" {
		return true
	}
	switch r {
	case "/favicon.ico", "/robots.txt", "/sitemap.xml", "/manifest.json", "/site.webmanifest":
		return true
	}
	for _, prefix := range []string{"/static/", "/assets/", "/_next/static/", "/public/static/", "/dist/assets/"} {
		if strings.HasPrefix(r, prefix) {
			return true
		}
	}
	if db.IsNoiseCanonicalPath(r) {
		return true
	}
	return frontierStaticAssetExtensions[strings.ToLower(path.Ext(r))]
}

var frontierSensitiveRouteKeywords = []string{
	"admin", "api", "account", "user", "users", "profile", "setting", "settings",
	"billing", "order", "orders", "invoice", "invoices", "payment", "payments",
	"transfer", "wallet", "role", "roles", "permission", "permissions", "internal",
	"debug", "config", "export", "import", "upload", "download", "secret", "key",
	"token", "dashboard", "manage", "staff", "org", "tenant", "team", "project",
	"report", "audit", "webhook", "graphql", "delete", "update", "create", "edit",
	"reset", "invite", "member", "members", "vault", "console",
}

func isFrontierMutatingMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func isSensitiveOrMutatingFrontierRoute(route string, methods map[string]bool) bool {
	for m := range methods {
		if isFrontierMutatingMethod(m) {
			return true
		}
	}
	lower := strings.ToLower(strings.TrimSpace(route))
	if lower == "" || lower == "/" {
		return false
	}
	for _, seg := range strings.Split(lower, "/") {
		if seg == "" || strings.HasPrefix(seg, "{") || strings.HasPrefix(seg, ":") {
			continue
		}
		for _, kw := range frontierSensitiveRouteKeywords {
			if seg == kw || strings.HasPrefix(seg, kw+"-") || strings.HasPrefix(seg, kw+"_") ||
				strings.HasSuffix(seg, "-"+kw) || strings.HasSuffix(seg, "_"+kw) {
				return true
			}
		}
	}
	return false
}

// frontierCanonicalHost normalizes a host/authority for blind-spot comparison:
// lowercase, trailing dot removed, scheme/path stripped, default ports dropped.
func frontierCanonicalHost(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			raw = u.Host
		}
	}
	raw = strings.TrimSuffix(raw, ".")
	host, port := raw, ""
	if h, p, err := net.SplitHostPort(raw); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if port != "" && port != "80" && port != "443" {
		if strings.Contains(host, ":") {
			return "[" + host + "]:" + port
		}
		return host + ":" + port
	}
	return host
}

// frontierCanonicalRoute folds a route into the template form used by canonical
// routes, merging placeholder spellings ({id}/{uuid}/{hex}/{token} -> {}).
func frontierCanonicalRoute(route string) string {
	r := strings.TrimSpace(route)
	if r == "" {
		return ""
	}
	if i := strings.IndexAny(r, "?#"); i >= 0 {
		r = r[:i]
	}
	if !strings.HasPrefix(r, "/") {
		r = "/" + r
	}
	tpl := db.TemplatePath(r)
	segs := strings.Split(tpl, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") || strings.HasPrefix(s, ":") {
			segs[i] = "{}"
		}
	}
	return strings.Join(segs, "/")
}

func frontierHostUnhealthy(host string, unhealthy map[string]bool) bool {
	if len(unhealthy) == 0 {
		return false
	}
	raw := strings.ToLower(strings.TrimSpace(host))
	if raw != "" && unhealthy[raw] {
		return true
	}
	canon := frontierCanonicalHost(host)
	return canon != "" && unhealthy[canon]
}

func frontierAddMethod(m map[string]map[string]bool, k, method string) {
	if m[k] == nil {
		m[k] = map[string]bool{}
	}
	m[k][strings.ToUpper(strings.TrimSpace(method))] = true
}

// ComputeUncoveredBlindSpots deterministically computes the bounded, ordered
// set of uncovered frontier blind spots from structured task state:
//
//   - anon_only_sensitive: a sensitive or mutating route/method was probed only
//     as anon while a valid authenticated principal exists on the same host, and
//     no authenticated probe covers that method;
//   - unprobed_route: a known non-static in-scope application route/method has
//     no structured verified probe (a GET probe does not cover a POST route).
//
// Unhealthy hosts, static assets, decoy routes and already-stalled keys are
// excluded.
func ComputeUncoveredBlindSpots(in FrontierGateInput) []FrontierBlindSpot {
	unhealthy := make(map[string]bool, len(in.UnhealthyHosts)*2)
	for h, bad := range in.UnhealthyHosts {
		if !bad {
			continue
		}
		if raw := strings.ToLower(strings.TrimSpace(h)); raw != "" {
			unhealthy[raw] = true
		}
		if c := frontierCanonicalHost(h); c != "" {
			unhealthy[c] = true
		}
	}

	decoys := map[string]bool{}
	decoyHosts := map[string]bool{} // marks spots, never removes them
	for k, v := range in.DecoyRoutes {
		if !v {
			continue
		}
		h, r, ok := strings.Cut(k, "|")
		if !ok {
			continue
		}
		ch := frontierCanonicalHost(h)
		cr := frontierCanonicalRoute(r)
		if cr == "" {
			if ch != "" {
				decoyHosts[ch] = true
			}
			continue
		}
		decoys[ch+"|"+cr] = true
	}
	routeHosts := map[string]map[string]bool{}
	for _, ep := range in.Endpoints {
		r := frontierCanonicalRoute(ep.Route)
		if r == "" {
			continue
		}
		if routeHosts[r] == nil {
			routeHosts[r] = map[string]bool{}
		}
		routeHosts[r][frontierCanonicalHost(ep.Host)] = true
	}
	isDecoy := func(host, route string) bool {
		h := frontierCanonicalHost(host)
		r := frontierCanonicalRoute(route)
		// A route named without its host is hidden only when one host has it.
		return decoys[h+"|"+r] || (r != "" && decoys["|"+r] && len(routeHosts[r]) <= 1)
	}

	probedSurfaces := map[string]bool{}
	probedMethods := map[string]map[string]bool{}
	probedAnyMethod := map[string]bool{}
	anonTestedAny := map[string]bool{}
	anonTestedMethods := map[string]map[string]bool{}
	authTestedAny := map[string]bool{}
	authTestedMethods := map[string]map[string]bool{}
	validAuthByHost := map[string]map[string]bool{}
	surfaceHost := map[string]string{}
	surfaceRoute := map[string]string{}
	endpointMethods := map[string]map[string]bool{}

	for _, ep := range in.Endpoints {
		h := frontierCanonicalHost(ep.Host)
		r := frontierCanonicalRoute(ep.Route)
		if h == "" || r == "" {
			continue
		}
		k := h + "|" + r
		if endpointMethods[k] == nil {
			endpointMethods[k] = map[string]bool{}
		}
		if m := strings.ToUpper(strings.TrimSpace(ep.Method)); m != "" {
			endpointMethods[k][m] = true
		}
	}

	for _, p := range in.Probes {
		h := frontierCanonicalHost(p.Host)
		r := frontierCanonicalRoute(p.Route)
		if h == "" || r == "" {
			continue
		}
		k := h + "|" + r
		probedSurfaces[k] = true
		surfaceHost[k] = h
		surfaceRoute[k] = r
		m := strings.ToUpper(strings.TrimSpace(p.Method))
		if m != "" {
			frontierAddMethod(probedMethods, k, m)
		} else {
			probedAnyMethod[k] = true
		}
		principal := strings.ToLower(strings.TrimSpace(p.Principal))
		switch {
		case principal == "auth" || strings.HasPrefix(principal, "auth:"):
			if m != "" {
				frontierAddMethod(authTestedMethods, k, m)
			} else {
				authTestedAny[k] = true
			}
			if validAuthByHost[h] == nil {
				validAuthByHost[h] = map[string]bool{}
			}
			validAuthByHost[h][principal] = true
		case principal == "" || principal == "anon" || principal == "anonymous" || principal == "unauthenticated":
			if m != "" {
				frontierAddMethod(anonTestedMethods, k, m)
			} else {
				anonTestedAny[k] = true
			}
		}
	}

	byKey := map[string]FrontierBlindSpot{}
	addSpot := func(bs FrontierBlindSpot) {
		if bs.Key == "" || in.StalledKeys[bs.Key] {
			return
		}
		if frontierHostUnhealthy(bs.Host, unhealthy) {
			return
		}
		if isDecoy(bs.Host, bs.Route) {
			return
		}
		if prev, exists := byKey[bs.Key]; exists && prev.Priority >= bs.Priority {
			return
		}
		bs.decoyHost = decoyHosts[frontierCanonicalHost(bs.Host)]
		byKey[bs.Key] = bs
	}

	// 1. Sensitive or mutating routes/methods tested only as anon while a valid
	// authenticated principal exists on the same host.
	anonKeys := map[string]bool{}
	for k := range anonTestedMethods {
		anonKeys[k] = true
	}
	for k := range anonTestedAny {
		anonKeys[k] = true
	}
	for k := range anonKeys {
		if authTestedAny[k] {
			continue
		}
		h, r := surfaceHost[k], surfaceRoute[k]
		if h == "" || r == "" || isFrontierStaticNonAppPath(r) {
			continue
		}
		authSet := validAuthByHost[h]
		if len(authSet) == 0 {
			continue
		}
		combined := map[string]bool{}
		for m := range anonTestedMethods[k] {
			combined[m] = true
		}
		for m := range endpointMethods[k] {
			combined[m] = true
		}
		if !isSensitiveOrMutatingFrontierRoute(r, combined) {
			continue
		}
		missingMethod := ""
		if anonTestedAny[k] {
			// A method-agnostic anon probe is cleared by any authenticated probe
			// on the same surface.
			if len(authTestedMethods[k]) > 0 {
				continue
			}
		} else {
			methods := make([]string, 0, len(anonTestedMethods[k]))
			for m := range anonTestedMethods[k] {
				methods = append(methods, m)
			}
			sort.Strings(methods)
			for _, m := range methods {
				if !authTestedMethods[k][m] {
					missingMethod = m
					break
				}
			}
			if missingMethod == "" {
				continue
			}
		}
		authList := make([]string, 0, len(authSet))
		for p := range authSet {
			authList = append(authList, p)
		}
		sort.Strings(authList)
		firstAuth := authList[0]
		key := "anon_only|" + h + "|" + r + "|"
		if missingMethod != "" {
			key += missingMethod + "|"
		}
		key += firstAuth
		missing := "tested only as anon; re-test with authenticated " + firstAuth
		if missingMethod != "" {
			missing += " (" + missingMethod + ")"
		}
		addSpot(FrontierBlindSpot{
			Key:           key,
			Kind:          FrontierBlindSpotAnonOnlySensitive,
			Host:          h,
			Route:         r,
			Method:        missingMethod,
			MissingVector: missing,
			Priority:      2,
		})
	}

	// 2. Known non-static in-scope application routes/methods with zero
	// structured verified probes.
	for _, ep := range in.Endpoints {
		h := frontierCanonicalHost(ep.Host)
		r := frontierCanonicalRoute(ep.Route)
		if h == "" || r == "" || isFrontierStaticNonAppPath(r) {
			continue
		}
		k := h + "|" + r
		m := strings.ToUpper(strings.TrimSpace(ep.Method))
		covered := false
		switch {
		case probedAnyMethod[k]:
			covered = true
		case m == "":
			covered = probedSurfaces[k]
		default:
			covered = probedMethods[k][m]
		}
		if covered {
			continue
		}
		missing := "no verified active probe yet"
		key := "unprobed|" + h + "|" + r + "|probe"
		if m != "" {
			missing = m + " route has no verified active probe yet"
			key = "unprobed|" + h + "|" + r + "|" + m + "|probe"
		}
		addSpot(FrontierBlindSpot{
			Key:           key,
			Kind:          FrontierBlindSpotUnprobedRoute,
			Host:          h,
			Route:         r,
			Method:        m,
			MissingVector: missing,
			Priority:      1,
		})
	}

	out := make([]FrontierBlindSpot, 0, len(byKey))
	for _, bs := range byKey {
		out = append(out, bs)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].Route != out[j].Route {
			return out[i].Route < out[j].Route
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// frontierRouteEpochs is the frozen set of unprobed routes of one task.
type frontierRouteEpochs struct {
	n      int
	frozen map[string]bool // blind-spot keys of the current epoch
}

// split parts the spots in those that may hold the task and those found after
// the last epoch. asked reports whether a spot was already put to the planner.
// Only unprobed routes have epochs: the other kinds rest on something observed.
func (e *frontierRouteEpochs) split(spots []FrontierBlindSpot, asked func(FrontierBlindSpot) bool) (held, late []FrontierBlindSpot) {
	isRoute := func(s FrontierBlindSpot) bool { return s.Kind == FrontierBlindSpotUnprobedRoute }
	open := false
	for _, s := range spots {
		if isRoute(s) && e.frozen[s.Key] && !asked(s) {
			open = true
			break
		}
	}
	found := false
	for _, s := range spots {
		if isRoute(s) && !e.frozen[s.Key] {
			found = true
			break
		}
	}
	if !open && found && e.n < frontierGateMaxRouteEpochs {
		e.n++
		e.frozen = map[string]bool{}
		for _, s := range spots {
			if isRoute(s) {
				e.frozen[s.Key] = true
			}
		}
	}
	for _, s := range spots {
		if isRoute(s) && !e.frozen[s.Key] {
			late = append(late, s)
		} else {
			held = append(held, s)
		}
	}
	return held, late
}

func formatFrontierGatePayload(spots []FrontierBlindSpot) string {
	if len(spots) == 0 {
		return ""
	}
	if len(spots) > frontierGateMaxItems {
		spots = spots[:frontierGateMaxItems]
	}
	var b strings.Builder
	for i, s := range spots {
		if i > 0 {
			b.WriteByte('\n')
		}
		host := clipCoverageRunes(db.NormalizeCoverageField(s.Host), 200)
		route := clipCoverageRunes(db.NormalizeCoverageField(s.Route), 240)
		vec := clipCoverageRunes(db.NormalizeCoverageField(s.MissingVector), 180)
		fmt.Fprintf(&b, "- [%s] %s %s -> %s", s.Kind, host, route, vec)
	}
	return b.String()
}

// FrontierGate holds per-task in-memory blind-spot guard state: prompted keys
// (asked once), stalled keys (asked and unresolved on a later check), and route
// epochs. Each exact blind-spot key is vetoed at most once: if it remains
// unresolved on a subsequent check it is marked stalled and no longer blocks
// termination. Unprobed routes found after the last route epoch are never
// vetoed. The server/engine owns one FrontierGate and calls Reset on revival or
// operator scope/account changes.
type FrontierGate struct {
	mu       sync.Mutex
	prompted map[int64]map[string]bool
	stalled  map[int64]map[string]bool
	routes   map[int64]*frontierRouteEpochs
}

// NewFrontierGate returns an empty gate ready for use.
func NewFrontierGate() *FrontierGate { return &FrontierGate{} }

func (g *FrontierGate) initLocked() {
	if g.prompted == nil {
		g.prompted = map[int64]map[string]bool{}
	}
	if g.stalled == nil {
		g.stalled = map[int64]map[string]bool{}
	}
	if g.routes == nil {
		g.routes = map[int64]*frontierRouteEpochs{}
	}
}

// Evaluate computes the uncovered blind spots for taskID and applies the
// prompted/stalled/epoch guard. It returns a veto error for a fresh batch of
// spots (at most frontierGateMaxItems) and any spots that became stalled on
// this check.
func (g *FrontierGate) Evaluate(taskID int64, in FrontierGateInput) (*FrontierCompletenessVetoError, []FrontierBlindSpot) {
	if g == nil {
		return nil, nil
	}
	spots := ComputeUncoveredBlindSpots(in)
	if len(spots) == 0 {
		return nil, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()
	prompted := g.prompted[taskID]
	if prompted == nil {
		prompted = map[string]bool{}
		g.prompted[taskID] = prompted
	}
	stalled := g.stalled[taskID]
	if stalled == nil {
		stalled = map[string]bool{}
		g.stalled[taskID] = stalled
	}
	epochs := g.routes[taskID]
	if epochs == nil {
		epochs = &frontierRouteEpochs{}
		g.routes[taskID] = epochs
	}

	promptedHosts := map[string]bool{}
	for key := range prompted {
		if parts := strings.SplitN(key, "|", 3); len(parts) == 3 {
			promptedHosts[parts[1]] = true
		}
	}
	// A host said to be a decoy as a whole gets one veto, not one per batch of
	// its routes.
	asked := func(s FrontierBlindSpot) bool {
		return prompted[s.Key] || s.decoyHost && promptedHosts[s.Host]
	}
	held, late := epochs.split(spots, asked)

	var fresh, newlyStalled []FrontierBlindSpot
	for _, s := range held {
		if stalled[s.Key] {
			continue
		}
		if asked(s) {
			stalled[s.Key] = true
			newlyStalled = append(newlyStalled, s)
			continue
		}
		fresh = append(fresh, s)
	}
	if len(fresh) == 0 {
		if epochs.n == frontierGateMaxRouteEpochs {
			for _, s := range late {
				if stalled[s.Key] {
					continue // reported before
				}
				stalled[s.Key] = true
				s.MissingVector = frontierDispositionUntestedAtFinish + ": found after the last epoch, " + s.MissingVector
				newlyStalled = append(newlyStalled, s)
			}
		}
		return nil, newlyStalled
	}
	if len(fresh) > frontierGateMaxItems {
		fresh = fresh[:frontierGateMaxItems]
	}
	for _, s := range fresh {
		prompted[s.Key] = true
	}
	return &FrontierCompletenessVetoError{
		Spots:   fresh,
		Payload: formatFrontierGatePayload(fresh),
	}, newlyStalled
}

// UnmarkPrompted rolls back prompted state for spots whose retry guidance was
// never delivered, so they remain eligible on the next planning round rather
// than being silently dropped.
func (g *FrontierGate) UnmarkPrompted(taskID int64, spots []FrontierBlindSpot) {
	if g == nil || len(spots) == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	prompted := g.prompted[taskID]
	if prompted == nil {
		return
	}
	for _, s := range spots {
		delete(prompted, s.Key)
	}
}

// Reset clears per-task in-memory gate state (route epochs, prompted keys and
// stalled keys) so a revived run or operator-updated scope/accounts starts
// fresh rather than inheriting exhausted route epochs or skipped keys.
func (g *FrontierGate) Reset(taskID int64) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.routes, taskID)
	delete(g.prompted, taskID)
	delete(g.stalled, taskID)
}

// PromptedKeys returns the sorted blind-spot keys currently marked prompted for
// a task (diagnostics/tests).
func (g *FrontierGate) PromptedKeys(taskID int64) []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.prompted[taskID]))
	for k := range g.prompted[taskID] {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// StalledKeys returns the sorted blind-spot keys currently marked stalled for a
// task (diagnostics/tests).
func (g *FrontierGate) StalledKeys(taskID int64) []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.stalled[taskID]))
	for k := range g.stalled[taskID] {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// CollectFrontierGateInput reads the task's canonical routes and structured
// auth-matrix probes. An error from either read is returned (the caller should
// fail closed, not conclude with a silently empty blind-spot set).
func CollectFrontierGateInput(ctx context.Context, d *db.DB, taskID int64, unhealthy, decoy map[string]bool) (FrontierGateInput, error) {
	in := FrontierGateInput{UnhealthyHosts: unhealthy, DecoyRoutes: decoy}
	if d == nil || taskID <= 0 {
		return in, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	routes, _, _, err := d.ListTaskCanonicalSurfaceAll(ctx, taskID)
	if err != nil {
		return in, err
	}
	for _, r := range routes {
		if len(in.Endpoints) >= frontierGateMaxEndpoints {
			break
		}
		host := strings.TrimSpace(r.Authority)
		route := strings.TrimSpace(r.PathTemplate)
		if host == "" || route == "" {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(r.Method))
		if method == "" {
			method = db.CanonicalMethodUnknown
		}
		in.Endpoints = append(in.Endpoints, FrontierEndpoint{Host: host, Route: route, Method: method})
	}
	probes, err := d.ListFrontierProbesForTask(ctx, taskID)
	if err != nil {
		return in, err
	}
	in.Probes = probes
	return in, nil
}

// EvaluateTask collects the task's structured gate input and evaluates the
// guard. Wiring: call this before allowing a task to conclude; a non-nil veto
// error must block the conclusion and surface its Payload to the planner.
func (g *FrontierGate) EvaluateTask(ctx context.Context, d *db.DB, taskID int64, unhealthy, decoy map[string]bool) (*FrontierCompletenessVetoError, []FrontierBlindSpot, error) {
	in, err := CollectFrontierGateInput(ctx, d, taskID, unhealthy, decoy)
	if err != nil {
		return nil, nil, err
	}
	veto, newlyStalled := g.Evaluate(taskID, in)
	return veto, newlyStalled, nil
}
