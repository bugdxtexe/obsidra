package agent

import (
	"context"
	"strings"
	"testing"

	"obsidra/db"
)

func frontierTestBlindSpotKeys(spots []FrontierBlindSpot) []string {
	out := make([]string, 0, len(spots))
	for _, s := range spots {
		out = append(out, s.Key)
	}
	return out
}

func frontierTestHasKey(spots []FrontierBlindSpot, key string) bool {
	for _, s := range spots {
		if s.Key == key {
			return true
		}
	}
	return false
}

// TestFrontierBlindSpotsUnprobedRouteMethodAware: an unprobed route is reported
// per HTTP method (a GET probe never covers POST), route templates are folded,
// and static assets, decoys, unhealthy hosts and stalled keys are excluded.
func TestFrontierBlindSpotsUnprobedRouteMethodAware(t *testing.T) {
	in := FrontierGateInput{
		Endpoints: []FrontierEndpoint{
			{Host: "api.test", Route: "/api/users", Method: "GET"},
			{Host: "api.test", Route: "/api/users", Method: "POST"},
			{Host: "api.test", Route: "/api/health", Method: "GET"},
			{Host: "api.test", Route: "/api/items/{id}", Method: "GET"},
			{Host: "api.test", Route: "/static/app.js", Method: "GET"},
			{Host: "api.test", Route: "/api/decoy", Method: "GET"},
			{Host: "api.test", Route: "/api/stalled", Method: "GET"},
			{Host: "dead.test", Route: "/api/dead", Method: "GET"},
			{Host: "api.test", Route: "/api/any", Method: "GET"},
			{Host: "api.test", Route: "/api/any", Method: "POST"},
		},
		Probes: []db.FrontierProbe{
			{Host: "api.test", Route: "/api/users", Method: "GET", Principal: "anon"},
			{Host: "api.test", Route: "/api/items/42", Method: "GET", Principal: "anon"},
			{Host: "api.test", Route: "/api/any", Method: "", Principal: "anon"},
		},
		UnhealthyHosts: map[string]bool{"dead.test": true},
		DecoyRoutes:    map[string]bool{"api.test|/api/decoy": true},
		StalledKeys:    map[string]bool{"unprobed|api.test|/api/stalled|GET|probe": true},
	}
	spots := ComputeUncoveredBlindSpots(in)
	for _, s := range spots {
		if s.Kind != FrontierBlindSpotUnprobedRoute {
			t.Fatalf("unexpected blind-spot kind: %+v", s)
		}
	}
	// GET /api/users is covered by the anon GET probe; POST is not.
	if frontierTestHasKey(spots, "unprobed|api.test|/api/users|GET|probe") {
		t.Fatalf("GET /api/users was probed; spots = %v", frontierTestBlindSpotKeys(spots))
	}
	if !frontierTestHasKey(spots, "unprobed|api.test|/api/users|POST|probe") {
		t.Fatalf("POST /api/users is unprobed; spots = %v", frontierTestBlindSpotKeys(spots))
	}
	// Template route: /api/items/42 probe covers /api/items/{id}.
	if frontierTestHasKey(spots, "unprobed|api.test|/api/items/{}|GET|probe") {
		t.Fatalf("templated route was probed; spots = %v", frontierTestBlindSpotKeys(spots))
	}
	// Method-agnostic probe covers both /api/any methods.
	for _, k := range frontierTestBlindSpotKeys(spots) {
		if strings.Contains(k, "|/api/any|") {
			t.Fatalf("method-agnostic probe should cover /api/any: %s", k)
		}
	}
	// Exclusions.
	for _, k := range frontierTestBlindSpotKeys(spots) {
		for _, banned := range []string{"/static/app.js", "/api/decoy", "/api/stalled", "/api/dead"} {
			if strings.Contains(k, banned) {
				t.Fatalf("excluded route %s leaked into spots: %v", banned, spots)
			}
		}
	}
	// /api/health GET remains unprobed and carries the method in its vector.
	foundHealth := false
	for _, s := range spots {
		if s.Key == "unprobed|api.test|/api/health|GET|probe" {
			foundHealth = true
			if s.Kind != FrontierBlindSpotUnprobedRoute || s.Method != "GET" || !strings.Contains(s.MissingVector, "GET") {
				t.Fatalf("health spot = %+v", s)
			}
		}
	}
	if !foundHealth {
		t.Fatalf("GET /api/health should be unprobed; spots = %v", frontierTestBlindSpotKeys(spots))
	}
}

// TestFrontierBlindSpotsAnonOnlySensitive: a sensitive or mutating route/method
// tested only as anon is flagged when a valid authenticated principal exists on
// the host and no authenticated probe covers that method. Non-sensitive routes
// and routes with an authenticated probe are not flagged.
func TestFrontierBlindSpotsAnonOnlySensitive(t *testing.T) {
	in := FrontierGateInput{
		Endpoints: []FrontierEndpoint{
			{Host: "api.test", Route: "/api/admin/users", Method: "GET"},
			{Host: "api.test", Route: "/api/orders", Method: "POST"},
			{Host: "api.test", Route: "/about", Method: "GET"},
			{Host: "api.test", Route: "/api/profile", Method: "GET"},
			{Host: "api.test", Route: "/api/feedback", Method: "POST"},
			{Host: "api.test", Route: "/api/items/{id}", Method: "GET"},
			{Host: "api.test", Route: "/api/admin/roles", Method: "GET"},
			{Host: "api.test", Route: "/api/admin/settings", Method: "GET"},
		},
		Probes: []db.FrontierProbe{
			{Host: "api.test", Route: "/api/admin/users", Method: "GET", Principal: "anon"},
			{Host: "api.test", Route: "/api/orders", Method: "POST", Principal: "anon"},
			{Host: "api.test", Route: "/about", Method: "GET", Principal: "anon"},
			{Host: "api.test", Route: "/api/profile", Method: "GET", Principal: "anon"},
			{Host: "api.test", Route: "/api/profile", Method: "GET", Principal: "auth:alice"},
			{Host: "api.test", Route: "/api/feedback", Method: "POST", Principal: "anon"},
			{Host: "api.test", Route: "/api/feedback", Method: "GET", Principal: "auth:alice"},
			{Host: "api.test", Route: "/api/items/7", Method: "GET", Principal: "anon"},
			{Host: "api.test", Route: "/api/admin/roles", Method: "GET", Principal: "anon"},
			{Host: "api.test", Route: "/api/admin/roles", Method: "", Principal: "auth:alice"},
			{Host: "api.test", Route: "/api/admin/settings", Method: "", Principal: "anon"},
			{Host: "api.test", Route: "/api/admin/settings", Method: "GET", Principal: "auth:alice"},
			// A valid auth principal on the host (another route is enough).
			{Host: "api.test", Route: "/api/account", Method: "GET", Principal: "auth:alice"},
		},
	}
	spots := ComputeUncoveredBlindSpots(in)
	want := []string{
		"anon_only|api.test|/api/admin/users|GET|auth:alice",
		"anon_only|api.test|/api/orders|POST|auth:alice",
		"anon_only|api.test|/api/feedback|POST|auth:alice",
		"anon_only|api.test|/api/items/{}|GET|auth:alice",
	}
	for _, w := range want {
		if !frontierTestHasKey(spots, w) {
			t.Errorf("missing anon_only spot %s; got %v", w, frontierTestBlindSpotKeys(spots))
		}
	}
	for _, s := range spots {
		if s.Kind != FrontierBlindSpotAnonOnlySensitive {
			continue
		}
		if strings.Contains(s.Route, "/about") || strings.Contains(s.Route, "/api/profile") ||
			strings.Contains(s.Route, "/api/admin/roles") ||
			strings.Contains(s.Route, "/api/admin/settings") {
			t.Errorf("route should not be anon-only: %+v", s)
		}
		if s.Method == "GET" && strings.Contains(s.Route, "/api/feedback") {
			t.Errorf("authenticated GET must not clear anon POST: %+v", s)
		}
	}

	// No valid authenticated principal on the host: no anon-only blind spot.
	noAuth := ComputeUncoveredBlindSpots(FrontierGateInput{
		Endpoints: []FrontierEndpoint{{Host: "noauth.test", Route: "/api/admin/users", Method: "GET"}},
		Probes:    []db.FrontierProbe{{Host: "noauth.test", Route: "/api/admin/users", Method: "GET", Principal: "anon"}},
	})
	if len(noAuth) != 0 {
		t.Fatalf("no auth principal: anon-only must not fire, got %+v", noAuth)
	}
}

// TestFrontierGateStalledPromptedGuard: each blind-spot key is vetoed once;
// when it remains unresolved on the next check it is marked stalled and no
// longer blocks, a fresh batch is capped at frontierGateMaxItems, Reset clears
// the guard, and route epochs stop new routes from holding the task forever.
func TestFrontierGateStalledPromptedGuard(t *testing.T) {
	in := FrontierGateInput{
		Endpoints: []FrontierEndpoint{{Host: "api.test", Route: "/api/admin/users", Method: "GET"}},
	}
	gate := NewFrontierGate()
	veto, stalled := gate.Evaluate(1, in)
	if veto == nil || len(veto.Spots) != 1 || len(stalled) != 0 {
		t.Fatalf("first evaluate = veto %+v stalled %+v", veto, stalled)
	}
	if !strings.Contains(veto.Payload, "[unprobed_route]") || !strings.Contains(veto.Payload, "api.test") {
		t.Fatalf("payload = %q", veto.Payload)
	}
	if keys := gate.PromptedKeys(1); len(keys) != 1 {
		t.Fatalf("prompted keys = %v", keys)
	}
	// Second check: the same spot was already asked; it becomes stalled and the
	// veto is cleared so the task can conclude.
	veto, stalled = gate.Evaluate(1, in)
	if veto != nil || len(stalled) != 1 || stalled[0].Key != "unprobed|api.test|/api/admin/users|GET|probe" {
		t.Fatalf("second evaluate = veto %+v stalled %+v", veto, stalled)
	}
	if keys := gate.StalledKeys(1); len(keys) != 1 {
		t.Fatalf("stalled keys = %v", keys)
	}
	veto, stalled = gate.Evaluate(1, in)
	if veto != nil || len(stalled) != 0 {
		t.Fatalf("third evaluate = veto %+v stalled %+v", veto, stalled)
	}
	// Other tasks have independent state.
	if v2, _ := gate.Evaluate(2, in); v2 == nil {
		t.Fatal("task 2 must still be vetoed independently")
	}
	// Reset makes the task fresh again.
	gate.Reset(1)
	if v, _ := gate.Evaluate(1, in); v == nil {
		t.Fatal("after Reset the spot must veto again")
	}
	// UnmarkPrompted rolls back a guidance delivery that never happened.
	gate.Reset(1)
	v1, _ := gate.Evaluate(1, in)
	gate.UnmarkPrompted(1, v1.Spots)
	if v2, s2 := gate.Evaluate(1, in); v2 == nil || len(s2) != 0 {
		t.Fatalf("unmarked spot should be vetoed again, not stalled: veto %+v stalled %+v", v2, s2)
	}

	// Batch cap: 8 unprobed endpoints -> 5, then 3, then none.
	many := FrontierGateInput{}
	for i := 0; i < 8; i++ {
		many.Endpoints = append(many.Endpoints, FrontierEndpoint{
			Host: "api.test", Route: "/api/resource" + string(rune('a'+i)), Method: "GET",
		})
	}
	capGate := NewFrontierGate()
	v1, _ = capGate.Evaluate(1, many)
	v2, s2 := capGate.Evaluate(1, many)
	v3, s3 := capGate.Evaluate(1, many)
	if v1 == nil || len(v1.Spots) != frontierGateMaxItems {
		t.Fatalf("first batch = %+v", v1)
	}
	if v2 == nil || len(v2.Spots) != 3 || len(s2) != frontierGateMaxItems {
		t.Fatalf("second batch = veto %+v stalled %d", v2, len(s2))
	}
	if v3 != nil || len(s3) != 3 {
		t.Fatalf("third check = veto %+v stalled %d", v3, len(s3))
	}

	// Route epochs: routes frozen in an epoch hold it; each new route advances
	// the epoch until MaxCoverageEpochs, after which new routes are late.
	e := &frontierRouteEpochs{}
	routeA := FrontierBlindSpot{Key: "unprobed|api.test|/a|GET|probe", Kind: FrontierBlindSpotUnprobedRoute}
	routeB := FrontierBlindSpot{Key: "unprobed|api.test|/b|GET|probe", Kind: FrontierBlindSpotUnprobedRoute}
	routeC := FrontierBlindSpot{Key: "unprobed|api.test|/c|GET|probe", Kind: FrontierBlindSpotUnprobedRoute}
	routeD := FrontierBlindSpot{Key: "unprobed|api.test|/d|GET|probe", Kind: FrontierBlindSpotUnprobedRoute}
	routeE := FrontierBlindSpot{Key: "unprobed|api.test|/e|GET|probe", Kind: FrontierBlindSpotUnprobedRoute}
	held, late := e.split([]FrontierBlindSpot{routeA}, func(FrontierBlindSpot) bool { return false })
	if e.n != 1 || len(held) != 1 || len(late) != 0 {
		t.Fatalf("first epoch = n %d held %d late %d", e.n, len(held), len(late))
	}
	// A is asked (not open); B is new -> next epoch freezes both.
	held, late = e.split([]FrontierBlindSpot{routeA, routeB}, func(s FrontierBlindSpot) bool { return s.Key == routeA.Key })
	if e.n != 2 || len(held) != 2 || len(late) != 0 {
		t.Fatalf("second epoch = n %d held %d late %d", e.n, len(held), len(late))
	}
	// Each new route advances one epoch until the cap.
	asked := func(FrontierBlindSpot) bool { return true }
	e.split([]FrontierBlindSpot{routeA, routeB, routeC}, asked)
	e.split([]FrontierBlindSpot{routeA, routeB, routeC, routeD}, asked)
	held, late = e.split([]FrontierBlindSpot{routeA, routeB, routeC, routeD, routeE}, asked)
	if e.n != frontierGateMaxRouteEpochs {
		t.Fatalf("epochs = %d, want max %d", e.n, frontierGateMaxRouteEpochs)
	}
	if len(held) != 4 || len(late) != 1 || late[0].Key != routeE.Key {
		t.Fatalf("after max epochs held=%v late=%v", frontierTestBlindSpotKeys(held), frontierTestBlindSpotKeys(late))
	}
}

// TestFrontierProofGateAgentExchangeLookup: the agent layer extracts cited
// exchange ids from evidence, resolves them against the live recorded-traffic
// lookup, and fails closed when the lookup is missing or the id does not
// resolve. A GET exchange closes the GET cell and never the POST cell.
func TestFrontierProofGateAgentExchangeLookup(t *testing.T) {
	getID := "1766800000000000001-1"
	postID := "1766800000000000002-2"
	unknownID := "1766800000000000009-9"
	lookup := func(_ context.Context, id string) (db.FrontierExchange, bool) {
		switch id {
		case getID:
			return db.FrontierExchange{ID: getID, Method: "GET", URL: "https://api.test/api/items/123", Status: 200}, true
		case postID:
			return db.FrontierExchange{ID: postID, Method: "POST", URL: "https://api.test/api/items/123", Status: 201}, true
		default:
			return db.FrontierExchange{}, false
		}
	}
	ctx := context.Background()
	getCell := db.FrontierKey{Surface: "api.test/api/items/{id}", RiskArea: "idor", Method: "GET", Actor: "alice"}
	postCell := db.FrontierKey{Surface: "api.test/api/items/{id}", RiskArea: "idor", Method: "POST", Actor: "alice"}

	got := ResolveFrontierProof(ctx, getCell, db.OutcomeNoIssueFound, "traffic "+getID, "", nil, lookup)
	if got.State != db.FrontierStateVerifiedClean || !got.Proven || len(got.ProofExchangeIDs) != 1 || got.ProofExchangeIDs[0] != getID {
		t.Fatalf("GET cell with recorded GET exchange = %+v", got)
	}
	got = ResolveFrontierProof(ctx, postCell, db.OutcomeNoIssueFound, "traffic "+getID, "", nil, lookup)
	if got.State != db.FrontierStateUntested || got.Proven || !strings.Contains(got.Reason, "another HTTP method") {
		t.Fatalf("POST cell with GET exchange = %+v", got)
	}
	got = ResolveFrontierProof(ctx, postCell, db.OutcomeNoIssueFound, "traffic "+postID, "", nil, lookup)
	if got.State != db.FrontierStateVerifiedClean || !got.Proven {
		t.Fatalf("POST cell with recorded POST exchange = %+v", got)
	}
	got = ResolveFrontierProof(ctx, getCell, db.OutcomeNoIssueFound, "traffic "+unknownID, "", nil, lookup)
	if got.State != db.FrontierStateUntested || got.Proven {
		t.Fatalf("unresolvable exchange id must not close a cell: %+v", got)
	}
	// Explicit exchange_ids work even when the evidence text has no id.
	got = ResolveFrontierProof(ctx, getCell, db.OutcomeNoIssueFound, "verified", "", []string{getID}, lookup)
	if got.State != db.FrontierStateVerifiedClean || !got.Proven {
		t.Fatalf("explicit exchange_ids = %+v", got)
	}
	// Nil lookup fails closed: nothing can be proven clean.
	got = ResolveFrontierProof(ctx, getCell, db.OutcomeNoIssueFound, "traffic "+getID, "", nil, nil)
	if got.State != db.FrontierStateUntested || got.Proven {
		t.Fatalf("nil lookup must fail closed: %+v", got)
	}
	// Reported is the finding proof and needs no exchange.
	got = ResolveFrontierProof(ctx, getCell, db.OutcomeReported, "finding 7", "", nil, lookup)
	if got.State != db.FrontierStateVulnerable || !got.Proven {
		t.Fatalf("reported outcome = %+v", got)
	}

	ids := FrontierCitedExchangeIDs("see traffic " + getID + " and " + postID + ", again " + getID)
	if len(ids) != 2 || ids[0] != getID || ids[1] != postID {
		t.Fatalf("cited ids = %v", ids)
	}
	exs := ResolveFrontierExchanges(ctx, []string{getID, unknownID, postID}, lookup)
	if len(exs) != 2 || exs[0].ID != getID || exs[1].ID != postID {
		t.Fatalf("resolved exchanges = %+v", exs)
	}
}

// TestFrontierProofGateDefaultLookupWiring: the process-wide lookup seam is
// used by recordFrontierOutcome-style resolution and can be restored to nil.
func TestFrontierProofGateDefaultLookupWiring(t *testing.T) {
	prev := currentFrontierExchangeLookup()
	defer SetDefaultFrontierExchangeLookup(prev)
	id := "1766800000000000010-10"
	SetDefaultFrontierExchangeLookup(func(_ context.Context, got string) (db.FrontierExchange, bool) {
		if got != id {
			return db.FrontierExchange{}, false
		}
		return db.FrontierExchange{ID: id, Method: "DELETE", URL: "https://api.test/api/sessions/9", Status: 204}, true
	})
	got := ResolveFrontierProof(context.Background(),
		db.FrontierKey{Surface: "api.test/api/sessions/{id}", RiskArea: "session", Method: "DELETE", Actor: "alice"},
		db.OutcomeNoIssueFound, "recorded "+id, "", nil, currentFrontierExchangeLookup())
	if got.State != db.FrontierStateVerifiedClean || !got.Proven {
		t.Fatalf("default lookup proof = %+v", got)
	}
}
