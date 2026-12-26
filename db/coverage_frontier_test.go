package db

import (
	"strings"
	"testing"
)

func frontierTestRoute(id int64, method, authority, path string) CanonicalRoute {
	return CanonicalRoute{ID: id, TaskID: 1, Method: method, Authority: authority, PathTemplate: path}
}

// TestCoverageFrontierMethodActorCells: cells are keyed by
// (surface, risk_area, method, actor); a leading method in the surface is moved
// into Method, conflicting methods are refused, actor-scoped classes are
// materialized per actor, and target-scoped classes become a single target cell.
func TestCoverageFrontierMethodActorCells(t *testing.T) {
	k, err := NormalizeFrontierKey(FrontierKey{Surface: "GET https://api.test/api/items/{id}", RiskArea: "IDOR", Actor: "alice"})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if k.Surface != "https://api.test/api/items/{id}" || k.Method != "GET" || k.RiskArea != "idor" || k.Actor != "alice" {
		t.Fatalf("normalized key = %+v", k)
	}
	if _, err := NormalizeFrontierKey(FrontierKey{Surface: "GET api.test/x", RiskArea: "idor", Method: "POST"}); err == nil {
		t.Fatal("conflicting surface method and method field must be refused")
	}
	if _, err := NormalizeFrontierKey(FrontierKey{Surface: "", RiskArea: "idor"}); err == nil {
		t.Fatal("empty surface must be refused")
	}

	routes := []CanonicalRoute{
		frontierTestRoute(1, "GET", "api.test", "/api/items/{id}"),
		frontierTestRoute(2, "POST", "api.test", "/api/items/{id}"),
	}
	cells := BuildFrontierCells(routes, []string{"idor", "injection", "dns-takeover"}, []string{"anon", "alice"})
	byKey := map[FrontierKey]bool{}
	for _, c := range cells {
		if byKey[c] {
			t.Fatalf("duplicate cell %+v", c)
		}
		byKey[c] = true
	}
	want := []FrontierKey{
		{Surface: "api.test/api/items/{id}", RiskArea: "idor", Method: "GET", Actor: "anon"},
		{Surface: "api.test/api/items/{id}", RiskArea: "idor", Method: "GET", Actor: "alice"},
		{Surface: "api.test/api/items/{id}", RiskArea: "idor", Method: "POST", Actor: "anon"},
		{Surface: "api.test/api/items/{id}", RiskArea: "idor", Method: "POST", Actor: "alice"},
		{Surface: "api.test/api/items/{id}", RiskArea: "injection", Method: "GET"},
		{Surface: "api.test/api/items/{id}", RiskArea: "injection", Method: "POST"},
		{Surface: "target", RiskArea: "dns-takeover"},
	}
	for _, w := range want {
		if !byKey[w] {
			t.Errorf("missing frontier cell %+v; got %+v", w, cells)
		}
	}
	if len(cells) != len(want) {
		t.Fatalf("cells = %d (%+v), want %d", len(cells), cells, len(want))
	}

	// No credentials: actor-scoped classes get one actor-agnostic cell, never
	// invented usernames.
	noAccounts := BuildFrontierCells(routes[:1], []string{"idor"}, nil)
	if len(noAccounts) != 1 || noAccounts[0].Actor != "" || noAccounts[0].Method != "GET" {
		t.Fatalf("actorless cells = %+v", noAccounts)
	}
}

// TestCoverageFrontierProofGate: a clean/ruled-out claim closes a cell only
// when a recorded exchange matches host+path+method. A GET exchange cannot
// close a POST cell, and an unrelated exchange cannot close anything.
func TestCoverageFrontierProofGate(t *testing.T) {
	getCell := FrontierKey{Surface: "api.test/api/items/{id}", RiskArea: "idor", Method: "GET", Actor: "alice"}
	postCell := FrontierKey{Surface: "api.test/api/items/{id}", RiskArea: "idor", Method: "POST", Actor: "alice"}
	getEx := FrontierExchange{ID: "1766800000000000001-1", Method: "GET", URL: "https://api.test/api/items/123", Status: 200}
	postEx := FrontierExchange{ID: "1766800000000000002-2", Method: "POST", URL: "https://api.test/api/items/123", Status: 201}

	cases := []struct {
		name     string
		key      FrontierKey
		outcome  string
		evidence string
		reason   string
		ex       []FrontierExchange
		want     string
		proven   bool
		contains string
	}{
		{
			name: "matching GET exchange closes GET cell", key: getCell, outcome: OutcomeNoIssueFound,
			evidence: "traffic 1766800000000000001-1", ex: []FrontierExchange{getEx},
			want: FrontierStateVerifiedClean, proven: true,
		},
		{
			name: "POST exchange cannot close GET cell", key: getCell, outcome: OutcomeNoIssueFound,
			evidence: "traffic 1766800000000000002-2", ex: []FrontierExchange{postEx},
			want: FrontierStateUntested, contains: "another HTTP method",
		},
		{
			name: "GET exchange cannot close POST cell", key: postCell, outcome: OutcomeNoIssueFound,
			evidence: "traffic 1766800000000000001-1", ex: []FrontierExchange{getEx},
			want: FrontierStateUntested, contains: "another HTTP method",
		},
		{
			name: "matching POST exchange closes POST cell", key: postCell, outcome: OutcomeNoIssueFound,
			evidence: "traffic 1766800000000000002-2", ex: []FrontierExchange{postEx},
			want: FrontierStateVerifiedClean, proven: true,
		},
		{
			name: "different path does not close", key: getCell, outcome: OutcomeNoIssueFound,
			evidence: "traffic x", ex: []FrontierExchange{{ID: "x", Method: "GET", URL: "https://api.test/api/items-admin"}},
			want: FrontierStateUntested,
		},
		{
			name: "different host does not close", key: getCell, outcome: OutcomeNoIssueFound,
			evidence: "traffic y", ex: []FrontierExchange{{ID: "y", Method: "GET", URL: "https://other.test/api/items/123"}},
			want: FrontierStateUntested,
		},
		{
			name: "no cited exchange stays open", key: getCell, outcome: OutcomeNoIssueFound,
			evidence: "looked clean", ex: nil, want: FrontierStateUntested, contains: "cite the id of a recorded exchange",
		},
		{
			name: "no evidence stays open", key: getCell, outcome: OutcomeNoIssueFound,
			evidence: "", ex: []FrontierExchange{getEx}, want: FrontierStateUntested, contains: "needs evidence",
		},
		{
			name: "ruled_out needs a reason", key: getCell, outcome: OutcomeRuledOut,
			reason: "", ex: []FrontierExchange{getEx}, want: FrontierStateUntested, contains: "needs a reason",
		},
		{
			name: "ruled_out needs matching exchange", key: getCell, outcome: OutcomeRuledOut,
			reason: "behind a WAF", ex: nil, want: FrontierStateUntested, contains: "cite the id of a recorded exchange",
		},
		{
			name: "ruled_out with reason and matching exchange closes", key: getCell, outcome: OutcomeRuledOut,
			reason: "behind a WAF", ex: []FrontierExchange{getEx}, want: FrontierStateOutOfScope, proven: true,
		},
		{
			name: "reported needs no exchange", key: getCell, outcome: OutcomeReported,
			evidence: "finding 12", ex: nil, want: FrontierStateVulnerable, proven: true,
		},
		{
			name: "target-scoped not_applicable needs only a reason", key: FrontierKey{Surface: "target", RiskArea: "dns-takeover"},
			outcome: OutcomeNotApplicable, reason: "single-host web target", want: FrontierStateOutOfScope, proven: true,
		},
		{
			name: "route not_applicable still needs exchange", key: getCell, outcome: OutcomeNotApplicable,
			reason: "no parameters", ex: nil, want: FrontierStateUntested, contains: "cite the id of a recorded exchange",
		},
		{
			name: "host-only surface matches any path on the host", key: FrontierKey{Surface: "api.test", RiskArea: "route_discovery"},
			outcome: OutcomeNoIssueFound, evidence: "traffic z", ex: []FrontierExchange{{ID: "z", Method: "GET", URL: "https://api.test/anything"}},
			want: FrontierStateVerifiedClean, proven: true,
		},
		{
			name: "port mismatch does not close", key: FrontierKey{Surface: "https://api.test:8443/x", RiskArea: "injection", Method: "GET"},
			outcome: OutcomeNoIssueFound, evidence: "traffic p", ex: []FrontierExchange{{ID: "p", Method: "GET", URL: "https://api.test/x"}},
			want: FrontierStateUntested,
		},
		{
			name: "route discovery matches nested path", key: FrontierKey{Surface: "api.test/api", RiskArea: "route_discovery"},
			outcome: OutcomeNoIssueFound, evidence: "traffic d", ex: []FrontierExchange{{ID: "d", Method: "GET", URL: "https://api.test/api/v1/users"}},
			want: FrontierStateVerifiedClean, proven: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateFrontierProof(tc.key, tc.outcome, tc.evidence, tc.reason, tc.ex)
			if got.State != tc.want || got.Proven != tc.proven {
				t.Fatalf("got state=%s proven=%v reason=%q, want state=%s proven=%v", got.State, got.Proven, got.Reason, tc.want, tc.proven)
			}
			if tc.proven && tc.outcome != OutcomeReported && frontierProofNeedsExchange(tc.key.Surface, tc.outcome) && len(got.ProofExchangeIDs) == 0 {
				t.Fatalf("proven clean claim must retain proof exchange ids: %+v", got)
			}
			if tc.contains != "" && !strings.Contains(got.Reason, tc.contains) {
				t.Fatalf("reason %q does not contain %q", got.Reason, tc.contains)
			}
		})
	}
}

// TestCoverageFrontierMethodActorClosureIsolation: one recorded exchange closes
// only the cell with the same method; other methods/actors stay open.
func TestCoverageFrontierMethodActorClosureIsolation(t *testing.T) {
	get := FrontierKey{Surface: "api.test/orders/{id}", RiskArea: "idor", Method: "GET", Actor: "alice"}
	post := FrontierKey{Surface: "api.test/orders/{id}", RiskArea: "idor", Method: "POST", Actor: "alice"}
	otherActor := FrontierKey{Surface: "api.test/orders/{id}", RiskArea: "idor", Method: "GET", Actor: "anon"}
	ex := []FrontierExchange{{ID: "1766800000000000003-3", Method: "GET", URL: "https://api.test/orders/42", Status: 200}}

	if r := EvaluateFrontierProof(get, OutcomeNoIssueFound, "traffic 1766800000000000003-3", "", ex); r.State != FrontierStateVerifiedClean {
		t.Fatalf("GET/alice cell should close: %+v", r)
	}
	if r := EvaluateFrontierProof(post, OutcomeNoIssueFound, "traffic 1766800000000000003-3", "", ex); r.State != FrontierStateUntested {
		t.Fatalf("POST/alice cell must stay open on a GET exchange: %+v", r)
	}
	// Actor is part of the cell key, so an anon cell is distinct from alice even
	// with the same method. Its own proof gate still needs its own recorded
	// exchange (actor attribution is applied by the agent layer when it resolves
	// actor-scoped exchanges).
	if get == otherActor {
		t.Fatal("actor must be part of the frontier key")
	}
}

// TestCoverageFrontierSummaryAndEpochs: summary counts open cells, orders
// untested high-priority cells first, and epochs only hold cells known at the
// frozen bound.
func TestCoverageFrontierSummaryAndEpochs(t *testing.T) {
	cells := []FrontierCell{
		{Surface: "api.test/a", RiskArea: "injection", Method: "GET", State: FrontierStateUntested},
		{Surface: "api.test/b", RiskArea: "idor", Method: "POST", State: FrontierStateRunning, Actor: "alice"},
		{Surface: "api.test/c", RiskArea: "idor", Method: "GET", State: FrontierStateVerifiedClean, StagnationCount: 2},
		{Surface: "api.test/d", RiskArea: "injection", Method: "GET", State: FrontierStateVulnerable},
	}
	rep := BuildFrontierSummary([]string{"idor", "injection"}, cells, 10)
	if rep.OpenCount != 2 || rep.TotalCount != 4 || rep.StalledCount != 1 {
		t.Fatalf("summary counts = open %d total %d stalled %d", rep.OpenCount, rep.TotalCount, rep.StalledCount)
	}
	if rep.CountsByState[FrontierStateUntested] != 1 || rep.CountsByState[FrontierStateRunning] != 1 || rep.CountsByState[FrontierStateVerifiedClean] != 1 {
		t.Fatalf("counts_by_state = %+v", rep.CountsByState)
	}
	// Untested cells sort before running cells; the running idor cell follows.
	if len(rep.TopUncovered) != 2 || rep.TopUncovered[0].RiskArea != "injection" || rep.TopUncovered[1].RiskArea != "idor" {
		t.Fatalf("top uncovered order = %+v", rep.TopUncovered)
	}
	if rep.BlockingOpenCount() != 2 {
		t.Fatalf("blocking open = %d, want 2", rep.BlockingOpenCount())
	}

	var e FrontierEpochs
	if e.Late(1) {
		t.Fatal("no epoch: no cell is late")
	}
	e = e.Next("scope=1", 10, 0, 0)
	if len(e.Bounds) != 1 || e.Last() != 10 || e.Late(10) || !e.Late(11) {
		t.Fatalf("first epoch = %+v", e)
	}
	// Current epoch still open: do not advance even when late cells exist.
	if e2 := e.Next("scope=1", 20, 1, 1); len(e2.Bounds) != 1 {
		t.Fatalf("must not advance while open cells remain: %+v", e2)
	}
	e2 := e.Next("scope=1", 20, 0, 1)
	if len(e2.Bounds) != 2 || e2.Last() != 20 {
		t.Fatalf("second epoch = %+v", e2)
	}
	// Input change restarts epochs.
	if e3 := e.Next("scope=2", 30, 1, 0); len(e3.Bounds) != 1 || e3.Last() != 30 {
		t.Fatalf("input change should restart: %+v", e3)
	}
	// Bounded at MaxCoverageEpochs.
	e = FrontierEpochs{Bounds: []int64{1, 2, 3, MaxCoverageEpochs}, Inputs: "x"}
	if e4 := e.Next("x", 99, 0, 1); len(e4.Bounds) != MaxCoverageEpochs {
		t.Fatalf("epochs must be bounded: %+v", e4)
	}
}
