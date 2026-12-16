package db

import (
	"context"
	"testing"
	"time"
)

const timeHour = time.Hour

func TestEdgeClassifierSeededCasesAndLegacyAccessPreservation(t *testing.T) {
	cases := []struct {
		name   string
		in     EdgeInput
		cat    string
		cause  string
		term   string
		action string
		rule   string
		ambig  bool
	}{
		{"429 retry-after", EdgeInput{StatusCode: 429, RetryAfter: "30"}, EdgeCategoryRateLimit, "rate_limited", "edge_rate_limited", EdgeActionBackoffRetry, "edge.rate_limit.http_429", false},
		{"retry-after on 503", EdgeInput{StatusCode: 503, Headers: map[string][]string{"Retry-After": {"10"}}}, EdgeCategoryRateLimit, "rate_limited", "edge_rate_limited", EdgeActionBackoffRetry, "edge.rate_limit.retry_after_header", false},
		{"challenge interstitial", EdgeInput{StatusCode: 403, Body: "<title>Just a moment...</title> Checking your browser"}, EdgeCategoryChallenge, "challenge_interstitial", "edge_challenge", EdgeActionHumanHandoff, "edge.challenge.interstitial_marker", false},
		{"soft 404 decoy", EdgeInput{StatusCode: 200, Body: "Page not found - 404 error"}, EdgeCategorySoft404, "decoy_soft_404", "edge_soft_404", EdgeActionCompareControl, "edge.soft404.marker_200", false},
		{"waf 403 block", EdgeInput{StatusCode: 403, Body: "Request blocked by Web Application Firewall", Headers: map[string][]string{"CF-Ray": {"abc"}}}, EdgeCategoryWAFBlock, "waf_403_block", "edge_waf_block", EdgeActionStopRecon, "edge.waf.block_403", false},
		{"gateway 502", EdgeInput{StatusCode: 502, Body: "Bad gateway"}, EdgeCategoryGatewayError, "gateway_5xx", "edge_gateway_error", EdgeActionRetryGateway, "edge.gateway.5xx", false},
		{"gateway 503", EdgeInput{StatusCode: 503, Body: "Service unavailable"}, EdgeCategoryGatewayError, "gateway_5xx", "edge_gateway_error", EdgeActionRetryGateway, "edge.gateway.5xx", false},
		{"gateway 504", EdgeInput{StatusCode: 504, Body: "Gateway timeout"}, EdgeCategoryGatewayError, "gateway_5xx", "edge_gateway_error", EdgeActionRetryGateway, "edge.gateway.5xx", false},
		{"timeout error", EdgeInput{Err: "context deadline exceeded"}, EdgeCategoryTimeout, "timeout", "edge_timeout", EdgeActionBackoffRetry, "edge.timeout.client_timeout", false},
		{"genuine json", EdgeInput{StatusCode: 200, Body: `{"users":[]}`}, EdgeCategoryGenuine, "genuine_response", "genuine", EdgeActionContinue, "edge.genuine.2xx", false},
		{"ambiguous 403", EdgeInput{StatusCode: 403, Body: "Forbidden"}, EdgeCategoryAmbiguous, "unclassified_403", "edge_ambiguous", EdgeActionManualReview, "edge.ambiguous.403", true},
		{"auth 401", EdgeInput{StatusCode: 401, Body: "Unauthorized"}, EdgeCategoryAuth, "auth_expired", "auth_expired", EdgeActionReauthenticate, "edge.auth.401", false},
	}
	for _, tc := range cases {
		got := ClassifyEdge(tc.in)
		if got.Category != tc.cat || got.Cause != tc.cause || got.TerminalCause != tc.term || got.NextAction != tc.action || got.RuleID != tc.rule || got.Ambiguous != tc.ambig {
			t.Fatalf("%s: got %+v, want cat=%s cause=%s term=%s action=%s rule=%s ambig=%v", tc.name, got, tc.cat, tc.cause, tc.term, tc.action, tc.rule, tc.ambig)
		}
		if !ValidEdgeTerminalCause(got.TerminalCause) {
			t.Fatalf("%s: terminal cause %q not in allowed set", tc.name, got.TerminalCause)
		}
	}
	// Existing ClassifySurfaceAccess results are preserved unchanged.
	if st, _ := ClassifySurfaceAccess(200, nil, []byte("ok")); st != AccessReachable {
		t.Fatalf("200 access state = %s", st)
	}
	if st, _ := ClassifySurfaceAccess(403, nil, []byte("blocked")); st != AccessForbidden {
		t.Fatalf("403 access state = %s", st)
	}
	if st, _ := ClassifySurfaceAccess(401, nil, []byte("no")); st != AccessGatedAuth {
		t.Fatalf("401 access state = %s", st)
	}
	if st, _ := ClassifySurfaceAccess(404, nil, []byte("no")); st != AccessNotRouted {
		t.Fatalf("404 access state = %s", st)
	}
	if st, _ := ClassifySurfaceAccess(503, nil, []byte("down")); st != AccessError {
		t.Fatalf("503 access state = %s", st)
	}
}

func TestEdgePersistenceStatsAndTerminalCauseExtension(t *testing.T) {
	d := openScratchDB(t, "_rsi_edge_persist_it")
	ctx := context.Background()
	task, err := d.CreateTask("edge persist task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	edge, state, changed, prev, err := as.RecordSurfaceAccessEdge(ctx, task.ID, "api.lab.local", "/users", EdgeInput{StatusCode: 429, RetryAfter: "5"}, "")
	if err != nil || edge.Category != EdgeCategoryRateLimit || state != AccessOther || !changed || prev != "" {
		t.Fatalf("record edge 429: edge=%+v state=%s changed=%v prev=%s err=%v", edge, state, changed, prev, err)
	}
	// Same host/path constrained again; changed=false if state unchanged.
	_, _, changed2, prev2, err := as.RecordSurfaceAccessEdge(ctx, task.ID, "api.lab.local", "/users", EdgeInput{StatusCode: 429, RetryAfter: "5"}, "")
	if err != nil || changed2 || prev2 != state {
		t.Fatalf("repeat edge: changed=%v prev=%s err=%v", changed2, prev2, err)
	}
	if _, _, _, _, err := as.RecordSurfaceAccessEdge(ctx, task.ID, "api.lab.local", "/admin", EdgeInput{StatusCode: 403, Body: "Request blocked by WAF"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := as.RecordSurfaceAccessEdge(ctx, task.ID, "api.lab.local", "/soft", EdgeInput{StatusCode: 200, Body: "404 not found"}, ""); err != nil {
		t.Fatal(err)
	}
	var cat, term, action, rule string
	if err := d.QueryRow(`SELECT edge_category, terminal_cause, next_action, rule_id FROM surface_access_state WHERE task_id=$1 AND path='/admin'`, task.ID).Scan(&cat, &term, &action, &rule); err != nil || cat != EdgeCategoryWAFBlock || term != "edge_waf_block" || rule != "edge.waf.block_403" {
		t.Fatalf("persisted edge cols = %s %s %s %s err=%v", cat, term, action, rule, err)
	}
	stats, err := d.EdgeStats(ctx, task.ID, task.CreatedAt.Add(-timeHour), 10)
	if err != nil || len(stats) != 3 {
		t.Fatalf("edge stats = %+v err=%v", stats, err)
	}
	byCat := map[string]EdgeCategoryStat{}
	for _, s := range stats {
		byCat[s.Category] = s
	}
	if byCat[EdgeCategoryRateLimit].Count != 1 || byCat[EdgeCategoryRateLimit].Causes["rate_limited"] != 1 || byCat[EdgeCategoryRateLimit].NextActions[EdgeActionBackoffRetry] != 1 {
		t.Fatalf("rate limit stat = %+v", byCat[EdgeCategoryRateLimit])
	}
	if other, err := d.EdgeStats(ctx, task.ID+99999, time.Time{}, 10); err != nil || len(other) != 0 {
		t.Fatalf("cross-task edge stats = %+v err=%v", other, err)
	}
	// Extended hypotheses.terminal_cause accepted by CHECK; unknown refused.
	hid, err := d.ProposeHypothesis(ctx, Hypothesis{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "idor", ClaimSummary: "edge rate limit hypothesis", Confidence: 0.4})
	if err != nil {
		t.Fatal(err)
	}
	h, err := d.CloseHypothesis(ctx, hid, "refuted", "clean negative", "clean_negative")
	if err != nil {
		t.Fatal(err)
	}
	if h.TerminalCause != "clean_negative" {
		t.Fatalf("existing terminal cause = %q", h.TerminalCause)
	}
	hid2, _ := d.ProposeHypothesis(ctx, Hypothesis{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "idor", ClaimSummary: "edge terminal hypothesis", Confidence: 0.4})
	h2, err := d.CloseHypothesis(ctx, hid2, "", "edge terminal", "edge_rate_limited")
	if err != nil || h2.TerminalCause != "edge_rate_limited" || h2.State != "blocked" {
		t.Fatalf("extended terminal cause = %+v err=%v", h2, err)
	}
	hid3, _ := d.ProposeHypothesis(ctx, Hypothesis{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "idor", ClaimSummary: "bad terminal hypothesis", Confidence: 0.4})
	if _, err := d.CloseHypothesis(ctx, hid3, "blocked", "bad", "made_up_cause"); err == nil {
		t.Fatal("unknown terminal cause accepted")
	}
}
