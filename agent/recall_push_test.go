package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

type stubRecallLearningStore struct {
	rows     []db.TargetLearning
	controls []db.WorkingControl
	refs     map[string]bool
}

func (f *stubRecallLearningStore) AdmitTargetLearning(_ context.Context, l db.TargetLearning) (db.TargetLearning, error) {
	return l, nil
}

func (f *stubRecallLearningStore) ListActiveTargetLearnings(_ context.Context, _ int64, host, _ string, _ int) ([]db.TargetLearning, error) {
	var out []db.TargetLearning
	for _, r := range f.rows {
		if host == "" || strings.EqualFold(r.Host, host) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *stubRecallLearningStore) UpsertWorkingControl(_ context.Context, c db.WorkingControl) (db.WorkingControl, error) {
	return c, nil
}

func (f *stubRecallLearningStore) ListActiveWorkingControls(_ context.Context, host, _ string, _ int) ([]db.WorkingControl, error) {
	var out []db.WorkingControl
	for _, c := range f.controls {
		if host == "" || strings.EqualFold(c.Host, host) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *stubRecallLearningStore) VerifyWorkingControlRef(_ context.Context, ref string) (bool, error) {
	return f.refs[ref], nil
}

func TestBuildWorkerPreLaunchRecallBlockInjectsLearningsMemoryAndClosedHyps(t *testing.T) {
	intentPayload, _ := json.Marshal(map[string]any{
		"summary":    "Test IDOR on https://api-us.example.com/v1/orders/{id}",
		"vuln_class": "idor",
	})
	intent := &db.Node{ID: 55, Kind: db.KindIntent, Payload: intentPayload}
	assets := []*db.Asset{{ID: 1, Type: "subdomain", Domain: "api-us.example.com"}}

	mem := &fakeHuntMemory{
		clusters: []db.HuntMemoryCluster{
			{Cluster: "idor/path-id", Attempts: 3, Successes: 1, Failures: 2, LastOutcome: db.HuntWorked},
			{Cluster: "sqli/boolean", Attempts: 4, Successes: 0, Failures: 4, LastOutcome: db.HuntFailed},
		},
		rows: []db.HuntMemory{
			{ScopeHost: "api-eu.example.com", VulnClass: "idor", Technique: "swap X-Tenant-ID header on /v1/orders", LastOutcome: db.HuntWorked},
		},
	}
	learn := &stubRecallLearningStore{
		rows: []db.TargetLearning{
			{ID: 7, Host: "api-us.example.com", Kind: "proven_primitive", Line: "..;/ path normalization bypasses edge 403", EvidenceExchangeID: "ex-991"},
		},
		controls: []db.WorkingControl{{
			ID: 3, Host: "api-us.example.com", Name: "mark_review_payout",
			Line:      "POST /api/partner/v1/export with action=mark_review requires payout; valid payout returns receipt",
			RunTaskID: 74, EvidenceRef: "activity:772062", ControlRef: "activity:772063",
		}},
	}
	closed := []db.Hypothesis{
		{ID: 12, VulnClass: "idor", State: "refuted", ClaimSummary: "GET /v1/profile/{id} enforces owner", CloseReason: "owner check verified with peer token"},
		{ID: 13, VulnClass: "idor", State: "blocked", ClaimSummary: "POST /v1/admin/export", CloseReason: "waf_filtered on raw JSON", TerminalCause: "waf_filtered"},
	}

	block := BuildWorkerPreLaunchRecallBlock(context.Background(), 9, intent, assets, mem, learn, closed)
	if block == "" {
		t.Fatal("expected non-empty pre-launch recall block")
	}
	for _, want := range []string{
		"Recalled target intel",
		"verify before trusting",
		"..;/ path normalization bypasses edge 403",
		"ex-991",
		"swap X-Tenant-ID header",
		"idor/path-id",
		"owner check verified",
		"waf_filtered",
		"[working-control @ api-us.example.com]",
		"mark_review_payout",
		"activity:772062",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("recall block missing %q:\n%s", want, block)
		}
	}
	if len(block) > 2600 {
		t.Fatalf("recall block too large (%d chars); must stay tightly bounded", len(block))
	}

	// Verify root_domain was queried so sibling-host memory surfaces.
	if mem.q.RootDomain != "example.com" {
		t.Fatalf("hunt_memory query RootDomain = %q, want example.com", mem.q.RootDomain)
	}

	// Empty stores must produce empty string (no prompt clutter).
	empty := BuildWorkerPreLaunchRecallBlock(context.Background(), 9, intent, assets, nil, nil, nil)
	if empty != "" {
		t.Fatalf("expected empty recall block when no memory exists, got %q", empty)
	}
}

func TestSynthesizeTransferOpportunitiesDetectsSiblingTransferAndFootholdDeltaScout(t *testing.T) {
	held := []map[string]any{
		{"id": int64(10), "holder": "attacker", "verb": "bypass_edge_or_waf", "object": "api-us.example.com", "verified": true},
		{"id": int64(11), "holder": "admin_session", "verb": "authenticate", "object": "admin.example.com", "verified": true},
	}
	routes := []db.CanonicalRoute{
		{ID: 1, Authority: "api-us.example.com", Method: "GET", PathTemplate: "/v1/orders/{id}"},
		{ID: 2, Authority: "api-eu.example.com", Method: "GET", PathTemplate: "/v1/orders/{id}"},
		{ID: 3, Authority: "admin.example.com", Method: "GET", PathTemplate: "/api/users"},
	}

	opps := SynthesizeTransferOpportunities(held, nil, routes, 8)
	if len(opps) == 0 {
		t.Fatal("expected transfer opportunities, got none")
	}
	var sawSibling, sawFoothold bool
	for _, o := range opps {
		if o.Kind == "sibling_transfer" && o.SourceHost == "api-us.example.com" && o.TargetHost == "api-eu.example.com" {
			sawSibling = true
		}
		if o.Kind == "sibling_transfer" && o.SourceHost == o.TargetHost {
			t.Fatalf("sibling transfer must not target the same host: %+v", o)
		}
		if o.Kind == "foothold_delta_scout" && o.TargetHost == "admin.example.com" {
			sawFoothold = true
		}
	}
	if !sawSibling {
		t.Fatalf("missing sibling_transfer from api-us.example.com to api-eu.example.com: %+v", opps)
	}
	if !sawFoothold {
		t.Fatalf("missing foothold_delta_scout for admin.example.com: %+v", opps)
	}
}
