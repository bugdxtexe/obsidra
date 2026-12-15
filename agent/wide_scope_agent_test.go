package agent

import "testing"

func TestSynthesizeTransferOpportunitiesCrossRootEnvAndStackSkipsTraps(t *testing.T) {
	caps := []map[string]any{
		{
			"id":       int64(7),
			"verified": true,
			"holder":   "anon",
			"verb":     "bypass_edge_or_waf",
			"object":   "eap-api.regions.com",
		},
	}
	portfolio := []PortfolioHostInfo{
		{Authority: "eap-api.regions.com", Technologies: []string{"MuleSoft", "Cloudflare"}, Status: "commit_priority"},
		{Authority: "eap-api-dev.rgbk.com", Technologies: []string{"MuleSoft"}, Status: "unprobed_scout"},
		{Authority: "portal.enerbank.com", Technologies: []string{"MuleSoft"}, Status: "unprobed_scout"},
		{Authority: "careers.regions.com", Technologies: []string{"Cloudflare"}, Status: "low_ev_trap"},
		{Authority: "www.sabal.com", Technologies: []string{"Cloudflare"}, Status: "low_ev_trap"},
	}

	got := SynthesizeTransferOpportunitiesWithPortfolio(caps, nil, nil, portfolio, 10)
	hasEnvPair := false
	hasStackPeer := false
	for _, op := range got {
		if op.TargetHost == "careers.regions.com" || op.TargetHost == "www.sabal.com" {
			t.Fatalf("low_ev_trap host %s must NOT receive transfer opportunity: %+v", op.TargetHost, op)
		}
		if op.Kind == "cross_root_env_transfer" && op.TargetHost == "eap-api-dev.rgbk.com" {
			hasEnvPair = true
		}
		if op.Kind == "cross_host_stack_transfer" && op.TargetHost == "portal.enerbank.com" {
			hasStackPeer = true
		}
	}
	if !hasEnvPair {
		t.Fatalf("expected cross_root_env_transfer to eap-api-dev.rgbk.com, got %+v", got)
	}
	if !hasStackPeer {
		t.Fatalf("expected cross_host_stack_transfer to portal.enerbank.com via MuleSoft, got %+v", got)
	}
}
