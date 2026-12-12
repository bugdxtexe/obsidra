package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// ageTierNode fabricates an intent node with a fixed payload and creation age.
func ageTierNode(payload map[string]any, age time.Duration) *db.Node {
	raw, _ := json.Marshal(payload)
	return &db.Node{Kind: db.KindIntent, State: "open", Payload: raw, CreatedAt: time.Now().Add(-age)}
}

// P2 escalation ladder: an INFERRED tier ages upward (standard->chain_lead
// after 25m, scout->standard after 10m). An explicit structured tier is
// authoritative (AG-11) and must never be age-bumped in either direction.
func TestResolveIntentTierAgeBumpInferredOnly(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
		age     time.Duration
		want    IntentTier
	}{
		{"inferred standard fresh", map[string]any{"summary": "Probe /search for injection"}, 2 * time.Minute, TierStandard},
		{"inferred standard at 24m", map[string]any{"summary": "Probe /search for injection"}, 24 * time.Minute, TierStandard},
		{"inferred standard at 26m bumps to chain_lead", map[string]any{"summary": "Probe /search for injection"}, 26 * time.Minute, TierChainLead},
		{"inferred standard at 60m bumps to chain_lead", map[string]any{"summary": "Probe /search for injection"}, 60 * time.Minute, TierChainLead},
		{"inferred scout fresh", map[string]any{"summary": "scout api.example.com login surface"}, 3 * time.Minute, TierScout},
		{"inferred scout at 9m", map[string]any{"summary": "scout api.example.com login surface"}, 9 * time.Minute, TierScout},
		{"inferred scout at 11m bumps to standard", map[string]any{"summary": "scout api.example.com login surface"}, 11 * time.Minute, TierStandard},
		{"inferred scout at 30m bumps to standard only (non-cascading)", map[string]any{"summary": "scout api.example.com login surface"}, 30 * time.Minute, TierStandard},
		{"inferred chain_lead stays chain_lead", map[string]any{"summary": "multi-hop escalate the leak into admin"}, time.Minute, TierChainLead},
		{"inferred chain_lead old stays chain_lead", map[string]any{"summary": "multi-hop escalate the leak into admin"}, 90 * time.Minute, TierChainLead},
		{"explicit standard never bumped despite chain keywords and age", map[string]any{"tier": "standard", "summary": "multi-hop escalate chain into admin"}, 90 * time.Minute, TierStandard},
		{"explicit scout never bumped despite age", map[string]any{"tier": "scout", "summary": "profile the host quickly"}, 90 * time.Minute, TierScout},
		{"explicit chain_lead never downgraded", map[string]any{"tier": "chain_lead", "summary": "quick look"}, time.Minute, TierChainLead},
		{"explicit bogus tier resolves standard and is not bumped", map[string]any{"tier": "bogus-tier", "summary": "Probe /search"}, 90 * time.Minute, TierStandard},
	}
	for _, tc := range cases {
		if got := ResolveIntentTier(ageTierNode(tc.payload, tc.age)); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

// The pure bump helper pins the strict thresholds (>) and the unknown-age
// (zero CreatedAt) no-bump behavior.
func TestAgeBumpedTierThresholds(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		tier IntentTier
		age  time.Duration
		want IntentTier
	}{
		{TierStandard, 25 * time.Minute, TierStandard}, // strictly greater bumps
		{TierStandard, 25*time.Minute + time.Second, TierChainLead},
		{TierScout, 10 * time.Minute, TierScout},
		{TierScout, 10*time.Minute + time.Second, TierStandard},
		{TierScout, 60 * time.Minute, TierStandard}, // non-cascading
		{TierChainLead, 24 * time.Hour, TierChainLead},
		{TierAltVendor, 24 * time.Hour, TierAltVendor},
		{TierCandidatePrereq, 24 * time.Hour, TierCandidatePrereq},
		{TierStandard, -time.Hour, TierStandard}, // clock skew: negative age never bumps
	}
	for _, tc := range cases {
		if got := ageBumpedTier(tc.tier, now.Add(-tc.age), now); got != tc.want {
			t.Errorf("ageBumpedTier(%q, age=%v): got %q want %q", tc.tier, tc.age, got, tc.want)
		}
	}
	if got := ageBumpedTier(TierStandard, time.Time{}, now); got != TierStandard {
		t.Fatalf("zero CreatedAt must not bump: got %q", got)
	}
}

// formatRunningByHost is deterministic (count desc, host asc) and capped.
func TestFormatRunningByHost(t *testing.T) {
	if got := formatRunningByHost(nil); got != "" {
		t.Fatalf("empty counts = %q, want empty", got)
	}
	got := formatRunningByHost(map[string]int{"b.example.com": 1, "a.example.com": 3, "c.example.com": 3})
	if !strings.HasPrefix(got, "running per host:") {
		t.Fatalf("got %q", got)
	}
	ia, ib, ic := strings.Index(got, "a.example.com=3"), strings.Index(got, "b.example.com=1"), strings.Index(got, "c.example.com=3")
	if !(ia >= 0 && ia < ic && ic < ib) {
		t.Fatalf("ordering must be count desc then host asc: %q", got)
	}
	many := map[string]int{}
	for i := 0; i < 9; i++ {
		many[string(rune('a'+i))+".example.com"] = 1
	}
	got = formatRunningByHost(many)
	if !strings.Contains(got, "more") {
		t.Fatalf("capped host list must note the remainder: %q", got)
	}
}
