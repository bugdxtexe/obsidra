package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/llmpool"
)

func TestResolveIntentTierAndBudget(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
		want    IntentTier
	}{
		{"explicit scout", map[string]any{"summary": "profile host", "tier": "scout"}, TierScout},
		{"explicit alt_vendor", map[string]any{"summary": "test idor", "tier": "alt_vendor"}, TierAltVendor},
		{"escalation infers chain_lead", map[string]any{"summary": "escalate finding #4", "escalation_finding_id": 4}, TierChainLead},
		{"checkpoint continuation infers chain_lead", map[string]any{"summary": "continue hop 3", "continuation_checkpoint_id": 99}, TierChainLead},
		{"delta scout infers scout", map[string]any{"summary": "4-minute delta-scout on admin.example.com"}, TierScout},
		{"recheck infers alt_vendor", map[string]any{"summary": "re-check negative SSRF on webhook"}, TierAltVendor},
		{"normal intent stays standard", map[string]any{"summary": "Test SQLi on /search?q="}, TierStandard},
	}
	for _, tc := range cases {
		raw, _ := json.Marshal(tc.payload)
		got := ResolveIntentTier(&db.Node{Payload: raw})
		if got != tc.want {
			t.Errorf("%s: ResolveIntentTier = %q, want %q", tc.name, got, tc.want)
		}
	}

	// Scout gets 4m cap + compact window + fast preference.
	scoutDur, scoutWin, scoutPref := TierBudget(TierScout, 20*time.Minute, 200_000)
	if scoutDur != 4*time.Minute || scoutWin > 32_000 || scoutPref != llmpool.PreferenceFast {
		t.Fatalf("scout budget = (%v, %d, %v), want (4m, <=32000, fast)", scoutDur, scoutWin, scoutPref)
	}

	// Chain lead gets a 60-90m cap + >=128K window (bounded by model window).
	leadDur, leadWin, leadPref := TierBudget(TierChainLead, 20*time.Minute, 200_000)
	if leadDur != 60*time.Minute || leadWin < 128_000 || leadPref != llmpool.PreferenceDefault {
		t.Fatalf("chain_lead budget = (%v, %d, %v), want (60m, >=128000, default)", leadDur, leadWin, leadPref)
	}
	if capped, _, _ := TierBudget(TierChainLead, 120*time.Minute, 200_000); capped != 90*time.Minute {
		t.Fatalf("chain_lead long default = %v, want 90m cap", capped)
	}

	// Alt vendor requests cross-vendor preference.
	_, _, altPref := TierBudget(TierAltVendor, 20*time.Minute, 200_000)
	if altPref != llmpool.PreferenceAltVendor {
		t.Fatalf("alt_vendor pref = %v, want alt_vendor", altPref)
	}

	if g := tierGuidanceBlock(TierScout); !strings.Contains(strings.ToLower(g), "4 minutes") {
		t.Fatalf("scout guidance missing 4-minute cap: %q", g)
	}
	if g := tierGuidanceBlock(TierChainLead); !strings.Contains(g, "spawn_subprobe") {
		t.Fatalf("chain_lead guidance missing spawn_subprobe: %q", g)
	}
}

func TestBuildIntentPayloadPersistsCanonicalCoordinatesAndTier(t *testing.T) {
	p := buildCanonicalIntentPayloadFields(intentItem{
		HypothesisID: json.RawMessage(`5`),
		RouteID:      json.RawMessage(`17`),
		InputID:      json.RawMessage(`42`),
		Tier:         "scout",
	})
	if p["hypothesis_id"] != int64(5) || p["route_id"] != int64(17) || p["input_id"] != int64(42) || p["tier"] != "scout" {
		t.Fatalf("canonical intent payload fields = %+v, want hypothesis_id=5 route_id=17 input_id=42 tier=scout", p)
	}
}

func TestCandidatePrereqTierInferenceAndGuidance(t *testing.T) {
	rawExplicit, _ := json.Marshal(map[string]any{"summary": "hunt victim UUID", "tier": "candidate_prereq"})
	if got := ResolveIntentTier(&db.Node{Payload: rawExplicit}); got != TierCandidatePrereq {
		t.Fatalf("explicit candidate_prereq = %q, want %q", got, TierCandidatePrereq)
	}
	rawInferred, _ := json.Marshal(map[string]any{"summary": "CANDIDATE prerequisite-first hunt for victim order UUID on /api/orders"})
	if got := ResolveIntentTier(&db.Node{Payload: rawInferred}); got != TierCandidatePrereq {
		t.Fatalf("inferred candidate_prereq = %q, want %q", got, TierCandidatePrereq)
	}
	g := tierGuidanceBlock(TierCandidatePrereq)
	for _, want := range []string{"CANDIDATE prerequisite-first", "Account B", "disproof"} {
		if !strings.Contains(g, want) {
			t.Errorf("candidate_prereq guidance missing %q:\n%s", want, g)
		}
	}
}

func TestMethodologyContractsIncludeBidirectionalABAndSacrificialTail(t *testing.T) {
	idorContract := renderClassMethodologyContract("idor")
	for _, want := range []string{"Bidirectional", "B->A", "Owned-test-account trap"} {
		if !strings.Contains(idorContract, want) {
			t.Errorf("idor methodology contract missing %q:\n%s", want, idorContract)
		}
	}
	if !strings.Contains(accountWorkerGuidance, "Sacrificial Account B") || !strings.Contains(accountWorkerGuidance, "never mutate the same account concurrently") {
		t.Errorf("accountWorkerGuidance missing sacrificial-B tail or mutation exclusivity:\n%s", accountWorkerGuidance)
	}
	credContract := renderClassMethodologyContract("secret-exposure")
	if !strings.Contains(credContract, "no-payload") {
		t.Errorf("secret-exposure contract missing safe no-payload authority probe:\n%s", credContract)
	}
	blContract := renderClassMethodologyContract("business-logic")
	if !strings.Contains(blContract, "downstream trust consumer") {
		t.Errorf("business-logic contract missing downstream trust consumer gate:\n%s", blContract)
	}
}

func TestResolveIntentTierClassAgnosticWorkShapesAndSubprobeLimits(t *testing.T) {
	// Grounded high-priority intent promotes to chain_lead without class or magic summary strings.
	highGrounded, _ := json.Marshal(map[string]any{"summary": "test checkout coupon state transition", "grounded": true})
	if got := ResolveIntentTier(&db.Node{Priority: 8, Payload: highGrounded}); got != TierChainLead {
		t.Fatalf("grounded priority-8 intent = %q, want chain_lead", got)
	}
	// Multi-step cost_units >= 2 promotes to chain_lead.
	multiStep, _ := json.Marshal(map[string]any{"summary": "verify billing quota replay", "cost_units": 2.0})
	if got := ResolveIntentTier(&db.Node{Priority: 5, Payload: multiStep}); got != TierChainLead {
		t.Fatalf("cost_units=2 intent = %q, want chain_lead", got)
	}
	// Cheap profiling cost_units <= 0.5 routes to scout.
	cheap, _ := json.Marshal(map[string]any{"summary": "check response headers on new host", "cost_units": 0.5})
	if got := ResolveIntentTier(&db.Node{Priority: 5, Payload: cheap}); got != TierScout {
		t.Fatalf("cost_units=0.5 intent = %q, want scout", got)
	}
	// Candidate prereq gets extended 25m / 96k budget.
	dur, win, _ := TierBudget(TierCandidatePrereq, 20*time.Minute, 200_000)
	if dur < 25*time.Minute || win < 96_000 {
		t.Fatalf("candidate_prereq budget = (%v, %d), want >=25m and >=96k", dur, win)
	}
	// Standard workers now get bounded sub-probe offload too (1 concurrent, 3 total),
	// while chain_lead and candidate_prereq get (2, 6), and scout gets (0, 0).
	if c, tot := TierSubprobeLimits(TierStandard); c != 1 || tot != 3 {
		t.Fatalf("standard subprobe limits = (%d,%d), want (1,3)", c, tot)
	}
	if c, tot := TierSubprobeLimits(TierChainLead); c != 2 || tot != 6 {
		t.Fatalf("chain_lead subprobe limits = (%d,%d), want (2,6)", c, tot)
	}
	if c, tot := TierSubprobeLimits(TierCandidatePrereq); c != 2 || tot != 6 {
		t.Fatalf("candidate_prereq subprobe limits = (%d,%d), want (2,6)", c, tot)
	}
	if c, tot := TierSubprobeLimits(TierScout); c != 0 || tot != 0 {
		t.Fatalf("scout subprobe limits = (%d,%d), want (0,0)", c, tot)
	}
}
