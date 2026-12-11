package agent

import (
	"encoding/json"
	"testing"
	"time"

	"obsidra/db"
)

func tierNode(payload map[string]any) *db.Node {
	raw, _ := json.Marshal(payload)
	return &db.Node{Payload: raw}
}

// Structured tier is authoritative: an explicit tier (including standard and
// even an unrecognized value) must not be overridden by summary keywords.
func TestResolveIntentTierStructuredTierIsAuthoritative(t *testing.T) {
	if got := ResolveIntentTier(tierNode(map[string]any{"tier": "standard", "summary": "escalate multi-hop chain into admin"})); got != TierStandard {
		t.Fatalf("explicit standard overridden by keywords: %q", got)
	}
	if got := ResolveIntentTier(tierNode(map[string]any{"tier": "bogus-tier", "summary": "multi-hop escalate chain"})); got != TierStandard {
		t.Fatalf("present-but-invalid tier must not fall through to keyword inference: %q", got)
	}
	if got := ResolveIntentTier(tierNode(map[string]any{"tier": "scout", "summary": "multi-hop escalate chain"})); got != TierScout {
		t.Fatalf("explicit scout overridden by chain keywords: %q", got)
	}
	// The writer must persist an explicit standard so it survives the round trip.
	p := buildCanonicalIntentPayloadFields(intentItem{Tier: "standard"})
	if p["tier"] != "standard" {
		t.Fatalf("explicit standard tier not persisted: %+v", p)
	}
}

// "escalate" needs a word boundary, not a trailing space, and negated chain
// cues must not promote (AG-11).
func TestResolveIntentTierEscalateBoundaryAndNegation(t *testing.T) {
	cases := []struct {
		summary string
		want    IntentTier
	}{
		{"escalate", TierChainLead},
		{"escalate: finding 7 into admin session", TierChainLead},
		{"escalation path via token reuse", TierChainLead},
		{"do not escalate this finding; scout only", TierScout},
		{"no multi-hop chain needed, just profile host", TierScout},
		{"do not escalate, test SQLi on /search", TierStandard},
	}
	for _, tc := range cases {
		if got := ResolveIntentTier(tierNode(map[string]any{"summary": tc.summary})); got != tc.want {
			t.Errorf("summary %q: got %q want %q", tc.summary, got, tc.want)
		}
	}
}

// Chain cues are evaluated before scout cues: a summary carrying both is a
// chain lead, not a 4-minute scout.
func TestResolveIntentTierChainCuesBeforeScoutCues(t *testing.T) {
	got := ResolveIntentTier(tierNode(map[string]any{"summary": "scout the host then chain into admin and escalate"}))
	if got != TierChainLead {
		t.Fatalf("chain+scout cues: got %q want chain_lead", got)
	}
}

// TierBudget: a zero default clamps UP to the tier's own default duration
// instead of meaning "unlimited" for extended tiers.
func TestTierBudgetZeroDefaultClampsToTierDuration(t *testing.T) {
	if dur, _, _ := TierBudget(TierChainLead, 0, 200_000); dur != 35*time.Minute {
		t.Fatalf("chain_lead zero default = %v want 35m", dur)
	}
	if dur, _, _ := TierBudget(TierCandidatePrereq, 0, 200_000); dur != 25*time.Minute {
		t.Fatalf("candidate_prereq zero default = %v want 25m", dur)
	}
}

// Parent-edge promotion uses a targeted edges-touching query, so it works
// regardless of total graph size (no fixed 2000-edge scan window).
func TestResolveIntentTierFromFindingParent(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	findingID, err := ts.ts.AddNode(db.KindFinding, map[string]any{"summary": "IDOR on /orders", "severity": "medium", "vulnclass": "idor"}, 9, "confirmed", "worker", nil)
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}
	intentID, err := ts.ts.AddNode(db.KindIntent, map[string]any{"summary": "follow up the lead"}, 5, "open", "planner", nil)
	if err != nil {
		t.Fatalf("add intent: %v", err)
	}
	if err := ts.ts.Link(findingID, db.RelDerivedFrom, intentID); err != nil {
		t.Fatalf("link: %v", err)
	}
	intent, err := ts.ts.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("load intent: %v", err)
	}
	if got := ResolveIntentTierWithStore(ts.ts, intent); got != TierChainLead {
		t.Fatalf("intent derived from a finding = %q want chain_lead", got)
	}
}
