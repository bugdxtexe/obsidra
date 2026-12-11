package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"obsidra/db"
)

func chainNode(id int64, payload map[string]any) *db.Node {
	b, _ := json.Marshal(payload)
	return &db.Node{ID: id, Kind: db.KindFinding, Payload: b}
}

// Negative text ("no XSS found") must not mint primitives, and findings whose
// triage status is not deliverable must not feed synthesis at all (AG-8).
func TestChainSynthesisIgnoresNegativeAndNonDeliverableFindings(t *testing.T) {
	opps := SynthesizeChainOpportunities(ChainSynthesisInput{
		Findings: []*db.Node{
			chainNode(1, map[string]any{"severity": "low", "vulnclass": "xss", "summary": "No XSS found on /search; payloads were reflected safely encoded"}),
			chainNode(2, map[string]any{"severity": "low", "vulnclass": "open-redirect", "status": "pending", "summary": "Open redirect on /login?next="}),
			chainNode(3, map[string]any{"severity": "medium", "vulnclass": "business-logic", "status": "quarantined", "summary": "Coupon discount applied twice"}),
		},
		Routes: []db.CanonicalRoute{
			{Authority: "auth.target.test", Method: "GET", PathTemplate: "/oauth/authorize"},
			{Authority: "api.target.test", Method: "POST", PathTemplate: "/v1/account/api-keys"},
		},
	}, 8)
	if len(opps) > 0 {
		t.Fatalf("negative/non-deliverable findings must synthesize nothing, got %+v", opps)
	}
}

// Overlap needs >=2 real shared tokens (or verb+object): the literal generic
// token "target" shared by two capabilities is not a match (AG-8).
func TestChainTokensOverlapRequiresTwoRealTokens(t *testing.T) {
	if tokensOverlap("attacker open_redirect target", "registrar approve target") {
		t.Fatal("single generic token 'target' must not count as overlap")
	}
	if !tokensOverlap("member_session mint_token registrar_approval", "registrar approve registrar_approval") {
		t.Fatal("registrar+approval shared tokens must count as overlap")
	}
	held := map[string]any{"verb": "entitlement_bypass", "object": "billing.target.com"}
	req := map[string]any{"verb": "entitlement_bypass", "object": "billing"}
	if !verbObjectOverlap(held, req) {
		t.Fatal("shared verb token + shared object token must count as verb+object overlap")
	}
	req2 := map[string]any{"verb": "export_data", "object": "billing"}
	if verbObjectOverlap(held, req2) {
		t.Fatal("object-only overlap without verb overlap must not count")
	}
}

// Same verb+object held by different holders must not collide into one ID
// and silently drop the second chain (AG-8).
func TestChainOpportunityIDsAreCollisionFree(t *testing.T) {
	opps := SynthesizeChainOpportunities(ChainSynthesisInput{
		HeldCapabilities: []map[string]any{
			{"id": int64(1), "holder": "alpha", "verb": "entitlement_bypass", "object": "billing.target.com", "summary": "alpha bypassed billing quota check"},
			{"id": int64(2), "holder": "beta", "verb": "entitlement_bypass", "object": "billing.target.com", "summary": "beta bypassed billing quota check"},
		},
		RequiredCapabilities: []map[string]any{
			{"id": int64(9), "holder": "billing_admin", "verb": "export", "object": "billing", "summary": "billing enterprise export requires entitlement bypass"},
		},
	}, 8)
	ids := map[string]int{}
	count := 0
	for _, o := range opps {
		if o.Pattern == "held_capability_satisfies_required_prerequisite" {
			count++
			ids[o.ID]++
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 class-agnostic chain opps (one per holder), got %d: %+v", count, opps)
	}
	for id, n := range ids {
		if n > 1 {
			t.Fatalf("opportunity ID %q used %d times — collision drops real chains", id, n)
		}
	}
}

// Clipping must be rune-safe: never split a multi-byte character (AG-8/16).
func TestClipChainStrIsRuneSafe(t *testing.T) {
	got := clipChainStr(strings.Repeat("€", 20), 8)
	if !utf8.ValidString(got) {
		t.Fatalf("clip split a UTF-8 rune: %q", got)
	}
	if utf8.RuneCountInString(got) > 8 {
		t.Fatalf("clip exceeds max runes: %q (%d runes)", got, utf8.RuneCountInString(got))
	}
	if !strings.HasSuffix(got, "...") {
		t.Fatalf("clip must keep the omission marker: %q", got)
	}
}
