package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/db"
)

func TestSkillRouterMatchesRealSkillsOnDisk(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatal(err)
	}
	SetSkillRoot(root)
	t.Cleanup(func() { SetSkillRoot("") })

	cases := []struct {
		class   string
		summary string
		want    string
	}{
		{"oauth-oidc", "Test accounts.x.ai OAuth redirect_uri and PKCE bypass", "consumer-auth"},
		{"race-condition", "Test parallel coupon redeem TOCTOU", "race-conditions-methodology"},
		{"idor", "Test cross-tenant BOLA on /v1/orders/{id}", "auth-matrix-systematic"},
		{"cache-poisoning", "Test CloudFront cache deception on /v1/me", "http-desync-and-cache"},
		{"business-logic", "Analyze Grok Build Electron desktop AppImage IPC", "business-logic-mapper"},
	}

	for _, tc := range cases {
		slugs := SelectSkillsForIntent(tc.class, tc.summary, 2)
		if len(slugs) == 0 || slugs[0] != tc.want {
			t.Fatalf("SelectSkillsForIntent(%q) = %v, want first=%q", tc.class, slugs, tc.want)
		}
		payload, _ := json.Marshal(map[string]any{
			"summary": tc.summary,
			"ev":      map[string]any{"class": tc.class},
		})
		block := routeWorkerSkillsBlock(&db.Node{Payload: payload}, nil)
		if !strings.Contains(block, "[Skill: "+tc.want+"]") {
			t.Fatalf("routeWorkerSkillsBlock did not load real SKILL.md for %q (got len=%d)", tc.want, len(block))
		}
		if len(block) > 2*workerSkillDigestChars+1200 {
			t.Fatalf("auto-routed skill block too large (%d chars) — must stay bounded", len(block))
		}
	}
}

// Every slug the router can select must exist on disk and produce a digest, so the
// injected playbook is real content rather than an empty/unknown-skill pointer.
func TestAllRoutedSkillSlugsLoad(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatal(err)
	}
	SetSkillRoot(root)
	t.Cleanup(func() { SetSkillRoot("") })

	seen := map[string]bool{}
	var slugs []string
	add := func(slug string) {
		if slug == "" || seen[slug] {
			return
		}
		seen[slug] = true
		slugs = append(slugs, slug)
	}
	for _, list := range classSkillMap {
		for _, slug := range list {
			add(slug)
		}
	}
	for _, rule := range signalSkillRules {
		add(rule.slug)
	}
	if len(slugs) == 0 {
		t.Fatal("router maps no slugs")
	}
	for _, slug := range slugs {
		if got := loadSkillDigest(root, slug, 200); got == "" {
			t.Errorf("routed slug %q has no readable SKILL.md digest", slug)
		}
	}
}

func TestRecommendUntestedClassesMatchesObservedSignals(t *testing.T) {
	routes := []db.CanonicalRoute{
		{Authority: "auth.target.com", Method: "GET", PathTemplate: "/oauth/authorize"},
		{Authority: "api.target.com", Method: "POST", PathTemplate: "/v1/billing/redeem"},
		{Authority: "api.target.com", Method: "PATCH", PathTemplate: "/v1/account/profile"},
		{Authority: "api.target.com", Method: "POST", PathTemplate: "/graphql"},
		{Authority: "d123.cloudfront.net", Method: "GET", PathTemplate: "/assets/app.js"},
	}
	dispatched := map[string]int{"idor": 5, "sqli": 3}
	recs := RecommendUntestedClasses(routes, dispatched)
	got := map[string]bool{}
	for _, r := range recs {
		got[r["class"]] = true
	}
	for _, want := range []string{"oauth-oidc", "race-condition", "mass-assignment", "graphql", "cache-poisoning"} {
		if !got[want] {
			t.Fatalf("expected recommended untested class %q, got %v", want, recs)
		}
	}
	// Once dispatched, it must stop being recommended.
	dispatched["race-condition"] = 1
	recs2 := RecommendUntestedClasses(routes, dispatched)
	for _, r := range recs2 {
		if r["class"] == "race-condition" {
			t.Fatal("already-dispatched class race-condition was still recommended")
		}
	}
}

func TestRecommendUntestedClassesForSurfaceDoesNotSuppressGloballyAcrossHosts(t *testing.T) {
	routes := []db.CanonicalRoute{
		{ID: 1, Authority: "auth-us.target.com", Method: "GET", PathTemplate: "/oauth/authorize"},
		{ID: 2, Authority: "auth-eu.target.com", Method: "GET", PathTemplate: "/oauth/authorize"},
		{ID: 3, Authority: "pay.target.com", Method: "POST", PathTemplate: "/v1/billing/redeem"},
		{ID: 4, Authority: "promo.target.com", Method: "POST", PathTemplate: "/v1/coupon/claim"},
	}
	inputs := []db.CanonicalInput{
		{ID: 10, RouteID: 1, ParamName: "redirect_uri", TestedClasses: []string{"oauth-oidc"}},
		{ID: 11, RouteID: 2, ParamName: "redirect_uri", TestedClasses: nil},
		{ID: 12, RouteID: 3, ParamName: "code", TestedClasses: []string{"race-condition"}},
		{ID: 13, RouteID: 4, ParamName: "code", TestedClasses: nil},
	}
	// One dispatched oauth-oidc and one race-condition globally must NOT suppress
	// recommendations when another host/route still has untested inputs for those classes.
	dispatched := map[string]int{"oauth-oidc": 1, "race-condition": 1}
	recs := RecommendUntestedClassesForSurface(routes, inputs, dispatched)
	got := map[string]bool{}
	for _, r := range recs {
		got[r["class"]] = true
	}
	if !got["oauth-oidc"] {
		t.Fatalf("oauth-oidc must remain recommended while auth-eu.target.com input is untested; got %v", recs)
	}
	if !got["race-condition"] {
		t.Fatalf("race-condition must remain recommended while promo.target.com input is untested; got %v", recs)
	}

	// Once all matching inputs carry the class, it must drop off.
	inputs[1].TestedClasses = []string{"oauth-oidc"}
	inputs[3].TestedClasses = []string{"race-condition"}
	recsDone := RecommendUntestedClassesForSurface(routes, inputs, dispatched)
	for _, r := range recsDone {
		if r["class"] == "oauth-oidc" || r["class"] == "race-condition" {
			t.Fatalf("fully tested class %q must not stay recommended; got %v", r["class"], recsDone)
		}
	}
}

func TestDynamicSkillCatalogMatchingAndBroadenedSurfaceRecommendations(t *testing.T) {
	tmp := t.TempDir()
	skillDir := filepath.Join(tmp, "llm-agent-prompt-injection")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("---\nname: llm-agent-prompt-injection\ndescription: Indirect prompt injection and assistant tool hijack testing\n---\n# Playbook\nTest tool outputs."), 0o644); err != nil {
		t.Fatal(err)
	}
	prevRoot := currentSkillRoot()
	SetSkillRoot(tmp)
	defer SetSkillRoot(prevRoot)

	slugs := SelectSkillsForIntent("prompt-injection", "test sidekick assistant indirect prompt injection", 2)
	found := false
	for _, s := range slugs {
		if s == "llm-agent-prompt-injection" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected dynamic catalog match llm-agent-prompt-injection, got %v", slugs)
	}

	recs := RecommendUntestedClassesForSurface([]db.CanonicalRoute{
		{ID: 1, Authority: "app.target.com", Method: "POST", PathTemplate: "/api/billing/subscription/plan"},
		{ID: 2, Authority: "app.target.com", Method: "POST", PathTemplate: "/api/assistant/chat"},
		{ID: 3, Authority: "app.target.com", Method: "POST", PathTemplate: "/api/webhooks/preview"},
		{ID: 4, Authority: "app.target.com", Method: "GET", PathTemplate: "/api/orgs/{id}/invoices"},
	}, nil, map[string]int{})
	got := map[string]bool{}
	for _, r := range recs {
		got[r["class"]] = true
	}
	for _, want := range []string{"payment-bypass", "prompt-injection", "ssrf", "idor"} {
		if !got[want] {
			t.Fatalf("missing broadened surface recommendation %q in %+v", want, recs)
		}
	}
}
