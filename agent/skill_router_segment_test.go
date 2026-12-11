package agent

import (
	"testing"

	"obsidra/db"
)

func recommendedClasses(recs []map[string]string) map[string]bool {
	got := map[string]bool{}
	for _, r := range recs {
		got[r["class"]] = true
	}
	return got
}

// Segment-wise matching: substrings inside a larger segment must not fire
// ("/returns-policy" is not a redirect param, "author" is not "auth",
// "/planetarium" is not a plan, "/airline" is not an AI surface) — AG-9.
func TestRecommendSegmentWiseNoSubstringFalseHits(t *testing.T) {
	routes := []db.CanonicalRoute{
		{Authority: "author.example.com", Method: "GET", PathTemplate: "/profile"},
		{Authority: "app.example.com", Method: "GET", PathTemplate: "/returns-policy"},
		{Authority: "app.example.com", Method: "GET", PathTemplate: "/planetarium"},
		{Authority: "app.example.com", Method: "GET", PathTemplate: "/airline/book"},
	}
	got := recommendedClasses(RecommendUntestedClasses(routes, map[string]int{}))
	for _, cls := range []string{"oauth-oidc", "open-redirect", "payment-bypass", "prompt-injection"} {
		if got[cls] {
			t.Fatalf("substring false hit recommended %q from %v; recs=%v", cls, routes, got)
		}
	}
	// Genuine segment hits still fire.
	routes2 := []db.CanonicalRoute{
		{Authority: "auth.example.com", Method: "GET", PathTemplate: "/oauth/authorize"},
		{Authority: "app.example.com", Method: "GET", PathTemplate: "/login?next="},
		{Authority: "app.example.com", Method: "POST", PathTemplate: "/billing/plan"},
		{Authority: "app.example.com", Method: "POST", PathTemplate: "/api/webhooks/preview"},
	}
	got2 := recommendedClasses(RecommendUntestedClasses(routes2, map[string]int{}))
	for _, cls := range []string{"oauth-oidc", "open-redirect", "payment-bypass", "ssrf"} {
		if !got2[cls] {
			t.Fatalf("genuine segment hit missed %q; recs=%v", cls, got2)
		}
	}
}

// A matching route with no canonical inputs is still untested surface: it
// must stay recommendable even when a sibling route's inputs are all tested.
func TestRecommendInputlessRouteStillRecommendable(t *testing.T) {
	routes := []db.CanonicalRoute{
		{ID: 1, Authority: "auth-a.example.com", Method: "GET", PathTemplate: "/oauth/authorize"},
		{ID: 2, Authority: "auth-b.example.com", Method: "GET", PathTemplate: "/oauth/authorize"},
	}
	inputs := []db.CanonicalInput{
		{ID: 10, RouteID: 1, ParamName: "redirect_uri", TestedClasses: []string{"oauth-oidc"}},
	}
	got := recommendedClasses(RecommendUntestedClassesForSurface(routes, inputs, map[string]int{}))
	if !got["oauth-oidc"] {
		t.Fatalf("input-less matching route on auth-b must keep oauth-oidc recommendable, got %v", got)
	}
}

// Per-host dispatched sets: dispatching a class on one host must not suppress
// the recommendation for an untouched host (AG-9).
func TestRecommendPerHostDispatchedSets(t *testing.T) {
	routes := []db.CanonicalRoute{
		{ID: 1, Authority: "auth-a.example.com", Method: "GET", PathTemplate: "/oauth/authorize"},
		{ID: 2, Authority: "auth-b.example.com", Method: "GET", PathTemplate: "/oauth/authorize"},
	}
	byHost := map[string]map[string]int{"oauth-oidc": {"auth-a.example.com": 1}}
	got := recommendedClasses(RecommendUntestedClassesForSurfaceDispatched(routes, nil, map[string]int{"oauth-oidc": 1}, byHost))
	if !got["oauth-oidc"] {
		t.Fatal("oauth-oidc dispatched only on auth-a must stay recommended for untouched auth-b")
	}
	byHost["oauth-oidc"]["auth-b.example.com"] = 1
	got = recommendedClasses(RecommendUntestedClassesForSurfaceDispatched(routes, nil, map[string]int{"oauth-oidc": 2}, byHost))
	if got["oauth-oidc"] {
		t.Fatal("oauth-oidc dispatched on every matching host must stop being recommended")
	}
}
