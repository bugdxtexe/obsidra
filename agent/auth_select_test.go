package agent

import "testing"

func TestAuthSelectReservesShareForAuthenticatedFacts(t *testing.T) {
	items := make([]map[string]any, 0, 45)
	for i := 0; i < 25; i++ {
		items = append(items, map[string]any{"summary": "target text", "source": "target_response"})
	}
	for i := 0; i < 20; i++ {
		items = append(items, map[string]any{"summary": "recorded", "provenance": factProvenanceRecorded, "confidence": "observed"})
	}
	got := selectRecentFactEntries(items)
	if len(got) != recentFactsCap {
		t.Fatalf("len=%d, want %d", len(got), recentFactsCap)
	}
	auth, unauth := 0, 0
	for _, it := range got {
		if authenticatedFactEntry(it) {
			auth++
		} else {
			unauth++
		}
	}
	if auth != 14 || unauth != recentUnverifiedFactsCap {
		t.Fatalf("authenticated=%d unauthenticated=%d, want 14/%d", auth, unauth, recentUnverifiedFactsCap)
	}
}

func TestAuthenticatedFactEntryRejectsInferredAndTargetText(t *testing.T) {
	cases := []struct {
		name string
		p    map[string]any
		want bool
	}{
		{"recorded", map[string]any{"provenance": factProvenanceRecorded, "confidence": "observed"}, true},
		{"operator", map[string]any{"provenance": factProvenanceOperator}, true},
		{"origin", map[string]any{"state": "origin"}, true},
		{"target", map[string]any{"source": factSourceTargetResponse, "provenance": factProvenanceRecorded}, false},
		{"inferred", map[string]any{"provenance": factProvenanceRecorded, "confidence": "inferred"}, false},
		{"unverified", map[string]any{"provenance": factProvenanceUnverified}, false},
		{"legacy no provenance", map[string]any{"summary": "x"}, false},
	}
	for _, tc := range cases {
		if got := authenticatedFactEntry(tc.p); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}
