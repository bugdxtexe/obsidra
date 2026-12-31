package agent

import (
	"strings"
	"testing"
)

func TestPolicyHeadersGuidanceUsesResolvedValues(t *testing.T) {
	got := policyHeadersGuidance(map[string]string{
		"HackerOne":   "bugdotexe",
		"X-HackerOne": "bugdotexe",
	})
	for _, want := range []string{"`HackerOne: bugdotexe`", "`X-HackerOne: bugdotexe`", "never invent placeholders"} {
		if !strings.Contains(got, want) {
			t.Fatalf("policyHeadersGuidance missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "<your_handle>") {
		t.Fatalf("guidance leaked a placeholder: %s", got)
	}
	if policyHeadersGuidance(nil) != "" {
		t.Fatal("empty headers must produce no guidance")
	}
}
