package server

import (
	"strings"
	"testing"
)

func TestScrubCandidateSecretsRedactsSecretShapes(t *testing.T) {
	in := `captured proof BBCTF{ff9ad0109f13df2d9f0e67b2f0b3d896} and flag{0123456789abcdef0123456789abcdef} ` +
		`plus a non-token BBCTF{short}; Authorization: Bearer abcdef0123456789abcdef; api_key=sk_live_0123456789; plain text stays`
	out := scrubCandidateSecrets(in)
	for _, leak := range []string{"ff9ad0109f13df2d9f0e67b2f0b3d896", "0123456789abcdef0123456789abcdef", "abcdef0123456789abcdef", "sk_live_0123456789"} {
		if strings.Contains(out, leak) {
			t.Fatalf("secret %q survived scrub: %q", leak, out)
		}
	}
	for _, want := range []string{"BBCTF{[redacted]}", "flag{[redacted]}", "Bearer [redacted]", "api_key=[redacted]", "BBCTF{short}", "plain text stays"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in %q", want, out)
		}
	}
	if got := scrubCandidateSecrets("no tokens here"); got != "no tokens here" {
		t.Fatalf("plain text changed: %q", got)
	}
}
