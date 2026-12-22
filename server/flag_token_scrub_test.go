package server

import (
	"strings"
	"testing"
)

func TestScrubFlagTokensRedactsProofTokens(t *testing.T) {
	in := `captured proof BBCTF{ff9ad0109f13df2d9f0e67b2f0b3d896} on upload; another BBCTF{0123456789abcdef0123456789abcdef} and a non-token BBCTF{short} stays`
	out := scrubFlagTokens(in)
	if strings.Contains(out, "ff9ad0109f13df2d9f0e67b2f0b3d896") || strings.Contains(out, "0123456789abcdef0123456789abcdef") {
		t.Fatalf("proof token survived scrub: %q", out)
	}
	if !strings.Contains(out, "BBCTF{[redacted]}") {
		t.Fatalf("redaction marker missing: %q", out)
	}
	if !strings.Contains(out, "BBCTF{short}") {
		t.Fatalf("non-token text must be left alone: %q", out)
	}
	if got := scrubFlagTokens("no tokens here"); got != "no tokens here" {
		t.Fatalf("plain text changed: %q", got)
	}
}
