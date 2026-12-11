package jsanalysis

import (
	"fmt"
	"strings"
	"testing"
)

// TR-15: line lookup via precomputed index + binary search must agree with
// the naive linear scan it replaces.
func TestLineIndexMatchesLinearScan(t *testing.T) {
	body := []byte("line one\nline two\n\nline four is here\nlast")
	ix := newLineIndex(body)
	for offset := 0; offset <= len(body); offset++ {
		want := lineForOffset(body, offset)
		if got := ix.lineAt(offset); got != want {
			t.Fatalf("lineAt(%d)=%d, want %d", offset, got, want)
		}
	}
	if got := ix.lineAt(len(body) + 100); got != 5 {
		t.Fatalf("lineAt past end=%d, want 5", got)
	}
}

// TR-15: when the candidate cap bites, first-party (same-host) references
// must win over earlier third-party junk instead of first-appearance order
// crowding them out on large bundles.
func TestExtractCandidatesPrioritizesFirstPartyOverJunk(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxCandidates+10; i++ {
		fmt.Fprintf(&b, "var j%d=\"https://cdn.other.example/junk-%d\";\n", i, i)
	}
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&b, "var r%d=\"https://app.example.com/real-%d\";\n", i, i)
	}
	resolver, ok := newReferenceResolver("https://app.example.com/app.js")
	if !ok {
		t.Fatal("resolver setup failed")
	}
	out := extractCandidates([]byte(b.String()), "https://app.example.com/app.js", resolver, nil)
	if len(out.candidates) > maxCandidates {
		t.Fatalf("candidates=%d exceeds cap %d", len(out.candidates), maxCandidates)
	}
	found := map[string]bool{}
	for _, c := range out.candidates {
		found[c.URL] = true
	}
	for i := 0; i < 5; i++ {
		u := fmt.Sprintf("https://app.example.com/real-%d", i)
		if !found[u] {
			t.Fatalf("first-party candidate %s crowded out by junk (have %d candidates)", u, len(out.candidates))
		}
	}
}
