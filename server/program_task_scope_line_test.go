package server

import (
	"strings"
	"testing"
)

// Regression (task 2518): the fill list rendered every program asset as a bare
// identifier, so the Android package "ai.x.grok.bot" was indistinguishable from a
// hostname and the planner derived grok.bot/www.grok.bot/api.grok.bot as targets.
// URL/wildcard assets must stay bare; artifact identifiers must name their type.
func TestScopeFillLineMarksArtifactIdentifiers(t *testing.T) {
	hosts := []string{"x.ai", "*.x.com", "console.x.ai", "grok.com"}
	for _, h := range hosts {
		for _, typ := range []string{"URL", "WILDCARD"} {
			if got := scopeFillLine(typ, h); got != h {
				t.Fatalf("host asset %q (%s) rendered as %q, want bare", h, typ, got)
			}
		}
	}
	artifact := scopeFillLine("GOOGLE_PLAY_APP_ID", "ai.x.grok.bot")
	if !strings.Contains(artifact, "ai.x.grok.bot") || !strings.Contains(artifact, "GOOGLE_PLAY_APP_ID") {
		t.Fatalf("artifact line lost its type: %q", artifact)
	}
	if !strings.Contains(artifact, "NOT a hostname") {
		t.Fatalf("artifact line does not warn against host derivation: %q", artifact)
	}
	exe := scopeFillLine("DOWNLOADABLE_EXECUTABLES", "Grok Bot Desktop")
	if !strings.Contains(exe, "DOWNLOADABLE_EXECUTABLES") {
		t.Fatalf("executable line lost its type: %q", exe)
	}
}

// The MyFitnessPal fill (screenshot report): rows typed "website" carried
// both a real wildcard host and named properties (Blog/News), and "api"
// rows mostly carry real API URLs/hosts. Type alone mislabels all of them
// "NOT a hostname". Ambiguous types must fall back to identifier shape:
// hostname/URL-shaped identifiers stay bare; names without a dot stay warned.
func TestScopeFillLineAmbiguousTypesFallBackToShape(t *testing.T) {
	bare := []struct{ typ, id string }{
		{"website", "*.myfitnesspal.com"},
		{"website", "https://mybupa-perf.np.bupa.com.au/"},
		{"api", "https://api.np.bupa.com.au/ext/blua/at20/api/v1/membership/:memberNo"},
		{"API", "api.portal.vippreferred.com"},
		{"", "example.com"},
		{"", "https://example.com/path"},
	}
	for _, tc := range bare {
		if got := scopeFillLine(tc.typ, tc.id); got != tc.id {
			t.Errorf("scopeFillLine(%q, %q) = %q, want bare", tc.typ, tc.id, got)
		}
	}
	artifact := []struct{ typ, id string }{
		{"website", "Blog"},
		{"website", "News"},
		{"android", "https://play.google.com/store/apps/details?id=com.ecwid.android&pli=1"},
		{"ios", "https://apps.apple.com/us/app/ecwid-ecommerce/id626731456"},
		{"android", "Blua Android App"},
		{"OTHER", "X Pixel Helper (Chrome Extension)"},
		{"", "Some Named Property"},
	}
	for _, tc := range artifact {
		got := scopeFillLine(tc.typ, tc.id)
		if !strings.Contains(got, "NOT a hostname") {
			t.Errorf("scopeFillLine(%q, %q) = %q, want artifact warning", tc.typ, tc.id, got)
		}
	}
}
