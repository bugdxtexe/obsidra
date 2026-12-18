package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"obsidra/db"
)

// EVAL-07: the routed skill digest slot must carry a bounded code-owned
// provenance block identifying the immutable skill overlay (target, version
// id, artifact SHA-256), not raw overlay text that replaces the digest without
// attribution.
func TestEvalR12SkillOverlayDigestCarriesProvenanceHeader(t *testing.T) {
	sha := strings.Repeat("a", 64)
	wk := NewWorker(nil, "m", "", nil, 0, 0)
	wk.SetStrategySkillOverlays(map[string]StrategyOverlay{
		"idor-check": {Target: "skill:idor-check", VersionID: 7, ArtifactSHA256: sha, Text: "OVERLAY_BODY_MARKER"},
	})
	texts := wk.strategySkillOverlayDigestTexts()
	got, ok := texts["idor-check"]
	if !ok {
		t.Fatalf("rendered skill overlay overlay missing: %+v", texts)
	}
	header := "=== ACTIVE STRATEGY OVERLAY (skill:idor-check, version 7, sha256 " + sha + ") ==="
	if !strings.Contains(got, header) {
		t.Fatalf("skill overlay digest lacks code-owned provenance header %q: %q", header, got)
	}
	if !strings.Contains(got, "OVERLAY_BODY_MARKER") {
		t.Fatalf("skill overlay body missing: %q", got)
	}
	if !strings.Contains(got, "=== END ACTIVE STRATEGY OVERLAY ===") {
		t.Fatalf("skill overlay provenance footer missing: %q", got)
	}
	if utf8.RuneCountInString(got) > workerSkillDigestChars {
		t.Fatalf("rendered skill overlay exceeds digest limit: %d > %d", utf8.RuneCountInString(got), workerSkillDigestChars)
	}

	// The routed block uses the same provenance-wrapped digest after the
	// visibility/eligibility gate, and an invisible skill still cannot leak it.
	payload, _ := json.Marshal(map[string]any{"summary": "cross tenant idor read", "ev": map[string]any{"class": "idor"}})
	intent := &db.Node{ID: 1, Kind: db.KindIntent, Payload: payload}
	slugs := SelectSkillsForIntent("idor", "cross tenant idor read", 2)
	if len(slugs) == 0 {
		t.Skip("skill catalog unavailable")
	}
	slug := slugs[0]
	wk.SetStrategySkillOverlays(map[string]StrategyOverlay{
		slug: {Target: "skill:" + slug, VersionID: 8, ArtifactSHA256: sha, Text: "VISIBLE_OVERLAY_BODY"},
	})
	visible := map[string]bool{slug: true}
	block := routeWorkerSkillsBlockWithOverlays(intent, visible, wk.strategySkillOverlayDigestTexts())
	wantHeader := "=== ACTIVE STRATEGY OVERLAY (skill:" + slug + ", version 8, sha256 " + sha + ") ==="
	if !strings.Contains(block, wantHeader) || !strings.Contains(block, "VISIBLE_OVERLAY_BODY") {
		t.Fatalf("routed skill block lacks provenance-wrapped overlay: %s", block)
	}
	hidden := routeWorkerSkillsBlockWithOverlays(intent, map[string]bool{}, wk.strategySkillOverlayDigestTexts())
	if strings.Contains(hidden, "VISIBLE_OVERLAY_BODY") || strings.Contains(hidden, "ACTIVE STRATEGY OVERLAY") {
		t.Fatalf("invisible skill overlay leaked into routed block: %s", hidden)
	}

	// Oversized overlays stay bounded (provenance header + footer included).
	wk.SetStrategySkillOverlays(map[string]StrategyOverlay{
		"big": {Target: "skill:big", VersionID: 9, ArtifactSHA256: sha, Text: strings.Repeat("界", workerSkillDigestChars+50)},
	})
	big := wk.strategySkillOverlayDigestTexts()["big"]
	if big == "" || utf8.RuneCountInString(big) > workerSkillDigestChars {
		t.Fatalf("oversized skill overlay not bounded: %d runes", utf8.RuneCountInString(big))
	}
	if !strings.Contains(big, "=== ACTIVE STRATEGY OVERLAY (skill:big, version 9, sha256 "+sha+") ===") {
		t.Fatalf("oversized overlay dropped provenance header: %q", big[:min(len(big), 200)])
	}
	// Blank overlays fall back to the on-disk digest (no provenance block).
	wk.SetStrategySkillOverlays(map[string]StrategyOverlay{
		"blank": {Target: "skill:blank", VersionID: 10, ArtifactSHA256: sha, Text: "   "},
	})
	if texts := wk.strategySkillOverlayDigestTexts(); texts != nil {
		t.Fatalf("blank skill overlay should not replace disk digest: %+v", texts)
	}
}
