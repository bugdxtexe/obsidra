package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"obsidra/db"
)

func TestRenderStrategyOverlayBlocks(t *testing.T) {
	overlays := []StrategyOverlay{
		{Target: "skill:not-a-prompt", VersionID: 1, ArtifactSHA256: "abc", Text: "   "},
		{Target: "planner-prompt", VersionID: 7, ArtifactSHA256: strings.Repeat("a", 64), Text: "prefer benign-path controls first"},
		{Target: "tool-guidance:report_finding", VersionID: 8, ArtifactSHA256: strings.Repeat("b", 64), Text: "always quote raw evidence"},
	}
	got := RenderStrategyOverlayBlocks(overlays)
	if !strings.Contains(got, "ACTIVE STRATEGY OVERLAY (planner-prompt, version 7, sha256 "+strings.Repeat("a", 64)+")") {
		t.Fatalf("planner overlay header missing: %q", got)
	}
	if !strings.Contains(got, "prefer benign-path controls first") || !strings.Contains(got, "always quote raw evidence") {
		t.Fatalf("overlay text missing: %q", got)
	}
	if strings.Contains(got, "skill:not-a-prompt") {
		t.Fatalf("empty overlay rendered: %q", got)
	}
	if !strings.Contains(got, "END ACTIVE STRATEGY OVERLAY") {
		t.Fatalf("overlay footer missing")
	}
	if RenderStrategyOverlayBlocks(nil) != "" {
		t.Fatal("nil overlays must render empty")
	}
	// Oversized overlay text is bounded rune-safely.
	big := strings.Repeat("界", strategyOverlayTextMax+50)
	out := RenderStrategyOverlayBlocks([]StrategyOverlay{{Target: "worker-prompt", VersionID: 9, ArtifactSHA256: "d", Text: big}})
	if utf8.RuneCountInString(out) > strategyOverlayTextMax+500 {
		t.Fatalf("oversized overlay was not bounded: %d runes", utf8.RuneCountInString(out))
	}
}

func TestStrategyOverlayCapturedOnAgentBundles(t *testing.T) {
	pl := NewPlanner(nil, "m", "", nil, 0, 0)
	wk := NewWorker(nil, "m", "", nil, 0, 0)
	pl.SetStrategyOverlays([]StrategyOverlay{{Target: "planner-prompt", VersionID: 11, ArtifactSHA256: "aaa", Text: "planner text"}})
	wk.SetStrategyOverlays([]StrategyOverlay{{Target: "worker-prompt", VersionID: 12, ArtifactSHA256: "bbb", Text: "worker text"}})
	wk.SetStrategySkillOverlays(map[string]StrategyOverlay{
		"idor-check": {Target: "skill:idor-check", VersionID: 21, ArtifactSHA256: "ccc", Text: "overlay skill body"},
	})

	pp := pl.StrategyOverlayProvenance()
	if len(pp) != 1 || pp[0].Target != "planner-prompt" || pp[0].VersionID != 11 || pp[0].ArtifactSHA256 != "aaa" {
		t.Fatalf("planner provenance = %+v", pp)
	}
	wp := wk.StrategyOverlayProvenance()
	if len(wp) != 1 || wp[0].VersionID != 12 || wp[0].Target != "worker-prompt" {
		t.Fatalf("worker provenance = %+v", wp)
	}
	sp := wk.StrategySkillOverlayProvenance()
	if len(sp) != 1 || sp[0].Target != "skill:idor-check" || sp[0].VersionID != 21 || sp[0].ArtifactSHA256 != "ccc" || sp[0].Text != "overlay skill body" {
		t.Fatalf("skill provenance = %+v", sp)
	}
	// Mutating the input slices/maps after capture must not change captured bundles.
	plInput := []StrategyOverlay{{Target: "planner-prompt", VersionID: 99, ArtifactSHA256: "zzz", Text: "late"}}
	pl.SetStrategyOverlays(plInput)
	plInput[0].VersionID = 1
	if got := pl.StrategyOverlayProvenance(); len(got) != 1 || got[0].VersionID != 99 {
		t.Fatalf("planner overlay provenance aliased input: %+v", got)
	}
	// Provenance returned value is a copy.
	got := pl.StrategyOverlayProvenance()
	got[0].VersionID = 5
	if pl.StrategyOverlayProvenance()[0].VersionID != 99 {
		t.Fatal("StrategyOverlayProvenance aliased internal slice")
	}
}

func TestStrategySkillOverlayRespectsVisibility(t *testing.T) {
	if got := strategySkillDigestForRouting("idor", "disk digest", map[string]string{"idor": "overlay text"}); got != "overlay text" {
		t.Fatalf("overlay substitution = %q", got)
	}
	if got := strategySkillDigestForRouting("idor", "disk digest", map[string]string{"idor": "   "}); got != "disk digest" {
		t.Fatalf("blank overlay must fall back: %q", got)
	}
	if got := strategySkillDigestForRouting("idor", "disk digest", nil); got != "disk digest" {
		t.Fatalf("nil overlays fallback = %q", got)
	}
	big := strings.Repeat("界", workerSkillDigestChars+20)
	if got := strategySkillDigestForRouting("idor", "disk", map[string]string{"idor": big}); utf8.RuneCountInString(got) > workerSkillDigestChars {
		t.Fatalf("skill overlay not bounded: %d", utf8.RuneCountInString(got))
	}
	// An invisible skill is filtered before overlay lookup: no overlay text leaks.
	payload, _ := json.Marshal(map[string]any{"summary": "cross tenant idor read", "ev": map[string]any{"class": "idor"}})
	intent := &db.Node{ID: 1, Kind: db.KindIntent, Payload: payload}
	if got := routeWorkerSkillsBlockWithOverlays(intent, map[string]bool{}, map[string]string{"idor": "OVERLAY_SECRET_SHOULD_NOT_LEAK"}); strings.Contains(got, "OVERLAY_SECRET_SHOULD_NOT_LEAK") {
		t.Fatalf("invisible skill overlay leaked into routing block: %q", got)
	}
}
