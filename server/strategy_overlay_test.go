package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/agent"
	"obsidra/db"
)

func TestStrategyOverlayResolutionAndBundleCapture(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("rsiovl%d", time.Now().UnixNano())
	skillName := "ovl-" + prefix
	toolName := "ovl-" + prefix
	targets := []string{"planner-prompt", "worker-prompt", "skill:" + skillName, "tool-guidance:" + toolName}
	cleanup := func() {
		_, _ = pg.Exec(`DELETE FROM rsi_strategy_targets WHERE target = ANY($1)`, targets)
		_, _ = pg.Exec(`DELETE FROM rsi_strategy_activations WHERE target = ANY($1)`, targets)
		_, _ = pg.Exec(`DELETE FROM rsi_strategy_rollbacks WHERE target = ANY($1)`, targets)
		_, _ = pg.Exec(`DELETE FROM rsi_strategy_versions WHERE version_label LIKE $1`, prefix+"%")
	}
	t.Cleanup(cleanup)
	cleanup()

	createVer := func(target, label, artifact string) db.StrategyVersion {
		v, err := pg.CreateStrategyVersion(ctx, db.StrategyVersionInput{
			Target: target, VersionLabel: prefix + "-" + label, Artifact: jsonRaw(artifact), CreatedBy: "operator",
		})
		if err != nil {
			t.Fatalf("create version %s: %v", target, err)
		}
		return v
	}
	vPlanner := createVer("planner-prompt", "planner", `{"kind":"prompt","text":"PLANNER OVERLAY TEXT"}`)
	vWorker := createVer("worker-prompt", "worker", `{"kind":"prompt","text":"WORKER OVERLAY TEXT"}`)
	vSkill := createVer("skill:"+skillName, "skill", `{"kind":"skill","name":"`+skillName+`","files":[{"path":"SKILL.md","content":"SKILL OVERLAY TEXT"}]}`)
	vTool := createVer("tool-guidance:"+toolName, "tool", `{"kind":"tool-guidance","text":"TOOL GUIDANCE TEXT"}`)

	setActive := func(target string, versionID int64) {
		if _, err := pg.Exec(`INSERT INTO rsi_strategy_targets(target, active_version_id, updated_by, updated_at)
VALUES($1,$2,'operator',now())
ON CONFLICT (target) DO UPDATE SET active_version_id=EXCLUDED.active_version_id, updated_by='operator', updated_at=now()`, target, versionID); err != nil {
			t.Fatalf("set active %s: %v", target, err)
		}
	}
	setActive("planner-prompt", vPlanner.ID)
	setActive("worker-prompt", vWorker.ID)
	setActive("skill:"+skillName, vSkill.ID)
	setActive("tool-guidance:"+toolName, vTool.ID)

	// Resolution maps targets to planner/worker/skill overlays deterministically.
	resolved, err := s.resolveStrategyOverlays(ctx)
	if err != nil {
		t.Fatalf("resolve overlays: %v", err)
	}
	if len(resolved.Planner) != 2 || len(resolved.Worker) != 2 {
		t.Fatalf("resolved planner=%d worker=%d, want 2/2", len(resolved.Planner), len(resolved.Worker))
	}
	if !overlayText(resolved.Planner, "planner-prompt", "PLANNER OVERLAY TEXT") || !overlayText(resolved.Planner, "tool-guidance:"+toolName, "TOOL GUIDANCE TEXT") {
		t.Fatalf("planner overlays = %+v", resolved.Planner)
	}
	if !overlayText(resolved.Worker, "worker-prompt", "WORKER OVERLAY TEXT") || !overlayText(resolved.Worker, "tool-guidance:"+toolName, "TOOL GUIDANCE TEXT") {
		t.Fatalf("worker overlays = %+v", resolved.Worker)
	}
	if !strings.Contains(resolved.SkillOverlays[skillName].Text, "SKILL OVERLAY TEXT") {
		t.Fatalf("skill overlays = %+v", resolved.SkillOverlays)
	}

	// Wiring captures provenance on the bundle (planner/worker/skill).
	wk := agent.NewWorker(nil, "m", "", nil, 0, 0)
	pl := agent.NewPlanner(nil, "m", "", nil, 0, 0)
	s.wireTaskStrategyOverlays(nil, wk, pl)
	pp := pl.StrategyOverlayProvenance()
	if len(pp) != 2 || pp[0].VersionID == 0 || pp[0].ArtifactSHA256 == "" || pp[1].VersionID == 0 {
		t.Fatalf("planner provenance = %+v", pp)
	}
	wp := wk.StrategyOverlayProvenance()
	if len(wp) != 2 {
		t.Fatalf("worker provenance = %+v", wp)
	}
	sp := wk.StrategySkillOverlayProvenance()
	if len(sp) != 1 || sp[0].Target != "skill:"+skillName || sp[0].VersionID != vSkill.ID || sp[0].ArtifactSHA256 != vSkill.ArtifactSHA256 || sp[0].Text == "" {
		t.Fatalf("skill provenance = %+v", sp)
	}
	foundPlanner := false
	for _, ov := range pp {
		if ov.Target == "planner-prompt" && ov.VersionID == vPlanner.ID && ov.ArtifactSHA256 == vPlanner.ArtifactSHA256 {
			foundPlanner = true
		}
	}
	if !foundPlanner {
		t.Fatalf("planner overlay not captured: %+v", pp)
	}

	// Roll back planner target to builtin: subsequent bundles get no planner
	// overlay, while the previously captured bundle keeps its in-flight overlay.
	if _, err := pg.Exec(`UPDATE rsi_strategy_targets SET active_version_id=NULL WHERE target='planner-prompt'`); err != nil {
		t.Fatal(err)
	}
	wk2 := agent.NewWorker(nil, "m", "", nil, 0, 0)
	pl2 := agent.NewPlanner(nil, "m", "", nil, 0, 0)
	s.wireTaskStrategyOverlays(nil, wk2, pl2)
	for _, ov := range pl2.StrategyOverlayProvenance() {
		if ov.Target == "planner-prompt" {
			t.Fatalf("rolled-back planner overlay still resolved: %+v", ov)
		}
	}
	if len(pl.StrategyOverlayProvenance()) != 2 {
		t.Fatalf("in-flight planner bundle lost captured overlay: %+v", pl.StrategyOverlayProvenance())
	}
}

func overlayText(list []agent.StrategyOverlay, target, want string) bool {
	for _, ov := range list {
		if ov.Target == target && strings.Contains(ov.Text, want) {
			return true
		}
	}
	return false
}
