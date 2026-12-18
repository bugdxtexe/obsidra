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

// EVAL-07: a resolved skill:<name> overlay must carry its immutable provenance
// (target, version id, artifact SHA-256, text) into the worker bundle, not just
// the skill name. Raw prompt-style overlays already carry this metadata; skill
// overlays used to drop it entirely.
func TestEvalR12SkillOverlayBundleProvenanceFields(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("evalskill%d", time.Now().UnixNano())
	skillName := "ovl-" + prefix
	target := "skill:" + skillName
	cleanup := func() {
		_, _ = pg.Exec(`DELETE FROM rsi_strategy_targets WHERE target=$1`, target)
		_, _ = pg.Exec(`DELETE FROM rsi_strategy_activations WHERE target=$1`, target)
		_, _ = pg.Exec(`DELETE FROM rsi_strategy_rollbacks WHERE target=$1`, target)
		_, _ = pg.Exec(`DELETE FROM rsi_strategy_versions WHERE target=$1`, target)
	}
	t.Cleanup(cleanup)
	cleanup()

	v, err := pg.CreateStrategyVersion(ctx, db.StrategyVersionInput{
		Target: target, VersionLabel: prefix + "-skill",
		Artifact:  jsonRaw(`{"kind":"skill","name":"` + skillName + `","files":[{"path":"SKILL.md","content":"EVAL07_SKILL_OVERLAY_TEXT"}]}`),
		CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("create skill version: %v", err)
	}
	if _, err := pg.Exec(`INSERT INTO rsi_strategy_targets(target, active_version_id, updated_by, updated_at)
VALUES($1,$2,'operator',now())
ON CONFLICT (target) DO UPDATE SET active_version_id=EXCLUDED.active_version_id, updated_by='operator', updated_at=now()`, target, v.ID); err != nil {
		t.Fatalf("activate skill overlay: %v", err)
	}

	wk := agent.NewWorker(nil, "m", "", nil, 0, 0)
	pl := agent.NewPlanner(nil, "m", "", nil, 0, 0)
	s.wireTaskStrategyOverlays(nil, wk, pl)
	sp := wk.StrategySkillOverlayProvenance()
	if len(sp) != 1 {
		t.Fatalf("skill overlay provenance = %+v, want 1 overlay", sp)
	}
	if sp[0].Target != target || sp[0].VersionID != v.ID || sp[0].ArtifactSHA256 != v.ArtifactSHA256 {
		t.Fatalf("skill overlay provenance lost version/sha: %+v, want target=%q version=%d sha=%s", sp[0], target, v.ID, v.ArtifactSHA256)
	}
	if !strings.Contains(sp[0].Text, "EVAL07_SKILL_OVERLAY_TEXT") {
		t.Fatalf("skill overlay provenance lost overlay text: %+v", sp[0])
	}
}
