package db

import (
	"testing"
)

// openIntegrationDB opens the configured database or skips. These tests exercise the
// real seed/toggle SQL; they are skipped when no OBSIDRA_PG_DSN is configured.
func openIntegrationDB(t *testing.T) *DB {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil || dsn == "" {
		t.Skip("no database configured (OBSIDRA_PG_DSN)")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("database not reachable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// TestHuntPackMergeAndTombstone: the one-time merge adds the hunt pack to an existing
// install, and a skill the user switched off is not resurrected by a later merge.
func TestHuntPackMergeAndTombstone(t *testing.T) {
	d := openIntegrationDB(t)
	a, err := d.GetAgentByKey("worker")
	if err != nil || a == nil {
		t.Fatalf("worker agent: %v", err)
	}
	// Snapshot the shared DB's hunt-pack visibility and merge flag; this test
	// deliberately simulates legacy state and must restore the operator state.
	type savedVis struct {
		name    string
		enabled bool
	}
	var saved []savedVis
	if rows, qerr := d.Query(`SELECT skill_name, enabled FROM agent_skill_visibility
WHERE agent_id=$1 AND skill_name = ANY($2)`, a.ID, builtinSkillVisibilityHuntPack); qerr == nil {
		for rows.Next() {
			var r savedVis
			if rows.Scan(&r.name, &r.enabled) == nil {
				saved = append(saved, r)
			}
		}
		rows.Close()
	}
	oldFlag, hadFlag, _ := d.GetSetting("builtin_skill_visibility_huntpack_v1")
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name = ANY($2)`, a.ID, builtinSkillVisibilityHuntPack)
		for _, r := range saved {
			_, _ = d.Exec(`INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled) VALUES($1,$2,$3)
ON CONFLICT (agent_id, skill_name) DO UPDATE SET enabled=EXCLUDED.enabled`, a.ID, r.name, r.enabled)
		}
		if hadFlag {
			_ = d.SetSetting("builtin_skill_visibility_huntpack_v1", oldFlag)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, "builtin_skill_visibility_huntpack_v1")
		}
	})
	// Legacy state: the rows do not exist at all (pre-tombstone deletes) and the
	// merge flag is cleared.
	for _, name := range builtinSkillVisibilityHuntPack {
		if _, err := d.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, a.ID, name); err != nil {
			t.Fatalf("clear legacy row %s: %v", name, err)
		}
	}
	_ = d.SetSetting("builtin_skill_visibility_huntpack_v1", "")
	if err := d.seedBuiltinSkillVisibilityHuntPack(); err != nil {
		t.Fatalf("merge seed: %v", err)
	}
	names, err := d.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	enabled := map[string]bool{}
	for _, n := range names {
		enabled[n] = true
	}
	for _, name := range builtinSkillVisibilityHuntPack {
		if !enabled[name] {
			t.Errorf("merge did not enable %q for the worker", name)
		}
	}
	// The user now switches a merged skill off; a later merge must not bring it back.
	if err := d.ToggleSkillVisibility(a.ID, "http-desync-and-cache", false); err != nil {
		t.Fatal(err)
	}
	_ = d.SetSetting("builtin_skill_visibility_huntpack_v1", "")
	if err := d.seedBuiltinSkillVisibilityHuntPack(); err != nil {
		t.Fatalf("second merge seed: %v", err)
	}
	names, err = d.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	back := map[string]bool{}
	for _, n := range names {
		back[n] = true
	}
	if back["http-desync-and-cache"] {
		t.Error("http-desync-and-cache was resurrected by the merge after the user switched it off")
	}
	if !back["ai-saas"] {
		t.Error("ai-saas should still be enabled")
	}
}
