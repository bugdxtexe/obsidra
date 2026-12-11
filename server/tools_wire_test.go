package server

import (
	"context"
	"encoding/json"
	"testing"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
)

func names(tools []actool.CoreTool) map[string]actool.CoreTool {
	m := map[string]actool.CoreTool{}
	for _, t := range tools {
		m[t.Name()] = t
	}
	return m
}

// TestWireTools verifies end-to-end against the live dev PG: wireTools seeds the
// catalog, ToolResolve keeps record_fact for worker but drops it for planner (not
// bound), and an edited description + injected default flow through.
func TestWireTools(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	wireTools(pg, nil) // nil domainReg: test only covers filter/decoration, not injection
	t.Cleanup(func() { agent.SetToolResolve(nil) })
	// Prevent interactive-shell Bash decoration: if the worker agent has
	// interactive_shell=true in the DB, ToolResolve would append a note to
	// Bash's description. Disable that for this test so the undecorated
	// pass-through assertion holds regardless of DB state.
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")

	// Seeding populated the catalog.
	rf, err := pg.GetTool("record_fact")
	if err != nil || rf == nil {
		t.Fatalf("record_fact not seeded: %v", err)
	}

	// Build a base as the worker does: its domain tools + defaults, resolved for
	// "worker" then for "planner".
	ts := agent.NewToolSet(nil, "")
	base := append(ts.WorkerTools(), actool.DefaultTools()...)
	ctx := context.Background()

	worker := names(agent.ToolResolve(ctx, "worker", base))
	if _, ok := worker["record_fact"]; !ok {
		t.Error("worker lost record_fact")
	}
	// SDK generic tools aren't seeded → ToolResolve passes them through unchanged
	// (same object, original description — not decorated). No startup prune touches
	// non-catalog rows, so future user-defined custom tools survive too.
	if bash, ok := worker["Bash"]; !ok {
		t.Error("worker lost Bash (should pass through)")
	} else if bash.Description() != actool.NewBash().Description() {
		t.Error("Bash should pass through undecorated, but description changed")
	}
	// planner is not bound to record_fact → resolving a base that contains it drops it.
	planner := names(agent.ToolResolve(ctx, "planner", base))
	if _, ok := planner["record_fact"]; ok {
		t.Error("planner should not get record_fact (not bound)")
	}

	// Edit description + add a default to a scalar param, then confirm the resolved
	// worker tool reflects both. Restore from code default on cleanup.
	t.Cleanup(func() { _ = pg.UpsertToolForce(rf.Key, rf.Description, rf.Schema, mustJSON(rf.Agents)) })
	var schema map[string]any
	_ = json.Unmarshal(rf.Schema, &schema)
	if props, ok := schema["properties"].(map[string]any); ok {
		if conf, ok := props["confidence"].(map[string]any); ok {
			conf["default"] = "inferred"
		}
	}
	edited := mustJSON(schema)
	if err := pg.UpdateTool(rf.Key, "EDITED DESC", edited, mustJSON([]string{"worker"}), true); err != nil {
		t.Fatal(err)
	}

	worker2 := names(agent.ToolResolve(ctx, "worker", base))
	got := worker2["record_fact"]
	if got == nil {
		t.Fatal("record_fact missing after edit")
	}
	if got.Description() != "EDITED DESC" {
		t.Errorf("description = %q, want EDITED DESC", got.Description())
	}
	// Default injection: omit confidence → handler input should carry the default.
	// We can't run the real handler (nil store), but InputSchema must show the default.
	sc := got.InputSchema()
	props := sc["properties"].(map[string]any)
	conf := props["confidence"].(map[string]any)
	if conf["default"] != "inferred" {
		t.Errorf("confidence.default = %v, want inferred", conf["default"])
	}
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// TestBoundAccountToolInjectedForWorker: the tools table binding must inject an
// unbound-by-default domain tool into that agent's resolved set (and only there).
func TestBoundAccountToolInjectedForWorker(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer pg.Close()
	wireTools(pg, buildDomainReg(pg.Assets(), nil))
	t.Cleanup(func() { agent.SetToolResolve(nil) })
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")

	row, err := pg.GetTool("obsidra_test_account")
	if err != nil || row == nil {
		t.Fatalf("obsidra_test_account not seeded: %v", err)
	}
	t.Cleanup(func() { _ = pg.UpsertToolForce(row.Key, row.Description, row.Schema, mustJSON(row.Agents)) })
	if err := pg.UpdateTool(row.Key, row.Description, row.Schema, mustJSON([]string{"worker"}), true); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	worker := names(agent.ToolResolve(ctx, "worker", nil))
	if worker["obsidra_test_account"] == nil {
		t.Fatal("bound obsidra_test_account was not injected for worker")
	}
	planner := names(agent.ToolResolve(ctx, "planner", nil))
	if planner["obsidra_test_account"] != nil {
		t.Fatal("obsidra_test_account leaked to an unbound agent")
	}
}

// TestBuildDomainRegExcludesTasklessExplorationOnlyTools verifies that the
// server-level fallback registry (which carries a nil ExplorationStore and
// taskID=0) never exposes exploration-only tools like add_hint that would fail
// 100% of the time when injected into a session without a task ToolSet.
func TestBuildDomainRegExcludesTasklessExplorationOnlyTools(t *testing.T) {
	reg := buildDomainReg(&db.AssetStore{}, nil)
	if reg == nil {
		t.Fatal("buildDomainReg returned nil for non-nil AssetStore")
	}
	if _, bad := reg["add_hint"]; bad {
		t.Fatal("buildDomainReg exposed taskless add_hint handler with nil ExplorationStore")
	}
	if _, ok := reg["obsidra_test_account"]; !ok {
		t.Fatal("buildDomainReg dropped non-exploration tool obsidra_test_account")
	}
	if _, ok := reg["list_assets"]; !ok {
		t.Fatal("buildDomainReg dropped asset tool list_assets")
	}
}
