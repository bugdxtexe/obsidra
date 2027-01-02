package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
)

// findTool returns the named CoreTool from an augmented tool set.
func findTool(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, tl := range tools {
		if tl.Name() == name {
			return tl
		}
	}
	return nil
}

func skillToolText(res actool.Result) string {
	var b strings.Builder
	for _, m := range res.Extra {
		for _, c := range m.Content {
			b.WriteString(c.Text)
		}
	}
	return b.String()
}

// TestWorkerSkillDeliveryEndToEnd proves the delivery chain against a real database:
// the worker's tool set is built from the seeded visibility, loading a hunt-pack
// class returns its instructions, the load is recorded in skill_usage, and a skill
// the operator switched off is neither delivered nor loadable.
func TestWorkerSkillDeliveryEndToEnd(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("OBSIDRA_PG_DSN"))
	if dsn == "" {
		t.Skip("no database configured (OBSIDRA_PG_DSN)")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("database not reachable: %v", err)
	}
	// t.Cleanup runs in LIFO order: the visibility restore below is registered
	// after this close, so it runs while the pool is still open. A defer here
	// would close the DB first and silently leave browser-session disabled.
	t.Cleanup(func() { d.Close() })
	skillDir, err := filepath.Abs(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatal(err)
	}
	wireAgentAugment(d, skillDir, nil, nil)
	build := func() []actool.CoreTool {
		tools, _, cleanup := agent.AugmentTools(context.Background(), "worker", nil)
		defer cleanup()
		return tools
	}
	tools := build()
	st := findTool(tools, "Skill")
	if st == nil {
		t.Fatal("worker has no Skill tool: the hunt-pack visibility was not delivered")
	}
	if !strings.Contains(st.Prompt(), "Categories") {
		t.Fatalf("Skill prompt has no category index: %q", st.Prompt()[:120])
	}

	// Load a retained built-in skill: body delivered and ledgered.
	res, err := st.Call(context.Background(), json.RawMessage(`{"name":"api-recon"}`), nil)
	if err != nil {
		t.Fatalf("Skill call: %v", err)
	}
	if res.IsError {
		t.Fatalf("api-recon is not loadable even though it is default-visible: %s", skillToolText(res))
	}
	body := skillToolText(res)
	if !strings.Contains(body, "API Recon") {
		t.Errorf("loaded skill body is missing its platform path: %d chars", len(body))
	}
	var loads int
	if err := d.QueryRow(`SELECT COUNT(*) FROM skill_usage WHERE skill='api-recon' AND agent_key='worker' AND found`).Scan(&loads); err != nil {
		t.Fatal(err)
	}
	if loads == 0 {
		t.Error("skill_usage recorded no successful load for the worker")
	}

	// The operator switches browser-session off: it must leave the delivered set and be logged as
	// a miss when the model still asks for it.
	a, err := d.GetAgentByKey("worker")
	if err != nil || a == nil {
		t.Fatalf("worker agent: %v", err)
	}
	var priorBrowserEnabled bool
	priorBrowserRow := false
	if err := d.QueryRow(`SELECT enabled FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name='browser-session'`, a.ID).Scan(&priorBrowserEnabled); err == nil {
		priorBrowserRow = true
	} else if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("read prior browser-session visibility: %v", err)
	}
	if err := d.ToggleSkillVisibility(a.ID, "browser-session", false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if priorBrowserRow {
			_ = d.ToggleSkillVisibility(a.ID, "browser-session", priorBrowserEnabled)
			return
		}
		_, _ = d.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name='browser-session'`, a.ID)
	})
	tools = build()
	st = findTool(tools, "Skill")
	if st == nil {
		t.Fatal("worker lost the Skill tool after one skill was disabled")
	}
	res, err = st.Call(context.Background(), json.RawMessage(`{"name":"browser-session"}`), nil)
	if err != nil {
		t.Fatalf("Skill call for disabled skill returned transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("disabled skill browser-session is still loadable: %s", skillToolText(res))
	}
	var misses int
	if err := d.QueryRow(`SELECT COUNT(*) FROM skill_usage WHERE skill='browser-session' AND agent_key='worker' AND NOT found`).Scan(&misses); err != nil {
		t.Fatal(err)
	}
	if misses == 0 {
		t.Error("a call for a disabled skill was not recorded as a ledger miss")
	}
}
