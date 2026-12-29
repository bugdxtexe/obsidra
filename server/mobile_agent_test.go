package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func cleanupMobileAgent(t *testing.T, pg *db.DB) {
	t.Helper()
	for _, key := range []string{
		"mobile_pentest_agent_seed_v1", "mcp_mobile_seed_v1",
		"mcp_mobile_env_legacy_v1", "skill_android_pentesting_visibility_v1",
		"mobile_pentest_hint_semantics_v1", "mobile_pentest_api_v1",
		"mobile_pentest_handoff_v2", "mobile_pentest_biaz_p1_v1",
		"mobile_pentest_reverse_ui_v1", "mobile_pentest_vpn_v1",
		"mobile_pentest_vpn_caveats_v1", "mobile_pentest_sms_inbox_v1",
	} {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
	}
	_ = pg.DeleteTriggersForAgent(mobilePentestAgentKey)
	_ = pg.DeleteAgent(mobilePentestAgentKey) // custom only; builtins reject nothing here because DeleteAgent guards builtin=false
	_ = pg.RemoveAgentFromToolBindings(mobilePentestAgentKey)
	_, _ = pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, mobileMCPName)
}

// TestSeedMobilePentestAgent: the agent is created once with its prompt, trigger, skill lane
// and MCP visibility; re-seeding must not duplicate the handoff trigger.
func TestSeedMobilePentestAgent(t *testing.T) {
	f := newAPIFixture(t)
	cleanupMobileAgent(t, f.pg)
	t.Cleanup(func() { cleanupMobileAgent(t, f.pg) })

	// A mobile MCP row must exist for visibility to resolve (normally seeded by seedMobileMCP).
	env := `{"MOBILEMCP_LEGACY_ROBOT":"1"}`
	if _, err := f.pg.Exec(`INSERT INTO mcp_servers(name,transport,command,args,env,enabled) VALUES ($1,'stdio','mcp-server-mobile','[]',$2,true)`, mobileMCPName, env); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: f.pg}}
	s.seedMobilePentestAgent()
	s.seedMobilePentestAgent() // idempotent

	a, err := f.pg.GetAgentByKey(mobilePentestAgentKey)
	if err != nil || a == nil {
		t.Fatalf("mobile-pentest agent missing: %v", err)
	}
	if a.Builtin || !a.Enabled {
		t.Fatalf("agent flags = builtin:%v enabled:%v", a.Builtin, a.Enabled)
	}
	prompt, err := f.pg.CurrentPrompt(a.ID)
	if err != nil || !strings.Contains(prompt, "mobile application pentester") {
		t.Fatalf("prompt not seeded/current: %v %q", err, prompt[:min(len(prompt), 80)])
	}
	triggers, err := f.pg.ListTriggersFor(mobilePentestAgentKey)
	if err != nil {
		t.Fatal(err)
	}
	handoff := 0
	for _, tr := range triggers {
		if !tr.OnToolCall || !tr.Enabled {
			continue
		}
		for _, name := range tr.ToolNames {
			if name == "request_mobile_pentest" {
				handoff++
			}
		}
	}
	if handoff != 1 {
		t.Fatalf("expected exactly 1 enabled handoff trigger, got %d (all=%+v)", handoff, triggers)
	}
	names, err := f.pg.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	hasSkill := func(want string) bool {
		for _, n := range names {
			if n == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"android-pentesting", "mobile-runtime-instrumentation", "mobile-app-reversing"} {
		if !hasSkill(want) {
			t.Fatalf("skill %s not enabled for the mobile-pentest agent: %v", want, names)
		}
	}
	var mcpID int64
	servers, err := f.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, srv := range servers {
		if srv.Name == mobileMCPName {
			mcpID = srv.ID
		}
	}
	if mcpID == 0 {
		t.Fatalf("mobile MCP row missing")
	}
	visible, err := f.pg.AgentVisible(a.ID, "mcp")
	if err != nil {
		t.Fatal(err)
	}
	if len(visible) != 1 || visible[0] != mcpID {
		t.Fatalf("agent cannot see the mobile MCP: %v (want %d)", visible, mcpID)
	}
}

// TestRequestMobilePentestTool: valid handoffs produce a brief the scheduler appends to the
// agent's wake-up; invalid input and a missing agent fail clearly instead of silently no-oping.
func TestRequestMobilePentestTool(t *testing.T) {
	f := newAPIFixture(t)
	cleanupMobileAgent(t, f.pg)
	t.Cleanup(func() { cleanupMobileAgent(t, f.pg) })
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedMobilePentestAgent()

	tool := s.toolRequestMobilePentest()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"app":"com.example.app","objective":"exported components and deep links","notes":"test account: user_a"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("valid handoff failed: err=%v result=%+v", err, res)
	}
	text := res.Content[0].Text
	for _, want := range []string{"handed off", "com.example.app", "exported components", "user_a"} {
		if !strings.Contains(text, want) {
			t.Fatalf("handoff result missing %q: %s", want, text)
		}
	}

	bad, err := tool.Call(context.Background(), json.RawMessage(`{"app":"com.example.app"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bad.IsError {
		t.Fatal("missing objective was accepted")
	}

	cleanupMobileAgent(t, f.pg)
	missing, err := tool.Call(context.Background(), json.RawMessage(`{"app":"com.example.app","objective":"x"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !missing.IsError {
		t.Fatal("handoff succeeded with no mobile-pentest agent")
	}
}

// The wake-up handoff must not tell the mobile agent that a hint is triaged
// automatically: a hint is a brief, not a finding, and the task's planner/agent
// has to register it via report_finding before the triager sees it.
func TestMobilePentestHandoffMessageStatesHintIsNotAFinding(t *testing.T) {
	msg := strings.Join(strings.Fields(mobilePentestHandoffMessage), " ")
	for _, want := range []string{
		"A hint is a brief, not a finding",
		"does not trigger triage by itself",
		"must register it via report_finding",
		"only then does the triager review it",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("mobilePentestHandoffMessage missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"the task agent registers it and the triager reviews it",
		"the triager reviews it automatically",
	} {
		if strings.Contains(msg, forbidden) {
			t.Errorf("mobilePentestHandoffMessage still contains stale wording %q", forbidden)
		}
	}
}

// TestMobilePentestHandoffUpgradeOnSeededDatabase: the first live run showed the agent
// cannot report_finding from a platform conversation; the fix (bind add_task_hint + prompt
// wording) must reach databases where the one-shot seed flag is already true. This is the
// regression for the ordering bug: the upgrade has to run BEFORE the seed early-return.
func TestMobilePentestHandoffUpgradeOnSeededDatabase(t *testing.T) {
	f := newAPIFixture(t)
	cleanupMobileAgent(t, f.pg)
	t.Cleanup(func() { cleanupMobileAgent(t, f.pg) })
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedMobilePentestAgent() // v2 install: creates the agent and sets all flags

	a, err := f.pg.GetAgentByKey(mobilePentestAgentKey)
	if err != nil || a == nil {
		t.Fatalf("mobile-pentest agent missing: %v", err)
	}
	// Simulate a v1 database: old prompt, add_task_hint bound only to auto, no v2 marker.
	if err := f.pg.SeedTool("add_task_hint", "Inject strategic hints into the given task.", json.RawMessage(`{}`), json.RawMessage(`["auto"]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`UPDATE tools SET agents='["auto"]' WHERE key='add_task_hint'`); err != nil {
		t.Fatal(err)
	}
	oldPrompt := "You are the **mobile application pentester** of an authorized penetration testing system.\n\n5. Report: call **report_finding** for every confirmed issue (vulnclass, severity, summary, evidence)."
	if _, err := f.pg.SavePrompt(a.ID, oldPrompt, "v1", "system"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='mobile_pentest_handoff_v2'`); err != nil {
		t.Fatal(err)
	}

	// A restart: mobile_pentest_agent_seed_v1 is still true, so only the upgrade can fix it.
	s.seedMobilePentestAgent()

	tool, err := f.pg.GetTool("add_task_hint")
	if err != nil || tool == nil {
		t.Fatalf("add_task_hint row missing: %v", err)
	}
	bound := false
	for _, key := range tool.Agents {
		if key == mobilePentestAgentKey {
			bound = true
		}
	}
	if !bound {
		t.Fatalf("add_task_hint not bound to the mobile-pentest agent after the upgrade: %v", tool.Agents)
	}
	prompt, err := f.pg.CurrentPrompt(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(prompt, "add_task_hint") || !strings.Contains(prompt, "report_finding refuses here") {
		t.Fatalf("prompt was not upgraded for platform-conversation handoff: %q", prompt[:min(len(prompt), 120)])
	}
}

// TestMobilePentestAPIUpgradeOnSeededDatabase: an already-seeded mobile agent must gain the
// API-behind-the-app phase plus the test-account tool (two-account authz proof) without
// requiring the seed flag to be reset. Runs before the seed early-return, like the v2 fix.
func TestMobilePentestAPIUpgradeOnSeededDatabase(t *testing.T) {
	f := newAPIFixture(t)
	cleanupMobileAgent(t, f.pg)
	t.Cleanup(func() {
		cleanupMobileAgent(t, f.pg)
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key='mobile_pentest_api_v1'`)
	})
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedMobilePentestAgent()

	a, err := f.pg.GetAgentByKey(mobilePentestAgentKey)
	if err != nil || a == nil {
		t.Fatalf("mobile-pentest agent missing: %v", err)
	}
	// Simulate a v2 database: pre-API prompt, account tool bound only to worker/triager.
	if err := f.pg.SeedTool("obsidra_test_account", "Manage protected test accounts.", json.RawMessage(`{}`), json.RawMessage(`["worker","triager"]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`UPDATE tools SET agents='["worker","triager"]' WHERE key='obsidra_test_account'`); err != nil {
		t.Fatal(err)
	}
	oldPrompt := "You are the **mobile application pentester** of an authorized penetration testing system.\n\n6. Report: this agent runs in a **platform conversation**. File every confirmed issue with **add_task_hint** instead."
	if _, err := f.pg.SavePrompt(a.ID, oldPrompt, "v2", "system"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='mobile_pentest_api_v1'`); err != nil {
		t.Fatal(err)
	}

	s.seedMobilePentestAgent()

	tool, err := f.pg.GetTool("obsidra_test_account")
	if err != nil || tool == nil {
		t.Fatalf("obsidra_test_account row missing: %v", err)
	}
	bound := false
	for _, key := range tool.Agents {
		if key == mobilePentestAgentKey {
			bound = true
		}
	}
	if !bound {
		t.Fatalf("obsidra_test_account not bound to the mobile agent after upgrade: %v", tool.Agents)
	}
	prompt, err := f.pg.CurrentPrompt(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(prompt, "API behind the app") || !strings.Contains(prompt, "10.0.2.2:8788") {
		t.Fatalf("prompt missing the API-behind-the-app phase: %q", prompt[:min(len(prompt), 160)])
	}
}

// TestMobilePentestHintBriefUpgradeOnSeededDatabase: the earlier mobile prompt told the
// agent to bind captured exchanges before a finding existed and said the task's agent's hint
// was reviewed by the triager automatically. A hint is a brief, not a finding; the corrected
// prompt must reach already-seeded databases where the API phase is already present.
func TestMobilePentestHintBriefUpgradeOnSeededDatabase(t *testing.T) {
	f := newAPIFixture(t)
	cleanupMobileAgent(t, f.pg)
	t.Cleanup(func() {
		cleanupMobileAgent(t, f.pg)
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key='mobile_pentest_hint_semantics_v1'`)
	})
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedMobilePentestAgent()

	a, err := f.pg.GetAgentByKey(mobilePentestAgentKey)
	if err != nil || a == nil {
		t.Fatalf("mobile-pentest agent missing: %v", err)
	}
	// Simulate a v3 database: prompt has the API phase but still the old hint/bind wording.
	oldPrompt := "You are the **mobile application pentester**. API behind the app: 10.0.2.2:8788.\n" +
		"   - Bind the captured exchanges to confirmed findings (bind_finding_traffic) and note the exact request/response in the brief.\n" +
		"The task's own agent registers it (the triager reviews it automatically)."
	if _, err := f.pg.SavePrompt(a.ID, oldPrompt, "v3", "system"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='mobile_pentest_hint_semantics_v1'`); err != nil {
		t.Fatal(err)
	}

	s.seedMobilePentestAgent()

	prompt, err := f.pg.CurrentPrompt(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"A hint is a brief, not a finding", "does not trigger triage by itself", "must register the issue via report_finding"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("prompt missing corrected hint/registration wording %q", want)
		}
	}
	for _, forbidden := range []string{"Bind the captured exchanges to confirmed findings", "the triager reviews it automatically"} {
		if strings.Contains(prompt, forbidden) {
			t.Fatalf("prompt still contains stale hint/triage wording %q", forbidden)
		}
	}
}
