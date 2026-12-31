package server

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/db"
)

func cleanHexBrainSeedState(t *testing.T, f *apiFixture) {
	t.Helper()
	if _, err := f.pg.Exec(`DELETE FROM agent_skill_visibility WHERE skill_name=$1`, hexBrainSkillName); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, hexBrainMCPName); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, mcpHexBrainSeedFlag, skillHexBrainVisibilityFlag); err != nil {
		t.Fatal(err)
	}
}

func cleanupHexBrainSeedState(t *testing.T, f *apiFixture) {
	t.Helper()
	t.Cleanup(func() { cleanHexBrainSeedState(t, f) })
}

func TestSeedHexBrainMCPRegistersDisabledInternalPresetOnce(t *testing.T) {
	f := newAPIFixture(t)
	cleanHexBrainSeedState(t, f)
	cleanupHexBrainSeedState(t, f)
	t.Setenv(envHexBrainMCPURL, "")

	s := &Server{m: &Manager{pg: f.pg}}
	s.seedHexBrainMCP()
	s.seedHexBrainMCP()

	servers, err := f.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	var got *db.MCPServer
	count := 0
	for _, srv := range servers {
		if srv.Name == hexBrainMCPName {
			got = srv
			count++
		}
	}
	if got == nil || count != 1 {
		t.Fatalf("hexbrain MCP preset rows=%d server=%+v, want exactly one", count, got)
	}
	if got.Transport != "http" || got.URL != hexBrainMCPDefaultURL || got.Enabled {
		t.Fatalf("hexbrain preset = transport=%q url=%q enabled=%v, want disabled http %s",
			got.Transport, got.URL, got.Enabled, hexBrainMCPDefaultURL)
	}
	var env map[string]string
	if err := json.Unmarshal(got.Env, &env); err != nil || len(env) != 0 {
		t.Fatalf("hexbrain preset env = %s, want empty object", got.Env)
	}
	if v, _, _ := f.pg.GetSetting(mcpHexBrainSeedFlag); v != "true" {
		t.Fatalf("hexbrain seed flag = %q, want true", v)
	}
}

func TestSeedHexBrainMCPPreservesExistingServer(t *testing.T) {
	f := newAPIFixture(t)
	cleanHexBrainSeedState(t, f)
	cleanupHexBrainSeedState(t, f)
	if _, err := f.pg.Exec(
		`INSERT INTO mcp_servers(name,transport,command,args,env,url,enabled) VALUES ($1,'http','','[]',$2,$3,true)`,
		hexBrainMCPName, `{"Authorization":"Bearer canary-not-real"}`, "https://example.test/mcp",
	); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedHexBrainMCP()

	servers, err := f.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	var got *db.MCPServer
	count := 0
	for _, srv := range servers {
		if srv.Name == hexBrainMCPName {
			got = srv
			count++
		}
	}
	if got == nil || count != 1 {
		t.Fatalf("existing hexbrain rows=%d server=%+v, want one preserved", count, got)
	}
	if !got.Enabled || got.URL != "https://example.test/mcp" || !strings.Contains(string(got.Env), "Bearer canary-not-real") {
		t.Fatalf("seed overwrote existing hexbrain server: %+v env=%s", got, got.Env)
	}
	if v, _, _ := f.pg.GetSetting(mcpHexBrainSeedFlag); v != "true" {
		t.Fatalf("hexbrain seed flag = %q, want true", v)
	}
}

func TestSeedHexBrainMCPURLOverride(t *testing.T) {
	f := newAPIFixture(t)
	cleanHexBrainSeedState(t, f)
	cleanupHexBrainSeedState(t, f)
	t.Setenv(envHexBrainMCPURL, "http://hexbrain-alt:3100/api/mcp")

	s := &Server{m: &Manager{pg: f.pg}}
	s.seedHexBrainMCP()
	servers, err := f.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, srv := range servers {
		if srv.Name != hexBrainMCPName {
			continue
		}
		if srv.URL != "http://hexbrain-alt:3100/api/mcp" || srv.Enabled {
			t.Fatalf("override hexbrain preset = url=%q enabled=%v", srv.URL, srv.Enabled)
		}
		return
	}
	t.Fatal("hexbrain MCP preset not seeded")
}

func TestSeedHexBrainSkillVisibilityGrantsDefaultAgentsOnce(t *testing.T) {
	f := newAPIFixture(t)
	cleanHexBrainSeedState(t, f)
	cleanupHexBrainSeedState(t, f)

	s := &Server{m: &Manager{pg: f.pg}}
	s.seedHexBrainSkillVisibility()
	s.seedHexBrainSkillVisibility()
	for _, key := range defaultSkillAgents {
		a, err := f.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		names, err := f.pg.AgentSkillNames(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, name := range names {
			if name == hexBrainSkillName {
				found = true
			}
		}
		if !found {
			t.Fatalf("agent %s cannot invoke the HexBrain skill", key)
		}
	}
	if v, _, _ := f.pg.GetSetting(skillHexBrainVisibilityFlag); v != "true" {
		t.Fatalf("hexbrain skill visibility flag = %q, want true", v)
	}

	// A one-shot seed must not resurrect an operator's later removal.
	var agentID int64
	if err := f.pg.QueryRow(`SELECT id FROM agents WHERE key='worker'`).Scan(&agentID); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.ToggleSkillVisibility(agentID, hexBrainSkillName, false); err != nil {
		t.Fatal(err)
	}
	s.seedHexBrainSkillVisibility()
	names, err := f.pg.AgentSkillNames(agentID)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name == hexBrainSkillName {
			t.Fatalf("hexbrain skill was resurrected for worker after operator removal")
		}
	}
}

func TestHexBrainAvailabilityGuidesOnlyExposedAgents(t *testing.T) {
	f := newAPIFixture(t)
	cleanHexBrainSeedState(t, f)
	cleanupHexBrainSeedState(t, f)

	id, err := f.pg.SaveMCP(&db.MCPServer{
		Name:      hexBrainMCPName,
		Transport: "http",
		URL:       hexBrainMCPDefaultURL,
		Args:      json.RawMessage(`[]`),
		Env:       json.RawMessage(`{}`),
		Enabled:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1`, id)
	})

	planner, err := f.pg.GetAgentByKey("planner")
	if err != nil || planner == nil {
		t.Fatalf("planner agent: %v", err)
	}
	worker, err := f.pg.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("worker agent: %v", err)
	}
	if _, err := f.pg.Exec(
		`INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,'mcp',$2,true) ON CONFLICT DO NOTHING`,
		planner.ID, id,
	); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.ToggleSkillVisibility(worker.ID, hexBrainSkillName, true); err != nil {
		t.Fatal(err)
	}

	if mcp, skill := hexBrainAvailability(f.pg, "planner"); !mcp || skill {
		t.Fatalf("planner availability = mcp:%v skill:%v, want direct MCP only", mcp, skill)
	}
	if mcp, skill := hexBrainAvailability(f.pg, "worker"); mcp || !skill {
		t.Fatalf("worker availability = mcp:%v skill:%v, want skill-gated only", mcp, skill)
	}
	if mcp, skill := hexBrainAvailability(f.pg, "goals"); mcp || skill {
		t.Fatalf("unbound goals agent availability = mcp:%v skill:%v, want none", mcp, skill)
	}

	if _, err := f.pg.Exec(`UPDATE mcp_servers SET enabled=false WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if mcp, skill := hexBrainAvailability(f.pg, "planner"); mcp || skill {
		t.Fatalf("disabled HexBrain availability = mcp:%v skill:%v, want none", mcp, skill)
	}
}

func TestBundledHexBrainSkillDeclaresMCP(t *testing.T) {
	reg, err := loadSkillsConfined(filepath.Join("..", "skills"))
	if err != nil || reg == nil {
		t.Fatalf("load bundled skills: %v", err)
	}
	foundSkill := false
	for _, sk := range reg.List() {
		if sk.Name != hexBrainSkillName {
			continue
		}
		foundSkill = true
		if sk.Description == "" {
			t.Fatal("bundled hexbrain skill is missing its description")
		}
		found := false
		for _, srv := range sk.MCPs {
			if srv == hexBrainMCPName {
				found = true
			}
		}
		if !found {
			t.Fatalf("hexbrain skill mcps=%v, want %q", sk.MCPs, hexBrainMCPName)
		}
	}
	if !foundSkill {
		t.Fatal("bundled hexbrain skill not found")
	}
}
