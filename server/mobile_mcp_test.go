package server

import (
	"encoding/json"
	"testing"

	"obsidra/db"
)

// TestSeedMobileMCPRegistersDeviceAutomation: the mobile-mcp server row and the hunting
// agents' visibility are seeded once; a restart must not duplicate the row.
func TestSeedMobileMCPRegistersDeviceAutomation(t *testing.T) {
	f := newAPIFixture(t)
	// Clean the seed state so this test is independent of earlier runs on a shared DB.
	if _, err := f.pg.Exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id IN (SELECT id FROM mcp_servers WHERE name=$1)`, mobileMCPName); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, mobileMCPName); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key IN ('mcp_mobile_seed_v1','skill_android_pentesting_visibility_v1')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id IN (SELECT id FROM mcp_servers WHERE name=$1)`, mobileMCPName)
		_, _ = f.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, mobileMCPName)
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key IN ('mcp_mobile_seed_v1','skill_android_pentesting_visibility_v1')`)
	})

	s := &Server{m: &Manager{pg: f.pg}}
	s.seedMobileMCP()
	s.seedMobileMCP() // idempotent

	servers, err := f.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	var mobile *db.MCPServer
	for _, srv := range servers {
		if srv.Name == mobileMCPName {
			mobile = srv
		}
	}
	if mobile == nil {
		t.Fatal("mobile MCP server not seeded")
	}
	if mobile.Transport != "stdio" || mobile.Command != "mcp-server-mobile" || !mobile.Enabled {
		t.Fatalf("mobile MCP row = %+v", mobile)
	}
	for _, key := range mobileMCPAgents {
		a, err := f.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatalf("agent %s missing: %v", key, err)
		}
		ids, err := f.pg.AgentVisible(a.ID, "mcp")
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, id := range ids {
			if id == mobile.ID {
				found = true
			}
		}
		if !found {
			t.Fatalf("agent %s cannot see the mobile MCP (visible=%v)", key, ids)
		}
	}
}

// TestSeedMobileSkillVisibility: the Android skill becomes invocable by the hunting agents.
func TestSeedMobileSkillVisibility(t *testing.T) {
	f := newAPIFixture(t)
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='skill_android_pentesting_visibility_v1'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM settings WHERE key='skill_android_pentesting_visibility_v1'`) })

	s := &Server{m: &Manager{pg: f.pg}}
	s.seedMobileSkillVisibility()

	for _, key := range mobileMCPAgents {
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
			if name == "android-pentesting" {
				found = true
			}
		}
		if !found {
			t.Fatalf("agent %s cannot invoke the Android pentesting skill", key)
		}
	}
}

// TestMobileMCPEnvUpgrade: a database seeded before the legacy-robot setting existed gets
// the environment upgraded once, without losing an operator-added variable.
func TestMobileMCPEnvUpgrade(t *testing.T) {
	f := newAPIFixture(t)
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key IN ('mcp_mobile_seed_v1','mcp_mobile_env_legacy_v1','mcp_mobile_env_legacy_v2')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id IN (SELECT id FROM mcp_servers WHERE name=$1)`, mobileMCPName); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, mobileMCPName); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id IN (SELECT id FROM mcp_servers WHERE name=$1)`, mobileMCPName)
		_, _ = f.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, mobileMCPName)
		// v2 flag too: seedMobileMCP sets it when upgrading the env, and a leftover
		// value makes the next run on the shared test database see "already upgraded"
		// and skip, failing the legacy-robot assertion.
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key IN ('mcp_mobile_seed_v1','mcp_mobile_env_legacy_v1','mcp_mobile_env_legacy_v2')`)
	})
	// The old seed shape: telemetry + adb socket, no legacy robot, plus a user key.
	oldEnv := `{"MOBILEMCP_DISABLE_TELEMETRY":"1","ADB_SERVER_SOCKET":"tcp:host.docker.internal:5037","EXTRA":"kept"}`
	if _, err := f.pg.Exec(`INSERT INTO mcp_servers(name,transport,command,args,env,enabled) VALUES ($1,'stdio','mcp-server-mobile','[]',$2,true)`, mobileMCPName, oldEnv); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`INSERT INTO settings(key,value) VALUES ('mcp_mobile_seed_v1','true') ON CONFLICT (key) DO UPDATE SET value='true'`); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedMobileMCP()

	servers, err := f.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, srv := range servers {
		if srv.Name != mobileMCPName {
			continue
		}
		var env map[string]string
		if err := json.Unmarshal(srv.Env, &env); err != nil {
			t.Fatal(err)
		}
		if env["MOBILEMCP_LEGACY_ROBOT"] != "1" {
			t.Fatalf("legacy robot missing from upgraded env: %v", env)
		}
		if env["EXTRA"] != "kept" {
			t.Fatalf("operator variable was dropped: %v", env)
		}
		return
	}
	t.Fatal("mobile MCP server missing")
}
