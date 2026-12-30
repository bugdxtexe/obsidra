package server

import (
	"encoding/json"
	"log"

	"obsidra/db"
)

// mobileMCPName is the MCP server the Android/mobile skill unlocks on demand.
const mobileMCPName = "mobile"

// mobileMCPAgents are the hunting agents that may drive a device. The planner only
// decides directions; the triager already has the browser session tool, so the device
// automation goes to the agents that execute intents.
var mobileMCPAgents = []string{"worker", "auto", "pentest", mobilePentestAgentKey}

// seedMobileMCP registers mobile-next/mobile-mcp as a stdio MCP server once and grants
// the hunting agents visibility. Device automation is the capability the Android
// pentesting skill names in its `mcps:` frontmatter: loading the skill unlocks the
// mobile_* tools for that run.
//
// adb inside the container talks to the host's adb server through ADB_SERVER_SOCKET
// (docker-compose sets the same value container-wide), which is how an emulator or a
// USB-attached device on the host becomes reachable from a task. IO: the seed only
// writes the DB row; discovery happens asynchronously at startup.
func (s *Server) seedMobileMCP() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	servers, err := pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] mobile: reading configured servers: %v", err)
		return
	}
	var id int64
	var existing *db.MCPServer
	for _, srv := range servers {
		if srv.Name == mobileMCPName {
			id = srv.ID
			existing = srv
			break
		}
	}
	// The env upgrade must run even when the seed flag is already set: the first seed
	// predates the legacy-robot setting and an existing database would otherwise keep a
	// server whose device actions fail forever.
	if existing != nil {
		s.upgradeMobileMCPEnv(existing)
	}
	// Phone-verification rung 1 (grizzly-sms) and CAPTCHA solving (2captcha) are MCP
	// servers the workers can see but the mobile lane could not: the prompt told it to
	// load grizzly via SearchExtraTools, which only searches the run's visible/deferred
	// set, so the mobile lane's first OTP path was unreachable. Grant both once;
	// insert-if-absent preserves operator toggles.
	const mcpMobilePentestFlag = "mcp_mobile_pentest_grizzly_v1"
	if v, _, _ := pg.GetSetting(mcpMobilePentestFlag); v != "true" {
		if a, aerr := pg.GetAgentByKey(mobilePentestAgentKey); aerr == nil && a != nil {
			for _, srv := range servers {
				if srv == nil || (srv.Name != "grizzly-sms" && srv.Name != "2captcha") {
					continue
				}
				if err := pg.ToggleVisibility(a.ID, "mcp", srv.ID, true); err != nil {
					log.Printf("[mcp] %s visibility for %s: %v", srv.Name, mobilePentestAgentKey, err)
				}
			}
		}
		_ = pg.SetSetting(mcpMobilePentestFlag, "true")
	}
	const flag = "mcp_mobile_seed_v1"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		return
	}
	if id == 0 {
		env := mobileMCPEnv()
		args := json.RawMessage(`[]`)
		id, err = pg.SaveMCP(&db.MCPServer{
			Name:      mobileMCPName,
			Transport: "stdio",
			Command:   "mcp-server-mobile",
			Args:      args,
			Env:       env,
			Enabled:   true,
		})
		if err != nil {
			log.Printf("[mcp] mobile: seeding the device-automation server: %v", err)
			return
		}
		log.Printf("[mcp] seeded %q device-automation server (mobile-next/mobile-mcp)", mobileMCPName)
	}
	for _, key := range mobileMCPAgents {
		a, aerr := pg.GetAgentByKey(key)
		if aerr != nil || a == nil {
			continue
		}
		if err := pg.ToggleVisibility(a.ID, "mcp", id, true); err != nil {
			log.Printf("[mcp] mobile: granting visibility to %s: %v", key, err)
		}
	}
	if err := pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[mcp] mobile: recording the seed: %v", err)
	}
}

// mobileMCPEnv is the environment the mobile-mcp server spawns with. The container
// reaches devices through the HOST's adb server (ADB_SERVER_SOCKET), which means
// mobilecli's per-device server -- it starts a device server behind a local adb forward --
// cannot work: the forward binds on the host while mobilecli dials 127.0.0.1 inside the
// container. The legacy adb robot issues plain `adb -s <serial> ...` commands over the
// same server, so every Android tool works; iOS continues to use mobilecli.
func mobileMCPEnv() json.RawMessage {
	adbSocket := effectiveADBServerSocket()
	if adbSocket == "" {
		adbSocket = defaultADBServerSocket
	}
	env, _ := json.Marshal(map[string]string{
		"MOBILEMCP_DISABLE_TELEMETRY": "1",
		"MOBILEMCP_LEGACY_ROBOT":      "1",
		"MOBILEMCP_ALLOW_UNSAFE_URLS": "1",
		"ADB_SERVER_SOCKET":           adbSocket,
	})
	return env
}

// upgradeMobileMCPEnv applies mobileMCPEnv to a server row seeded by an earlier version,
// once, preserving any extra variables the operator added. v2 also enables
// MOBILEMCP_ALLOW_UNSAFE_URLS=1 so mobile_open_url can test custom deep links.
func (s *Server) upgradeMobileMCPEnv(existing *db.MCPServer) {
	const flag = "mcp_mobile_env_legacy_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if existing != nil {
		env := map[string]string{}
		if len(existing.Env) > 0 {
			_ = json.Unmarshal(existing.Env, &env)
		}
		changed := false
		want := map[string]string{}
		_ = json.Unmarshal(mobileMCPEnv(), &want)
		for k, v := range want {
			if env[k] != v {
				env[k] = v
				changed = true
			}
		}
		if changed {
			updated, _ := json.Marshal(env)
			existing.Env = updated
			if _, err := s.m.pg.SaveMCP(existing); err != nil {
				log.Printf("[mcp] mobile: upgrading the device-automation env: %v", err)
				return
			}
			log.Printf("[mcp] mobile: enabled the legacy adb robot for the container -> host adb topology")
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedMobileSkillVisibility makes the Android pentesting skill reachable for the hunting
// agents. Skill visibility is opt-in per agent, so a skill added to the image after the
// library-wide default seed (one-shot) would otherwise stay invisible forever.
func (s *Server) seedMobileSkillVisibility() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "skill_android_pentesting_visibility_v1"
	const skillName = "android-pentesting"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, key := range mobileMCPAgents {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		if err := s.m.pg.ToggleSkillVisibility(a.ID, skillName, true); err != nil {
			log.Printf("[skills] enabling %s for %s: %v", skillName, key, err)
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[skills] enabled the Android pentesting skill for %v", mobileMCPAgents)
}
