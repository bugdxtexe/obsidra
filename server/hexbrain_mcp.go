package server

import (
	"encoding/json"
	"log"
	"os"
	"strings"

	"obsidra/db"
)

const (
	hexBrainMCPName   = "hexbrain"
	hexBrainSkillName = "hexbrain"
	// hexBrainMCPDefaultURL is the internal service address used when HexBrain is
	// self-hosted beside Obsidra on the compose network. It is a preset, disabled
	// until the operator confirms the service is running.
	hexBrainMCPDefaultURL       = "http://hexbrain:3000/api/mcp"
	envHexBrainMCPURL           = "OBSIDRA_HEXBRAIN_MCP_URL"
	mcpHexBrainSeedFlag         = "mcp_hexbrain_seed_v1"
	skillHexBrainVisibilityFlag = "skill_hexbrain_visibility_v1"
)

func hexBrainMCPURL() string {
	if raw := strings.TrimSpace(os.Getenv(envHexBrainMCPURL)); raw != "" {
		return raw
	}
	return hexBrainMCPDefaultURL
}

// seedHexBrainMCP registers a disabled internal HexBrain MCP preset once per
// deployment. The operator enables it in System → MCP after the self-hosted
// HexBrain service is reachable. An existing server with this name is never
// overwritten, so operator URL/header edits survive upgrades.
func (s *Server) seedHexBrainMCP() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	if v, _, _ := pg.GetSetting(mcpHexBrainSeedFlag); v == "true" {
		return
	}
	servers, err := pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] hexbrain: reading configured servers: %v", err)
		return
	}
	for _, srv := range servers {
		if srv != nil && srv.Name == hexBrainMCPName {
			_ = pg.SetSetting(mcpHexBrainSeedFlag, "true")
			return
		}
	}
	id, err := pg.SaveMCP(&db.MCPServer{
		Name:      hexBrainMCPName,
		Transport: "http",
		URL:       hexBrainMCPURL(),
		Args:      json.RawMessage(`[]`),
		Env:       json.RawMessage(`{}`),
		Enabled:   false,
	})
	if err != nil {
		log.Printf("[mcp] hexbrain: seeding the internal MCP preset: %v", err)
		return
	}
	if err := pg.SetSetting(mcpHexBrainSeedFlag, "true"); err != nil {
		log.Printf("[mcp] hexbrain: recording the seed: %v", err)
		return
	}
	log.Printf("[mcp] seeded %q internal MCP preset (id=%d, %s, disabled until enabled)", hexBrainMCPName, id, hexBrainMCPURL())
}

// seedHexBrainSkillVisibility makes the bundled HexBrain skill invocable by the
// hunting agents once. A one-shot flag preserves an operator's later removal.
func (s *Server) seedHexBrainSkillVisibility() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	if v, _, _ := pg.GetSetting(skillHexBrainVisibilityFlag); v == "true" {
		return
	}
	enabled := 0
	for _, key := range defaultSkillAgents {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		if err := pg.ToggleSkillVisibility(a.ID, hexBrainSkillName, true); err != nil {
			log.Printf("[skills] enabling %s for %s: %v", hexBrainSkillName, key, err)
			return
		}
		enabled++
	}
	if enabled == 0 {
		log.Printf("[skills] hexbrain: no default hunting agent found; visibility seed deferred")
		return
	}
	if err := pg.SetSetting(skillHexBrainVisibilityFlag, "true"); err != nil {
		log.Printf("[skills] recording the HexBrain visibility seed: %v", err)
		return
	}
	log.Printf("[skills] enabled the HexBrain skill for %v", defaultSkillAgents)
}

// hexBrainMCPVisible reports whether the HexBrain MCP server is enabled and
// directly bound to agentKey. This gates the code-owned prompt guidance so a
// disabled or unbound server is never advertised to an agent.
func hexBrainMCPVisible(pg *db.DB, agentKey string) bool {
	if pg == nil || strings.TrimSpace(agentKey) == "" {
		return false
	}
	servers, err := pg.ListMCP()
	if err != nil {
		return false
	}
	var serverID int64
	for _, srv := range servers {
		if srv != nil && srv.Name == hexBrainMCPName && srv.Enabled {
			serverID = srv.ID
			break
		}
	}
	if serverID == 0 {
		return false
	}
	agent, err := pg.GetAgentByKey(agentKey)
	if err != nil || agent == nil {
		return false
	}
	ids, err := pg.AgentVisible(agent.ID, "mcp")
	if err != nil {
		return false
	}
	for _, id := range ids {
		if id == serverID {
			return true
		}
	}
	return false
}

// hexBrainSkillVisible reports whether agentKey may invoke the bundled
// hexbrain skill. Worker MCP tools are skill-gated, so the prompt must name the
// Skill call when this is true; planner/mainagent have direct MCP visibility
// and use SearchExtraTools instead.
func hexBrainSkillVisible(pg *db.DB, agentKey string) bool {
	if pg == nil || strings.TrimSpace(agentKey) == "" {
		return false
	}
	agent, err := pg.GetAgentByKey(agentKey)
	if err != nil || agent == nil {
		return false
	}
	names, err := pg.AgentSkillNames(agent.ID)
	if err != nil {
		return false
	}
	for _, name := range names {
		if name == hexBrainSkillName {
			return true
		}
	}
	return false
}

// hexBrainAvailability resolves whether HexBrain is enabled and exposed to an
// agent either through a direct MCP binding or its visible skill. The two
// visibility modes need different prompt guidance: direct MCP tools are
// deferred-but-unlocked, while skill-gated tools stay locked until Skill loads.
func hexBrainAvailability(pg *db.DB, agentKey string) (mcpVisible, skillVisible bool) {
	if pg == nil {
		return false, false
	}
	servers, err := pg.ListMCP()
	if err != nil {
		return false, false
	}
	enabled := false
	for _, srv := range servers {
		if srv != nil && srv.Name == hexBrainMCPName && srv.Enabled {
			enabled = true
			break
		}
	}
	if !enabled {
		return false, false
	}
	return hexBrainMCPVisible(pg, agentKey), hexBrainSkillVisible(pg, agentKey)
}
