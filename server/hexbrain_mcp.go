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
