package server

import (
	"encoding/json"

	actool "obsidra-sdk/tool"

	"obsidra/agent"
	"obsidra/traffic"
)

// toolResetDef is one code-defined system tool: its current description and
// input schema. Bindings come from toolResetAgents (the centralized default
// registry) so resetting a tool restores the same defaults startup seeding
// establishes, regardless of which family seeded it.
type toolResetDef struct {
	Key    string
	Desc   string
	Schema map[string]any
}

// allSystemToolDefinitions collects every system tool definition that can
// appear in the tools table. It spans every seeding family — built-in agent
// sets, orchestration/platform, traffic host tools, recon, JS, HTTP workbench,
// mobile, browser, retest and evidence tools — so reset works for the whole
// catalog rather than only the three families pgResetTool historically knew.
func (s *Server) allSystemToolDefinitions() map[string]toolResetDef {
	out := map[string]toolResetDef{}
	add := func(key, desc string, schema map[string]any) {
		if key == "" {
			return
		}
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		out[key] = toolResetDef{Key: key, Desc: desc, Schema: schema}
	}
	for _, sd := range agent.BuiltinToolSeeds() {
		add(sd.Key, sd.Desc, sd.Schema)
	}
	addTool := func(t actool.CoreTool) {
		if t == nil {
			return
		}
		add(t.Name(), t.Description(), t.InputSchema())
	}
	for _, t := range traffic.SeedToolMetas() {
		addTool(t)
	}
	for _, family := range [][]actool.CoreTool{
		s.orchestrationTools(),
		s.platformTools(),
		s.findingRetestTools(),
		s.reconTools(),
		s.wideScopeTools(),
		s.jsTools(),
		s.serviceIntelTools(),
		s.programIntelTools(),
		s.browserTools(),
	} {
		for _, t := range family {
			addTool(t)
		}
	}
	for _, t := range []actool.CoreTool{
		s.toolMobileEnsureDevice(),
		s.toolMobileShutdownDevice(),
		s.toolMobilePipeline(),
		s.toolMobileDoctor(),
		s.toolRequestOperatorOTP(),
		s.toolMobileSMSRead(),
		s.toolMobileDeeplinkProbe(),
		s.toolMobileReverse(),
		s.ToolMobileUIObserve(),
		s.ToolMobileUIAction(),
		s.toolMobileScreenWalk(),
		s.toolMobileVPN(),
		s.toolAndroidStealthBrowse(),
		s.toolObsidraMail(),
		s.toolHiddenGemRecon(),
		s.toolRequestDeepRecon(),
		s.toolDeclareDependencyScope(),
		s.toolSMSInbox(),
	} {
		addTool(t)
	}
	return out
}

// marshalToolResetSchema renders the schema JSON stored on reset.
func marshalToolResetSchema(def toolResetDef) json.RawMessage {
	raw, err := json.Marshal(def.Schema)
	if err != nil || len(raw) == 0 {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return raw
}
