package server

import "log"

// reconcileInventoryBindings repairs built-in tool bindings that drifted because
// SeedTool is first-insert-only. It is a one-shot migration: missing default
// bindings are added, known stale default bindings are removed, and the dead
// attack_chain_guide row is deleted. Operator changes made after this run are
// preserved by the settings flag.
func (s *Server) reconcileInventoryBindings() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "inventory_binding_reconcile_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	add := map[string][]string{
		"goals":     {"add_task_scope"},
		"mainagent": {"record_fact", "obsidra_test_account", "analyze_image"},
		"worker":    {"bind_finding_traffic", "record_artifact_receipt"},
		"pentest":   {"traffic_search", "traffic_get"},
		"planner": {
			jsPipelineToolName, jsInventoryToolName, jsReadToolName,
			jsSearchToolName, jsDeepAnalyzeToolName, jsDepConfCheckToolName,
		},
	}
	for agentKey, keys := range add {
		if err := pg.AddAgentToToolBinding(agentKey, keys); err != nil {
			log.Printf("[tools] reconcile binding add %s failed: %v", agentKey, err)
			return
		}
	}
	remove := map[string][]string{
		"planner": {"add_hint", "record_fact", "set_constraints", "goal_met"},
	}
	for agentKey, keys := range remove {
		for _, key := range keys {
			if err := pg.RemoveAgentFromTool(agentKey, key); err != nil {
				log.Printf("[tools] reconcile binding remove %s/%s failed: %v", agentKey, key, err)
				return
			}
		}
	}
	// The guide tool was removed from code; older DBs can still carry its row
	// even after the earlier prompt migration flag was spent.
	if _, err := pg.Exec(`DELETE FROM tools WHERE key='attack_chain_guide' AND system=true`); err != nil {
		log.Printf("[tools] removing stale attack_chain_guide row failed: %v", err)
		return
	}
	if err := pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[tools] recording binding reconcile flag failed: %v", err)
	}
}
