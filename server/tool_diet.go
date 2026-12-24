package server

// Per-role context diet. These tools stay bound and callable (their schemas
// are withheld from the prompt and they are listed in the deferred-tools block;
// SearchExtraTools promotes them on demand). Keeping rare/platform/retest
// tools out of the always-loaded schema cuts the planner/worker prompt while
// preserving capability.
var plannerDeferredToolKeys = []string{
	"android_stealth_browse",
	"bind_finding_traffic", "bind_reviewer_evidence",
	"confirm_finding_escalation", "dismiss_escalation_candidate", "reopen_escalation_candidate",
	"get_finding_retest_context", "record_finding_retest_result", "find_finding_candidates",
	"get_finding_traffic", "record_artifact_receipt", "update_finding_escalation",
	"http_request", "http_session", "mobile_ensure_device", "mobile_shutdown_device",
	"request_mobile_pentest", "obsidra_mail", "obsidra_test_account",
	"request_deep_recon", "hidden_gem_recon", "recon_run", "wide_scope_triage",
	"program_intel", "service_intel", "honeypot_check",
	"add_hint", "add_task_hint", "declare_dependency_scope", "delete_assets_by_host",
	"diff_responses", "set_constraints", "set_goals",
	"get_task_graph", "get_task_node_detail", "get_task_worker_trace",
}

var workerDeferredToolKeys = []string{
	"analyze_image", "render_evidence_screenshot", "attack_chain_guide",
	"android_stealth_browse", "mobile_deeplink_probe", "mobile_doctor",
	"mobile_ensure_device", "mobile_pipeline", "mobile_reverse", "mobile_shutdown_device",
	"mobile_sms_read", "mobile_ui_action", "mobile_ui_observe", "mobile_vpn",
	"request_mobile_pentest", "obsidra_mail",
	"ghidra_status", "ghidra_analyze", "ghidra_job", "ghidra_functions",
	"ghidra_decompile", "ghidra_strings", "ghidra_attack_surface",
	"ingest_nmap_xml", "ingest_nuclei_jsonl", "ingest_sarif", "ingest_lockfiles",
	"ingest_ffuf_json", "ingest_subfinder_text", "ingest_bbot",
	"bind_finding_traffic", "bind_reviewer_evidence", "confirm_finding_escalation",
	"dismiss_escalation_candidate", "reopen_escalation_candidate",
	"get_finding_retest_context", "record_finding_retest_result",
	"update_finding_escalation", "find_finding_candidates",
	"request_deep_recon", "hidden_gem_recon", "wide_scope_triage", "honeypot_check",
	"add_company_scope", "add_task_scope", "add_task_hint", "set_constraints",
	"set_goals", "delete_assets_by_host", "declare_dependency_scope", "diff_responses",
	"knowledge_lookup", "threat_model", "assumption_ledger",
	"get_task_graph", "get_task_node_detail", "get_task_worker_trace",
}

// deferredToolsForAgent returns the rare tool keys whose schemas should be
// withheld for the given role. Only tools actually enabled and bound to the
// agent are advertised by the augment hook.
func deferredToolsForAgent(agentKey string) []string {
	switch agentKey {
	case "planner":
		return plannerDeferredToolKeys
	case "worker":
		return workerDeferredToolKeys
	default:
		return nil
	}
}
