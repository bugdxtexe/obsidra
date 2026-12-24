package server

import (
	"context"
	"testing"

	"obsidra/agent"
)

// Context diet: rare planner/worker tools stay bound and callable through
// SearchExtraTools/ExecuteExtraTool, but their schemas are withheld from the
// prompt by deferring them per role.
func TestDeferredToolDietHidesRareRoleTools(t *testing.T) {
	planner := map[string]bool{}
	for _, k := range deferredToolsForAgent("planner") {
		planner[k] = true
	}
	for _, want := range []string{
		"android_stealth_browse", "bind_finding_traffic", "http_request",
		"mobile_ensure_device", "request_deep_recon", "obsidra_mail",
	} {
		if !planner[want] {
			t.Errorf("planner deferred-tool diet is missing %q", want)
		}
	}
	for _, core := range []string{
		"graph_overview", "node_detail", "add_intent", "prove_goal",
		"coverage_worklist", "record_coverage", "coverage_matrix",
	} {
		if planner[core] {
			t.Errorf("planner core tool %q must not be deferred", core)
		}
	}

	worker := map[string]bool{}
	for _, k := range deferredToolsForAgent("worker") {
		worker[k] = true
	}
	for _, want := range []string{
		"bind_finding_traffic", "confirm_finding_escalation",
		"request_deep_recon", "wide_scope_triage", "delete_assets_by_host",
	} {
		if !worker[want] {
			t.Errorf("worker deferred-tool diet is missing %q", want)
		}
	}
	for _, core := range []string{
		"Bash", "report_finding", "record_fact", "traffic_search",
		"obsidra_test_account", "http_request",
	} {
		if worker[core] {
			t.Errorf("worker core tool %q must not be deferred", core)
		}
	}
}

// Exercise the real augment path: the per-role deferred names must reach
// DeferredInfo.Deferred (so the SDK withholds their schemas) while core tools
// stay in the always-loaded tool set.
func TestToolDietAugmentDefersRareRoleTools(t *testing.T) {
	fixture := newReconToolFixture(t)
	wireAgentAugment(fixture.server.m.PG(), t.TempDir(), fixture.server.hostTools, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })
	ctx := context.Background()

	_, plannerDef, plannerCleanup := agent.AugmentTools(ctx, "planner", agent.NewToolSet(nil, "planner").PlannerTools())
	defer plannerCleanup()
	if !containsString(plannerDef.Deferred, "http_request") {
		t.Fatalf("planner DeferredInfo missing http_request: %v", plannerDef.Deferred)
	}
	for _, core := range []string{"graph_overview", "add_intent", "coverage_worklist"} {
		if containsString(plannerDef.Deferred, core) {
			t.Errorf("planner core tool %q was deferred: %v", core, plannerDef.Deferred)
		}
	}

	_, workerDef, workerCleanup := agent.AugmentTools(ctx, "worker", agent.NewToolSet(nil, "worker").WorkerTools())
	defer workerCleanup()
	if !containsString(workerDef.Deferred, "update_finding_escalation") {
		t.Fatalf("worker DeferredInfo missing update_finding_escalation: %v", workerDef.Deferred)
	}
	for _, core := range []string{"Bash", "report_finding", "record_fact", "obsidra_test_account"} {
		if containsString(workerDef.Deferred, core) {
			t.Errorf("worker core tool %q was deferred: %v", core, workerDef.Deferred)
		}
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
