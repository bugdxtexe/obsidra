package agent

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"obsidra-sdk/llm"
)

const (
	// plannerReadBudgetDefault caps read-only planner tool calls per Plan
	// round. A planner that needs more than this should act on what it has
	// (dispatch, prove, record) before reading further; the next round gets a
	// fresh budget.
	plannerReadBudgetDefault = 20
	// plannerSameReadLimit blocks repeatedly fetching the exact same raw read
	// in one round (e.g. node_detail(id=42) four times).
	plannerSameReadLimit = 3
)

// plannerReadToolNames are raw-state/evidence reads that count against the
// planner's per-round read budget. Action tools and neutral tools (Bash,
// Skill, SearchExtraTools, ...) do not count.
var plannerReadToolNames = map[string]bool{
	"graph_overview": true, "list_findings": true, "list_facts": true,
	"list_assets": true, "list_companies": true, "list_goals": true,
	"list_untested_assets": true, "node_detail": true, "expand_digest": true,
	"get_worker_output": true, "get_worker_trace": true, "search_all_worker_traces": true,
	"get_task_graph": true, "get_task_node_detail": true, "get_task_worker_trace": true,
	"canonical_surface_matrix": true, "coverage_worklist": true, "authz_sweep_plan": true,
	"coverage_matrix": true, "coverage_audit": true, "threat_model": true,
	"assumption_ledger": true, "hunt_memory": true, "kb_search": true, "kb_show": true,
	"list_surface": true, "get_surface_entry": true, "list_threats": true,
	"reviewer_feedback": true,
	"app_memory":        true,
	"knowledge_lookup":  true, "get_finding_traffic": true, "get_finding_retest_context": true,
	"Read": true, "LS": true, "Grep": true, "Glob": true,
}

// plannerActionToolNames reset the read streak: the planner acted on state.
var plannerActionToolNames = map[string]bool{
	"add_intent": true, "prove_goal": true, "goal_met": true,
	"report_finding": true, "record_fact": true, "record_coverage": true,
	"mark_classes_inapplicable": true, "upsert_hypothesis": true, "propose_hypothesis": true,
	"record_threat_model": true, "record_assumption": true, "record_capability": true,
	"upsert_surface_entry": true, "set_coverage": true, "link_surface_entry": true,
	"upsert_threat": true, "set_threat_status": true,
	"record_chain_checkpoint": true, "set_surface_verdict": true,
	"kill_work": true, "steer_work": true, "dismiss_triage_feedback": true,
	"add_hint": true, "add_task_hint": true, "set_goals": true, "set_constraints": true,
	"add_task_scope": true, "add_company_scope": true, "insert_assets": true,
	"bind_finding_traffic": true, "bind_reviewer_evidence": true,
	"record_finding_retest_result": true, "record_artifact_receipt": true,
	"record_second_account_replay": true, "update_finding_escalation": true,
	"confirm_finding_escalation": true, "dismiss_escalation_candidate": true,
	"reopen_escalation_candidate": true, "declare_dependency_scope": true,
	"delete_assets_by_host": true,
}

type plannerReadBudgetHooks struct {
	mu       sync.Mutex
	reads    int
	perInput map[string]int
}

func newPlannerReadBudgetHooks() *plannerReadBudgetHooks {
	return &plannerReadBudgetHooks{perInput: map[string]int{}}
}

func (h *plannerReadBudgetHooks) resetLocked() {
	h.reads = 0
	h.perInput = map[string]int{}
}

// PreToolUse enforces two deterministic limits: the per-round read-only budget
// and a repeated-identical-read cap. Both block with an actionable message
// instead of silently letting the planner burn its context on retrieval.
func (h *plannerReadBudgetHooks) PreToolUse(_ context.Context, name string, input []byte) (bool, string, []byte) {
	if h == nil {
		return false, "", nil
	}
	if !plannerReadToolNames[name] {
		if plannerActionToolNames[name] {
			h.mu.Lock()
			h.resetLocked()
			h.mu.Unlock()
		}
		return false, "", nil
	}
	key := name + "\x00" + strings.Join(strings.Fields(string(input)), " ")
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.perInput == nil {
		h.perInput = map[string]int{}
	}
	if h.perInput[key] >= plannerSameReadLimit {
		return true, fmt.Sprintf("[planner read budget] repeated identical read %s (%d/%d): use the result already in context, change the query, or act on the state (add_intent / prove_goal / record_*).", name, h.perInput[key], plannerSameReadLimit), nil
	}
	if h.reads >= plannerReadBudgetDefault {
		return true, fmt.Sprintf("[planner read budget] read-only tool budget exhausted (%d calls this round): stop reading raw state and make a decision — dispatch one bounded intent (add_intent), prove/close a goal (prove_goal / goal_met), or record a finding/fact/coverage verdict. One targeted read after that action is allowed.", plannerReadBudgetDefault), nil
	}
	h.reads++
	h.perInput[key]++
	return false, "", nil
}

func (h *plannerReadBudgetHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}

func (h *plannerReadBudgetHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}
