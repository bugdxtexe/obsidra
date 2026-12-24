package agent

import (
	"context"
	"fmt"
	"time"
)

// requestRateData is a deterministic ledger-vs-target activity metric. It is a
// tool-call proxy (the capture store holds the exact HTTP count), but it is
// available in every task and exposes when the agent is reading its own notes
// more than probing the target.
func (t *ToolSet) requestRateData() map[string]any {
	if t == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return nil
	}
	rows, err := t.ts.DB().QueryContext(context.Background(), `
SELECT tool, count(*), min(created_at), max(created_at)
FROM activity
WHERE exploration_id=$1 AND kind='tool_use' AND COALESCE(tool,'') <> ''
GROUP BY tool`, t.ts.ID())
	if err != nil {
		return nil
	}
	defer rows.Close()
	targetTools := map[string]bool{
		"Bash": true, "http_request": true, "http_session": true, "WebFetch": true,
		"browser_session": true, "map_surface": true, "js_pipeline": true,
		"js_deep_analyze": true, "probe_gateway": true,
	}
	ledgerReadTools := map[string]bool{
		"traffic_search": true, "traffic_get": true, "node_detail": true, "list_facts": true,
		"search_all_worker_traces": true, "get_worker_trace": true, "get_worker_output": true,
		"coverage_matrix": true, "coverage_worklist": true, "coverage_audit": true,
		"thread_index": true, "thread_detail": true, "list_findings": true, "list_assets": true,
		"list_goals": true, "canonical_surface_matrix": true, "authz_sweep_plan": true,
		"hunt_memory": true, "app_memory": true, "list_untested_assets": true,
	}
	ledgerWriteTools := map[string]bool{
		"record_fact": true, "record_coverage": true, "record_threat_model": true,
		"record_assumption": true, "record_capability": true, "record_chain_checkpoint": true,
	}
	total, target, ledgerReads, ledgerWrites := 0, 0, 0, 0
	var first, last time.Time
	for rows.Next() {
		var tool string
		var n int
		var mn, mx time.Time
		if err := rows.Scan(&tool, &n, &mn, &mx); err != nil {
			continue
		}
		total += n
		if targetTools[tool] {
			target += n
		}
		if ledgerReadTools[tool] {
			ledgerReads += n
		}
		if ledgerWriteTools[tool] {
			ledgerWrites += n
		}
		if first.IsZero() || mn.Before(first) {
			first = mn
		}
		if mx.After(last) {
			last = mx
		}
	}
	if err := rows.Err(); err != nil {
		return nil
	}
	hours := 0.0
	if !first.IsZero() && !last.IsZero() && last.After(first) {
		hours = last.Sub(first).Hours()
	}
	if hours < 1.0/60.0 {
		hours = 1.0 / 60.0
	}
	targetPerHour := float64(target) / hours
	ledgerTotal := ledgerReads + ledgerWrites
	ledgerRatio := 0.0
	if total > 0 {
		ledgerRatio = float64(ledgerTotal) / float64(total)
	}
	out := map[string]any{
		"active_hours":                  hours,
		"total_tool_calls":              total,
		"target_tool_calls":             target,
		"ledger_read_calls":             ledgerReads,
		"ledger_write_calls":            ledgerWrites,
		"ledger_ratio":                  ledgerRatio,
		"target_tool_calls_per_hour":    targetPerHour,
		"planner_read_budget_per_round": plannerReadBudgetDefault,
		"note":                          "Tool-call proxy for target experiments vs ledger I/O (exact HTTP request count lives in the capture store). If ledger_ratio is high or target_tool_calls_per_hour is low, stop reading notes and run target experiments (IDOR/authz matrices, parameter mutation, state transitions, browser/UI flows).",
	}
	if ledgerTotal > target || ledgerRatio >= 0.5 {
		out["warning"] = fmt.Sprintf("LEDGER DOMINANCE: %d target tool calls vs %d ledger reads/writes (ratio %.0f%%). Dispatch target experiments or browser/JS work instead of more ledger reads.", target, ledgerTotal, ledgerRatio*100)
	}
	return out
}
