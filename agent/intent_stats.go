package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"obsidra/db"
)

// intentStatRow is one intent's activity-derived effort profile: how many tool
// calls it spent, split into shell probes (Bash, which is where curl/python
// fuzzing lives), workbench HTTP calls, and everything else, plus the errors
// and token usage the activity feed attributes to the intent.
type intentStatRow struct {
	IntentID   int64 `json:"intent_id"`
	ToolCalls  int   `json:"tool_calls"`
	BashCalls  int   `json:"bash_calls"`
	HTTPCalls  int   `json:"http_calls"`
	OtherCalls int   `json:"other_calls"`
	Errors     int   `json:"errors,omitempty"`
	TokensIn   int64 `json:"tokens_in,omitempty"`
	TokensOut  int64 `json:"tokens_out,omitempty"`
}

// summarizeIntentStats turns the per-intent activity aggregates into the
// graph_overview intent_stats block. Pure so the block can be tested without a
// database; the SQL gatherer is intentActivityStats.
func summarizeIntentStats(byTool map[int64]map[string]int, errs map[int64]int, tokIn, tokOut map[int64]int64, limit int) map[string]any {
	rows := make([]intentStatRow, 0, len(byTool))
	for id, tools := range byTool {
		r := intentStatRow{IntentID: id}
		for tool, n := range tools {
			r.ToolCalls += n
			switch tool {
			case "Bash":
				r.BashCalls += n
			case "http_request":
				r.HTTPCalls += n
			default:
				r.OtherCalls += n
			}
		}
		r.Errors = errs[id]
		r.TokensIn = tokIn[id]
		r.TokensOut = tokOut[id]
		if r.ToolCalls > 0 || r.Errors > 0 {
			rows = append(rows, r)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ToolCalls != rows[j].ToolCalls {
			return rows[i].ToolCalls > rows[j].ToolCalls
		}
		return rows[i].IntentID < rows[j].IntentID
	})
	total, bash, http := 0, 0, 0
	heavy := make([]int64, 0, 4)
	for _, r := range rows {
		total += r.ToolCalls
		bash += r.BashCalls
		http += r.HTTPCalls
		if r.ToolCalls >= 80 {
			heavy = append(heavy, r.IntentID)
		}
	}
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	out := map[string]any{
		"per_intent":            rows,
		"intents_with_activity": len(byTool),
		"total_tool_calls":      total,
		"bash_calls":            bash,
		"http_calls":            http,
		"note":                  "Tool calls per intent from the activity feed (Bash = shell probes incl. curl; http_request = workbench calls). Intents at >=80 calls are usually enumeration/matrix sweeps: keep recon/matrix work a small share of the round and prefer depth on a modelled flow. Run-level status counts and state_drift are in http_traffic when the traffic store is wired.",
	}
	if len(heavy) > 0 {
		out["heavy_intents"] = heavy
	}
	return out
}

// intentActivityStats gathers per-intent tool/error/token totals from the
// activity table for this task's exploration. Best-effort: a query error
// returns nil and the block is simply omitted.
func (t *ToolSet) intentActivityStats() map[string]any {
	if t == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return nil
	}
	dbh := t.ts.DB()
	ctx := context.Background()
	expID := t.ts.ID()
	byTool := map[int64]map[string]int{}
	if rows, err := dbh.QueryContext(ctx, `SELECT node_id, tool, count(*) FROM activity WHERE exploration_id=$1 AND kind='tool_use' AND node_id IS NOT NULL AND node_id > 0 GROUP BY 1,2`, expID); err == nil {
		for rows.Next() {
			var id int64
			var tool *string
			var n int
			if rows.Scan(&id, &tool, &n) != nil {
				continue
			}
			name := ""
			if tool != nil {
				name = *tool
			}
			if byTool[id] == nil {
				byTool[id] = map[string]int{}
			}
			byTool[id][name] += n
		}
		rows.Close()
	}
	if len(byTool) == 0 {
		return nil
	}
	errs := map[int64]int{}
	if rows, err := dbh.QueryContext(ctx, `SELECT node_id, count(*) FROM activity WHERE exploration_id=$1 AND kind='tool_result' AND is_error=true AND node_id IS NOT NULL AND node_id > 0 GROUP BY 1`, expID); err == nil {
		for rows.Next() {
			var id int64
			var n int
			if rows.Scan(&id, &n) == nil {
				errs[id] = n
			}
		}
		rows.Close()
	}
	tokIn := map[int64]int64{}
	tokOut := map[int64]int64{}
	if rows, err := dbh.QueryContext(ctx, `SELECT node_id, coalesce(sum(input_tokens),0), coalesce(sum(output_tokens),0) FROM activity WHERE exploration_id=$1 AND kind='usage' AND node_id IS NOT NULL AND node_id > 0 GROUP BY 1`, expID); err == nil {
		for rows.Next() {
			var id, in, out int64
			if rows.Scan(&id, &in, &out) == nil {
				tokIn[id] = in
				tokOut[id] = out
			}
		}
		rows.Close()
	}
	return summarizeIntentStats(byTool, errs, tokIn, tokOut, 12)
}

// SetTrafficStats wires the server-side traffic-store stats seam (status
// counts, 404 share, state_drift) into this ToolSet. Nil-safe.
func (t *ToolSet) SetTrafficStats(fn func(taskID int64) (map[string]any, error)) {
	if t == nil {
		return
	}
	t.trafficStatsFn = fn
}

// defaultTrafficStatsFn is the process-wide seam set at server startup (mirrors
// SetDefaultTrafficURLResolver) so ToolSets built outside the assembly path
// still get the http_traffic block.
var defaultTrafficStatsFn func(taskID int64) (map[string]any, error)

// SetDefaultTrafficStats installs the process-wide traffic stats seam.
func SetDefaultTrafficStats(fn func(taskID int64) (map[string]any, error)) {
	defaultTrafficStatsFn = fn
}

// trafficStats returns the http_traffic block, or nil when no seam is wired.
func (t *ToolSet) trafficStats() map[string]any {
	if t == nil || t.taskID <= 0 {
		return nil
	}
	fn := t.trafficStatsFn
	if fn == nil {
		fn = defaultTrafficStatsFn
	}
	if fn == nil {
		return nil
	}
	out, err := fn(t.taskID)
	if err != nil || len(out) == 0 {
		return nil
	}
	// State drift stays a live block in the traffic stats (graph_overview.http_traffic):
	// persisting it as a fact on every change flooded the graph (one hard-target
	// run: 49 of 244 facts = 20% noise). recordStateDrift is kept for the driftSignature helper
	// and old rows; list_facts hides subtype=state_drift legacy facts.
	return out
}

// FactSubtypeStateDrift marks a persisted state-drift snapshot: URL templates
// whose GET 200 response body changed during the run, with a signature so the
// same drift is not recorded twice.
const FactSubtypeStateDrift = "state_drift"

// driftSignature builds a deterministic signature and a short human summary
// from the state_drift rows returned by the traffic stats seam. Pure.
func driftSignature(raw any) (sig, summary string, ok bool) {
	rows, isRows := raw.([]map[string]any)
	if !isRows || len(rows) == 0 {
		return "", "", false
	}
	parts := make([]string, 0, len(rows))
	names := make([]string, 0, len(rows))
	for _, r := range rows {
		tpl, _ := r["template"].(string)
		if tpl == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%v", tpl, r["distinct_bodies"]))
		names = append(names, fmt.Sprintf("%s (%v bodies)", tpl, r["distinct_bodies"]))
	}
	if len(parts) == 0 {
		return "", "", false
	}
	sort.Strings(parts)
	return strings.Join(parts, "|"), "State drift detected: " + strings.Join(names, ", "), true
}

// recordStateDrift persists a state_drift fact when the drift summary changed
// since the last one, so the drift survives beyond the graph_overview call that
// observed it (list_facts / node_detail show it; the planner can cite it).
func (t *ToolSet) recordStateDrift(out map[string]any) {
	if t == nil || t.ts == nil || t.ts.DB() == nil {
		return
	}
	sig, summary, ok := driftSignature(out["state_drift"])
	if !ok {
		return
	}
	if facts, err := t.ts.ListByKind(db.KindFact, 400); err == nil {
		for _, n := range facts {
			var p struct {
				Subtype   string `json:"subtype"`
				Signature string `json:"signature"`
			}
			if json.Unmarshal(n.Payload, &p) == nil && p.Subtype == FactSubtypeStateDrift && p.Signature == sig {
				return // same drift already recorded
			}
		}
	}
	_, _ = t.ts.AddNode(db.KindFact, map[string]any{
		"subtype":     FactSubtypeStateDrift,
		"signature":   sig,
		"state_drift": out["state_drift"],
		"summary":     summary,
		"confidence":  "observed",
	}, 7, "confirmed", t.worker, nil)
}
