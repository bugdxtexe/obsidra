package agent

import (
	"context"
	"encoding/json"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// authzSweepPlan turns the DB's passively planned authorization matrix into
// an executable backlog: every untested (principal x route x method x observed
// object) cell with the route/object/actor context and the procedure text.
//
// Obsidra already plans auth_matrix_cells from captured traffic; this is the
// "mandatory scripted sweep" layer: the planner sees the exact cells in
// graph_overview / authz_sweep_plan and has to dispatch them instead of hoping
// a worker happens to try the object.
func buildAuthzSweepPlan(sum db.AuthMatrixSummary, cells []db.AuthMatrixUntestedCell) map[string]any {
	out := map[string]any{
		"total_cells":    sum.TotalCells,
		"untested_cells": sum.UntestedCells,
		"anomaly_cells":  sum.AnomalyCells,
		"cells_shown":    len(cells),
		"cells":          cells,
		"procedure":      authzSweepProcedure,
		"next": "When a cell carries owner_exchange_id (the object's discovery exchange matches the cell's route and owner), use it as the AuthMatrix endpoint; otherwise replay the owner's baseline request for the cell's route/method. " +
			"Use each other account's recorded exchange_id as identities. Call AuthMatrix first instead of ad-hoc curl loops; it replays anon plus every identity and records each executed cell.",
		"note": "Every untested cell is an uncovered authorization direction: replay the owner's request as the " +
			"actor principal and again with no credentials, then compare against the owner baseline. A success " +
			"for someone who does not own the object is a finding; record each cell's outcome so it leaves 'untested'.",
	}
	return out
}

// authzSweepPlan exposes the untested authorization-matrix backlog. It is
// read-only (both the planner and workers may call it), gated on a task-bound
// exploration store like the other exploration-ledger tools.
func (t *ToolSet) authzSweepPlan() actool.CoreTool {
	return t.readExpTool(
		"authz_sweep_plan",
		"Read this task's untested authorization-matrix cells (principal x route x method x observed object), "+
			"ordered object-backed cells first, together with the scripted sweep procedure. "+
			"Call when auth_matrix_summary.untested_cells > 0 or when dispatching an authorization sweep: "+
			"carry the cell list and procedure into the intent, then record each cell outcome (verdict).",
		obj(map[string]any{"limit": intp("maximum untested cells to return (default 25, max 100)")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 25
			}
			if limit > 100 {
				limit = 100
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("authz_sweep_plan needs a task-bound exploration store and task id"), nil
			}
			sum, err := t.ts.DB().AuthMatrixSummaryForTask(ctx, t.taskID)
			if err != nil {
				return actool.Errorf("authz_sweep_plan summary failed: " + err.Error()), nil
			}
			cells, err := t.ts.DB().ListUntestedAuthMatrixCells(ctx, t.taskID, limit)
			if err != nil {
				return actool.Errorf("authz_sweep_plan failed: " + err.Error()), nil
			}
			return jsonResult(buildAuthzSweepPlan(sum, cells))
		},
	)
}
