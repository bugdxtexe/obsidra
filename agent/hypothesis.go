package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// The planner hypothesis ledger lives in the hypotheses table (canonical hunting
// core), shared with the worker-facing propose_hypothesis. Closing a hypothesis
// marks its canonical coordinates tested so the backlog stops offering the dead
// direction; the add_intent guard (checkClosedHypothesis) is only the second line,
// and it matches on shared coordinates or an explicit id — replaying the ledger
// against real history showed text-similarity matching never fires and
// host+class matching only misfires.

// upsertHypothesis is the planner's create/close/reopen entry point for the
// hypothesis ledger. Workers propose; the planner curates.
func (t *ToolSet) upsertHypothesis() actool.CoreTool {
	return t.writeExpTool("upsert_hypothesis",
		"Create, close, or reopen a planner hypothesis in the task's hypothesis ledger (shared with propose_hypothesis). Closing requires close_reason and marks the hypothesis's canonical route/input tested so variants stop being dispatched; declaring a route space exhausted requires a complete record_coverage discovery_artifact first. Reopening a closed hypothesis requires both new_evidence and reopen_reason.",
		obj(map[string]any{
			"id":                idp("optional: existing hypotheses.id to close/reopen"),
			"hypothesis":        str("concise statement of the hypothesis (required when creating)"),
			"vuln_class":        str("optional: normalized vulnerability class (e.g. idor, ssrf, auth-bypass)"),
			"route_id":          intp("optional canonical_routes.id the hypothesis targets"),
			"input_id":          intp("optional canonical_inputs.id the hypothesis targets"),
			"status":            map[string]any{"type": "string", "enum": []string{"open", "closed"}, "description": "hypothesis status (default open)"},
			"close_reason":      str("required when status=closed: why this hypothesis is closed"),
			"terminal_cause":    map[string]any{"type": "string", "enum": []string{"", "clean_negative", "waf_filtered", "auth_expired", "rate_limited", "tool_error", "budget_exhausted", "finding_filed", "edge_rate_limited", "edge_challenge", "edge_soft_404", "edge_waf_block", "edge_gateway_error", "edge_timeout", "edge_ambiguous", "genuine", "needs_source"}, "description": "optional structured stop cause; blocking causes close as blocked, anything else as refuted. needs_source = value-gated direction (the value's source is not known yet): it does NOT block variants and does NOT mark coordinates tested"},
			"new_evidence":      str("required when reopening a closed hypothesis: new fact/finding summary"),
			"reopen_reason":     str("required when reopening a closed hypothesis: why the close_reason no longer holds"),
			"falsifier":         str("optional experiment metadata: observable result that would falsify this hypothesis (<=500 chars)"),
			"question_key":      str("optional experiment metadata: grouping key shared by competing hypotheses for the same question (<=200 chars)"),
			"predicted_outcome": str("optional experiment metadata: expected observable outcome if the hypothesis holds (<=500 chars)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a hypothesisArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("upsert_hypothesis requires an active task exploration context"), nil
			}
			status := strings.ToLower(strings.TrimSpace(a.Status))
			if status == "" {
				status = "open"
			}
			if status != "open" && status != "closed" {
				return actool.Errorf("status must be open or closed"), nil
			}
			ctx := context.Background()

			if id := pid(a.ID); id > 0 {
				return t.updateHypothesis(ctx, id, status, a)
			}
			return t.createHypothesis(ctx, status, a)
		})
}

// hypothesisArgs carries the upsert_hypothesis fields the create/update paths share.
type hypothesisArgs struct {
	ID               json.RawMessage `json:"id"`
	Hypothesis       string          `json:"hypothesis"`
	VulnClass        string          `json:"vuln_class"`
	RouteID          int64           `json:"route_id"`
	InputID          int64           `json:"input_id"`
	Status           string          `json:"status"`
	CloseReason      string          `json:"close_reason"`
	TerminalCause    string          `json:"terminal_cause"`
	NewEvidence      string          `json:"new_evidence"`
	ReopenReason     string          `json:"reopen_reason"`
	Falsifier        string          `json:"falsifier"`
	QuestionKey      string          `json:"question_key"`
	PredictedOutcome string          `json:"predicted_outcome"`
}

func (t *ToolSet) createHypothesis(ctx context.Context, status string, a hypothesisArgs) (actool.Result, error) {
	hypText := strings.TrimSpace(a.Hypothesis)
	if hypText == "" {
		return actool.Errorf("hypothesis is required when creating a new hypothesis"), nil
	}
	if status == "closed" {
		if strings.TrimSpace(a.CloseReason) == "" {
			return actool.Errorf("close_reason is required when closing a hypothesis"), nil
		}
		if gerr := t.exhaustionGate(a.CloseReason + " " + hypText); gerr != nil {
			return actool.Errorf(gerr.Error()), nil
		}
	}
	vc := db.NormalizeIntentClass(strings.TrimSpace(a.VulnClass))
	if vc == "" {
		vc = strings.TrimSpace(a.VulnClass)
	}
	h := db.Hypothesis{
		TaskID:           t.taskID,
		VulnClass:        vc,
		ClaimSummary:     hypText,
		Falsifier:        a.Falsifier,
		QuestionKey:      a.QuestionKey,
		PredictedOutcome: a.PredictedOutcome,
	}
	h.ExplorationID = t.ts.ID()
	if a.RouteID > 0 {
		r := a.RouteID
		h.RouteID = &r
	}
	if a.InputID > 0 {
		i := a.InputID
		h.InputID = &i
	}
	id, err := t.ts.DB().ProposeHypothesis(ctx, h)
	if err != nil {
		return actool.Errorf("failed to record hypothesis: " + err.Error()), nil
	}
	if status == "closed" {
		closed, cerr := t.ts.DB().CloseHypothesisForTask(ctx, t.taskID, id, db.CloseStateForCause(a.TerminalCause), a.CloseReason, a.TerminalCause)
		if cerr != nil {
			return actool.Errorf(cerr.Error()), nil
		}
		return jsonResult(map[string]any{"id": id, "status": "closed", "state": closed.State, "close_reason": closed.CloseReason})
	}
	return jsonResult(map[string]any{"id": id, "status": "open", "hypothesis": hypText})
}

func (t *ToolSet) updateHypothesis(ctx context.Context, id int64, status string, a hypothesisArgs) (actool.Result, error) {
	existing, err := t.ts.DB().GetHypothesisForTask(ctx, t.taskID, id)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("hypothesis #%d not found", id)), nil
	}
	switch status {
	case "closed":
		if strings.TrimSpace(a.CloseReason) == "" {
			return actool.Errorf("close_reason is required when closing a hypothesis"), nil
		}
		if gerr := t.exhaustionGate(a.CloseReason + " " + a.Hypothesis + " " + existing.ClaimSummary); gerr != nil {
			return actool.Errorf(gerr.Error()), nil
		}
		h, err := t.ts.DB().CloseHypothesisForTask(ctx, t.taskID, id, db.CloseStateForCause(a.TerminalCause), a.CloseReason, a.TerminalCause)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"id": h.ID, "status": "closed", "state": h.State, "close_reason": h.CloseReason})
	default: // open == (re)open
		h, err := t.ts.DB().ReopenHypothesisForTask(ctx, t.taskID, id, a.NewEvidence, a.ReopenReason)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"id": h.ID, "status": "open", "state": h.State})
	}
}

// exhaustionGate refuses to close a hypothesis whose claim declares a route space
// exhausted until the discovery coverage artifact is complete.
func (t *ToolSet) exhaustionGate(claimContext string) error {
	if !isRouteExhaustionClaim(claimContext) {
		return nil
	}
	return missingDiscoveryCoverageErrorForClaim(t.ts, claimContext)
}

// matchClosedHypothesis finds the closed hypothesis an intent is a variant of.
// Matching is deliberately coordinate-based: a shared hypotheses.id, canonical
// route, or canonical input. Text similarity is not used — a replay over the
// live ledger (49 hypotheses x 548 intents) showed normalized-text equality and
// substring matching fire zero times on real phrasings, while host+class
// matching fires 36 times, all false positives.
func matchClosedHypothesis(hyps []db.Hypothesis, hypID, routeID, inputID int64, vulnClass string) *db.Hypothesis {
	vc := db.NormalizeIntentClass(strings.TrimSpace(vulnClass))
	for i := range hyps {
		h := &hyps[i]
		// A needs_source hypothesis is value-gated, not disproven: it must not
		// block variants of itself (the direction stays open until its value's
		// source is found or the mechanism itself is disproven).
		if strings.EqualFold(strings.TrimSpace(h.TerminalCause), "needs_source") {
			continue
		}
		// An explicit hypothesis_id link declares "this intent continues that
		// direction": it matches regardless of class labels. Coordinate matches
		// only block a variant of the same class; when the intent carries no
		// class the coordinate alone is specific enough.
		explicit := hypID > 0 && h.ID == hypID
		coordinate := (inputID > 0 && h.InputID != nil && *h.InputID == inputID) ||
			(routeID > 0 && h.RouteID != nil && *h.RouteID == routeID)
		switch {
		case explicit:
			return h
		case coordinate && (vc == "" || h.VulnClass == "" || db.NormalizeIntentClass(h.VulnClass) == vc):
			return h
		}
	}
	return nil
}

// closedHypothesisReopenTarget is the pure validation half of the closed-
// hypothesis guard (AG-7): it finds the closed hypothesis an intent is a
// variant of and, when the caller supplied BOTH new_evidence and
// reopen_reason, returns it as the reopen target WITHOUT mutating anything.
// A nil target with a nil error means no closed hypothesis matches. The
// caller performs the reopen only after its own commit succeeds
// (addOneIntent), so a failed/aborted intent can no longer reopen a
// hypothesis as a side effect of validation.
func (t *ToolSet) closedHypothesisReopenTarget(hypID, routeID, inputID int64, vulnClass, newEvidence, reopenReason string) (*db.Hypothesis, error) {
	if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return nil, nil
	}
	if hypID <= 0 && routeID <= 0 && inputID <= 0 {
		return nil, nil
	}
	closed, err := t.ts.DB().ClosedHypothesesForTask(context.Background(), t.taskID)
	if err != nil {
		return nil, fmt.Errorf("closed-hypothesis guard unavailable: could not read closed hypotheses for task %d: %w", t.taskID, err)
	}
	if len(closed) == 0 {
		return nil, nil
	}
	matched := matchClosedHypothesis(closed, hypID, routeID, inputID, vulnClass)
	if matched == nil {
		return nil, nil
	}
	if strings.TrimSpace(newEvidence) == "" || strings.TrimSpace(reopenReason) == "" {
		return nil, fmt.Errorf("hypothesis #%d is closed (%s): variants of a closed hypothesis are blocked unless both new_evidence and reopen_reason are provided", matched.ID, matched.CloseReason)
	}
	return matched, nil
}

// checkClosedHypothesis rejects an add_intent variant of a closed hypothesis unless
// the caller supplies BOTH new_evidence and reopen_reason. Validation only —
// it never writes; the reopen itself happens at intent-commit time in
// addOneIntent (AG-7).
func (t *ToolSet) checkClosedHypothesis(hypID, routeID, inputID int64, vulnClass, newEvidence, reopenReason string) error {
	_, err := t.closedHypothesisReopenTarget(hypID, routeID, inputID, vulnClass, newEvidence, reopenReason)
	return err
}
