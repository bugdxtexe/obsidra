package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
)

// escalationCheckpointIssue enforces the chain-checkpoint requirement on a
// proposed/confirmed escalated result. Standalone legacy findings with no task
// cannot be scoped to an exploration, so the check only applies to task-bound
// findings. A matching subtype string is not enough: the fact must carry a
// valid explicit ChainCheckpoint payload (not an auto-harvested fallback) and
// be linked by yields from the intent that produced it.
func (s *Server) escalationCheckpointIssue(f *db.DBFinding) string {
	if s == nil || s.m == nil || s.m.pg == nil || f == nil || f.TaskID == nil || *f.TaskID <= 0 {
		return ""
	}
	var expID int64
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, *f.TaskID).Scan(&expID); err != nil {
		return "escalated requires a verifiable chain checkpoint, but the checkpoint lookup failed: " + err.Error()
	}
	rows, err := s.m.pg.Query(`SELECT n.id, n.payload FROM exploration_nodes n
		WHERE n.exploration_id=$1 AND n.kind='fact' AND n.payload->>'subtype'='chain_checkpoint'`, expID)
	if err != nil {
		return "escalated requires a verifiable chain checkpoint, but the checkpoint lookup failed: " + err.Error()
	}
	type candidate struct {
		id      int64
		payload []byte
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if rows.Scan(&c.id, &c.payload) == nil {
			candidates = append(candidates, c)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return "escalated requires a verifiable chain checkpoint, but the checkpoint lookup failed: " + err.Error()
	}
	rows.Close()
	for _, c := range candidates {
		var p struct {
			Subtype    string                 `json:"subtype"`
			Auto       bool                   `json:"auto"`
			Checkpoint *agent.ChainCheckpoint `json:"checkpoint"`
		}
		if json.Unmarshal(c.payload, &p) != nil || p.Subtype != agent.FactSubtypeChainCheckpoint || p.Auto || p.Checkpoint == nil {
			continue
		}
		cp := *p.Checkpoint
		if cp.Validate() != nil || cp.IntentID <= 0 {
			continue
		}
		var linked int
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_edges e
			JOIN exploration_nodes i ON i.id=e.src_id AND i.exploration_id=e.exploration_id
			WHERE e.exploration_id=$1 AND e.rel=$2 AND e.dst_id=$3 AND i.kind='intent' AND i.id=$4`,
			expID, db.RelYields, c.id, cp.IntentID).Scan(&linked); err != nil {
			return "escalated requires a verifiable chain checkpoint, but the checkpoint link lookup failed: " + err.Error()
		}
		if linked > 0 {
			return ""
		}
	}
	return "escalated requires a valid non-auto chain checkpoint from record_chain_checkpoint(proven_rungs, traffic_ids, live_state, next_hop, ruled_out), linked to the intent that recorded it, before proposing escalation"
}

// toolUpdateFindingEscalation records the outcome of one escalation intent and
// updates the canonical finding only when the worker proves a higher impact for
// the same root cause.
func (s *Server) toolUpdateFindingEscalation() actool.CoreTool {
	return wrTool("update_finding_escalation",
		"Record the escalation result for an accepted finding. Use escalated only after proving the chain and writing the updated report; not_escalatable when no higher-impact path exists; needs_evidence when proof is missing. A different root cause must be reported as a new finding, not folded here.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "standalone finding id from the escalation candidate"},
			"status":     map[string]any{"type": "string", "enum": []string{"escalated", "not_escalatable", "needs_evidence"}},
			"severity":   map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}, "description": "new canonical severity when escalated"},
			"report":     strParam("updated full report when escalated"),
			"evidence":   strParam("proof of the chain and each hop"),
			"result":     strParam("short result summary"),
			"hypothesis": strParam("optional updated hypothesis"),
		}, "finding_id", "status", "evidence", "result"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID  int64  `json:"finding_id"`
				Status     string `json:"status"`
				Severity   string `json:"severity"`
				Report     string `json:"report"`
				Evidence   string `json:"evidence"`
				Result     string `json:"result"`
				Hypothesis string `json:"hypothesis"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			f, err := s.m.pg.GetFinding(a.FindingID)
			if err != nil || f == nil {
				return actool.Errorf("finding not found"), nil
			}
			if !db.ValidEscalationStatus(a.Status) || a.Status == db.EscalationNotEvaluated || a.Status == db.EscalationCandidateStatus {
				return actool.Errorf("invalid escalation result status"), nil
			}
			if a.Status == db.EscalationEscalated {
				if strings.TrimSpace(a.Report) == "" {
					return actool.Errorf("escalated requires the updated report"), nil
				}
				if a.Severity != "" && !db.ValidSeverity(a.Severity) {
					return actool.Errorf("invalid severity: " + a.Severity), nil
				}
				if issue := s.escalationCheckpointIssue(f); issue != "" {
					return actool.Errorf(issue), nil
				}
			}
			existing, _ := s.m.pg.GetFindingEscalation(f.ID)
			if existing != nil && existing.Status == db.EscalationEscalated && existing.Model == "triager" {
				return actool.Errorf("escalation already confirmed by the triager; it cannot be re-proposed"), nil
			}
			hypothesis := strings.TrimSpace(a.Hypothesis)
			if hypothesis == "" && existing != nil {
				hypothesis = existing.Hypothesis
			}
			fromSeverity := f.Severity
			if existing != nil && existing.FromSeverity != "" {
				fromSeverity = existing.FromSeverity
			}
			// The worker's escalation is a PROPOSAL: the chain report and the higher
			// severity become canonical only when the triager independently confirms.
			// Applying them here is what made a low enumeration finding display critical
			// for 20 minutes before any verification (task 472).
			proposedSeverity, proposedReport := "", ""
			if a.Status == db.EscalationEscalated {
				proposedSeverity, proposedReport = a.Severity, a.Report
			}
			if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
				FindingID: f.ID, Status: a.Status, Hypothesis: hypothesis,
				FromSeverity: fromSeverity, Evidence: a.Evidence, Result: a.Result,
				ProposedSeverity: proposedSeverity, ProposedReport: proposedReport,
				Model: "worker",
			}); err != nil {
				return actool.Errorf("record escalation: " + err.Error()), nil
			}
			if a.Status == db.EscalationEscalated {
				return actool.Text(fmt.Sprintf("finding %d escalation proposed (severity %s); awaiting triager confirmation", f.ID, a.Severity)), nil
			}
			return actool.Text(fmt.Sprintf("finding %d escalation=%s", f.ID, a.Status)), nil
		})
}

// toolDismissEscalationCandidate is the planner's bounded close for a candidate it
// decides not to dispatch. Only not_escalatable can be recorded: proving a higher
// impact stays with the worker, and confirming it stays with the triager.
func (s *Server) toolDismissEscalationCandidate() actool.CoreTool {
	return wrTool("dismiss_escalation_candidate",
		"Close an escalation candidate the planner decides not to dispatch, recording why. Sets the escalation to not_escalatable with the reason. It cannot mark a finding escalated - only a worker-proven chain plus triager confirmation can.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "standalone finding id from escalation_candidates"},
			"reason":     strParam("why this candidate will not be dispatched; recorded as the escalation result"),
		}, "finding_id", "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID int64  `json:"finding_id"`
				Reason    string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if a.FindingID <= 0 || reason == "" {
				return actool.Errorf("finding_id and a non-empty reason are required"), nil
			}
			f, err := s.m.pg.GetFinding(a.FindingID)
			if err != nil || f == nil {
				return actool.Errorf("finding not found"), nil
			}
			existing, err := s.m.pg.GetFindingEscalation(f.ID)
			if err != nil || existing == nil {
				return actool.Errorf("finding has no escalation candidate"), nil
			}
			if existing.Status == db.EscalationEscalated {
				return actool.Errorf("already escalated; only the triager's confirmation can change that"), nil
			}
			if existing.Status == db.EscalationNotEscalatable {
				return actool.Text(fmt.Sprintf("finding %d is already not_escalatable", f.ID)), nil
			}
			if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
				FindingID: f.ID, Status: db.EscalationNotEscalatable,
				Hypothesis: existing.Hypothesis, ParentFinding: existing.ParentFinding,
				FromSeverity: existing.FromSeverity, Evidence: existing.Evidence,
				Result: reason, Model: "planner",
			}); err != nil {
				return actool.Errorf("record dismissal: " + err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("finding %d escalation=dismissed (not_escalatable)", f.ID)), nil
		})
}

// toolConfirmFindingEscalation is the triager's verification write. It is
// deliberately distinct from update_finding_escalation so the triager's own
// confirmation cannot re-trigger the triager.
func (s *Server) toolConfirmFindingEscalation() actool.CoreTool {
	return wrTool("confirm_finding_escalation",
		"Triager verification of an escalation result. Confirm escalated only when the chain evidence is independently verified and the updated report exists; otherwise not_escalatable or needs_evidence. A different root cause must be a separate finding.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "standalone finding id"},
			"status":     map[string]any{"type": "string", "enum": []string{"escalated", "not_escalatable", "needs_evidence"}},
			"severity":   map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}, "description": "verified canonical severity when escalated"},
			"report":     strParam("verified updated report when escalated"),
			"evidence":   strParam("verified chain evidence"),
			"result":     strParam("verification result summary"),
			"name":       strParam("canonical chain title when escalated, e.g. Account takeover via <chain>; empty keeps the current title"),
			"vulnclass":  strParam("canonical vulnerability class of the escalated chain; empty keeps the current class"),
			"folded_finding_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"},
				"description": "standalone finding ids whose root cause is folded into this chain; each is marked duplicate so the board shows one canonical finding"},
		}, "finding_id", "status", "evidence", "result"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID        int64   `json:"finding_id"`
				Status           string  `json:"status"`
				Severity         string  `json:"severity"`
				Report           string  `json:"report"`
				Evidence         string  `json:"evidence"`
				Result           string  `json:"result"`
				Name             string  `json:"name"`
				Vulnclass        string  `json:"vulnclass"`
				FoldedFindingIDs []int64 `json:"folded_finding_ids"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			f, err := s.m.pg.GetFinding(a.FindingID)
			if err != nil || f == nil {
				return actool.Errorf("finding not found"), nil
			}
			if a.Status != db.EscalationEscalated && a.Status != db.EscalationNotEscalatable && a.Status != db.EscalationNeedsEvidence {
				return actool.Errorf("invalid confirmation status"), nil
			}
			existing, _ := s.m.pg.GetFindingEscalation(f.ID)
			if a.Status == db.EscalationEscalated {
				report := strings.TrimSpace(a.Report)
				if report == "" && existing != nil {
					report = strings.TrimSpace(existing.ProposedReport)
				}
				if report == "" {
					return actool.Errorf("escalated confirmation requires the verified report"), nil
				}
				severity := a.Severity
				if severity == "" && existing != nil {
					severity = existing.ProposedSeverity
				}
				if severity != "" && !db.ValidSeverity(severity) {
					return actool.Errorf("invalid severity: " + severity), nil
				}
				if issue := s.escalationCheckpointIssue(f); issue != "" {
					return actool.Errorf(issue), nil
				}
				if f.NodeID != nil {
					if _, err := s.m.pg.SetFindingReportByNodeID(*f.NodeID, report); err != nil {
						return actool.Errorf("save verified report: " + err.Error()), nil
					}
				}
				if severity != "" && severity != f.Severity {
					if _, err := s.m.pg.SetFindingSeverity(f.ID, severity); err != nil {
						return actool.Errorf("update severity: " + err.Error()), nil
					}
				}
				// A folded chain must read as the chain: the original finding title/class
				// (e.g. "username enumeration", info-disclosure) no longer describes the
				// confirmed impact once severity/report are the chain's.
				if name := strings.TrimSpace(a.Name); name != "" {
					if _, err := s.m.pg.SetFindingName(f.ID, name); err != nil {
						return actool.Errorf("update name: " + err.Error()), nil
					}
				}
				if class := strings.TrimSpace(a.Vulnclass); class != "" {
					if _, err := s.m.pg.SetFindingVulnClass(f.ID, class); err != nil {
						return actool.Errorf("update vulnclass: " + err.Error()), nil
					}
				}
				folded := 0
				for _, id := range a.FoldedFindingIDs {
					if id <= 0 || id == f.ID {
						continue
					}
					if _, err := s.m.pg.SetFindingTriageWithDuplicate(id, db.FindingDuplicate,
						fmt.Sprintf("folded into escalation finding #%d", f.ID), f.ID); err != nil {
						return actool.Errorf(fmt.Sprintf("fold finding %d duplicate: %v", id, err)), nil
					}
					folded++
				}
				if folded > 0 {
					a.Result = strings.TrimSpace(a.Result + fmt.Sprintf(" (folded %d finding(s) as duplicate)", folded))
				}
			}
			fromSeverity := f.Severity
			if existing != nil && existing.FromSeverity != "" {
				fromSeverity = existing.FromSeverity
			}
			if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
				FindingID: f.ID, Status: a.Status, FromSeverity: fromSeverity,
				Evidence: a.Evidence, Result: a.Result, Model: "triager",
			}); err != nil {
				return actool.Errorf("record confirmation: " + err.Error()), nil
			}
			requeued := false
			if a.Status == db.EscalationEscalated {
				// A confirmed chain changes the finding's report/severity, but the
				// finding status was previously left primitive/needs_evidence. Put it
				// back through triage + cold review so a verified escalation can
				// actually become deliverable instead of staying noise forever.
				requeued = s.rearmFindingTriageAfterEvidence(ctx, f.ID, "escalation")
			}
			if requeued {
				a.Result = strings.TrimSpace(a.Result + " (finding re-queued for triage)")
				if uerr := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
					FindingID: f.ID, Status: a.Status, FromSeverity: fromSeverity,
					Evidence: a.Evidence, Result: a.Result, Model: "triager",
				}); uerr != nil {
					log.Printf("[escalation] finding %d: update requeue note: %v", f.ID, uerr)
				}
			}
			return actool.Text(fmt.Sprintf("finding %d escalation confirmed=%s", f.ID, a.Status)), nil
		})
}

// listTaskEscalations exposes the task's candidates and rollout metrics.
func (s *Server) listTaskEscalations(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	task := s.m.ResolveTask(strconv.FormatInt(id, 10))
	if task == nil {
		writeErr(w, 404, "task not found")
		return
	}
	candidates, err := s.m.pg.EscalationCandidates(id, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	metrics, err := s.m.pg.EscalationMetrics(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"candidates": candidates, "metrics": metrics})
}

// toolReopenEscalationCandidate lets the planner re-open a dismissed
// escalation candidate when a materially new mechanism/hypothesis appears: a
// dismissal is not a permanent lock on the finding (a dismissed candidate
// otherwise never becomes a candidate again, leaving the accepted finding with
// no path to a bounded deepening attempt).
func (s *Server) toolReopenEscalationCandidate() actool.CoreTool {
	return wrTool("reopen_escalation_candidate",
		"Re-open a dismissed escalation candidate on an accepted finding when a materially NEW mechanism or hypothesis appears. Records the new hypothesis and sets the escalation back to candidate, so the planner can dispatch one bounded escalation intent (escalation_finding_id=<finding_id>). Refused when the finding is already escalated or the hypothesis is unchanged from the dismissed one.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "standalone finding id whose escalation candidate was dismissed"},
			"hypothesis": strParam("the new concrete higher-impact chain hypothesis: which new mechanism/capability/prerequisite makes a higher impact reachable now"),
			"reason":     strParam("why this is materially new relative to the dismissed hypothesis"),
		}, "finding_id", "hypothesis", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID  int64  `json:"finding_id"`
				Hypothesis string `json:"hypothesis"`
				Reason     string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			hypothesis := strings.TrimSpace(a.Hypothesis)
			reason := strings.TrimSpace(a.Reason)
			if a.FindingID <= 0 || hypothesis == "" || reason == "" {
				return actool.Errorf("finding_id, a non-empty new hypothesis and a reason are required"), nil
			}
			f, err := s.m.pg.GetFinding(a.FindingID)
			if err != nil || f == nil {
				return actool.Errorf("finding not found"), nil
			}
			existing, err := s.m.pg.GetFindingEscalation(f.ID)
			if err != nil {
				return actool.Errorf("escalation lookup: " + err.Error()), nil
			}
			if existing == nil {
				return actool.Errorf(fmt.Sprintf("finding %d has no escalation record: candidates are queued by the triager on acceptance", f.ID)), nil
			}
			if existing.Status == db.EscalationEscalated {
				return actool.Errorf("already escalated; only the triager's confirmation can change that"), nil
			}
			if existing.Status == db.EscalationCandidateStatus || existing.Status == db.EscalationRunning {
				return actool.Text(fmt.Sprintf("finding %d escalation candidate is already open (status %s); dispatch it with escalation_finding_id=%d", f.ID, existing.Status, f.ID)), nil
			}
			if strings.EqualFold(strings.TrimSpace(existing.Hypothesis), hypothesis) {
				return actool.Errorf("the hypothesis is unchanged from the dismissed candidate: reopen needs a materially new mechanism (a new capability, object class or prerequisite), not a retry"), nil
			}
			fromSeverity := f.Severity
			if existing.FromSeverity != "" {
				fromSeverity = existing.FromSeverity
			}
			if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
				FindingID: f.ID, Status: db.EscalationCandidateStatus, Hypothesis: hypothesis,
				ParentFinding: existing.ParentFinding, FromSeverity: fromSeverity,
				Result: "re-opened by planner: " + reason, Model: "planner",
			}); err != nil {
				return actool.Errorf("reopen escalation: " + err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("finding %d escalation candidate re-opened with a new hypothesis; dispatch one bounded escalation intent (escalation_finding_id=%d)", f.ID, f.ID)), nil
		})
}

// seedPlannerEscalationReopen seeds the planner-only reopen tool once and binds it.
func (s *Server) seedPlannerEscalationReopen() {
	const flag = "planner_escalation_reopen_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tool := s.toolReopenEscalationCandidate()
	schema, _ := json.Marshal(tool.InputSchema())
	if err := s.m.pg.SeedTool(tool.Name(), tool.Description(), schema, json.RawMessage(`["planner"]`)); err != nil {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{tool.Name()}); err != nil {
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerEscalationDismiss seeds the planner-only dismiss tool once and binds it,
// so a candidate the planner declines to dispatch can be closed with a reason instead
// of lingering as candidate forever (observed live: finding 910 skipped by the planner
// with no way to record the decision).
func (s *Server) seedPlannerEscalationDismiss() {
	const flag = "planner_escalation_dismiss_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tool := s.toolDismissEscalationCandidate()
	schema, _ := json.Marshal(tool.InputSchema())
	if err := s.m.pg.SeedTool(tool.Name(), tool.Description(), schema, json.RawMessage(`["planner"]`)); err != nil {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{tool.Name()}); err != nil {
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
