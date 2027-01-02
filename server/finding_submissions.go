package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/runctx"
)

const (
	recordFindingSubmissionToolName = "record_finding_submission"
	findingSubmissionStatusToolName = "finding_submission_status"
	rootCauseClustersToolName       = "root_cause_clusters"
)

// findingSubmissionMu serializes the root-cause gate + insert within the
// process so two concurrent submissions for clustered findings cannot both
// pass the gate before either event is written.
var findingSubmissionMu sync.Mutex

// toolRecordFindingSubmission records one external submission-lifecycle
// transition (ready -> submitted -> accepted/duplicate/rejected -> paid) and
// enforces one-report-per-root-cause unless the caller explicitly overrides.
func (s *Server) toolRecordFindingSubmission() actool.CoreTool {
	return wrTool(recordFindingSubmissionToolName,
		"Record the external submission lifecycle for a finding: ready, submitted, accepted, duplicate, rejected, paid, or withdrawn. "+
			"Provide the platform report id or URL as external_id once submitted. Before accepting a duplicate root cause, call root_cause_clusters; "+
			"if another finding in the same root-cause cluster already has an active submission, this tool refuses unless allow_duplicate_root_cause=true. "+
			"Use this to keep submission, acceptance, duplicate/rejection, payout and retest outcomes auditable instead of tracking them in prose.",
		objSchema(map[string]any{
			"finding_id":                 map[string]any{"type": "integer", "description": "finding id"},
			"status":                     map[string]any{"type": "string", "enum": []string{"ready", "submitted", "accepted", "duplicate", "rejected", "paid", "withdrawn"}, "description": "new submission state"},
			"external_id":                map[string]any{"type": "string", "description": "platform report id or URL; required for submitted/accepted/duplicate/rejected/paid"},
			"payout":                     map[string]any{"type": "string", "description": "optional payout amount/currency"},
			"notes":                      map[string]any{"type": "string", "description": "optional triage/receipt/retest notes"},
			"allow_duplicate_root_cause": map[string]any{"type": "boolean", "description": "override the one-report-per-root-cause gate after verifying the findings are genuinely distinct"},
		}, "finding_id", "status"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID               int64  `json:"finding_id"`
				Status                  string `json:"status"`
				ExternalID              string `json:"external_id"`
				Payout                  string `json:"payout"`
				Notes                   string `json:"notes"`
				AllowDuplicateRootCause bool   `json:"allow_duplicate_root_cause"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.FindingID <= 0 || strings.TrimSpace(a.Status) == "" {
				return actool.Errorf("finding_id and status are required"), nil
			}
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("database is unavailable"), nil
			}
			f, err := s.m.pg.GetFinding(a.FindingID)
			if err != nil || f == nil {
				return actool.Errorf("finding not found"), nil
			}
			if f.TaskID == nil || *f.TaskID <= 0 {
				return actool.Errorf(fmt.Sprintf("finding %d is not attached to a task", a.FindingID)), nil
			}
			if runTask := runctx.From(ctx).TaskID; runTask > 0 && runTask != *f.TaskID {
				return actool.Errorf(fmt.Sprintf("finding %d belongs to another task", a.FindingID)), nil
			}
			status := strings.ToLower(strings.TrimSpace(a.Status))
			if !db.ValidFindingSubmissionStatus(status) {
				return actool.Errorf("status must be one of ready, submitted, accepted, duplicate, rejected, paid, withdrawn"), nil
			}
			findingSubmissionMu.Lock()
			defer findingSubmissionMu.Unlock()
			clusters, cerr := s.m.pg.ListFindingRootCauseClusters(ctx, *f.TaskID)
			if cerr != nil {
				return actool.Errorf("root-cause cluster lookup failed: " + cerr.Error()), nil
			}
			var cluster *db.FindingRootCauseCluster
			for i := range clusters {
				for _, id := range clusters[i].FindingIDs {
					if id == a.FindingID {
						cluster = &clusters[i]
						break
					}
				}
			}
			// One report per root cause: when another finding in the same
			// conservative cluster is already in the external lifecycle, require
			// an explicit override instead of silently filing a duplicate.
			// Transitions of a finding that is already tracked (submitted ->
			// accepted/paid) are always allowed.
			history, herr := s.m.pg.FindingSubmissionHistory(ctx, a.FindingID)
			if herr != nil {
				return actool.Errorf("submission history lookup failed: " + herr.Error()), nil
			}
			// "ready" is only a pre-submission state. Once a finding has entered
			// the external lifecycle, resetting it to ready would erase the
			// root-cause gate's view of that submission without recording a real
			// terminal outcome; require withdrawn/rejected instead.
			if status == "ready" && len(history) > 0 && history[0].Status != "ready" {
				return actool.Errorf(fmt.Sprintf(
					"finding #%d cannot return to ready after submission status %q; record withdrawn or rejected to close an external submission",
					a.FindingID, history[0].Status)), nil
			}
			// Active state is the latest submission event, not any historical one:
			// a finding withdrawn or rejected after submission no longer holds the
			// root-cause cluster.
			alreadyActive := len(history) > 0 && (history[0].Status == "submitted" || history[0].Status == "accepted" || history[0].Status == "paid")
			if cluster != nil && !a.AllowDuplicateRootCause && !alreadyActive && status != "duplicate" && status != "ready" && status != "withdrawn" {
				for _, id := range cluster.FindingIDs {
					if id == a.FindingID {
						continue
					}
					otherHistory, oerr := s.m.pg.FindingSubmissionHistory(ctx, id)
					if oerr != nil {
						return actool.Errorf("root-cause submission lookup failed: " + oerr.Error()), nil
					}
					var active *db.FindingSubmission
					if len(otherHistory) > 0 {
						switch otherHistory[0].Status {
						case "submitted", "accepted", "paid":
							active = &otherHistory[0]
						}
					}
					if active == nil {
						continue
					}
					return actool.Errorf(fmt.Sprintf(
						"root-cause gate: finding #%d shares root-cause cluster %q with finding #%d, which already has submission status %q (external_id %q); report one root cause per finding or set allow_duplicate_root_cause=true after verifying the issues are distinct",
						a.FindingID, cluster.ClusterID, id, active.Status, active.ExternalID)), nil
				}
			}
			rec, err := s.m.pg.RecordFindingSubmission(ctx, a.FindingID, status, a.ExternalID, a.Payout, a.Notes, "agent")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{
				"submission": rec,
				"finding": map[string]any{
					"id": f.ID, "task_id": *f.TaskID, "name": f.Name,
					"vulnclass": f.VulnClass, "status": f.Status, "duplicate_of": f.DuplicateOf,
				},
			}
			if cluster != nil {
				out["root_cause_cluster"] = cluster
			}
			afterHistory, _ := s.m.pg.FindingSubmissionHistory(ctx, a.FindingID)
			out["history"] = afterHistory
			return jsonResult(out)
		})
}

// toolFindingSubmissionStatus is the read side of the lifecycle: one finding's
// timeline or every finding in the current task with its latest submission.
func (s *Server) toolFindingSubmissionStatus() actool.CoreTool {
	return roTool(findingSubmissionStatusToolName,
		"Read a finding's external submission lifecycle (ready/submitted/accepted/duplicate/rejected/paid/withdrawn, external id, payout, notes) "+
			"or summarize the current task's findings with their latest submission state and root-cause clusters.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "optional: return one finding's full submission history"},
			"task_id":    map[string]any{"type": "integer", "description": "optional: task id; defaults to the current task"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID int64 `json:"finding_id"`
				TaskID    int64 `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("database is unavailable"), nil
			}
			if a.FindingID > 0 {
				f, err := s.m.pg.GetFinding(a.FindingID)
				if err != nil || f == nil {
					return actool.Errorf("finding not found"), nil
				}
				if runTask := runctx.From(ctx).TaskID; runTask > 0 {
					if f.TaskID == nil || *f.TaskID != runTask {
						return actool.Errorf(fmt.Sprintf("finding %d is not attached to the current task", a.FindingID)), nil
					}
				}
				history, err := s.m.pg.FindingSubmissionHistory(ctx, a.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out := map[string]any{
					"finding": map[string]any{"id": f.ID, "task_id": f.TaskID, "name": f.Name, "vulnclass": f.VulnClass, "status": f.Status},
					"history": history,
				}
				if len(history) > 0 {
					out["latest"] = history[0]
				} else {
					out["latest"] = nil
				}
				if f.TaskID != nil {
					if clusters, cerr := s.m.pg.ListFindingRootCauseClusters(ctx, *f.TaskID); cerr == nil {
						for i := range clusters {
							for _, id := range clusters[i].FindingIDs {
								if id == a.FindingID {
									out["root_cause_cluster"] = clusters[i]
								}
							}
						}
					}
				}
				return jsonResult(out)
			}
			taskID := a.TaskID
			if taskID <= 0 {
				taskID = runctx.From(ctx).TaskID
			}
			if taskID <= 0 {
				return actool.Errorf("finding_id or task_id is required"), nil
			}
			if runTask := runctx.From(ctx).TaskID; runTask > 0 && taskID != runTask {
				return actool.Errorf(fmt.Sprintf("task_id %d does not match the current task context %d", taskID, runTask)), nil
			}
			rows, err := s.m.pg.QueryContext(ctx, `SELECT id, COALESCE(name,''), COALESCE(vulnclass,''), COALESCE(status,'')
FROM findings WHERE task_id=$1 ORDER BY id`, taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer rows.Close()
			items := []map[string]any{}
			for rows.Next() {
				var id int64
				var name, class, status string
				if err := rows.Scan(&id, &name, &class, &status); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				latest, _ := s.m.pg.LatestFindingSubmission(ctx, id)
				items = append(items, map[string]any{
					"id": id, "name": name, "vulnclass": class, "status": status, "submission": latest,
				})
			}
			if err := rows.Err(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			clusters, _ := s.m.pg.ListFindingRootCauseClusters(ctx, taskID)
			return jsonResult(map[string]any{"task_id": taskID, "findings": items, "root_cause_clusters": clusters})
		})
}

// toolRootCauseClusters exposes the deterministic root-cause grouping so the
// planner/triager can consolidate before reporting and before submission.
func (s *Server) toolRootCauseClusters() actool.CoreTool {
	return roTool(rootCauseClustersToolName,
		"List conservative root-cause clusters for the current task: findings sharing a vulnerability class and either a normalized endpoint or near-identical title. "+
			"Use before report_finding and before accepting/submitting: one report per root cause, with every affected endpoint listed in that one report; "+
			"mark genuine duplicates duplicate_of the primary finding.",
		objSchema(map[string]any{
			"task_id": map[string]any{"type": "integer", "description": "optional: task id; defaults to the current task"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID int64 `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("database is unavailable"), nil
			}
			taskID := a.TaskID
			if taskID <= 0 {
				taskID = runctx.From(ctx).TaskID
			}
			if taskID <= 0 {
				return actool.Errorf("task_id is required"), nil
			}
			if runTask := runctx.From(ctx).TaskID; runTask > 0 && taskID != runTask {
				return actool.Errorf(fmt.Sprintf("task_id %d does not match the current task context %d", taskID, runTask)), nil
			}
			clusters, err := s.m.pg.ListFindingRootCauseClusters(ctx, taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"task_id": taskID, "clusters": clusters, "count": len(clusters)})
		})
}
