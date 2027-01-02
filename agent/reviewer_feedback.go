package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra-sdk/transcript"
	"obsidra/db"
	"obsidra/runctx"
)

// reviewer_feedback delivers reviewer/triager decisions on this task's
// findings once per reporting session (and again only when the verdict
// changes). It mirrors the "decisions a person made ... use them to calibrate"
// loop without weakening Obsidra's autonomous triager: the triager still owns
// the finding status, while the reporting session gets the verdict and reason
// exactly once.
func (t *ToolSet) reviewerFeedbackTool() actool.CoreTool {
	return t.readExpTool("reviewer_feedback",
		"Read reviewer/triager decisions on this task's findings (status, reason, missing evidence, verification note). Each decision is delivered once per session; a new verdict or triage timestamp produces a new item. Use it to calibrate: do not re-report a dismissed candidate unless new_information answers the stated reason.",
		obj(map[string]any{
			"limit":        intp("maximum feedback items (default 20, max 100)"),
			"include_seen": map[string]any{"type": "boolean", "description": "include already-delivered items with seen=true"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit       int  `json:"limit"`
				IncludeSeen bool `json:"include_seen"`
			}
			_ = json.Unmarshal(in, &a)
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("reviewer_feedback needs a task-bound exploration store and task id"), nil
			}
			unlock := lockTaskMutation("reviewer_feedback", t.taskID)
			defer unlock()
			limit := a.Limit
			if limit <= 0 {
				limit = 20
			}
			if limit > 100 {
				limit = 100
			}
			session := strings.TrimSpace(transcript.SessionIDFrom(ctx))
			if session == "" {
				session = strings.TrimSpace(runctx.From(ctx).SessionID)
			}
			if session == "" {
				session = "worker:" + t.worker
			}
			seenKeys := map[string]bool{}
			for _, n := range t.allNodesOfKind(db.KindFact) {
				var p struct {
					Subtype     string `json:"subtype"`
					FeedbackKey string `json:"feedback_key"`
					Session     string `json:"session"`
				}
				if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != "reviewer_feedback_seen" || p.Session != session {
					continue
				}
				if p.FeedbackKey != "" {
					seenKeys[p.FeedbackKey] = true
				}
			}
			rows, err := t.ts.DB().QueryContext(ctx, `
SELECT id, COALESCE(name,''), COALESCE(vulnclass,''), COALESCE(severity,''), COALESCE(status,''),
       COALESCE(triage_actor,''), COALESCE(to_char(triage_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),''),
       COALESCE(acceptance_reason,''), COALESCE(missing_evidence::text,'[]'), COALESCE(verification_note,'')
FROM findings
WHERE task_id=$1 AND status <> 'pending' AND (triage_at IS NOT NULL OR status IN ('confirmed','false_positive','ignored','duplicate','risk_accepted','quarantined','needs_evidence','needs_review','primitive'))
ORDER BY triage_at DESC NULLS LAST, id DESC`, t.taskID)
			if err != nil {
				return actool.Errorf("reviewer_feedback query failed: " + err.Error()), nil
			}
			defer rows.Close()
			items := make([]map[string]any, 0, limit)
			delivered := make([]map[string]any, 0, limit)
			for rows.Next() {
				var id int64
				var name, class, sev, status, actor, triageAt, reason, missingRaw, verification string
				if err := rows.Scan(&id, &name, &class, &sev, &status, &actor, &triageAt, &reason, &missingRaw, &verification); err != nil {
					return actool.Errorf("reviewer_feedback scan failed: " + err.Error()), nil
				}
				key := fmt.Sprintf("%d:%s:%s", id, status, triageAt)
				seen := seenKeys[key]
				if seen && !a.IncludeSeen {
					continue
				}
				var missing []string
				_ = json.Unmarshal([]byte(missingRaw), &missing)
				item := map[string]any{
					"finding_id": id, "name": name, "vulnclass": class, "severity": sev,
					"status": status, "triage_actor": actor, "triage_at": triageAt,
					"acceptance_reason": reason, "missing_evidence": missing,
					"verification_note": verification, "feedback_key": key, "seen": seen,
				}
				items = append(items, item)
				if !seen {
					delivered = append(delivered, map[string]any{"feedback_key": key, "finding_id": id, "status": status})
				}
				if len(items) >= limit {
					break
				}
			}
			if err := rows.Err(); err != nil {
				return actool.Errorf("reviewer_feedback rows failed: " + err.Error()), nil
			}
			var markErrors []string
			marked := 0
			for _, d := range delivered {
				payload := map[string]any{
					"subtype":      "reviewer_feedback_seen",
					"feedback_key": d["feedback_key"],
					"finding_id":   d["finding_id"],
					"status":       d["status"],
					"session":      session,
					"summary":      fmt.Sprintf("reviewer feedback delivered for finding #%v (%v)", d["finding_id"], d["status"]),
				}
				if _, err := t.ts.AddNode(db.KindFact, payload, 3, "confirmed", t.worker, nil); err != nil {
					markErrors = append(markErrors, fmt.Sprintf("finding #%v: %v", d["finding_id"], err))
					continue
				}
				marked++
			}
			out := map[string]any{"items": items, "delivered": len(delivered), "marked": marked, "session": session}
			if len(markErrors) > 0 {
				out["mark_error"] = strings.Join(markErrors, "; ")
			}
			return jsonResult(out)
		})
}
