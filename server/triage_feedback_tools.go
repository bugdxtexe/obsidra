package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
)

// toolDismissTriageFeedback lets the planner close an open triage_feedback
// entry without dispatching an intent, recording why. Together with the
// follow_up_finding_id argument of add_intent (which marks a feedback entry
// "acted"), this makes each triager suggestion a lead the planner has to
// dispose of: a planner otherwise reads the triage feedback and dispatches
// none of the suggested next tests.
func (s *Server) toolDismissTriageFeedback() actool.CoreTool {
	return wrTool("dismiss_triage_feedback",
		"Close an open triage_feedback entry without dispatching an intent: record why the triager's suggested next test is not worth a bounded intent (already covered by a fact, out of scope, self-only, ...). Sets the feedback disposition to dismissed. Every open entry in graph_overview.triage_feedback must be resolved: either dispatch an intent with follow_up_finding_id=<finding_id> (marks it acted) or call this tool.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "standalone finding id from triage_feedback"},
			"reason":     strParam("why the suggested next test is not worth dispatching"),
		}, "finding_id", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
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
			if f.TaskID == nil || *f.TaskID <= 0 {
				return actool.Errorf(fmt.Sprintf("finding %d has no task exploration", f.ID)), nil
			}
			fields, _ := json.Marshal(map[string]any{
				"disposition":        "dismissed",
				"disposition_reason": reason,
				"disposition_at":     time.Now().UTC().Format(time.RFC3339),
			})
			res, err := s.m.pg.Exec(`
UPDATE exploration_nodes SET payload = payload || $2::jsonb
WHERE id = (
  SELECT id FROM exploration_nodes
  WHERE exploration_id = (SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1)
    AND kind='hint' AND payload->>'triage_feedback'='true' AND payload->>'finding_id'=$3
  ORDER BY id DESC LIMIT 1
)`,
				*f.TaskID, string(fields), fmt.Sprintf("%d", f.ID))
			if err != nil {
				return actool.Errorf("dismiss triage feedback: " + err.Error()), nil
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				return actool.Errorf(fmt.Sprintf("finding %d has no triage_feedback entry to dismiss", f.ID)), nil
			}
			return actool.Text(fmt.Sprintf("finding %d triage feedback dismissed: %s", f.ID, reason)), nil
		})
}

// seedPlannerTriageFeedbackTools seeds and binds the planner-only dismiss tool once.
func (s *Server) seedPlannerTriageFeedbackTools() {
	const flag = "planner_triage_feedback_dismiss_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tool := s.toolDismissTriageFeedback()
	schema, _ := json.Marshal(tool.InputSchema())
	if err := s.m.pg.SeedTool(tool.Name(), tool.Description(), schema, json.RawMessage(`["planner"]`)); err != nil {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{tool.Name()}); err != nil {
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
