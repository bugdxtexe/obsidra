package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "obsidra-sdk/tool"

	"obsidra/db"
)

// recordBlindspot lets workers/planners explicitly queue a memory gap into the
// deduped operator-visible blindspot queue (never silently dropped).
func (t *ToolSet) recordBlindspot() actool.CoreTool {
	return t.writeExpTool("record_blindspot",
		"Record a durable memory gap/blindspot for operator review (deduped by scope+category+summary; repeated reports increment occurrences). Use for missing evidence, unresolved contradictions, or an unexplored gap you cannot close in this task. This is NOT a finding and does not change task state.",
		obj(map[string]any{
			"summary":  str("one-line blindspot summary (required)"),
			"category": map[string]any{"type": "string", "enum": []string{"gap", "unknown", "contradiction", "missing_evidence", "other"}, "description": "blindspot category (default gap)"},
			"detail":   str("optional explanation/details"),
			"evidence": map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "optional citations/refs (redacted)"},
			"source":   map[string]any{"type": "string", "enum": []string{"planner", "reviewer", "worker", "dreamer", "operator", "conflict", "edge"}, "description": "ignored legacy hint; provenance is derived from the calling agent role (F-L13), never from model-supplied text"},
		}, "summary"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Summary  string          `json:"summary"`
				Category string          `json:"category"`
				Detail   string          `json:"detail"`
				Evidence json.RawMessage `json:"evidence"`
				Source   string          `json:"source"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Text(`{"error":"invalid JSON"}`), nil
			}
			if strings.TrimSpace(a.Summary) == "" {
				return actool.Text(`{"error":"summary is required"}`), nil
			}
			if t.ts == nil || t.ts.DB() == nil {
				return actool.Text(`{"error":"no database configured"}`), nil
			}
			// F-L13: provenance comes from the calling run's role, never from the
			// model-supplied source field (spoofing operator/dreamer is ignored and a
			// worker report is recorded truthfully as worker, no longer rewritten to
			// planner).
			src := blindspotSourceForActor(t.worker)
			b, created, err := t.ts.DB().UpsertBlindspot(ctx, db.BlindspotInput{
				TaskID: t.taskID, ExplorationID: t.ts.ID(), Source: src, Category: strings.TrimSpace(a.Category),
				Summary: strings.TrimSpace(a.Summary), Detail: strings.TrimSpace(a.Detail), Evidence: a.Evidence, Actor: t.worker,
			})
			if err != nil {
				return actool.Text(`{"error":` + jsonString(err.Error()) + `}`), nil
			}
			out, _ := json.Marshal(map[string]any{"id": b.ID, "occurrences": b.Occurrences, "status": b.Status, "created": created, "dedupe_key": b.DedupeKey})
			return actool.Text(string(out)), nil
		})
}

// blindspotSourceForActor derives blindspot provenance from the calling agent
// role. executing workers (work#N or any other non-privileged agent) are
// recorded as worker; planners/reviewers by role; the owner-facing human/main
// agent as operator.
func blindspotSourceForActor(actor string) string {
	switch strings.ToLower(strings.TrimSpace(actor)) {
	case "":
		return db.BlindspotSourcePlanner
	case "planner":
		return db.BlindspotSourcePlanner
	case "reviewer":
		return db.BlindspotSourceReviewer
	case "human", "owner", "operator", "mainagent", "main":
		return db.BlindspotSourceOperator
	default:
		return db.BlindspotSourceWorker
	}
}
