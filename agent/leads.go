package agent

import (
	"encoding/json"
	"strings"

	"obsidra/db"
)

// leadFacts extracts the recorded handoff leads from the task's current facts
// that no intent has been derived from yet (derivedFrom[factID] is true when
// the fact is the source of a derived node, e.g. an intent's parent_ids).
// Workers record these as facts whose summary starts with "Handoff lead:",
// "Leads for the Planner:" or "Lead:" — the planner was reading them as
// ordinary facts among hundreds and never dispatched the family-support
// anomaly lead on task 113. Newest first, capped at 8.
func leadFacts(facts []*db.Node, derivedFrom map[int64]bool) []map[string]any {
	var out []map[string]any
	for _, n := range facts {
		if n == nil || derivedFrom[n.ID] {
			continue
		}
		var p struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		s := strings.TrimSpace(p.Summary)
		ls := strings.ToLower(s)
		if !(strings.HasPrefix(ls, "handoff lead") || strings.HasPrefix(ls, "leads for the planner") || strings.HasPrefix(ls, "lead:") || strings.HasPrefix(ls, "handoff:")) {
			continue
		}
		out = append(out, map[string]any{"fact_id": n.ID, "summary": s})
		if len(out) >= 8 {
			break
		}
	}
	return out
}
