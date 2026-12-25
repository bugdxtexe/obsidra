package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"obsidra/db"
)

// triageFeedbackEntries extracts the structured triage feedback (needs_evidence /
// quarantined verdicts with the missing proof and the triager's suggested next
// test) from the task's hint nodes. Only the newest entry per finding is kept,
// and only while the finding is still in the state the feedback is about — an
// accepted, re-armed or re-triaged finding drops out automatically.
func (t *ToolSet) triageFeedbackEntries(hints []*db.Node) []map[string]any {
	if t == nil || t.ts == nil || len(hints) == 0 {
		return nil
	}
	var dbh *db.DB
	if d := t.ts.DB(); d != nil {
		dbh = d
	}
	seen := map[int64]bool{}
	var out []map[string]any
	for _, h := range hints {
		if h == nil {
			continue
		}
		var p map[string]any
		if err := json.Unmarshal(h.Payload, &p); err != nil {
			continue
		}
		if fb, _ := p["triage_feedback"].(bool); !fb {
			continue
		}
		fid := payloadInt64(p["finding_id"])
		if fid <= 0 || seen[fid] {
			continue
		}
		// The newest feedback hint for a finding owns the current triage state.
		// If it names a different verdict, do not fall back to an older hint of
		// the current verdict (that older hint may already be acted/dismissed).
		seen[fid] = true
		verdict, _ := p["verdict"].(string)
		verdict = strings.ToLower(strings.TrimSpace(verdict))
		if dbh != nil {
			f, err := dbh.GetFinding(fid)
			if err != nil || f == nil {
				continue
			}
			// Only surface feedback that still matches the finding's live state.
			if f.Status != db.FindingNeedsEvidence && f.Status != db.FindingQuarantined && f.Status != db.FindingPrimitive {
				continue
			}
			if verdict != "" && !strings.EqualFold(verdict, f.Status) {
				continue
			}
		}
		disp, _ := p["disposition"].(string)
		if strings.TrimSpace(disp) == "" {
			disp = "open"
		}
		entry := map[string]any{
			"finding_id":  fid,
			"verdict":     verdict,
			"disposition": disp,
			"text":        p["text"],
		}
		if v, _ := p["disposition_reason"].(string); strings.TrimSpace(v) != "" {
			entry["disposition_reason"] = v
		}
		if v, ok := p["disposition_intent_id"]; ok {
			entry["disposition_intent_id"] = v
		}
		if v, ok := p["missing_evidence"]; ok {
			entry["missing_evidence"] = v
		}
		if v, _ := p["suggested_next_test"].(string); strings.TrimSpace(v) != "" {
			entry["suggested_next_test"] = v
		}
		if v, _ := p["reason"].(string); strings.TrimSpace(v) != "" {
			entry["reason"] = v
		}
		if v, ok := p["evidence_version"]; ok {
			entry["evidence_version"] = v
		}
		out = append(out, entry)
	}
	return out
}

func payloadInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

// markTriageFeedbackDisposition records on the finding's triage-feedback hint
// that the planner acted on it (dispatched an intent) or dismissed it. The
// hint payload is extended in place (payload || {...}) so the original
// feedback (missing_evidence, suggested_next_test, reason) stays intact and
// graph_overview.triage_feedback shows the disposition on the next round.
func (t *ToolSet) markTriageFeedbackDisposition(findingID int64, disposition, reason string, intentID int64) error {
	if t == nil || t.ts == nil || t.ts.DB() == nil || findingID <= 0 || t.taskID <= 0 {
		return nil
	}
	fields := map[string]any{
		"disposition":    disposition,
		"disposition_at": time.Now().UTC().Format(time.RFC3339),
	}
	if strings.TrimSpace(reason) != "" {
		fields["disposition_reason"] = strings.TrimSpace(reason)
	}
	if intentID > 0 {
		fields["disposition_intent_id"] = intentID
	}
	b, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	_, err = t.ts.DB().Exec(`
UPDATE exploration_nodes SET payload = payload || $2::jsonb
WHERE id = (
  SELECT id FROM exploration_nodes
  WHERE exploration_id = (SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1)
    AND kind='hint' AND payload->>'triage_feedback'='true' AND payload->>'finding_id'=$3
  ORDER BY id DESC LIMIT 1
)`,
		t.taskID, string(b), strconv.FormatInt(findingID, 10))
	return err
}
