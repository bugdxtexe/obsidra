package agent

import (
	"encoding/json"
	"strings"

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
		verdict, _ := p["verdict"].(string)
		verdict = strings.ToLower(strings.TrimSpace(verdict))
		if dbh != nil {
			f, err := dbh.GetFinding(fid)
			if err != nil || f == nil {
				continue
			}
			// Only surface feedback that still matches the finding's live state.
			if f.Status != db.FindingNeedsEvidence && f.Status != db.FindingQuarantined {
				continue
			}
			if verdict != "" && !strings.EqualFold(verdict, f.Status) {
				continue
			}
		}
		seen[fid] = true
		entry := map[string]any{
			"finding_id": fid,
			"verdict":    verdict,
			"text":       p["text"],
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
