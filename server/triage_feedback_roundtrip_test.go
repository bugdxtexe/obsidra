package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"obsidra/db"
)

func triageFeedbackHintsForFinding(t *testing.T, pg *db.DB, expID, findingID int64) []map[string]any {
	t.Helper()
	hints, err := pg.Exploration(expID).ListByKind(db.KindHint, 200)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, h := range hints {
		var p map[string]any
		if json.Unmarshal(h.Payload, &p) != nil {
			continue
		}
		if p["triage_feedback"] != true || fmt.Sprint(p["finding_id"]) != fmt.Sprint(findingID) {
			continue
		}
		p["_node_id"] = h.ID
		out = append(out, p)
	}
	return out
}

func TestTriageFeedbackRoundTripNeedsEvidencePrimitiveNeedsEvidence(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	expID := findingExplorationID(t, pg, f.FindingID)
	tool := s.toolSetFindingTriage()

	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "needs_evidence",
		"reason": "first pass missing control", "missing_evidence": []string{"control A"},
		"suggested_next_test": "replay control A",
	}, false)
	hints := triageFeedbackHintsForFinding(t, pg, expID, f.FindingID)
	if len(hints) != 1 {
		t.Fatalf("after needs_evidence hints = %d, want 1", len(hints))
	}
	first := hints[0]
	if first["verdict"] != db.FindingNeedsEvidence || first["disposition"] != nil {
		t.Fatalf("first feedback = %v", first)
	}
	firstKey := fmt.Sprint(first["dedup_key"])
	// Planner acts on the first suggestion; the old hint carries an acted
	// disposition. Re-entering the same verdict later must NOT reuse this hint.
	if _, err := pg.Exec(`UPDATE exploration_nodes SET payload = payload || '{"disposition":"acted"}'::jsonb WHERE id=$1`, first["_node_id"]); err != nil {
		t.Fatal(err)
	}

	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "primitive",
		"reason": "proven but not reportable", "escalation_hypothesis": "chain the primitive",
	}, false)
	hints = triageFeedbackHintsForFinding(t, pg, expID, f.FindingID)
	if len(hints) != 2 {
		t.Fatalf("after primitive hints = %d, want 2", len(hints))
	}
	primitive := hints[0]
	if primitive["verdict"] != db.FindingPrimitive || primitive["disposition"] != nil {
		t.Fatalf("primitive feedback = %v", primitive)
	}
	if fmt.Sprint(primitive["dedup_key"]) == firstKey {
		t.Fatalf("primitive reused needs_evidence dedup key: %s", firstKey)
	}

	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "needs_evidence",
		"reason": "second pass missing control B", "missing_evidence": []string{"control B"},
		"suggested_next_test": "replay control B",
	}, false)
	hints = triageFeedbackHintsForFinding(t, pg, expID, f.FindingID)
	if len(hints) != 3 {
		t.Fatalf("after returning to needs_evidence hints = %d, want 3 (round-trip must not hit the old acted key)", len(hints))
	}
	newest := hints[0]
	if newest["verdict"] != db.FindingNeedsEvidence || newest["disposition"] != nil {
		t.Fatalf("re-entry feedback did not reset to an open needs_evidence hint: %v", newest)
	}
	if fmt.Sprint(newest["dedup_key"]) == firstKey {
		t.Fatalf("needs_evidence re-entry reused the old acted dedup key: %s", firstKey)
	}
	if newest["suggested_next_test"] != "replay control B" {
		t.Fatalf("newest feedback carries stale suggestion: %v", newest["suggested_next_test"])
	}
	// The prior acted hint remains as audit history; only the newest hint is open.
	foundOld := false
	for _, h := range hints[1:] {
		if fmt.Sprint(h["_node_id"]) == fmt.Sprint(first["_node_id"]) {
			foundOld = true
			if h["disposition"] != "acted" {
				t.Fatalf("old hint disposition was reset instead of kept as audit: %v", h)
			}
		}
	}
	if !foundOld {
		t.Fatal("old acted hint disappeared from history")
	}

	// Dismissing the current feedback must update only the newest hint; the old
	// acted hint remains untouched audit history.
	workflowCall(t, ctx, s.toolDismissTriageFeedback(), map[string]any{
		"finding_id": f.FindingID, "reason": "second control is already covered",
	}, false)
	hints = triageFeedbackHintsForFinding(t, pg, expID, f.FindingID)
	if hints[0]["disposition"] != "dismissed" {
		t.Fatalf("newest feedback was not dismissed: %v", hints[0])
	}
	for _, h := range hints[1:] {
		if h["disposition"] == "dismissed" {
			t.Fatalf("dismiss updated an older hint instead of only the newest: %v", h)
		}
	}
}
