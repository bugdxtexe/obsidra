package server

import (
	"context"
	"encoding/json"
	"testing"
)

func decodeReadiness(t *testing.T, raw string) SubmissionReadinessResult {
	t.Helper()
	var out SubmissionReadinessResult
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("readiness JSON: %v (%s)", err, raw)
	}
	return out
}

func TestCheckSubmissionReadinessAcceptsAllEvaluateInputs(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	cases := []struct {
		name       string
		input      map[string]any
		wantReason string
	}{
		{
			name: "pure dos", wantReason: "pure_dos_rejected",
			input: map[string]any{"pure_dos": true},
		},
		{
			name: "self-only state", wantReason: "self_only_state_no_downstream_consumer",
			input: map[string]any{"self_only_state": true},
		},
		{
			name: "session swap below floor", wantReason: "session_swap_below_researcher_floor",
			input: map[string]any{"session_swap": true},
		},
		{
			name: "intended behavior", wantReason: "intended_behavior",
			input: map[string]any{"business_intent": "intended_behavior"},
		},
		{
			name: "unreachable prerequisite", wantReason: "prerequisite_not_reachable",
			input: map[string]any{"prerequisite_ledger": []map[string]any{
				{"prerequisite": "victim UUID", "status": "not_reachable"},
			}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{"finding_id": f.FindingID}
			for k, v := range tc.input {
				args[k] = v
			}
			res := decodeReadiness(t, workflowCall(t, ctx, s.toolCheckSubmissionReadiness(), args, false))
			if res.Verdict != ReadinessNo || res.FloorReason != tc.wantReason {
				t.Fatalf("readiness = %+v, want NO / %s", res, tc.wantReason)
			}
		})
	}
}

func TestSetFindingTriagePersistsReadinessInputsForCheckTool(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id":      f.FindingID,
		"status":          "needs_evidence",
		"reason":          "business intent unresolved",
		"business_intent": "intended_behavior",
		"prerequisite_ledger": []map[string]any{
			{"prerequisite": "victim UUID", "acquisition_step": "enumerable", "status": "reachable"},
		},
	}, false)
	stored := s.loadFindingReadinessInputs(f.FindingID)
	if stored.BusinessIntent != "intended_behavior" || len(stored.Prerequisites) != 1 || stored.Prerequisites[0].Status != "reachable" {
		t.Fatalf("persisted readiness inputs = %+v", stored)
	}
	res := decodeReadiness(t, workflowCall(t, ctx, s.toolCheckSubmissionReadiness(), map[string]any{"finding_id": f.FindingID}, false))
	if res.Verdict != ReadinessNo || res.FloorReason != "intended_behavior" {
		t.Fatalf("check without args did not reuse persisted business_intent: %+v", res)
	}

	workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID,
		"status":     "primitive",
		"reason":     "availability-only primitive",
		"pure_dos":   true,
	}, false)
	res = decodeReadiness(t, workflowCall(t, ctx, s.toolCheckSubmissionReadiness(), map[string]any{"finding_id": f.FindingID}, false))
	if res.Verdict != ReadinessNo || res.FloorReason != "pure_dos_rejected" {
		t.Fatalf("check without args did not reuse persisted pure_dos: %+v", res)
	}

	overrideCases := []struct {
		name       string
		input      map[string]any
		wantReason string
	}{
		{"self-only override", map[string]any{"pure_dos": false, "self_only_state": true}, "self_only_state_no_downstream_consumer"},
		{"session swap override", map[string]any{"pure_dos": false, "self_only_state": false, "session_swap": true}, "session_swap_below_researcher_floor"},
		{"prerequisite override", map[string]any{"pure_dos": false, "prerequisite_ledger": []map[string]any{{"prerequisite": "victim token", "status": "not_reachable"}}}, "prerequisite_not_reachable"},
		{"business intent override", map[string]any{"pure_dos": false, "prerequisite_ledger": []map[string]any{}, "business_intent": "intended_behavior"}, "intended_behavior"},
	}
	for _, tc := range overrideCases {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{"finding_id": f.FindingID}
			for k, v := range tc.input {
				args[k] = v
			}
			res := decodeReadiness(t, workflowCall(t, ctx, s.toolCheckSubmissionReadiness(), args, false))
			if res.Verdict != ReadinessNo || res.FloorReason != tc.wantReason {
				t.Fatalf("override readiness = %+v, want NO / %s", res, tc.wantReason)
			}
		})
	}
}
