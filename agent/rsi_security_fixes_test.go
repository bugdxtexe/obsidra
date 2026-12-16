package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func TestRecordFactRejectsAgentVerifiedAndAllowsObservedControl(t *testing.T) {
	ts, d, task := rsiExperimentToolSet(t)
	ctx := context.Background()
	// F3: agent cannot mint verified confidence.
	raw, _ := json.Marshal(map[string]any{"summary": "agent verified attempt", "confidence": "verified"})
	res, err := ts.recordFact().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "verified") {
		t.Fatalf("verified agent fact result = isError=%v text=%s", res.IsError, res.Flatten())
	}
	var n int
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary'='agent verified attempt'`, task.ExplorationID).Scan(&n)
	if n != 0 {
		t.Fatalf("verified attempt wrote %d facts", n)
	}
	// Control: observed/inferred still works.
	raw, _ = json.Marshal(map[string]any{"summary": "agent observed control fact", "confidence": "observed", "evidence": "saw 200"})
	res, err = ts.recordFact().Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("observed control fact: err=%v res=%s", err, res.Flatten())
	}
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary'='agent observed control fact'`, task.ExplorationID).Scan(&n)
	if n != 1 {
		t.Fatalf("observed control wrote %d facts, want 1", n)
	}
	// Observed agent fact cannot override a verified fact at equal/higher rank.
	if _, err := d.RecordFactMemory(ctx, db.FactMemoryInput{ExplorationID: task.ExplorationID, Summary: "verified base", ClaimKey: "ver-base", Confidence: "verified", Origin: "operator"}); err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(map[string]any{"summary": "verified base", "confidence": "observed"})
	res, _ = ts.recordFact().Call(ctx, raw, nil)
	if !res.IsError && strings.Contains(res.Flatten(), "superseded") {
		t.Fatalf("observed agent fact superseded verified base: %s", res.Flatten())
	}
}

func TestUpsertHypothesisCarriesExperimentMetadataWithBounds(t *testing.T) {
	ts, d, task := rsiExperimentToolSet(t)
	ctx := context.Background()
	raw, _ := json.Marshal(map[string]any{
		"hypothesis": "tenant export honors boundary", "vuln_class": "idor",
		"falsifier": "foreign id returns 403", "question_key": "tenant-boundary", "predicted_outcome": "foreign export returns 200",
	})
	res, err := ts.upsertHypothesis().Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("upsert hypothesis with metadata: err=%v res=%s", err, res.Flatten())
	}
	hyps, err := d.TaskHypotheses(ctx, task.ID, 10)
	if err != nil || len(hyps) != 1 || hyps[0].Falsifier != "foreign id returns 403" || hyps[0].QuestionKey != "tenant-boundary" || hyps[0].PredictedOutcome != "foreign export returns 200" {
		t.Fatalf("hypothesis metadata = %+v err=%v", hyps, err)
	}
	// Overlong falsifier refused.
	raw, _ = json.Marshal(map[string]any{"hypothesis": "too long", "falsifier": strings.Repeat("x", 501)})
	res, err = ts.upsertHypothesis().Call(ctx, raw, nil)
	if err != nil || !res.IsError {
		t.Fatalf("overlong falsifier accepted: err=%v text=%s", err, res.Flatten())
	}
}
