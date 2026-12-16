package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func rsiStructuredIntentPayload(summary string, value float64, competing []int64) map[string]any {
	return map[string]any{
		"summary": summary, "vuln_class": "idor", "expected_payout_usd": 1000.0, "likelihood": 0.2, "cost_units": 1.0,
		"experiment": map[string]any{
			"expected_outcome": "cross-tenant response diff", "value_estimate_usd": value,
			"uncertainty_rationale": "whether tenant scoping is enforced on export", "falsifiers": []any{"403 on foreign id"},
			"competing_hypothesis_ids": competing, "uncertainty": 0.5, "cost_estimate_usd": 0.0,
		},
	}
}

func TestExperimentValidationAndLegacyFlagging(t *testing.T) {
	if _, err := PrepareIntentExperimentPayload(map[string]any{"summary": "probe"}, true, false); !errors.Is(err, ErrExperimentRequired) {
		t.Fatalf("planner missing experiment err = %v, want ErrExperimentRequired", err)
	}
	// Legacy (non-required) is accepted and flagged legacy_unstructured.
	legacy := map[string]any{"summary": "legacy probe"}
	exp, err := PrepareIntentExperimentPayload(legacy, false, false)
	if err != nil || exp != nil || legacy["legacy_unstructured"] != true {
		t.Fatalf("legacy payload = %#v exp=%+v err=%v", legacy, exp, err)
	}
	// Missing each required field is refused.
	base := func() map[string]any {
		return map[string]any{"experiment": map[string]any{
			"expected_outcome": "x", "value_estimate_usd": 10.0, "uncertainty_rationale": "why",
			"falsifiers": []any{"f1"}, "competing_hypothesis_ids": []any{1},
		}}
	}
	if _, err := PrepareIntentExperimentPayload(base(), true, false); err != nil {
		t.Fatalf("valid experiment refused: %v", err)
	}
	bad := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"missing expected_outcome", func(m map[string]any) { delete(m, "expected_outcome") }},
		{"missing value estimate", func(m map[string]any) { delete(m, "value_estimate_usd") }},
		{"negative value", func(m map[string]any) { m["value_estimate_usd"] = -1.0 }},
		{"missing rationale", func(m map[string]any) { delete(m, "uncertainty_rationale") }},
		{"empty falsifiers", func(m map[string]any) { m["falsifiers"] = []any{} }},
		{"empty falsifier item", func(m map[string]any) { m["falsifiers"] = []any{"  "} }},
		{"missing competing ids when alternatives exist", func(m map[string]any) { delete(m, "competing_hypothesis_ids") }},
		{"bad uncertainty", func(m map[string]any) { m["uncertainty"] = 2.0 }},
		{"negative cost", func(m map[string]any) { m["cost_estimate_usd"] = -0.1 }},
		{"bad budget", func(m map[string]any) { m["budget"] = map[string]any{"max_intents": -1} }},
	}
	for _, tc := range bad {
		payload := map[string]any{"experiment": map[string]any{
			"expected_outcome": "x", "value_estimate_usd": 10.0, "uncertainty_rationale": "why",
			"falsifiers": []any{"f1"}, "competing_hypothesis_ids": []any{1},
		}}
		tc.mutate(payload["experiment"].(map[string]any))
		alt := strings.Contains(tc.name, "alternatives")

		if _, err := PrepareIntentExperimentPayload(payload, true, alt); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
	// Invalid experiment on non-planner path is still refused (only absent is legacy).
	badLegacy := map[string]any{"experiment": map[string]any{"expected_outcome": ""}}
	if _, err := PrepareIntentExperimentPayload(badLegacy, false, false); err == nil {
		t.Fatal("malformed experiment on legacy path accepted")
	}
}

func TestVOIScoringDistinguishingPowerAndFrontierOrdering(t *testing.T) {
	if DistinguishingPower(0) != 0 || DistinguishingPower(1) != 0.3155 || DistinguishingPower(8) != 1 {
		t.Fatalf("distinguishing power = %v %v %v", DistinguishingPower(0), DistinguishingPower(1), DistinguishingPower(8))
	}
	// Same EV inputs; structured VOI must outrank EV-only legacy.
	evLegacy := IntentValueOf(IntentValueInput{Class: "idor", PayoutUSD: 1000, Likelihood: 0.2, Cost: 1})
	if evLegacy.VOIScore != 0 || evLegacy.DistinguishingPower != 0 || evLegacy.TotalScore != evLegacy.Score {
		t.Fatalf("legacy EV value = %+v", evLegacy)
	}
	structured := IntentValueOf(IntentValueInput{Class: "idor", PayoutUSD: 1000, Likelihood: 0.2, Cost: 1, VOI: &VOIInput{ValueEstimateUSD: 1000, Uncertainty: 0.5, CompetingHypotheses: 3}})
	if structured.Score != evLegacy.Score || structured.DistinguishingPower <= 0 || structured.VOIScore <= 0 || structured.TotalScore != evLegacy.Score+structured.VOIScore {
		t.Fatalf("structured value = %+v legacy=%+v", structured, evLegacy)
	}
	if structured.VOIScore != 315.46 || structured.TotalScore != 515.46 {
		t.Fatalf("VOI math = %+v", structured)
	}
	// Deterministic repeated computation.
	if again := IntentValueOf(IntentValueInput{Class: "idor", PayoutUSD: 1000, Likelihood: 0.2, Cost: 1, VOI: &VOIInput{ValueEstimateUSD: 1000, Uncertainty: 0.5, CompetingHypotheses: 3}}); again.TotalScore != structured.TotalScore {
		t.Fatalf("VOI not deterministic: %+v vs %+v", again, structured)
	}

	d := openScratchDB(t, "_rsi_voi_frontier_it")
	task, err := d.CreateTask("voi frontier", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	// Add legacy first then structured; frontier must put structured first by total score.
	legacyID, err := store.AddIntent(map[string]any{"summary": "legacy ev-only probe", "vuln_class": "idor", "expected_payout_usd": 1000.0, "likelihood": 0.2, "cost_units": 1.0}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("legacy intent: %v", err)
	}
	structuredID, err := store.AddIntent(rsiStructuredIntentPayload("structured voi probe", 1000, []int64{1, 2, 3}), 5, nil, "planner")
	if err != nil {
		t.Fatalf("structured intent: %v", err)
	}
	legacyNode, _ := store.GetNode(legacyID)
	if legacyNode == nil {
		t.Fatal("legacy intent missing")
	}
	var legacyPayload map[string]any
	_ = json.Unmarshal(legacyNode.Payload, &legacyPayload)
	if legacyPayload["legacy_unstructured"] != true {
		t.Fatalf("legacy intent not flagged: %v", legacyPayload)
	}
	var legacyVOI float64
	if err := d.QueryRow(`SELECT voi_score FROM exploration_nodes WHERE id=$1`, legacyID).Scan(&legacyVOI); err != nil || legacyVOI != 0 {
		t.Fatalf("legacy voi_score=%v err=%v", legacyVOI, err)
	}
	var sVOI float64
	if err := d.QueryRow(`SELECT voi_score FROM exploration_nodes WHERE id=$1`, structuredID).Scan(&sVOI); err != nil || sVOI != 315.46 {
		t.Fatalf("structured voi_score=%v err=%v", sVOI, err)
	}
	sNode, _ := store.GetNode(structuredID)
	var sPayload map[string]any
	_ = json.Unmarshal(sNode.Payload, &sPayload)
	ev, _ := sPayload["ev"].(map[string]any)
	if ev == nil || ev["voi_score"].(float64) != 315.46 || ev["distinguishing_power"].(float64) != 0.6309 || ev["total_score"].(float64) != 515.46 {
		t.Fatalf("structured ev payload = %#v", ev)
	}
	frontier, err := store.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(frontier) != 2 || frontier[0].ID != structuredID || frontier[1].ID != legacyID {
		t.Fatalf("frontier order = %+v", frontier)
	}
	// Tie fallback: equal total score falls back to ev_score DESC, priority DESC, id ASC.
	tieA, err := store.AddIntent(rsiStructuredIntentPayload("tie probe A", 0, []int64{1}), 9, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	tieB, err := store.AddIntent(rsiStructuredIntentPayload("tie probe B", 0, []int64{1}), 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	frontier, _ = store.Frontier(10)
	order := map[int64]int{}
	for i, n := range frontier {
		order[n.ID] = i
	}
	if order[tieA] > order[tieB] {
		t.Fatalf("tie fallback priority DESC violated: A=%d B=%d frontier=%+v", order[tieA], order[tieB], frontier)
	}
}

func TestExperimentOutcomeSettlementAndCalibration(t *testing.T) {
	d := openScratchDB(t, "_rsi_experiment_outcome_it")
	ctx := context.Background()
	task, err := d.CreateTask("outcome test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	// Hypothesis experiment metadata columns round-trip.
	hypID, err := d.ProposeHypothesis(ctx, Hypothesis{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "idor", ClaimSummary: "export honors tenant boundary",
		Confidence: 0.6, Falsifier: "foreign id returns 403", QuestionKey: "tenant-boundary", PredictedOutcome: "foreign export returns 200",
	})
	if err != nil {
		t.Fatalf("propose hypothesis: %v", err)
	}
	h, err := d.GetHypothesis(ctx, hypID)
	if err != nil || h.Falsifier != "foreign id returns 403" || h.QuestionKey != "tenant-boundary" || h.PredictedOutcome != "foreign export returns 200" {
		t.Fatalf("hypothesis fields = %+v err=%v", h, err)
	}
	hyps, err := d.TaskHypotheses(ctx, task.ID, 10)
	if err != nil || len(hyps) != 1 || hyps[0].QuestionKey != "tenant-boundary" {
		t.Fatalf("task hypotheses = %+v err=%v", hyps, err)
	}

	payload := rsiStructuredIntentPayload("tenant export idor experiment", 1000, []int64{hypID})
	payload["hypothesis_id"] = hypID
	intentID, err := store.AddIntent(payload, 5, nil, "planner")
	if err != nil {
		t.Fatalf("add structured intent: %v", err)
	}
	// Simulate terminal resolution via SetNodeState -> automatic settlement.
	if err := store.SetNodeState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	out, err := d.GetExperimentOutcome(ctx, intentID)
	if err != nil || out == nil {
		t.Fatalf("outcome after done = %+v err=%v", out, err)
	}
	if out.Status != "settled" || out.SettledAt == nil || out.TaskID != task.ID || out.IntentID != intentID {
		t.Fatalf("outcome row = %+v", out)
	}
	if out.ExpectedValue != 200 || out.VOIScore != 157.73 || out.ActualCostUSD != 0 {
		t.Fatalf("outcome scores = %+v", out)
	}
	if len(out.HypothesisIDs) != 1 || out.HypothesisIDs[0] != hypID {
		t.Fatalf("outcome hypothesis ids = %+v", out.HypothesisIDs)
	}
	// EV likelihood was 0.2; done == success 1 -> residual 0.8.
	if out.CalibrationSignal != 0.8 {
		t.Fatalf("calibration signal = %v, want 0.8", out.CalibrationSignal)
	}
	// Expected snapshot includes falsifiers and expected outcome.
	var expSnap map[string]any
	if err := json.Unmarshal(out.ExpectedOutcome, &expSnap); err != nil || expSnap["expected_outcome"] != "cross-tenant response diff" {
		t.Fatalf("expected snapshot = %s err=%v", out.ExpectedOutcome, err)
	}
	// Idempotent settlement: explicit call updates rather than duplicating.
	actualCost := 1.25
	out2, err := d.SettleExperimentOutcome(ctx, intentID, map[string]any{"state": "done", "success": true, "note": "replay"}, &actualCost)
	if err != nil {
		t.Fatal(err)
	}
	if out2.ID != out.ID || out2.ActualCostUSD != 1.25 || !strings.Contains(string(out2.ActualOutcome), "replay") {
		t.Fatalf("idempotent outcome = %+v", out2)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM rsi_experiment_outcomes WHERE intent_id=$1`, intentID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("outcome rows = %d err=%v", n, err)
	}
	list, hasMore, err := d.ListExperimentOutcomes(ctx, ExperimentOutcomeFilter{TaskID: task.ID, Status: "settled"}, 10, 0)
	if err != nil || len(list) != 1 || hasMore || list[0].ID != out.ID {
		t.Fatalf("list outcomes = %+v hasMore=%v err=%v", list, hasMore, err)
	}
	// Intent view detail includes experiment + outcome.
	detail, err := d.GetExperimentIntentDetail(ctx, intentID)
	if err != nil || detail == nil || detail.VOIScore != 157.73 || detail.Experiment == nil || detail.Outcome == nil {
		t.Fatalf("experiment detail = %+v err=%v", detail, err)
	}
	// Blocked outcome settles with zero success and releases reserved budget.
	blockedPayload := rsiStructuredIntentPayload("blocked experiment", 50, []int64{hypID})
	blockedPayload["experiment"].(map[string]any)["cost_estimate_usd"] = 0.5
	blockedID, err := store.AddIntent(blockedPayload, 5, nil, "planner")
	if err != nil {
		t.Fatalf("add blocked experiment: %v", err)
	}
	if err := store.SetNodeState(blockedID, "blocked"); err != nil {
		t.Fatal(err)
	}
	bout, _ := d.GetExperimentOutcome(ctx, blockedID)
	if bout == nil || bout.CalibrationSignal != -0.2 {
		t.Fatalf("blocked outcome = %+v", bout)
	}
	_ = time.Now
}
