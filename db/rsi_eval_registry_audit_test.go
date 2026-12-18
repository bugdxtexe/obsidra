package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// newRegistryShadowCandidate creates a benchmarked candidate in shadow state
// with no evaluation yet. Each test uses its own scratch DB and target so the
// append-only strategy tables cannot leak state between cases.
func newRegistryShadowCandidate(t *testing.T, d *DB, label string) (int64, string) {
	t.Helper()
	ctx := context.Background()
	prefix := fmt.Sprintf("rsi-eval-registry-%s-%d", label, time.Now().UnixNano())
	target := "tool-guidance:" + prefix
	patch := json.RawMessage(`{"kind":"tool-guidance","text":"candidate-bound test guidance ` + label + `"}`)
	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "registry " + label, Target: target, Hypothesis: "fixture runner must not authorize strategy changes",
		Patch: patch, CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusBenchmarked, "operator", "benchmarked"); err != nil {
		t.Fatal(err)
	}
	run := rsiRecordTestBenchmarkRun(t, d, cid, "bench:registry-"+label+"-"+fmt.Sprint(time.Now().UnixNano()))
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["`+run.RunKey+`"]`), "benchmark selected"); err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusShadow, "operator", "shadow"); err != nil {
		t.Fatal(err)
	}
	return cid, target
}

func completeRegistryEvaluation(t *testing.T, d *DB, candidateID int64, evaluator, suiteVersion, fixtureVersion string) ShadowEvaluation {
	t.Helper()
	ctx := context.Background()
	ev, err := d.CreateShadowEvaluation(ctx, ShadowEvaluationInput{
		CandidateID: candidateID, Evaluator: evaluator,
		SuiteKey: "rsi-fixture-suite", SuiteVersion: suiteVersion, FixtureVersion: fixtureVersion,
		BaselineVersion: "builtin", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("create %s evaluation: %v", evaluator, err)
	}
	done, err := d.CompleteShadowEvaluation(ctx, ev.ID, ShadowEvalCompleted, BenchmarkVerdictImproved,
		rsiValidBenchmarkMetricsJSON(t, BenchmarkVerdictImproved),
		json.RawMessage(`{"evaluator_version":"`+evaluator+`"}`), "", "operator")
	if err != nil {
		t.Fatalf("complete %s evaluation: %v", evaluator, err)
	}
	return done
}

// R-02: fixture-runner/1 evaluates a static transcript and is a mechanics
// smoke test, not candidate-bound efficacy evidence. Even a completed
// "improved" fixture verdict with an operator note must not promote a strategy.
func TestFixtureRunnerEvaluationCannotJustifyPromotion(t *testing.T) {
	d := openScratchDB(t, "_rsi_eval_registry_explicit_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)
	cid, target := newRegistryShadowCandidate(t, d, "fixture-only")
	fixture := completeRegistryEvaluation(t, d, cid, "fixture-runner/1", "2026-12-16.1", "fixture-2026-12-16.1")

	res, err := d.TransitionStrategyCandidateWithOptions(ctx, cid, CandidateStatusPromoted, "operator",
		"explicit operator override of synthetic smoke evaluation", CandidateTransitionOptions{EvaluationID: fixture.ID})
	if err == nil {
		t.Fatalf("fixture-runner/1 synthetic evaluation authorized promotion: status=%s activation=%+v", res.Status, res.Activation)
	}
	if !errors.Is(err, ErrPromotionEvaluationRequired) {
		t.Fatalf("fixture promotion error = %v, want ErrPromotionEvaluationRequired", err)
	}
	if !strings.Contains(err.Error(), "fixture-runner/1") || !strings.Contains(strings.ToLower(err.Error()), "synthetic") {
		t.Fatalf("fixture promotion error = %q, want explicit synthetic/evaluator explanation", err.Error())
	}
	cand, err := d.GetStrategyCandidate(ctx, cid)
	if err != nil || cand.Status != CandidateStatusShadow {
		t.Fatalf("candidate after refused synthetic promotion = %+v err=%v, want shadow", cand, err)
	}
	active, err := d.ResolveActiveStrategy(ctx, target)
	if err != nil || active != nil {
		t.Fatalf("active after refused synthetic promotion = %+v err=%v, want builtin nil", active, err)
	}
	var versions int
	if err := d.QueryRow(`SELECT count(*) FROM rsi_strategy_versions WHERE target=$1`, target).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if versions != 0 {
		t.Fatalf("refused synthetic promotion created %d strategy versions", versions)
	}
}

// The default promotion path must not pick the latest completed row blindly:
// a later synthetic fixture smoke run cannot mask an earlier candidate-bound
// report that is registered strategy evidence.
func TestPromotionDefaultSelectionSkipsLaterSyntheticFixtureEvaluation(t *testing.T) {
	d := openScratchDB(t, "_rsi_eval_registry_selection_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)
	cid, target := newRegistryShadowCandidate(t, d, "selection")
	bound := completeRegistryEvaluation(t, d, cid, "bench-report-import/1", "imported", "imported")
	fixture := completeRegistryEvaluation(t, d, cid, "fixture-runner/1", "2026-12-16.1", "fixture-2026-12-16.1")
	if bound.ID >= fixture.ID {
		t.Fatalf("fixture evaluation id %d is not newer than bound report id %d", fixture.ID, bound.ID)
	}

	res, err := d.TransitionStrategyCandidateWithOptions(ctx, cid, CandidateStatusPromoted, "operator",
		"promote the candidate-bound report", CandidateTransitionOptions{})
	if err != nil {
		t.Fatalf("promotion with earlier candidate-bound evaluation failed after a later synthetic run: %v", err)
	}
	if res.Activation == nil || res.Activation.EvaluationID == nil {
		t.Fatalf("promotion activation = %+v, want candidate-bound evaluation provenance", res.Activation)
	}
	if got := *res.Activation.EvaluationID; got != bound.ID {
		t.Fatalf("promotion used evaluation #%d, want earlier candidate-bound evaluation #%d (not synthetic #%d)", got, bound.ID, fixture.ID)
	}
	active, err := d.ResolveActiveStrategy(ctx, target)
	if err != nil || active == nil || active.CandidateID == nil || *active.CandidateID != cid {
		t.Fatalf("active strategy after promotion = %+v err=%v", active, err)
	}
}
