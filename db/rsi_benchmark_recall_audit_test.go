package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"obsidra/bench"
)

func auditBenchmarkValidMetrics(t *testing.T) json.RawMessage {
	t.Helper()
	flat := map[string]any{
		"vulnerability_recall": 0.9, "baseline_vulnerability_recall": 0.5,
		"evidence_recall": 0.9, "baseline_evidence_recall": 0.5,
		"precision": 0.95, "baseline_precision": 0.9,
		"acceptance_rate": 1, "baseline_acceptance_rate": 0.833333,
		"false_positive_rate": 0, "baseline_false_positive_rate": 0.1,
		"samples":  map[string]any{"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6, "verified_findings": 3},
		"failures": map[string]any{"baseline": 1, "candidate": 0}, "regressions": []any{},
	}
	raw, err := json.Marshal(flat)
	if err != nil {
		t.Fatal(err)
	}
	norm, err := bench.ValidateBenchmarkMetrics(BenchmarkVerdictImproved, raw, nil)
	if err != nil {
		t.Fatalf("audit benchmark fixture metrics invalid: %v", err)
	}
	out, err := json.Marshal(norm)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// R-09: benchmark registry evidence must pass the same metrics/verdict/count
// validation and registered-evaluator gate as imported shadow evidence.
func TestAuditR09BenchmarkRegistryValidatesMetricsAndEvaluator(t *testing.T) {
	d := openScratchDB(t, "_rsi_r09_metrics_it")
	ctx := context.Background()
	root := rsiTestArtifactRoot(t)
	ref, sha := rsiWriteTestArtifact(t, root, "reports/r09.json", `{"fixture":"r09"}`)
	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{Title: "r09-candidate", Target: "planner-prompt", Hypothesis: "R-09 registry fixture", CreatedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	cand, err := d.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := StrategyArtifactDigest(cand.Patch)
	if err != nil {
		t.Fatal(err)
	}
	base := BenchmarkRunInput{
		RunKey: "bench:r09-base", Target: "planner-prompt", SubjectKind: BenchmarkSubjectCandidate, CandidateID: &cid,
		SubjectVersion: "v1", SubjectSHA256: digest, Evaluator: ShadowEvaluatorBenchReportImport,
		SuiteKey: "rsi-fixture-suite", SuiteVersion: "1.0", FixtureVersion: "fx-1.0", BaselineVersion: "builtin",
		ResultSummary: "R-09 fixture run", Verdict: BenchmarkVerdictImproved, Status: BenchmarkStatusCompleted,
		ArtifactRef: ref, ArtifactSHA256: sha, CreatedBy: "operator",
	}
	validMetrics := auditBenchmarkValidMetrics(t)
	badMetrics := []struct {
		name string
		fn   func(*BenchmarkRunInput)
	}{
		{"contradictory improved verdict", func(in *BenchmarkRunInput) {
			var m bench.NormalizedBenchmarkMetrics
			if err := json.Unmarshal(validMetrics, &m); err != nil {
				t.Fatal(err)
			}
			m.Candidate["vulnerability_recall"] = 0.1
			m.Candidate["evidence_recall"] = 0.1
			m.Delta["vulnerability_recall"] = -0.4
			m.Delta["evidence_recall"] = -0.4
			m.Samples["verified_findings"] = 1
			raw, _ := json.Marshal(m)
			in.Metrics = raw
		}},
		{"candidate metrics without baseline", func(in *BenchmarkRunInput) {
			in.Metrics = json.RawMessage(`{"vulnerability_recall":0.9,"evidence_recall":0.9,"precision":0.9,"acceptance_rate":1,"false_positive_rate":0,"samples":{"cases":6},"failures":{"candidate":0},"regressions":[]}`)
		}},
		{"unknown regression severity", func(in *BenchmarkRunInput) {
			var m map[string]any
			if err := json.Unmarshal(validMetrics, &m); err != nil {
				t.Fatal(err)
			}
			m["regressions"] = []any{map[string]any{"metric": "acceptance_rate", "baseline": 0.8, "candidate": 0.9, "threshold": 0.05, "severity": "mystery"}}
			raw, _ := json.Marshal(m)
			in.Metrics = raw
		}},
		{"sample counts inconsistent", func(in *BenchmarkRunInput) {
			var m map[string]any
			if err := json.Unmarshal(validMetrics, &m); err != nil {
				t.Fatal(err)
			}
			m["samples"] = map[string]any{"cases": 6, "positive": 3, "negative": 2, "control": 2, "verified_findings": 3}
			raw, _ := json.Marshal(m)
			in.Metrics = raw
		}},
	}
	for i, tc := range badMetrics {
		in := base
		in.RunKey = "bench:r09-bad-" + string(rune('a'+i))
		tc.fn(&in)
		if _, err := d.RecordBenchmarkRun(ctx, in); !errors.Is(err, ErrInvalidBenchmarkRun) {
			t.Fatalf("R-09 %s: err=%v, want ErrInvalidBenchmarkRun", tc.name, err)
		}
	}

	// A structurally valid run from an unregistered evaluator may be recorded
	// for diagnostics, but must never verify as candidate-bound strategy evidence.
	unregistered := base
	unregistered.RunKey = "bench:r09-unregistered"
	unregistered.Evaluator = "fixture-runner/1"
	unregistered.Metrics = validMetrics
	unregRun, err := d.RecordBenchmarkRun(ctx, unregistered)
	if err != nil {
		t.Fatalf("record diagnostic unregistered run: %v", err)
	}
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["`+unregRun.RunKey+`"]`), "unregistered evidence"); err != nil {
		t.Fatal(err)
	}
	cand, _ = d.GetStrategyCandidate(ctx, cid)
	verif, err := d.VerifyCandidateBenchmarkRefs(ctx, cand)
	if err != nil {
		t.Fatalf("verify unregistered: %v", err)
	}
	if verif.Evidence.Verified || len(verif.Errors) == 0 {
		t.Fatalf("R-09 unregistered evaluator verified: %+v", verif)
	}
	found := false
	for _, e := range verif.Errors {
		if strings.Contains(strings.ToLower(e), "registered") || strings.Contains(strings.ToLower(e), "unregistered") {
			found = true
		}
	}
	if !found {
		t.Fatalf("R-09 unregistered evaluator refusal reasons = %v", verif.Errors)
	}

	// The registered evaluator with validated metrics verifies successfully.
	registered := base
	registered.RunKey = "bench:r09-registered"
	registered.Metrics = validMetrics
	if _, err := d.RecordBenchmarkRun(ctx, registered); err != nil {
		t.Fatalf("record registered run: %v", err)
	}
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["`+registered.RunKey+`"]`), "registered evidence"); err != nil {
		t.Fatal(err)
	}
	cand, _ = d.GetStrategyCandidate(ctx, cid)
	verif, err = d.VerifyCandidateBenchmarkRefs(ctx, cand)
	if err != nil {
		t.Fatalf("verify registered: %v", err)
	}
	if !verif.Evidence.Verified || len(verif.Errors) != 0 {
		t.Fatalf("R-09 registered validated run refused: %+v", verif)
	}
}
