package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Helpers shared by RSI benchmark/evaluation tests. They create synthetic
// artifacts under a temp root and point OBSIDRA_RSI_ARTIFACT_ROOTS at it so
// path containment validation works without writing into the repository.

func rsiTestArtifactRoot(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", dir)
	return dir
}

func rsiWriteTestArtifact(t *testing.T, root, name, content string) (ref, digest string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir artifact dir: %v", err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write artifact: %v", err)
	}
	sum := sha256.Sum256([]byte(content))
	return name, hex.EncodeToString(sum[:])
}

// rsiRecordTestEvaluation records a completed synthetic shadow evaluation for a
// candidate. Verdict controls promotion eligibility (improved/equivalent are
// eligible; regressed/blocked are not).
func rsiRecordTestEvaluation(t *testing.T, d *DB, candidateID int64, verdict string) ShadowEvaluation {
	t.Helper()
	ctx := context.Background()
	ev, err := d.CreateShadowEvaluation(ctx, ShadowEvaluationInput{
		CandidateID: candidateID, Evaluator: "fixture-runner/1",
		SuiteKey: "rsi-fixture-suite", SuiteVersion: "2026-12-16.1", FixtureVersion: "fixture-2026-12-16.1",
		BaselineVersion: "builtin", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("create shadow evaluation: %v", err)
	}
	metrics, _ := json.Marshal(map[string]any{
		"baseline":    map[string]any{"acceptance_rate": 0.6, "vulnerability_recall": 0.4},
		"candidate":   map[string]any{"acceptance_rate": 0.8, "vulnerability_recall": 0.7},
		"delta":       map[string]any{"acceptance_rate": 0.2, "vulnerability_recall": 0.3},
		"samples":     map[string]any{"cases": 6, "positive": 3, "negative": 1, "control": 2, "baseline": 6, "candidate": 6},
		"failures":    map[string]any{"baseline": 2, "candidate": 1},
		"regressions": []any{},
	})
	done, err := d.CompleteShadowEvaluation(ctx, ev.ID, ShadowEvalCompleted, verdict, metrics,
		json.RawMessage(`{"evaluator_version":"fixture-runner/1","environment":{"provider":"fixture-fake","model":"fixture-model-1"}}`), "", "operator")
	if err != nil {
		t.Fatalf("complete shadow evaluation: %v", err)
	}
	return done
}

// rsiRecordTestBenchmarkRun records a completed synthetic benchmark run for a
// candidate using the current artifact root env. Call rsiTestArtifactRoot first.
func rsiRecordTestBenchmarkRun(t *testing.T, d *DB, candidateID int64, runKey string) BenchmarkRun {
	t.Helper()
	ctx := context.Background()
	c, err := d.GetStrategyCandidate(ctx, candidateID)
	if err != nil {
		t.Fatalf("get candidate for benchmark run: %v", err)
	}
	root := os.Getenv("OBSIDRA_RSI_ARTIFACT_ROOTS")
	if root == "" {
		t.Fatal("rsiTestArtifactRoot must be called before rsiRecordTestBenchmarkRun")
	}
	ref, sha := rsiWriteTestArtifact(t, root, "runs/"+strings.ReplaceAll(runKey, ":", "_")+".json", `{"fixture":true,"run_key":"`+runKey+`"}`)
	digest, err := StrategyArtifactDigest(c.Patch)
	if err != nil {
		t.Fatalf("candidate digest: %v", err)
	}
	run, err := d.RecordBenchmarkRun(ctx, BenchmarkRunInput{
		RunKey:          runKey,
		Target:          c.Target,
		SubjectKind:     BenchmarkSubjectCandidate,
		CandidateID:     &candidateID,
		SubjectVersion:  "candidate-" + runKey,
		SubjectSHA256:   digest,
		Evaluator:       "fixture-runner/1",
		SuiteKey:        "rsi-fixture-suite",
		SuiteVersion:    "2026-12-16.1",
		FixtureVersion:  "fixture-2026-12-16.1",
		BaselineVersion: "builtin",
		Metrics:         json.RawMessage(`{"vulnerability_recall":0.75,"evidence_recall":0.7,"precision":0.9,"acceptance_rate":0.8,"false_positive_rate":0.1,"samples":{"cases":6,"positive":3,"negative":1,"control":2},"failures":1,"regressions":[]}`),
		ResultSummary:   "synthetic fixture run: candidate improves evidence recall",
		Verdict:         BenchmarkVerdictImproved,
		Status:          BenchmarkStatusCompleted,
		ArtifactRef:     ref,
		ArtifactSHA256:  sha,
		CreatedBy:       "operator",
	})
	if err != nil {
		t.Fatalf("record benchmark run %s: %v", runKey, err)
	}
	return run
}

// rsiNewPromotableCandidate creates a planner-prompt candidate with verified
// benchmark evidence, enters shadow, and records an improved shadow evaluation
// so it is ready for promotion. Call rsiTestArtifactRoot at least once first.
func rsiNewPromotableCandidate(t *testing.T, d *DB, title, runKey string) int64 {
	t.Helper()
	ctx := context.Background()
	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: title, Target: "planner-prompt", Hypothesis: "fixture candidate for evaluation tests",
		Patch: json.RawMessage(`{"kind":"prompt","text":"fixture strategy prompt for ` + title + `"}`), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("insert candidate: %v", err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusBenchmarked, "operator", "bench selected"); err != nil {
		t.Fatalf("benchmarked: %v", err)
	}
	run := rsiRecordTestBenchmarkRun(t, d, cid, runKey)
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["`+run.RunKey+`"]`), "fixture run"); err != nil {
		t.Fatalf("set refs: %v", err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusShadow, "operator", "shadow"); err != nil {
		t.Fatalf("shadow: %v", err)
	}
	_ = rsiRecordTestEvaluation(t, d, cid, BenchmarkVerdictImproved)
	return cid
}
