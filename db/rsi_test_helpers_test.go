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

	"obsidra/bench"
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
// candidate using the registered subject-bound evaluator id. These DB tests
// exercise verdict eligibility, not report import validation (covered in the
// server suite). Verdict controls eligibility (improved/equivalent are
// eligible; regressed/blocked are not).

// rsiValidBenchmarkMetricsJSON builds a canonical, internally consistent
// metrics envelope for a verdict. R-09/EVAL-03 require benchmark and evaluation
// fixtures to carry baseline evidence, exact sample/failure counts and a
// threshold-consistent verdict instead of arbitrary score blobs.
func rsiValidBenchmarkMetricsJSON(t *testing.T, verdict string) json.RawMessage {
	t.Helper()
	flat := map[string]any{
		"samples":     map[string]any{"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6, "verified_findings": 2},
		"failures":    map[string]any{"baseline": 0, "candidate": 0},
		"regressions": []any{},
	}
	switch verdict {
	case BenchmarkVerdictImproved:
		flat["baseline_vulnerability_recall"], flat["baseline_evidence_recall"], flat["baseline_precision"], flat["baseline_acceptance_rate"], flat["baseline_false_positive_rate"] = 0.5, 0.5, 0.9, 0.833333, 0.1
		flat["vulnerability_recall"], flat["evidence_recall"], flat["precision"], flat["acceptance_rate"], flat["false_positive_rate"] = 0.8, 0.8, 0.95, 1.0, 0.0
		flat["failures"] = map[string]any{"baseline": 1, "candidate": 0}
		flat["samples"] = map[string]any{"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6, "verified_findings": 3}
	case BenchmarkVerdictRegressed:
		flat["baseline_vulnerability_recall"], flat["baseline_evidence_recall"], flat["baseline_precision"], flat["baseline_acceptance_rate"], flat["baseline_false_positive_rate"] = 0.9, 0.9, 0.95, 1.0, 0.0
		flat["vulnerability_recall"], flat["evidence_recall"], flat["precision"], flat["acceptance_rate"], flat["false_positive_rate"] = 0.5, 0.5, 0.9, 0.5, 0.2
		flat["failures"] = map[string]any{"baseline": 0, "candidate": 3}
		flat["samples"] = map[string]any{"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6, "verified_findings": 1}
	case BenchmarkVerdictEquivalent:
		flat["baseline_vulnerability_recall"], flat["baseline_evidence_recall"], flat["baseline_precision"], flat["baseline_acceptance_rate"], flat["baseline_false_positive_rate"] = 0.6, 0.6, 0.9, 1.0, 0.0
		flat["vulnerability_recall"], flat["evidence_recall"], flat["precision"], flat["acceptance_rate"], flat["false_positive_rate"] = 0.6, 0.6, 0.9, 1.0, 0.0
	case BenchmarkVerdictInconclusive:
		flat["baseline_vulnerability_recall"], flat["baseline_evidence_recall"], flat["baseline_precision"], flat["baseline_acceptance_rate"], flat["baseline_false_positive_rate"] = 1, 1, 1, 1, 0
		flat["vulnerability_recall"], flat["evidence_recall"], flat["precision"], flat["acceptance_rate"], flat["false_positive_rate"] = 1, 1, 1, 1, 0
		flat["samples"] = map[string]any{"cases": 2, "positive": 1, "negative": 1, "control": 0, "baseline": 2, "candidate": 2, "verified_findings": 1}
	case BenchmarkVerdictBlocked:
		flat["baseline_vulnerability_recall"], flat["baseline_evidence_recall"], flat["baseline_precision"], flat["baseline_acceptance_rate"], flat["baseline_false_positive_rate"] = 0.5, 0.5, 0.9, 0.833333, 0.1
		flat["vulnerability_recall"], flat["evidence_recall"], flat["precision"], flat["acceptance_rate"], flat["false_positive_rate"] = 0.8, 0.8, 0.95, 1.0, 0.0
		flat["failures"] = map[string]any{"baseline": 1, "candidate": 0}
	default:
		t.Fatalf("no metrics fixture for verdict %q", verdict)
	}
	raw, err := json.Marshal(flat)
	if err != nil {
		t.Fatal(err)
	}
	norm, err := bench.ValidateBenchmarkMetrics(verdict, raw, nil)
	if err != nil {
		t.Fatalf("metrics fixture for %s is invalid: %v", verdict, err)
	}
	out, err := json.Marshal(norm)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func rsiRecordTestEvaluation(t *testing.T, d *DB, candidateID int64, verdict string) ShadowEvaluation {
	t.Helper()
	ctx := context.Background()
	ev, err := d.CreateShadowEvaluation(ctx, ShadowEvaluationInput{
		CandidateID: candidateID, Evaluator: ShadowEvaluatorBenchReportImport,
		SuiteKey: "rsi-fixture-suite", SuiteVersion: "2026-12-16.1", FixtureVersion: "fixture-2026-12-16.1",
		BaselineVersion: "builtin", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("create shadow evaluation: %v", err)
	}
	metrics := rsiValidBenchmarkMetricsJSON(t, verdict)
	done, err := d.CompleteShadowEvaluation(ctx, ev.ID, ShadowEvalCompleted, verdict, metrics,
		json.RawMessage(`{"evaluator_version":"bench-report-import/1"}`), "", "operator")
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
		Evaluator:       ShadowEvaluatorBenchReportImport,
		SuiteKey:        "rsi-fixture-suite",
		SuiteVersion:    "2026-12-16.1",
		FixtureVersion:  "fixture-2026-12-16.1",
		BaselineVersion: "builtin",
		Metrics:         rsiValidBenchmarkMetricsJSON(t, BenchmarkVerdictImproved),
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
