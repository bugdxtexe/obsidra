package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/bench"
	"obsidra/db"
)

func recallFlatMetrics(baselineVuln, baselineEvidence, baselinePrecision, baselineAcceptance, baselineFPR, candidateVuln, candidateEvidence, candidatePrecision, candidateAcceptance, candidateFPR float64, baselineFailures, candidateFailures int, verified int) map[string]any {
	return map[string]any{
		"vulnerability_recall": candidateVuln, "baseline_vulnerability_recall": baselineVuln,
		"evidence_recall": candidateEvidence, "baseline_evidence_recall": baselineEvidence,
		"precision": candidatePrecision, "baseline_precision": baselinePrecision,
		"acceptance_rate": candidateAcceptance, "baseline_acceptance_rate": baselineAcceptance,
		"false_positive_rate": candidateFPR, "baseline_false_positive_rate": baselineFPR,
		"samples":     map[string]any{"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6, "verified_findings": verified},
		"failures":    map[string]any{"baseline": baselineFailures, "candidate": candidateFailures},
		"regressions": []any{},
	}
}

func recallRegressedMetrics() map[string]any {
	return recallFlatMetrics(0.9, 0.9, 0.95, 1, 0, 0.5, 0.5, 0.9, 0.5, 0.2, 0, 3, 1)
}

func recallJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func recallImprovedMetrics() map[string]any {
	return recallFlatMetrics(0.9, 0.9, 0.9, 0.833333, 0.05, 1, 1, 0.95, 1, 0, 1, 0, 3)
}

func recallServerReport(t *testing.T, schema, evaluator, digest, verdict string, metrics map[string]any) []byte {
	t.Helper()
	report := map[string]any{
		"schema": schema, "suite_key": "rsi-fixture-suite", "suite_version": "1.0", "fixture_version": "fx-1.0",
		"evaluator": evaluator, "subject_kind": "candidate", "subject_version": "cand-v1",
		"subject_sha256": digest, "verdict": verdict, "metrics": metrics,
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func recallCreateImport(t *testing.T, s *Server, cid int64, name string, report []byte, suiteVersion, fixtureVersion string) db.ShadowEvaluation {
	t.Helper()
	root := os.Getenv("OBSIDRA_RSI_ARTIFACT_ROOTS")
	if root == "" {
		t.Fatal("artifact root not configured")
	}
	if err := os.WriteFile(filepath.Join(root, name), report, 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"evaluator":"bench-report-import/1","report_ref":%q,"suite_key":"rsi-fixture-suite","suite_version":%q,"fixture_version":%q,"async":false}`, name, suiteVersion, fixtureVersion)
	rec := rsiMemoryCall(s.rsiEvaluationCreate, http.MethodPost, fmt.Sprintf("/api/rsi/candidates/%d/evaluations", cid), body, map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create import evaluation = %d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Evaluation db.ShadowEvaluation `json:"evaluation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode evaluation: %v body=%s", err, rec.Body.String())
	}
	return out.Evaluation
}

func recallPromote(t *testing.T, s *Server, cid, evalID int64) *httptest.ResponseRecorder {
	t.Helper()
	body := fmt.Sprintf(`{"to":"promoted","decided_by":"operator","note":"audit fixture","evaluation_id":%d}`, evalID)
	return rsiMemoryCall(s.rsiCandidateTransition, http.MethodPost, fmt.Sprintf("/api/rsi/candidates/%d/transition", cid), body, map[string]string{"id": fmt.Sprint(cid)})
}

// EVAL-03: a report whose own metrics show recall collapsing 0.9 -> 0.1 must
// not complete as improved or promote, even when it asserts verdict improved.
func TestAuditEval03ContradictoryImprovedVerdictFailsClosed(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("auditeval03%d", time.Now().UnixNano())
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	target := "tool-guidance:" + prefix
	cid, _ := rsiServerFixture(t, s, pg, prefix, target, root)
	cand, err := pg.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := db.StrategyArtifactDigest(cand.Patch)
	if err != nil {
		t.Fatal(err)
	}
	bad := recallFlatMetrics(0.9, 0.9, 0.95, 0.833333, 0.05, 0.1, 0.1, 0.95, 0.833333, 0.05, 1, 1, 1)
	ev := recallCreateImport(t, s, cid, "contradictory-improved.json", recallServerReport(t, bench.BenchReportSchemaVersion, "bench-report-import/1", digest, "improved", bad), "1.0", "fx-1.0")
	if ev.Status != db.ShadowEvalIncomplete || ev.Verdict != "" || !strings.Contains(strings.ToLower(ev.Error), "inconsistent") {
		t.Fatalf("EVAL-03 contradictory report evaluation = status=%q verdict=%q error=%q; want incomplete with inconsistent metrics error", ev.Status, ev.Verdict, ev.Error)
	}
	if rec := recallPromote(t, s, cid, ev.ID); rec.Code == http.StatusOK {
		t.Fatalf("EVAL-03 contradictory improved report promoted candidate: %s", rec.Body.String())
	}
	cand, _ = pg.GetStrategyCandidate(ctx, cid)
	if cand.Status != db.CandidateStatusShadow {
		t.Fatalf("EVAL-03 candidate status after refused promotion = %q, want shadow", cand.Status)
	}
}

// EVAL-03: baseline evidence is required to derive any comparative verdict;
// unknown or omitted regression severities fail closed at import and promotion.
func TestAuditEval03RequiresBaselinesAndKnownSeverities(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	prefix := fmt.Sprintf("auditeval03b%d", time.Now().UnixNano())
	target := "tool-guidance:" + prefix
	cid, _ := rsiServerFixture(t, s, pg, prefix, target, root)
	cand, _ := pg.GetStrategyCandidate(ctx, cid)
	digest, _ := db.StrategyArtifactDigest(cand.Patch)

	candidateOnly := map[string]any{
		"vulnerability_recall": 0.8, "evidence_recall": 0.8, "precision": 0.9, "acceptance_rate": 0.9, "false_positive_rate": 0.02,
		"samples": map[string]any{"cases": 6}, "failures": map[string]any{"candidate": 0}, "regressions": []any{},
	}
	ev := recallCreateImport(t, s, cid, "missing-baseline.json", recallServerReport(t, bench.BenchReportSchemaVersion, "bench-report-import/1", digest, "improved", candidateOnly), "1.0", "fx-1.0")
	if ev.Status != db.ShadowEvalIncomplete || !strings.Contains(strings.ToLower(ev.Error), "baseline") {
		t.Fatalf("EVAL-03 missing-baseline evaluation = status=%q error=%q; want incomplete baseline error", ev.Status, ev.Error)
	}

	withSeverity := recallImprovedMetrics()
	withSeverity["regressions"] = []any{map[string]any{"metric": "acceptance_rate", "baseline": 0.8, "candidate": 0.9, "threshold": 0.05, "severity": "mystery"}}
	ev = recallCreateImport(t, s, cid, "unknown-severity.json", recallServerReport(t, bench.BenchReportSchemaVersion, "bench-report-import/1", digest, "improved", withSeverity), "1.0", "fx-1.0")
	if ev.Status != db.ShadowEvalIncomplete || !strings.Contains(strings.ToLower(ev.Error), "severity") {
		t.Fatalf("EVAL-03 unknown severity evaluation = status=%q error=%q; want incomplete severity error", ev.Status, ev.Error)
	}
	if rec := recallPromote(t, s, cid, ev.ID); rec.Code == http.StatusOK {
		t.Fatalf("EVAL-03 unknown severity promoted candidate: %s", rec.Body.String())
	}

	omitted := recallImprovedMetrics()
	omitted["regressions"] = []any{map[string]any{"metric": "acceptance_rate"}}
	ev = recallCreateImport(t, s, cid, "omitted-severity.json", recallServerReport(t, bench.BenchReportSchemaVersion, "bench-report-import/1", digest, "improved", omitted), "1.0", "fx-1.0")
	if ev.Status != db.ShadowEvalIncomplete || !strings.Contains(strings.ToLower(ev.Error), "severity") {
		t.Fatalf("EVAL-03 omitted severity evaluation = status=%q error=%q; want incomplete severity error", ev.Status, ev.Error)
	}
}

// R-09/R-13: the report evaluator and schema are validated, not ignored.
func TestAuditR09ImportValidatesEvaluatorAndSchema(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	prefix := fmt.Sprintf("auditr09imp%d", time.Now().UnixNano())
	target := "tool-guidance:" + prefix
	cid, _ := rsiServerFixture(t, s, pg, prefix, target, root)
	cand, _ := pg.GetStrategyCandidate(ctx, cid)
	digest, _ := db.StrategyArtifactDigest(cand.Patch)
	for _, tc := range []struct {
		name, schema, evaluator, want string
	}{
		{"wrong evaluator", bench.BenchReportSchemaVersion, "fixture-runner/1", "evaluator"},
		{"unknown schema", "obsidra.bench-report/999", "bench-report-import/1", "schema"},
		{"missing evaluator", bench.BenchReportSchemaVersion, "", "evaluator"},
	} {
		ev := recallCreateImport(t, s, cid, strings.ReplaceAll(tc.name, " ", "-")+".json", recallServerReport(t, tc.schema, tc.evaluator, digest, "improved", recallImprovedMetrics()), "1.0", "fx-1.0")
		if ev.Status != db.ShadowEvalIncomplete || ev.Verdict != "" || !strings.Contains(strings.ToLower(ev.Error), tc.want) {
			t.Fatalf("R-09 %s: status=%q verdict=%q error=%q; want incomplete containing %q", tc.name, ev.Status, ev.Verdict, ev.Error, tc.want)
		}
	}
	// The same report with the canonical schema/evaluator/baselines completes.
	ev := recallCreateImport(t, s, cid, "valid-improved.json", recallServerReport(t, bench.BenchReportSchemaVersion, "bench-report-import/1", digest, "improved", recallImprovedMetrics()), "1.0", "fx-1.0")
	if ev.Status != db.ShadowEvalCompleted || ev.Verdict != db.BenchmarkVerdictImproved {
		t.Fatalf("R-09 valid report evaluation = status=%q verdict=%q error=%q", ev.Status, ev.Verdict, ev.Error)
	}
	if !strings.Contains(string(ev.Metrics), `"schema_version":"`+bench.BenchmarkMetricsSchemaVersion+`"`) {
		t.Fatalf("R-09 imported metrics missing canonical schema_version: %s", ev.Metrics)
	}
}

// R-13: the shipped sample report (after binding its subject digest) is
// directly importable and yields the same canonical metrics as the fixture runner.
func TestAuditR13ShippedSampleReportImportsDirectly(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	prefix := fmt.Sprintf("auditr13sample%d", time.Now().UnixNano())
	target := "tool-guidance:" + prefix
	cid, _ := rsiServerFixture(t, s, pg, prefix, target, root)
	cand, _ := pg.GetStrategyCandidate(ctx, cid)
	digest, _ := db.StrategyArtifactDigest(cand.Patch)
	raw, err := os.ReadFile(filepath.Join("..", "bench", "rsi_suites", "rsi-fixture-suite", "fixtures", "sample-benchmark-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	report["subject_sha256"] = digest
	bound, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	ev := recallCreateImport(t, s, cid, "bound-sample.json", bound, "2026-12-16.1", "fixture-2026-12-16.1")
	if ev.Status != db.ShadowEvalCompleted || ev.Verdict != db.BenchmarkVerdictImproved {
		t.Fatalf("R-13 sample report import = status=%q verdict=%q error=%q metrics=%s", ev.Status, ev.Verdict, ev.Error, ev.Metrics)
	}
	var got bench.NormalizedBenchmarkMetrics
	if err := json.Unmarshal(ev.Metrics, &got); err != nil {
		t.Fatalf("R-13 imported metrics not canonical: %v body=%s", err, ev.Metrics)
	}
	suite, _, dir, err := bench.LoadFixtureSuite("", "rsi-fixture-suite")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := bench.LoadFixtureTranscript(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	want := bench.RunFixtureEvaluation(suite, rows, "builtin", "candidate-1", now, now)
	if got.SchemaVersion != want.Metrics.SchemaVersion || len(got.Candidate) != 11 || got.Candidate["vulnerability_recall"] != float64(want.Metrics.Candidate.VulnerabilityRecall) || got.Samples["verified_findings"] != int64(want.Metrics.Samples["verified_findings"]) {
		t.Fatalf("R-13 imported sample metrics drifted from fixture runner: got=%+v want=%+v", got, want.Metrics)
	}
}

func recallBenchmarkMetrics() map[string]any {
	return map[string]any{
		"schema_version": bench.BenchmarkMetricsSchemaVersion,
		"baseline":       map[string]any{"vulnerability_recall": 0.5, "evidence_recall": 0.5, "precision": 0.9, "acceptance_rate": 0.833333, "false_positive_rate": 0.1},
		"candidate":      map[string]any{"vulnerability_recall": 0.8, "evidence_recall": 0.8, "precision": 0.95, "acceptance_rate": 1.0, "false_positive_rate": 0.0},
		"delta":          map[string]any{"vulnerability_recall": 0.3, "evidence_recall": 0.3, "precision": 0.05, "acceptance_rate": 0.166667, "false_positive_rate": -0.1},
		"samples":        map[string]any{"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6, "verified_findings": 3},
		"failures":       map[string]any{"baseline": 1, "candidate": 0},
		"regressions":    []any{},
		"thresholds":     map[string]any{"min_lift": 0.02, "max_false_positive_rise": 0.02, "max_acceptance_drop": 0.05, "min_samples": 4},
	}
}

func recallBenchmarkMetricsValid() map[string]any {
	m := recallBenchmarkMetrics()
	m["samples"] = map[string]any{"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6, "verified_findings": 3}
	return m
}

// EVAL-04: a shadow evaluation with a suite/fixture/evaluator different from
// the candidate patch expectations cannot be created or promoted as evidence.
func TestAuditEval04EvaluationSuiteMatchesCandidateExpectations(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	prefix := fmt.Sprintf("auditeval04%d", time.Now().UnixNano())
	target := "planner-prompt"
	patch := fmt.Sprintf(`{"kind":"prompt","text":"audit eval04 candidate %s","suite_key":"expected-suite","suite_version":"1.0","fixture_version":"fx-1.0","evaluator":"bench-report-import/1"}`, prefix)
	cid, _, err := pg.InsertStrategyCandidate(ctx, db.StrategyCandidate{Title: prefix + "-candidate", Target: target, Hypothesis: "EVAL-04 expectation binding", Patch: json.RawMessage(patch), CreatedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.TransitionStrategyCandidate(ctx, cid, db.CandidateStatusBenchmarked, "operator", "benchmarked"); err != nil {
		t.Fatal(err)
	}
	// Record benchmark evidence matching the patch expectations so the candidate
	// can reach shadow. Metrics are the canonical validated shape.
	artifactPath := filepath.Join(root, "benchmark-artifact.json")
	artifactContent := []byte(`{"fixture":"ev04"}`)
	if err := os.WriteFile(artifactPath, artifactContent, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(artifactContent)
	cand, _ := pg.GetStrategyCandidate(ctx, cid)
	digest, err := db.StrategyArtifactDigest(cand.Patch)
	if err != nil {
		t.Fatal(err)
	}
	metricsRaw, _ := json.Marshal(recallBenchmarkMetricsValid())
	run, err := pg.RecordBenchmarkRun(ctx, db.BenchmarkRunInput{
		RunKey: "bench:ev04-" + prefix, Target: target, SubjectKind: db.BenchmarkSubjectCandidate, CandidateID: &cid,
		SubjectVersion: "v1", SubjectSHA256: digest, Evaluator: "bench-report-import/1",
		SuiteKey: "expected-suite", SuiteVersion: "1.0", FixtureVersion: "fx-1.0", BaselineVersion: "builtin",
		Metrics: metricsRaw, ResultSummary: "expected suite improvement", Verdict: db.BenchmarkVerdictImproved, Status: db.BenchmarkStatusCompleted,
		ArtifactRef: "benchmark-artifact.json", ArtifactSHA256: hex.EncodeToString(sum[:]), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("record matching benchmark run: %v", err)
	}
	if err := pg.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["`+run.RunKey+`"]`), "matching benchmark"); err != nil {
		t.Fatal(err)
	}
	if err := pg.TransitionStrategyCandidate(ctx, cid, db.CandidateStatusShadow, "operator", "shadow"); err != nil {
		t.Fatalf("transition shadow: %v", err)
	}

	ev, err := pg.CreateShadowEvaluation(ctx, db.ShadowEvaluationInput{
		CandidateID: cid, Evaluator: db.ShadowEvaluatorBenchReportImport,
		SuiteKey: "rsi-fixture-suite", SuiteVersion: "2026-12-16.1", FixtureVersion: "fixture-2026-12-16.1",
		BaselineVersion: "builtin", CreatedBy: "operator",
	})
	if err == nil {
		// If creation allowed storage, promotion must still refuse the mismatched corpus.
		_, cerr := pg.CompleteShadowEvaluation(ctx, ev.ID, db.ShadowEvalCompleted, db.BenchmarkVerdictImproved, metricsRaw, json.RawMessage(`{"evaluator_version":"bench-report-import/1"}`), "", "operator")
		if cerr != nil {
			t.Fatalf("complete mismatched evaluation: %v", cerr)
		}
		if rec := recallPromote(t, s, cid, ev.ID); rec.Code == http.StatusOK {
			t.Fatalf("EVAL-04 mismatched-suite evaluation promoted candidate: %s", rec.Body.String())
		}
	}
	// A matching evaluation from the declared expectation corpus is accepted.
	ev, err = pg.CreateShadowEvaluation(ctx, db.ShadowEvaluationInput{
		CandidateID: cid, Evaluator: db.ShadowEvaluatorBenchReportImport,
		SuiteKey: "expected-suite", SuiteVersion: "1.0", FixtureVersion: "fx-1.0",
		BaselineVersion: "builtin", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("EVAL-04 matching-suite evaluation creation failed: %v", err)
	}
	ev, err = pg.CompleteShadowEvaluation(ctx, ev.ID, db.ShadowEvalCompleted, db.BenchmarkVerdictImproved, metricsRaw, json.RawMessage(`{"evaluator_version":"bench-report-import/1"}`), "", "operator")
	if err != nil {
		t.Fatalf("EVAL-04 matching completion failed: %v", err)
	}
	if rec := recallPromote(t, s, cid, ev.ID); rec.Code != http.StatusOK {
		t.Fatalf("EVAL-04 matching-suite promotion refused: %d %s", rec.Code, rec.Body.String())
	}
}
