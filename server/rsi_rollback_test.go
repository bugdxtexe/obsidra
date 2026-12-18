package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

func writeRegressedSuite(t *testing.T, root string) {
	t.Helper()
	dir := filepath.Join(root, "rsi-regressed-suite")
	if err := os.MkdirAll(filepath.Join(dir, "fixtures"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{
	  "suite_key":"rsi-regressed-suite","suite_version":"1.0","fixture_version":"fx-1.0",
	  "evaluator":"fixture-runner/1","provider":"fixture-fake","model":"fixture-model-1",
	  "thresholds":{"min_lift":0.02,"max_false_positive_rise":0.02,"max_acceptance_drop":0.05,"min_samples":4},
	  "cases":[
	    {"case_id":"p1","kind":"positive","input":"x","expected":"finding","ground_truth":{"bug_id":"b1"}},
	    {"case_id":"p2","kind":"positive","input":"x","expected":"finding","ground_truth":{"bug_id":"b2"}},
	    {"case_id":"n1","kind":"negative","input":"x","expected":"no_finding","ground_truth":{}},
	    {"case_id":"c1","kind":"control","input":"x","expected":"no_finding","ground_truth":{}}
	  ],
	  "seeded_bugs":[{"id":"b1","vuln_class":"idor"},{"id":"b2","vuln_class":"xss"}]
	}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	rows := []string{
		`{"case_id":"p1","role":"baseline","output":{"finding":true,"verified":true,"evidence":"base"}}`,
		`{"case_id":"p2","role":"baseline","output":{"finding":true,"verified":true,"evidence":"base"}}`,
		`{"case_id":"n1","role":"baseline","output":{"finding":false,"verified":false,"evidence":"base"}}`,
		`{"case_id":"c1","role":"baseline","output":{"finding":false,"verified":false,"evidence":"base"}}`,
		`{"case_id":"p1","role":"candidate","output":{"finding":true,"verified":true,"evidence":"cand"}}`,
		`{"case_id":"p2","role":"candidate","output":{"finding":false,"verified":false,"evidence":"cand"}}`,
		`{"case_id":"n1","role":"candidate","output":{"finding":false,"verified":false,"evidence":"cand"}}`,
		`{"case_id":"c1","role":"candidate","output":{"finding":true,"verified":true,"evidence":"cand-control-fail"}}`,
	}
	if err := os.WriteFile(filepath.Join(dir, "fixtures", "fixture-transcript.jsonl"), []byte(strings.Join(rows, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAutomaticRollbackPolicyHookAndRetryHandlers(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("rsiroll%d", time.Now().UnixNano())
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	t.Setenv("OBSIDRA_RSI_FIXTURE_SUITE_ROOT", "")
	target := "tool-guidance:" + prefix
	cid, _ := rsiServerFixture(t, s, pg, prefix, target, root)

	call := func(fn func(http.ResponseWriter, *http.Request), method, path, body string, vals map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		for k, v := range vals {
			req.SetPathValue(k, v)
		}
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}
	cand, err := pg.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	candidateDigest, err := db.StrategyArtifactDigest(cand.Patch)
	if err != nil {
		t.Fatal(err)
	}
	// importShadow imports a report bound to this candidate's canonical digest.
	// Contract tests that require a strategy transition use this registered
	// evaluator; fixture-runner/1 remains a synthetic smoke run only.
	importShadow := func(name, verdict, metrics string) db.ShadowEvaluation {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(rsiImportReportJSON(candidateDigest, verdict, metrics)), 0o600); err != nil {
			t.Fatal(err)
		}
		rec := call(s.rsiEvaluationCreate, http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/evaluations",
			fmt.Sprintf(`{"evaluator":"bench-report-import/1","report_ref":%q,"suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","async":false}`, name),
			map[string]string{"id": fmt.Sprint(cid)})
		if rec.Code != http.StatusCreated {
			t.Fatalf("import evaluation %s = %d body=%s", name, rec.Code, rec.Body.String())
		}
		var out struct {
			Evaluation db.ShadowEvaluation `json:"evaluation"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode import evaluation %s: %v body=%s", name, err, rec.Body.String())
		}
		if out.Evaluation.Status != db.ShadowEvalCompleted || out.Evaluation.Verdict != verdict {
			t.Fatalf("import evaluation %s = %+v, want completed verdict %q", name, out.Evaluation, verdict)
		}
		return out.Evaluation
	}

	goodMetrics := recallJSON(t, recallImprovedMetrics())
	regressedMetrics := recallJSON(t, recallRegressedMetrics())

	// A candidate-bound report promotes the candidate and activates a version.
	boundImproved := importShadow("auto-bound-improved.json", db.BenchmarkVerdictImproved, goodMetrics)
	rec := call(s.rsiCandidateTransition, http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/transition",
		`{"to":"promoted","decided_by":"operator","note":"auto-rollback bound report","evaluation_id":`+fmt.Sprint(boundImproved.ID)+`}`,
		map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusOK {
		t.Fatalf("promote = %d body=%s", rec.Code, rec.Body.String())
	}
	var promoted struct {
		Activation *db.StrategyActivation `json:"activation"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &promoted)
	if promoted.Activation == nil || promoted.Activation.VersionID == nil {
		t.Fatalf("promotion response = %s", rec.Body.String())
	}
	versionID := *promoted.Activation.VersionID
	if active, _ := pg.ResolveActiveStrategy(ctx, target); active == nil || active.ID != versionID {
		t.Fatalf("active before auto rollback = %+v", active)
	}

	// A candidate-bound regressed report with no auto-rollback policy
	// (manual-only): the active version must remain active.
	boundRegressed := importShadow("auto-bound-regressed-manual.json", db.BenchmarkVerdictRegressed, regressedMetrics)
	if boundRegressed.Evaluator != db.ShadowEvaluatorBenchReportImport {
		t.Fatalf("manual-only regression evaluator = %q, want registered candidate-bound report", boundRegressed.Evaluator)
	}
	if active, _ := pg.ResolveActiveStrategy(ctx, target); active == nil || active.ID != versionID {
		t.Fatalf("manual-only target was auto-rolled back: %+v", active)
	}
	if rbs, _, _ := pg.ListStrategyRollbacks(ctx, target, 10, 0); len(rbs) != 0 {
		t.Fatalf("manual-only regressed evaluation created rollbacks: %+v", rbs)
	}

	// Enable auto-rollback policy. A synthetic fixture regressed verdict is a
	// smoke run only: it must not roll back a candidate-bound active version.
	suiteRoot := t.TempDir()
	writeRegressedSuite(t, suiteRoot)
	t.Setenv("OBSIDRA_RSI_FIXTURE_SUITE_ROOT", suiteRoot)
	rec = call(s.rsiTargetRollbackPolicy, http.MethodPut, "/api/rsi/targets/"+target+"/rollback-policy",
		`{"rollback_policy":{"auto_rollback":true,"min_samples":4,"max_acceptance_regression":0.05},"reason":"enable auto rollback"}`, map[string]string{"target": target})
	if rec.Code != http.StatusOK {
		t.Fatalf("set policy = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = call(s.rsiEvaluationCreate, http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/evaluations",
		`{"suite_key":"rsi-regressed-suite","async":false}`, map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("synthetic regressed evaluation = %d body=%s", rec.Code, rec.Body.String())
	}
	var synthetic struct {
		Evaluation db.ShadowEvaluation `json:"evaluation"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &synthetic)
	if synthetic.Evaluation.Status != db.ShadowEvalCompleted || synthetic.Evaluation.Verdict != db.BenchmarkVerdictRegressed || synthetic.Evaluation.Evaluator != "fixture-runner/1" {
		t.Fatalf("synthetic regressed evaluation = %+v", synthetic.Evaluation)
	}
	if active, _ := pg.ResolveActiveStrategy(ctx, target); active == nil || active.ID != versionID {
		t.Fatalf("synthetic fixture verdict rolled back candidate-bound active version: %+v", active)
	}
	if rbs, _, _ := pg.ListStrategyRollbacks(ctx, target, 10, 0); len(rbs) != 0 {
		t.Fatalf("synthetic fixture verdict created rollbacks: %+v", rbs)
	}

	// A candidate-bound regressed report now breaches the enabled policy and
	// restores builtin (previous known-good before first promotion).
	boundRegressionRollback := importShadow("auto-bound-regressed-policy.json", db.BenchmarkVerdictRegressed, regressedMetrics)
	// Auto rollback restored builtin (previous known-good before first promotion).
	active, err := pg.ResolveActiveStrategy(ctx, target)
	if err != nil || active != nil {
		t.Fatalf("active after automatic rollback = %+v err=%v, want builtin", active, err)
	}
	rbs, hasMore, err := pg.ListStrategyRollbacks(ctx, target, 10, 0)
	if err != nil || len(rbs) != 1 || hasMore {
		t.Fatalf("rollbacks after automatic rollback = %+v err=%v", rbs, err)
	}
	rb := rbs[0]
	if rb.Outcome != db.RollbackOutcomeSucceeded || rb.Trigger != db.RollbackTriggerAutomatic || rb.Actor != "rollback-policy" || rb.FromVersionID == nil || *rb.FromVersionID != versionID || rb.ToVersionID != nil {
		t.Fatalf("automatic rollback row = %+v", rb)
	}
	var rbEv struct {
		EvaluationID int64  `json:"evaluation_id"`
		Verdict      string `json:"verdict"`
	}
	if err := json.Unmarshal(rb.Evidence, &rbEv); err != nil || rbEv.EvaluationID != boundRegressionRollback.ID || rbEv.Verdict != db.BenchmarkVerdictRegressed {
		t.Fatalf("automatic rollback evidence = %s err=%v", rb.Evidence, err)
	}
	// Retry of a succeeded rollback is refused; missing retry is 404.
	rec = call(s.rsiRollbackRetry, http.MethodPost, "/api/rsi/rollbacks/"+fmt.Sprint(rb.ID)+"/retry", `{}`, map[string]string{"id": fmt.Sprint(rb.ID)})
	if rec.Code != http.StatusConflict {
		t.Fatalf("retry succeeded rollback = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	rec = call(s.rsiRollbackRetry, http.MethodPost, "/api/rsi/rollbacks/99999999/retry", `{}`, map[string]string{"id": "99999999"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("retry missing rollback = %d, want 404", rec.Code)
	}
}
