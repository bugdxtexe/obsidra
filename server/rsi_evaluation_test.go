package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/bench"
	"obsidra/db"
)

func jsonRaw(s string) json.RawMessage { return json.RawMessage(s) }

func TestRSIEvaluationParsingAndValidation(t *testing.T) {
	// Default fixture runner request works without a body.
	t.Setenv("OBSIDRA_RSI_FIXTURE_SUITE_ROOT", "")
	req, err := parseEvaluationRequest(httptest.NewRequest(http.MethodPost, "/", nil))
	if err != nil {
		t.Fatalf("default evaluation request: %v", err)
	}
	if req.Evaluator != bench.FixtureRunnerID || req.SuiteKey != "rsi-fixture-suite" || req.SuiteVersion != "2026-12-16.1" || req.FixtureVersion != "fixture-2026-12-16.1" || !req.Async {
		t.Fatalf("default parsed request = %+v", req)
	}
	// Invalid bodies/evaluators/suites are rejected before DB.
	for _, body := range []string{
		`{`,
		`{"evaluator":"bogus"}`,
		`{"suite_key":"missing-suite"}`,
		`{"suite_key":"../escape"}`,
		`{"evaluator":"fixture-runner/1","report_ref":"x.json"}`,
		`{"evaluator":"bench-report-import/1"}`,
		`{"evaluator":"bench-report-import/1","report_ref":"missing.json"}`,
		`{"fixture_version":"other"}`,
		`{"async":false,` + strings.Repeat(" ", rsiEvalRequestMaxBytes+10) + `}`,
	} {
		if _, err := parseEvaluationRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))); err == nil {
			t.Fatalf("bad evaluation body accepted: %s", body[:minIntLocal(len(body), 80)])
		}
	}
	// Import mode requires a real local report under configured artifact roots.
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	if err := os.WriteFile(filepath.Join(root, "import-report.json"), []byte(`{"suite_key":"rsi-fixture-suite","verdict":"improved","metrics":{"acceptance_rate":0.9,"samples":{"cases":6}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	req, err = parseEvaluationRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"evaluator":"bench-report-import/1","report_ref":"import-report.json","async":false}`)))
	if err != nil || req.Evaluator != bench.BenchReportImportID || req.SuiteVersion != "imported" || req.FixtureVersion != "imported" || req.Async {
		t.Fatalf("import request = %+v err=%v", req, err)
	}
	// Import fields are bounded/validated before DB (suite key/digest/path-size).
	longVal := strings.Repeat("a", 201)
	longSuite := strings.Repeat("a", 20000)
	for _, body := range []string{
		`{"evaluator":"bench-report-import/1","report_ref":"import-report.json","suite_key":"` + longSuite + `"}`,
		`{"evaluator":"bench-report-import/1","report_ref":"import-report.json","suite_version":"` + longVal + `"}`,
		`{"evaluator":"bench-report-import/1","report_ref":"import-report.json","fixture_version":"` + longVal + `"}`,
		`{"evaluator":"bench-report-import/1","report_ref":"import-report.json","baseline_version":"` + longVal + `"}`,
		`{"evaluator":"bench-report-import/1","report_ref":"import-report.json","suite_version":"bad\nvalue"}`,
	} {
		if _, err := parseEvaluationRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))); err == nil {
			t.Fatalf("oversized/invalid import field accepted: %.80s", body)
		}
	}
	req, err = parseEvaluationRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"evaluator":"bench-report-import/1","report_ref":"import-report.json","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","baseline_version":"builtin","async":false}`)))
	if err != nil || req.SuiteKey != "rsi-fixture-suite" || req.SuiteVersion != "1.0" || req.FixtureVersion != "fx-1.0" {
		t.Fatalf("bounded import request = %+v err=%v", req, err)
	}
	// Transition parser accepts optional evaluation_id and rejects negatives.
	_, _, _, evalID, err := parseCandidateTransitionRequestFull(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"to":"promoted","decided_by":"operator","evaluation_id":12}`)))
	if err != nil || evalID != 12 {
		t.Fatalf("transition full parse evalID=%d err=%v", evalID, err)
	}
	if _, _, _, _, err := parseCandidateTransitionRequestFull(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"to":"promoted","decided_by":"operator","evaluation_id":-1}`))); err == nil {
		t.Fatal("negative evaluation_id must be rejected")
	}
}

func minIntLocal(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestRSIEvaluationHandlersValidateBeforeDB(t *testing.T) {
	s := &Server{}
	call := func(fn func(http.ResponseWriter, *http.Request), method, path, body string, vals map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		for k, v := range vals {
			req.SetPathValue(k, v)
		}
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}
	// Invalid ids/payloads -> 400; valid-shaped DB-less -> 503.
	if rec := call(s.rsiEvaluationCreate, http.MethodPost, "/api/rsi/candidates/abc/evaluations", `{}`, map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("create invalid id = %d", rec.Code)
	}
	if rec := call(s.rsiEvaluationCreate, http.MethodPost, "/api/rsi/candidates/7/evaluations", `{"evaluator":"bogus"}`, map[string]string{"id": "7"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("create invalid evaluator = %d", rec.Code)
	}
	if rec := call(s.rsiEvaluationCreate, http.MethodPost, "/api/rsi/candidates/7/evaluations", `{"async":false}`, map[string]string{"id": "7"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("create valid without DB = %d", rec.Code)
	}
	if rec := call(s.rsiEvaluationList, http.MethodGet, "/api/rsi/evaluations?candidate_id=abc", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("list bad candidate_id = %d", rec.Code)
	}
	if rec := call(s.rsiEvaluationList, http.MethodGet, "/api/rsi/evaluations?before_id=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("list bad before_id = %d", rec.Code)
	}
	if rec := call(s.rsiEvaluationList, http.MethodGet, "/api/rsi/evaluations", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("list without DB = %d", rec.Code)
	}
	if rec := call(s.rsiEvaluationGet, http.MethodGet, "/api/rsi/evaluations/abc", "", map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("get invalid id = %d", rec.Code)
	}
	if rec := call(s.rsiEvaluationGet, http.MethodGet, "/api/rsi/evaluations/3", "", map[string]string{"id": "3"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("get without DB = %d", rec.Code)
	}
	if rec := call(s.rsiTargetRollbackPolicy, http.MethodPut, "/api/rsi/targets/bogus/rollback-policy", `{}`, map[string]string{"target": "bogus"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("policy bogus target = %d", rec.Code)
	}
	if rec := call(s.rsiTargetRollbackPolicy, http.MethodPut, "/api/rsi/targets/planner-prompt/rollback-policy", `{"rollback_policy":{"bogus":1}}`, map[string]string{"target": "planner-prompt"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("policy bogus key = %d", rec.Code)
	}
	if rec := call(s.rsiTargetRollbackPolicy, http.MethodPut, "/api/rsi/targets/planner-prompt/rollback-policy", `{"rollback_policy":{"auto_rollback":true}}`, map[string]string{"target": "planner-prompt"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("policy valid without DB = %d", rec.Code)
	}
	if rec := call(s.rsiTargetActivations, http.MethodGet, "/api/rsi/targets/bogus/activations", "", map[string]string{"target": "bogus"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("activations bogus target = %d", rec.Code)
	}
	if rec := call(s.rsiTargetActivations, http.MethodGet, "/api/rsi/targets/planner-prompt/activations", "", map[string]string{"target": "planner-prompt"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("activations without DB = %d", rec.Code)
	}
	if rec := call(s.rsiTargetRollback, http.MethodPost, "/api/rsi/targets/planner-prompt/rollback", `{}`, map[string]string{"target": "planner-prompt"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("rollback missing reason = %d", rec.Code)
	}
	if rec := call(s.rsiTargetRollback, http.MethodPost, "/api/rsi/targets/planner-prompt/rollback", `{"reason":"x"}`, map[string]string{"target": "planner-prompt"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("rollback without DB = %d", rec.Code)
	}
	if rec := call(s.rsiRollbackRetry, http.MethodPost, "/api/rsi/rollbacks/abc/retry", `{}`, map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("retry invalid id = %d", rec.Code)
	}
	if rec := call(s.rsiRollbackRetry, http.MethodPost, "/api/rsi/rollbacks/5/retry", `{}`, map[string]string{"id": "5"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("retry without DB = %d", rec.Code)
	}
	if rec := call(s.rsiStrategyVersionGet, http.MethodGet, "/api/rsi/strategy-versions/abc", "", map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("version get invalid = %d", rec.Code)
	}
	if rec := call(s.rsiTargetList, http.MethodGet, "/api/rsi/targets", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("targets without DB = %d", rec.Code)
	}
}

// rsiServerFixture creates a candidate with an artifact-shaped prompt patch, a
// verified benchmark run, shadow status, and returns it plus cleanup.
func rsiServerFixture(t *testing.T, s *Server, pg *db.DB, prefix, target, root string) (int64, string) {
	t.Helper()
	ctx := context.Background()
	// Strategy targets are mutable and cleaned per test. Runs/snapshots/evaluations/
	// versions/activations/audit are append-only by design, so each test uses a
	// unique target and prefix; those immutable rows stay in the test database.
	cleanup := func() {
		_, _ = pg.Exec(`DELETE FROM rsi_strategy_targets WHERE target=$1`, target)
	}
	t.Cleanup(cleanup)
	cleanup()

	cid, _, err := pg.InsertStrategyCandidate(ctx, db.StrategyCandidate{
		Title: prefix + "-candidate", Target: target, Hypothesis: "server evaluation fixture",
		Patch: jsonRaw(`{"kind":"tool-guidance","text":"server fixture prompt"}`), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("insert candidate: %v", err)
	}
	cand, err := pg.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := db.StrategyArtifactDigest(cand.Patch)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "fixtures", prefix+"-run.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(`{"fixture":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(`{"fixture":true}`))
	runKey := prefix + "-run"
	run, err := pg.RecordBenchmarkRun(ctx, db.BenchmarkRunInput{
		RunKey: runKey, Target: target, SubjectKind: db.BenchmarkSubjectCandidate, CandidateID: &cid,
		SubjectVersion: "v1", SubjectSHA256: digest, Evaluator: db.ShadowEvaluatorBenchReportImport,
		SuiteKey: "rsi-fixture-suite", SuiteVersion: "2026-12-16.1", FixtureVersion: "fixture-2026-12-16.1",
		Metrics: jsonRaw(recallJSON(t, recallBenchmarkMetricsValid())), ResultSummary: "fixture",
		Verdict: db.BenchmarkVerdictImproved, Status: db.BenchmarkStatusCompleted,
		ArtifactRef: "fixtures/" + prefix + "-run.json", ArtifactSHA256: hex.EncodeToString(sum[:]), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("record benchmark run: %v", err)
	}
	if err := pg.SetStrategyCandidateBenchmark(ctx, cid, jsonRaw(`["`+run.RunKey+`"]`), "fixture"); err != nil {
		t.Fatal(err)
	}
	if err := pg.TransitionStrategyCandidate(ctx, cid, db.CandidateStatusBenchmarked, "operator", "selected"); err != nil {
		t.Fatal(err)
	}
	if err := pg.TransitionStrategyCandidate(ctx, cid, db.CandidateStatusShadow, "operator", "shadow"); err != nil {
		t.Fatal(err)
	}
	return cid, run.RunKey
}

func TestRSIEvaluationPromotionAndRollbackHandlersWithDB(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("rsieval%d", time.Now().UnixNano())
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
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
	decode := func(rec *httptest.ResponseRecorder, out any) {
		t.Helper()
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("decode %s: %v", rec.Body.String(), err)
		}
	}

	cand, err := pg.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	candidateDigest, err := db.StrategyArtifactDigest(cand.Patch)
	if err != nil {
		t.Fatal(err)
	}

	// Create + run a synchronous fixture evaluation. It is recorded as a
	// completed mechanics smoke result, but R-02's gate refuses it as strategy
	// evidence because its transcript is independent of the candidate patch.
	rec := call(s.rsiEvaluationCreate, http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/evaluations", `{"async":false}`, map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create evaluation = %d body=%s", rec.Code, rec.Body.String())
	}
	var evResp struct {
		Evaluation db.ShadowEvaluation `json:"evaluation"`
	}
	decode(rec, &evResp)
	if evResp.Evaluation.Status != db.ShadowEvalCompleted || evResp.Evaluation.Verdict != db.BenchmarkVerdictImproved || len(evResp.Evaluation.Metrics) == 0 || len(evResp.Evaluation.Reproducibility) == 0 {
		t.Fatalf("completed evaluation = %+v", evResp.Evaluation)
	}
	evalID := evResp.Evaluation.ID
	if !strings.Contains(string(evResp.Evaluation.Reproducibility), "suite_manifest_sha256") {
		t.Fatalf("reproducibility missing manifest hash: %s", evResp.Evaluation.Reproducibility)
	}
	if !strings.Contains(string(evResp.Evaluation.Reproducibility), "synthetic_fixture_smoke") ||
		!strings.Contains(string(evResp.Evaluation.Reproducibility), `"strategy_evidence_registered":false`) {
		t.Fatalf("fixture reproducibility does not label synthetic smoke status: %s", evResp.Evaluation.Reproducibility)
	}
	// Evaluation list/get.
	rec = call(s.rsiEvaluationList, http.MethodGet, "/api/rsi/evaluations?candidate_id="+fmt.Sprint(cid), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list evaluations = %d", rec.Code)
	}
	rec = call(s.rsiEvaluationGet, http.MethodGet, "/api/rsi/evaluations/"+fmt.Sprint(evalID), "", map[string]string{"id": fmt.Sprint(evalID)})
	if rec.Code != http.StatusOK {
		t.Fatalf("get evaluation = %d", rec.Code)
	}

	// Neither the default latest-completed selection nor an explicit id may
	// promote a candidate from fixture-runner smoke metrics, even with a note.
	rec = call(s.rsiCandidateTransition, http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/transition",
		`{"to":"promoted","decided_by":"operator","note":"override synthetic smoke"}`, map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "fixture-runner/1") {
		t.Fatalf("fixture promotion without id = %d body=%s, want 400 naming fixture-runner/1", rec.Code, rec.Body.String())
	}
	rec = call(s.rsiCandidateTransition, http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/transition",
		`{"to":"promoted","decided_by":"operator","note":"override synthetic smoke","evaluation_id":`+fmt.Sprint(evalID)+`}`,
		map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "fixture-runner/1") && !strings.Contains(rec.Body.String(), "candidate-bound") {
		t.Fatalf("explicit fixture promotion = %d body=%s, want candidate-bound-evaluator refusal", rec.Code, rec.Body.String())
	}
	if candShadow, err := pg.GetStrategyCandidate(ctx, cid); err != nil || candShadow.Status != db.CandidateStatusShadow {
		t.Fatalf("candidate after refused synthetic promotions = %+v err=%v, want shadow", candShadow, err)
	}
	if active, err := pg.ResolveActiveStrategy(ctx, target); err != nil || active != nil {
		t.Fatalf("active after refused synthetic promotions = %+v err=%v, want builtin nil", active, err)
	}

	// A subject-digest-bound imported report is currently registered strategy
	// evidence. Promotion uses its evaluation id and records the expected
	// version/activation/target provenance.
	goodMetrics := recallJSON(t, recallImprovedMetrics())
	if err := os.WriteFile(filepath.Join(root, "bound-promotion.json"), []byte(rsiImportReportJSON(candidateDigest, "improved", goodMetrics)), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = call(s.rsiEvaluationCreate, http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/evaluations",
		`{"evaluator":"bench-report-import/1","report_ref":"bound-promotion.json","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","async":false}`,
		map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("bound import evaluation = %d body=%s", rec.Code, rec.Body.String())
	}
	var importResp struct {
		Evaluation db.ShadowEvaluation `json:"evaluation"`
	}
	decode(rec, &importResp)
	if importResp.Evaluation.Status != db.ShadowEvalCompleted || importResp.Evaluation.Verdict != db.BenchmarkVerdictImproved {
		t.Fatalf("bound import evaluation = %+v", importResp.Evaluation)
	}
	boundEvalID := importResp.Evaluation.ID
	if !strings.Contains(string(importResp.Evaluation.Reproducibility), `"strategy_evidence_registered":true`) {
		t.Fatalf("bound report reproducibility missing registered evidence marker: %s", importResp.Evaluation.Reproducibility)
	}
	rec = call(s.rsiCandidateTransition, http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/transition",
		`{"to":"promoted","decided_by":"operator","note":"promote bound report","evaluation_id":`+fmt.Sprint(boundEvalID)+`}`,
		map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusOK {
		t.Fatalf("promote transition = %d body=%s", rec.Code, rec.Body.String())
	}
	var promoted struct {
		Status     string                 `json:"status"`
		Activation *db.StrategyActivation `json:"activation"`
	}
	decode(rec, &promoted)
	if promoted.Status != db.CandidateStatusPromoted || promoted.Activation == nil || promoted.Activation.Action != db.StrategyActionPromote || promoted.Activation.VersionID == nil {
		t.Fatalf("promoted response = %+v", promoted)
	}
	if promoted.Activation.EvaluationID == nil || *promoted.Activation.EvaluationID != boundEvalID {
		t.Fatalf("promotion evaluation provenance = %+v, want candidate-bound evaluation #%d", promoted.Activation.EvaluationID, boundEvalID)
	}
	versionID := *promoted.Activation.VersionID

	rec = call(s.rsiStrategyVersionGet, http.MethodGet, "/api/rsi/strategy-versions/"+fmt.Sprint(versionID), "", map[string]string{"id": fmt.Sprint(versionID)})
	if rec.Code != http.StatusOK {
		t.Fatalf("get strategy version = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = call(s.rsiStrategyVersionList, http.MethodGet, "/api/rsi/strategy-versions?target="+target, "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"candidate_id":`+fmt.Sprint(cid)) || !strings.Contains(rec.Body.String(), `"id":`+fmt.Sprint(versionID)) {
		t.Fatalf("list strategy versions = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = call(s.rsiTargetList, http.MethodGet, "/api/rsi/targets", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), target) {
		t.Fatalf("targets = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = call(s.rsiTargetActivations, http.MethodGet, "/api/rsi/targets/"+target+"/activations", "", map[string]string{"target": target})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"action":"promote"`) {
		t.Fatalf("activations = %d body=%s", rec.Code, rec.Body.String())
	}
	active, err := pg.ResolveActiveStrategy(ctx, target)
	if err != nil || active == nil || active.ID != versionID {
		t.Fatalf("active strategy = %+v err=%v", active, err)
	}

	// Rollback policy validation + storage.
	rec = call(s.rsiTargetRollbackPolicy, http.MethodPut, "/api/rsi/targets/"+target+"/rollback-policy",
		`{"rollback_policy":{"auto_rollback":false},"reason":"manual only"}`, map[string]string{"target": target})
	if rec.Code != http.StatusOK {
		t.Fatalf("set rollback policy = %d body=%s", rec.Code, rec.Body.String())
	}

	// Operator rollback restores previous (builtin) and records provenance.
	rec = call(s.rsiTargetRollback, http.MethodPost, "/api/rsi/targets/"+target+"/rollback",
		`{"reason":"fixture operator rollback"}`, map[string]string{"target": target})
	if rec.Code != http.StatusOK {
		t.Fatalf("operator rollback = %d body=%s", rec.Code, rec.Body.String())
	}
	var rbResp struct {
		Rollback   *db.StrategyRollback   `json:"rollback"`
		Activation *db.StrategyActivation `json:"activation"`
		Target     *db.StrategyTarget     `json:"target"`
	}
	decode(rec, &rbResp)
	if rbResp.Rollback == nil || rbResp.Rollback.Outcome != db.RollbackOutcomeSucceeded || rbResp.Rollback.Trigger != db.RollbackTriggerOperator || rbResp.Activation == nil || rbResp.Activation.Action != db.StrategyActionRollback || rbResp.Target == nil || rbResp.Target.ActiveVersionID != nil {
		t.Fatalf("rollback response = %+v", rbResp)
	}
	active, err = pg.ResolveActiveStrategy(ctx, target)
	if err != nil || active != nil {
		t.Fatalf("active after rollback = %+v err=%v, want builtin", active, err)
	}
	rec = call(s.rsiRollbackList, http.MethodGet, "/api/rsi/rollbacks?target="+url.QueryEscape(target), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "fixture operator rollback") {
		t.Fatalf("rollback list = %d body=%s", rec.Code, rec.Body.String())
	}
}

func rsiImportReportJSON(subjectSHA, verdict, metricsJSON string) string {
	return fmt.Sprintf(`{"schema":"obsidra.bench-report/1","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","evaluator":"bench-report-import/1","subject_kind":"candidate","subject_version":"cand-v1","subject_sha256":%q,"verdict":%q,"metrics":%s}`,
		subjectSHA, verdict, metricsJSON)
}

func TestRSIImportEvaluationWithDB(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("rsiimp%d", time.Now().UnixNano())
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
	goodMetrics := recallJSON(t, recallImprovedMetrics())
	if err := os.WriteFile(filepath.Join(root, "import.json"), []byte(rsiImportReportJSON(digest, "improved", goodMetrics)), 0o600); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/evaluations",
		strings.NewReader(`{"evaluator":"bench-report-import/1","report_ref":"import.json","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","async":false}`))
	req.SetPathValue("id", fmt.Sprint(cid))
	rec := httptest.NewRecorder()
	s.rsiEvaluationCreate(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("import evaluation = %d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Evaluation db.ShadowEvaluation `json:"evaluation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Evaluation.Status != db.ShadowEvalCompleted || out.Evaluation.Verdict != "improved" || !strings.Contains(string(out.Evaluation.Reproducibility), "report_sha256") {
		t.Fatalf("imported evaluation = %+v reproducibility=%s", out.Evaluation, out.Evaluation.Reproducibility)
	}
	if !strings.Contains(string(out.Evaluation.Metrics), `"verified_findings":3`) {
		t.Fatalf("imported metrics lost verified_findings: %s", out.Evaluation.Metrics)
	}
	// Valid bound report can justify promotion with an explicit evaluation id.
	treq := httptest.NewRequest(http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/transition",
		strings.NewReader(`{"to":"promoted","decided_by":"operator","note":"bound report promote","evaluation_id":`+fmt.Sprint(out.Evaluation.ID)+`}`))
	treq.SetPathValue("id", fmt.Sprint(cid))
	trec := httptest.NewRecorder()
	s.rsiCandidateTransition(trec, treq)
	if trec.Code != http.StatusOK {
		t.Fatalf("promote with bound report = %d body=%s", trec.Code, trec.Body.String())
	}
}

func TestRSIImportEvaluationRejectsUnboundOrIncompleteReport(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("rsiimpbad%d", time.Now().UnixNano())
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	target := "tool-guidance:" + prefix
	cid, _ := rsiServerFixture(t, s, pg, prefix, target, root)
	cand, err := pg.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := db.StrategyArtifactDigest(cand.Patch)
	goodMetrics := `{"vulnerability_recall":0.8,"acceptance_rate":0.9,"samples":{"cases":6},"failures":{"candidate":0},"regressions":[]}`
	cases := []struct {
		name string
		body string
		want string
	}{
		{"wrong subject digest", rsiImportReportJSON(strings.Repeat("f", 64), "improved", goodMetrics), "subject_sha256"},
		{"missing subject kind", `{"suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","subject_version":"v1","subject_sha256":"` + digest + `","verdict":"improved","metrics":` + goodMetrics + `}`, "subject_kind"},
		{"missing subject version", `{"suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","subject_kind":"candidate","subject_sha256":"` + digest + `","verdict":"improved","metrics":` + goodMetrics + `}`, "subject_version"},
		{"empty metrics", rsiImportReportJSON(digest, "improved", `{}`), "metrics"},
		{"missing samples", rsiImportReportJSON(digest, "improved", `{"acceptance_rate":0.9}`), "samples"},
		{"string cases", rsiImportReportJSON(digest, "improved", `{"acceptance_rate":0.9,"samples":{"cases":"6"}}`), "samples.cases"},
		{"zero cases", rsiImportReportJSON(digest, "improved", `{"acceptance_rate":0.9,"samples":{"cases":0}}`), "samples.cases"},
		{"no allowlisted metric", rsiImportReportJSON(digest, "improved", `{"samples":{"cases":6},"bogus_metric":1}`), "allowlisted"},
		{"suite mismatch", strings.Replace(rsiImportReportJSON(digest, "improved", goodMetrics), `"suite_key":"rsi-fixture-suite"`, `"suite_key":"other-suite"`, 1), "suite_key"},
	}
	for i, tc := range cases {
		name := fmt.Sprintf("bad%d.json", i)
		if err := os.WriteFile(filepath.Join(root, name), []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/evaluations",
			strings.NewReader(`{"evaluator":"bench-report-import/1","report_ref":"`+name+`","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","async":false}`))
		req.SetPathValue("id", fmt.Sprint(cid))
		rec := httptest.NewRecorder()
		s.rsiEvaluationCreate(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: handler status = %d body=%s", tc.name, rec.Code, rec.Body.String())
		}
		var out struct {
			Evaluation db.ShadowEvaluation `json:"evaluation"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.Evaluation.Status != db.ShadowEvalIncomplete || out.Evaluation.Verdict != "" || !strings.Contains(out.Evaluation.Error, tc.want) {
			t.Fatalf("%s: evaluation = %+v (want incomplete containing %q)", tc.name, out.Evaluation, tc.want)
		}
		// Never eligible for promotion; status stays shadow and no active version surfaces.
		treq := httptest.NewRequest(http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/transition",
			strings.NewReader(`{"to":"promoted","decided_by":"operator","evaluation_id":`+fmt.Sprint(out.Evaluation.ID)+`}`))
		treq.SetPathValue("id", fmt.Sprint(cid))
		trec := httptest.NewRecorder()
		s.rsiCandidateTransition(trec, treq)
		if trec.Code != http.StatusBadRequest {
			t.Fatalf("%s: promotion with incomplete report = %d body=%s", tc.name, trec.Code, trec.Body.String())
		}
	}
	c, _ := pg.GetStrategyCandidate(ctx, cid)
	if c.Status != db.CandidateStatusShadow {
		t.Fatalf("candidate status after refused promotions = %q", c.Status)
	}
	if active, _ := pg.ResolveActiveStrategy(ctx, target); active != nil && active.CandidateID != nil && *active.CandidateID == cid {
		t.Fatalf("unbound/incomplete report activated a version: %+v", active)
	}
}

func TestRSIIncompleteEvaluationBlocksPromotion(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	prefix := fmt.Sprintf("rsiinc%d", time.Now().UnixNano())
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	target := "tool-guidance:" + prefix
	cid, _ := rsiServerFixture(t, s, pg, prefix, target, root)

	// Custom suite root with a manifest but no transcript: the runner records
	// an incomplete evaluation, which cannot justify promotion.
	suiteRoot := t.TempDir()
	dir := filepath.Join(suiteRoot, "rsi-broken-suite")
	if err := os.MkdirAll(filepath.Join(dir, "fixtures"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"suite_key":"rsi-broken-suite","suite_version":"1.0","fixture_version":"fx1","evaluator":"fixture-runner/1","thresholds":{"min_samples":1},"cases":[{"case_id":"p1","kind":"positive","input":"x","expected":"finding","ground_truth":{}}]}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OBSIDRA_RSI_FIXTURE_SUITE_ROOT", suiteRoot)

	req := httptest.NewRequest(http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/evaluations",
		strings.NewReader(`{"suite_key":"rsi-broken-suite","async":false}`))
	req.SetPathValue("id", fmt.Sprint(cid))
	rec := httptest.NewRecorder()
	s.rsiEvaluationCreate(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("broken suite evaluation = %d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Evaluation db.ShadowEvaluation `json:"evaluation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Evaluation.Status != db.ShadowEvalIncomplete || out.Evaluation.Verdict != "" || out.Evaluation.Error == "" {
		t.Fatalf("incomplete evaluation = %+v", out.Evaluation)
	}
	// Promotion via transition handler is refused (400) and status unchanged.
	treq := httptest.NewRequest(http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/transition",
		strings.NewReader(`{"to":"promoted","decided_by":"operator","evaluation_id":`+fmt.Sprint(out.Evaluation.ID)+`}`))
	treq.SetPathValue("id", fmt.Sprint(cid))
	trec := httptest.NewRecorder()
	s.rsiCandidateTransition(trec, treq)
	if trec.Code != http.StatusBadRequest || !strings.Contains(trec.Body.String(), "completed shadow evaluation") {
		t.Fatalf("promote incomplete evaluation = %d body=%s", trec.Code, trec.Body.String())
	}
	cand, _ := pg.GetStrategyCandidate(context.Background(), cid)
	if cand.Status != db.CandidateStatusShadow {
		t.Fatalf("candidate status after refused promotion = %q", cand.Status)
	}
	if active, _ := pg.ResolveActiveStrategy(context.Background(), target); active != nil && active.CandidateID != nil && *active.CandidateID == cid {
		t.Fatalf("refused promotion activated a version: %+v", active)
	}
}
