package server

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// T130 sentinel sweep across the new operator read surfaces: a synthetic secret
// stored only in DB settings must never appear in RSI API responses (dashboard,
// metrics, alerts, schedules, audit, experiments, lessons, edge/risk, findings,
// automation). This complements the targeted budget/lesson/memory sentinel tests.
func TestSentinelSecretAbsentFromRSIReadSurfaces(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	const sentinel = "SENTINEL_ROUND3_SECRET_9f3a7c"
	t.Setenv("OBSIDRA_RSI_TEST_SENTINEL", sentinel)
	if err := pg.SetSetting("rsi_test_sentinel_secret", sentinel); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM settings WHERE key='rsi_test_sentinel_secret'`)
	})
	type handler struct {
		name string
		fn   http.HandlerFunc
		path string
	}
	handlers := []handler{
		{"dashboard", s.rsiDashboard, "/api/rsi/dashboard"},
		{"metrics", s.rsiMetricDefinitions, "/api/rsi/metrics/definitions"},
		{"alerts", s.rsiAlertsList, "/api/rsi/alerts"},
		{"alert rules", s.rsiAlertRules, "/api/rsi/alert-rules"},
		{"schedules", s.rsiSchedules, "/api/rsi/schedules"},
		{"audit", s.rsiAuditList, "/api/rsi/audit"},
		{"experiments", s.rsiExperimentsList, "/api/rsi/experiments"},
		{"lessons", s.rsiLessonsList, "/api/rsi/lessons"},
		{"edge stats", s.rsiEdgeStats, "/api/rsi/edge/stats"},
		{"risk tiers", s.rsiRiskTiers, "/api/rsi/risk-tiers"},
		{"routing decisions", s.rsiSkillRoutingDecisions, "/api/rsi/skills/routing-decisions"},
		{"automation", s.rsiAutomationGet, "/api/rsi/automation"},
		{"findings", s.findings, "/api/exploration/findings?limit=20"},
		{"finding cold reviews", s.listFindingColdReviewsHandler, "/api/rsi/findings/1/cold-reviews"},
		{"candidates", s.rsiCandidateList, "/api/rsi/candidates"},
		{"benchmark runs", s.rsiBenchmarkList, "/api/rsi/benchmarks"},
		{"targets", s.rsiTargetList, "/api/rsi/targets"},
		{"rollbacks", s.rsiRollbackList, "/api/rsi/rollbacks"},
		{"evaluations", s.rsiEvaluationList, "/api/rsi/evaluations"},
		{"capability snapshots", s.rsiCapabilityList, "/api/rsi/capability/snapshots"},
		{"memory health", s.rsiMemoryHealth, "/api/rsi/memory/health"},
		{"memory proposals", s.rsiMemoryProposalsList, "/api/rsi/memory/proposals"},
		{"blindspots", s.rsiBlindspotsList, "/api/rsi/blindspots"},
		{"learnings", s.rsiLearningsList, "/api/rsi/learnings"},
		{"legislation", s.rsiLegislationList, "/api/rsi/legislation"},
		{"kb list", s.rsiKBList, "/api/rsi/kb"},
		{"skill effectiveness", s.rsiSkillEffectiveness, "/api/rsi/skills/effectiveness"},
		{"strategy versions", s.rsiStrategyVersionList, "/api/rsi/strategy-versions"},
		{"dreamer status", s.rsiDreamerStatus, "/api/rsi/dreamer"},
	}
	for _, h := range handlers {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, h.path, nil)
		req.SetPathValue("id", "1")
		h.fn(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%.200s", h.name, rec.Code, rec.Body.String())
		}
		if containsSubstring(rec.Body.String(), sentinel) {
			t.Fatalf("%s leaked the DB sentinel secret", h.name)
		}
	}
	// Non-empty benchmark artifact + evaluation reproducibility outputs must also
	// stay free of the injected sentinel.
	var candID int64
	if err := pg.QueryRowContext(context.Background(), `INSERT INTO rsi_strategy_candidates(title,target,hypothesis,status) VALUES('sentinel bench candidate','tool-guidance:sentinel','hypothesis','shadow') RETURNING id`).Scan(&candID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM rsi_shadow_evaluations WHERE candidate_id=$1`, candID)
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM rsi_benchmark_runs WHERE candidate_id=$1`, candID)
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM rsi_strategy_candidates WHERE id=$1`, candID)
	})
	const runKey = "sentinel-bench-run-1"
	const digest = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := pg.ExecContext(context.Background(), `INSERT INTO rsi_benchmark_runs(run_key,target,subject_kind,candidate_id,subject_version,subject_sha256,evaluator,suite_key,suite_version,fixture_version,baseline_version,metrics,result_summary,verdict,status,artifact_ref,artifact_sha256,completed_at,created_by)
VALUES($1,'tool-guidance:sentinel','candidate',$2,'v1',$3,'fixture-runner/1','rsi-fixture-suite','1.0','fx-1.0','builtin','{"acceptance_rate":0.9}'::jsonb,'fixture summary','improved','completed','artifact://fixture/sentinel-report',$3,now(),'test')`, runKey, candID, digest); err != nil {
		t.Fatal(err)
	}
	var evalID int64
	if err := pg.QueryRowContext(context.Background(), `INSERT INTO rsi_shadow_evaluations(candidate_id,target,baseline_version,candidate_version,suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,reproducibility,created_by,completed_at)
VALUES($1,'tool-guidance:sentinel','builtin','v1','rsi-fixture-suite','1.0','fx-1.0','fixture-runner/1','completed','improved','{"acceptance_rate":0.9}'::jsonb,'{"fixture_suite":"rsi-fixture-suite","fixture_version":"fx-1.0","reproducible":true}'::jsonb,'test',now()) RETURNING id`, candID).Scan(&evalID); err != nil {
		t.Fatal(err)
	}
	for _, call := range []struct {
		name string
		fn   http.HandlerFunc
		path string
		vals map[string]string
	}{
		{"benchmark get", s.rsiBenchmarkGet, "/api/rsi/benchmarks/" + runKey, map[string]string{"run_key": runKey}},
		{"evaluation get", s.rsiEvaluationGet, "/api/rsi/evaluations/1", map[string]string{"id": fmt.Sprint(evalID)}},
		{"evaluation list", s.rsiEvaluationList, "/api/rsi/evaluations?limit=10", nil},
		{"benchmark list", s.rsiBenchmarkList, "/api/rsi/benchmarks", nil},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, call.path, nil)
		for k, v := range call.vals {
			req.SetPathValue(k, v)
		}
		call.fn(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%.200s", call.name, rec.Code, rec.Body.String())
		}
		if containsSubstring(rec.Body.String(), sentinel) {
			t.Fatalf("%s leaked the sentinel secret", call.name)
		}
	}
}

// T130: synthetic sentinel in environment + DB settings must not appear in server
// logs emitted while serving operator/RSI read endpoints and routine error paths.
func TestSentinelSecretAbsentFromLogs(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	const sentinel = "SENTINEL_LOG_SWEEP_SECRET_71c2"
	t.Setenv("OBSIDRA_RSI_TEST_SENTINEL", sentinel)
	if err := pg.SetSetting("rsi_test_sentinel_secret", sentinel); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM settings WHERE key='rsi_test_sentinel_secret'`)
	})
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	for _, call := range []struct {
		path string
		fn   http.HandlerFunc
	}{
		{"/api/rsi/dashboard", s.rsiDashboard},
		{"/api/rsi/lessons", s.rsiLessonsList},
		{"/api/rsi/audit", s.rsiAuditList},
		{"/api/rsi/health", s.rsiMemoryHealth},
		{"/api/rsi/edge/stats", s.rsiEdgeStats},
		{"/api/rsi/risk-tiers", s.rsiRiskTiers},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, call.path, nil)
		call.fn(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d", call.path, rec.Code)
		}
	}
	// Force a handled error path (invalid limit) to exercise logging too.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/rsi/lessons?limit=bad", nil)
	s.rsiLessonsList(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad limit status=%d", rec.Code)
	}
	if strings.Contains(buf.String(), sentinel) {
		t.Fatalf("server logs leaked sentinel secret")
	}
}
