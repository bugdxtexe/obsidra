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
	"time"
)

// T130 sentinel sweep across the new operator read surfaces: a synthetic secret
// stored only in DB settings must never appear in RSI API responses (dashboard,
// metrics, alerts, schedules, audit, experiments, lessons, edge/risk, findings,
// automation). This complements the targeted budget/lesson/memory sentinel tests.
func TestSentinelSecretAbsentFromRSIReadSurfaces(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	s.jwtKey = []byte("audit-web-sentinel-route-key")
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	const sentinel = "SENTINEL_ROUND3_SECRET_9f3a7c"
	t.Setenv("OBSIDRA_RSI_TEST_SENTINEL", sentinel)
	if err := pg.SetSetting("rsi_test_sentinel_secret", sentinel); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM settings WHERE key='rsi_test_sentinel_secret'`)
	})
	type readSurface struct {
		name string
		path string
	}
	readSurfaces := []readSurface{
		{"dashboard", "/api/rsi/dashboard"},
		{"metrics", "/api/rsi/metrics/definitions"},
		{"alerts", "/api/rsi/alerts"},
		{"alert rules", "/api/rsi/alert-rules"},
		{"schedules", "/api/rsi/schedules"},
		{"audit", "/api/rsi/audit"},
		{"experiments", "/api/rsi/experiments"},
		{"lessons", "/api/rsi/lessons"},
		{"edge stats", "/api/rsi/edge/stats"},
		{"risk tiers", "/api/rsi/risk-tiers"},
		{"routing decisions", "/api/rsi/skill-routing-decisions"},
		{"automation", "/api/rsi/automation"},
		{"findings", "/api/exploration/findings?limit=20"},
		{"finding cold reviews", "/api/exploration/findings/1/cold-reviews"},
		{"candidates", "/api/rsi/candidates"},
		{"benchmark runs", "/api/rsi/benchmarks"},
		{"targets", "/api/rsi/targets"},
		{"rollbacks", "/api/rsi/rollbacks"},
		{"evaluations", "/api/rsi/evaluations"},
		{"capability snapshots", "/api/rsi/capability?limit=10"},
		{"memory health", "/api/rsi/memory/health"},
		{"memory proposals", "/api/rsi/memory/proposals"},
		{"blindspots", "/api/rsi/blindspots"},
		{"learnings", "/api/rsi/learnings"},
		{"legislation", "/api/rsi/legislation"},
		{"kb list", "/api/rsi/kb"},
		{"skill effectiveness", "/api/rsi/skills/effectiveness"},
		{"strategy versions", "/api/rsi/strategy-versions"},
		{"dreamer status", "/api/rsi/dreamer"},
	}
	doGet := func(path, bearer string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		handler.ServeHTTP(rec, req)
		return rec
	}
	for _, h := range readSurfaces {
		if rec := doGet(h.path, ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s unauthenticated status=%d, want 401 (through Handler/mux)", h.name, rec.Code)
		}
		rec := doGet(h.path, token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s authenticated status=%d body=%.200s", h.name, rec.Code, rec.Body.String())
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
		// rsi_benchmark_runs is append-only by trigger, so the run and candidate
		// rows are intentionally left in place; unique keys keep repeat runs clean.
	})
	runKey := fmt.Sprintf("sentinel-bench-%d", time.Now().UnixNano())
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
		path string
	}{
		{"benchmark get", "/api/rsi/benchmarks/" + runKey},
		{"evaluation get", "/api/rsi/evaluations/" + fmt.Sprint(evalID)},
		{"evaluation list", "/api/rsi/evaluations?limit=10"},
		{"benchmark list", "/api/rsi/benchmarks"},
	} {
		rec := doGet(call.path, token)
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
