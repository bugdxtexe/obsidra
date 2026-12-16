package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// T130 sentinel sweep across the new operator read surfaces: a synthetic secret
// stored only in DB settings must never appear in RSI API responses (dashboard,
// metrics, alerts, schedules, audit, experiments, lessons, edge/risk, findings,
// automation). This complements the targeted budget/lesson/memory sentinel tests.
func TestSentinelSecretAbsentFromRSIReadSurfaces(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	const sentinel = "SENTINEL_ROUND3_SECRET_9f3a7c"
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
}
