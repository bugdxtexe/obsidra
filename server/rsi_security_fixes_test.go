package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"obsidra/db"
)

func TestEffectiveDreamerModeFailsClosedOnPauseReadError(t *testing.T) {
	// F5: unreadable pause state must suppress Dreamer even when env says on.
	t.Setenv("OBSIDRA_DREAMER", "on")
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database: %v", err)
	}
	tmp, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	// Close the DB so pause/setting reads fail, then call effectiveDreamerMode.
	_ = tmp.Close()
	s := &Server{m: &Manager{pg: tmp}}
	if got := s.effectiveDreamerMode(context.Background()); got != db.RSIDreamerModeOff {
		t.Fatalf("effectiveDreamerMode with unreadable pause = %q, want off (fail closed)", got)
	}
}

func TestSlice5LessonRetireNULReasonRejectedAndSentinelAbsent(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	task, err := pg.CreateTask("lesson nul reason task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	var lid int64
	if err := pg.QueryRowContext(ctx, `INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,status) VALUES($1,'caution','nul cue','nul action','candidate') RETURNING id`, fmt.Sprintf("fb:nul:%d", task.ID)).Scan(&lid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM rsi_lessons WHERE id=$1`, lid)
	})
	// F11: NUL in reason is a 400, not a 500.
	rec := rsiMemoryCall(s.rsiLessonLifecycle("retire"), http.MethodPost, "/api/rsi/lessons/"+fmt.Sprint(lid)+"/retire", "{\"reason\":\"bad\\u0000reason\"}", map[string]string{"id": fmt.Sprint(lid)})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("NUL retire reason = %d body=%s", rec.Code, rec.Body.String())
	}
	// Audit reason sentinel must never appear in operator responses.
	secret := "SENTINEL_LESSON_AUDIT_SECRET"
	if _, err := db.AppendRSIAudit(ctx, pg, db.RSIAuditEntry{Actor: "obsidra", Action: "test.sentinel", ObjectKind: "lesson", ObjectID: fmt.Sprint(lid), Reason: secret}); err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiLessonsList, http.MethodGet, "/api/rsi/lessons?status=candidate", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("lessons list = %d", rec.Code)
	}
	rsiAssertNoSentinel(t, rec.Body.String(), secret)
	// Lesson response has no audit secret even when audit row exists.
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if _, ok := body["lessons"]; !ok {
		t.Fatalf("lessons response shape = %s", rec.Body.String())
	}
}

// T130/review-gap: every new RSI route is wrapped by the existing requireAuth
// middleware; unauthenticated and bogus-token requests must be rejected before
// any handler runs (401), with no body/DB side effects.
func TestNewRSIRoutesRequireAuth(t *testing.T) {
	s := &Server{}
	type route struct {
		name string
		h    http.HandlerFunc
	}
	routes := []route{
		{"budget get", s.rsiTaskBudgetGet},
		{"budget put", s.rsiTaskBudgetPut},
		{"experiments list", s.rsiExperimentsList},
		{"experiment get", s.rsiExperimentGet},
		{"lessons list", s.rsiLessonsList},
		{"lesson retire", s.rsiLessonLifecycle("retire")},
		{"lesson restore", s.rsiLessonLifecycle("restore")},
		{"skill effectiveness", s.rsiSkillEffectiveness},
		{"routing decisions", s.rsiSkillRoutingDecisions},
		{"edge stats", s.rsiEdgeStats},
		{"risk tiers", s.rsiRiskTiers},
		{"finding risk tier", s.rsiFindingRiskTier},
		{"critic mode get", s.rsiCriticModeGet},
		{"critic mode put", s.rsiCriticModePut},
		{"critic reviews", s.rsiCriticReviewsList},
		{"finding challenge", s.rsiFindingChallenge},
		{"finding counterevidence", s.rsiFindingCounterevidence},
		{"finding acceptance", s.rsiFindingAcceptance},
		{"dashboard", s.rsiDashboard},
		{"schedules", s.rsiSchedules},
		{"schedule item", s.rsiScheduleItem},
		{"schedule run", s.rsiScheduleRun},
		{"alert rules", s.rsiAlertRules},
		{"alert rule item", s.rsiAlertRuleItem},
		{"alerts list", s.rsiAlertsList},
		{"alert retry", s.rsiAlertRetry},
		{"alert resolve", s.rsiAlertResolve},
		{"metric definitions", s.rsiMetricDefinitions},
		{"audit list", s.rsiAuditList},
		{"automation get", s.rsiAutomationGet},
		{"automation pause", s.rsiAutomationPause},
	}
	for _, rt := range routes {
		for _, token := range []string{"", "bogus-token"} {
			h := s.requireAuth(rt.h)
			req := httptest.NewRequest(http.MethodGet, "/api/rsi/test", nil)
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s (token=%q) = %d, want 401", rt.name, token, rec.Code)
			}
		}
	}
}
