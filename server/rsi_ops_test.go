package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

func TestRSIOpsHandlersValidateBeforeDB(t *testing.T) {
	s := &Server{}
	if rec := rsiMemoryCall(s.rsiDashboard, http.MethodGet, "/api/rsi/dashboard?from=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("dashboard bad from = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiDashboard, http.MethodGet, "/api/rsi/dashboard?from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("dashboard inverted window = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiDashboard, http.MethodGet, "/api/rsi/dashboard", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("dashboard no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiSchedules, http.MethodGet, "/api/rsi/schedules", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("schedules no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiSchedules, http.MethodPost, "/api/rsi/schedules", ``, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("schedule empty body = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiSchedules, http.MethodPost, "/api/rsi/schedules", `{"name":"x","cadence":"hourly"}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("schedule bad cadence = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := rsiMemoryCall(s.rsiSchedules, http.MethodPost, "/api/rsi/schedules", `{"name":"x","cadence":"daily","at_time":"09:00","timezone":"UTC"}`, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("schedule valid no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiScheduleItem, http.MethodPut, "/api/rsi/schedules/abc", `{}`, map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("schedule item bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiScheduleItem, http.MethodPut, "/api/rsi/schedules/1", `{"name":"x"}`, map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("schedule item no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiScheduleRun, http.MethodPost, "/api/rsi/schedules/abc/run", ``, map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("schedule run bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiScheduleRun, http.MethodPost, "/api/rsi/schedules/1/run", ``, map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("schedule run no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAlertRules, http.MethodGet, "/api/rsi/alert-rules", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("alert rules no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAlertRules, http.MethodPost, "/api/rsi/alert-rules", `{"kind":"rollback"}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("alert rule missing name = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAlertRules, http.MethodPost, "/api/rsi/alert-rules", `{"name":"x","kind":"rollback"}`, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("alert rule valid no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAlertsList, http.MethodGet, "/api/rsi/alerts?status=bogus", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("alerts bad status = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAlertsList, http.MethodGet, "/api/rsi/alerts", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("alerts no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAlertRetry, http.MethodPost, "/api/rsi/alerts/abc/retry", ``, map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("alert retry bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAlertRetry, http.MethodPost, "/api/rsi/alerts/1/retry", ``, map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("alert retry no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiMetricDefinitions, http.MethodGet, "/api/rsi/metrics/definitions", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("metric definitions no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAuditList, http.MethodGet, "/api/rsi/audit?limit=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("audit bad limit = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAuditList, http.MethodGet, "/api/rsi/audit", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAutomationGet, http.MethodGet, "/api/rsi/automation", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("automation get no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAutomationPause, http.MethodPost, "/api/rsi/automation/pause", `{}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("automation pause missing bool = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiAutomationPause, http.MethodPost, "/api/rsi/automation/pause", `{"paused":true}`, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("automation pause no DB = %d", rec.Code)
	}
}

func TestRSIOpsEndpointsWithDB(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	// Clean mutable settings used by this test.
	_, _ = pg.ExecContext(ctx, `DELETE FROM settings WHERE key=$1`, db.SettingRSIAutomationPaused)
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM settings WHERE key=$1`, db.SettingRSIAutomationPaused)
	})

	// Dashboard empty-ish shape with honest KPI statuses.
	rec := rsiMemoryCall(s.rsiDashboard, http.MethodGet, "/api/rsi/dashboard", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kpis"`) || !strings.Contains(rec.Body.String(), `"insufficient_data"`) || !strings.Contains(rec.Body.String(), `"automation"`) || !strings.Contains(rec.Body.String(), `"metric_definitions"`) || !strings.Contains(rec.Body.String(), `"risk_tiers"`) {
		t.Fatalf("dashboard = %d body=%s", rec.Code, rec.Body.String())
	}
	// Audit list endpoint filters/pages existing foundation rows.
	rec = rsiMemoryCall(s.rsiAuditList, http.MethodGet, "/api/rsi/audit?limit=5", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"audit"`) || !strings.Contains(rec.Body.String(), `"has_more"`) {
		t.Fatalf("audit list = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiAuditList, http.MethodGet, "/api/rsi/audit?actor=no-such-actor", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"audit":[]`) {
		t.Fatalf("audit filter = %d body=%s", rec.Code, rec.Body.String())
	}

	// Schedules CRUD + run idempotency.
	rec = rsiMemoryCall(s.rsiSchedules, http.MethodPost, "/api/rsi/schedules", `{"name":"ops schedule","kind":"capability_snapshot","cadence":"daily","at_time":"09:00","timezone":"UTC","window_days":1,"enabled":true}`, nil)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"name":"ops schedule"`) {
		t.Fatalf("create schedule = %d body=%s", rec.Code, rec.Body.String())
	}
	var schedOut struct {
		Schedule db.RSISchedule `json:"schedule"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &schedOut)
	schedID := schedOut.Schedule.ID
	t.Cleanup(func() { _ = pg.DeleteRSISchedule(context.Background(), schedID, "test-cleanup") })
	rec = rsiMemoryCall(s.rsiSchedules, http.MethodGet, "/api/rsi/schedules", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ops schedule"`) {
		t.Fatalf("list schedules = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiScheduleRun, http.MethodPost, fmt.Sprintf("/api/rsi/schedules/%d/run", schedID), ``, map[string]string{"id": fmt.Sprint(schedID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"created":true`) {
		t.Fatalf("run schedule = %d body=%s", rec.Code, rec.Body.String())
	}
	var runOut struct {
		Result db.ScheduleRunResult `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &runOut)
	rec = rsiMemoryCall(s.rsiScheduleRun, http.MethodPost, fmt.Sprintf("/api/rsi/schedules/%d/run", schedID), ``, map[string]string{"id": fmt.Sprint(schedID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"created":false`) {
		t.Fatalf("rerun schedule idempotent = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiScheduleItem, http.MethodPut, fmt.Sprintf("/api/rsi/schedules/%d", schedID), `{"name":"ops schedule v2","kind":"capability_snapshot","cadence":"weekly","at_time":"10:00","day_of_week":2,"timezone":"UTC","window_days":7,"enabled":false}`, map[string]string{"id": fmt.Sprint(schedID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ops schedule v2"`) || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("update schedule = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiScheduleItem, http.MethodPut, "/api/rsi/schedules/99999999", `{"name":"missing"}`, map[string]string{"id": "99999999"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing schedule update = %d body=%s", rec.Code, rec.Body.String())
	}

	// Scheduler tick idempotency + pause suppression.
	due, err := pg.CreateRSISchedule(ctx, db.RSIScheduleInput{Name: "due schedule", Cadence: "daily", AtTime: "00:00", Timezone: "UTC", WindowDays: 1, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteRSISchedule(context.Background(), due.ID, "test-cleanup") })
	tickNow := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	if _, err := pg.ExecContext(ctx, `UPDATE rsi_schedules SET next_run_at=$2 WHERE id=$1`, due.ID, tickNow.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Disable the first schedule so the tick only sees the due one.
	_, _ = pg.ExecContext(ctx, `UPDATE rsi_schedules SET enabled=false WHERE id=$1`, schedID)
	results := s.runRSISchedulerTick(ctx, tickNow)
	if len(results) != 1 || results[0].ScheduleID != due.ID || !results[0].Created {
		t.Fatalf("scheduler tick results = %+v", results)
	}
	// Simulate restart/retry for the same window: force due again and rerun; no duplicate snapshot.
	_, _ = pg.ExecContext(ctx, `UPDATE rsi_schedules SET next_run_at=$2 WHERE id=$1`, due.ID, tickNow.Add(-time.Minute))
	results = s.runRSISchedulerTick(ctx, tickNow)
	if len(results) != 1 || results[0].Created || results[0].SnapshotID != results[0].SnapshotID || results[0].WindowKey != "2026-12-17" {
		t.Fatalf("scheduler tick replay results = %+v", results)
	}
	// Pause suppresses automation; manual runs/snapshots remain available via API.
	rec = rsiMemoryCall(s.rsiAutomationPause, http.MethodPost, "/api/rsi/automation/pause", `{"paused":true,"reason":"maintenance window"}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"effective_paused":true`) {
		t.Fatalf("pause automation = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiAutomationGet, http.MethodGet, "/api/rsi/automation", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"paused":true`) {
		t.Fatalf("get automation = %d body=%s", rec.Code, rec.Body.String())
	}
	_, _ = pg.ExecContext(ctx, `UPDATE rsi_schedules SET next_run_at=$2 WHERE id=$1`, due.ID, tickNow.Add(-time.Minute))
	pausedRes := s.runRSISchedulerTick(ctx, tickNow.AddDate(0, 0, 1))
	if len(pausedRes) != 1 || !pausedRes[0].Skipped || pausedRes[0].Created {
		t.Fatalf("paused scheduler tick = %+v", pausedRes)
	}
	// Unpause (audited).
	rec = rsiMemoryCall(s.rsiAutomationPause, http.MethodPost, "/api/rsi/automation/pause", `{"paused":false,"reason":"resume"}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"effective_paused":false`) {
		t.Fatalf("unpause automation = %d body=%s", rec.Code, rec.Body.String())
	}

	// Alert rule CRUD + events list/retry/resolve.
	rec = rsiMemoryCall(s.rsiAlertRules, http.MethodPost, "/api/rsi/alert-rules", `{"name":"ops alert rule","kind":"rollback","severity":"warning","cooldown_seconds":60,"config":{"metric":"rollback_success","threshold":1},"enabled":true}`, nil)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"ops alert rule"`) {
		t.Fatalf("create alert rule = %d body=%s", rec.Code, rec.Body.String())
	}
	var ruleOut struct {
		Rule db.RSIAlertRule `json:"alert_rule"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ruleOut)
	ruleID := ruleOut.Rule.ID
	t.Cleanup(func() { _ = pg.DeleteRSIAlertRule(context.Background(), ruleID, "test-cleanup") })
	if rec := rsiMemoryCall(s.rsiAlertRules, http.MethodPost, "/api/rsi/alert-rules", `{"name":"bad","kind":"bogus"}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad alert rule = %d body=%s", rec.Code, rec.Body.String())
	}
	ev, _, err := pg.FireAlertEvent(ctx, ruleID, "rollback:ops-test", map[string]any{"rollback_id": int64(9), "reason": "failed"}, time.Now().UTC(), "operator")
	if err != nil {
		t.Fatalf("fire alert: %v", err)
	}
	rec = rsiMemoryCall(s.rsiAlertsList, http.MethodGet, "/api/rsi/alerts?status=firing", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"dedupe_key":"rollback:ops-test"`) {
		t.Fatalf("alerts list = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiAlertRetry, http.MethodPost, fmt.Sprintf("/api/rsi/alerts/%d/retry", ev.ID), ``, map[string]string{"id": fmt.Sprint(ev.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"delivery_attempts":1`) {
		t.Fatalf("alert retry = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiAlertResolve, http.MethodPost, fmt.Sprintf("/api/rsi/alerts/%d/resolve", ev.ID), `{"reason":"fixed"}`, map[string]string{"id": fmt.Sprint(ev.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"resolved"`) {
		t.Fatalf("alert resolve = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := rsiMemoryCall(s.rsiAlertRetry, http.MethodPost, fmt.Sprintf("/api/rsi/alerts/%d/retry", ev.ID), ``, map[string]string{"id": fmt.Sprint(ev.ID)}); rec.Code != http.StatusConflict {
		t.Fatalf("retry resolved alert = %d body=%s", rec.Code, rec.Body.String())
	}

	// Metric definitions endpoint seeds/returns versioned definitions.
	rec = rsiMemoryCall(s.rsiMetricDefinitions, http.MethodGet, "/api/rsi/metrics/definitions", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"cost_per_verified_finding"`) || !strings.Contains(rec.Body.String(), `"version":1`) {
		t.Fatalf("metric definitions = %d body=%s", rec.Code, rec.Body.String())
	}

	// Existing manual capability snapshot API shape stays compatible (additive fields only).
	rec = rsiMemoryCall(s.rsiCapabilitySnapshot, http.MethodPost, "/api/rsi/capability/snapshot", `{"days":1,"generated_by":"ops-test"}`, nil)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"generated_by":"ops-test"`) || !strings.Contains(rec.Body.String(), `"window_start"`) {
		t.Fatalf("manual snapshot API = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiCapabilityList, http.MethodGet, "/api/rsi/capability?limit=5", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"snapshots"`) {
		t.Fatalf("capability list API = %d body=%s", rec.Code, rec.Body.String())
	}
	// Dashboard reconciles schedule/alert/pause state.
	rec = rsiMemoryCall(s.rsiDashboard, http.MethodGet, "/api/rsi/dashboard", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ops alert rule"`) || !strings.Contains(rec.Body.String(), `"ops schedule"`) || !strings.Contains(rec.Body.String(), `"automation"`) {
		t.Fatalf("dashboard after seeding = %d body=%s", rec.Code, rec.Body.String())
	}
	_ = runOut
}
