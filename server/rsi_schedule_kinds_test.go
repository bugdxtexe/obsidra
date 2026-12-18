package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"obsidra/db"
)

// M5 handler coverage: POST /api/rsi/schedules/{id}/run dispatches on the
// schedule kind and surfaces the kind-specific result without creating a
// capability snapshot for alert_eval or metric_recompute.
func TestRSIScheduleRunAlertAndMetricKinds(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	createSchedule := func(name, kind string, windowDays int) db.RSISchedule {
		t.Helper()
		body := fmt.Sprintf(`{"name":%q,"kind":%q,"cadence":"daily","at_time":"09:00","timezone":"UTC","window_days":%d,"enabled":true}`, name, kind, windowDays)
		rec := rsiMemoryCall(s.rsiSchedules, http.MethodPost, "/api/rsi/schedules", body, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s schedule = %d body=%s", kind, rec.Code, rec.Body.String())
		}
		var out struct {
			Schedule db.RSISchedule `json:"schedule"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s schedule: %v", kind, err)
		}
		if out.Schedule.Kind != kind {
			t.Fatalf("created schedule kind = %q, want %q", out.Schedule.Kind, kind)
		}
		t.Cleanup(func() { _ = pg.DeleteRSISchedule(context.Background(), out.Schedule.ID, "test-cleanup") })
		return out.Schedule
	}
	runSchedule := func(id int64) (db.ScheduleRunResult, string) {
		t.Helper()
		rec := rsiMemoryCall(s.rsiScheduleRun, http.MethodPost, fmt.Sprintf("/api/rsi/schedules/%d/run", id), "", map[string]string{"id": fmt.Sprint(id)})
		if rec.Code != http.StatusOK {
			t.Fatalf("run schedule %d = %d body=%s", id, rec.Code, rec.Body.String())
		}
		var out struct {
			Result db.ScheduleRunResult `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode schedule run %d: %v body=%s", id, err, rec.Body.String())
		}
		return out.Result, rec.Body.String()
	}
	countSnapshots := func(scheduleID int64) int {
		t.Helper()
		var n int
		if err := pg.QueryRowContext(ctx, `SELECT count(*) FROM rsi_capability_snapshots WHERE schedule_id=$1`, scheduleID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// alert_eval: fire a rule from durable evidence, return its event, no snapshot.
	rule, err := pg.CreateRSIAlertRule(ctx, db.RSIAlertRuleInput{
		Name: "handler schedule rollback rule", Kind: "rollback", Severity: "warning", CooldownSeconds: 60, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteRSIAlertRule(context.Background(), rule.ID, "test-cleanup") })
	if _, err := db.AppendRSIAudit(ctx, pg, db.RSIAuditEntry{
		Actor: "operator", Action: "strategy.rollback", ObjectKind: "candidate", ObjectID: "77", Reason: "handler schedule probe",
	}); err != nil {
		t.Fatal(err)
	}
	alertSch := createSchedule("handler alert schedule", "alert_eval", 1)
	alertRes, alertBody := runSchedule(alertSch.ID)
	if alertRes.Kind != "alert_eval" || alertRes.SnapshotID != 0 || alertRes.Created || alertRes.Error != "" {
		t.Fatalf("alert_eval handler result = %+v", alertRes)
	}
	if alertRes.AlertEventsFired < 1 || len(alertRes.AlertEvents) != alertRes.AlertEventsFired {
		t.Fatalf("alert_eval handler events = %+v", alertRes)
	}
	foundRuleEvent := false
	for _, ev := range alertRes.AlertEvents {
		if ev.RuleID == rule.ID && ev.Status == "firing" {
			foundRuleEvent = true
		}
	}
	if !foundRuleEvent {
		t.Fatalf("alert_eval handler did not fire the rollback rule: %+v", alertRes.AlertEvents)
	}
	if n := countSnapshots(alertSch.ID); n != 0 {
		t.Fatalf("alert_eval handler created %d snapshot(s)", n)
	}
	// The response JSON is the API contract: kind + alert events, no snapshot id.
	if !strings.Contains(alertBody, `"kind":"alert_eval"`) || !strings.Contains(alertBody, `"alert_events"`) || strings.Contains(alertBody, `"snapshot_id"`) {
		t.Fatalf("alert_eval handler body = %s", alertBody)
	}

	// metric_recompute: return KPIs for the window without creating a snapshot.
	metricSch := createSchedule("handler metric schedule", "metric_recompute", 7)
	metricRes, metricBody := runSchedule(metricSch.ID)
	if metricRes.Kind != "metric_recompute" || metricRes.SnapshotID != 0 || metricRes.Created || metricRes.Error != "" || metricRes.AlertEventsFired != 0 {
		t.Fatalf("metric_recompute handler result = %+v", metricRes)
	}
	if len(metricRes.KPIs) != 5 {
		t.Fatalf("metric_recompute handler KPIs = %d, want 5: %+v", len(metricRes.KPIs), metricRes.KPIs)
	}
	if n := countSnapshots(metricSch.ID); n != 0 {
		t.Fatalf("metric_recompute handler created %d snapshot(s)", n)
	}
	if !strings.Contains(metricBody, `"kind":"metric_recompute"`) || !strings.Contains(metricBody, `"kpis"`) || strings.Contains(metricBody, `"snapshot_id"`) {
		t.Fatalf("metric_recompute handler body = %s", metricBody)
	}
}
