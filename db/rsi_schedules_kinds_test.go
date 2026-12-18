package db

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// M5: an alert_eval schedule must evaluate enabled alert rules and fire new
// events, update schedule run bookkeeping, and never create capability
// snapshots (the old RunSchedule path unconditionally did).
func TestScheduleAlertEvalKindFiresAlertsWithoutSnapshot(t *testing.T) {
	d := openScratchDB(t, "_rsi_sched_alert_kind_it")
	ctx := context.Background()
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{
		Name: "rollback watcher", Kind: "rollback", Severity: "critical", CooldownSeconds: 0, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	auditID, err := AppendRSIAudit(ctx, d, RSIAuditEntry{
		Actor: "operator", Action: "strategy.rollback", ObjectKind: "candidate", ObjectID: "42", Reason: "rollback probe",
	})
	if err != nil {
		t.Fatal(err)
	}
	sch, err := d.CreateRSISchedule(ctx, RSIScheduleInput{
		Name: "alert sweep", Kind: "alert_eval", Cadence: "daily", AtTime: "09:00", Timezone: "UTC", WindowDays: 1, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(2 * time.Second)
	res, err := d.RunSchedule(ctx, sch.ID, now, "operator")
	if err != nil {
		t.Fatalf("alert schedule run: %v (res=%+v)", err, res)
	}
	if res.Kind != "alert_eval" || res.Error != "" || res.Skipped || res.Created || res.SnapshotID != 0 || res.WindowKey != ScheduleWindowKey(sch.Cadence, now, sch.Timezone) {
		t.Fatalf("alert schedule result = %+v", res)
	}
	if res.AlertEventsFired != 1 || len(res.AlertEvents) != 1 {
		t.Fatalf("alert events fired = %d %+v, want exactly one", res.AlertEventsFired, res.AlertEvents)
	}
	ev := res.AlertEvents[0]
	if ev.RuleID != rule.ID || ev.Status != "firing" || ev.NotificationStatus != "pending" {
		t.Fatalf("fired alert event = %+v", ev)
	}
	var evCtx map[string]any
	if err := json.Unmarshal(ev.Context, &evCtx); err != nil {
		t.Fatalf("alert event context: %v raw=%s", err, ev.Context)
	}
	if evCtx["kind"] != "rollback" || evCtx["source_id"] != float64(auditID) || evCtx["count"] != float64(1) {
		t.Fatalf("alert event context = %+v", evCtx)
	}
	if n := countSQL(t, d, `SELECT count(*) FROM rsi_capability_snapshots`); n != 0 {
		t.Fatalf("alert_eval schedule created %d capability snapshot(s)", n)
	}
	got, err := d.GetRSISchedule(ctx, sch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastRunAt == nil || got.LastRunAt.Sub(now) > time.Second || got.LastRunAt.Sub(now) < -time.Second {
		t.Fatalf("alert schedule last_run_at = %v, want %v", got.LastRunAt, now)
	}
	wantNext, err := ComputeNextRun(sch.Cadence, sch.AtTime, sch.Timezone, sch.DayOfWeek, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.NextRunAt == nil || !got.NextRunAt.Equal(wantNext) || got.LastError != "" || got.UpdatedBy != "operator" {
		t.Fatalf("alert schedule after run = %+v, want next=%v", got, wantNext)
	}
	audits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{Action: "schedule.run", ObjectKind: "schedule", ObjectID: itoa64(sch.ID)})
	if err != nil || len(audits) != 1 {
		t.Fatalf("schedule.run audits = %+v err=%v", audits, err)
	}
	var after map[string]any
	if err := json.Unmarshal(audits[0].After, &after); err != nil {
		t.Fatalf("schedule.run audit after: %v raw=%s", err, audits[0].After)
	}
	if after["kind"] != "alert_eval" || after["alert_events_fired"] != float64(1) || after["window_key"] != res.WindowKey {
		t.Fatalf("schedule.run audit after = %+v", after)
	}
	if n := countSQL(t, d, `SELECT count(*) FROM rsi_audit_log WHERE action='alert.fired'`); n < 1 {
		t.Fatalf("alert.fired audit count = %d, want >= 1", n)
	}

	// Replay in the same window: source watermark suppresses duplicate bursts,
	// still no snapshots, and the run is audited again.
	res2, err := d.RunSchedule(ctx, sch.ID, now, "operator")
	if err != nil || res2.Kind != "alert_eval" || res2.AlertEventsFired != 0 || len(res2.AlertEvents) != 0 {
		t.Fatalf("alert schedule replay = %+v err=%v", res2, err)
	}
	if n := countSQL(t, d, `SELECT count(*) FROM rsi_capability_snapshots`); n != 0 {
		t.Fatalf("alert_eval replay created %d snapshot(s)", n)
	}
	if n := countSQL(t, d, `SELECT count(*) FROM rsi_audit_log WHERE action='alert.fired'`); n != 1 {
		t.Fatalf("alert event replay fired duplicates: alert.fired count = %d, want 1", n)
	}
	audits, _, err = d.ListRSIAudit(ctx, RSIAuditFilter{Action: "schedule.run", ObjectKind: "schedule", ObjectID: itoa64(sch.ID)})
	if err != nil || len(audits) != 2 {
		t.Fatalf("alert schedule replay audits = %d %+v err=%v", len(audits), audits, err)
	}
}

// M5: a metric_recompute schedule must compute derived KPIs for its window,
// return them, and not create a capability snapshot (nor evaluate alerts).
func TestScheduleMetricRecomputeKindReturnsKPIsWithoutSnapshot(t *testing.T) {
	d := openScratchDB(t, "_rsi_sched_metric_kind_it")
	ctx := context.Background()
	sch, err := d.CreateRSISchedule(ctx, RSIScheduleInput{
		Name: "weekly metrics", Kind: "metric_recompute", Cadence: "weekly", AtTime: "10:00", DayOfWeek: 2, Timezone: "UTC", WindowDays: 7, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	res, err := d.RunSchedule(ctx, sch.ID, now, "operator")
	if err != nil {
		t.Fatalf("metric schedule run: %v (res=%+v)", err, res)
	}
	if res.Kind != "metric_recompute" || res.Error != "" || res.Skipped || res.Created || res.SnapshotID != 0 {
		t.Fatalf("metric schedule result = %+v", res)
	}
	if res.AlertEventsFired != 0 || len(res.AlertEvents) != 0 {
		t.Fatalf("metric schedule evaluated alerts: %+v", res.AlertEvents)
	}
	if len(res.KPIs) != 5 {
		t.Fatalf("metric recompute KPIs = %d, want 5: %+v", len(res.KPIs), res.KPIs)
	}
	wantStart := now.Add(-7 * 24 * time.Hour)
	for _, k := range res.KPIs {
		if k.MetricKey == "" || !k.WindowStart.Equal(wantStart) || !k.WindowEnd.Equal(now) || k.Status == "" {
			t.Fatalf("metric KPI window/status = %+v, want window %v..%v", k, wantStart, now)
		}
	}
	if n := countSQL(t, d, `SELECT count(*) FROM rsi_capability_snapshots`); n != 0 {
		t.Fatalf("metric_recompute schedule created %d capability snapshot(s)", n)
	}
	if n := countSQL(t, d, `SELECT count(*) FROM rsi_alert_events`); n != 0 {
		t.Fatalf("metric_recompute schedule fired %d alert event(s)", n)
	}
	got, err := d.GetRSISchedule(ctx, sch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastRunAt == nil || !got.LastRunAt.Equal(now) || got.LastError != "" || got.UpdatedBy != "operator" {
		t.Fatalf("metric schedule after run = %+v", got)
	}
	wantNext, err := ComputeNextRun(sch.Cadence, sch.AtTime, sch.Timezone, sch.DayOfWeek, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.NextRunAt == nil || !got.NextRunAt.Equal(wantNext) {
		t.Fatalf("metric schedule next_run_at = %v, want %v", got.NextRunAt, wantNext)
	}
	audits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{Action: "schedule.run", ObjectKind: "schedule", ObjectID: itoa64(sch.ID)})
	if err != nil || len(audits) != 1 {
		t.Fatalf("metric schedule.run audits = %+v err=%v", audits, err)
	}
	var after map[string]any
	if err := json.Unmarshal(audits[0].After, &after); err != nil {
		t.Fatalf("metric schedule.run audit after: %v raw=%s", err, audits[0].After)
	}
	if after["kind"] != "metric_recompute" || after["kpi_count"] != float64(5) || after["window_key"] != res.WindowKey {
		t.Fatalf("metric schedule.run audit after = %+v", after)
	}
}
