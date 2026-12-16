package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestScheduleValidationDueTimeAndTimezone(t *testing.T) {
	// Next run calculation across timezones: Asia/Rangoon 09:00 local = 02:30 UTC.
	now := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC) // 07:30 local
	next, err := ComputeNextRun("daily", "09:00", "Asia/Rangoon", 0, now)
	if err != nil || next.Format(time.RFC3339) != "2026-12-17T02:30:00Z" {
		t.Fatalf("next daily = %v err=%v", next, err)
	}
	// After the time has passed, next is tomorrow local.
	now2 := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	next2, _ := ComputeNextRun("daily", "09:00", "Asia/Rangoon", 0, now2)
	if next2.Format(time.RFC3339) != "2026-12-18T02:30:00Z" {
		t.Fatalf("next daily tomorrow = %v", next2)
	}
	// Weekly: 2026-12-17 is Thursday (4); next Monday (1) 09:00 local.
	nextW, err := ComputeNextRun("weekly", "09:00", "Asia/Rangoon", 1, now)
	if err != nil || nextW.Format(time.RFC3339) != "2026-12-21T02:30:00Z" {
		t.Fatalf("next weekly = %v err=%v", nextW, err)
	}
	// Window keys: daily local date, weekly ISO week.
	at := time.Date(2026, 12, 17, 2, 30, 0, 0, time.UTC)
	if got := ScheduleWindowKey("daily", at, "Asia/Rangoon"); got != "2026-12-17" {
		t.Fatalf("daily window key = %q", got)
	}
	if got := ScheduleWindowKey("weekly", time.Date(2026, 12, 21, 2, 30, 0, 0, time.UTC), "Asia/Rangoon"); got != "2026-W52" {
		t.Fatalf("weekly window key = %q", got)
	}
}

func TestScheduleCRUDIdempotentRunsPauseAndUpgrade(t *testing.T) {
	d := openScratchDB(t, "_rsi_schedules_it")
	ctx := context.Background()
	// Validation refusals.
	for _, bad := range []RSIScheduleInput{
		{Name: "", Cadence: "daily", AtTime: "09:00", Timezone: "UTC", WindowDays: 1},
		{Name: "bad cadence", Cadence: "hourly", AtTime: "09:00", Timezone: "UTC", WindowDays: 1},
		{Name: "bad time", Cadence: "daily", AtTime: "25:00", Timezone: "UTC", WindowDays: 1},
		{Name: "bad tz", Cadence: "daily", AtTime: "09:00", Timezone: "Mars/Olympus", WindowDays: 1},
		{Name: "bad window", Cadence: "daily", AtTime: "09:00", Timezone: "UTC", WindowDays: 100},
		{Name: "bad dow", Cadence: "weekly", AtTime: "09:00", Timezone: "UTC", DayOfWeek: 9, WindowDays: 1},
		{Name: "bad kind", Kind: "bogus", Cadence: "daily", AtTime: "09:00", Timezone: "UTC", WindowDays: 1},
	} {
		if _, err := d.CreateRSISchedule(ctx, bad, "operator"); !errors.Is(err, ErrScheduleInvalid) {
			t.Fatalf("bad schedule %+v err = %v", bad, err)
		}
	}
	sch, err := d.CreateRSISchedule(ctx, RSIScheduleInput{Name: "daily snap", Kind: "capability_snapshot", Cadence: "daily", AtTime: "09:00", Timezone: "UTC", WindowDays: 1, Enabled: true}, "operator")
	if err != nil || sch.ID == 0 || !sch.Enabled || sch.NextRunAt == nil || sch.NextRunAt.Before(time.Now().UTC()) {
		t.Fatalf("create schedule = %+v err=%v", sch, err)
	}
	// Disabled schedule: RunSchedule skips and creates no snapshot.
	disabled, err := d.CreateRSISchedule(ctx, RSIScheduleInput{Name: "disabled snap", Cadence: "daily", AtTime: "09:00", Timezone: "UTC", WindowDays: 1, Enabled: false}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	if res, err := d.RunSchedule(ctx, disabled.ID, time.Now().UTC(), "operator"); err != nil || !res.Skipped || res.Created {
		t.Fatalf("disabled run = %+v err=%v", res, err)
	}
	// First run for a window creates exactly one snapshot tagged with schedule/window/trigger.
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	res, err := d.RunSchedule(ctx, sch.ID, now, "operator")
	if err != nil || !res.Created || res.SnapshotID == 0 || res.WindowKey != "2026-12-17" {
		t.Fatalf("first run = %+v err=%v", res, err)
	}
	// Restart/retry/replay at same window: idempotent, no duplicate snapshot.
	res2, err := d.RunSchedule(ctx, sch.ID, now.Add(5*time.Minute), "operator")
	if err != nil || res2.Created || res2.SnapshotID != res.SnapshotID || res2.WindowKey != res.WindowKey {
		t.Fatalf("idempotent rerun = %+v err=%v (first=%+v)", res2, err, res)
	}
	var n int
	_ = d.QueryRow(`SELECT count(*) FROM rsi_capability_snapshots WHERE schedule_id=$1 AND window_key=$2`, sch.ID, res.WindowKey).Scan(&n)
	if n != 1 {
		t.Fatalf("snapshots for window = %d, want 1", n)
	}
	var trig, gen string
	_ = d.QueryRow(`SELECT trigger, generated_by FROM rsi_capability_snapshots WHERE id=$1`, res.SnapshotID).Scan(&trig, &gen)
	if trig != "schedule" || gen == "" {
		t.Fatalf("snapshot trigger=%q generated_by=%q", trig, gen)
	}
	// Next day same schedule -> new window/snapshot.
	nextDay := now.AddDate(0, 0, 1)
	res3, err := d.RunSchedule(ctx, sch.ID, nextDay, "operator")
	if err != nil || !res3.Created || res3.SnapshotID == res.SnapshotID || res3.WindowKey != "2026-12-18" {
		t.Fatalf("next day run = %+v err=%v", res3, err)
	}
	// A manual snapshot coexists unchanged with scheduled ones.
	man := CapabilityMetrics{}
	manID, err := d.InsertCapabilitySnapshot(ctx, now.Add(-time.Hour), now, "manual", man)
	if err != nil || manID == 0 {
		t.Fatalf("manual snapshot = %d err=%v", manID, err)
	}
	snaps, err := d.ListCapabilitySnapshots(ctx, 10)
	if err != nil || len(snaps) < 3 {
		t.Fatalf("snapshots = %d err=%v", len(snaps), err)
	}
	foundManual := false
	for _, s := range snaps {
		if s.ID == manID {
			foundManual = true
			if s.ScheduleID != 0 || s.WindowKey != "" || s.Trigger != "manual" {
				t.Fatalf("manual snapshot fields = %+v", s)
			}
		}
	}
	if !foundManual {
		t.Fatalf("manual snapshot missing from list: %+v", snaps)
	}
	// Pause suppresses runs (no new snapshot; next_run_at advanced).
	if _, err := d.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES($1,'true') ON CONFLICT (key) DO UPDATE SET value='true'`, SettingRSIAutomationPaused); err != nil {
		t.Fatal(err)
	}
	day3 := now.AddDate(0, 0, 2)
	pausedRes, err := d.RunSchedule(ctx, sch.ID, day3, "operator")
	if err != nil || !pausedRes.Skipped || pausedRes.Created {
		t.Fatalf("paused run = %+v err=%v", pausedRes, err)
	}
	_ = d.QueryRow(`SELECT count(*) FROM rsi_capability_snapshots WHERE schedule_id=$1 AND window_key=$2`, sch.ID, "2026-12-18").Scan(&n)
	if n != 1 {
		t.Fatalf("paused run created snapshot")
	}
	// Unpause; future due run works; DueRSISchedules lists only enabled due.
	if _, err := d.ExecContext(ctx, `UPDATE settings SET value='false' WHERE key=$1`, SettingRSIAutomationPaused); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE rsi_schedules SET next_run_at=$2 WHERE id=$1`, sch.ID, day3.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	due, err := d.DueRSISchedules(ctx, day3, 10)
	if err != nil || len(due) != 1 || due[0].ID != sch.ID {
		t.Fatalf("due schedules = %+v err=%v", due, err)
	}
	results, err := d.RunDueSchedules(ctx, day3, "scheduler")
	if err != nil || len(results) != 1 || !results[0].Created || results[0].WindowKey != "2026-12-19" {
		t.Fatalf("due run results = %+v err=%v", results, err)
	}
	// Update/delete + audit.
	upd, err := d.UpdateRSISchedule(ctx, sch.ID, RSIScheduleInput{Name: "daily snap renamed", Cadence: "weekly", AtTime: "10:00", DayOfWeek: 2, Timezone: "UTC", WindowDays: 7, Enabled: false}, "operator")
	if err != nil || upd.Name != "daily snap renamed" || upd.Cadence != "weekly" || upd.Enabled {
		t.Fatalf("updated schedule = %+v err=%v", upd, err)
	}
	if err := d.DeleteRSISchedule(ctx, sch.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetRSISchedule(ctx, sch.ID); err == nil {
		t.Fatal("deleted schedule still readable")
	}
	audits, _, _ := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "schedule"})
	actions := map[string]bool{}
	for _, a := range audits {
		actions[a.Action] = true
	}
	for _, want := range []string{"schedule.create", "schedule.run", "schedule.update", "schedule.delete"} {
		if !actions[want] {
			t.Fatalf("missing schedule audit %s: %+v", want, actions)
		}
	}
}
