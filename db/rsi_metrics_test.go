package db

import (
	"context"
	"testing"
	"time"
)

func TestMetricDefinitionsSeededIdempotentlyAndDerivedKPIs(t *testing.T) {
	d := openScratchDB(t, "_rsi_metrics_it")
	ctx := context.Background()
	// Seeding is idempotent and definitions are versioned.
	if err := d.SeedMetricDefinitions(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedMetricDefinitions(ctx); err != nil {
		t.Fatal(err)
	}
	defs, err := d.ListMetricDefinitions(ctx)
	if err != nil || len(defs) != 5 {
		t.Fatalf("definitions = %d err=%v", len(defs), err)
	}
	byKey := map[string]RSIMetricDefinition{}
	for _, def := range defs {
		byKey[def.MetricKey] = def
		if def.Version != 1 || def.DisplayName == "" || def.Numerator == "" || def.Denominator == "" || def.WindowRule != "window" {
			t.Fatalf("definition = %+v", def)
		}
	}
	for _, key := range []string{"cost_per_verified_finding", "calibration_brier", "benchmark_lift", "shadow_acceptance_rate", "lesson_hit_rate"} {
		if _, ok := byKey[key]; !ok {
			t.Fatalf("missing seeded metric %s", key)
		}
	}
	now := time.Now().UTC()
	from, to := now.Add(-24*time.Hour), now.Add(time.Hour)
	kpiByKey := func(vals []RSIMetricValue) map[string]RSIMetricValue {
		m := map[string]RSIMetricValue{}
		for _, v := range vals {
			m[v.MetricKey] = v
		}
		return m
	}
	// Empty database: every KPI is insufficient_data, never zero-filled as ok.
	kpis, err := d.ComputeDerivedKPIs(ctx, from, to)
	if err != nil || len(kpis) != 5 {
		t.Fatalf("empty kpis = %d err=%v", len(kpis), err)
	}
	for _, k := range kpis {
		if k.Status != "insufficient_data" || k.Value != nil || k.Reason == "" {
			t.Fatalf("empty KPI %s = %+v", k.MetricKey, k)
		}
	}
	// Seed partial inputs: verified finding but no cost ledger rows -> partial cost.
	task, err := d.CreateTask("metrics task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "verified metric finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE findings SET verification_status='verified', created_at=$2 WHERE id=$1`, fid, now); err != nil {
		t.Fatal(err)
	}
	kpis, _ = d.ComputeDerivedKPIs(ctx, from, to)
	k := kpiByKey(kpis)
	if k["cost_per_verified_finding"].Status != "partial" || k["cost_per_verified_finding"].Value == nil || *k["cost_per_verified_finding"].Value != 0 || k["calibration_brier"].Status != "insufficient_data" {
		t.Fatalf("partial cost KPI = %+v calibration=%+v", k["cost_per_verified_finding"], k["calibration_brier"])
	}
	// Seed all KPI inputs: consumed cost 10, calibration 0.4, improved eval delta 0.2, lesson used 1/2.
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(rsiStructuredIntentPayload("metrics experiment", 100, []int64{1}), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SettleExperimentOutcome(ctx, intentID, map[string]any{"state": "done"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE rsi_experiment_outcomes SET calibration_signal=0.4, settled_at=$2 WHERE intent_id=$1`, intentID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO budget_reservations(task_id,kind,amount,state,settled_at) VALUES($1,'cost_usd',10,'consumed',$2)`, task.ID, now); err != nil {
		t.Fatal(err)
	}
	var candID int64
	if err := d.QueryRowContext(ctx, `INSERT INTO rsi_strategy_candidates(title,target,hypothesis) VALUES('ops metric candidate','tool-guidance:metrics','metric hypothesis') RETURNING id`).Scan(&candID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO rsi_shadow_evaluations(candidate_id,target,suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,created_at)
VALUES($1,'tool-guidance:metrics','rsi-fixture-suite','1.0','fx-1.0','test','completed','improved','{"delta":{"acceptance_rate":0.2}}'::jsonb,$2)`, candID, now); err != nil {
		t.Fatal(err)
	}
	lid := rsiSeedFeedbackLesson(t, d, "fb:metrics:1", "caution", "metric lesson", "metric action", 0)
	if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: lid, Rank: 1}}, "shadow"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordLessonOutcome(ctx, task.ID, lid, "shadow", "improved", "finding", nil, "operator"); err != nil {
		t.Fatal(err)
	}
	// Add a second exposure row so hit rate is 1/2 = 0.5.
	otherTask, _ := d.CreateTask("metrics task 2", "goal", nil, 0, 0)
	if err := d.RecordLessonSelection(ctx, otherTask.ID, []LessonSelection{{LessonID: lid, Rank: 1}}, "shadow"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE rsi_lesson_usage SET last_seen_at=$1`, now); err != nil {
		t.Fatal(err)
	}
	kpis, err = d.ComputeDerivedKPIs(ctx, from, to)
	if err != nil {
		t.Fatal(err)
	}
	k = kpiByKey(kpis)
	if cost := k["cost_per_verified_finding"]; cost.Status != "ok" || cost.Value == nil || *cost.Value != 10 {
		t.Fatalf("cost KPI = %+v", cost)
	}
	if cal := k["calibration_brier"]; cal.Status != "ok" || *cal.Value != 0.4 {
		t.Fatalf("calibration KPI = %+v", cal)
	}
	if lift := k["benchmark_lift"]; lift.Status != "ok" || *lift.Value != 0.2 {
		t.Fatalf("lift KPI = %+v", lift)
	}
	if acc := k["shadow_acceptance_rate"]; acc.Status != "ok" || *acc.Value != 1 {
		t.Fatalf("acceptance KPI = %+v", acc)
	}
	if hit := k["lesson_hit_rate"]; hit.Status != "ok" || *hit.Value != 0.5 {
		t.Fatalf("lesson hit KPI = %+v", hit)
	}
	// A completed evaluation without delta makes benchmark_lift partial while acceptance stays ok.
	if _, err := d.ExecContext(ctx, `INSERT INTO rsi_shadow_evaluations(candidate_id,target,suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,created_at)
VALUES($1,'tool-guidance:metrics','rsi-fixture-suite','1.0','fx-1.0','test','completed','equivalent','{}'::jsonb,$2)`, candID, now); err != nil {
		t.Fatal(err)
	}
	kpis, _ = d.ComputeDerivedKPIs(ctx, from, to)
	k = kpiByKey(kpis)
	if lift := k["benchmark_lift"]; lift.Status != "partial" || lift.Value == nil || *lift.Value != 0.2 || lift.Reason == "" {
		t.Fatalf("partial lift KPI = %+v", lift)
	}
	if acc := k["shadow_acceptance_rate"]; acc.Status != "ok" || *acc.Value != 0.5 {
		t.Fatalf("acceptance KPI after second eval = %+v", acc)
	}
	// Deterministic order.
	wantOrder := []string{"benchmark_lift", "calibration_brier", "cost_per_verified_finding", "lesson_hit_rate", "shadow_acceptance_rate"}
	for i, v := range kpis {
		if v.MetricKey != wantOrder[i] {
			t.Fatalf("KPI order[%d] = %s, want %s", i, v.MetricKey, wantOrder[i])
		}
	}
	// Invalid windows refused.
	if _, err := d.ComputeDerivedKPIs(ctx, to, from); err == nil {
		t.Fatal("inverted window accepted")
	}
}

func TestEvolutionDashboardCompositeAndPause(t *testing.T) {
	d := openScratchDB(t, "_rsi_dashboard_it")
	ctx := context.Background()
	now := time.Now().UTC()
	// Empty system: honest empty lists + insufficient KPIs; no schedules/alerts by default.
	dash, err := d.EvolutionDashboardData(ctx, now.Add(-time.Hour), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if dash.GeneratedAt.IsZero() || len(dash.Snapshots) != 0 || len(dash.Schedules) != 0 || len(dash.AlertRules) != 0 || len(dash.FiringAlerts) != 0 || len(dash.MetricDefs) != 5 || len(dash.KPIs) != 5 {
		t.Fatalf("empty dashboard = %+v", dash)
	}
	for _, k := range dash.KPIs {
		if k.Status != "insufficient_data" {
			t.Fatalf("empty dashboard KPI fabricated: %+v", k)
		}
	}
	if dash.Automation["paused"] != false {
		t.Fatalf("default automation = %+v", dash.Automation)
	}
	// Add schedule + capability snapshot + alert rule/event + pause; dashboard reconciles.
	sch, err := d.CreateRSISchedule(ctx, RSIScheduleInput{Name: "dashboard daily", Cadence: "daily", AtTime: "00:00", Timezone: "UTC", WindowDays: 1, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	if res, err := d.RunSchedule(ctx, sch.ID, now, "operator"); err != nil || !res.Created {
		t.Fatalf("run schedule = %+v err=%v", res, err)
	}
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "dashboard alert", Kind: "capability_drop", Severity: "warning", CooldownSeconds: 60, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.FireAlertEvent(ctx, rule.ID, "capability:drop", map[string]any{"metric": "acceptance_rate", "value": 0.1}, now, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetRSIModeSettingAudited(ctx, SettingRSIAutomationPaused, "true", "operator", "maintenance", "automation.pause.set"); err != nil {
		t.Fatal(err)
	}
	dash, err = d.EvolutionDashboardData(ctx, now.Add(-time.Hour), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if dash.Automation["paused"] != true || len(dash.Snapshots) != 1 || len(dash.Schedules) != 1 || len(dash.AlertRules) != 1 || len(dash.FiringAlerts) != 1 || len(dash.RecentAudit) == 0 {
		t.Fatalf("dashboard after seeding = %+v", dash)
	}
	if dash.Counts["schedules"] != 1 || dash.Counts["firing_alerts"] != 1 || dash.Counts["snapshots"] != 1 {
		t.Fatalf("dashboard counts = %+v", dash.Counts)
	}
	// Pause state readable and audited by the transactional helper.
	if paused, err := d.RSIAutomationPaused(ctx); err != nil || !paused {
		t.Fatalf("paused = %v err=%v", paused, err)
	}
	audits, _, _ := d.ListRSIAudit(ctx, RSIAuditFilter{Action: "automation.pause.set"})
	if len(audits) == 0 || audits[0].Actor != "operator" {
		t.Fatalf("pause audit = %+v", audits)
	}
}
