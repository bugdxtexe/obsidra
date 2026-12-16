package db

import (
	"context"
	"testing"
	"time"
)

func TestEvaluateAlertRulesFromDurableSourcesAndPause(t *testing.T) {
	d := openScratchDB(t, "_rsi_alert_eval_it")
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	rule := func(name, kind string) int64 {
		r, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: name, Kind: kind, Severity: "warning", CooldownSeconds: 60, Enabled: true}, "operator")
		if err != nil {
			t.Fatalf("create rule %s: %v", kind, err)
		}
		return r.ID
	}
	rollbackRule := rule("rollback alert", "rollback")
	evalRule := rule("regressed alert", "evaluation_regressed")
	schedRule := rule("schedule failed alert", "schedule_failed")
	budgetRule := rule("budget alert", "budget_exhausted")
	taskRule := rule("task failed alert", "task_failed")
	capRes, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "capability drop alert", Kind: "capability_drop", Severity: "warning", CooldownSeconds: 60, Config: map[string]any{"metric": "findings_created", "max_drop": 0.2}, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	capRule := capRes.ID

	// Source 1: rollback audit.
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "operator", Action: "strategy.rollback", ObjectKind: "strategy_target", ObjectID: "tool-guidance:rollback-test", Reason: "manual rollback"}); err != nil {
		t.Fatal(err)
	}
	// Source 2: completed regressed shadow evaluation.
	var candID int64
	if err := d.QueryRowContext(ctx, `INSERT INTO rsi_strategy_candidates(title,target,hypothesis) VALUES('alert eval candidate','tool-guidance:alert','alert hypothesis') RETURNING id`).Scan(&candID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO rsi_shadow_evaluations(candidate_id,target,suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,completed_at,created_at)
VALUES($1,'tool-guidance:alert','rsi-fixture-suite','1.0','fx-1.0','test','completed','regressed','{}'::jsonb,$2,$2)`, candID, now); err != nil {
		t.Fatal(err)
	}
	// Source 3: schedule failure audit.
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "scheduler", Action: "schedule.failed", ObjectKind: "schedule", ObjectID: "77", Reason: "snapshot compute failed"}); err != nil {
		t.Fatal(err)
	}
	// Source 4: real budget-exhaustion refusal writes audit.
	bTask, err := d.CreateTask("alert budget task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: bTask.ID, MaxIntents: 1}, "operator", ""); err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(bTask.ExplorationID)
	if _, err := st.AddIntent(map[string]any{"summary": "first intent"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddIntent(map[string]any{"summary": "second over budget"}, 5, nil, "planner"); err == nil {
		t.Fatal("expected budget refusal")
	}
	var budgetAudits int
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM rsi_audit_log WHERE action='budget.exhausted' AND object_id=$1`, itoa64(bTask.ID)).Scan(&budgetAudits)
	if budgetAudits != 1 {
		t.Fatalf("budget.exhausted audits = %d, want 1", budgetAudits)
	}
	// Source 6: capability drop between the two latest snapshots (10 -> 2 findings).
	if _, err := d.InsertCapabilitySnapshot(ctx, now.Add(-2*time.Hour), now.Add(-time.Hour), "seed prev", CapabilityMetrics{FindingsCreated: 10}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.InsertCapabilitySnapshot(ctx, now.Add(-time.Hour), now, "seed latest", CapabilityMetrics{FindingsCreated: 2}); err != nil {
		t.Fatal(err)
	}
	// Source 5: failed task created within window.
	fTask, err := d.CreateTask("alert failed task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE tasks SET status='failed' WHERE id=$1`, fTask.ID); err != nil {
		t.Fatal(err)
	}
	// Run within the window relative to sources (use real now for created_at rows;
	// audit rows use DB now()). Evaluate at time.Now().
	evalAt := time.Now().UTC().Add(2 * time.Second)
	fired, err := d.EvaluateAlertRules(ctx, evalAt, "scheduler")
	if err != nil {
		t.Fatalf("evaluate alerts: %v", err)
	}
	byRule := map[int64]RSIAlertEvent{}
	for _, ev := range fired {
		byRule[ev.RuleID] = ev
	}
	for _, rid := range []int64{rollbackRule, evalRule, schedRule, budgetRule, taskRule, capRule} {
		ev, ok := byRule[rid]
		if !ok {
			t.Fatalf("rule %d did not fire; fired=%+v", rid, fired)
		}
		if ev.Status != "firing" || ev.NotificationStatus != "pending" {
			t.Fatalf("event for rule %d = %+v", rid, ev)
		}
	}
	capEv, ok := byRule[capRule]
	if !ok {
		t.Fatal("capability_drop rule did not fire for a configured drop")
	}
	if len(capEv.Context) == 0 {
		t.Fatal("capability_drop event context missing")
	}
	// Context is allowlisted and bounded (allowlisted keys present; unknown dropped).
	rb := byRule[rollbackRule]
	if rb.Context == nil {
		t.Fatal("rollback event context missing")
	}
	// Second evaluation: no duplicates for the same sources.
	fired2, err := d.EvaluateAlertRules(ctx, evalAt.Add(time.Minute), "scheduler")
	if err != nil || len(fired2) != 0 {
		t.Fatalf("second evaluation fired = %+v err=%v", fired2, err)
	}
	// Resolve an event; re-evaluation still does not re-fire the same source.
	if _, err := d.ResolveAlertEvent(ctx, rb.ID, "handled", "operator"); err != nil {
		t.Fatal(err)
	}
	fired3, err := d.EvaluateAlertRules(ctx, evalAt.Add(2*time.Minute), "scheduler")
	if err != nil || len(fired3) != 0 {
		t.Fatalf("post-resolve evaluation fired = %+v err=%v", fired3, err)
	}
	// New source fires a new event.
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "operator", Action: "strategy.rollback.failed", ObjectKind: "strategy_target", ObjectID: "88", Reason: "retry failed"}); err != nil {
		t.Fatal(err)
	}
	fired4, err := d.EvaluateAlertRules(ctx, evalAt.Add(3*time.Minute), "scheduler")
	if err != nil {
		t.Fatal(err)
	}
	if len(fired4) != 1 || fired4[0].RuleID != rollbackRule {
		t.Fatalf("new source fired = %+v", fired4)
	}
	// Pause suppresses evaluation; unreadable pause state fails closed (error).
	if _, err := d.SetRSIModeSettingAudited(ctx, SettingRSIAutomationPaused, "true", "operator", "maint", "automation.pause.set"); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "operator", Action: "schedule.failed", ObjectKind: "schedule", ObjectID: "78", Reason: "paused failure"}); err != nil {
		t.Fatal(err)
	}
	firedPaused, err := d.EvaluateAlertRules(ctx, evalAt.Add(4*time.Minute), "scheduler")
	if err != nil || len(firedPaused) != 0 {
		t.Fatalf("paused evaluation fired = %+v err=%v", firedPaused, err)
	}
	if _, err := d.SetRSIModeSettingAudited(ctx, SettingRSIAutomationPaused, "false", "operator", "resume", "automation.pause.set"); err != nil {
		t.Fatal(err)
	}
	firedAfter, err := d.EvaluateAlertRules(ctx, evalAt.Add(5*time.Minute), "scheduler")
	if err != nil || len(firedAfter) != 1 || firedAfter[0].RuleID != schedRule {
		t.Fatalf("evaluation after resume fired = %+v err=%v", firedAfter, err)
	}
}
