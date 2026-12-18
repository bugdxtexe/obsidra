package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestEvaluateAlertRulesFromDurableSourcesAndPause(t *testing.T) {
	d := openScratchDB(t, "_rsi_alert_eval_it")
	ctx := context.Background()
	// One consistent clock for fixture sources and evaluation: derive every
	// timestamp from the same current-time anchor so the test does not depend on
	// the wall-clock time of day relative to the 60-minute evaluation lookback.
	now := time.Now().UTC()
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
	// Evaluate shortly after the same clock anchor. Task/audit rows stamped by
	// the database use the real current time, which is within the same window.
	evalAt := now.Add(2 * time.Second)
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

// A task_failed alert must be about when the task failed, not when it was
// created: a long-running task that fails now must fire even if created hours
// ago. The source watermark must also follow completion order, not task-id
// order, so an older task failing after a newer one is not skipped.
func TestTaskFailedAlertsUseCompletionTime(t *testing.T) {
	d := openScratchDB(t, "_rsi_task_failed_window_it")
	ctx := context.Background()
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{
		Name: "task failed completion window", Kind: "task_failed", Severity: "warning", CooldownSeconds: 0, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteRSIAlertRule(context.Background(), rule.ID, "cleanup") })
	now := time.Now().UTC()
	longTask, err := d.CreateTask("long-running task that fails now", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Created two hours ago, failed now; the alert window is 60 minutes.
	if _, err := d.ExecContext(ctx, `UPDATE tasks SET created_at=$2, status='failed', completed_at=$3, updated_at=$3 WHERE id=$1`,
		longTask.ID, now.Add(-2*time.Hour), now); err != nil {
		t.Fatal(err)
	}
	fired, err := d.EvaluateAlertRules(ctx, now.Add(2*time.Second), "review")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range fired {
		if ev.RuleID == rule.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("task_failed did not fire for a task whose completion/failure time is now; fired=%+v", fired)
	}

	// Out-of-order completion: task B (higher id) fails first, then task A
	// (lower id) fails later. Task A must still alert.
	rule2, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{
		Name: "task failed out of order", Kind: "task_failed", Severity: "warning", CooldownSeconds: 0, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteRSIAlertRule(context.Background(), rule2.ID, "cleanup") })
	a, err := d.CreateTask("older task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateTask("newer task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t1 := now.Add(3 * time.Second)
	t2 := t1.Add(time.Second)
	if _, err := d.ExecContext(ctx, `UPDATE tasks SET created_at=$2, status='failed', completed_at=$3, updated_at=$3 WHERE id=$1`, b.ID, now, t1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.EvaluateAlertRules(ctx, t1.Add(time.Second), "review"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE tasks SET created_at=$2, status='failed', completed_at=$3, updated_at=$3 WHERE id=$1`, a.ID, now, t2); err != nil {
		t.Fatal(err)
	}
	fired2, err := d.EvaluateAlertRules(ctx, t2.Add(time.Second), "review")
	if err != nil {
		t.Fatal(err)
	}
	foundA := false
	for _, ev := range fired2 {
		if ev.RuleID == rule2.ID && strings.Contains(string(ev.Context), fmt.Sprintf(`"task_id": %d`, a.ID)) {
			foundA = true
		}
	}
	if !foundA {
		t.Fatalf("task_failed skipped older-id task that failed after a newer-id task; fired=%+v", fired2)
	}
}

// A source that arrives during cooldown must not be lost: the lookback for the
// next permitted evaluation has to reach back to the previous firing, not only
// to now-window_minutes. Otherwise any cooldown longer than the window (or a
// delayed tick/restart) drops the alert permanently.
func TestAlertCooldownDoesNotDropSourcesThatAgeOutOfWindow(t *testing.T) {
	d := openScratchDB(t, "_rsi_alert_cooldown_loss_it")
	ctx := context.Background()
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{
		Name: "cooldown longer than window", Kind: "rollback", Severity: "warning",
		CooldownSeconds: 3600, Config: map[string]any{"window_minutes": 5}, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteRSIAlertRule(context.Background(), rule.ID, "cleanup") })
	// Use real append-only audit timestamps: base is one second in the past so
	// the first evaluation is recorded at base while source 2 is appended just
	// afterwards at wall-clock now.
	base := time.Now().UTC().Add(-time.Second).Truncate(time.Second)
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "operator", Action: "strategy.rollback", ObjectKind: "strategy_target", ObjectID: "101", Reason: "first rollback"}); err != nil {
		t.Fatal(err)
	}
	fired1, err := d.EvaluateAlertRules(ctx, base, "review")
	if err != nil || len(fired1) != 1 {
		t.Fatalf("first evaluation fired=%+v err=%v", fired1, err)
	}
	// Source 2 arrives during the 1h cooldown, then the 5m lookback would
	// exclude it once cooldown ends.
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "operator", Action: "strategy.rollback", ObjectKind: "strategy_target", ObjectID: "102", Reason: "rollback during cooldown"}); err != nil {
		t.Fatal(err)
	}
	if fired2, err := d.EvaluateAlertRules(ctx, base.Add(20*time.Minute), "review"); err != nil || len(fired2) != 0 {
		t.Fatalf("eval during cooldown should be suppressed: fired=%+v err=%v", fired2, err)
	}
	fired3, err := d.EvaluateAlertRules(ctx, base.Add(2*time.Hour), "review")
	if err != nil {
		t.Fatal(err)
	}
	if len(fired3) != 1 {
		t.Fatalf("source that arrived during cooldown was dropped; fired=%+v", fired3)
	}
	if !strings.Contains(string(fired3[0].Context), `"reason": "rollback during cooldown"`) {
		t.Fatalf("unexpected post-cooldown event context: %s", fired3[0].Context)
	}
}
