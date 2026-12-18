package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Ops-lane remediation regressions (OPS-02, OPS-03, OPS-05, OPS-06, OPS-07,
// OPS-08, OPS-09, OPS-10, OPS-11, OPS-14, OPS-15). Each test is written to
// fail on the pre-fix behavior and pass with the durable fix.

func opsStructuredPayload(summary string, value, cost float64, mutate func(map[string]any)) map[string]any {
	exp := map[string]any{
		"expected_outcome":         "cross-tenant response diff",
		"value_estimate_usd":       value,
		"uncertainty_rationale":    "tenant scoping is not documented",
		"falsifiers":               []any{"403 on foreign id"},
		"competing_hypothesis_ids": []any{1, 2, 3},
		"uncertainty":              0.5,
		"cost_estimate_usd":        cost,
	}
	if mutate != nil {
		mutate(exp)
	}
	return map[string]any{
		"summary": summary, "vuln_class": "idor", "expected_payout_usd": 1000.0,
		"likelihood": 0.2, "cost_units": 1.0, "experiment": exp,
	}
}

// OPS-03: absent uncertainty defaults to 0.5, while an explicit 0 must score 0.
func TestOPS03ExplicitZeroUncertaintyScoresZeroVOI(t *testing.T) {
	d := openScratchDB(t, "_ops_uncertainty_it")
	ctx := context.Background()
	payload := opsStructuredPayload("zero uncertainty", 1000, 0, func(m map[string]any) { m["uncertainty"] = 0.0 })
	ev := IntentValueOf(IntentValueFromPayload(payload))
	if ev.VOIScore != 0 {
		t.Fatalf("explicit uncertainty=0 VOI = %v, want 0 (total=%v)", ev.VOIScore, ev.TotalScore)
	}
	if ev.TotalScore != ev.Score {
		t.Fatalf("explicit uncertainty=0 total=%v, want EV=%v", ev.TotalScore, ev.Score)
	}
	// Absent uncertainty keeps the documented 0.5 default and the same score as
	// an explicit 0.5.
	absent := opsStructuredPayload("absent uncertainty", 1000, 0, func(m map[string]any) { delete(m, "uncertainty") })
	explicitHalf := opsStructuredPayload("half uncertainty", 1000, 0, func(m map[string]any) { m["uncertainty"] = 0.5 })
	evAbsent := IntentValueOf(IntentValueFromPayload(absent))
	evHalf := IntentValueOf(IntentValueFromPayload(explicitHalf))
	if evAbsent.VOIScore != evHalf.VOIScore || evAbsent.VOIScore <= 0 {
		t.Fatalf("absent uncertainty VOI=%v, explicit 0.5 VOI=%v", evAbsent.VOIScore, evHalf.VOIScore)
	}
	// Stored intent carries the zero VOI, not the 0.5 default boost.
	task, err := d.CreateTask("ops uncertainty task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := d.Exploration(task.ExplorationID).AddIntent(payload, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	var voi, evScore float64
	if err := d.QueryRowContext(ctx, `SELECT voi_score, ev_score FROM exploration_nodes WHERE id=$1`, id).Scan(&voi, &evScore); err != nil {
		t.Fatal(err)
	}
	if voi != 0 || evScore <= 0 {
		t.Fatalf("stored voi=%v ev=%v, want voi 0 and positive ev", voi, evScore)
	}
}

// OPS-02: discarding an open intent must release its reserved intent and cost
// budget in the same transaction as the delete, freeing the task budget.
func TestOPS02DiscardOpenIntentReleasesReservations(t *testing.T) {
	d := openScratchDB(t, "_ops_discard_it")
	ctx := context.Background()
	task, err := d.CreateTask("discard budget task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 1, MaxCostUSD: 5}, "operator", "discard cap"); err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(task.ExplorationID)
	payload := opsStructuredPayload("discard me", 100, 1.0, nil)
	intentID, err := st.AddIntent(payload, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DiscardOpenIntent(intentID); err != nil {
		t.Fatalf("DiscardOpenIntent: %v", err)
	}
	usage, err := d.BudgetUsageForTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.UsedIntents != 0 || usage.UsedCostUSD != 0 || usage.Exhausted {
		t.Fatalf("usage after discard = %+v, want 0 intents/cost and not exhausted", usage)
	}
	var reserved int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM budget_reservations WHERE task_id=$1 AND state='reserved'`, task.ID).Scan(&reserved); err != nil {
		t.Fatal(err)
	}
	if reserved != 0 {
		t.Fatalf("reserved reservations after discard = %d, want 0", reserved)
	}
	// The freed budget must be usable again (same max_intents=1 / max_cost_usd=5).
	if _, err := st.AddIntent(opsStructuredPayload("replacement intent", 100, 1.0, nil), 5, nil, "planner"); err != nil {
		t.Fatalf("intent after discard refused: %v", err)
	}
}

// OPS-02: terminal/deleted intents whose settlement failed must be reconciled
// so stale reserved rows cannot permanently exhaust the task budget.
func TestOPS02TerminalReservedReservationsAreReconciled(t *testing.T) {
	d := openScratchDB(t, "_ops_reconcile_it")
	ctx := context.Background()
	task, err := d.CreateTask("reconcile budget task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 10, MaxCostUSD: 1}, "operator", "reconcile cap"); err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(task.ExplorationID)
	intentID, err := st.AddIntent(opsStructuredPayload("terminal without settlement", 100, 1.0, nil), 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a terminal transition whose after-commit settlement failed.
	if _, err := d.ExecContext(ctx, `UPDATE exploration_nodes SET state='blocked', completed_at=now() WHERE id=$1`, intentID); err != nil {
		t.Fatal(err)
	}
	usage, err := d.BudgetUsageForTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.UsedCostUSD != 0 {
		t.Fatalf("used_cost after reconciliation of blocked intent = %v, want 0 (usage=%+v)", usage.UsedCostUSD, usage)
	}
	var reserved int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM budget_reservations WHERE intent_id=$1 AND state='reserved'`, intentID).Scan(&reserved); err != nil {
		t.Fatal(err)
	}
	if reserved != 0 {
		t.Fatalf("reserved rows for terminal intent = %d, want 0", reserved)
	}
	if _, err := st.AddIntent(opsStructuredPayload("after reconcile intent", 100, 1.0, nil), 5, nil, "planner"); err != nil {
		t.Fatalf("cost budget still exhausted after terminal intent reconcile: %v", err)
	}
}

// OPS-05: the cost-estimate requirement must be re-checked under the task
// reservation lock, closing the SetTaskBudget/AddIntent race.
func TestOPS05CostCapRaceRejectsMissingEstimate(t *testing.T) {
	d := openScratchDB(t, "_ops_cost_race_it")
	ctx := context.Background()
	task, err := d.CreateTask("cost race task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, task.ID); err != nil {
		t.Fatal(err)
	}
	waitForAdvisoryWaiters := func(want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			var n int
			if err := d.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted`).Scan(&n); err == nil && n >= want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %d advisory lock waiter(s)", want)
	}
	setDone := make(chan error, 1)
	go func() {
		_, serr := d.SetTaskBudget(ctx, TaskBudget{TaskID: task.ID, MaxIntents: 10, MaxCostUSD: 5}, "operator", "race cap")
		setDone <- serr
	}()
	waitForAdvisoryWaiters(1)
	addDone := make(chan error, 1)
	go func() {
		_, aerr := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "zero estimate racing cap"}, 5, nil, "planner")
		addDone <- aerr
	}()
	waitForAdvisoryWaiters(2)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-setDone; err != nil {
		t.Fatalf("SetTaskBudget: %v", err)
	}
	aerr := <-addDone
	if aerr == nil {
		t.Fatal("AddIntent succeeded under max_cost_usd=5 without cost_estimate_usd")
	}
	if !errors.Is(aerr, ErrExperimentInvalid) {
		t.Fatalf("AddIntent race error = %v, want ErrExperimentInvalid", aerr)
	}
	b, err := d.GetTaskBudget(ctx, task.ID)
	if err != nil || b == nil || b.MaxCostUSD != 5 {
		t.Fatalf("task budget after race = %+v err=%v", b, err)
	}
	var intents, costReservations int
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND payload->>'summary'='zero estimate racing cap'`, task.ExplorationID).Scan(&intents)
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM budget_reservations WHERE task_id=$1 AND kind='cost_usd'`, task.ID).Scan(&costReservations)
	if intents != 0 || costReservations != 0 {
		t.Fatalf("race side effects: intents=%d cost_reservations=%d, want 0/0", intents, costReservations)
	}
}

// OPS-06: a failed schedule must remain due for the next tick instead of being
// pushed to the next daily/weekly occurrence.
func TestOPS06FailedScheduleRetriesNextTick(t *testing.T) {
	d := openScratchDB(t, "_ops_sched_retry_it")
	ctx := context.Background()
	sch, err := d.CreateRSISchedule(ctx, RSIScheduleInput{Name: "retry snapshot", Kind: scheduleKindCapabilitySnapshot, Cadence: "daily", AtTime: "09:00", Timezone: "UTC", WindowDays: 1, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	if _, err := d.ExecContext(ctx, `UPDATE rsi_schedules SET next_run_at=$2 WHERE id=$1`, sch.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `ALTER TABLE rsi_capability_snapshots ADD CONSTRAINT ops_test_block_snapshot CHECK (false) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	defer d.ExecContext(context.Background(), `ALTER TABLE rsi_capability_snapshots DROP CONSTRAINT IF EXISTS ops_test_block_snapshot`) //nolint:errcheck
	if _, err := d.RunSchedule(ctx, sch.ID, now, "operator"); err == nil {
		t.Fatal("first snapshot run unexpectedly succeeded under injected failure")
	}
	got, err := d.GetRSISchedule(ctx, sch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastError == "" {
		t.Fatal("failed run did not record last_error")
	}
	if got.NextRunAt == nil || got.NextRunAt.After(now.Add(30*time.Second)) {
		t.Fatalf("failed run next_run_at = %v, want due by next tick (now+30s)", got.NextRunAt)
	}
	if _, err := d.ExecContext(ctx, `ALTER TABLE rsi_capability_snapshots DROP CONSTRAINT IF EXISTS ops_test_block_snapshot`); err != nil {
		t.Fatal(err)
	}
	results, err := d.RunDueSchedules(ctx, now.Add(30*time.Second), "scheduler")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].ScheduleID != sch.ID || results[0].Error != "" || !results[0].Created {
		t.Fatalf("next tick did not retry failed schedule: %+v", results)
	}
}

// OPS-09: snapshot-transaction failures must go through fail() bookkeeping
// (last_error, schedule.failed audit, retryable next_run_at).
func TestOPS09SnapshotFailureRecordsFailureBookkeeping(t *testing.T) {
	d := openScratchDB(t, "_ops_sched_failbook_it")
	ctx := context.Background()
	sch, err := d.CreateRSISchedule(ctx, RSIScheduleInput{Name: "failing snapshot", Kind: scheduleKindCapabilitySnapshot, Cadence: "daily", AtTime: "09:00", Timezone: "UTC", WindowDays: 1, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	if _, err := d.ExecContext(ctx, `UPDATE rsi_schedules SET next_run_at=$2 WHERE id=$1`, sch.ID, now); err != nil {
		t.Fatal(err)
	}
	// Fail the schedule.run audit insert *after* the snapshot row/update inside
	// the snapshot transaction: this path previously returned early without
	// going through fail() bookkeeping.
	if _, err := d.ExecContext(ctx, `ALTER TABLE rsi_audit_log ADD CONSTRAINT ops_test_block_run_audit CHECK (action <> 'schedule.run') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	defer d.ExecContext(context.Background(), `ALTER TABLE rsi_audit_log DROP CONSTRAINT IF EXISTS ops_test_block_run_audit`) //nolint:errcheck
	res, rerr := d.RunSchedule(ctx, sch.ID, now, "operator")
	if rerr == nil {
		t.Fatal("snapshot run unexpectedly succeeded under injected failure")
	}
	if res.Error == "" {
		t.Fatalf("result.Error empty after snapshot tx failure: %+v", res)
	}
	got, err := d.GetRSISchedule(ctx, sch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastError == "" {
		t.Fatal("snapshot tx failure did not record last_error")
	}
	var audits int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM rsi_audit_log WHERE action='schedule.failed' AND object_kind='schedule' AND object_id=$1`, fmt.Sprintf("%d", sch.ID)).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("schedule.failed audits after snapshot tx failure = %d, want 1", audits)
	}
	if got.NextRunAt == nil || got.NextRunAt.After(now.Add(30*time.Second)) {
		t.Fatalf("snapshot failure next_run_at = %v, want retryable by next tick", got.NextRunAt)
	}
}

// OPS-09: a successful snapshot replay (created=false) must still emit a
// schedule.run audit identifying the replayed snapshot.
func TestOPS09SnapshotReplayWritesRunAudit(t *testing.T) {
	d := openScratchDB(t, "_ops_sched_replay_it")
	ctx := context.Background()
	sch, err := d.CreateRSISchedule(ctx, RSIScheduleInput{Name: "replay snapshot", Kind: scheduleKindCapabilitySnapshot, Cadence: "daily", AtTime: "09:00", Timezone: "UTC", WindowDays: 1, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	first, err := d.RunSchedule(ctx, sch.ID, now, "operator")
	if err != nil || !first.Created || first.SnapshotID == 0 {
		t.Fatalf("first run = %+v err=%v", first, err)
	}
	auditCount := func() int {
		var n int
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM rsi_audit_log WHERE action='schedule.run' AND object_id=$1`, fmt.Sprintf("%d", sch.ID)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := auditCount(); n != 1 {
		t.Fatalf("schedule.run audits after first run = %d, want 1", n)
	}
	second, err := d.RunSchedule(ctx, sch.ID, now.Add(5*time.Minute), "operator")
	if err != nil || second.Created || second.SnapshotID != first.SnapshotID {
		t.Fatalf("replay run = %+v err=%v (first=%+v)", second, err, first)
	}
	if n := auditCount(); n != 2 {
		t.Fatalf("schedule.run audits after successful replay = %d, want 2", n)
	}
	var raw []byte
	if err := d.QueryRowContext(ctx, `SELECT after FROM rsi_audit_log WHERE action='schedule.run' AND object_id=$1 ORDER BY id DESC LIMIT 1`, fmt.Sprintf("%d", sch.ID)).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var after map[string]any
	if err := json.Unmarshal(raw, &after); err != nil {
		t.Fatal(err)
	}
	if after["replayed"] != true || after["snapshot_id"] != float64(first.SnapshotID) {
		t.Fatalf("replay audit after = %s, want replayed=true snapshot_id=%d", raw, first.SnapshotID)
	}
}

// OPS-07: evaluation_regressed alert watermark must follow completion order,
// not evaluation id, so older-created/later-completed regressions still fire.
func TestOPS07EvaluationRegressionWatermarkFollowsCompletion(t *testing.T) {
	d := openScratchDB(t, "_ops_eval_order_it")
	ctx := context.Background()
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "regressed completion order", Kind: "evaluation_regressed", Severity: "warning", CooldownSeconds: 0, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	var candID int64
	if err := d.QueryRowContext(ctx, `INSERT INTO rsi_strategy_candidates(title,target,hypothesis) VALUES('ops eval order candidate','tool-guidance:ops-order','hypothesis') RETURNING id`).Scan(&candID); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	// Evaluation #1 is created first but completes later; #2 completes first.
	if _, err := d.ExecContext(ctx, `INSERT INTO rsi_shadow_evaluations(candidate_id,target,suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,created_at)
VALUES($1,'tool-guidance:ops-order','rsi-fixture-suite','1.0','fx-1.0','test','pending','','{}'::jsonb,$2)`, candID, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO rsi_shadow_evaluations(candidate_id,target,suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,completed_at,created_at)
VALUES($1,'tool-guidance:ops-order','rsi-fixture-suite','1.0','fx-1.0','test','completed','regressed','{}'::jsonb,$2,$3)`, candID, now, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	fired1, err := d.EvaluateAlertRules(ctx, now.Add(time.Second), "review")
	if err != nil {
		t.Fatal(err)
	}
	if len(fired1) != 1 || fired1[0].RuleID != rule.ID {
		t.Fatalf("first tick fired = %+v, want evaluation #2", fired1)
	}
	// Evaluation #1 (lower id) now completes regressed after #2.
	if _, err := d.ExecContext(ctx, `UPDATE rsi_shadow_evaluations SET status='completed', verdict='regressed', completed_at=$2 WHERE id=(SELECT min(id) FROM rsi_shadow_evaluations WHERE candidate_id=$1)`, candID, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	fired2, err := d.EvaluateAlertRules(ctx, now.Add(3*time.Second), "review")
	if err != nil {
		t.Fatal(err)
	}
	if len(fired2) != 1 || fired2[0].RuleID != rule.ID || !strings.Contains(string(fired2[0].Context), `"evaluation_id": 1`) {
		t.Fatalf("second tick fired = %+v, want older-created eval #1 after later completion", fired2)
	}
	fired3, err := d.EvaluateAlertRules(ctx, now.Add(4*time.Second), "review")
	if err != nil || len(fired3) != 0 {
		t.Fatalf("third tick fired = %+v err=%v, want no duplicate", fired3, err)
	}
}

// OPS-08: benchmark_lift and shadow_acceptance_rate attribute completed
// evaluations to the window by completed_at (fallback created_at).
func TestOPS08CompletedEvaluationKPIsWindowByCompletedAt(t *testing.T) {
	d := openScratchDB(t, "_ops_kpi_completed_it")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	from, to := now.Add(-2*time.Hour), now
	var candID int64
	if err := d.QueryRowContext(ctx, `INSERT INTO rsi_strategy_candidates(title,target,hypothesis) VALUES('ops kpi candidate','tool-guidance:ops-kpi','hypothesis') RETURNING id`).Scan(&candID); err != nil {
		t.Fatal(err)
	}
	// Completed inside the window even though created 48h ago: must be counted.
	if _, err := d.ExecContext(ctx, `INSERT INTO rsi_shadow_evaluations(candidate_id,target,suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,created_at,completed_at)
VALUES($1,'tool-guidance:ops-kpi','rsi-fixture-suite','1.0','fx-1.0','test','completed','improved','{"delta":{"acceptance_rate":0.2}}'::jsonb,$2,$3)`, candID, now.Add(-48*time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Created inside the window but completes after its end: must NOT be counted.
	if _, err := d.ExecContext(ctx, `INSERT INTO rsi_shadow_evaluations(candidate_id,target,suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,created_at,completed_at)
VALUES($1,'tool-guidance:ops-kpi','rsi-fixture-suite','1.0','fx-1.0','test','completed','regressed','{"delta":{"acceptance_rate":0.4}}'::jsonb,$2,$3)`, candID, now.Add(-time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Completed row without completed_at falls back to created_at and counts.
	if _, err := d.ExecContext(ctx, `INSERT INTO rsi_shadow_evaluations(candidate_id,target,suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,created_at)
VALUES($1,'tool-guidance:ops-kpi','rsi-fixture-suite','1.0','fx-1.0','test','completed','improved','{"delta":{"acceptance_rate":0.2}}'::jsonb,$2)`, candID, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	vals, err := d.ComputeDerivedKPIs(ctx, from, to)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]RSIMetricValue{}
	for _, v := range vals {
		byKey[v.MetricKey] = v
	}
	lift := byKey["benchmark_lift"]
	if lift.Status != "ok" || lift.Value == nil || diffFloat(*lift.Value, 0.2) > 1e-9 || lift.Denominator != 2 {
		t.Fatalf("benchmark_lift = %+v, want ok value 0.2 over 2 completed-in-window evals", lift)
	}
	acc := byKey["shadow_acceptance_rate"]
	if acc.Status != "ok" || acc.Value == nil || diffFloat(*acc.Value, 1.0) > 1e-9 || acc.Denominator != 2 {
		t.Fatalf("shadow_acceptance_rate = %+v, want ok value 1.0 over 2 completed-in-window evals", acc)
	}
}

func diffFloat(a, b float64) float64 {
	if a > b {
		return a - b
	}
	return b - a
}

// OPS-10: schedule/alert-rule create/update/delete audits carry complete
// before/after summaries and are atomic with the mutation.
func TestOPS10ScheduleAndAlertRuleAuditsCompleteAndTransactional(t *testing.T) {
	d := openScratchDB(t, "_ops_audit_complete_it")
	ctx := context.Background()
	latestAudit := func(action, kind, id string) map[string]any {
		t.Helper()
		var before, after []byte
		err := d.QueryRowContext(ctx, `SELECT before, after FROM rsi_audit_log WHERE action=$1 AND object_kind=$2 AND object_id=$3 ORDER BY id DESC LIMIT 1`, action, kind, id).Scan(&before, &after)
		if err != nil {
			t.Fatalf("read audit %s/%s/%s: %v", action, kind, id, err)
		}
		beforeObj := map[string]any{}
		afterObj := map[string]any{}
		_ = json.Unmarshal(before, &beforeObj)
		_ = json.Unmarshal(after, &afterObj)
		return map[string]any{"before": beforeObj, "after": afterObj}
	}
	sch, err := d.CreateRSISchedule(ctx, RSIScheduleInput{Name: "audit schedule", Kind: scheduleKindMetricRecompute, Cadence: "weekly", AtTime: "04:15", DayOfWeek: 3, Timezone: "Asia/Rangoon", WindowDays: 14, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	sid := fmt.Sprintf("%d", sch.ID)
	create := latestAudit("schedule.create", "schedule", sid)
	after := create["after"].(map[string]any)
	if after["kind"] != scheduleKindMetricRecompute || after["timezone"] != "Asia/Rangoon" || after["window_days"] != float64(14) || after["at_time"] != "04:15" || after["day_of_week"] != float64(3) {
		t.Fatalf("schedule.create audit incomplete: %+v", after)
	}
	if _, err := d.UpdateRSISchedule(ctx, sch.ID, RSIScheduleInput{Name: "audit schedule v2", Kind: scheduleKindAlertEval, Cadence: "daily", AtTime: "05:30", DayOfWeek: 0, Timezone: "UTC", WindowDays: 3, Enabled: false}, "operator"); err != nil {
		t.Fatal(err)
	}
	upd := latestAudit("schedule.update", "schedule", sid)
	before := upd["before"].(map[string]any)
	after = upd["after"].(map[string]any)
	if before["kind"] != scheduleKindMetricRecompute || before["timezone"] != "Asia/Rangoon" || before["window_days"] != float64(14) {
		t.Fatalf("schedule.update before incomplete: %+v", before)
	}
	if after["kind"] != scheduleKindAlertEval || after["cadence"] != "daily" || after["at_time"] != "05:30" || after["timezone"] != "UTC" || after["window_days"] != float64(3) || after["enabled"] != false {
		t.Fatalf("schedule.update after incomplete: %+v", after)
	}
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "audit rule", Kind: "rollback", Severity: "critical", Config: map[string]any{"window_minutes": 30, "threshold": 2, "reason": "watch rollback"}, CooldownSeconds: 120, ChannelIDs: []int64{41, 42}, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	rid := fmt.Sprintf("%d", rule.ID)
	rc := latestAudit("alert_rule.create", "alert_rule", rid)["after"].(map[string]any)
	if rc["severity"] != "critical" || rc["cooldown_seconds"] != float64(120) || fmt.Sprint(rc["channel_ids"]) != "[41 42]" {
		t.Fatalf("alert_rule.create audit incomplete: %+v", rc)
	}
	cfg, ok := rc["config"].(map[string]any)
	if !ok || cfg["window_minutes"] != float64(30) || cfg["reason"] != "watch rollback" {
		t.Fatalf("alert_rule.create audit config incomplete: %+v", rc)
	}
	if _, err := d.UpdateRSIAlertRule(ctx, rule.ID, RSIAlertRuleInput{Name: "audit rule v2", Kind: "task_failed", Severity: "info", Config: map[string]any{"window_minutes": 45, "reason": "watch task"}, CooldownSeconds: 30, ChannelIDs: []int64{43}, Enabled: false}, "operator"); err != nil {
		t.Fatal(err)
	}
	ru := latestAudit("alert_rule.update", "alert_rule", rid)
	before = ru["before"].(map[string]any)
	after = ru["after"].(map[string]any)
	if before["severity"] != "critical" || before["cooldown_seconds"] != float64(120) || fmt.Sprint(before["channel_ids"]) != "[41 42]" {
		t.Fatalf("alert_rule.update before incomplete: %+v", before)
	}
	if after["kind"] != "task_failed" || after["severity"] != "info" || after["cooldown_seconds"] != float64(30) || fmt.Sprint(after["channel_ids"]) != "[43]" || after["enabled"] != false {
		t.Fatalf("alert_rule.update after incomplete: %+v", after)
	}
	// Audit failure must roll back the mutation atomically (no unaudited update).
	if _, err := d.ExecContext(ctx, `ALTER TABLE rsi_audit_log ADD CONSTRAINT ops_test_block_update_audit CHECK (action NOT IN ('schedule.update','alert_rule.update')) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	defer d.ExecContext(context.Background(), `ALTER TABLE rsi_audit_log DROP CONSTRAINT IF EXISTS ops_test_block_update_audit`) //nolint:errcheck
	if _, err := d.UpdateRSISchedule(ctx, sch.ID, RSIScheduleInput{Name: "unaudited schedule rename", Cadence: "daily", AtTime: "05:30", Timezone: "UTC", WindowDays: 3, Enabled: false}, "operator"); err == nil {
		t.Fatal("schedule update succeeded even though its audit insert failed")
	}
	got, err := d.GetRSISchedule(ctx, sch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "audit schedule v2" {
		t.Fatalf("schedule mutation was not rolled back on audit failure: name=%q", got.Name)
	}
	if _, err := d.UpdateRSIAlertRule(ctx, rule.ID, RSIAlertRuleInput{Name: "unaudited rule rename", Kind: "task_failed", Severity: "info", CooldownSeconds: 30, ChannelIDs: []int64{43}, Enabled: false}, "operator"); err == nil {
		t.Fatal("alert rule update succeeded even though its audit insert failed")
	}
	gotRule, err := d.GetRSIAlertRule(ctx, rule.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotRule.Name != "audit rule v2" {
		t.Fatalf("alert rule mutation was not rolled back on audit failure: name=%q", gotRule.Name)
	}
}

// OPS-11: per-kind config validation and implementation of the previously
// inert keys (threshold alias, min_samples, max_error_rate,
// min_verified_findings, reason).
func TestOPS11AlertConfigValidationRejectsUnsupportedOrInvalidKeys(t *testing.T) {
	d := openScratchDB(t, "_ops_alert_config_validate_it")
	ctx := context.Background()
	bad := []struct {
		name string
		kind string
		cfg  map[string]any
	}{
		{"capability threshold type", "capability_drop", map[string]any{"threshold": "high"}},
		{"capability threshold range", "capability_drop", map[string]any{"threshold": 1.5}},
		{"capability max_drop range", "capability_drop", map[string]any{"max_drop": 1.5}},
		{"capability min_samples unsupported", "capability_drop", map[string]any{"min_samples": 5}},
		{"rollback min_samples unsupported", "rollback", map[string]any{"min_samples": 5}},
		{"rollback min_verified unsupported", "rollback", map[string]any{"min_verified_findings": 2}},
		{"eval min_samples nonpositive", "evaluation_regressed", map[string]any{"min_samples": 0}},
		{"eval max_error_rate range", "evaluation_regressed", map[string]any{"max_error_rate": 2.0}},
		{"eval threshold range", "evaluation_regressed", map[string]any{"threshold": 1.2}},
		{"window_minutes range", "task_failed", map[string]any{"window_minutes": 0}},
		{"reason type", "rollback", map[string]any{"reason": 123}},
	}
	for _, tc := range bad {
		_, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "bad cfg " + tc.name, Kind: tc.kind, Config: tc.cfg, Enabled: true}, "operator")
		if !errors.Is(err, ErrAlertInvalid) {
			t.Fatalf("%s: err=%v, want ErrAlertInvalid", tc.name, err)
		}
	}
	if _, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "valid capability config", Kind: "capability_drop", Config: map[string]any{"metric": "findings_created", "threshold": 0.3, "window_minutes": 10}, Enabled: true}, "operator"); err != nil {
		t.Fatalf("valid capability config refused: %v", err)
	}
	if _, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "valid eval config", Kind: "evaluation_regressed", Config: map[string]any{"threshold": 0.1, "min_samples": 5, "max_error_rate": 0.1, "min_verified_findings": 2, "reason": "quality gate"}, Enabled: true}, "operator"); err != nil {
		t.Fatalf("valid eval config refused: %v", err)
	}
}

func TestOPS11CapabilityDropThresholdAlias(t *testing.T) {
	d := openScratchDB(t, "_ops_alert_threshold_it")
	ctx := context.Background()
	now := time.Now().UTC()
	// 10 -> 6 is a 0.4 relative drop.
	if _, err := d.InsertCapabilitySnapshot(ctx, now.Add(-10*time.Minute), now.Add(-5*time.Minute), "seed", CapabilityMetrics{FindingsCreated: 10}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.InsertCapabilitySnapshot(ctx, now.Add(-5*time.Minute), now, "seed", CapabilityMetrics{FindingsCreated: 6}); err != nil {
		t.Fatal(err)
	}
	shallow, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "drop threshold too high", Kind: "capability_drop", Severity: "warning", CooldownSeconds: 0, Config: map[string]any{"metric": "findings_created", "threshold": 0.5}, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	deep, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "drop threshold met", Kind: "capability_drop", Severity: "warning", CooldownSeconds: 0, Config: map[string]any{"metric": "findings_created", "threshold": 0.3}, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	fired, err := d.EvaluateAlertRules(ctx, now.Add(time.Second), "review")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for _, ev := range fired {
		seen[ev.RuleID] = true
	}
	if seen[shallow.ID] {
		t.Fatalf("capability_drop threshold=0.5 fired for a 0.4 drop: %+v", fired)
	}
	if !seen[deep.ID] {
		t.Fatalf("capability_drop threshold=0.3 did not fire for a 0.4 drop: %+v", fired)
	}
}

// TestOPS11EvaluationRegressedConfigGates runs each gate in its own DB so
// previously-created evaluations cannot satisfy a later rule.
func TestOPS11EvaluationRegressedConfigGates(t *testing.T) {
	cases := []struct {
		name     string
		cfg      map[string]any
		low      string
		good     string
		checkCtx string
	}{
		{
			name: "min_samples", cfg: map[string]any{"min_samples": 5},
			low:  `{"delta":{"acceptance_rate":-0.2},"samples":{"cases":4}}`,
			good: `{"delta":{"acceptance_rate":-0.2},"samples":{"cases":5}}`,
		},
		{
			name: "threshold", cfg: map[string]any{"threshold": 0.1},
			low:  `{"delta":{"acceptance_rate":-0.05},"samples":{"cases":5}}`,
			good: `{"delta":{"acceptance_rate":-0.2},"samples":{"cases":5}}`,
		},
		{
			name: "max_error_rate", cfg: map[string]any{"max_error_rate": 0.1},
			low:  `{"delta":{"acceptance_rate":-0.2},"samples":{"cases":10},"failures":{"candidate":2}}`,
			good: `{"delta":{"acceptance_rate":-0.2},"samples":{"cases":10},"failures":{"candidate":1}}`,
		},
		{
			name: "min_verified_findings", cfg: map[string]any{"min_verified_findings": 2},
			low:  `{"delta":{"acceptance_rate":-0.2},"samples":{"cases":5,"verified_findings":1}}`,
			good: `{"delta":{"acceptance_rate":-0.2},"samples":{"cases":5,"verified_findings":2}}`,
		},
		{
			name: "reason_annotation", cfg: map[string]any{"min_samples": 5, "reason": "tenant export watch"},
			low:      `{"delta":{"acceptance_rate":-0.2},"samples":{"cases":4}}`,
			good:     `{"delta":{"acceptance_rate":-0.2},"samples":{"cases":5}}`,
			checkCtx: "tenant export watch",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := openScratchDB(t, "_ops_alert_gate_"+tc.name+"_it")
			ctx := context.Background()
			rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "gate " + tc.name, Kind: "evaluation_regressed", Severity: "warning", CooldownSeconds: 0, Config: tc.cfg, Enabled: true}, "operator")
			if err != nil {
				t.Fatal(err)
			}
			var candID int64
			if err := d.QueryRowContext(ctx, `INSERT INTO rsi_strategy_candidates(title,target,hypothesis) VALUES($1,'tool-guidance:ops-gate','hypothesis') RETURNING id`, "ops gate "+tc.name).Scan(&candID); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			insert := func(metrics string, completedAt time.Time) {
				t.Helper()
				if _, err := d.ExecContext(ctx, `INSERT INTO rsi_shadow_evaluations(candidate_id,target,suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,created_at,completed_at)
VALUES($1,'tool-guidance:ops-gate','rsi-fixture-suite','1.0','fx-1.0','test','completed','regressed',$2::jsonb,$3,$3)`, candID, metrics, completedAt); err != nil {
					t.Fatal(err)
				}
			}
			insert(tc.low, now.Add(-20*time.Minute))
			fired, err := d.EvaluateAlertRules(ctx, now.Add(-10*time.Minute), "review")
			if err != nil {
				t.Fatal(err)
			}
			if len(fired) != 0 {
				t.Fatalf("low-quality evaluation fired rule %d for %s: %+v", rule.ID, tc.name, fired)
			}
			insert(tc.good, now.Add(-5*time.Minute))
			fired, err = d.EvaluateAlertRules(ctx, now, "review")
			if err != nil {
				t.Fatal(err)
			}
			if len(fired) != 1 || fired[0].RuleID != rule.ID {
				t.Fatalf("%s: good evaluation did not fire: %+v", tc.name, fired)
			}
			if tc.checkCtx != "" && !strings.Contains(string(fired[0].Context), tc.checkCtx) {
				t.Fatalf("%s: fired context missing configured reason annotation: %s", tc.name, fired[0].Context)
			}
		})
	}
}

// OPS-14: experiment budget.max_intents must actually bound the number of
// intents sharing the experiment question_key in the task.
func TestOPS14ExperimentMaxIntentsCapsQuestionKeyIntents(t *testing.T) {
	d := openScratchDB(t, "_ops_exp_max_intents_it")
	task, err := d.CreateTask("experiment max_intents task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(task.ExplorationID)
	payload := func(summary, question string) map[string]any {
		return opsStructuredPayload(summary, 100, 0, func(m map[string]any) {
			m["budget"] = map[string]any{"max_intents": 2}
			m["question_key"] = question
		})
	}
	for i := 0; i < 2; i++ {
		if _, err := st.AddIntent(payload(fmt.Sprintf("same question %d", i), "tenant-export-question"), 5, nil, "planner"); err != nil {
			t.Fatalf("intent %d under cap failed: %v", i, err)
		}
	}
	_, err = st.AddIntent(payload("same question over cap", "tenant-export-question"), 5, nil, "planner")
	if err == nil {
		t.Fatal("third intent for the same question_key succeeded under experiment max_intents=2")
	}
	var be *BudgetExhaustedError
	if !errors.As(err, &be) || be.Kind != "intent" || be.Cap != 2 {
		t.Fatalf("over-cap error = %v, want BudgetExhaustedError kind=intent cap=2", err)
	}
	// A different question key has its own cap and must not be blocked.
	if _, err := st.AddIntent(payload("different question", "other-question"), 5, nil, "planner"); err != nil {
		t.Fatalf("different question_key intent refused: %v", err)
	}
}

// OPS-15: FireAlertEvent must not persist a non-numeric source_id that can
// poison later watermark casts.
func TestOPS15FireAlertEventDropsNonNumericSourceID(t *testing.T) {
	d := openScratchDB(t, "_ops_source_id_write_it")
	ctx := context.Background()
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "source id write", Kind: "rollback", Severity: "warning", CooldownSeconds: 0, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	ev, _, err := d.FireAlertEvent(ctx, rule.ID, "source:write", map[string]any{"source_id": "not-a-number", "reason": "poison attempt"}, time.Now().UTC(), "operator")
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal(ev.Context, &stored); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored["source_id"]; ok {
		t.Fatalf("non-numeric source_id persisted in alert context: %s", ev.Context)
	}
}

// OPS-15: a legacy malformed source_id already in the append-only event table
// must not abort evaluation of this rule or later rules.
func TestOPS15MalformedLegacySourceIDDoesNotAbortRuleEvaluation(t *testing.T) {
	d := openScratchDB(t, "_ops_source_id_read_it")
	ctx := context.Background()
	r1, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "rollback after poison", Kind: "rollback", Severity: "warning", CooldownSeconds: 0, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "independent failed task rule", Kind: "task_failed", Severity: "warning", CooldownSeconds: 0, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("poisoned alert source task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE tasks SET status='failed', completed_at=now(), updated_at=now() WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "operator", Action: "strategy.rollback", ObjectKind: "strategy_target", ObjectID: "ops-poison", Reason: "valid rollback after poisoned event"}); err != nil {
		t.Fatal(err)
	}
	// Simulate a pre-fix/legacy row written before sanitization existed.
	if _, err := d.ExecContext(ctx, `INSERT INTO rsi_alert_events(rule_id,dedupe_key,severity,status,context,first_fired_at,last_fired_at)
VALUES($1,'legacy-poison','warning','firing','{"source_id":"not-a-number","kind":"rollback"}'::jsonb,now(),now())`, r1.ID); err != nil {
		t.Fatal(err)
	}
	fired, err := d.EvaluateAlertRules(ctx, time.Now().UTC().Add(2*time.Second), "review")
	if err != nil {
		t.Fatalf("malformed legacy source_id aborted evaluation: %v", err)
	}
	seen := map[int64]bool{}
	for _, ev := range fired {
		seen[ev.RuleID] = true
	}
	if !seen[r1.ID] || !seen[r2.ID] {
		t.Fatalf("rules after poisoned watermark did not all evaluate: fired=%+v", fired)
	}
}
