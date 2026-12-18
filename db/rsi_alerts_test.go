package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAlertRulesValidationDedupeCooldownAndRetry(t *testing.T) {
	d := openScratchDB(t, "_rsi_alerts_it")
	ctx := context.Background()
	// Per-kind validation.
	if _, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "bad", Kind: "nope"}, "operator"); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("bad kind err = %v", err)
	}
	if _, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "bad", Kind: "rollback", Severity: "urgent"}, "operator"); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("bad severity err = %v", err)
	}
	if _, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "bad", Kind: "rollback", CooldownSeconds: 90000}, "operator"); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("bad cooldown err = %v", err)
	}
	if _, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "bad", Kind: "rollback", Config: map[string]any{"secret_field": "x"}}, "operator"); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("bad config key err = %v", err)
	}
	if _, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "bad", Kind: "rollback", ChannelIDs: []int64{0}}, "operator"); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("bad channel err = %v", err)
	}
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "rollback alert", Kind: "rollback", Severity: "critical", CooldownSeconds: 60, Config: map[string]any{"metric": "rollback_success", "threshold": 1}, Enabled: true}, "operator")
	if err != nil || rule.ID == 0 || rule.Severity != "critical" || !rule.Enabled || rule.CooldownSeconds != 60 {
		t.Fatalf("create rule = %+v err=%v", rule, err)
	}
	disabled, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "disabled rule", Kind: "task_failed", Enabled: false}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	// Disabled rule does not fire.
	if _, _, err := d.FireAlertEvent(ctx, disabled.ID, "dedupe-disabled", nil, time.Now().UTC(), "operator"); !errors.Is(err, ErrAlertDisabled) {
		t.Fatalf("disabled fire err = %v", err)
	}
	// First fire: creates firing event with sanitized context (disallowed keys/sentinel dropped).
	t0 := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)
	ctxMap := map[string]any{
		"task_id": int64(42), "rollback_id": int64(7), "reason": "rollback failed",
		"secret_token": "SENTINEL_SECRET_ALERT", "raw_body": "SENTINEL_RAW_BODY", "nested": map[string]any{"x": 1},
	}
	ev, suppressed, err := d.FireAlertEvent(ctx, rule.ID, "rollback:7", ctxMap, t0, "operator")
	if err != nil || suppressed || ev.ID == 0 || ev.Status != "firing" || ev.Severity != "critical" || ev.NotificationStatus != "pending" || ev.DeliveryAttempts != 0 {
		t.Fatalf("first fire = %+v suppressed=%v err=%v", ev, suppressed, err)
	}
	if strings.Contains(string(ev.Context), "SENTINEL") || strings.Contains(string(ev.Context), "secret_token") || strings.Contains(string(ev.Context), "raw_body") || strings.Contains(string(ev.Context), "nested") {
		t.Fatalf("alert context leaked unallowlisted data: %s", ev.Context)
	}
	var ctxOut map[string]any
	if err := json.Unmarshal(ev.Context, &ctxOut); err != nil || ctxOut["task_id"] != float64(42) || ctxOut["reason"] != "rollback failed" || ctxOut["kind"] != "rollback" {
		t.Fatalf("alert context lost allowlisted fields: %s err=%v", ev.Context, err)
	}
	// Dedupe within cooldown: suppressed, same event, no new row.
	ev2, sup2, err := d.FireAlertEvent(ctx, rule.ID, "rollback:7", map[string]any{"reason": "again"}, t0.Add(30*time.Second), "operator")
	if err != nil || !sup2 || ev2.ID != ev.ID || ev2.LastFiredAt.Equal(t0) == false && ev2.LastFiredAt.After(t0) {
		t.Fatalf("cooldown fire = %+v suppressed=%v err=%v", ev2, sup2, err)
	}
	var count int
	_ = d.QueryRow(`SELECT count(*) FROM rsi_alert_events WHERE rule_id=$1`, rule.ID).Scan(&count)
	if count != 1 {
		t.Fatalf("events after cooldown suppression = %d, want 1", count)
	}
	// After cooldown: re-fires the SAME firing event, resets notification pending, last_fired updated.
	ev3, sup3, err := d.FireAlertEvent(ctx, rule.ID, "rollback:7", map[string]any{"reason": "still failing"}, t0.Add(90*time.Second), "operator")
	if err != nil || sup3 || ev3.ID != ev.ID || !ev3.LastFiredAt.Equal(t0.Add(90*time.Second)) || ev3.NotificationStatus != "pending" || !strings.Contains(string(ev3.Context), "still failing") {
		t.Fatalf("refire = %+v suppressed=%v err=%v", ev3, sup3, err)
	}
	// Delivery failure records attempts/error; retry increments attempts and resets pending; cap at 10.
	failed, err := d.MarkAlertDelivery(ctx, ev.ID, "failed", "channel timeout SENTINEL_SECRET_ALERT")
	if err != nil || failed.NotificationStatus != "failed" || failed.DeliveryAttempts != 1 || !strings.Contains(failed.NotificationError, "SENTINEL") {
		t.Fatalf("failed delivery = %+v err=%v", failed, err)
	}
	retried, err := d.RetryAlertEvent(ctx, ev.ID, "operator")
	if err != nil || retried.NotificationStatus != "pending" || retried.DeliveryAttempts != 2 || retried.NotificationError != "" {
		t.Fatalf("retry = %+v err=%v", retried, err)
	}
	tx, _ := d.Begin()
	_, _ = tx.Exec(`UPDATE rsi_alert_events SET delivery_attempts=10 WHERE id=$1`, ev.ID)
	_ = tx.Commit()
	if _, err := d.RetryAlertEvent(ctx, ev.ID, "operator"); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("retry cap err = %v", err)
	}
	// Resolve: status resolved, resolved_at set, audit; retry after resolve refused.
	resolved, err := d.ResolveAlertEvent(ctx, ev.ID, "fixed upstream", "operator")
	if err != nil || resolved.Status != "resolved" || resolved.ResolvedAt == nil {
		t.Fatalf("resolve = %+v err=%v", resolved, err)
	}
	if _, err := d.RetryAlertEvent(ctx, ev.ID, "operator"); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("retry resolved err = %v", err)
	}
	// Firing again after resolution creates a NEW firing event (dedupe key reusable).
	ev4, sup4, err := d.FireAlertEvent(ctx, rule.ID, "rollback:7", map[string]any{"reason": "regressed again"}, t0.Add(2*time.Minute), "operator")
	if err != nil || sup4 || ev4.ID == ev.ID || ev4.Status != "firing" {
		t.Fatalf("fire after resolve = %+v suppressed=%v err=%v", ev4, sup4, err)
	}
	// List filters.
	firing, hasMore, err := d.ListAlertEvents(ctx, "firing", rule.ID, 10, 0)
	if err != nil || len(firing) != 1 || hasMore || firing[0].ID != ev4.ID {
		t.Fatalf("firing list = %+v hasMore=%v err=%v", firing, hasMore, err)
	}
	all, _, err := d.ListAlertEvents(ctx, "", rule.ID, 10, 0)
	if err != nil || len(all) != 2 {
		t.Fatalf("all events = %+v err=%v", all, err)
	}
	if _, _, err := d.ListAlertEvents(ctx, "bogus", rule.ID, 10, 0); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("bogus status list err = %v", err)
	}
	// Update/delete + audits.
	upd, err := d.UpdateRSIAlertRule(ctx, rule.ID, RSIAlertRuleInput{Name: "rollback alert v2", Kind: "rollback", Severity: "warning", CooldownSeconds: 0, Enabled: true}, "operator")
	if err != nil || upd.Name != "rollback alert v2" || upd.CooldownSeconds != 0 {
		t.Fatalf("update rule = %+v err=%v", upd, err)
	}
	if err := d.DeleteRSIAlertRule(ctx, rule.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	// Audit rows exist for alert actions (append-only).
	audits, _, _ := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "alert_rule"})
	if len(audits) < 3 {
		t.Fatalf("alert rule audits = %+v", audits)
	}
	evAudits, _, _ := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "alert_event"})
	if len(evAudits) < 3 {
		t.Fatalf("alert event audits = %+v", evAudits)
	}
}

// H5 regression: an event pending at the 10-attempt cap used to be listed by
// the delivery worker forever because MarkAlertDelivery refused to finalize it
// once attempts reached 10. It must finalize once with attempts clamped at 10,
// and a pending row that cannot be finalized (attempts above the cap) must not
// be returned by ListPendingAlertEvents.
func TestAlertDeliveryFinalizesPendingAtAttemptCap(t *testing.T) {
	d := openScratchDB(t, "_rsi_alerts_it")
	ctx := context.Background()
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "rollback cap alert", Kind: "rollback", Severity: "warning", CooldownSeconds: 60, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteRSIAlertRule(context.Background(), rule.ID, "operator") })
	ev, _, err := d.FireAlertEvent(ctx, rule.ID, "rollback:cap:1", map[string]any{"reason": "at the cap"}, time.Now().UTC(), "operator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE rsi_alert_events SET delivery_attempts=10 WHERE id=$1`, ev.ID); err != nil {
		t.Fatal(err)
	}
	listed := func(id int64) bool {
		events, err := d.ListPendingAlertEvents(ctx, 100)
		if err != nil {
			t.Fatalf("list pending: %v", err)
		}
		for _, e := range events {
			if e.ID == id {
				return true
			}
		}
		return false
	}
	if !listed(ev.ID) {
		t.Fatal("pending event at the attempt cap is not listed; it could never be finalized")
	}
	final, err := d.MarkAlertDelivery(ctx, ev.ID, "sent", "")
	if err != nil {
		t.Fatalf("finalize pending event at attempt cap: %v", err)
	}
	if final.NotificationStatus != "sent" || final.DeliveryAttempts != 10 {
		t.Fatalf("finalized at-cap event = %+v", final)
	}
	if listed(ev.ID) {
		t.Fatal("finalized at-cap event is still listed as pending")
	}
	if _, err := d.MarkAlertDelivery(ctx, ev.ID, "failed", "duplicate mark"); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("second mark at attempt cap err = %v, want ErrAlertInvalid", err)
	}
	// A pending row above the cap cannot be finalized by MarkAlertDelivery and
	// must therefore never be picked by the delivery worker.
	over, _, err := d.FireAlertEvent(ctx, rule.ID, "rollback:cap:2", map[string]any{"reason": "over cap"}, time.Now().UTC(), "operator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE rsi_alert_events SET delivery_attempts=11 WHERE id=$1`, over.ID); err != nil {
		t.Fatal(err)
	}
	if listed(over.ID) {
		t.Fatal("ListPendingAlertEvents listed a pending row above the attempt cap that cannot be finalized")
	}
	if _, err := d.MarkAlertDelivery(ctx, over.ID, "sent", ""); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("mark pending event above cap err = %v, want ErrAlertInvalid", err)
	}
	if got, err := d.GetAlertEvent(ctx, over.ID); err != nil || got.NotificationStatus != "pending" || got.DeliveryAttempts != 11 {
		t.Fatalf("over-cap pending row changed = %+v err=%v", got, err)
	}
}
