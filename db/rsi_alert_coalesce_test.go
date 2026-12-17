package db

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// T116: multiple new sources for one alert rule coalesce into a single burst
// event with count/source_id context; sources fire at most once; cooldown
// suppresses subsequent bursts until elapsed.
func TestAlertBurstCoalescingAndCooldown(t *testing.T) {
	d := openScratchDB(t, "_rsi_alert_coalesce_it")
	ctx := context.Background()
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{Name: "burst rollback", Kind: "rollback", Severity: "warning", CooldownSeconds: 60, Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(2 * time.Second)
	for i := 0; i < 2; i++ {
		if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "operator", Action: "strategy.rollback", ObjectKind: "strategy_target", ObjectID: "tg:burst", Reason: "burst rollback"}); err != nil {
			t.Fatal(err)
		}
	}
	fired, err := d.EvaluateAlertRules(ctx, now, "scheduler")
	if err != nil {
		t.Fatal(err)
	}
	if len(fired) != 1 || fired[0].RuleID != rule.ID {
		t.Fatalf("burst eval fired = %+v, want 1 event for rule %d", fired, rule.ID)
	}
	var m map[string]any
	_ = json.Unmarshal(fired[0].Context, &m)
	if m["count"] != float64(2) {
		t.Fatalf("coalesced count = %v, want 2 (context=%s)", m["count"], fired[0].Context)
	}
	if _, ok := m["source_id"]; !ok {
		t.Fatalf("coalesced context missing source_id: %s", fired[0].Context)
	}
	// Same sources do not fire again.
	if again, err := d.EvaluateAlertRules(ctx, now.Add(time.Minute), "scheduler"); err != nil || len(again) != 0 {
		t.Fatalf("repeat eval = %+v err=%v", again, err)
	}
	// New source within cooldown is suppressed (waits for coalescing after cooldown).
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "operator", Action: "strategy.rollback.failed", ObjectKind: "strategy_target", ObjectID: "tg:burst2", Reason: "second burst"}); err != nil {
		t.Fatal(err)
	}
	if within, err := d.EvaluateAlertRules(ctx, now.Add(30*time.Second), "scheduler"); err != nil || len(within) != 0 {
		t.Fatalf("within-cooldown eval = %+v err=%v", within, err)
	}
	fired2, err := d.EvaluateAlertRules(ctx, now.Add(2*time.Minute), "scheduler")
	if err != nil {
		t.Fatal(err)
	}
	if len(fired2) != 1 {
		t.Fatalf("post-cooldown eval fired = %+v, want 1", fired2)
	}
	_ = json.Unmarshal(fired2[0].Context, &m)
	if m["count"] != float64(1) {
		t.Fatalf("post-cooldown count = %v, want 1", m["count"])
	}
}
