package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// M13: per-channel delivery state records each channel's outcome and attempt
// count, survives retries, and is cleared when a firing event is refired in a
// new cooldown cycle.
func TestAlertEventChannelDeliveryStateAndRefireReset(t *testing.T) {
	d := openScratchDB(t, "_rsi_alert_delivery_state_it")
	ctx := context.Background()
	enabled := true
	ch1, err := d.SaveNotificationChannel(ctx, &NotificationChannel{
		Name: "state webhook one", Kind: "webhook", Config: json.RawMessage(`{"url":"https://example.invalid/one"}`), Enabled: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := d.SaveNotificationChannel(ctx, &NotificationChannel{
		Name: "state webhook two", Kind: "webhook", Config: json.RawMessage(`{"url":"https://example.invalid/two"}`), Enabled: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := d.CreateRSIAlertRule(ctx, RSIAlertRuleInput{
		Name: "delivery state rule", Kind: "rollback", Severity: "warning", CooldownSeconds: 0, ChannelIDs: []int64{ch1, ch2}, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ev, _, err := d.FireAlertEvent(ctx, rule.ID, "delivery:state:1", map[string]any{"reason": "rollback"}, now, "operator")
	if err != nil {
		t.Fatal(err)
	}
	deliveries, err := d.ListAlertEventDeliveries(ctx, ev.ID)
	if err != nil || len(deliveries) != 0 {
		t.Fatalf("initial channel deliveries = %+v err=%v", deliveries, err)
	}

	// Upsert: the same channel's state is replaced, attempts increment, and an
	// explicit sent outcome clears any previous error.
	sent1, err := d.RecordAlertChannelDelivery(ctx, ev.ID, ch1, "sent", "")
	if err != nil || sent1.EventID != ev.ID || sent1.ChannelID != ch1 || sent1.Status != "sent" || sent1.Attempts != 1 || sent1.LastError != "" || sent1.UpdatedAt.IsZero() {
		t.Fatalf("record sent = %+v err=%v", sent1, err)
	}
	failed1, err := d.RecordAlertChannelDelivery(ctx, ev.ID, ch1, "failed", "transient failure")
	if err != nil || failed1.Status != "failed" || failed1.Attempts != 2 || failed1.LastError != "transient failure" {
		t.Fatalf("record failed upsert = %+v err=%v", failed1, err)
	}
	longErr := strings.Repeat("x", 520)
	failed2, err := d.RecordAlertChannelDelivery(ctx, ev.ID, ch2, "failed", longErr)
	if err != nil || failed2.Status != "failed" || failed2.Attempts != 1 || utf8.RuneCountInString(failed2.LastError) != 500 {
		t.Fatalf("record long failed = %+v err=%v", failed2, err)
	}
	// A sent outcome clears the error even if a caller supplies one.
	sent1, err = d.RecordAlertChannelDelivery(ctx, ev.ID, ch1, "sent", "ignored text")
	if err != nil || sent1.Status != "sent" || sent1.Attempts != 3 || sent1.LastError != "" {
		t.Fatalf("record sent clearing error = %+v err=%v", sent1, err)
	}
	if _, err := d.RecordAlertChannelDelivery(ctx, ev.ID, ch2, "bogus", "x"); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("record bogus status err = %v, want ErrAlertInvalid", err)
	}
	if _, err := d.RecordAlertChannelDelivery(ctx, 0, ch2, "sent", ""); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("record zero event err = %v, want ErrAlertInvalid", err)
	}
	if _, err := d.RecordAlertChannelDelivery(ctx, ev.ID, 0, "sent", ""); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("record zero channel err = %v, want ErrAlertInvalid", err)
	}
	if _, err := d.ListAlertEventDeliveries(ctx, 0); !errors.Is(err, ErrAlertInvalid) {
		t.Fatalf("list zero event err = %v, want ErrAlertInvalid", err)
	}

	// Operator retry re-queues the event but preserves per-channel states.
	if _, err := d.RetryAlertEvent(ctx, ev.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	deliveries, err = d.ListAlertEventDeliveries(ctx, ev.ID)
	if err != nil || len(deliveries) != 2 {
		t.Fatalf("deliveries after retry = %+v err=%v", deliveries, err)
	}
	if deliveries[0].ChannelID != ch1 || deliveries[0].Status != "sent" || deliveries[0].Attempts != 3 {
		t.Fatalf("channel 1 state after retry = %+v", deliveries[0])
	}
	if deliveries[1].ChannelID != ch2 || deliveries[1].Status != "failed" || deliveries[1].Attempts != 1 || utf8.RuneCountInString(deliveries[1].LastError) != 500 {
		t.Fatalf("channel 2 state after retry = %+v", deliveries[1])
	}

	// Refiring the same firing event (cooldown elapsed) starts a fresh delivery
	// cycle: event attempts reset and per-channel rows are removed.
	refired, suppressed, err := d.FireAlertEvent(ctx, rule.ID, "delivery:state:1", map[string]any{"reason": "rollback again"}, now.Add(time.Second), "operator")
	if err != nil || suppressed || refired.ID != ev.ID {
		t.Fatalf("refire = %+v suppressed=%v err=%v", refired, suppressed, err)
	}
	if refired.NotificationStatus != "pending" || refired.NotificationError != "" || refired.DeliveryAttempts != 0 {
		t.Fatalf("refired event = %+v", refired)
	}
	deliveries, err = d.ListAlertEventDeliveries(ctx, ev.ID)
	if err != nil || len(deliveries) != 0 {
		t.Fatalf("deliveries after refire = %+v err=%v, want reset to empty", deliveries, err)
	}
	// Attempts start from zero after the reset.
	fresh, err := d.RecordAlertChannelDelivery(ctx, ev.ID, ch1, "sent", "")
	if err != nil || fresh.Attempts != 1 {
		t.Fatalf("post-refire channel attempt = %+v err=%v, want attempts=1", fresh, err)
	}
}
