package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"obsidra/db"
)

// T116: pending RSI alert events are delivered through the rule's configured
// notification channels (channel_ids), with sent/failed/skipped status and
// delivery attempts recorded; operator retry re-queues and re-delivers after a
// failure. Uses a local fake webhook channel (no external network).
func TestAlertEventChannelDeliveryAndRetry(t *testing.T) {
	t.Setenv("OBSIDRA_NOTIFY_ALLOW_LOCAL", "1")
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	var fail atomic.Bool
	var hits atomic.Int32
	var lastBody atomic.Value
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		lastBody.Store(string(b))
		if fail.Load() {
			http.Error(w, "fake channel failure", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer fake.Close()
	enabled := true
	channelID, err := pg.SaveNotificationChannel(ctx, &db.NotificationChannel{
		Name:    "fake alert webhook",
		Kind:    "webhook",
		Config:  json.RawMessage(fmt.Sprintf(`{"url":%q,"method":"POST"}`, fake.URL)),
		Enabled: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM notification_channels WHERE id=$1`, channelID)
	})
	rule, err := pg.CreateRSIAlertRule(ctx, db.RSIAlertRuleInput{
		Name: "delivery rollback rule", Kind: "rollback", Severity: "warning", CooldownSeconds: 60, ChannelIDs: []int64{channelID}, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteRSIAlertRule(ctx, rule.ID, "operator") })
	now := time.Now().UTC()
	ev, _, err := pg.FireAlertEvent(ctx, rule.ID, "delivery:test:1", map[string]any{"reason": "rollback happened", "status": "strategy.rollback"}, now, "operator")
	if err != nil {
		t.Fatal(err)
	}
	// First attempt succeeds.
	processed := s.runRSIAlertDeliveryTick(ctx)
	if len(processed) != 1 || processed[0].ID != ev.ID {
		t.Fatalf("delivery tick processed = %+v", processed)
	}
	got, err := pg.GetAlertEvent(ctx, ev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.NotificationStatus != "sent" || got.DeliveryAttempts != 1 || got.NotificationError != "" {
		t.Fatalf("delivered event = %+v", got)
	}
	if hits.Load() != 1 {
		t.Fatalf("fake channel hits = %d, want 1", hits.Load())
	}
	body, _ := lastBody.Load().(string)
	if !strings.Contains(body, "delivery rollback rule") || !strings.Contains(body, "rollback happened") {
		t.Fatalf("webhook payload missing rule/reason: %s", body)
	}
	// Failure path: event marked failed with bounded error, then operator retry
	// re-queues and delivers after the channel recovers.
	fail.Store(true)
	ev2, _, err := pg.FireAlertEvent(ctx, rule.ID, "delivery:test:2", map[string]any{"reason": "rollback two"}, now, "operator")
	if err != nil {
		t.Fatal(err)
	}
	s.runRSIAlertDeliveryTick(ctx)
	got2, err := pg.GetAlertEvent(ctx, ev2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got2.NotificationStatus != "failed" || got2.DeliveryAttempts != 1 || got2.NotificationError == "" {
		t.Fatalf("failed delivery event = %+v", got2)
	}
	fail.Store(false)
	before := hits.Load()
	if _, err := pg.RetryAlertEvent(ctx, ev2.ID, "operator"); err != nil {
		t.Fatalf("retry alert: %v", err)
	}
	processed = s.runRSIAlertDeliveryTick(ctx)
	if len(processed) != 1 || processed[0].ID != ev2.ID || processed[0].NotificationStatus != "sent" {
		t.Fatalf("retry delivery processed = %+v", processed)
	}
	if hits.Load() <= before {
		t.Fatalf("retry did not hit fake channel (hits=%d before=%d)", hits.Load(), before)
	}
	// Rule without channels is marked skipped rather than leaving pending forever.
	noChanRule, err := pg.CreateRSIAlertRule(ctx, db.RSIAlertRuleInput{Name: "no channels rule", Kind: "rollback", Severity: "warning", Enabled: true}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteRSIAlertRule(ctx, noChanRule.ID, "operator") })
	ev3, _, err := pg.FireAlertEvent(ctx, noChanRule.ID, "delivery:test:3", map[string]any{"reason": "no channels"}, now, "operator")
	if err != nil {
		t.Fatal(err)
	}
	s.runRSIAlertDeliveryTick(ctx)
	got3, _ := pg.GetAlertEvent(ctx, ev3.ID)
	if got3.NotificationStatus != "skipped" || got3.NotificationError == "" {
		t.Fatalf("no-channel event = %+v", got3)
	}
}
