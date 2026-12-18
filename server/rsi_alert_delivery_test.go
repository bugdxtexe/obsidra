package server

import (
	"context"
	"encoding/json"
	"errors"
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

// H5 regression: retrying from 9 attempts moves the event to the 10-attempt cap
// with notification_status pending. The delivery worker must still finalize
// that event exactly once (clamped at 10 attempts), and a later tick must not
// list or re-deliver it.
func TestAlertEventDeliveryFinalizesAtAttemptCap(t *testing.T) {
	t.Setenv("OBSIDRA_NOTIFY_ALLOW_LOCAL", "1")
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	var hits atomic.Int32
	var fail atomic.Bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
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
		Name:    "fake alert cap webhook",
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
		Name: "delivery cap rule", Kind: "rollback", Severity: "warning", CooldownSeconds: 60, ChannelIDs: []int64{channelID}, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteRSIAlertRule(context.Background(), rule.ID, "operator") })
	now := time.Now().UTC()
	ev, _, err := pg.FireAlertEvent(ctx, rule.ID, "delivery:cap:1", map[string]any{"reason": "retry at the attempt cap"}, now, "operator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ExecContext(ctx, `UPDATE rsi_alert_events SET delivery_attempts=9 WHERE id=$1`, ev.ID); err != nil {
		t.Fatal(err)
	}
	retried, err := pg.RetryAlertEvent(ctx, ev.ID, "operator")
	if err != nil || retried.NotificationStatus != "pending" || retried.DeliveryAttempts != 10 {
		t.Fatalf("retry at attempts=9 = %+v err=%v", retried, err)
	}
	processed := s.runRSIAlertDeliveryTick(ctx)
	if len(processed) != 1 || processed[0].ID != ev.ID || processed[0].NotificationStatus != "sent" || processed[0].DeliveryAttempts != 10 {
		t.Fatalf("at-cap delivery processed = %+v", processed)
	}
	if hits.Load() != 1 {
		t.Fatalf("fake channel hits after at-cap delivery = %d, want 1", hits.Load())
	}
	got, err := pg.GetAlertEvent(ctx, ev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.NotificationStatus != "sent" || got.DeliveryAttempts != 10 || got.NotificationError != "" {
		t.Fatalf("finalized at-cap event = %+v", got)
	}
	// The finalized event is no longer pending: the next tick must not list or
	// re-deliver it.
	processed = s.runRSIAlertDeliveryTick(ctx)
	if len(processed) != 0 {
		t.Fatalf("tick after at-cap finalization processed = %+v", processed)
	}
	if hits.Load() != 1 {
		t.Fatalf("re-delivered at-cap event: hits = %d, want 1", hits.Load())
	}
	// A delivery that fails at the cap must also finalize once (status failed,
	// attempts clamped at 10) instead of staying pending and being re-delivered
	// on every tick; no further operator retry is possible at the cap.
	fail.Store(true)
	ev2, _, err := pg.FireAlertEvent(ctx, rule.ID, "delivery:cap:2", map[string]any{"reason": "failure at the attempt cap"}, now, "operator")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ExecContext(ctx, `UPDATE rsi_alert_events SET delivery_attempts=9 WHERE id=$1`, ev2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.RetryAlertEvent(ctx, ev2.ID, "operator"); err != nil {
		t.Fatalf("retry second event at attempts=9: %v", err)
	}
	processed = s.runRSIAlertDeliveryTick(ctx)
	if len(processed) != 1 || processed[0].ID != ev2.ID || processed[0].NotificationStatus != "failed" || processed[0].DeliveryAttempts != 10 || processed[0].NotificationError == "" {
		t.Fatalf("at-cap failed delivery processed = %+v", processed)
	}
	before := hits.Load()
	processed = s.runRSIAlertDeliveryTick(ctx)
	if len(processed) != 0 {
		t.Fatalf("tick after at-cap failure processed = %+v", processed)
	}
	if hits.Load() != before {
		t.Fatalf("re-delivered failed at-cap event: hits %d -> %d", before, hits.Load())
	}
	if _, err := pg.RetryAlertEvent(ctx, ev2.ID, "operator"); !errors.Is(err, db.ErrAlertInvalid) {
		t.Fatalf("retry at cap after failure err = %v, want ErrAlertInvalid", err)
	}
}

// M13: a multi-channel alert event records per-channel outcomes. A channel that
// already accepted the event is never sent it again on retry; only the
// still-failed channel is retried, and a refire starts a fresh cycle for all
// configured channels.
func TestAlertEventMultiChannelRetrySkipsDeliveredChannels(t *testing.T) {
	t.Setenv("OBSIDRA_NOTIFY_ALLOW_LOCAL", "1")
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	var hitsA, hitsB atomic.Int32
	var failB atomic.Bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			hitsA.Add(1)
		case "/b":
			hitsB.Add(1)
			if failB.Load() {
				http.Error(w, "fake channel B failure", http.StatusInternalServerError)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer fake.Close()
	enabled := true
	chA, err := pg.SaveNotificationChannel(ctx, &db.NotificationChannel{
		Name:    "partial alert webhook A",
		Kind:    "webhook",
		Config:  json.RawMessage(fmt.Sprintf(`{"url":%q,"method":"POST"}`, fake.URL+"/a")),
		Enabled: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM notification_channels WHERE id=$1`, chA)
	})
	chB, err := pg.SaveNotificationChannel(ctx, &db.NotificationChannel{
		Name:    "partial alert webhook B",
		Kind:    "webhook",
		Config:  json.RawMessage(fmt.Sprintf(`{"url":%q,"method":"POST"}`, fake.URL+"/b")),
		Enabled: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM notification_channels WHERE id=$1`, chB)
	})
	rule, err := pg.CreateRSIAlertRule(ctx, db.RSIAlertRuleInput{
		Name: "partial fanout rule", Kind: "rollback", Severity: "warning", CooldownSeconds: 60,
		ChannelIDs: []int64{chA, chB}, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteRSIAlertRule(context.Background(), rule.ID, "operator") })
	now := time.Now().UTC()
	ev, _, err := pg.FireAlertEvent(ctx, rule.ID, "delivery:partial:1", map[string]any{"reason": "partial fanout"}, now, "operator")
	if err != nil {
		t.Fatal(err)
	}
	// First tick: A succeeds, B fails. Both are contacted once.
	failB.Store(true)
	processed := s.runRSIAlertDeliveryTick(ctx)
	if len(processed) != 1 || processed[0].ID != ev.ID {
		t.Fatalf("partial delivery tick processed = %+v", processed)
	}
	got, err := pg.GetAlertEvent(ctx, ev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.NotificationStatus != "failed" || got.DeliveryAttempts != 1 || got.NotificationError == "" {
		t.Fatalf("partial delivery event = %+v", got)
	}
	if hitsA.Load() != 1 || hitsB.Load() != 1 {
		t.Fatalf("partial delivery hits A=%d B=%d, want 1/1", hitsA.Load(), hitsB.Load())
	}
	if !strings.Contains(got.NotificationError, fmt.Sprintf("channel %d", chB)) || strings.Contains(got.NotificationError, fmt.Sprintf("channel %d", chA)) {
		t.Fatalf("partial delivery error should name only failed channel B: %q", got.NotificationError)
	}
	deliveries, err := pg.ListAlertEventDeliveries(ctx, ev.ID)
	if err != nil || len(deliveries) != 2 {
		t.Fatalf("partial delivery states = %+v err=%v", deliveries, err)
	}
	byChannel := map[int64]db.RSIAlertEventDelivery{}
	for _, d := range deliveries {
		byChannel[d.ChannelID] = d
	}
	if a := byChannel[chA]; a.Status != "sent" || a.Attempts != 1 || a.LastError != "" {
		t.Fatalf("channel A state = %+v, want sent attempts=1", a)
	}
	if b := byChannel[chB]; b.Status != "failed" || b.Attempts != 1 || b.LastError == "" {
		t.Fatalf("channel B state = %+v, want failed attempts=1 with error", b)
	}

	// Retry: only B is re-sent; A's hit count must remain 1.
	if _, err := pg.RetryAlertEvent(ctx, ev.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	failB.Store(false)
	processed = s.runRSIAlertDeliveryTick(ctx)
	// RetryAlertEvent already advanced the event from 1 to 2 attempts, then the
	// successful delivery mark advances it once more to 3.
	if len(processed) != 1 || processed[0].ID != ev.ID || processed[0].NotificationStatus != "sent" || processed[0].DeliveryAttempts != 3 || processed[0].NotificationError != "" {
		t.Fatalf("retry delivery processed = %+v", processed)
	}
	if hitsA.Load() != 1 || hitsB.Load() != 2 {
		t.Fatalf("retry hits A=%d B=%d, want 1/2 (A must not be re-sent)", hitsA.Load(), hitsB.Load())
	}
	deliveries, err = pg.ListAlertEventDeliveries(ctx, ev.ID)
	if err != nil || len(deliveries) != 2 {
		t.Fatalf("delivery states after retry = %+v err=%v", deliveries, err)
	}
	byChannel = map[int64]db.RSIAlertEventDelivery{}
	for _, d := range deliveries {
		byChannel[d.ChannelID] = d
	}
	if a := byChannel[chA]; a.Status != "sent" || a.Attempts != 1 || a.LastError != "" {
		t.Fatalf("channel A state after retry = %+v, want unchanged sent attempts=1", a)
	}
	if b := byChannel[chB]; b.Status != "sent" || b.Attempts != 2 || b.LastError != "" {
		t.Fatalf("channel B state after retry = %+v, want sent attempts=2 with no error", b)
	}
	// Sent event is not pending: no further sends.
	processed = s.runRSIAlertDeliveryTick(ctx)
	if len(processed) != 0 {
		t.Fatalf("tick after successful retry processed = %+v", processed)
	}
	if hitsA.Load() != 1 || hitsB.Load() != 2 {
		t.Fatalf("hits after sent event changed: A=%d B=%d", hitsA.Load(), hitsB.Load())
	}

	// Refiring after the cooldown resets the per-channel state and sends to both
	// channels again (a fresh notification cycle).
	refired, suppressed, err := pg.FireAlertEvent(ctx, rule.ID, "delivery:partial:1", map[string]any{"reason": "partial fanout refire"}, now.Add(2*time.Minute), "operator")
	if err != nil || suppressed || refired.ID != ev.ID || refired.NotificationStatus != "pending" || refired.DeliveryAttempts != 0 {
		t.Fatalf("partial fanout refire = %+v suppressed=%v err=%v", refired, suppressed, err)
	}
	if rows, _ := pg.ListAlertEventDeliveries(ctx, ev.ID); len(rows) != 0 {
		t.Fatalf("refire did not reset per-channel states: %+v", rows)
	}
	processed = s.runRSIAlertDeliveryTick(ctx)
	if len(processed) != 1 || processed[0].ID != ev.ID || processed[0].NotificationStatus != "sent" || processed[0].DeliveryAttempts != 1 {
		t.Fatalf("refire delivery processed = %+v", processed)
	}
	if hitsA.Load() != 2 || hitsB.Load() != 3 {
		t.Fatalf("refire hits A=%d B=%d, want 2/3", hitsA.Load(), hitsB.Load())
	}
}
