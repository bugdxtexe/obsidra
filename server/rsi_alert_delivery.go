package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/notify"
)

// runRSIAlertDelivery is the T116 alert delivery worker: it drains pending
// rsi_alert_events and sends each through the notification channels listed on
// its rule (channel_ids). It runs in its own goroutine with a bounded tick and
// updates notification_status/error/delivery_attempts via MarkAlertDelivery so
// retries and the 10-attempt cap work through the operator retry endpoint.
func (s *Server) runRSIAlertDelivery(ctx context.Context) {
	if s == nil || ctx == nil {
		return
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.runRSIAlertDeliveryTick(ctx)
		}
	}
}

const alertDeliveryTimeout = 10 * time.Second

// alertEventSummary builds the human-readable message body from the sanitized
// alert context (context is already allowlisted by FireAlertEvent).
func alertEventSummary(ruleName string, ev db.RSIAlertEvent) string {
	var m map[string]any
	_ = json.Unmarshal(ev.Context, &m)
	parts := []string{fmt.Sprintf("Rule: %s", ruleName), fmt.Sprintf("Severity: %s", ev.Severity)}
	if ev.Status != "" {
		parts = append(parts, "Status: "+ev.Status)
	}
	if r, _ := m["reason"].(string); strings.TrimSpace(r) != "" {
		parts = append(parts, "Reason: "+strings.TrimSpace(r))
	}
	if s, _ := m["status"].(string); strings.TrimSpace(s) != "" {
		parts = append(parts, "Condition: "+strings.TrimSpace(s))
	}
	if n, ok := m["count"]; ok {
		parts = append(parts, fmt.Sprintf("Sources coalesced: %v", n))
	}
	return strings.Join(parts, " | ")
}

// runRSIAlertDeliveryTick processes up to 20 pending alert events and returns the
// refreshed events for observation/tests.
func (s *Server) runRSIAlertDeliveryTick(ctx context.Context) []db.RSIAlertEvent {
	if s == nil || s.m == nil || s.m.pg == nil || ctx.Err() != nil {
		return nil
	}
	pg := s.m.pg
	events, err := pg.ListPendingAlertEvents(ctx, 20)
	if err != nil {
		log.Printf("[rsi] alert delivery list failed: %v", err)
		return nil
	}
	out := make([]db.RSIAlertEvent, 0, len(events))
	for _, ev := range events {
		if ctx.Err() != nil {
			break
		}
		refreshed := s.deliverAlertEvent(ctx, pg, ev)
		out = append(out, refreshed)
	}
	return out
}

func (s *Server) deliverAlertEvent(ctx context.Context, pg *db.DB, ev db.RSIAlertEvent) db.RSIAlertEvent {
	finish := func(status, errMsg string) db.RSIAlertEvent {
		updated, err := pg.MarkAlertDelivery(ctx, ev.ID, status, errMsg)
		if err != nil {
			log.Printf("[rsi] alert %d mark delivery %s failed: %v", ev.ID, status, err)
			return ev
		}
		return updated
	}
	rule, err := pg.GetRSIAlertRule(ctx, ev.RuleID)
	if err != nil {
		return finish("skipped", "alert rule no longer exists")
	}
	if len(rule.ChannelIDs) == 0 {
		return finish("skipped", "no notification channels configured on rule")
	}
	summary := alertEventSummary(rule.Name, ev)
	msg := notify.Message{Items: []notify.Item{{
		Name:     rule.Name,
		Severity: ev.Severity,
		Summary:  summary,
		Kind:     notify.EventRSIAlert,
	}}}
	var failures []string
	sent := 0
	for _, cid := range rule.ChannelIDs {
		ch, cerr := pg.NotificationChannelByID(ctx, cid)
		if cerr != nil {
			failures = append(failures, fmt.Sprintf("channel %d unavailable", cid))
			continue
		}
		if !ch.IsEnabled() {
			failures = append(failures, fmt.Sprintf("channel %d (%s) disabled", cid, ch.Name))
			continue
		}
		impl, ok := notify.Get(ch.Kind)
		if !ok {
			failures = append(failures, fmt.Sprintf("channel %d kind %q not registered", cid, ch.Kind))
			continue
		}
		cfg := map[string]any{}
		if len(ch.Config) > 0 {
			if uerr := json.Unmarshal(ch.Config, &cfg); uerr != nil {
				failures = append(failures, fmt.Sprintf("channel %d config invalid", cid))
				continue
			}
		}
		sendCtx, cancel := context.WithTimeout(ctx, alertDeliveryTimeout)
		delivered, serr := impl.Send(sendCtx, cfg, msg)
		cancel()
		if serr != nil {
			failures = append(failures, fmt.Sprintf("channel %d: %v", cid, serr))
			continue
		}
		if delivered <= 0 {
			failures = append(failures, fmt.Sprintf("channel %d accepted no items", cid))
			continue
		}
		sent++
	}
	if len(failures) > 0 {
		return finish("failed", strings.Join(failures, "; "))
	}
	if sent == 0 {
		return finish("skipped", "no enabled channels delivered")
	}
	return finish("sent", "")
}
