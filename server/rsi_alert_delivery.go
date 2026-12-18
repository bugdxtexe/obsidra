package server

import (
	"context"
	"encoding/json"
	"errors"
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
		// Claim the event with a DB advisory lock before touching any channel.
		// A concurrent process's tick sees the same pending row; its claim
		// attempt returns nil and it skips this event this tick, so overlapping
		// workers cannot both deliver it. The claim is re-checked against the
		// durable pending/attempt state after locking.
		claim, cerr := pg.ClaimPendingAlertEvent(ctx, ev.ID)
		if cerr != nil {
			log.Printf("[rsi] alert %d delivery claim failed: %v", ev.ID, cerr)
			continue
		}
		if claim == nil {
			continue
		}
		refreshed := s.deliverClaimedAlertEvent(ctx, pg, claim)
		out = append(out, refreshed)
	}
	return out
}

// deliverClaimedAlertEvent delivers one claimed event and always releases the
// DB claim, even when delivery fails or the context is cancelled.
func (s *Server) deliverClaimedAlertEvent(ctx context.Context, pg *db.DB, claim *db.AlertDeliveryClaim) (refreshed db.RSIAlertEvent) {
	defer claim.Release(ctx)
	return s.deliverAlertEvent(ctx, pg, claim.Event)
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
	// Multi-channel retries must not re-notify channels that already accepted
	// this event. Load durable per-channel outcomes before sending; if the state
	// is unreadable, fail closed without sending to avoid duplicates.
	deliveries, derr := pg.ListAlertEventDeliveries(ctx, ev.ID)
	if derr != nil {
		log.Printf("[rsi] alert %d load channel delivery state failed: %v", ev.ID, derr)
		return finish("failed", "per-channel delivery state unavailable; refusing to resend")
	}
	states := make(map[int64]db.RSIAlertEventDelivery, len(deliveries))
	for _, d := range deliveries {
		states[d.ChannelID] = d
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
	seenChannels := make(map[int64]bool, len(rule.ChannelIDs))
	for _, cid := range rule.ChannelIDs {
		if seenChannels[cid] {
			continue
		}
		seenChannels[cid] = true
		// A channel that already accepted this event is counted as sent and is
		// never contacted again for the same event.
		if st, ok := states[cid]; ok && st.Status == "sent" {
			sent++
			continue
		}
		channelErr := ""
		persist := true
		ch, cerr := pg.NotificationChannelByID(ctx, cid)
		switch {
		case errors.Is(cerr, db.ErrNotificationChannelNotFound):
			// The channel row is gone (its delivery state cascaded away), so
			// there is no state row to persist for this failure.
			persist = false
			channelErr = "unavailable"
		case cerr != nil:
			channelErr = fmt.Sprintf("unavailable: %v", cerr)
		case !ch.IsEnabled():
			channelErr = fmt.Sprintf("disabled (%s)", ch.Name)
		default:
			impl, ok := notify.Get(ch.Kind)
			if !ok {
				channelErr = fmt.Sprintf("kind %q not registered", ch.Kind)
			} else {
				cfg := map[string]any{}
				if len(ch.Config) > 0 {
					if uerr := json.Unmarshal(ch.Config, &cfg); uerr != nil {
						channelErr = "config invalid"
					}
				}
				if channelErr == "" {
					sendCtx, cancel := context.WithTimeout(ctx, alertDeliveryTimeout)
					delivered, serr := impl.Send(sendCtx, cfg, msg)
					cancel()
					if serr != nil {
						channelErr = serr.Error()
					} else if delivered <= 0 {
						channelErr = "accepted no items"
					}
				}
			}
		}
		if channelErr == "" {
			if _, rerr := pg.RecordAlertChannelDelivery(ctx, ev.ID, cid, "sent", ""); rerr != nil {
				log.Printf("[rsi] alert %d channel %d record sent failed: %v", ev.ID, cid, rerr)
				failures = append(failures, fmt.Sprintf("channel %d: delivery sent but state not recorded: %v", cid, rerr))
				continue
			}
			states[cid] = db.RSIAlertEventDelivery{EventID: ev.ID, ChannelID: cid, Status: "sent"}
			sent++
			continue
		}
		failures = append(failures, fmt.Sprintf("channel %d: %s", cid, channelErr))
		if persist {
			if _, rerr := pg.RecordAlertChannelDelivery(ctx, ev.ID, cid, "failed", channelErr); rerr != nil {
				log.Printf("[rsi] alert %d channel %d record failed state failed: %v", ev.ID, cid, rerr)
				failures = append(failures, fmt.Sprintf("channel %d delivery state not recorded: %v", cid, rerr))
			}
		}
	}
	if len(failures) > 0 {
		return finish("failed", strings.Join(failures, "; "))
	}
	if sent == 0 {
		return finish("skipped", "no enabled channels delivered")
	}
	return finish("sent", "")
}
