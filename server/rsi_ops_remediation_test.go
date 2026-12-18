package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"obsidra/db"
)

// OPS-12: a to-only dashboard window must derive from=to-24h (not
// from=wall-clock-now-24h), so historical and future `to` values work.
func TestOPS12DashboardToOnlyWindow(t *testing.T) {
	cases := []struct {
		name string
		to   string
	}{
		{"old to", "2020-01-01T00:00:00Z"},
		{"future to", "2099-06-15T12:00:00Z"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/rsi/dashboard?to="+tc.to, nil)
			from, to, err := parseRSIWindow(req)
			if err != nil {
				t.Fatalf("to-only window %s rejected: %v", tc.to, err)
			}
			wantTo, perr := time.Parse(time.RFC3339, tc.to)
			if perr != nil {
				t.Fatal(perr)
			}
			if !to.Equal(wantTo) {
				t.Fatalf("to=%v, want %v", to, wantTo)
			}
			if !from.Equal(wantTo.Add(-24 * time.Hour)) {
				t.Fatalf("to-only from=%v, want to-24h=%v", from, wantTo.Add(-24*time.Hour))
			}
		})
	}
	// Explicit from/to remain authoritative and inversion is still refused.
	req := httptest.NewRequest(http.MethodGet, "/api/rsi/dashboard?from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z", nil)
	from, to, err := parseRSIWindow(req)
	if err != nil || from.Format(time.RFC3339) != "2026-01-01T00:00:00Z" || to.Format(time.RFC3339) != "2026-01-02T00:00:00Z" {
		t.Fatalf("explicit window from=%v to=%v err=%v", from, to, err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/rsi/dashboard?from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z", nil)
	if _, _, err := parseRSIWindow(req); err == nil || !strings.Contains(err.Error(), "to must be after from") {
		t.Fatalf("inverted window err=%v, want to must be after from", err)
	}
}

// OPS-13: memory health must fail closed when the pause switch cannot be read
// instead of reporting automation_paused=false.
func TestOPS13MemoryHealthReportsPauseReadFailure(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database configured: %v", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	// Closing the handle before the request makes the settings read fail while
	// leaving s.rsiDB() non-nil so the health handler runs its reporting path.
	if err := pg.Close(); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}}
	rec := rsiMemoryCall(s.rsiMemoryHealth, http.MethodGet, "/api/rsi/memory/health", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("memory health status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Health map[string]any `json:"health"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode memory health: %v body=%s", err, rec.Body.String())
	}
	paused, ok := body.Health["automation_paused"].(bool)
	if !ok || !paused {
		t.Fatalf("automation_paused=%v (present=%v), want fail-closed true when pause read fails: %s", body.Health["automation_paused"], ok, rec.Body.String())
	}
	msg, ok := body.Health["pause_read_error"].(string)
	if !ok || strings.TrimSpace(msg) == "" {
		t.Fatalf("pause_read_error=%v, want non-empty reason: %s", body.Health["pause_read_error"], rec.Body.String())
	}
}

// OPS-16: two overlapping alert-delivery ticks must not both deliver the same
// pending event; a DB claim/lease must serialize them while preserving retry
// and per-channel skip-sent semantics.
func TestOPS16ConcurrentAlertDeliveryClaimsEachEventOnce(t *testing.T) {
	t.Setenv("OBSIDRA_NOTIFY_ALLOW_LOCAL", "1")
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	var hits atomic.Int32
	secondArrived := make(chan struct{}, 1)
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			// Keep the first delivery in flight long enough for a second
			// overlapping tick to observe the same pending row.
			select {
			case <-secondArrived:
			case <-time.After(400 * time.Millisecond):
			}
		} else {
			select {
			case secondArrived <- struct{}{}:
			default:
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer fake.Close()
	enabled := true
	channelID, err := pg.SaveNotificationChannel(ctx, &db.NotificationChannel{
		Name:    fmt.Sprintf("ops concurrent alert webhook %d", time.Now().UnixNano()),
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
		Name: fmt.Sprintf("ops concurrent delivery rule %d", time.Now().UnixNano()),
		Kind: "rollback", Severity: "warning", CooldownSeconds: 60, ChannelIDs: []int64{channelID}, Enabled: true,
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteRSIAlertRule(context.Background(), rule.ID, "operator") })
	ev, _, err := pg.FireAlertEvent(ctx, rule.ID, "delivery:ops:concurrent", map[string]any{"reason": "overlap test"}, time.Now().UTC(), "operator")
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			s.runRSIAlertDeliveryTick(ctx)
		}()
	}
	close(start)
	wg.Wait()
	if got := hits.Load(); got != 1 {
		t.Fatalf("concurrent delivery ticks hit webhook %d times, want exactly 1", got)
	}
	got, err := pg.GetAlertEvent(ctx, ev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.NotificationStatus != "sent" || got.DeliveryAttempts != 1 {
		t.Fatalf("event after concurrent ticks = %+v, want sent with 1 attempt", got)
	}
}
