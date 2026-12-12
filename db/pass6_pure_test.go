package db

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

// SV-4 (Pass-6): GetSchedulerEvent's by-key lookup must select fired_at
// alongside the pending-row columns, and PendingSchedulerEvents must
// select it too (its scan populates SchedulerEvent.FiredAt, always nil
// there because the query excludes fired rows).
func TestPass6GetSchedulerEventQueryShape(t *testing.T) {
	for _, s := range []string{
		"SELECT key, kind, payload, created_at, fired_at FROM scheduler_events",
		"WHERE key=$1",
	} {
		if !strings.Contains(getSchedulerEventQuery, s) {
			t.Errorf("getSchedulerEventQuery missing %q:\n%s", s, getSchedulerEventQuery)
		}
	}
	if !strings.HasPrefix(pendingSchedulerEventsQuery, "SELECT key, kind, payload, created_at, fired_at FROM scheduler_events") {
		t.Errorf("pendingSchedulerEventsQuery must select fired_at for the FiredAt scan:\n%s", pendingSchedulerEventsQuery)
	}
	// Pending still excludes fired rows (the dedup-retention contract
	// relies on Get, not Pending, to observe a fired-retained row).
	if !strings.Contains(pendingSchedulerEventsQuery, "fired_at IS NULL") {
		t.Errorf("pendingSchedulerEventsQuery must keep fired_at IS NULL:\n%s", pendingSchedulerEventsQuery)
	}
}

// SV-4 (Pass-6): SchedulerEvent carries FiredAt as *time.Time — nil while
// pending, stamped once fired. This is the consumer-side signal that
// distinguishes a fired-retained row from an absent one.
func TestPass6SchedulerEventFiredAtField(t *testing.T) {
	e := SchedulerEvent{Key: "k", Kind: "kind", Payload: "p"}
	if e.FiredAt != nil {
		t.Fatalf("fresh SchedulerEvent.FiredAt = %v, want nil", e.FiredAt)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	e.FiredAt = &at
	if e.FiredAt == nil || !e.FiredAt.Equal(at) {
		t.Fatalf("SchedulerEvent.FiredAt = %v, want %v", e.FiredAt, at)
	}
}

// fakeSchedulerEventRow is a one-row Scan source for scanSchedulerEvent.
type fakeSchedulerEventRow struct {
	created time.Time
	fired   sql.NullTime
}

func (r *fakeSchedulerEventRow) Scan(dest ...any) error {
	for j, d := range dest {
		switch p := d.(type) {
		case *string:
			*p = []string{"k", "kind", "payload"}[j]
		case *time.Time:
			*p = r.created
		case *sql.NullTime:
			*p = r.fired
		default:
			return errFakeScanDest
		}
	}
	return nil
}

// SV-4 (Pass-6): scanSchedulerEvent maps a NULL fired_at to a nil
// *time.Time and a stamped fired_at to a non-nil one, so Get (fired-
// retained rows included) and Pending (never fired) share one scan.
func TestPass6ScanSchedulerEventFiredAt(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	pending, err := scanSchedulerEvent(&fakeSchedulerEventRow{created: at})
	if err != nil {
		t.Fatal(err)
	}
	if pending.Key != "k" || pending.Kind != "kind" || pending.Payload != "payload" {
		t.Fatalf("pending scan = %+v, want k/kind/payload", pending)
	}
	if !pending.CreatedAt.Equal(at) {
		t.Fatalf("pending CreatedAt = %v, want %v", pending.CreatedAt, at)
	}
	if pending.FiredAt != nil {
		t.Fatalf("pending FiredAt = %v, want nil for NULL fired_at", pending.FiredAt)
	}

	firedAt := at.Add(time.Hour)
	fired, err := scanSchedulerEvent(&fakeSchedulerEventRow{created: at, fired: sql.NullTime{Time: firedAt, Valid: true}})
	if err != nil {
		t.Fatal(err)
	}
	if fired.FiredAt == nil || !fired.FiredAt.Equal(firedAt) {
		t.Fatalf("fired FiredAt = %v, want %v", fired.FiredAt, firedAt)
	}
}
