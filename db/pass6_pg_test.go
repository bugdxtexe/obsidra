package db

// PG-GATED tests for the Pass-6 DB fix (SV-4 consumer-side dedup support:
// GetSchedulerEvent + SchedulerEvent.FiredAt). They skip cleanly while
// PostgreSQL is unavailable (openPass2DB Skipf) and must be run for real
// where PG exists. Each test name carries Pass6 so
// `go test ./db/ -run Pass6` selects them.

import (
	"testing"
	"time"
)

// SV-4 (Pass-6): with the retire path switched from Delete-on-fire to
// Mark-on-fire, a fired row is retained until GC, so Enqueue's
// ON CONFLICT DO NOTHING becomes a cross-restart dedup signal within
// the retention window — and GetSchedulerEvent is how a consumer tells
// "already fired, retained" apart from "absent".
//
// Lifecycle: absent Get (nil,nil) → enqueue → Get pending (FiredAt nil)
// → claim → mark fired → re-enqueue same key inserts=false → Get shows
// non-nil FiredAt (and Pending excludes it) → backdate fired_at past
// the GC cutoff → GC removes it → Get (nil,nil) again → re-enqueue
// inserts=true with a fresh, unfired row.
func TestPass6GetSchedulerEventPG(t *testing.T) {
	d := openPass2DB(t)
	prefix := "pass6_sv4_"
	key := prefix + "a"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scheduler_events WHERE key LIKE $1`, prefix+"%") })

	// Absent key: (nil, nil), not an error.
	got, err := d.GetSchedulerEvent(key)
	if err != nil || got != nil {
		t.Fatalf("GetSchedulerEvent(absent) = %+v, %v, want nil, nil", got, err)
	}

	// Enqueue, then Get returns the pending row with FiredAt nil.
	inserted, err := d.EnqueueSchedulerEvent(key, "finding", `{"id":1}`)
	if err != nil || !inserted {
		t.Fatalf("enqueue = %v, %v, want true, nil", inserted, err)
	}
	got, err = d.GetSchedulerEvent(key)
	if err != nil || got == nil {
		t.Fatalf("GetSchedulerEvent(pending) = %+v, %v, want row, nil", got, err)
	}
	if got.Key != key || got.Kind != "finding" || got.Payload != `{"id":1}` {
		t.Fatalf("pending row = %+v, want key/kind/payload round-trip", got)
	}
	if got.CreatedAt.IsZero() {
		t.Fatalf("pending row CreatedAt is zero: %+v", got)
	}
	if got.FiredAt != nil {
		t.Fatalf("pending row FiredAt = %v, want nil", got.FiredAt)
	}

	// Claim, then mark fired (Mark-on-fire retire path).
	claimed, err := d.ClaimSchedulerEvent(key, time.Minute)
	if err != nil || !claimed {
		t.Fatalf("ClaimSchedulerEvent = %v, %v, want true, nil", claimed, err)
	}
	if err := d.MarkSchedulerEventFired(key); err != nil {
		t.Fatal(err)
	}

	// The fired-retained row still dedups: re-enqueue inserts nothing.
	inserted, err = d.EnqueueSchedulerEvent(key, "finding", `{"id":1}`)
	if err != nil || inserted {
		t.Fatalf("re-enqueue after fired (retained) = %v, %v, want false, nil", inserted, err)
	}

	// Get now shows the fired row: FiredAt stamped, ...
	got, err = d.GetSchedulerEvent(key)
	if err != nil || got == nil {
		t.Fatalf("GetSchedulerEvent(fired-retained) = %+v, %v, want row, nil", got, err)
	}
	if got.FiredAt == nil || got.FiredAt.IsZero() {
		t.Fatalf("fired-retained row FiredAt = %v, want stamped", got.FiredAt)
	}
	// ... while PendingSchedulerEvents excludes it.
	pending, err := d.PendingSchedulerEvents(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range pending {
		if e.Key == key {
			t.Fatalf("fired-retained event still in PendingSchedulerEvents: %+v", e)
		}
		if e.FiredAt != nil {
			t.Fatalf("pending event %s carries FiredAt %v, want nil", e.Key, e.FiredAt)
		}
	}

	// GC: backdate fired_at past the 24h retention cutoff and sweep.
	if _, err := d.Exec(`UPDATE scheduler_events SET fired_at = now() - interval '48 hours' WHERE key=$1`, key); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteFiredSchedulerEvents(time.Now().Add(-24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetSchedulerEvent(key)
	if err != nil || got != nil {
		t.Fatalf("GetSchedulerEvent(after GC) = %+v, %v, want nil, nil", got, err)
	}

	// After GC the key is free again: enqueue inserts a fresh row.
	inserted, err = d.EnqueueSchedulerEvent(key, "finding", `{"id":2}`)
	if err != nil || !inserted {
		t.Fatalf("re-enqueue after GC = %v, %v, want true, nil", inserted, err)
	}
	got, err = d.GetSchedulerEvent(key)
	if err != nil || got == nil {
		t.Fatalf("GetSchedulerEvent(re-enqueued) = %+v, %v, want row, nil", got, err)
	}
	if got.Payload != `{"id":2}` || got.FiredAt != nil {
		t.Fatalf("re-enqueued row = %+v FiredAt=%v, want payload {\"id\":2} and FiredAt nil", got, got.FiredAt)
	}
}
