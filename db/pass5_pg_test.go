package db

// PG-GATED tests for the Pass-5 DB fixes (SV-4 scheduler_events claim
// leases). They skip cleanly while PostgreSQL is unavailable
// (openPass2DB Skipf) and must be run for real where PG exists. Each test
// name carries Pass5 so `go test ./db/ -run Pass5` selects them.

import (
	"testing"
	"time"
)

// SV-4 claim leases: enqueue → first claim wins, second claim within the
// lease loses, a fresh-claimed row leaves PendingSchedulerEvents, after
// backdating claimed_at past the lease the row is claimable again (and
// reappears in pending), marking fired removes it from pending and from
// claiming, and the fired-row GC still sweeps it once aged out.
func TestPass5ClaimSchedulerEventsPG(t *testing.T) {
	d := openPass2DB(t)
	prefix := "pass5_claim_"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scheduler_events WHERE key LIKE $1`, prefix+"%") })

	for _, k := range []string{"a", "b"} {
		if _, err := d.EnqueueSchedulerEvent(prefix+k, "x", "y"); err != nil {
			t.Fatal(err)
		}
	}
	pendingHas := func(key string) bool {
		pending, err := d.PendingSchedulerEvents(100)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range pending {
			if e.Key == key {
				return true
			}
		}
		return false
	}

	// First claim wins; a second claim inside the lease loses.
	claimed, err := d.ClaimSchedulerEvent(prefix+"a", time.Minute)
	if err != nil || !claimed {
		t.Fatalf("first ClaimSchedulerEvent = %v, %v, want true, nil", claimed, err)
	}
	claimed, err = d.ClaimSchedulerEvent(prefix+"a", time.Minute)
	if err != nil || claimed {
		t.Fatalf("second ClaimSchedulerEvent within lease = %v, %v, want false, nil", claimed, err)
	}
	// Fresh-claimed row is hidden from pending; the unclaimed row is not.
	if pendingHas(prefix + "a") {
		t.Fatal("freshly claimed event still in PendingSchedulerEvents")
	}
	if !pendingHas(prefix + "b") {
		t.Fatal("unclaimed event missing from PendingSchedulerEvents")
	}
	// Claiming a missing key is a lost claim, not an error.
	claimed, err = d.ClaimSchedulerEvent(prefix+"missing", time.Minute)
	if err != nil || claimed {
		t.Fatalf("ClaimSchedulerEvent(missing) = %v, %v, want false, nil", claimed, err)
	}

	// Backdate the claim beyond the lease: reclaim succeeds and the row
	// reappears in pending (stale-claimed, 60s pending window also passed).
	if _, err := d.Exec(`UPDATE scheduler_events SET claimed_at = now() - interval '2 minutes' WHERE key=$1`, prefix+"a"); err != nil {
		t.Fatal(err)
	}
	if !pendingHas(prefix + "a") {
		t.Fatal("stale-claimed event missing from PendingSchedulerEvents")
	}
	claimed, err = d.ClaimSchedulerEvent(prefix+"a", time.Minute)
	if err != nil || !claimed {
		t.Fatalf("reclaim after lease expiry = %v, %v, want true, nil", claimed, err)
	}
	// lease<=0 defaults to 60s: backdate 2m again and reclaim with 0.
	if _, err := d.Exec(`UPDATE scheduler_events SET claimed_at = now() - interval '2 minutes' WHERE key=$1`, prefix+"a"); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimSchedulerEvent(prefix+"a", 0)
	if err != nil || !claimed {
		t.Fatalf("reclaim with default lease = %v, %v, want true, nil", claimed, err)
	}

	// Mark fired: leaves pending, cannot be claimed, carries both stamps.
	if err := d.MarkSchedulerEventFired(prefix + "a"); err != nil {
		t.Fatal(err)
	}
	if pendingHas(prefix + "a") {
		t.Fatal("fired event still in PendingSchedulerEvents")
	}
	claimed, err = d.ClaimSchedulerEvent(prefix+"a", time.Minute)
	if err != nil || claimed {
		t.Fatalf("ClaimSchedulerEvent(fired) = %v, %v, want false, nil", claimed, err)
	}
	var firedSet, claimedSet bool
	if err := d.QueryRow(`SELECT fired_at IS NOT NULL, claimed_at IS NOT NULL FROM scheduler_events WHERE key=$1`, prefix+"a").Scan(&firedSet, &claimedSet); err != nil {
		t.Fatal(err)
	}
	if !firedSet || !claimedSet {
		t.Fatalf("after MarkSchedulerEventFired fired_at set=%v claimed_at set=%v, want true/true", firedSet, claimedSet)
	}

	// GC still works on the fired, aged-out row.
	if _, err := d.Exec(`UPDATE scheduler_events SET fired_at = now() - interval '48 hours' WHERE key=$1`, prefix+"a"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteFiredSchedulerEvents(time.Now().Add(-24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	var c int
	if err := d.QueryRow(`SELECT count(*) FROM scheduler_events WHERE key=$1`, prefix+"a").Scan(&c); err != nil {
		t.Fatal(err)
	}
	if c != 0 {
		t.Fatal("fired aged-out row survived GC")
	}
	// The never-fired sibling survives GC untouched.
	if err := d.QueryRow(`SELECT count(*) FROM scheduler_events WHERE key=$1`, prefix+"b").Scan(&c); err != nil {
		t.Fatal(err)
	}
	if c != 1 || !pendingHas(prefix+"b") {
		t.Fatalf("pending sibling after GC: count=%d, want 1 and pending; keys prefix=%s", c, prefix)
	}
}
