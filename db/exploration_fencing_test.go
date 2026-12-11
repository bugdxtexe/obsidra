package db

import (
	"context"
	"testing"
	"time"
)

// TestOwnedIntentTransitionRequiresOwnerAndState: a stale worker that lost
// its lease (intent reclaimed and re-claimed by someone else) must not be
// able to complete the intent under the new owner. The owned CAS requires
// BOTH the expected state and the claiming owner to still match (DB-3).
func TestOwnedIntentTransitionRequiresOwnerAndState(t *testing.T) {
	d := costDB(t)
	st, id := leaseStore(t, d)
	if ok, err := st.ClaimIntent(id, "worker-1"); err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	// Wrong owner: a fenced-out stale worker.
	if changed, err := st.CompareAndSetIntentStateOwned(id, "someone-else", "running", "done"); err != nil || changed {
		t.Fatalf("wrong-owner transition = (%v, %v), want (false, nil)", changed, err)
	}
	// Right owner, wrong expected state.
	if changed, err := st.CompareAndSetIntentStateOwned(id, "worker-1", "open", "done"); err != nil || changed {
		t.Fatalf("wrong-state transition = (%v, %v), want (false, nil)", changed, err)
	}
	// Empty owner is refused, never treated as "match any owner".
	if _, err := st.CompareAndSetIntentStateOwned(id, "", "running", "done"); err == nil {
		t.Fatal("empty-owner transition succeeded, want an error")
	}
	node, err := st.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	if node.State != "running" || node.Owner != "worker-1" {
		t.Fatalf("node after refused transitions = (%q, owner %q), want running/worker-1", node.State, node.Owner)
	}
	// The owning worker in the expected state completes it.
	if changed, err := st.CompareAndSetIntentStateOwned(id, "worker-1", "running", "done"); err != nil || !changed {
		t.Fatalf("owner transition = (%v, %v), want (true, nil)", changed, err)
	}
	if node, err = st.GetNode(id); err != nil || node.State != "done" {
		t.Fatalf("node after owner transition = (%+v, %v), want done", node, err)
	}
	// The generic node variant fences intents the same way.
	st2, id2 := leaseStore(t, d)
	if ok, err := st2.ClaimIntent(id2, "worker-2"); err != nil || !ok {
		t.Fatalf("claim2 = %v, %v", ok, err)
	}
	if changed, err := st2.CompareAndSetNodeStateOwned(id2, "worker-1", "running", "blocked"); err != nil || changed {
		t.Fatalf("node wrong-owner transition = (%v, %v), want (false, nil)", changed, err)
	}
	if changed, err := st2.CompareAndSetNodeStateOwned(id2, "worker-2", "running", "blocked"); err != nil || !changed {
		t.Fatalf("node owner transition = (%v, %v), want (true, nil)", changed, err)
	}
}

// TestResetRunningIntentsOnlyResetsHeartbeatExpired: startup reset must not
// steal intents a live worker in another process is heartbeating. Only
// heartbeat-expired running intents return to open, with the lease fields
// cleared so the next claim starts clean (DB-3).
func TestResetRunningIntentsOnlyResetsHeartbeatExpired(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	st, freshID := leaseStore(t, d)
	staleID, err := st.AddIntent(map[string]any{"summary": "stale intent"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := st.ClaimIntent(freshID, "live-worker"); err != nil || !ok {
		t.Fatalf("claim fresh = %v, %v", ok, err)
	}
	if ok, err := st.ClaimIntent(staleID, "dead-worker"); err != nil || !ok {
		t.Fatalf("claim stale = %v, %v", ok, err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE exploration_nodes SET heartbeat_at = now() - interval '5 minutes' WHERE id = $1`, staleID); err != nil {
		t.Fatal(err)
	}

	n, err := st.ResetRunningIntents()
	if err != nil {
		t.Fatalf("ResetRunningIntents: %v", err)
	}
	if n != 1 {
		t.Fatalf("ResetRunningIntents reset %d intents, want only the heartbeat-expired one", n)
	}
	fresh, err := st.GetNode(freshID)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.State != "running" || fresh.Owner != "live-worker" {
		t.Fatalf("live intent after reset = (%q, owner %q), want running/live-worker untouched", fresh.State, fresh.Owner)
	}
	stale, err := st.GetNode(staleID)
	if err != nil {
		t.Fatal(err)
	}
	if stale.State != "open" || stale.Owner != "" {
		t.Fatalf("stale intent after reset = (%q, owner %q), want open with no owner", stale.State, stale.Owner)
	}
	var claimed, beat *time.Time
	if err := d.QueryRow(`SELECT claimed_at, heartbeat_at FROM exploration_nodes WHERE id = $1`, staleID).Scan(&claimed, &beat); err != nil {
		t.Fatal(err)
	}
	if claimed != nil || beat != nil {
		t.Fatalf("stale intent lease fields = (claimed %v, heartbeat %v), want both cleared", claimed, beat)
	}

	// A zero lease is refused rather than treated as "reset everything".
	if _, err := st.ResetExpiredRunningIntents(0); err == nil {
		t.Fatal("ResetExpiredRunningIntents(0) succeeded, want an error")
	}
}
