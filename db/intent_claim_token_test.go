package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Schema v54 contract (PG-free): exploration_nodes.unclaim_token is present
// in schema.sql (CREATE TABLE + idempotent ALTER for pre-existing tables),
// and schemaVersion was bumped 53 -> 54 (later bumped to 55 by the dreamer port).
func TestSchemaV54UnclaimTokenContract(t *testing.T) {
	if schemaVersion != 69 {
		t.Fatalf("schemaVersion = %d, want 69 (54 unclaim_token + 55 dreamer memory + 56 chat bridges + 57 dreamer enabled-by-default + 58 dreamer lease gates + 59 working_controls + hint TTL + 60 evidence_hint_node_id + task_guard_policy + 61 rsi evolution registry + 62 shared operator audit + 63 benchmark evidence + 64 shadow evaluation/rollback + 65 memory lifecycle + 66 experiments/budgets + 67 lesson/skill feedback + 68 hardening + 69 ops)", schemaVersion)
	}
	for _, s := range []string{
		"unclaim_token  TEXT",
		"ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS unclaim_token TEXT;",
	} {
		if !strings.Contains(schemaSQL, s) {
			t.Errorf("schema.sql missing %q", s)
		}
	}
}

// ageLeaseBacklog ages leaseStore's intent heartbeat past any lease window,
// as a crashed worker process would leave it.
func ageLease(t *testing.T, d *DB, id int64) {
	t.Helper()
	if _, err := d.ExecContext(context.Background(),
		`UPDATE exploration_nodes SET heartbeat_at = now() - interval '5 minutes' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
}

// TestClaimTokenFencesStaleClaimerAfterReclaim is the ARTEX intent_claim_test
// shape ported to Obsidra's claimed_at/heartbeat_at lease columns: after a
// reclaim and re-claim, the previous claimer's heartbeat and settlement
// writes are rejected with ErrIntentClaimLost and write nothing, while the
// fresh claimer's token works — once (the settle releases the token).
func TestClaimTokenFencesStaleClaimerAfterReclaim(t *testing.T) {
	d := costDB(t)
	st, id := leaseStore(t, d)

	stale, err := st.ClaimIntentToken(id, "worker-1")
	if err != nil || stale == "" {
		t.Fatalf("claim token = %q, %v", stale, err)
	}
	if len(stale) != 32 {
		t.Fatalf("token %q: want 32 hex chars (128 bits)", stale)
	}
	// A second claim on a running intent is not claimable.
	if other, err := st.ClaimIntentToken(id, "worker-2"); err != nil || other != "" {
		t.Fatalf("second claim = %q, %v; want (\"\", nil)", other, err)
	}
	if err := st.HeartbeatIntentClaim(id, stale); err != nil {
		t.Fatalf("fresh heartbeat: %v", err)
	}

	// Lease expires, reaper returns the intent, worker-2 re-claims it.
	ageLease(t, d, id)
	if ids, err := st.ReclaimStaleIntents(time.Minute); err != nil || len(ids) != 1 || ids[0] != id {
		t.Fatalf("reclaim = %v, %v; want the stale intent", ids, err)
	}
	current, err := st.ClaimIntentToken(id, "worker-2")
	if err != nil || current == "" || current == stale {
		t.Fatalf("re-claim token = %q, %v; want a fresh token", current, err)
	}

	// The stale claimer is fenced out of every write.
	if err := st.HeartbeatIntentClaim(id, stale); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("stale heartbeat err=%v, want ErrIntentClaimLost", err)
	}
	if err := st.SettleIntentClaim(id, stale, "done"); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("stale settle err=%v, want ErrIntentClaimLost", err)
	}
	if err := st.SettleIntentClaimBlocked(id, stale, IntentBlockedLLMQuota); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("stale blocked settle err=%v, want ErrIntentClaimLost", err)
	}
	node, err := st.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	if node.State != "running" || node.Owner != "worker-2" {
		t.Fatalf("node after stale writes = (%q, owner %q), want running/worker-2 (nothing written)", node.State, node.Owner)
	}

	// The fresh claimer's token works — exactly once.
	if err := st.HeartbeatIntentClaim(id, current); err != nil {
		t.Fatalf("fresh heartbeat after reclaim: %v", err)
	}
	if err := st.SettleIntentClaim(id, current, "done"); err != nil {
		t.Fatalf("fresh settle: %v", err)
	}
	if err := st.SettleIntentClaim(id, current, "blocked"); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("second settle with a released token err=%v, want ErrIntentClaimLost", err)
	}
}

// TestClaimTokenFencesSameNamedWorker is the gap the owner-name CAS cannot
// close (ARTEX P1-13): a re-claim under the SAME worker name still rotates
// the token, so the previous loop's writes stay fenced out.
func TestClaimTokenFencesSameNamedWorker(t *testing.T) {
	d := costDB(t)
	st, id := leaseStore(t, d)

	oldLoop, err := st.ClaimIntentToken(id, "work#1")
	if err != nil || oldLoop == "" {
		t.Fatalf("claim token = %q, %v", oldLoop, err)
	}
	ageLease(t, d, id)
	if _, err := st.ReclaimStaleIntents(time.Minute); err != nil {
		t.Fatal(err)
	}
	newLoop, err := st.ClaimIntentToken(id, "work#1")
	if err != nil || newLoop == "" || newLoop == oldLoop {
		t.Fatalf("same-name re-claim token = %q, %v; want a rotated token", newLoop, err)
	}
	if err := st.SettleIntentClaim(id, oldLoop, "done"); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("same-name stale settle err=%v, want ErrIntentClaimLost", err)
	}
	if err := st.HeartbeatIntentClaim(id, oldLoop); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("same-name stale heartbeat err=%v, want ErrIntentClaimLost", err)
	}
	if err := st.SettleIntentClaim(id, newLoop, "done"); err != nil {
		t.Fatalf("same-name fresh settle: %v", err)
	}
}

// TestSettleIntentClaimBlockedAndStateConflict: the blocked settle persists
// its reason under the token fence, and a settle whose token is still
// current but whose intent left 'running' reports ErrIntentStateConflict
// (not ErrIntentClaimLost) — mirroring ARTEX.
func TestSettleIntentClaimBlockedAndStateConflict(t *testing.T) {
	d := costDB(t)
	st, blockedID := leaseStore(t, d)
	token, err := st.ClaimIntentToken(blockedID, "worker-1")
	if err != nil || token == "" {
		t.Fatalf("claim token = %q, %v", token, err)
	}
	if err := st.SettleIntentClaimBlocked(blockedID, token, IntentBlockedLLMQuota); err != nil {
		t.Fatalf("blocked settle: %v", err)
	}
	node, err := st.GetNode(blockedID)
	if err != nil {
		t.Fatal(err)
	}
	if node.State != "blocked" || node.BlockedReason != IntentBlockedLLMQuota {
		t.Fatalf("node = (%q, reason %q), want blocked/%q", node.State, node.BlockedReason, IntentBlockedLLMQuota)
	}

	st2, movedID := leaseStore(t, d)
	token2, err := st2.ClaimIntentToken(movedID, "worker-1")
	if err != nil || token2 == "" {
		t.Fatalf("claim token = %q, %v", token2, err)
	}
	// An operator path moves the intent out of running but leaves the
	// current token in place: the claim is the caller's, the state moved.
	if err := st2.SetIntentState(movedID, "paused"); err != nil {
		t.Fatal(err)
	}
	err = st2.SettleIntentClaim(movedID, token2, "done")
	if !errors.Is(err, ErrIntentStateConflict) || errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("settle of a non-running intent err=%v, want ErrIntentStateConflict", err)
	}
}

// TestClaimPausedIntentTokenStartsLease: the paused->running claim (human
// message path) gets a fresh token and a lease; the previous run's token
// stays fenced out.
func TestClaimPausedIntentTokenStartsLease(t *testing.T) {
	d := costDB(t)
	st, id := leaseStore(t, d)
	first, err := st.ClaimIntentToken(id, "work#1")
	if err != nil || first == "" {
		t.Fatalf("claim token = %q, %v", first, err)
	}
	if err := st.SettleIntentClaim(id, first, "paused"); err != nil {
		t.Fatalf("settle to paused: %v", err)
	}
	token, err := st.ClaimPausedIntentToken(id, "chat")
	if err != nil || token == "" || token == first {
		t.Fatalf("paused claim token = %q, %v; want a fresh token", token, err)
	}
	if again, err := st.ClaimPausedIntentToken(id, "chat"); err != nil || again != "" {
		t.Fatalf("second paused claim = %q, %v; want (\"\", nil) while running", again, err)
	}
	if err := st.SettleIntentClaim(id, first, "done"); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("previous run's token err=%v, want ErrIntentClaimLost", err)
	}
	if err := st.HeartbeatIntentClaim(id, token); err != nil {
		t.Fatalf("paused-claim heartbeat: %v", err)
	}
	if _, err := st.ClaimPausedIntentToken(id, ""); err == nil {
		t.Fatal("empty-owner paused claim succeeded, want an error")
	}
}
