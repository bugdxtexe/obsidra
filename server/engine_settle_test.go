package server

import (
	"testing"

	"obsidra/db"
)

// TestSettleIntentTerminalPersistsExhaustedStateAndReason pins the ordering bug
// behind the "failed to persist terminal state exhausted: intent state changed
// concurrently" log spam: the reason write used SetIntentBlockedReason, which flips
// the state to blocked before the running→exhausted compare-and-set runs, so the
// CAS always conflicts and the intent stays blocked instead of exhausted.
func TestSettleIntentTerminalPersistsExhaustedStateAndReason(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("settle-intent-terminal", "terminal settlement")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id = $1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id = $1`, expID)
	})
	st := d.Exploration(expID)
	intentID, err := st.AddIntent(map[string]any{"summary": "budget settlement test"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	claimToken, err := st.ClaimIntentToken(intentID, "test-worker")
	if err != nil || claimToken == "" {
		t.Fatalf("claim intent: token=%q err=%v", claimToken, err)
	}

	if err := settleIntentTerminal(st, intentID, "exhausted", db.IntentBlockedTimeBudget, claimToken); err != nil {
		t.Fatalf("settleIntentTerminal: %v", err)
	}
	node, err := st.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("GetNode: %v", err)
	}
	if node.State != "exhausted" {
		t.Fatalf("state = %q, want exhausted (the CAS must win, not be pre-empted by the reason write)", node.State)
	}
	if node.BlockedReason != db.IntentBlockedTimeBudget {
		t.Fatalf("blocked_reason = %q, want %q", node.BlockedReason, db.IntentBlockedTimeBudget)
	}
}
