package server

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

// TestTriageRecoveryCoversTheColdBacklog: recoverTriage only swept findings aged
// 15m-3h, so the 150 findings older than 3 hours were never retried and stayed
// pending forever (one-shot trigger + no window reaching them). The sweeper needs a
// second, slower lane that covers the cold backlog.
func TestTriageRecoveryCoversTheColdBacklog(t *testing.T) {
	var fresh, stale *triageRecoveryWindow
	for i, w := range triageRecoveryWindows() {
		switch w.Name {
		case "fresh":
			fresh = &triageRecoveryWindows()[i]
		case "stale":
			stale = &triageRecoveryWindows()[i]
		}
	}
	if fresh == nil || stale == nil {
		t.Fatal("triage recovery must have both a fresh and a stale lane")
	}
	if fresh.MinAge != 15*time.Minute || fresh.MaxAge != 3*time.Hour {
		t.Fatalf("fresh lane window = %v..%v", fresh.MinAge, fresh.MaxAge)
	}
	if stale.MinAge != fresh.MaxAge {
		t.Fatalf("stale lane must start where the fresh lane ends: %v vs %v", stale.MinAge, fresh.MaxAge)
	}
	if stale.MaxAge < 7*24*time.Hour {
		t.Fatalf("stale lane max age = %v, want at least a week", stale.MaxAge)
	}
	if stale.Batch > 2 || stale.MaxAttempts > 2 {
		t.Fatalf("cold backlog must be drained slowly: batch=%d attempts=%d", stale.Batch, stale.MaxAttempts)
	}
	if stale.Throttle < 5*time.Minute {
		t.Fatalf("cold backlog throttle = %v, want at least 5m", stale.Throttle)
	}
	if stale.StateKey == "" || stale.StateKey == fresh.StateKey {
		t.Fatalf("lanes must keep separate attempt state: %q vs %q", stale.StateKey, fresh.StateKey)
	}
}

func TestTriageRecoveryExhaustionMovesStuckPendingToNeedsReview(t *testing.T) {
	env := newInsightEnv(t)
	task, err := env.pg.CreateTask("stuck recovery task", "exhausted triage recovery", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.pg.DeleteTask(task.ID) })
	fid, err := env.pg.AddFinding(task.ID, 0, "idor", "stuck pending finding", "high", "s", "e", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.pg.Exec(`UPDATE findings SET created_at = now() - interval '4 hours' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	state, _ := json.Marshal(map[string]map[string]int64{
		strconv.FormatInt(fid, 10): {"n": 2, "last": time.Now().Add(-time.Hour).Unix()},
	})
	if err := env.pg.SetSchedState(schedKeyTriageStaleRecovery, string(state)); err != nil {
		t.Fatal(err)
	}
	sc := newScheduler(env.s)
	sc.triageLaneLast = map[string]time.Time{}
	for _, w := range triageRecoveryWindows() {
		if w.Name == "stale" {
			sc.recoverTriageWindow(w)
		}
	}
	var status, actor string
	if err := env.pg.QueryRow(`SELECT status, COALESCE(triage_actor,'') FROM findings WHERE id=$1`, fid).Scan(&status, &actor); err != nil {
		t.Fatal(err)
	}
	if status != "needs_review" || actor != "scheduler" {
		t.Fatalf("exhausted pending finding status=%q actor=%q, want needs_review/scheduler", status, actor)
	}
	// A second sweep must not re-select or change it.
	sc.triageLaneLast = map[string]time.Time{}
	for _, w := range triageRecoveryWindows() {
		if w.Name == "stale" {
			sc.recoverTriageWindow(w)
		}
	}
	if err := env.pg.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "needs_review" {
		t.Fatalf("second sweep changed exhausted finding status to %q", status)
	}
}
