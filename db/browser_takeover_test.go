package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func takeoverTestDB(t *testing.T) (*DB, int64, int64) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("OBSIDRA_PG_DSN"))
	if dsn == "" {
		t.Skip("OBSIDRA_PG_DSN not set; browser takeover DB tests use a disposable PostgreSQL database")
	}
	pg, err := Open(dsn)
	if err != nil {
		t.Fatalf("open disposable DB: %v", err)
	}
	ctx := context.Background()
	var explorationID int64
	if err := pg.QueryRowContext(ctx, `INSERT INTO explorations (description, goal) VALUES ('takeover test', 'takeover test') RETURNING id`).Scan(&explorationID); err != nil {
		pg.Close()
		t.Fatalf("insert exploration: %v", err)
	}
	var taskID int64
	if err := pg.QueryRowContext(ctx, `INSERT INTO tasks (description, goal, exploration_id) VALUES ('takeover test', 'takeover test', $1) RETURNING id`, explorationID).Scan(&taskID); err != nil {
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, explorationID)
		pg.Close()
		t.Fatalf("insert task: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, explorationID)
		pg.Close()
	})
	return pg, taskID, explorationID
}

func insertTakeoverLease(t *testing.T, pg *DB, taskID int64, status string, expires time.Time) int64 {
	t.Helper()
	var id int64
	if err := pg.QueryRow(`INSERT INTO browser_leases (task_id, engine, profile_path, owner, status, expires_at, artifact_root)
VALUES ($1, 'obscura-cdp', $2, 'browser_session', $3, $4, '/tmp/takeover-test-artifacts') RETURNING id`,
		taskID, fmt.Sprintf("/tmp/takeover-test-profile-%d", time.Now().UnixNano()), status, expires).Scan(&id); err != nil {
		t.Fatalf("insert lease: %v", err)
	}
	return id
}

func TestBrowserTakeoverStateMachineAndAudit(t *testing.T) {
	pg, taskID, _ := takeoverTestDB(t)
	ctx := context.Background()
	store := pg.BrowserTakeovers()
	leaseID := insertTakeoverLease(t, pg, taskID, BrowserLeaseStatusActive, time.Now().Add(time.Hour))
	otherLeaseID := insertTakeoverLease(t, pg, taskID, BrowserLeaseStatusActive, time.Now().Add(time.Hour))

	// Pause then take over as the same operator.
	paused, err := store.Start(ctx, leaseID, taskID, "operator-a", BrowserTakeoverPaused, 15*time.Minute, time.Hour)
	if err != nil || paused.State != BrowserTakeoverPaused || paused.Operator != "operator-a" {
		t.Fatalf("Start paused = %+v, %v", paused, err)
	}
	controlled, err := store.Start(ctx, leaseID, taskID, "operator-a", BrowserTakeoverControlled, 15*time.Minute, time.Hour)
	if err != nil || controlled.State != BrowserTakeoverControlled || controlled.ID != paused.ID {
		t.Fatalf("Start controlled = %+v, %v", controlled, err)
	}
	if _, err := store.Start(ctx, leaseID, taskID, "operator-b", BrowserTakeoverControlled, 15*time.Minute, time.Hour); !errors.Is(err, ErrBrowserTakeoverConflict) {
		t.Fatalf("second operator Start err = %v, want conflict", err)
	}
	if active, err := store.ActiveForLease(ctx, leaseID); err != nil || active == nil || active.State != BrowserTakeoverControlled {
		t.Fatalf("ActiveForLease = %+v, %v", active, err)
	}

	// Release-only must verify a checkpoint and stay paused (agent blocked).
	begin, err := store.BeginReleaseAs(ctx, leaseID, taskID, "operator-a", "operator-a", "operator_release")
	if err != nil || begin.State != BrowserTakeoverReleasing || begin.CheckpointStatus != BrowserTakeoverCheckpointPending {
		t.Fatalf("BeginRelease = %+v, %v", begin, err)
	}
	if _, err := store.FinishRelease(ctx, begin.ID, "operator-a", true, 0, "", "operator_release", BrowserTakeoverPaused); !errors.Is(err, ErrBrowserTakeoverInvalid) {
		t.Fatalf("FinishRelease with seq 0 err = %v, want invalid", err)
	}
	held, err := store.FinishRelease(ctx, begin.ID, "operator-a", true, 3, "", "operator_release", BrowserTakeoverPaused)
	if err != nil || held.State != BrowserTakeoverPaused || held.CheckpointStatus != BrowserTakeoverCheckpointVerified || held.CheckpointSeq == nil || *held.CheckpointSeq != 3 {
		t.Fatalf("FinishRelease paused = %+v, %v", held, err)
	}
	if active, _ := store.ActiveForLease(ctx, leaseID); active == nil || active.State != BrowserTakeoverPaused {
		t.Fatalf("active after release-only = %+v, want paused", active)
	}

	// Resume requires another verified checkpoint and ends the active row.
	begin, err = store.BeginRelease(ctx, leaseID, taskID, "operator-a", "operator_resume")
	if err != nil {
		t.Fatalf("BeginRelease resume: %v", err)
	}
	released, err := store.FinishRelease(ctx, begin.ID, "operator-a", true, 4, "", "operator_resume", BrowserTakeoverReleased)
	if err != nil || released.State != BrowserTakeoverReleased || released.EndedAt == nil {
		t.Fatalf("FinishRelease released = %+v, %v", released, err)
	}
	if active, err := store.ActiveForLease(ctx, leaseID); err != nil || active != nil {
		t.Fatalf("ActiveForLease after release = %+v, %v, want nil", active, err)
	}

	// Checkpoint failure blocks and never releases.
	if _, err := store.Start(ctx, otherLeaseID, taskID, "operator-a", BrowserTakeoverControlled, 15*time.Minute, time.Hour); err != nil {
		t.Fatalf("Start other lease: %v", err)
	}
	begin, err = store.BeginRelease(ctx, otherLeaseID, taskID, "operator-a", "operator_release")
	if err != nil {
		t.Fatalf("BeginRelease other: %v", err)
	}
	blocked, err := store.FinishRelease(ctx, begin.ID, "operator-a", false, 0, "checkpoint capture or verification failed", "operator_release", BrowserTakeoverPaused)
	if err != nil || blocked.State != BrowserTakeoverBlocked || blocked.CheckpointStatus != BrowserTakeoverCheckpointFailed {
		t.Fatalf("FinishRelease failed = %+v, %v", blocked, err)
	}
	if active, _ := store.ActiveForLease(ctx, otherLeaseID); active == nil || active.State != BrowserTakeoverBlocked {
		t.Fatalf("active after checkpoint failure = %+v, want blocked", active)
	}

	// Cross-task and ineligible leases are refused.
	if _, err := store.Start(ctx, leaseID, taskID+999999, "operator-a", BrowserTakeoverPaused, time.Minute, time.Hour); !errors.Is(err, ErrBrowserTakeoverForbidden) && !errors.Is(err, ErrBrowserTakeoverNotFound) {
		t.Fatalf("cross-task Start err = %v, want forbidden/not found", err)
	}
	expiredLease := insertTakeoverLease(t, pg, taskID, BrowserLeaseStatusActive, time.Now().Add(-time.Minute))
	if _, err := store.Start(ctx, expiredLease, taskID, "operator-a", BrowserTakeoverPaused, time.Minute, time.Hour); !errors.Is(err, ErrBrowserTakeoverIneligible) {
		t.Fatalf("expired lease Start err = %v, want ineligible", err)
	}
	awaitingLease := insertTakeoverLease(t, pg, taskID, BrowserLeaseStatusAwaitingApproval, time.Now().Add(time.Hour))
	if _, err := store.Start(ctx, awaitingLease, taskID, "operator-a", BrowserTakeoverPaused, time.Minute, time.Hour); !errors.Is(err, ErrBrowserTakeoverIneligible) {
		t.Fatalf("awaiting lease Start err = %v, want ineligible", err)
	}

	// Audit events are chronological and contain no raw secret metadata.
	if err := store.AppendEvent(ctx, released.ID, "operator-a", "control_action", "", "", "", "allowed", json.RawMessage(`{"action":"type","length":7,"text":"CANARY-OTP-123","password":"CANARY-OTP-123"}`)); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}
	events, err := store.Events(ctx, taskID, leaseID, 200)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(events) < 5 {
		t.Fatalf("events = %d, want at least 5", len(events))
	}
	raw, _ := json.Marshal(events)
	if strings.Contains(string(raw), "CANARY-OTP-123") {
		t.Fatalf("audit events leaked control text: %s", raw)
	}
	for i := 1; i < len(events); i++ {
		if events[i].ID <= events[i-1].ID {
			t.Fatalf("events are not chronological: %d then %d", events[i-1].ID, events[i].ID)
		}
	}
}

func TestBrowserTakeoverRestartInterruptsActiveRows(t *testing.T) {
	pg, taskID, _ := takeoverTestDB(t)
	ctx := context.Background()
	store := pg.BrowserTakeovers()
	leaseID := insertTakeoverLease(t, pg, taskID, BrowserLeaseStatusActive, time.Now().Add(time.Hour))
	if _, err := store.Start(ctx, leaseID, taskID, "operator-a", BrowserTakeoverControlled, 15*time.Minute, time.Hour); err != nil {
		t.Fatalf("Start: %v", err)
	}
	n, err := store.MarkInterrupted(ctx, "service_restart")
	if err != nil || n < 1 {
		t.Fatalf("MarkInterrupted = %d, %v", n, err)
	}
	active, err := store.ActiveForLease(ctx, leaseID)
	if err != nil || active == nil || active.State != BrowserTakeoverInterrupted {
		t.Fatalf("active after restart = %+v, %v", active, err)
	}
	// A second restart is idempotent and leaves the row interrupted.
	if _, err := store.MarkInterrupted(ctx, "service_restart"); err != nil {
		t.Fatalf("second MarkInterrupted: %v", err)
	}
	if active, _ := store.ActiveForLease(ctx, leaseID); active == nil || active.State != BrowserTakeoverInterrupted {
		t.Fatalf("active after second restart = %+v", active)
	}
}

func TestBrowserTakeoverSanitizeMetadataAndValidation(t *testing.T) {
	raw := sanitizeTakeoverMetadata(json.RawMessage(`{"action":"type","length":7,"text":"secret","nested":{"password":"secret","url":"https://example.test"}}`))
	if strings.Contains(string(raw), "secret") {
		t.Fatalf("sanitized metadata leaked secret: %s", raw)
	}
	if !strings.Contains(string(raw), "https://example.test") {
		t.Fatalf("sanitized metadata dropped safe URL: %s", raw)
	}
	for _, state := range []string{BrowserTakeoverPaused, BrowserTakeoverControlled, BrowserTakeoverReleasing, BrowserTakeoverInterrupted, BrowserTakeoverBlocked, BrowserTakeoverReleased} {
		if !validateTakeoverState(state) {
			t.Fatalf("state %q rejected", state)
		}
	}
	if validateTakeoverState("agent_active") {
		t.Fatal("agent_active must not be a stored takeover state")
	}
	if !validateTakeoverCheckpointStatus(BrowserTakeoverCheckpointVerified) || validateTakeoverCheckpointStatus("bogus") {
		t.Fatal("checkpoint status validation is wrong")
	}
}

func TestBrowserTakeoverConcurrentStartHasSingleController(t *testing.T) {
	pg, taskID, _ := takeoverTestDB(t)
	ctx := context.Background()
	store := pg.BrowserTakeovers()
	leaseID := insertTakeoverLease(t, pg, taskID, BrowserLeaseStatusActive, time.Now().Add(time.Hour))
	const workers = 8
	start := make(chan struct{})
	type result struct {
		t   *BrowserTakeover
		err error
	}
	results := make(chan result, workers)
	for i := 0; i < workers; i++ {
		go func(i int) {
			<-start
			t, err := store.Start(ctx, leaseID, taskID, fmt.Sprintf("operator-%d", i), BrowserTakeoverControlled, 15*time.Minute, time.Hour)
			results <- result{t, err}
		}(i)
	}
	close(start)
	successes := 0
	var winner *BrowserTakeover
	for i := 0; i < workers; i++ {
		r := <-results
		if r.err == nil {
			successes++
			winner = r.t
		} else if !errors.Is(r.err, ErrBrowserTakeoverConflict) {
			t.Fatalf("concurrent Start err = %v, want conflict", r.err)
		}
	}
	if successes != 1 || winner == nil {
		t.Fatalf("concurrent Start successes = %d, want exactly 1", successes)
	}
	active, err := store.ListActiveForTask(ctx, taskID)
	if err != nil || len(active) != 1 || active[0].ID != winner.ID {
		t.Fatalf("active rows = %+v, %v; want only winner %d", active, err, winner.ID)
	}
}
