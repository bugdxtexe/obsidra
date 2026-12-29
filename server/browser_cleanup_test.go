package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	pgdb "obsidra/db"
)

// pinBrowserCleanupClock makes idle-cleanup timing deterministic without
// sleeping for the configured grace period, and restores the package vars.
func pinBrowserCleanupClock(t *testing.T) *time.Time {
	t.Helper()
	prevNow, prevIdle := browserCleanupNow, browserIdleTimeout
	t.Cleanup(func() {
		browserCleanupNow, browserIdleTimeout = prevNow, prevIdle
	})
	now := time.Now()
	browserCleanupNow = func() time.Time { return now }
	browserIdleTimeout = 10 * time.Minute
	return &now
}

func browserLeaseDetail(t *testing.T, fixture *browserE2EFixture, leaseID int64) string {
	t.Helper()
	var detail string
	if err := fixture.manager.PG().QueryRow(
		`SELECT COALESCE(last_detail, '') FROM browser_leases WHERE id=$1`, leaseID,
	).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	return detail
}

func TestBrowserCleanupIdleReleasesLeaseAndStopsEngine(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	clock := pinBrowserCleanupClock(t)
	leaseID, pid := openLiveEngine(t, fixture)

	*clock = clock.Add(browserIdleTimeout + time.Second)
	cleaned := fixture.server.sweepBrowserCleanup()
	if !containsLeaseID(cleaned, leaseID) {
		t.Fatalf("sweepBrowserCleanup() = %v, want lease %d", cleaned, leaseID)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "released" {
		t.Fatalf("idle-cleaned lease status = %q, want released", status)
	}
	if detail := browserLeaseDetail(t, fixture, leaseID); !strings.Contains(detail, "browser inactivity") {
		t.Fatalf("idle-cleaned lease detail = %q, want browser inactivity reason", detail)
	}
	waitProcessGone(t, pid)
	session := fixture.engine.lastSession()
	session.mu.Lock()
	closed := session.closed
	session.mu.Unlock()
	if !closed {
		t.Fatal("idle cleanup did not close the engine session")
	}
}

func TestBrowserCleanupIdleHonorsRecentActivityAndStatusPolling(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	clock := pinBrowserCleanupClock(t)
	leaseID, pid := openLiveEngine(t, fixture)

	*clock = clock.Add(5 * time.Minute)
	if _, text, isErr := fixture.call(t, fmt.Sprintf(
		`{"action":"navigate","lease_id":%d,"url":%q}`, leaseID, fixture.fixtureURL("/login"),
	)); isErr {
		t.Fatalf("navigate after open = %s", text)
	}

	*clock = clock.Add(browserIdleTimeout - time.Minute)
	if cleaned := fixture.server.sweepBrowserCleanup(); len(cleaned) != 0 {
		t.Fatalf("recently active lease cleaned early: %v", cleaned)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "active" {
		t.Fatalf("recently active lease status = %q, want active", status)
	}

	*clock = clock.Add(2 * time.Minute)
	if _, text, isErr := fixture.call(t, fmt.Sprintf(
		`{"action":"status","lease_id":%d}`, leaseID,
	)); isErr {
		t.Fatalf("status after idle grace = %s", text)
	}
	cleaned := fixture.server.sweepBrowserCleanup()
	if !containsLeaseID(cleaned, leaseID) {
		t.Fatalf("status polling kept the idle lease alive: sweep=%v", cleaned)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "released" {
		t.Fatalf("idle-cleaned lease status = %q, want released", status)
	}
	waitProcessGone(t, pid)
}

func containsLeaseID(ids []int64, want int64) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

func newQuietBrowserCleanupServer(t *testing.T) (*Manager, *Server) {
	t.Helper()
	skipBrowserSessionDB(t)
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("browser cleanup manager unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	prevOrphan := browserCleanupOrphanContainerPresent
	browserCleanupOrphanContainerPresent = func(context.Context, int64) (bool, error) { return false, nil }
	t.Cleanup(func() { browserCleanupOrphanContainerPresent = prevOrphan })
	dir := t.TempDir()
	server := newQuietServer(t, manager, dir, dir, dir)
	return manager, server
}

func createBrowserCleanupTask(t *testing.T, manager *Manager, description string) *Task {
	t.Helper()
	task, err := manager.CreateTask(description, "browser cleanup test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = manager.PG().Exec(`DELETE FROM tasks WHERE id=$1`, mustTaskID(t, task.ID))
	})
	return task
}

func insertActiveBrowserLease(t *testing.T, manager *Manager, taskID int64) int64 {
	t.Helper()
	var leaseID int64
	if err := manager.PG().QueryRow(
		`INSERT INTO browser_leases(task_id, engine, profile_path, owner, status, expires_at, artifact_root)
VALUES($1, 'e2e-engine', $2, 'browser_session', 'active', now() + interval '1 hour', $3)
RETURNING id`,
		taskID, fmt.Sprintf("/tmp/browser-cleanup-profile-%d", time.Now().UnixNano()), t.TempDir(),
	).Scan(&leaseID); err != nil {
		t.Fatalf("insert active browser lease: %v", err)
	}
	return leaseID
}

func waitBrowserLeaseReleased(t *testing.T, manager *Manager, leaseID int64, wantDetail string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var status, detail string
	var err error
	for {
		err = manager.PG().QueryRow(
			`SELECT status, COALESCE(last_detail, '') FROM browser_leases WHERE id=$1`, leaseID,
		).Scan(&status, &detail)
		if err == nil && status == "released" {
			if detail != wantDetail {
				t.Fatalf("released lease %d detail = %q, want %q", leaseID, detail, wantDetail)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("lease %d not released within deadline: status=%q detail=%q err=%v", leaseID, status, detail, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestBrowserCleanupTaskHooksReleaseBrowserLeases(t *testing.T) {
	manager, server := newQuietBrowserCleanupServer(t)
	doneTask := createBrowserCleanupTask(t, manager, "browser cleanup terminal hook")
	pauseTask := createBrowserCleanupTask(t, manager, "browser cleanup pause hook")
	doneLease := insertActiveBrowserLease(t, manager, mustTaskID(t, doneTask.ID))
	pauseLease := insertActiveBrowserLease(t, manager, mustTaskID(t, pauseTask.ID))

	won, err := manager.SetTaskStatusGuarded(doneTask.ID, "done")
	if err != nil || !won {
		t.Fatalf("terminal transition won=%v err=%v, want true/nil", won, err)
	}
	waitBrowserLeaseReleased(t, manager, doneLease, browserCleanupReasonTaskEnded)

	if _, err := server.applyTaskControlWithOptions(pauseTask, "pause", nil, false); err != nil {
		t.Fatalf("pause task: %v", err)
	}
	waitBrowserLeaseReleased(t, manager, pauseLease, browserCleanupReasonTaskPaused)
}

func TestBrowserCleanupTaskHookSkipsResumedTask(t *testing.T) {
	manager, server := newQuietBrowserCleanupServer(t)
	task := createBrowserCleanupTask(t, manager, "browser cleanup resumed task")
	leaseID := insertActiveBrowserLease(t, manager, mustTaskID(t, task.ID))

	if err := manager.ApplyTaskPause(task.ID); err != nil {
		t.Fatalf("pause task row: %v", err)
	}
	// Simulate a resume committing before the asynchronous pause cleanup runs.
	if _, err := manager.PG().Exec(
		`UPDATE tasks SET status='running', paused=false WHERE id=$1`, mustTaskID(t, task.ID),
	); err != nil {
		t.Fatalf("simulate resume: %v", err)
	}
	if cleaned := server.cleanupStoppedTaskBrowserSessions(task.ID); len(cleaned) != 0 {
		t.Fatalf("cleanup closed leases for a resumed task: %v", cleaned)
	}
	if status, _, _ := fixtureLeaseStatus(t, manager, leaseID); status != "active" {
		t.Fatalf("resumed task lease status = %q, want active", status)
	}
}

func fixtureLeaseStatus(t *testing.T, manager *Manager, leaseID int64) (status, awaiting, endpoint string) {
	t.Helper()
	if err := manager.PG().QueryRow(
		`SELECT status, awaiting_operation, endpoint::text FROM browser_leases WHERE id=$1`, leaseID,
	).Scan(&status, &awaiting, &endpoint); err != nil {
		t.Fatal(err)
	}
	return status, awaiting, endpoint
}

func TestBrowserCleanupProtectsTakeoverUntilReleased(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	clock := pinBrowserCleanupClock(t)
	leaseID, pid := openLiveEngine(t, fixture)
	ctx := context.Background()
	if _, err := fixture.manager.pg.BrowserTakeovers().Start(
		ctx, leaseID, fixture.taskID, "obsidra", pgdb.BrowserTakeoverPaused, 15*time.Minute, time.Hour,
	); err != nil {
		t.Fatalf("start paused takeover: %v", err)
	}
	*clock = clock.Add(browserIdleTimeout + time.Second)
	if cleaned := fixture.server.sweepBrowserCleanup(); len(cleaned) != 0 {
		t.Fatalf("idle cleanup tore down a takeover-held lease: %v", cleaned)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "active" {
		t.Fatalf("takeover-held lease status after idle sweep = %q, want active", status)
	}
	if !e2eProcessAlive(pid) {
		t.Fatalf("takeover-held lease engine process %d stopped by idle sweep", pid)
	}
	won, err := fixture.manager.SetTaskStatusGuarded(fixture.taskRef, "done")
	if err != nil || !won {
		t.Fatalf("terminal transition won=%v err=%v, want true/nil", won, err)
	}
	if cleaned := fixture.server.sweepBrowserCleanup(); len(cleaned) != 0 {
		t.Fatalf("cleanup tore down a takeover-held lease: %v", cleaned)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "active" {
		t.Fatalf("takeover-held lease status = %q, want active", status)
	}
	if !e2eProcessAlive(pid) {
		t.Fatalf("takeover-held lease engine process %d stopped", pid)
	}

	begin, err := fixture.manager.pg.BrowserTakeovers().BeginReleaseAs(
		ctx, leaseID, fixture.taskID, "obsidra", "obsidra", "operator_release",
	)
	if err != nil {
		t.Fatalf("begin takeover release: %v", err)
	}
	if _, err := fixture.manager.pg.BrowserTakeovers().FinishRelease(
		ctx, begin.ID, "obsidra", true, 7, "", "operator_release", pgdb.BrowserTakeoverReleased,
	); err != nil {
		t.Fatalf("finish takeover release: %v", err)
	}
	cleaned := fixture.server.sweepBrowserCleanup()
	if !containsLeaseID(cleaned, leaseID) {
		t.Fatalf("cleanup after takeover release = %v, want lease %d", cleaned, leaseID)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "released" {
		t.Fatalf("terminal task lease status after takeover release = %q, want released", status)
	}
	waitProcessGone(t, pid)
}

func TestBrowserCleanupIdleSkipsOpenLiveStreamAndStreamOpenRenewsClock(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	clock := pinBrowserCleanupClock(t)
	leaseID, pid := openLiveEngine(t, fixture)

	*clock = clock.Add(time.Minute)
	rt := fixture.server.takeoverRuntime()
	rt.streamOpened(leaseID)
	last, ok := rt.leaseLastActive(leaseID)
	if !ok || !last.Equal(*clock) {
		t.Fatalf("streamOpened did not refresh activity: last=%v ok=%v want=%v", last, ok, *clock)
	}
	*clock = clock.Add(browserIdleTimeout + time.Second)
	if cleaned := fixture.server.sweepBrowserCleanup(); len(cleaned) != 0 {
		t.Fatalf("cleanup closed a lease with an open live stream: %v", cleaned)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "active" {
		t.Fatalf("live-stream-protected lease status = %q, want active", status)
	}
	if !e2eProcessAlive(pid) {
		t.Fatalf("live-stream-protected engine process %d stopped", pid)
	}

	rt.streamClosed(leaseID)
	cleaned := fixture.server.sweepBrowserCleanup()
	if !containsLeaseID(cleaned, leaseID) {
		t.Fatalf("cleanup after stream close = %v, want lease %d", cleaned, leaseID)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "released" {
		t.Fatalf("lease status after stream close cleanup = %q, want released", status)
	}
	waitProcessGone(t, pid)
}

func TestBrowserCleanupTeardownFailureRetriesAndKeepsLease(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	clock := pinBrowserCleanupClock(t)
	leaseID, pid := openLiveEngine(t, fixture)

	*clock = clock.Add(browserIdleTimeout + time.Second)
	prevStop := browserCleanupStopLease
	t.Cleanup(func() { browserCleanupStopLease = prevStop })
	browserCleanupStopLease = func(s *Server, ctx context.Context, leaseID int64) error {
		return errors.New("simulated teardown failure")
	}
	if cleaned := fixture.server.sweepBrowserCleanup(); len(cleaned) != 0 {
		t.Fatalf("cleanup released a lease whose engine teardown failed: %v", cleaned)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "active" {
		t.Fatalf("lease after failed teardown = %q, want active", status)
	}
	if !e2eProcessAlive(pid) {
		t.Fatalf("engine process %d stopped despite reported teardown failure", pid)
	}

	browserCleanupStopLease = prevStop
	cleaned := fixture.server.sweepBrowserCleanup()
	if !containsLeaseID(cleaned, leaseID) {
		t.Fatalf("retry after teardown failure = %v, want lease %d", cleaned, leaseID)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "released" {
		t.Fatalf("lease after retry = %q, want released", status)
	}
	waitProcessGone(t, pid)
}

func TestBrowserCleanupRunsFromPeriodicReaper(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	clock := pinBrowserCleanupClock(t)
	leaseID, pid := openLiveEngine(t, fixture)

	*clock = clock.Add(browserIdleTimeout + time.Second)
	fixture.server.reapOrphanBrowserEnginesOnce()
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "released" {
		t.Fatalf("periodic reaper left idle lease %d in status %q, want released", leaseID, status)
	}
	if detail := browserLeaseDetail(t, fixture, leaseID); !strings.Contains(detail, "browser inactivity") {
		t.Fatalf("periodic reaper lease detail = %q, want browser inactivity reason", detail)
	}
	waitProcessGone(t, pid)
}
