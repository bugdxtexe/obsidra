package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"obsidra/browser"
)

func TestBrowserCleanupFreshOpenSerializedWithCleanup(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	_ = pinBrowserCleanupClock(t)
	fixture.engine.startBlocked = make(chan struct{}, 1)
	fixture.engine.startRelease = make(chan struct{}, 1)
	releaseGate := func() {
		select {
		case fixture.engine.startRelease <- struct{}{}:
		default:
		}
	}
	defer releaseGate()

	tool := fixture.tool(t)
	ctx := fixture.taskContext()
	type openOutcome struct {
		text string
		err  error
	}
	openCh := make(chan openOutcome, 1)
	go func() {
		res, err := tool.Call(ctx, json.RawMessage(`{"action":"open","engine":"e2e-engine"}`), nil)
		openCh <- openOutcome{text: res.Flatten(), err: err}
	}()
	select {
	case <-fixture.engine.startBlocked:
	case <-time.After(5 * time.Second):
		t.Fatal("fresh open did not enter the engine Start gate")
	}

	won, err := fixture.manager.SetTaskStatusGuarded(fixture.taskRef, "done")
	if err != nil || !won {
		t.Fatalf("terminal transition won=%v err=%v, want true/nil", won, err)
	}
	cleanupCh := make(chan []int64, 1)
	go func() {
		cleanupCh <- fixture.server.cleanupStoppedTaskBrowserSessions(fixture.taskRef)
	}()
	select {
	case ids := <-cleanupCh:
		t.Fatalf("cleanup completed while fresh open held the lease lock: %v", ids)
	case <-time.After(100 * time.Millisecond):
	}

	releaseGate()
	var outcome openOutcome
	select {
	case outcome = <-openCh:
	case <-time.After(5 * time.Second):
		t.Fatal("fresh open did not finish after the engine Start gate was released")
	}
	if outcome.err != nil {
		t.Fatalf("fresh open failed: %v", outcome.err)
	}
	var out browserSessionOut
	if err := json.Unmarshal([]byte(outcome.text), &out); err != nil {
		t.Fatalf("decode fresh open output %q: %v", outcome.text, err)
	}
	if out.LeaseID <= 0 {
		t.Fatalf("fresh open returned no lease id: %s", outcome.text)
	}

	var cleaned []int64
	select {
	case cleaned = <-cleanupCh:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup did not finish after the fresh open completed")
	}
	if !containsLeaseID(cleaned, out.LeaseID) {
		t.Fatalf("cleanup after fresh open = %v, want lease %d", cleaned, out.LeaseID)
	}
	if status, _, _ := fixtureLeaseStatus(t, fixture.manager, out.LeaseID); status != "released" {
		t.Fatalf("fresh-open lease status = %q, want released", status)
	}
	if detail := browserLeaseDetail(t, fixture, out.LeaseID); !strings.Contains(detail, "task ended") {
		t.Fatalf("fresh-open lease detail = %q, want task-ended reason", detail)
	}
	session := fixture.engine.lastSession()
	if session == nil {
		t.Fatal("fresh open left no engine session to inspect")
	}
	session.mu.Lock()
	closed := session.closed
	session.mu.Unlock()
	if !closed {
		t.Fatal("cleanup after fresh open did not close the engine session")
	}
}

func TestBrowserTakeoverStreamOpenSerializedWithIdleCleanup(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	rt := f.server.takeoverRuntime()
	rt.mu.Lock()
	rt.frameInterval = 25 * time.Millisecond
	rt.disconnectWait = 0
	rt.mu.Unlock()

	entered := make(chan struct{}, 1)
	release := make(chan struct{}, 1)
	releaseLive := func() {
		select {
		case release <- struct{}{}:
		default:
		}
	}
	defer releaseLive()
	rt.mu.Lock()
	var once sync.Once
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) {
		once.Do(func() {
			entered <- struct{}{}
			<-release
		})
		return &takeoverFakeLive{}, nil
	}
	rt.mu.Unlock()

	clock := pinBrowserCleanupClock(t)
	rt.touchLease(f.lease)
	*clock = clock.Add(browserIdleTimeout + time.Second)

	httpSrv := httptest.NewServer(f.server.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + f.leasePath("/takeover/stream")
	type dialOutcome struct {
		conn *websocket.Conn
		err  error
	}
	dialCh := make(chan dialOutcome, 1)
	go func() {
		conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + f.token}})
		dialCh <- dialOutcome{conn: conn, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("stream open did not reach live-session open")
	}

	sweepCh := make(chan []int64, 1)
	go func() { sweepCh <- f.server.sweepBrowserCleanup() }()
	early := false
	var earlyIDs []int64
	select {
	case earlyIDs = <-sweepCh:
		early = true
	case <-time.After(100 * time.Millisecond):
	}

	releaseLive()
	var dial dialOutcome
	select {
	case dial = <-dialCh:
	case <-time.After(5 * time.Second):
		t.Fatal("stream open did not finish after the live gate was released")
	}
	if dial.err != nil {
		t.Fatalf("dial stream after gate release: %v", dial.err)
	}
	defer dial.conn.Close()

	streamDeadline := time.Now().Add(3 * time.Second)
	for !rt.hasStream(f.lease) && time.Now().Before(streamDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !rt.hasStream(f.lease) {
		t.Fatal("stream was not registered after the lease lock was released")
	}
	_ = readTakeoverWS(t, dial.conn, "state", 3*time.Second)

	var cleaned []int64
	if !early {
		select {
		case cleaned = <-sweepCh:
		case <-time.After(5 * time.Second):
			t.Fatal("idle sweep did not finish after stream registration")
		}
	}
	if early {
		t.Fatalf("idle sweep completed before stream registration: %v", earlyIDs)
	}
	if len(cleaned) != 0 {
		t.Fatalf("idle sweep closed a stream-protected lease: %v", cleaned)
	}
	if status, _, _ := fixtureLeaseStatus(t, f.m, f.lease); status != "active" {
		t.Fatalf("stream-protected lease status = %q, want active", status)
	}
}

func TestBrowserTakeoverAgentActiveStreamRefreshesActivityClock(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	rt := f.server.takeoverRuntime()
	rt.mu.Lock()
	rt.frameInterval = 25 * time.Millisecond
	rt.disconnectWait = 0
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) {
		return &takeoverFakeLive{}, nil
	}
	rt.mu.Unlock()
	clock := pinBrowserCleanupClock(t)

	httpSrv := httptest.NewServer(f.server.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + f.leasePath("/takeover/stream")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + f.token}})
	if err != nil {
		t.Fatalf("dial agent-active stream: %v", err)
	}
	defer conn.Close()
	_ = readTakeoverWS(t, conn, "state", 3*time.Second)

	last, ok := rt.leaseLastActive(f.lease)
	if !ok || !last.Equal(*clock) {
		t.Fatalf("agent-active stream open did not refresh activity: last=%v ok=%v want=%v", last, ok, *clock)
	}
}

func TestBrowserCleanupTaskResumeSerializesWithCleanup(t *testing.T) {
	manager, server := newQuietBrowserCleanupServer(t)
	task := createBrowserCleanupTask(t, manager, "browser cleanup resume serialization")
	leaseID := insertActiveBrowserLease(t, manager, mustTaskID(t, task.ID))
	_ = pinBrowserCleanupClock(t)
	if err := manager.ApplyTaskPause(task.ID); err != nil {
		t.Fatalf("pause task row: %v", err)
	}
	ctx := context.Background()
	candidates, err := server.browserCleanupCandidates(ctx, mustTaskID(t, task.ID))
	if err != nil || len(candidates) != 1 {
		t.Fatalf("paused candidate snapshot = %+v err=%v, want one", candidates, err)
	}

	entered := make(chan struct{}, 1)
	release := make(chan struct{}, 1)
	releaseStop := func() {
		select {
		case release <- struct{}{}:
		default:
		}
	}
	defer releaseStop()
	prevStop := browserCleanupStopLease
	t.Cleanup(func() { browserCleanupStopLease = prevStop })
	browserCleanupStopLease = func(s *Server, ctx context.Context, leaseID int64) error {
		entered <- struct{}{}
		<-release
		return nil
	}

	cleanupCh := make(chan []int64, 1)
	go func() {
		cleanupCh <- server.cleanupBrowserLeaseCandidates(ctx, candidates, false)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup did not acquire the lease lock and enter teardown")
	}

	resumeCh := make(chan error, 1)
	go func() {
		_, err := server.admitTaskWhen(task, "resume", true)
		resumeCh <- err
	}()
	select {
	case err := <-resumeCh:
		t.Fatalf("task resume completed while cleanup held the lease lock (err=%v)", err)
	case <-time.After(100 * time.Millisecond):
	}

	releaseStop()
	var cleaned []int64
	select {
	case cleaned = <-cleanupCh:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup did not finish after teardown was released")
	}
	if !containsLeaseID(cleaned, leaseID) {
		t.Fatalf("cleanup while paused = %v, want lease %d", cleaned, leaseID)
	}
	var resumeErr error
	select {
	case resumeErr = <-resumeCh:
	case <-time.After(5 * time.Second):
		t.Fatal("task resume did not finish after cleanup released the lease lock")
	}
	if resumeErr != nil {
		t.Fatalf("task resume after cleanup: %v", resumeErr)
	}
	if status, _, _ := fixtureLeaseStatus(t, manager, leaseID); status != "released" {
		t.Fatalf("lease status after serialized cleanup/resume = %q, want released", status)
	}
}

func TestBrowserCleanupTaskResumeRefreshesActivityClock(t *testing.T) {
	manager, server := newQuietBrowserCleanupServer(t)
	task := createBrowserCleanupTask(t, manager, "browser cleanup resume clock")
	leaseID := insertActiveBrowserLease(t, manager, mustTaskID(t, task.ID))
	clock := pinBrowserCleanupClock(t)
	rt := server.takeoverRuntime()
	rt.touchLease(leaseID)
	*clock = clock.Add(browserIdleTimeout + time.Second)
	if err := manager.ApplyTaskPause(task.ID); err != nil {
		t.Fatalf("pause task row: %v", err)
	}
	ctx := context.Background()
	candidates, err := server.browserCleanupCandidates(ctx, mustTaskID(t, task.ID))
	if err != nil || len(candidates) != 1 {
		t.Fatalf("paused candidate snapshot = %+v err=%v, want one", candidates, err)
	}

	stopCalled := false
	prevStop := browserCleanupStopLease
	t.Cleanup(func() { browserCleanupStopLease = prevStop })
	browserCleanupStopLease = func(s *Server, ctx context.Context, leaseID int64) error {
		stopCalled = true
		return nil
	}
	if _, err := server.admitTaskWhen(task, "resume", true); err != nil {
		t.Fatalf("resume paused task: %v", err)
	}
	last, ok := rt.leaseLastActive(leaseID)
	if !ok || !last.Equal(*clock) {
		t.Fatalf("task resume did not refresh lease activity: last=%v ok=%v want=%v", last, ok, *clock)
	}
	if cleaned := server.cleanupBrowserLeaseCandidates(ctx, candidates, true); len(cleaned) != 0 {
		t.Fatalf("cleanup from a pre-resume candidate snapshot closed the resumed task lease: %v", cleaned)
	}
	if stopCalled {
		t.Fatal("cleanup attempted teardown for a freshly resumed task lease")
	}
	if status, _, _ := fixtureLeaseStatus(t, manager, leaseID); status != "active" {
		t.Fatalf("resumed lease status = %q, want active", status)
	}
}

func TestBrowserCleanupIdleTimeoutEnvParsing(t *testing.T) {
	prev := browserIdleTimeout
	t.Cleanup(func() { browserIdleTimeout = prev })
	reset := func() { browserIdleTimeout = defaultBrowserIdleTimeout }

	reset()
	t.Setenv(envBrowserIdleTimeout, "3m")
	applyBrowserCleanupEnv()
	if browserIdleTimeout != 3*time.Minute {
		t.Fatalf("valid env timeout = %v, want 3m", browserIdleTimeout)
	}
	for _, raw := range []string{"", "soon", "0s", "-2m"} {
		reset()
		t.Setenv(envBrowserIdleTimeout, raw)
		applyBrowserCleanupEnv()
		if browserIdleTimeout != defaultBrowserIdleTimeout {
			t.Fatalf("invalid env %q left timeout %v, want default %v", raw, browserIdleTimeout, defaultBrowserIdleTimeout)
		}
	}
}

func TestBrowserCleanupIdleReleasesBlockedAndAwaitingLeases(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   string
		awaiting string
	}{
		{name: "blocked", status: "blocked", awaiting: ""},
		{name: "awaiting_approval", status: "awaiting_approval", awaiting: "op-review-test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			skipBrowserSessionDB(t)
			fixture := newBrowserE2EFixture(t)
			clock := pinBrowserCleanupClock(t)
			leaseID, pid := openLiveEngine(t, fixture)
			if _, err := fixture.manager.PG().Exec(
				`UPDATE browser_leases SET status=$2, awaiting_operation=$3 WHERE id=$1`,
				leaseID, tc.status, tc.awaiting,
			); err != nil {
				t.Fatalf("set lease status %s: %v", tc.status, err)
			}
			*clock = clock.Add(browserIdleTimeout + time.Second)
			cleaned := fixture.server.sweepBrowserCleanup()
			if !containsLeaseID(cleaned, leaseID) {
				t.Fatalf("idle cleanup of %s lease = %v, want %d", tc.status, cleaned, leaseID)
			}
			status, awaiting, _ := fixtureLeaseStatus(t, fixture.manager, leaseID)
			if status != "released" || awaiting != "" {
				t.Fatalf("%s lease after idle cleanup = (%q,%q), want released with cleared awaiting", tc.status, status, awaiting)
			}
			if detail := browserLeaseDetail(t, fixture, leaseID); !strings.Contains(detail, "browser inactivity") {
				t.Fatalf("%s lease detail = %q, want browser inactivity reason", tc.status, detail)
			}
			waitProcessGone(t, pid)
		})
	}
}

func TestBrowserCleanupTaskTerminalHookStopsRealEngine(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	_ = pinBrowserCleanupClock(t)
	leaseID, pid := openLiveEngine(t, fixture)
	fixture.manager.onTaskTerminal = fixture.server.onTaskTerminal

	won, err := fixture.manager.SetTaskStatusGuarded(fixture.taskRef, "done")
	if err != nil || !won {
		t.Fatalf("terminal transition won=%v err=%v, want true/nil", won, err)
	}
	waitBrowserLeaseReleased(t, fixture.manager, leaseID, browserCleanupReasonTaskEnded)
	waitProcessGone(t, pid)
	session := fixture.engine.lastSession()
	session.mu.Lock()
	closed := session.closed
	session.mu.Unlock()
	if !closed {
		t.Fatal("terminal hook did not close the engine session")
	}
}

func TestBrowserCleanupTaskPauseHookStopsRealEngine(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	_ = pinBrowserCleanupClock(t)
	fixture.server.engine = NewEngine(fixture.manager)
	task, exists := fixture.manager.Task(fixture.taskRef)
	if !exists || task == nil {
		t.Fatalf("fixture task %s is missing from manager", fixture.taskRef)
	}
	leaseID, pid := openLiveEngine(t, fixture)
	if _, err := fixture.server.applyTaskControlWithOptions(task, "pause", nil, false); err != nil {
		t.Fatalf("pause task through production control path: %v", err)
	}
	waitBrowserLeaseReleased(t, fixture.manager, leaseID, browserCleanupReasonTaskPaused)
	waitProcessGone(t, pid)
	session := fixture.engine.lastSession()
	session.mu.Lock()
	closed := session.closed
	session.mu.Unlock()
	if !closed {
		t.Fatal("pause hook did not close the engine session")
	}
}

func TestBrowserCleanupUntrackedOrphanFailureKeepsLeaseAndRetries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		present bool
		err     error
	}{
		{name: "lookup_error", err: errors.New("docker inspect timed out")},
		{name: "container_still_present", present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, server := newQuietBrowserCleanupServer(t)
			task := createBrowserCleanupTask(t, manager, "browser cleanup untracked teardown")
			leaseID := insertActiveBrowserLease(t, manager, mustTaskID(t, task.ID))
			if _, err := manager.PG().Exec(
				`UPDATE tasks SET status='done', paused=false WHERE id=$1`, mustTaskID(t, task.ID),
			); err != nil {
				t.Fatalf("mark task done without hook: %v", err)
			}
			prev := browserCleanupOrphanContainerPresent
			t.Cleanup(func() { browserCleanupOrphanContainerPresent = prev })
			browserCleanupOrphanContainerPresent = func(ctx context.Context, leaseID int64) (bool, error) {
				return tc.present, tc.err
			}
			if cleaned := server.cleanupStoppedTaskBrowserSessions(task.ID); len(cleaned) != 0 {
				t.Fatalf("cleanup released a lease with unverified/orphan engine teardown: %v", cleaned)
			}
			if status, _, _ := fixtureLeaseStatus(t, manager, leaseID); status != "active" {
				t.Fatalf("lease after unverified teardown = %q, want active", status)
			}
			browserCleanupOrphanContainerPresent = func(ctx context.Context, leaseID int64) (bool, error) {
				return false, nil
			}
			cleaned := server.cleanupStoppedTaskBrowserSessions(task.ID)
			if !containsLeaseID(cleaned, leaseID) {
				t.Fatalf("cleanup retry after teardown cleared = %v, want lease %d", cleaned, leaseID)
			}
			if status, _, _ := fixtureLeaseStatus(t, manager, leaseID); status != "released" {
				t.Fatalf("lease after retry = %q, want released", status)
			}
		})
	}
}
