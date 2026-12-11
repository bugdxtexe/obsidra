package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"obsidra/agent"
	"obsidra/db"
)

// SV-8: startTargetStateMonitor must not burn its one-shot slot for a task that
// is being deleted; an aborted delete must be able to start the monitor later.
func TestTargetStateMonitorDoesNotBurnSlotWhileDeleting(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "7101"}
	e.deleting.Store(task.ID, true)
	e.startTargetStateMonitor(context.Background(), task)
	if _, loaded := e.targetStateStarted.Load(task.ID); loaded {
		t.Fatal("monitor slot burned while task was deleting; an aborted delete can never start the monitor")
	}
	e.deleting.Delete(task.ID)
	e.startTargetStateMonitor(context.Background(), task)
	if _, loaded := e.targetStateStarted.Load(task.ID); !loaded {
		t.Fatal("monitor did not start after the delete was aborted")
	}
	e.StopTask(task.ID)
}

// SV-7: aborting a delete during settlement must clear the settling gate, or
// the task is wedged (workers skip claiming forever) until process restart.
func TestAbortDeleteClearsSettling(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "7102"
	e.markSettling(taskID)
	if !e.isSettling(taskID) {
		t.Fatal("fixture: settling not marked")
	}
	if !e.BeginDelete(taskID) {
		t.Fatal("fixture: BeginDelete was refused")
	}
	e.AbortDelete(taskID, false)
	if e.isSettling(taskID) {
		t.Fatal("settling still set after aborted delete; task wedged")
	}
}

// SV-15: SteerWork queues must be capped so a planner (or a stuck worker that
// never drains) cannot grow steerBox without bound.
func TestSteerWorkQueueIsCapped(t *testing.T) {
	e := NewEngine(nil)
	e.registerWork(7103, func(error) {})
	accepted := 0
	var lastErr error
	for i := 0; i < 64; i++ {
		if err := e.SteerWork(7103, fmt.Sprintf("correction %d", i)); err != nil {
			lastErr = err
			break
		}
		accepted++
	}
	if lastErr == nil {
		t.Fatalf("steer queue accepted %d messages with no cap", accepted)
	}
	if !strings.Contains(lastErr.Error(), "full") && !strings.Contains(lastErr.Error(), "cap") && !strings.Contains(lastErr.Error(), "too many") {
		t.Fatalf("cap error = %v, want a queue-full explanation", lastErr)
	}
}

// SV-16: nextPlannerRound must be atomic; concurrent increments must never
// hand out the same round number twice.
func TestNextPlannerRoundIsAtomic(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "7104"
	const n = 100
	barrier := make(chan struct{})
	results := make(chan int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-barrier
			results <- e.nextPlannerRound(taskID)
		}()
	}
	close(barrier)
	wg.Wait()
	close(results)
	seen := map[int]bool{}
	for r := range results {
		if seen[r] {
			t.Fatalf("planner round %d handed out twice", r)
		}
		seen[r] = true
	}
	if len(seen) != n {
		t.Fatalf("distinct rounds = %d, want %d", len(seen), n)
	}
}

// SV-16: EndLLMCall must never drive the counter negative or lose a concurrent
// BeginLLMCall increment to a store-0 race.
func TestEndLLMCallConcurrentBalance(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "7105"
	const workers = 16
	const perWorker = 200
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				e.BeginLLMCall(taskID)
				e.EndLLMCall(taskID)
				if got := e.ActiveLLMCalls(taskID); got < 0 {
					t.Errorf("active LLM calls went negative: %d", got)
					return
				}
			}
		}()
	}
	wg.Wait()
	if got := e.ActiveLLMCalls(taskID); got != 0 {
		t.Fatalf("active LLM calls = %d after balanced begin/end, want 0", got)
	}
	// Unbalanced ends must floor at zero, never negative.
	e.EndLLMCall(taskID)
	e.EndLLMCall(taskID)
	if got := e.ActiveLLMCalls(taskID); got != 0 {
		t.Fatalf("active LLM calls = %d after extra ends, want floored 0", got)
	}
}

// SV-9: a broadcaster drop (full subscriber buffer) must surface a resync
// signal so the SSE client refetches from the DB instead of silently
// missing activities.
func TestBroadcasterSignalsResyncOnDrop(t *testing.T) {
	b := NewBroadcaster()
	ch, unsub := b.Subscribe("7106")
	defer unsub()
	for i := 1; i <= 400; i++ {
		b.Publish("7106", db.Activity{ID: int64(i), Worker: "planner", Kind: "text"})
	}
	deadline := time.Now().Add(2 * time.Second)
	resync := false
drain:
	for time.Now().Before(deadline) {
		select {
		case a := <-ch:
			if a.Kind == "resync" {
				resync = true
				break drain
			}
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !resync {
		t.Fatal("no resync signal after subscriber buffer overflow; drops are silent")
	}
}

// SV-6: settlement must not run its final planner round / terminal CAS while
// workers are still in flight after a hard cancel. With a stuck worker it
// aborts, clears the settling gate, and leaves the inflight count untouched.
func TestSettleTaskAbortsWhenWorkersStuckAfterHardCancel(t *testing.T) {
	prevGrace, prevHard := settleDrainGrace, settleHardDrainWait
	settleDrainGrace = 30 * time.Millisecond
	settleHardDrainWait = 50 * time.Millisecond
	defer func() { settleDrainGrace, settleHardDrainWait = prevGrace, prevHard }()

	e := NewEngine(nil)
	task := &Task{ID: "7107", TimeoutSeconds: 600}
	atomic.StoreInt64(e.inflightCounter(task.ID), 1) // stuck worker, never drains

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan any, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- r
				return
			}
			done <- nil
		}()
		e.settleTask(ctx, task)
	}()
	select {
	case r := <-done:
		if r != nil {
			t.Fatalf("settleTask panicked instead of aborting: %v", r)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("settlement neither drained nor aborted with a stuck worker")
	}
	if e.isSettling(task.ID) {
		t.Fatal("settling left set after aborted settlement")
	}
	if got := e.inflightCount(task.ID); got != 1 {
		t.Fatalf("inflight = %d, want the stuck worker still counted as 1", got)
	}
	e.StopTask(task.ID)
}

// A: creation-time goal seeding must work for a task parked behind the
// admission Pause barrier (queued for a concurrency slot). execContextFor
// returns a cancelled context for paused tasks, which made
// seedGoalsAtCreation bail exactly in the queued case it exists for.
func TestCreationSeedContextIgnoresQueuePause(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "7109"
	e.Pause(taskID, errors.New("queued for admission"))
	s := &Server{engine: e, ctx: context.Background()}
	task := &Task{ID: taskID}
	if e.execContextFor(s.ctx, taskID).Err() == nil {
		t.Fatal("fixture: paused exec context unexpectedly live")
	}
	ctx, ok := s.creationSeedContext(task)
	if !ok || ctx.Err() != nil {
		t.Fatalf("creationSeedContext ok=%v ctx.Err=%v, want a live context despite the queue pause", ok, ctx.Err())
	}
}

// SV-5: goal/timeout/jump mutations go through the lifecycle lock; snapshots
// observe pairs atomically. Run with -race for the concurrency half.
func TestTaskLifecycleGuardedAccessors(t *testing.T) {
	task := &Task{ID: "7110"}
	task.setGoalText("prove IDOR")
	if got := task.goalText(); got != "prove IDOR" {
		t.Fatalf("goalText = %q, want prove IDOR", got)
	}
	if task.Goal != "prove IDOR" {
		t.Fatalf("backing field Goal = %q, want it kept in sync under the lock", task.Goal)
	}
	task.setTimeoutSeconds(600)
	if got := task.timeoutSeconds(); got != 600 {
		t.Fatalf("timeoutSeconds = %d, want 600", got)
	}
	task.updateLifecycle(func(s *taskLifecycleState) { s.JumpHost = "ssh user@bastion"; s.JumpPasswordEnc = "sealed" })
	host, enc := task.jumpSnapshot()
	if host != "ssh user@bastion" || enc != "sealed" {
		t.Fatalf("jumpSnapshot = %q/%q, want the pair together", host, enc)
	}
	snap := task.lifecycleSnapshot()
	if snap.Goal != "prove IDOR" || snap.TimeoutSeconds != 600 || snap.JumpHost != "ssh user@bastion" {
		t.Fatalf("snapshot = %+v, want goal/timeout/jump included", snap)
	}

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				task.setGoalText(fmt.Sprintf("goal-%d-%d", w, i))
				_ = task.goalText()
				task.setTimeoutSeconds(i)
				_ = task.timeoutSeconds()
				h, e := task.jumpSnapshot()
				if (h == "") != (e == "") {
					t.Errorf("torn jump pair observed: %q/%q", h, e)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

// SV-11: parallel trigger limits clamp to a sane range instead of unlimited.
func TestParallelTriggerLimitClamps(t *testing.T) {
	cases := map[int]int{0: 5, -3: 5, 1: 1, 3: 3, 20: 20, 100: 20, 1 << 30: 20}
	for in, want := range cases {
		if got := parallelTriggerLimit(in); got != want {
			t.Errorf("parallelTriggerLimit(%d) = %d, want %d", in, got, want)
		}
	}
}

// SV-11: the per-agent pending trigger queue is bounded; overflow fires are
// refused (and logged) rather than queued without limit.
func TestTriggerQueueCapDropsBeyondLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // pumpLocked must not launch runs in this unit test
	s := &Server{ctx: ctx, triggerQ: map[string][]triggeredRun{}, triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{}}
	cfg := triggerBehavior{runMode: "serial", mergeMode: "none", maxParallel: 5}
	accepted := 0
	for i := 0; i < maxQueuedTriggerRunsPerAgent+8; i++ {
		if s.enqueueTriggeredRun(triggeredRun{agentKey: "agent-x", title: "t"}, cfg) {
			accepted++
		}
	}
	if accepted != maxQueuedTriggerRunsPerAgent {
		t.Fatalf("accepted = %d, want the cap %d", accepted, maxQueuedTriggerRunsPerAgent)
	}
	if got := len(s.triggerQ["agent-x"]); got != maxQueuedTriggerRunsPerAgent {
		t.Fatalf("queued = %d, want %d", got, maxQueuedTriggerRunsPerAgent)
	}
}

// SV-4: StartTriggeredRun reports non-enqueue so the scheduler does not
// advance watermarks past fires that never happened.
func TestStartTriggeredRunReportsUnconfigured(t *testing.T) {
	s := &Server{m: &Manager{}}
	if s.StartTriggeredRun("agent-x", "title", "msg", 1, true, "", "") {
		t.Fatal("unconfigured server reported a successful enqueue")
	}
}

// SV-10: hunt memory is recorded only when this worker won the terminal CAS.
func TestShouldRecordHuntOutcomeOnlyWhenSettled(t *testing.T) {
	if shouldRecordHuntOutcome(true, "exhausted", agent.WriteCounts{}) != true {
		t.Fatal("settled exhausted with no findings must record")
	}
	if shouldRecordHuntOutcome(false, "exhausted", agent.WriteCounts{}) {
		t.Fatal("lost CAS must not record a failure outcome")
	}
	if shouldRecordHuntOutcome(true, "done", agent.WriteCounts{}) {
		t.Fatal("done outcomes are recorded from the finding, not here")
	}
	if shouldRecordHuntOutcome(true, "exhausted", agent.WriteCounts{Findings: 1}) {
		t.Fatal("a run that wrote findings must not record a failure")
	}
}

// XC-10: Server.New returns an error for an unloadable JWT key instead of
// log.Fatalf exiting the process.
func TestNewReturnsErrorOnBadKeyDir(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(keyFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Nil manager is fine here: the JWT key load is New's first step and
	// fails before the manager is ever dereferenced.
	srv, err := New(context.Background(), nil, t.TempDir(), t.TempDir(), keyFile)
	if err == nil {
		t.Fatal("New with a file as keyDir succeeded, want the JWT key error returned")
	}
	if srv != nil {
		t.Fatal("New returned a server alongside the error")
	}
	if !strings.Contains(err.Error(), "JWT key") {
		t.Fatalf("error = %v, want the JWT key failure", err)
	}
}
