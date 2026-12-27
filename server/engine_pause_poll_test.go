package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"obsidra/agent"
)

// A paused task's workerLoop must not call the agent resolver: the production
// resolver is DB-backed (taskRuntimeAvailable -> agentBindingProvider ->
// effectiveProfileForAgent -> GetAgentByKey), and a paused worker calling it
// once per second per worker goroutine is what turned 38 paused tasks into
// ~200 agents queries/s and a saturated CPU. Pause is an in-memory check and
// must be evaluated before any resolver call.
func TestPausedWorkerLoopDoesNotResolveAgents(t *testing.T) {
	e := NewEngine(nil)
	var calls atomic.Int64
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		calls.Add(1)
		return nil, nil
	})
	task := &Task{ID: "paused-poll-test"}
	e.Pause(task.ID, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.workerLoop(ctx, task, "work#1")
	}()
	time.Sleep(150 * time.Millisecond)
	cancel()
	<-done

	if n := calls.Load(); n != 0 {
		t.Fatalf("paused workerLoop resolved agents %d time(s) in 150ms; want 0", n)
	}
}

// Resuming a paused task must still let its worker loop resolve agents and
// continue (the pause check is a guard, not a one-way exit).
func TestResumedWorkerLoopResolvesAgents(t *testing.T) {
	e := NewEngine(nil)
	var calls atomic.Int64
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		calls.Add(1)
		return nil, nil
	})
	task := &Task{ID: "resumed-poll-test"}
	e.Pause(task.ID, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.workerLoop(ctx, task, "work#1")
	}()
	defer func() {
		cancel()
		<-done
	}()

	time.Sleep(100 * time.Millisecond)
	if n := calls.Load(); n != 0 {
		t.Fatalf("paused workerLoop resolved agents %d time(s) before resume; want 0", n)
	}

	e.Resume(task)
	deadline := time.Now().Add(3 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if calls.Load() == 0 {
		t.Fatal("resumed workerLoop never resolved agents within 3s")
	}
}
