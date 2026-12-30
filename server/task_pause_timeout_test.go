package server

import (
	"context"
	"testing"
	"time"

	"obsidra/agent"
)

// A paused task's timeout clock must be frozen. The deadline coordinator used
// to settle on the absolute deadline even while paused, so a task paused for
// hours could run its final planner round and become terminal in the background.
func TestPausedTaskDoesNotEnterTimeoutSettlement(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	task, err := m.CreateTask("paused timeout guard", "stay paused", nil, 3600, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	past := time.Now().Add(-time.Minute)
	if _, err := m.PG().Exec(`UPDATE tasks SET deadline_at=$2 WHERE id=$1`, id, past); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(s *taskLifecycleState) { s.DeadlineAt = past.Unix() })

	e := NewEngine(m)
	e.Pause(task.ID, agent.AbortPausedByUser)
	e.deadline.Store(task.ID, past.Unix())

	prevInterval := finalPlannerWaitInterval
	finalPlannerWaitInterval = time.Millisecond
	defer func() { finalPlannerWaitInterval = prevInterval }()

	e.settleTask(context.Background(), task)

	if got := m.TaskStatus(task.ID); got == "timeout" || got == "done" || got == "failed" {
		t.Fatalf("paused task settled as %q at its timeout deadline; want non-terminal", got)
	}
	if !e.IsPaused(task.ID) {
		t.Fatal("pause flag was cleared by timeout settlement")
	}
	if e.isSettling(task.ID) {
		t.Fatal("paused task retained the settling gate")
	}
}

// The timer loop itself must wait while paused; otherwise the coordinator would
// run its settlement path even though settleTask's entry guard rejects it.
func TestDeadlineCoordinatorWaitsWhilePaused(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	task, err := m.CreateTask("paused coordinator", "wait for resume", nil, 3600, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	past := time.Now().Add(-time.Minute)
	if _, err := m.PG().Exec(`UPDATE tasks SET deadline_at=$2 WHERE id=$1`, id, past); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(s *taskLifecycleState) { s.DeadlineAt = past.Unix() })

	e := NewEngine(m)
	e.Pause(task.ID, agent.AbortPausedByUser)
	e.deadline.Store(task.ID, past.Unix())
	prevInterval := finalPlannerWaitInterval
	finalPlannerWaitInterval = time.Millisecond
	defer func() { finalPlannerWaitInterval = prevInterval }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.deadlineCoordinator(ctx, task)
	}()
	time.Sleep(150 * time.Millisecond)
	if got := m.TaskStatus(task.ID); got == "timeout" || got == "done" || got == "failed" {
		cancel()
		<-done
		t.Fatalf("deadline coordinator settled paused task as %q", got)
	}
	if e.isSettling(task.ID) {
		cancel()
		<-done
		t.Fatal("deadline coordinator marked paused task settling")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("deadline coordinator did not stop after cancellation")
	}
}

// Resuming a paused task must restore the remaining timeout budget. The pause
// duration is persisted in paused_at; ApplyTaskAdmission shifts deadline_at by
// that duration and the Engine must pick up the new deadline for its coordinator.
func TestResumeExtendsDeadlineByPausedDuration(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	task, err := m.CreateTask("resume timeout clock", "resume with the same budget", nil, 3600, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	oldDeadline := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	if _, err := m.PG().Exec(`UPDATE tasks SET deadline_at=$2 WHERE id=$1`, id, oldDeadline); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(s *taskLifecycleState) { s.DeadlineAt = oldDeadline.Unix() })

	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	pausedAt := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)
	if _, err := m.PG().Exec(`UPDATE tasks SET paused_at=$2 WHERE id=$1`, id, pausedAt); err != nil {
		t.Fatal(err)
	}

	s := newAdmissionTestServer(m, nil)
	s.engine.Pause(task.ID, agent.AbortPausedByUser)
	s.engine.deadline.Store(task.ID, oldDeadline.Unix())
	if _, err := s.admitPausedTask(task); err != nil {
		t.Fatalf("resume paused task: %v", err)
	}

	var gotDeadline time.Time
	var paused bool
	var pausedAtDB *time.Time
	if err := m.PG().QueryRow(`SELECT deadline_at, paused, paused_at FROM tasks WHERE id=$1`, id).
		Scan(&gotDeadline, &paused, &pausedAtDB); err != nil {
		t.Fatal(err)
	}
	want := oldDeadline.Add(time.Since(pausedAt))
	if diff := gotDeadline.Sub(want); diff < -5*time.Second || diff > 5*time.Second {
		t.Fatalf("resumed deadline = %s, want about %s (pause duration ~10m, diff %s)", gotDeadline, want, diff)
	}
	if paused || pausedAtDB != nil {
		t.Fatalf("resume left paused=%v paused_at=%v", paused, pausedAtDB)
	}
	if snap := task.lifecycleSnapshot(); snap.DeadlineAt != gotDeadline.Unix() {
		t.Fatalf("manager deadline = %d, DB deadline = %d", snap.DeadlineAt, gotDeadline.Unix())
	}
	if raw, ok := s.engine.deadline.Load(task.ID); !ok || raw.(int64) != gotDeadline.Unix() {
		t.Fatalf("engine deadline = %v (ok=%v), want %d", raw, ok, gotDeadline.Unix())
	}
}
