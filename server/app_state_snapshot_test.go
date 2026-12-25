package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"obsidra/db"
)

func TestFinishTerminalAppSnapshotStopsOpenIntentsBeforeCapture(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatal("finding has no task")
	}
	task, ok := s.m.Task(fmt.Sprint(*finding.TaskID))
	if !ok || task == nil {
		t.Fatal("live task handle missing")
	}
	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{
		"summary": "leftover queued direction that must not enter app memory",
	}, 5, "open", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.m.finishTerminalAppSnapshot(task.ID, "task completed: test cleanup")
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "stopped" {
		t.Fatalf("open intent state after terminal cleanup = %+v err=%v, want stopped", node, err)
	}
	s.m.snapshotWG.Wait()
	var raw []byte
	if err := s.m.pg.QueryRow(`SELECT state FROM app_research_states WHERE last_task_id=$1`, *finding.TaskID).Scan(&raw); err != nil {
		t.Fatalf("app research snapshot was not persisted: %v", err)
	}
	var st db.AppResearchState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Frontier) != 0 {
		t.Fatalf("terminal snapshot kept stopped intents in frontier: %v", st.Frontier)
	}
}

func TestSnapshotAppResearchStateIsAsyncAndBounded(t *testing.T) {
	oldTimeout, oldCapture := appResearchSnapshotTimeout, appResearchSnapshotCapture
	t.Cleanup(func() {
		appResearchSnapshotTimeout = oldTimeout
		appResearchSnapshotCapture = oldCapture
	})
	appResearchSnapshotTimeout = 60 * time.Millisecond
	called := make(chan bool, 1)
	finished := make(chan error, 1)
	appResearchSnapshotCapture = func(ctx context.Context, _ *db.DB, _ int64) error {
		_, hasDeadline := ctx.Deadline()
		called <- hasDeadline
		<-ctx.Done()
		finished <- ctx.Err()
		return ctx.Err()
	}
	f := newAPIFixture(t)
	m := &Manager{pg: f.pg}
	start := time.Now()
	m.snapshotAppResearchState(424242)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("snapshotAppResearchState blocked caller for %s; want async", elapsed)
	}
	select {
	case hasDeadline := <-called:
		if !hasDeadline {
			t.Fatal("snapshot capture context has no deadline")
		}
	case <-time.After(time.Second):
		t.Fatal("snapshot goroutine did not start")
	}
	select {
	case err := <-finished:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("bounded snapshot context err = %v, want DeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("snapshot context was not bounded")
	}
	m.snapshotWG.Wait()
}
