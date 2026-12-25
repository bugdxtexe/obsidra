package server

import (
	"context"
	"log"
	"strconv"
	"strings"
	"time"

	"obsidra/agent"
	"obsidra/db"
)

// appResearchSnapshotTimeout bounds the best-effort end-of-task app-memory
// snapshot. Tests may shorten it.
var appResearchSnapshotTimeout = 30 * time.Second

// appResearchSnapshotCapture is a test seam for the deterministic snapshot.
var appResearchSnapshotCapture = func(ctx context.Context, pg *db.DB, taskID int64) error {
	return agent.CaptureAppResearchStateForTask(ctx, pg, taskID)
}

// finishTerminalAppSnapshot stops any intents still open on the now-terminal
// task, then schedules the app-family snapshot asynchronously. Stopping open
// intents first ensures the captured Frontier does not retain work from a
// completed task. It must be called without taskStateMu held.
func (m *Manager) finishTerminalAppSnapshot(taskID, stopReason string) {
	if m == nil || m.pg == nil || strings.TrimSpace(taskID) == "" {
		return
	}
	n, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || n <= 0 {
		return
	}
	reason := strings.TrimSpace(stopReason)
	if reason == "" {
		reason = "task reached terminal status"
	}
	var expID int64
	m.mu.RLock()
	if t := m.tasks[taskID]; t != nil && t.Store != nil {
		expID = t.Store.ID()
	}
	m.mu.RUnlock()
	if expID <= 0 {
		if pt, gerr := m.pg.GetTask(n); gerr == nil && pt != nil {
			expID = pt.ExplorationID
		}
	}
	if expID > 0 {
		if stopped, serr := m.pg.Exploration(expID).StopOpenIntents(reason); serr != nil {
			log.Printf("[app-memory] task %d: stop open intents before snapshot failed: %v", n, serr)
		} else if stopped > 0 {
			log.Printf("[app-memory] task %d: stopped %d leftover open intent(s) before snapshot", n, stopped)
		}
	}
	m.snapshotAppResearchState(n)
}

// snapshotAppResearchState runs the deterministic app-family memory snapshot
// asynchronously with a bounded context. It is best-effort and never changes
// the task outcome or blocks lifecycle/status operations.
func (m *Manager) snapshotAppResearchState(taskID int64) {
	if m == nil || m.pg == nil || taskID <= 0 {
		return
	}
	m.snapshotMu.Lock()
	if m.snapshotClosed {
		m.snapshotMu.Unlock()
		return
	}
	m.snapshotWG.Add(1)
	m.snapshotMu.Unlock()
	go func() {
		defer m.snapshotWG.Done()
		ctx, cancel := context.WithTimeout(context.Background(), appResearchSnapshotTimeout)
		defer cancel()
		if err := appResearchSnapshotCapture(ctx, m.pg, taskID); err != nil {
			log.Printf("[app-memory] end-of-task snapshot for task %d failed: %v", taskID, err)
		}
	}()
}
