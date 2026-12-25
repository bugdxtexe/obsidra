package server

import (
	"context"
	"log"

	"obsidra/agent"
)

// snapshotAppResearchState runs the deterministic app-family memory snapshot
// when a task reaches a terminal status. It is best-effort and never changes
// the task outcome.
func (m *Manager) snapshotAppResearchState(taskID int64) {
	if m == nil || m.pg == nil || taskID <= 0 {
		return
	}
	if err := agent.CaptureAppResearchStateForTask(context.Background(), m.pg, taskID); err != nil {
		log.Printf("[app-memory] end-of-task snapshot for task %d failed: %v", taskID, err)
	}
}
