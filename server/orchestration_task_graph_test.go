package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

func TestGetTaskGraphDelegatesTaskIDAndCoverageFlag(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatalf("finding task: %+v err=%v", finding, err)
	}
	taskID := *finding.TaskID
	task, ok := s.m.Task(fmt.Sprint(taskID))
	if !ok || task == nil {
		t.Fatal("live task handle missing")
	}
	if _, err := s.m.Assets().AddAgentScope(taskID, "subdomain", "api.example.test", "regression fixture", "manual"); err != nil {
		t.Fatalf("add task scope: %v", err)
	}
	ctx := context.Background()
	raw := workflowCall(t, ctx, s.toolGetTaskGraph(), map[string]any{"task_id": task.ID}, false)
	var graph map[string]any
	if err := json.Unmarshal([]byte(raw), &graph); err != nil {
		t.Fatalf("graph JSON: %v (%s)", err, raw)
	}
	scope, ok := graph["task_scope"].(map[string]any)
	if !ok || scope["total"] != float64(1) {
		t.Fatalf("delegated graph lacks task-scoped task_scope block: %v", graph["task_scope"])
	}
	coverage, ok := graph["coverage"].(map[string]any)
	if !ok {
		t.Fatalf("delegated graph lacks task-scoped coverage block: %v", graph)
	}
	if _, ok := coverage["scope"]; !ok {
		t.Fatalf("coverage block lacks expanded task scope: %v", coverage)
	}

	// The task's coverage switch must be honored by the delegated ToolSet too.
	if _, err := s.m.pg.Exec(`UPDATE tasks SET coverage_enabled=false WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	raw = workflowCall(t, ctx, s.toolGetTaskGraph(), map[string]any{"task_id": task.ID}, false)
	graph = nil
	if err := json.Unmarshal([]byte(raw), &graph); err != nil {
		t.Fatalf("graph JSON after coverage off: %v (%s)", err, raw)
	}
	if coverage, ok := graph["coverage"].(map[string]any); ok {
		if _, exists := coverage["scope"]; exists {
			t.Fatalf("coverage-disabled graph still exposes coverage scope: %v", coverage)
		}
	}
}
