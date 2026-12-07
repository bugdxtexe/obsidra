package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"obsidra/agent"
	pgdb "obsidra/db"
)

// Regression: the server-level ToolResolve injection used to hand a task-bound agent the
// global taskID=0 copy of a domain tool (list_untested_assets then failed with "needs task
// context"), and it re-injected coverage-only tools even when the task had coverage off.
// The task ToolSet must win over the server registry, and the task's coverage switch must
// be honored by the injection path.
func TestToolResolveInjectsTaskBoundInstancesAndHonorsCoverage(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	priorResolve := agent.CurrentToolResolve()
	t.Cleanup(func() { agent.SetToolResolve(priorResolve) })
	wireToolsWithAccounts(m)

	resolve := agent.CurrentToolResolve()

	// A coverage-off task: injection must not re-add list_untested_assets.
	// The tool is seeded to ["mainagent","planner"] (its only consumers: MainAgentTools
	// and PlannerTools; prove_goal's coverage hint addresses the planner), so resolve
	// as the planner — a worker is never bound and would pass vacuously.
	enabled := false
	taskOff, err := m.CreateTaskWithOptions("coverage off task", "test", pgdb.TaskCreateOptions{CoverageEnabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	offID, _ := strconv.ParseInt(taskOff.ID, 10, 64)
	ctxOff := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: offID, ExplorationID: taskOff.ExpID, IntentID: 1})
	for _, tool := range resolve(ctxOff, "planner", nil) {
		if tool.Name() == "list_untested_assets" {
			t.Fatal("list_untested_assets was injected into a coverage-off task")
		}
	}

	// A coverage-on task: injection must hand the task-bound instance (taskID > 0),
	// so calling it returns data, not "needs task context".
	taskOn, err := m.CreateTaskWithOptions("coverage on task", "test", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	onID, _ := strconv.ParseInt(taskOn.ID, 10, 64)
	ctxOn := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: onID, ExplorationID: taskOn.ExpID, IntentID: 1})
	var luaFound bool
	for _, tool := range resolve(ctxOn, "planner", nil) {
		if tool.Name() != "list_untested_assets" {
			continue
		}
		luaFound = true
		res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
		if err != nil {
			t.Fatalf("task-bound list_untested_assets errored: %v", err)
		}
		var text string
		for _, blk := range res.Content {
			text += blk.Text
		}
		if strings.Contains(text, "needs task context") {
			t.Fatalf("injected list_untested_assets is the taskID=0 server copy: %s", text)
		}
	}
	if !luaFound {
		t.Fatal("list_untested_assets was not injected for a coverage-on task")
	}
}
