package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A saved dreamer batch is a display artifact: it must not enter the task
// graph or the facts/overview inputs a planner or worker would see. Only a
// published pass (server writebacks, "on" mode) promotes candidates, and
// that path is covered in db's dreamer tests.
func TestDreamerCandidatesDoNotEnterTaskInputs(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("memory display fixture", "review records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	before, err := store.Nodes(100)
	if err != nil {
		t.Fatal(err)
	}
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[{"kind":"candidate_fact","text":"DISPLAY_ONLY_MARKER"}]}`, task.ID))
	if ok, err := d.SaveDreamerBatch(context.Background(), task.ID, strings.Repeat("d", 64), payload); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if rows, _, err := d.DreamerBatches(context.Background(), task.ID, 0, 10); err != nil || len(rows) != 1 {
		t.Fatal("display artifact missing", err)
	}
	after, err := store.Nodes(100)
	if err != nil || len(before) != len(after) {
		t.Fatal("candidate changed the task graph", err)
	}
	for _, tool := range []struct {
		name string
		call func() any
	}{
		{"list_facts", func() any { return callReadJSON(t, tools.listFacts(), `{}`) }},
		{"graph_overview", func() any { return callReadJSON(t, tools.graphOverview(), `{}`) }},
	} {
		raw, err := json.Marshal(tool.call())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "DISPLAY_ONLY_MARKER") {
			t.Fatalf("%s contains display artifact: %s", tool.name, raw)
		}
	}
}
