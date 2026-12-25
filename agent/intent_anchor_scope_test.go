package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// TestAddIntentRejectsForeignAssetIDs replays the scope-contamination incident at
// the decision point: the planner wrote intents whose asset_ids pointed at assets
// belonging to other tasks (AIG / Visa). The worker does not re-check anchors, so
// accepting such an intent is equivalent to probing a foreign host. The intent must
// be rejected and no scope row may be created for the foreign host.
func TestAddIntentRejectsForeignAssetIDs(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	as := d.Assets()
	task, err := d.CreateTask("anchor scope replay", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_scope WHERE task_id=$1`, task.ID) })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_scope_audit WHERE task_id=$1`, task.ID) })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	if _, err := as.AddAgentScope(task.ID, "root_domain", "anchor-own.invalid", "incident replay", "manual"); err != nil {
		t.Fatalf("declare own scope: %v", err)
	}

	ownID, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "api.anchor-own.invalid"})
	if err != nil {
		t.Fatalf("upsert own asset: %v", err)
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{ownID}) })
	foreignID, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "www-472.aig.invalid"})
	if err != nil {
		t.Fatalf("upsert foreign asset: %v", err)
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{foreignID}) })

	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(as, d.Companies())

	raws := func(id int64) []json.RawMessage {
		b, _ := json.Marshal(id)
		return []json.RawMessage{b}
	}
	if _, _, err := tools.addOneIntent(intentItem{
		Summary:    "probe the foreign asset copied from another task",
		AssetIDs:   raws(foreignID),
		Experiment: defaultExperimentRaw(),
	}); err == nil {
		t.Fatal("add_intent accepted a foreign asset id; the worker would have probed it")
	} else if !strings.Contains(err.Error(), "outside this task's authorized scope") {
		t.Fatalf("rejection must name the scope rule, got: %v", err)
	}

	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatalf("list scope: %v", err)
	}
	for _, r := range rows {
		if r.Domain == "www-472.aig.invalid" {
			t.Fatalf("rejected intent still widened the task scope: %+v", r)
		}
	}

	// The task's own asset is still accepted, so the guard is not a blanket denial.
	intentID, _, err := tools.addOneIntent(intentItem{
		Summary:    "test the asset this task actually owns",
		AssetIDs:   raws(ownID),
		Experiment: defaultExperimentRaw(),
	})
	if err != nil {
		t.Fatalf("own asset rejected: %v", err)
	}
	if intentID <= 0 {
		t.Fatalf("own intent id = %d", intentID)
	}
}
