package db

import (
	"fmt"
	"testing"
	"time"
)

// TestPendingFindingsForTriageRecoverySelectsOrphans: only findings that are still
// pending, attached to a live task, and inside the recovery age window may be
// retried; triaged rows and rows outside the window must not fire a new triage run.
func TestPendingFindingsForTriageRecoverySelectsOrphans(t *testing.T) {
	d := openSchemaTestDB(t)
	task, err := d.CreateTask("triage recovery task", "recover interrupted triage", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	nodeID, err := d.Exploration(task.ExplorationID).AddNode(KindFact, map[string]any{"summary": "recovery probe"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	insert := func(status string, age time.Duration) int64 {
		t.Helper()
		var id int64
		q := fmt.Sprintf(`INSERT INTO findings(task_id, node_id, vulnclass, name, severity, summary, evidence, worker, status, created_at)
VALUES($1, $2, 'idor', 'recovery probe', 'high', 's', 'e', 'test', $3, now() - interval '%d seconds') RETURNING id`, int(age.Seconds()))
		if err := d.QueryRow(q, task.ID, nodeID, status).Scan(&id); err != nil {
			t.Fatalf("insert finding: %v", err)
		}
		return id
	}
	inWindow := insert("pending", 20*time.Minute)
	insert("confirmed", 20*time.Minute)
	insert("pending", 5*time.Hour)
	t.Cleanup(func() { d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID) })

	got, err := d.PendingFindingsForTriageRecovery(15*time.Minute, 3*time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].FindingID != inWindow || got[0].TaskID != task.ID {
		t.Fatalf("recovery selection = %+v, want only the pending in-window finding %d", got, inWindow)
	}
	if got[0].TaskDesc != "triage recovery task" {
		t.Fatalf("task context missing: %+v", got[0])
	}
}
