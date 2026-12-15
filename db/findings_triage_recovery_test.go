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
	pausedTask, err := d.CreateTask("triage recovery paused task", "recover paused", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(pausedTask.ID, true); err != nil {
		t.Fatal(err)
	}
	pausedNode, err := d.Exploration(pausedTask.ExplorationID).AddNode(KindFact, map[string]any{"summary": "paused recovery probe"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.Exec(`DELETE FROM findings WHERE task_id IN ($1,$2)`, task.ID, pausedTask.ID)
		d.Exec(`DELETE FROM tasks WHERE id=$1`, pausedTask.ID)
	})
	insert := func(taskID, node int64, status string, age time.Duration) int64 {
		t.Helper()
		var id int64
		q := fmt.Sprintf(`INSERT INTO findings(task_id, node_id, vulnclass, name, severity, summary, evidence, worker, status, created_at)
VALUES($1, $2, 'idor', 'recovery probe', 'high', 's', 'e', 'test', $3, now() - interval '%d seconds') RETURNING id`, int(age.Seconds()))
		if err := d.QueryRow(q, taskID, node, status).Scan(&id); err != nil {
			t.Fatalf("insert finding: %v", err)
		}
		return id
	}
	inWindow := insert(task.ID, nodeID, "pending", 20*time.Minute)
	insert(task.ID, nodeID, "confirmed", 20*time.Minute)
	insert(task.ID, nodeID, "pending", 5*time.Hour)
	// A user-paused task must not get a new automatic triage run (it cannot
	// act on the verdict and the spend is pure background burn).
	insert(pausedTask.ID, pausedNode, "pending", 20*time.Minute)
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

func TestMarkStuckPendingFindingNeedsReview(t *testing.T) {
	d := openSchemaTestDB(t)
	task, err := d.CreateTask("stuck triage task", "escalation", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	fid, err := d.AddFinding(task.ID, 0, "idor", "stuck pending probe", "high", "s", "e", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM findings WHERE id=$1`, fid) })

	ok, err := d.MarkStuckPendingFindingNeedsReview(fid, "recovery attempts exhausted")
	if err != nil || !ok {
		t.Fatalf("escalation ok=%v err=%v", ok, err)
	}
	var status, actor, reason string
	var triageAt *time.Time
	if err := d.QueryRow(`SELECT status,COALESCE(triage_actor,''),COALESCE(acceptance_reason,''),triage_at FROM findings WHERE id=$1`, fid).
		Scan(&status, &actor, &reason, &triageAt); err != nil {
		t.Fatal(err)
	}
	if status != FindingNeedsReview || actor != "scheduler" || triageAt == nil || reason != "recovery attempts exhausted" {
		t.Fatalf("escalated finding status=%q actor=%q at=%v reason=%q", status, actor, triageAt, reason)
	}
	events, err := d.FindingEvents(fid, 10)
	if err != nil || len(events) == 0 {
		t.Fatalf("events = %v err=%v", events, err)
	}
	found := false
	for _, ev := range events {
		if ev.Kind == "triage" && ev.Actor == "scheduler" && ev.FromStatus == FindingPending && ev.ToStatus == FindingNeedsReview {
			found = true
		}
	}
	if !found {
		t.Fatalf("scheduler escalation event missing: %+v", events)
	}
	// Second call loses safely: the finding is no longer pending.
	if ok, err := d.MarkStuckPendingFindingNeedsReview(fid, "again"); err != nil || ok {
		t.Fatalf("second escalation ok=%v err=%v, want false", ok, err)
	}
	// The pending recovery query no longer returns it.
	if rows, err := d.PendingFindingsForTriageRecovery(time.Minute, 30*24*time.Hour, 50); err != nil {
		t.Fatal(err)
	} else {
		for _, r := range rows {
			if r.FindingID == fid {
				t.Fatalf("escalated finding still selectable for pending recovery")
			}
		}
	}
}
