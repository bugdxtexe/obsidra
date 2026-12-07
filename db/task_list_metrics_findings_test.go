package db

import (
	"testing"
)

// TestTaskListMetricsFindingsOnlyConfirmed: the task list/detail findings
// histogram is a confirmed-findings count, not a raw findings count. An
// untriaged (pending) or dismissed finding must not inflate the badge; only
// status='confirmed' rows count. See DeliverableFindingStatus for why an
// untriaged claim is not evidence.
func TestTaskListMetricsFindingsOnlyConfirmed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("task-list-metrics-findings", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	seed := []struct{ severity, status string }{
		{"critical", "pending"},      // untriaged: must not count
		{"high", "in_progress"},      // untriaged: must not count
		{"high", "confirmed"},        // counts
		{"critical", "confirmed"},    // counts
		{"low", "confirmed"},         // counts
		{"medium", "resolved"},       // resolution is not confirmation here
		{"medium", "false_positive"}, // dismissed: must not count
	}
	for _, s := range seed {
		if _, err := d.Exec(`INSERT INTO findings(task_id, vulnclass, severity, summary, worker, status)
VALUES($1, 'idor', $2, 'seed', 'worker', $3)`, task.ID, s.severity, s.status); err != nil {
			t.Fatal(err)
		}
	}

	all, err := d.TaskListMetricsAll()
	if err != nil {
		t.Fatal(err)
	}
	metrics, ok := all[task.ExplorationID]
	if !ok {
		t.Fatalf("metrics for exploration %d missing", task.ExplorationID)
	}
	got := metrics.Findings
	want := FindingSeverityCounts{Critical: 1, High: 1, Medium: 0, Low: 1}
	if got != want {
		t.Fatalf("findings histogram = %+v, want %+v (only status='confirmed' rows)", got, want)
	}
}
