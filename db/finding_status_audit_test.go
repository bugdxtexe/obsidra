package db

import (
	"context"
	"strings"
	"testing"
)

// TestSetFindingStatusAuditEventIsAtomic: the finding_events row that records a
// triage status change is part of the evidence chain, so the status update and
// its audit event must commit together or not at all. A failed event insert
// must refuse the transition (and roll the status back), never leave a status
// change with no audit trail.
func TestSetFindingStatusAuditEventIsAtomic(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("finding-status-audit-atomic", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	var fid int64
	if err := d.QueryRow(`INSERT INTO findings(task_id, vulnclass, severity, summary, worker, status)
VALUES($1,'idor','high','audit atomic seed','worker','pending') RETURNING id`, task.ID).Scan(&fid); err != nil {
		t.Fatal(err)
	}

	// Break the audit sink: the event insert inside the transaction will fail.
	if _, err := d.Exec(`ALTER TABLE findings_events RENAME TO findings_events_audit_atomic_broken`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`ALTER TABLE findings_events_audit_atomic_broken RENAME TO findings_events`) })

	_, _, _, err = d.SetFindingStatusWithNotify(context.Background(), fid, FindingFalsePositive)
	if err == nil {
		t.Fatal("status change must be refused when its audit event cannot be written")
	}
	if !strings.Contains(err.Error(), "findings_events_audit_atomic_broken") && !strings.Contains(err.Error(), "findings_events") {
		t.Fatalf("error should name the broken audit sink, got: %v", err)
	}

	var status string
	if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != FindingPending {
		t.Fatalf("status = %q after refused transition, want %q (rollback)", status, FindingPending)
	}
}
