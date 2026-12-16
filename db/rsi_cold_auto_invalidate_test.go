package db

import (
	"context"
	"testing"
)

func TestT101AutomaticColdBindingInvalidationOnEvidenceChange(t *testing.T) {
	d := openScratchDB(t, "_rsi_t101_cold_it")
	ctx := context.Background()
	task, err := d.CreateTask("t101 task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "t101 finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO finding_cold_reviews(finding_id,role,verdict,summary) VALUES($1,'cold_triager','accepted','cold review')`, fid); err != nil {
		t.Fatal(err)
	}
	b, err := d.RecordColdAcceptanceBinding(ctx, fid, "operator", "bind")
	if err != nil || !b.Valid {
		t.Fatalf("bind = %+v err=%v", b, err)
	}
	// Evidence-version bump (traffic/evidence mutation path) clears the binding,
	// writes an event and audit, inside the same transaction.
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := bumpEvidenceVersionTx(tx, fid); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	after, err := d.GetColdAcceptanceBinding(ctx, fid)
	if err != nil {
		t.Fatal(err)
	}
	if after.Valid || after.EvidenceVersion != 0 || after.PacketHash != "" || after.AcceptedAt != nil || !after.Legacy {
		t.Fatalf("binding not automatically cleared on evidence bump: %+v", after)
	}
	var events, audits int
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='cold_acceptance_invalidated'`, fid).Scan(&events)
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM rsi_audit_log WHERE action='finding.cold_acceptance.invalidated' AND object_kind='finding' AND object_id=$1`, itoa64(fid)).Scan(&audits)
	if events != 1 || audits != 1 {
		t.Fatalf("invalidation event/audit counts = %d/%d, want 1/1", events, audits)
	}
	// Unbound findings: further evidence bumps are no-ops (no duplicate event/audit).
	tx2, _ := d.BeginTx(ctx, nil)
	if err := bumpEvidenceVersionTx(tx2, fid); err != nil {
		tx2.Rollback()
		t.Fatal(err)
	}
	_ = tx2.Commit()
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='cold_acceptance_invalidated'`, fid).Scan(&events)
	if events != 1 {
		t.Fatalf("unbound evidence bump added event: %d", events)
	}
}
