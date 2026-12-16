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
	// Status change invalidates (packet includes status).
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if b2, err := d.RecordColdAcceptanceBinding(ctx, fid, "operator", "rebind for status test"); err != nil || !b2.Valid {
		t.Fatalf("rebind = %+v err=%v", b2, err)
	}
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	afterStatus, _ := d.GetColdAcceptanceBinding(ctx, fid)
	if afterStatus.Valid || afterStatus.EvidenceVersion != 0 || !afterStatus.Legacy {
		t.Fatalf("binding not cleared on status change: %+v", afterStatus)
	}
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='cold_acceptance_invalidated'`, fid).Scan(&events)
	if events != 2 {
		t.Fatalf("status invalidation event count = %d, want 2", events)
	}
	// Packet-affecting field edit (severity) invalidates too.
	if b3, err := d.RecordColdAcceptanceBinding(ctx, fid, "operator", "rebind for severity test"); err != nil || !b3.Valid {
		t.Fatalf("rebind severity = %+v err=%v", b3, err)
	}
	if _, err := d.SetFindingSeverity(fid, "medium"); err != nil {
		t.Fatal(err)
	}
	afterSev, _ := d.GetColdAcceptanceBinding(ctx, fid)
	if afterSev.Valid || afterSev.EvidenceVersion != 0 || !afterSev.Legacy {
		t.Fatalf("binding not cleared on severity change: %+v", afterSev)
	}
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='cold_acceptance_invalidated'`, fid).Scan(&events)
	if events != 3 {
		t.Fatalf("severity invalidation event count = %d, want 3", events)
	}
	// Critic downgrade clears a binding (severity and status both change).
	if b4, err := d.RecordColdAcceptanceBinding(ctx, fid, "operator", "rebind for critic test"); err != nil || !b4.Valid {
		t.Fatalf("rebind critic = %+v err=%v", b4, err)
	}
	if _, _, applied, err := d.ApplyCriticFindingTransition(ctx, fid, CriticVerdictDowngrade, "weaker evidence", "critic"); err != nil || !applied {
		t.Fatalf("critic downgrade applied=%v err=%v", applied, err)
	}
	afterCritic, _ := d.GetColdAcceptanceBinding(ctx, fid)
	if afterCritic.Valid || afterCritic.EvidenceVersion != 0 || !afterCritic.Legacy {
		t.Fatalf("binding not cleared on critic downgrade: %+v", afterCritic)
	}
	// T101 re-gate: with a deliverable (confirmed) finding, an evidence-version
	// bump moves it to needs_evidence and records a regate audit.
	fid2, err := d.AddFinding(task.ID, 0, "xss", "t101 regrade finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(fid2, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE findings SET report='## proof report' WHERE id=$1`, fid2); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid2, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO finding_cold_reviews(finding_id,role,verdict,summary) VALUES($1,'cold_triager','accepted','cold review')`, fid2); err != nil {
		t.Fatal(err)
	}
	if b5, err := d.RecordColdAcceptanceBinding(ctx, fid2, "operator", "bind for regrade"); err != nil || !b5.Valid {
		t.Fatalf("rebind regrade = %+v err=%v", b5, err)
	}
	tx3, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := bumpEvidenceVersionTx(tx3, fid2); err != nil {
		tx3.Rollback()
		t.Fatal(err)
	}
	if err := tx3.Commit(); err != nil {
		t.Fatal(err)
	}
	f2, err := d.GetFinding(fid2)
	if err != nil {
		t.Fatal(err)
	}
	if f2.Status != FindingNeedsEvidence {
		t.Fatalf("deliverable finding after evidence bump status = %q, want needs_evidence", f2.Status)
	}
	var regated int
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM rsi_audit_log WHERE action='finding.cold_acceptance.regated' AND object_kind='finding' AND object_id=$1`, itoa64(fid2)).Scan(&regated)
	if regated != 1 {
		t.Fatalf("regate audit count = %d, want 1", regated)
	}
	var statusEvents int
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='status_change' AND to_status=$2`, fid2, FindingNeedsEvidence).Scan(&statusEvents)
	if statusEvents != 1 {
		t.Fatalf("regrade status event count = %d, want 1", statusEvents)
	}
}
