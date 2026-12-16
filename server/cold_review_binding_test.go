package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"obsidra/db"
)

func TestColdReviewAcceptanceBindingAndInvalidation(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	task, err := pg.CreateTask("cold binding task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "cold binding finding", "high", "summary", "evidence body", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })

	// Without a cold review, binding is refused (fail-closed) and GET flags legacy_unbound.
	if _, err := pg.RecordColdAcceptanceBinding(ctx, fid, "operator", "no cold review"); !errors.Is(err, db.ErrCriticInvalid) {
		t.Fatalf("binding without cold review err = %v", err)
	}
	rec := rsiMemoryCall(s.rsiFindingAcceptance, http.MethodGet, fmt.Sprintf("/api/rsi/findings/%d/acceptance", fid), "", map[string]string{"id": fmt.Sprint(fid)})
	if rec.Code != http.StatusOK || rec.Body.String() == "" {
		t.Fatalf("acceptance unbound = %d", rec.Code)
	}
	b, err := pg.GetColdAcceptanceBinding(ctx, fid)
	if err != nil || !b.Legacy || b.Valid || b.EvidenceVersion != 0 {
		t.Fatalf("unbound binding = %+v err=%v", b, err)
	}
	// A cold review enables binding to the current evidence version + packet hash.
	if _, err := pg.ExecContext(ctx, `INSERT INTO finding_cold_reviews(finding_id,role,verdict,summary) VALUES($1,'cold_triager','accepted','cold read passed')`, fid); err != nil {
		t.Fatal(err)
	}
	bound, err := pg.RecordColdAcceptanceBinding(ctx, fid, "operator", "accepted after cold read")
	if err != nil || !bound.Valid || bound.Legacy || bound.EvidenceVersion != 0 || bound.PacketHash == "" || bound.AcceptedAt == nil {
		t.Fatalf("bound binding = %+v err=%v", bound, err)
	}
	hash, ev, err := pg.ColdAcceptancePacketHash(ctx, fid)
	if err != nil || hash != bound.PacketHash || ev != 0 {
		t.Fatalf("packet hash = %q ev=%d err=%v", hash, ev, err)
	}
	// Evidence change invalidates: accepted version no longer matches current.
	if _, err := pg.ExecContext(ctx, `UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	invalid, err := pg.GetColdAcceptanceBinding(ctx, fid)
	if err != nil || invalid.Valid || invalid.Reason != "evidence_version_changed" || invalid.CurrentEvidenceVersion != 1 || invalid.Legacy {
		t.Fatalf("after evidence bump = %+v err=%v", invalid, err)
	}
	// Packet hash change (same evidence version, report changed) also invalidates.
	if _, err := pg.ExecContext(ctx, `UPDATE findings SET evidence_version=0, report='changed report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	invalid2, err := pg.GetColdAcceptanceBinding(ctx, fid)
	if err != nil || invalid2.Valid || invalid2.Reason != "packet_hash_changed" {
		t.Fatalf("after packet change = %+v err=%v", invalid2, err)
	}
	// Explicit invalidation clears the binding, retains audit/event history, and is idempotent.
	did, err := pg.InvalidateColdAcceptance(ctx, fid, "evidence merged", "operator")
	if err != nil || !did {
		t.Fatalf("invalidate = %v err=%v", did, err)
	}
	cleared, err := pg.GetColdAcceptanceBinding(ctx, fid)
	if err != nil || cleared.EvidenceVersion != 0 || cleared.PacketHash != "" || cleared.AcceptedAt != nil || cleared.Valid {
		t.Fatalf("cleared binding = %+v err=%v", cleared, err)
	}
	if again, err := pg.InvalidateColdAcceptance(ctx, fid, "again", "operator"); err != nil || again {
		t.Fatalf("second invalidation = %v err=%v", again, err)
	}
	audits, _, _ := pg.ListRSIAudit(ctx, db.RSIAuditFilter{ObjectKind: "finding", ObjectID: fmt.Sprint(fid)})
	actions := map[string]int{}
	for _, a := range audits {
		actions[a.Action]++
	}
	if actions["finding.cold_acceptance.bind"] != 1 || actions["finding.cold_acceptance.invalidated"] != 1 {
		t.Fatalf("cold acceptance audits = %+v", actions)
	}
	var events int
	if err := pg.QueryRowContext(ctx, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='cold_acceptance_invalidated'`, fid).Scan(&events); err != nil || events != 1 {
		t.Fatalf("cold invalidation events = %d err=%v", events, err)
	}
	// GET acceptance after invalidation reports invalid/legacy and keeps review history.
	rec = rsiMemoryCall(s.rsiFindingAcceptance, http.MethodGet, fmt.Sprintf("/api/rsi/findings/%d/acceptance", fid), "", map[string]string{"id": fmt.Sprint(fid)})
	if rec.Code != http.StatusOK {
		t.Fatalf("acceptance after invalidation = %d", rec.Code)
	}
}
