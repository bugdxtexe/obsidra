package server

import (
	"context"
	"fmt"
	"testing"

	"obsidra/db"
)

// EVAL-09: setting a valid risk tier with a triage verdict must be atomic with
// that verdict. A failure while persisting/auditing the tier must not leave the
// triage status committed without the requested tier.
func TestEvalR12TriageRiskTierAtomicOnTierFailure(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	before, err := pg.GetFinding(f.FindingID)
	if err != nil || before == nil {
		t.Fatalf("load initial finding: %+v err=%v", before, err)
	}
	targetStatus := db.FindingNeedsReview
	if before.Status == targetStatus {
		targetStatus = db.FindingNeedsEvidence
	}
	beforeTier, err := pg.FindingRiskTier(ctx, f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	tool := s.toolSetFindingTriage()
	fnName := "audit_r12_eval09_fail_risk_tier"
	trgName := "trg_audit_r12_eval09_fail_risk_tier"
	dropInjected := func() {
		_, _ = pg.ExecContext(context.Background(), fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON findings_events`, trgName))
		_, _ = pg.ExecContext(context.Background(), fmt.Sprintf(`DROP FUNCTION IF EXISTS %s()`, fnName))
	}
	t.Cleanup(dropInjected)
	dropInjected()
	// Fail only the risk_tier findings_events insert for this finding. The
	// triage event insert still succeeds, so pre-fix the triage transaction
	// commits and the second, separate risk-tier transaction errors afterwards.
	fnSQL := fmt.Sprintf(`CREATE OR REPLACE FUNCTION %s() RETURNS trigger AS $$
BEGIN
  IF NEW.finding_id = %d AND NEW.kind = 'risk_tier' THEN
    RAISE EXCEPTION 'EVAL-09 injected risk-tier persistence failure';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql`, fnName, f.FindingID)
	if _, err := pg.ExecContext(ctx, fnSQL); err != nil {
		t.Fatalf("create fault-injection function: %v", err)
	}
	if _, err := pg.ExecContext(ctx, fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT ON findings_events FOR EACH ROW EXECUTE FUNCTION %s()`, trgName, fnName)); err != nil {
		t.Fatalf("create fault-injection trigger: %v", err)
	}

	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": targetStatus, "reason": "atomic tier failure regression",
		"risk_tier": "R3",
	}, true)

	after, err := pg.GetFinding(f.FindingID)
	if err != nil || after == nil {
		t.Fatalf("re-read finding after failed tier: %+v err=%v", after, err)
	}
	afterTier, terr := pg.FindingRiskTier(ctx, f.FindingID)
	if terr != nil {
		t.Fatal(terr)
	}
	if after.Status != before.Status || after.Severity != before.Severity {
		t.Fatalf("tier failure left triage committed without requested tier: status %q -> %q severity %q -> %q (tier %q -> %q)",
			before.Status, after.Status, before.Severity, after.Severity, beforeTier, afterTier)
	}
	if afterTier != beforeTier {
		t.Fatalf("tier after rolled-back triage = %q, want %q", afterTier, beforeTier)
	}
	var triageEvents, tierEvents int
	if err := pg.QueryRowContext(ctx, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='triage'`, f.FindingID).Scan(&triageEvents); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRowContext(ctx, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='risk_tier'`, f.FindingID).Scan(&tierEvents); err != nil {
		t.Fatal(err)
	}
	if triageEvents != 0 || tierEvents != 0 {
		t.Fatalf("failed atomic triage left events behind: triage=%d risk_tier=%d", triageEvents, tierEvents)
	}

	// Removing the injected failure lets the same call commit status and tier
	// together; the tool is still usable and does not require a separate retry.
	dropInjected()
	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": targetStatus, "reason": "atomic tier retry",
		"risk_tier": "R3",
	}, false)
	after, err = pg.GetFinding(f.FindingID)
	if err != nil || after.Status != targetStatus {
		t.Fatalf("retry status = %+v err=%v, want %q", after, err, targetStatus)
	}
	if got, _ := pg.FindingRiskTier(ctx, f.FindingID); got != "R3" {
		t.Fatalf("retry risk tier = %q, want R3", got)
	}
}

// EVAL-09 accepted/cold-acceptance path: the accepted triage + cold binding and
// the optional tier are committed by the same transactional path, for both the
// risk-tier and no-tier branches.
func TestEvalR12AcceptedTriageRiskTierAtomicPath(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	stubColdReviewAccept(t)
	ctx := context.Background()
	pg := s.m.pg
	if _, err := pg.SetFindingSeverity(f.FindingID, "medium"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SetFindingReportByNodeID(f.NodeID, "# Detailed report\n\nVerified proof."); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	tool := s.toolSetFindingTriage()
	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "accepted with atomic advisory tier",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
		"risk_tier": "R2",
	}, false)
	row, err := pg.GetFinding(f.FindingID)
	if err != nil || row == nil || row.Status != db.FindingConfirmed {
		t.Fatalf("accepted triage status = %+v err=%v, want confirmed", row, err)
	}
	if got, terr := pg.FindingRiskTier(ctx, f.FindingID); terr != nil || got != "R2" {
		t.Fatalf("accepted triage risk tier = %q err=%v, want R2", got, terr)
	}
	b, err := pg.GetColdAcceptanceBinding(ctx, f.FindingID)
	if err != nil || !b.Valid {
		t.Fatalf("cold acceptance binding after tiered accepted triage = %+v err=%v, want valid", b, err)
	}
}
