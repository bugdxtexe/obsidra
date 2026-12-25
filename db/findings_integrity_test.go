package db

import (
	"strings"
	"testing"
)

// TestFindingTransitionGateAndEventLog pins the two integrity invariants:
//  1. a finding cannot become confirmed without verified evidence and a report
//     (fixed is an operator/retest lifecycle transition controlled by
//     retestFixedPromotable, not this result gate);
//  2. every status/field mutation appends an audit event (the row is a projection, the
//     events table is the history).
func TestFindingTransitionGateAndEventLog(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("integrity gate", "transition + events")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE node_id IN (SELECT id FROM exploration_nodes WHERE exploration_id=$1)`, expID)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	rec, err := d.Exploration(expID).RecordFinding(t.Context(), RecordFindingInput{
		ExplorationID: expID, VulnClass: "idor", Name: "cross-tenant read", Severity: "high",
		Summary: "read another user's object", Evidence: "GET /api/obj/2 with A token -> B data",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Unverified + unreported: confirmed must be refused.
	if _, err := d.SetFindingStatus(rec.FindingID, FindingConfirmed); err == nil || !strings.Contains(err.Error(), "confirmed requires") {
		t.Fatalf("confirmed without verification/report = %v, want a refusal", err)
	}
	if got, _ := d.GetFinding(rec.FindingID); got.Status == FindingConfirmed {
		t.Fatal("finding was confirmed despite the refusal")
	}
	// Report + verification, then confirmed is allowed.
	if _, err := d.SetFindingReportByNodeID(rec.NodeID, "# proof: A read B's object"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(rec.FindingID, VerificationVerified, 3, "quote found"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(rec.FindingID, FindingConfirmed); err != nil {
		t.Fatalf("confirmed after report+verified: %v", err)
	}
	// Severity change is audited as a field_change.
	if _, err := d.SetFindingSeverity(rec.FindingID, "critical"); err != nil {
		t.Fatal(err)
	}
	events, err := d.FindingEvents(rec.FindingID, 50)
	if err != nil {
		t.Fatal(err)
	}
	var sawStatus, sawVerification, sawField, sawReport bool
	for _, e := range events {
		switch e.Kind {
		case "status_change":
			if e.FromStatus == FindingPending && e.ToStatus == FindingConfirmed {
				sawStatus = true
			}
		case "verification":
			sawVerification = true
		case "field_change":
			if e.Field == "severity" && e.NewValue == "critical" {
				sawField = true
			}
		case "report":
			sawReport = true
		}
	}
	if !sawStatus || !sawVerification || !sawField || !sawReport {
		t.Fatalf("events missing: status=%v verification=%v field=%v report=%v (%d events)", sawStatus, sawVerification, sawField, sawReport, len(events))
	}
}
