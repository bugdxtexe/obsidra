package db

import (
	"errors"
	"testing"
)

func escalationFindingFixture(t *testing.T, d *DB, label string) int64 {
	t.Helper()
	expID, err := d.CreateExploration("escalation "+label, "escalation upsert regression")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE node_id IN (SELECT id FROM exploration_nodes WHERE exploration_id=$1)`, expID)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	rec, err := d.Exploration(expID).RecordFinding(t.Context(), RecordFindingInput{
		ExplorationID: expID, VulnClass: "info-disclosure", Name: label, Severity: "low",
		Summary: "summary", Evidence: "evidence",
	})
	if err != nil {
		t.Fatal(err)
	}
	return rec.FindingID
}

func TestUpsertFindingEscalationPreservesPartialFields(t *testing.T) {
	d := openPass2DB(t)
	findingID := escalationFindingFixture(t, d, "partial escalation")
	parentID := escalationFindingFixture(t, d, "escalation parent")

	if err := d.UpsertFindingEscalation(&FindingEscalation{
		FindingID:        findingID,
		Status:           EscalationCandidateStatus,
		Hypothesis:       "chain the low-impact primitive into tenant takeover",
		ParentFinding:    parentID,
		FromSeverity:     "low",
		ReportVersion:    7,
		Model:            "worker",
		PromptVersion:    "prompt-v3",
		Evidence:         "initial evidence",
		Result:           "initial result",
		ProposedSeverity: "critical",
		ProposedReport:   "# proposed chain report",
	}); err != nil {
		t.Fatal(err)
	}
	// Worker proposal updates only status/evidence/result; all previously
	// recorded chain context and proposal payload must survive.
	if err := d.UpsertFindingEscalation(&FindingEscalation{
		FindingID: findingID,
		Status:    EscalationEscalated,
		Evidence:  "proven hop evidence",
		Result:    "ATO proven",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetFindingEscalation(findingID)
	if err != nil || got == nil {
		t.Fatalf("GetFindingEscalation: %+v err=%v", got, err)
	}
	if got.Status != EscalationEscalated {
		t.Fatalf("status = %q, want %q", got.Status, EscalationEscalated)
	}
	if got.Hypothesis != "chain the low-impact primitive into tenant takeover" {
		t.Fatalf("hypothesis erased by partial update: %q", got.Hypothesis)
	}
	if got.ParentFinding != parentID || got.FromSeverity != "low" || got.ReportVersion != 7 {
		t.Fatalf("chain metadata erased by partial update: %+v", got)
	}
	if got.Model != "worker" || got.PromptVersion != "prompt-v3" {
		t.Fatalf("provenance erased by partial update: %+v", got)
	}
	if got.ProposedSeverity != "critical" || got.ProposedReport != "# proposed chain report" {
		t.Fatalf("proposal erased by partial update: %+v", got)
	}
	if got.Evidence != "proven hop evidence" || got.Result != "ATO proven" {
		t.Fatalf("non-empty update fields were not applied: %+v", got)
	}

	// Confirmation-style update (status + result only) must keep the proposal
	// and hypothesis instead of zeroing them.
	if err := d.UpsertFindingEscalation(&FindingEscalation{
		FindingID: findingID,
		Status:    EscalationEscalated,
		Model:     "triager",
		Result:    "confirmed ATO",
	}); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetFindingEscalation(findingID)
	if err != nil || got == nil {
		t.Fatalf("GetFindingEscalation after confirmation: %+v err=%v", got, err)
	}
	if got.Hypothesis == "" || got.ParentFinding != parentID || got.ProposedSeverity != "critical" || got.ProposedReport == "" {
		t.Fatalf("confirmation-style update erased prior fields: %+v", got)
	}
	if got.Model != "triager" || got.Result != "confirmed ATO" {
		t.Fatalf("confirmation fields not applied: %+v", got)
	}
}

func TestUpsertFindingEscalationRejectsTerminalDowngrade(t *testing.T) {
	d := openPass2DB(t)
	findingID := escalationFindingFixture(t, d, "terminal escalation")
	if err := d.UpsertFindingEscalation(&FindingEscalation{
		FindingID: findingID, Status: EscalationCandidateStatus,
		Hypothesis: "confirmed chain", FromSeverity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertFindingEscalation(&FindingEscalation{
		FindingID: findingID, Status: EscalationEscalated,
		ProposedSeverity: "critical", ProposedReport: "# chain", Result: "confirmed",
	}); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{EscalationCandidateStatus, EscalationNotEscalatable, EscalationNeedsEvidence, EscalationRunning} {
		err := d.UpsertFindingEscalation(&FindingEscalation{
			FindingID: findingID, Status: status, Result: "downgrade attempt",
		})
		if !errors.Is(err, ErrEscalationTransitionRefused) {
			t.Fatalf("escalated -> %s err = %v, want ErrEscalationTransitionRefused", status, err)
		}
		got, gerr := d.GetFindingEscalation(findingID)
		if gerr != nil || got == nil || got.Status != EscalationEscalated || got.Result != "confirmed" {
			t.Fatalf("after refused downgrade to %s: %+v err=%v", status, got, gerr)
		}
	}
}
