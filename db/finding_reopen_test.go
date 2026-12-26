package db

import (
	"context"
	"testing"
)

// TestReopenFindingForEvidence: only needs_evidence / needs_review findings go
// back to pending when new evidence is attached; the stale checklist is cleared,
// the transition is audited, and every other state (pending, confirmed, ...) is
// left untouched; a repeated call is a no-op.
func TestReopenFindingForEvidence(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	var id int64
	if err := d.QueryRow(`INSERT INTO findings(task_id, vulnclass, name, severity, summary, evidence, worker, status)
VALUES(NULL,'idor','Order read','high','s','e','test','pending') RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings_events WHERE finding_id=$1`, id)
		_, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, id)
	})

	// pending is not reopened.
	if from, reopened, err := d.ReopenFindingForEvidence(ctx, id); err != nil || reopened || from != FindingPending {
		t.Fatalf("pending reopen = (%q, %v, %v), want (pending, false, nil)", from, reopened, err)
	}
	if _, err := d.SetFindingTriageWithEvidence(id, FindingNeedsEvidence, "need control", []string{"baseline binding"}, "triager", 0); err != nil {
		t.Fatal(err)
	}
	from, reopened, err := d.ReopenFindingForEvidence(ctx, id)
	if err != nil || !reopened || from != FindingNeedsEvidence {
		t.Fatalf("needs_evidence reopen = (%q, %v, %v), want (needs_evidence, true, nil)", from, reopened, err)
	}
	f, err := d.GetFinding(id)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Status != FindingPending {
		t.Fatalf("status = %q, want pending", f.Status)
	}
	if len(f.MissingEvidence) != 0 || f.AcceptanceReason != "" {
		t.Fatalf("stale triage fields kept: missing=%v reason=%q", f.MissingEvidence, f.AcceptanceReason)
	}
	events, err := d.FindingEvents(id, 10)
	if err != nil {
		t.Fatal(err)
	}
	audited := false
	for _, ev := range events {
		if ev.Kind == "status_change" && ev.FromStatus == FindingNeedsEvidence && ev.ToStatus == FindingPending {
			audited = true
		}
	}
	if !audited {
		t.Fatalf("reopen transition not audited: %+v", events)
	}
	// A repeated call on the now-pending finding is a no-op.
	if _, reopened, err := d.ReopenFindingForEvidence(ctx, id); err != nil || reopened {
		t.Fatalf("repeat reopen = (%v, %v), want (false, nil)", reopened, err)
	}

	// needs_review is reopened too.
	if _, err := d.SetFindingTriageWithEvidence(id, FindingNeedsReview, "operator decision", nil, "triager", 0); err != nil {
		t.Fatal(err)
	}
	if from, reopened, err := d.ReopenFindingForEvidence(ctx, id); err != nil || !reopened || from != FindingNeedsReview {
		t.Fatalf("needs_review reopen = (%q, %v, %v), want (needs_review, true, nil)", from, reopened, err)
	}

	// A proven primitive becomes reportable when a confirmed escalation adds
	// evidence; it must re-enter triage rather than staying primitive forever.
	if _, err := d.SetFindingTriageWithEvidence(id, FindingPrimitive, "proven mechanic", nil, "triager", 0); err != nil {
		t.Fatal(err)
	}
	if from, reopened, err := d.ReopenFindingForEvidence(ctx, id); err != nil || !reopened || from != FindingPrimitive {
		t.Fatalf("primitive reopen = (%q, %v, %v), want (primitive, true, nil)", from, reopened, err)
	}

	// confirmed (accepted) findings are never reopened.
	if _, err := d.Exec(`UPDATE findings SET verification_status='verified', poe_level=3, report='## report' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(id, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if from, reopened, err := d.ReopenFindingForEvidence(ctx, id); err != nil || reopened || from != FindingConfirmed {
		t.Fatalf("confirmed reopen = (%q, %v, %v), want (confirmed, false, nil)", from, reopened, err)
	}
	if f, _ := d.GetFinding(id); f == nil || f.Status != FindingConfirmed {
		t.Fatalf("confirmed finding changed status: %+v", f)
	}
}
