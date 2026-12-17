package db

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func capabilityPayload(t *testing.T, d *DB, nodeID int64) map[string]any {
	t.Helper()
	var raw []byte
	if err := d.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// T099/T100: critic overturn and inconclusive retest downgrades annotate
// capability facts proven by the finding as retracted (verified=false + reason)
// with audit/event provenance; inconclusive retests also reset verification.
func TestCapabilityRetractionOnCriticAndRetestDowngrade(t *testing.T) {
	d := openScratchDB(t, "_rsi_cap_retract_it")
	ctx := context.Background()
	task, err := d.CreateTask("capability retraction task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	exp := d.Exploration(task.ExplorationID)
	mkCapFinding := func() (int64, int64) {
		nodeID, err := exp.AddNode(KindFinding, map[string]any{"summary": "capability-backed finding"}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		fid, err := d.AddFinding(task.ID, nodeID, "idor", "capability-backed finding", "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		capID, err := exp.AddNode(KindFact, map[string]any{
			"subtype": FactSubtypeCapability, "status": "held", "verified": true,
			"holder": "account", "verb": "read", "object": "orders",
			"summary": "capability held: account read orders", "proving_ids": []int64{nodeID},
		}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := exp.Link(nodeID, RelDerivedFrom, capID); err != nil {
			t.Fatal(err)
		}
		return fid, capID
	}
	// Critic overturn retracts the capability.
	fid, capID := mkCapFinding()
	if _, newStatus, applied, err := d.ApplyCriticFindingTransition(ctx, fid, CriticVerdictOverturn, "replay disproved claim", "critic"); err != nil || !applied || newStatus != FindingFalsePositive {
		t.Fatalf("overturn = new=%q applied=%v err=%v", newStatus, applied, err)
	}
	p := capabilityPayload(t, d, capID)
	if p["verified"] != false || p["retracted"] != true || p["retracted_reason"] == "" {
		t.Fatalf("capability not retracted on critic overturn: %+v", p)
	}
	if n := countSQL(t, d, `SELECT count(*) FROM rsi_audit_log WHERE action='capability.retracted' AND object_kind='exploration_node' AND object_id=$1`, itoa64(capID)); n != 1 {
		t.Fatalf("critic capability audit count = %d, want 1", n)
	}
	if n := countSQL(t, d, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='capability_retracted'`, fid); n != 1 {
		t.Fatalf("critic capability findings_event count = %d, want 1", n)
	}
	// Inconclusive retest resets verification, moves to needs_review, retracts capability.
	fid2, capID2 := mkCapFinding()
	if err := d.SetFindingVerification(fid2, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET report='## proof report' WHERE id=$1`, fid2); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid2, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	r, _, _, err := d.CreateFindingRetest(ctx, fid2, "recheck")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "inconclusive", "summary", "evidence"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	f2, err := d.GetFinding(fid2)
	if err != nil {
		t.Fatal(err)
	}
	if f2.Status != FindingNeedsReview || f2.Verification != VerificationNotAssessed {
		t.Fatalf("retest downgrade finding = status=%q verification=%q", f2.Status, f2.Verification)
	}
	p2 := capabilityPayload(t, d, capID2)
	if p2["verified"] != false || p2["retracted"] != true {
		t.Fatalf("capability not retracted on retest downgrade: %+v", p2)
	}
	if n := countSQL(t, d, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='capability_retracted'`, fid2); n != 1 {
		t.Fatalf("retest capability findings_event count = %d, want 1", n)
	}
}

// T099: long-lived deliverable findings with no critic review at their current
// evidence version become periodic sweep candidates after CriticPeriodicInterval.
func TestCriticPeriodicSweepCandidate(t *testing.T) {
	d := openScratchDB(t, "_rsi_periodic_sweep_it")
	ctx := context.Background()
	task, err := d.CreateTask("periodic critic task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "old confirmed finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	// A prior review exists at an older evidence version, and both the finding
	// and that review are older than the periodic interval.
	if _, err := d.Exec(`INSERT INTO finding_critic_reviews(finding_id,trigger,evidence_version,verdict,reason,actor,mode) VALUES($1,'periodic',0,'upheld','old review','critic','shadow')`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE finding_critic_reviews SET created_at=now()-interval '8 days' WHERE finding_id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET created_at=now()-interval '8 days', evidence_version=1 WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	cands, err := d.CriticSweepCandidates(ctx, time.Now().UTC().Add(-time.Hour), 20)
	if err != nil {
		t.Fatal(err)
	}
	foundPeriodic := false
	for _, c := range cands {
		if c.FindingID == fid && c.Trigger == CriticTriggerPeriodic {
			foundPeriodic = true
		}
	}
	if !foundPeriodic {
		t.Fatalf("old confirmed finding not selected as periodic candidate: %+v", cands)
	}
}

func countSQL(t *testing.T, d *DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
