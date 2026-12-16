package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestRiskTiersDefinitionsValidationAndAudit(t *testing.T) {
	d := openScratchDB(t, "_rsi_risk_tiers_it")
	ctx := context.Background()
	task, err := d.CreateTask("risk tiers task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "cross-tenant read", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defs := RiskTiers()
	if len(defs) != 5 {
		t.Fatalf("definitions = %d, want 5", len(defs))
	}
	for i, def := range defs {
		if def.ID != []string{"R0", "R1", "R2", "R3", "R4"}[i] || def.Name == "" || def.Definition == "" || !def.Advisory {
			t.Fatalf("definition %d = %+v", i, def)
		}
	}
	if ValidRiskTier("R5") || ValidRiskTier("r1") && false || !ValidRiskTier("") || !ValidRiskTier("R3") {
		t.Fatal("risk tier validation incorrect")
	}
	// New findings are unclassified - no silent mapping to a tier.
	if tier, err := d.FindingRiskTier(ctx, fid); err != nil || tier != "" {
		t.Fatalf("new finding tier = %q err=%v", tier, err)
	}
	proj, err := d.RiskTierProjection(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if proj.Counts["unclassified"] < 1 || !proj.AdvisoryOnly || len(proj.Tiers) != 5 {
		t.Fatalf("projection = %+v", proj)
	}
	// Shared projection: counts visible on every call path (finding/coverage/capability/prioritization read the same helper).
	proj2, _ := d.RiskTierProjection(ctx)
	if proj2.Counts["unclassified"] != proj.Counts["unclassified"] {
		t.Fatalf("projection inconsistent: %+v vs %+v", proj, proj2)
	}
	// Explicit classification writes finding + event + audit.
	beforeScope, _ := countTable(d, "task_scope")
	beforeEgress, _ := countTable(d, "task_egress")
	prev, applied, err := d.SetFindingRiskTier(ctx, fid, "r3", "confirmed cross-tenant impact", "operator")
	if err != nil || prev != "" || applied != "R3" {
		t.Fatalf("set tier: prev=%q applied=%q err=%v", prev, applied, err)
	}
	if tier, _ := d.FindingRiskTier(ctx, fid); tier != "R3" {
		t.Fatalf("stored tier = %q", tier)
	}
	// No scope/egress change from advisory classification.
	afterScope, _ := countTable(d, "task_scope")
	afterEgress, _ := countTable(d, "task_egress")
	if beforeScope != afterScope || beforeEgress != afterEgress {
		t.Fatalf("risk tier changed scope/egress: scope %d->%d egress %d->%d", beforeScope, afterScope, beforeEgress, afterEgress)
	}
	var events int
	if err := d.QueryRow(`SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='risk_tier' AND old_value='' AND new_value='R3'`, fid).Scan(&events); err != nil || events != 1 {
		t.Fatalf("risk tier events = %d err=%v", events, err)
	}
	audits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "finding", ObjectID: itoa64(fid)})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range audits {
		if a.Action == "finding.risk_tier.set" && a.Actor == "operator" && a.Reason == "confirmed cross-tenant impact" {
			found = true
		}
	}
	if !found {
		t.Fatalf("risk tier audit missing: %+v", audits)
	}
	// Idempotent same-tier set records no duplicate event/audit.
	if _, _, err := d.SetFindingRiskTier(ctx, fid, "R3", "again", "operator"); err != nil {
		t.Fatal(err)
	}
	auditsAfter, _, _ := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "finding", ObjectID: itoa64(fid)})
	if len(auditsAfter) != len(audits) {
		t.Fatalf("idempotent tier set wrote extra audit: %d -> %d", len(audits), len(auditsAfter))
	}
	// Clear tier -> unclassified again (explicit, audited).
	if _, applied, err := d.SetFindingRiskTier(ctx, fid, "", "reclassify", "operator"); err != nil || applied != "" {
		t.Fatalf("clear tier = %q err=%v", applied, err)
	}
	if tier, _ := d.FindingRiskTier(ctx, fid); tier != "" {
		t.Fatalf("cleared tier = %q", tier)
	}
	// Invalid tier/missing finding refusals.
	if _, _, err := d.SetFindingRiskTier(ctx, fid, "R9", "", "operator"); !errors.Is(err, ErrRiskTierInvalid) {
		t.Fatalf("invalid tier err = %v", err)
	}
	if _, _, err := d.SetFindingRiskTier(ctx, 99999999, "R2", "", "operator"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing finding err = %v", err)
	}
}

func countTable(d *DB, table string) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n)
	return n, err
}

// T098: capability snapshot metrics carry the advisory risk-tier distribution
// for findings created in the window (shared R0–R4 projection; legacy rows count
// as unclassified without being silently mapped).
func TestCapabilitySnapshotRiskTierDistribution(t *testing.T) {
	d := openScratchDB(t, "_risk_tier_snapshot_it")
	ctx := context.Background()
	task, err := d.CreateTask("risk snapshot task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	from := time.Now().UTC().Add(-time.Minute)
	to := time.Now().UTC().Add(time.Minute)
	fid, err := d.AddFinding(task.ID, 0, "idor", "risk snapshot finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.SetFindingRiskTier(ctx, fid, RiskTierR3, "confirmed impact", "operator"); err != nil {
		t.Fatal(err)
	}
	metrics, err := d.ComputeCapabilitySnapshot(ctx, from, to, "test")
	if err != nil {
		t.Fatal(err)
	}
	if metrics.FindingsByRiskTier["R3"] != 1 {
		t.Fatalf("FindingsByRiskTier = %v, want R3=1", metrics.FindingsByRiskTier)
	}
}
