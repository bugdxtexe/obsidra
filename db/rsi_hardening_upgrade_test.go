package db

import (
	"context"
	"testing"
)

// Upgraded v68 databases keep legacy findings unclassified/legacy-unbound,
// preserve cold-review history, keep legacy hypotheses terminal causes valid,
// and do no extra DDL on second open.
func TestRSIHardeningUpgradeCompatV68(t *testing.T) {
	d := openScratchDB(t, "_rsi_hardening_upgrade_it")
	ctx := context.Background()
	if schemaVersion < 68 {
		t.Fatalf("schemaVersion = %d, want >= 68", schemaVersion)
	}
	task, err := d.CreateTask("hardening upgrade task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "legacy finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Legacy finding: unclassified risk tier, cold acceptance version 0 flagged legacy_unbound.
	tier, err := d.FindingRiskTier(ctx, fid)
	if err != nil || tier != "" {
		t.Fatalf("legacy finding tier = %q err=%v", tier, err)
	}
	binding, err := d.GetColdAcceptanceBinding(ctx, fid)
	if err != nil || !binding.Legacy || binding.Valid || binding.EvidenceVersion != 0 || binding.Reason != "" && !binding.Legacy {
		t.Fatalf("legacy binding = %+v err=%v", binding, err)
	}
	// Legacy cold reviews remain readable and are not rewritten.
	if _, err := d.Exec(`INSERT INTO finding_cold_reviews(finding_id,role,verdict,summary) VALUES($1,'cold_triager','accepted','legacy cold review')`, fid); err != nil {
		t.Fatal(err)
	}
	colds, err := d.ListFindingColdReviews(ctx, fid)
	if err != nil || len(colds) != 1 || colds[0].Verdict != "accepted" {
		t.Fatalf("legacy cold reviews = %+v err=%v", colds, err)
	}
	// Legacy terminal causes remain valid; extended edge cause valid.
	for _, cause := range []string{"clean_negative", "waf_filtered", "rate_limited", "budget_exhausted", "finding_filed"} {
		if !ValidEdgeTerminalCause(cause) {
			t.Fatalf("legacy terminal cause %q rejected", cause)
		}
	}
	// Existing surface access rows readable with empty edge columns.
	if _, err := d.Exec(`INSERT INTO surface_access_state(task_id,host,path,state,http_status) VALUES($1,'legacy.lab.local','/old','reachable',200)`, task.ID); err != nil {
		t.Fatal(err)
	}
	var cat, term string
	if err := d.QueryRow(`SELECT edge_category, terminal_cause FROM surface_access_state WHERE task_id=$1 AND path='/old'`, task.ID).Scan(&cat, &term); err != nil || cat != "" || term != "" {
		t.Fatalf("legacy access row = %q %q err=%v", cat, term, err)
	}
	// Second open no duplicate migration row.
	d2 := openScratchDB(t, "_rsi_hardening_upgrade_it")
	var n int
	if err := d2.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=$1`, schemaVersion).Scan(&n); err != nil || n != 1 {
		t.Fatalf("schema_migrations rows for %d = %d err=%v", schemaVersion, n, err)
	}
}
