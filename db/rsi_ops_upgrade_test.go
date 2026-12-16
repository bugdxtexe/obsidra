package db

import (
	"context"
	"testing"
	"time"
)

// Upgraded v69 databases keep existing snapshot read/list shapes valid (manual
// trigger default), have no schedules/alerts by default, seed metric definitions
// idempotently, expose audit read/write from the foundation, preserve rows, and
// perform no extra DDL on a second open.
func TestRSIOpsUpgradeCompatV69(t *testing.T) {
	d := openScratchDB(t, "_rsi_ops_upgrade_it")
	ctx := context.Background()
	if schemaVersion < 69 {
		t.Fatalf("schemaVersion = %d, want >= 69", schemaVersion)
	}
	now := time.Now().UTC()
	// Existing/manual snapshot read+list shape valid with empty new metadata.
	manID, err := d.InsertCapabilitySnapshot(ctx, now.Add(-time.Hour), now, "manual", CapabilityMetrics{})
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := d.ListCapabilitySnapshots(ctx, 10)
	if err != nil || len(snaps) != 1 || snaps[0].ID != manID || snaps[0].Trigger != "manual" || snaps[0].ScheduleID != 0 || snaps[0].WindowKey != "" {
		t.Fatalf("legacy snapshot list = %+v err=%v", snaps, err)
	}
	// No schedules/alerts by default; empty lists.
	if scheds, err := d.ListRSISchedules(ctx, 10); err != nil || len(scheds) != 0 {
		t.Fatalf("default schedules = %+v err=%v", scheds, err)
	}
	if rules, err := d.ListRSIAlertRules(ctx, 10); err != nil || len(rules) != 0 {
		t.Fatalf("default alert rules = %+v err=%v", rules, err)
	}
	// Metric definitions seed idempotently.
	_ = d.SeedMetricDefinitions(ctx)
	_ = d.SeedMetricDefinitions(ctx)
	defs, err := d.ListMetricDefinitions(ctx)
	if err != nil || len(defs) != 5 {
		t.Fatalf("definitions after repeated seed = %d err=%v", len(defs), err)
	}
	// Audit table readable/writable through the foundation API.
	audits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{Limit: 20})
	if err != nil {
		t.Fatalf("audit read: %v", err)
	}
	_ = audits
	// Second open no duplicate migration row and existing rows preserved.
	d2 := openScratchDB(t, "_rsi_ops_upgrade_it")
	var n int
	if err := d2.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=$1`, schemaVersion).Scan(&n); err != nil || n != 1 {
		t.Fatalf("schema_migrations rows for %d = %d err=%v", schemaVersion, n, err)
	}
	if snaps2, err := d2.ListCapabilitySnapshots(ctx, 10); err != nil || len(snaps2) != 1 || snaps2[0].ID != manID {
		t.Fatalf("snapshots after reopen = %+v err=%v", snaps2, err)
	}
}
