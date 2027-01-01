package db

import (
	"context"
	"strings"
	"testing"
)

func TestFindingSubmissionLifecycleAndValidation(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("submission lifecycle", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "Read another user's invoice", "high", "GET /api/invoices/42 returns another user's invoice", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordFindingSubmission(ctx, fid, "submitted", "", "", "", "tester"); err == nil {
		t.Fatal("submitted without external_id must be refused")
	}
	if _, err := d.RecordFindingSubmission(ctx, fid, "bogus", "H1-1", "", "", "tester"); err == nil {
		t.Fatal("unknown status must be refused")
	}
	if _, err := d.RecordFindingSubmission(ctx, fid, "ready", "", "", "ready for review", "tester"); err != nil {
		t.Fatalf("ready transition: %v", err)
	}
	if _, err := d.RecordFindingSubmission(ctx, fid, "submitted", "https://hackerone.com/reports/123", "", "submitted", "tester"); err != nil {
		t.Fatalf("submitted transition: %v", err)
	}
	if _, err := d.RecordFindingSubmission(ctx, fid, "accepted", "https://hackerone.com/reports/123", "", "triaged", "tester"); err != nil {
		t.Fatalf("accepted transition: %v", err)
	}
	if _, err := d.RecordFindingSubmission(ctx, fid, "paid", "https://hackerone.com/reports/123", "USD 500", "paid", "tester"); err != nil {
		t.Fatalf("paid transition: %v", err)
	}
	latest, err := d.LatestFindingSubmission(ctx, fid)
	if err != nil || latest == nil {
		t.Fatalf("latest submission: %v %+v", err, latest)
	}
	if latest.Status != "paid" || latest.Payout != "USD 500" || latest.ExternalID != "https://hackerone.com/reports/123" {
		t.Fatalf("latest = %+v", latest)
	}
	history, err := d.FindingSubmissionHistory(ctx, fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 4 {
		t.Fatalf("history length = %d, want 4: %+v", len(history), history)
	}
	if history[0].Status != "paid" || history[3].Status != "ready" {
		t.Fatalf("history order = %+v", history)
	}
}

func TestFindingRootCauseClustersGroupSharedEndpointAndClass(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("root cause clusters", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f1, err := d.AddFinding(task.ID, 0, "idor", "Read another tenant's order", "high", "GET /api/orders/123 returns another tenant's order", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := d.AddFinding(task.ID, 0, "IDOR", "Modify another tenant's order", "high", "PATCH /api/orders/456 lets an attacker change status", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f3, err := d.AddFinding(task.ID, 0, "xss", "Reflected XSS in search", "medium", "GET /search?q= reflects script", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	clusters, err := d.ListFindingRootCauseClusters(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(clusters) != 1 {
		t.Fatalf("clusters = %+v, want one cluster", clusters)
	}
	c := clusters[0]
	if c.VulnClass != "idor" || c.PrimaryFindingID != f1 || len(c.FindingIDs) != 2 || c.FindingIDs[0] != f1 || c.FindingIDs[1] != f2 {
		t.Fatalf("cluster = %+v, want f1/f2 idor cluster with primary %d", c, f1)
	}
	if strings.Contains(strings.Join(c.SharedEndpoints, ","), "/orders/{id}") == false {
		t.Fatalf("cluster missing shared normalized endpoint: %+v", c.SharedEndpoints)
	}
	for _, id := range c.FindingIDs {
		if id == f3 {
			t.Fatalf("different class finding must not join cluster: %+v", c)
		}
	}
	// A non-null duplicate_of must scan cleanly; clustering must still work
	// while duplicate markers are present.
	if _, err := d.Exec(`UPDATE findings SET duplicate_of=$2 WHERE id=$1`, f2, f1); err != nil {
		t.Fatal(err)
	}
	if again, err := d.ListFindingRootCauseClusters(ctx, task.ID); err != nil || len(again) != 1 {
		t.Fatalf("clusters with duplicate_of set: clusters=%+v err=%v", again, err)
	}
}
