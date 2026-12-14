package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestAddFindingRecordsWorkedMemory: a confirmed finding is the strongest signal that a
// technique works on a host, so the finding write must leave cross-task memory behind.
func TestAddFindingRecordsWorkedMemory(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	host := "win.mem4.test"
	if _, err := d.Exec(`INSERT INTO assets (type, domain, root_domain) VALUES ('subdomain',$1,'mem4.test')`, host); err != nil {
		t.Fatal(err)
	}
	var assetID int64
	if err := d.QueryRow(`SELECT id FROM assets WHERE domain=$1`, host).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(0, 0, "idor", "Order object id", "high", "changing the order id returns another tenant's order", "A/B response diff", "work#1", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	class := "idor"
	got, err := d.SearchHuntMemory(ctx, HuntMemoryQuery{Host: host, Class: &class})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("memory rows = %d, want the finding recorded as a win", len(got))
	}
	m := got[0]
	if m.Successes != 1 || m.LastOutcome != HuntWorked || m.Technique != "Order object id" {
		t.Fatalf("memory = %+v, want a worked idor with the finding name", m)
	}
}

// TestRecordFindingWrappersRecordWorkedMemoryOnce: both production write wrappers
// (ExplorationStore.RecordFinding and evidence.Store.Record) run the post-commit
// hooks exactly once; this covers the fallback wrapper used when no evidence
// recorder is installed.
func TestRecordFindingWrappersRecordWorkedMemoryOnce(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("fallback-memory", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("fallback-%d.mem.test", time.Now().UnixNano())
	assetID, err := d.Assets().UpsertEndpoint(UpsertEndpointReq{
		URL: "https://" + host + "/api/orders", Method: "GET", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM hunt_memory WHERE scope_host=$1`, host)
		_, _ = d.Exec(`DELETE FROM surface_verdict WHERE task_id=$1`, task.ID)
	})
	in := RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test",
		VulnClass: "idor", Name: "Tenant order leak", Severity: "high",
		Summary: "cross-tenant order read", Evidence: "e", AssetIDs: []int64{assetID},
	}
	if _, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, in); err != nil {
		t.Fatal(err)
	}
	class := "idor"
	got, err := d.SearchHuntMemory(ctx, HuntMemoryQuery{Host: host, Class: &class})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("hunt_memory rows = %d, want 1", len(got))
	}
	if m := got[0]; m.Successes != 1 || m.Attempts != 1 || m.LastOutcome != HuntWorked || m.Technique != "Tenant order leak" {
		t.Fatalf("memory = %+v, want one worked idor row", m)
	}
	var verdict string
	if err := d.QueryRow(`SELECT verdict FROM surface_verdict WHERE task_id=$1 AND surface=$2`, task.ID, host+"/api").Scan(&verdict); err != nil {
		t.Fatalf("surface_verdict not written: %v", err)
	}
	if verdict != VerdictVerified {
		t.Fatalf("surface verdict = %q, want verified", verdict)
	}
}
