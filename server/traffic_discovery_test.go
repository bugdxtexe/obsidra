package server

import (
	"testing"

	"obsidra/db"
	"obsidra/traffic"
)

func TestCaptureCandidateTasksRoutesByAuthorizedScope(t *testing.T) {
	scopes := map[int64][]db.TaskScope{
		1: {{Kind: "subdomain", Domain: "api.example.com"}},
		2: {{Kind: "root_domain", Domain: "example.com"}},
		3: {{Kind: "ip", Net: "10.0.0.0/8", Value: "10.1.2.3"}},
		4: {{Kind: "company", CompanyID: ptrInt64(42)}},
	}
	got := captureCandidateTasks(traffic.CapturedEndpoint{Host: "api.example.com"}, scopes)
	if len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("subdomain candidate tasks = %v, want [1 2]", got)
	}
	got = captureCandidateTasks(traffic.CapturedEndpoint{Host: "other.test"}, scopes)
	if len(got) != 0 {
		t.Fatalf("out-of-scope candidate tasks = %v, want none", got)
	}
	got = captureCandidateTasks(traffic.CapturedEndpoint{Host: "10.1.2.3"}, scopes)
	if len(got) != 1 || got[0] != 3 {
		t.Fatalf("ip candidate tasks = %v, want [3]", got)
	}
}

func ptrInt64(v int64) *int64 { return &v }

func TestUpsertCandidateAcrossTasksBindsAllMatchingTasks(t *testing.T) {
	candidate := traffic.CapturedEndpoint{
		URL:    "https://api.example.com/v1/orders",
		Method: "POST",
		Host:   "api.example.com",
		Params: []map[string]any{{"name": "order_id", "location": "json"}},
	}
	var seenTasks []int64
	ok := upsertCandidateAcrossTasks(candidate, []int64{101, 202}, func(req db.UpsertEndpointReq) error {
		seenTasks = append(seenTasks, req.TaskID)
		return nil
	})
	if !ok {
		t.Fatal("expected upsertCandidateAcrossTasks to succeed")
	}
	if len(seenTasks) != 2 || seenTasks[0] != 101 || seenTasks[1] != 202 {
		t.Fatalf("upserted task IDs = %v, want [101 202] (all matching tasks, not just tasks[0])", seenTasks)
	}
}

func TestPromoteCandidatePopulatesCanonicalRouteAndInputs(t *testing.T) {
	candidate := traffic.CapturedEndpoint{
		URL:    "https://api.example.com/v2/invoices/{id}",
		Method: "PATCH",
		Host:   "api.example.com",
		Params: []map[string]any{{"name": "status", "location": "json"}},
	}
	var canonicalTaskID, canonicalAssetID int64
	var canonicalURL, canonicalMethod string
	ok := upsertCandidateAcrossTasksWithCanonical(
		candidate,
		[]int64{303},
		func(req db.UpsertEndpointReq) (int64, error) {
			return 777, nil
		},
		func(taskID int64, assetID *int64, rawURL, method string, params []map[string]any) (db.IngestDropReason, error) {
			canonicalTaskID = taskID
			if assetID != nil {
				canonicalAssetID = *assetID
			}
			canonicalURL = rawURL
			canonicalMethod = method
			return db.IngestDropNone, nil
		},
		nil,
	)
	if !ok {
		t.Fatal("expected upsertCandidateAcrossTasksWithCanonical to succeed")
	}
	if canonicalTaskID != 303 || canonicalAssetID != 777 || canonicalURL != "https://api.example.com/v2/invoices/{id}" || canonicalMethod != "PATCH" {
		t.Fatalf("canonical ingestion got task=%d asset=%d url=%q method=%q", canonicalTaskID, canonicalAssetID, canonicalURL, canonicalMethod)
	}
}
