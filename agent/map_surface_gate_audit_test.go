package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// cleanupMapSurfaceGate deletes this test's endpoint URLs and canonical routes so a
// rerun on the shared audit database starts clean (DeleteTask alone leaves assets).
func cleanupMapSurfaceGate(t *testing.T, d *db.DB, taskID int64, hosts, urls []string) {
	t.Helper()
	for _, host := range hosts {
		if _, err := d.Exec(`DELETE FROM canonical_routes WHERE task_id=$1 AND authority=$2`, taskID, host); err != nil {
			t.Fatalf("cleanup canonical route %s: %v", host, err)
		}
	}
	for _, u := range urls {
		if _, err := d.Exec(`DELETE FROM assets WHERE type='endpoint' AND url=$1`, u); err != nil {
			t.Fatalf("cleanup asset %s: %v", u, err)
		}
	}
}

// AF-08 regression: map_surface used to write endpoint assets directly with UpsertEndpoint,
// bypassing the shared asset gate (global/task block rules and a task allowlist). Its
// promotions must go through ingest.Insert with the gate, and a rejected route must not
// create an endpoint asset or a canonical route.
func TestMapSurfaceHonorsGlobalAssetBlockRule(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	for _, host := range []string{"cert-api.example.test", "blocked-api.example.test"} {
		if _, err := d.Assets().AddAgentScope(taskID, "root_domain", host, "AF-08 block-rule audit", "agent"); err != nil {
			t.Fatal(err)
		}
	}
	rule, err := d.CreateAssetInterceptRule("fuzzy_domain", "blocked-api.example.test", "AF-08 audit block", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetInterceptRule(rule.ID) })

	certPage := "https://cert-api.example.test/index.html"
	blockedPage := "https://blocked-api.example.test/index.html"
	hosts := []string{"cert-api.example.test", "blocked-api.example.test"}
	urls := []string{"https://cert-api.example.test/api/v1/patrons", "https://blocked-api.example.test/api/v1/blocked"}
	cleanupMapSurfaceGate(t, d, taskID, hosts, urls)
	t.Cleanup(func() { cleanupMapSurfaceGate(t, d, taskID, hosts, urls) })
	SetSurfaceFetch(func(_ context.Context, u string) (int, string, []byte, error) {
		switch u {
		case certPage:
			return 200, "text/html", []byte(`<html><script src="/app.js"></script></html>`), nil
		case "https://cert-api.example.test/app.js":
			return 200, "application/javascript", []byte(`fetch("/api/v1/patrons", {method:"POST"});`), nil
		case blockedPage:
			return 200, "text/html", []byte(`<html><script src="/app.js"></script></html>`), nil
		case "https://blocked-api.example.test/app.js":
			return 200, "application/javascript", []byte(`fetch("/api/v1/blocked", {method:"POST"});`), nil
		}
		return 404, "text/plain", nil, nil
	})
	t.Cleanup(func() { SetSurfaceFetch(nil) })

	callMap := func(page string) SurfaceSummary {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"url": page})
		res, err := ts.mapSurface().Call(context.Background(), json.RawMessage(raw), nil)
		if err != nil || res.IsError {
			t.Fatalf("map_surface(%s) failed: %v %s", page, err, res.Flatten())
		}
		var summary SurfaceSummary
		if err := json.Unmarshal([]byte(res.Flatten()), &summary); err != nil {
			t.Fatalf("parse summary %q: %v", res.Flatten(), err)
		}
		return summary
	}

	// Control: the in-scope, unblocked host is still promoted through the shared path.
	okSummary := callMap(certPage)
	if okSummary.AssetsRegistered != 1 {
		t.Fatalf("control host assets registered=%d, want 1; summary=%+v", okSummary.AssetsRegistered, okSummary)
	}
	var assetCount int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type='endpoint' AND url=$1`, "https://cert-api.example.test/api/v1/patrons").Scan(&assetCount); err != nil {
		t.Fatal(err)
	}
	if assetCount != 1 {
		t.Fatalf("control endpoint asset count=%d, want 1", assetCount)
	}

	// Blocked host: the gate must reject before any asset/canonical write.
	blocked := callMap(blockedPage)
	if blocked.AssetsRegistered != 0 {
		t.Fatalf("blocked host assets registered=%d, want 0; summary=%+v", blocked.AssetsRegistered, blocked)
	}
	joined := strings.Join(blocked.Skipped, ";")
	if !strings.Contains(joined, "insertion is forbidden") {
		t.Fatalf("blocked host summary must name gate rejection, got skipped=%v", blocked.Skipped)
	}
	assetCount = 0
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type='endpoint' AND url=$1`, "https://blocked-api.example.test/api/v1/blocked").Scan(&assetCount); err != nil {
		t.Fatal(err)
	}
	if assetCount != 0 {
		t.Fatalf("blocked host endpoint asset count=%d, want 0", assetCount)
	}
	var routeCount int
	if err := d.QueryRow(`SELECT count(*) FROM canonical_routes WHERE task_id=$1 AND authority=$2`, taskID, "blocked-api.example.test").Scan(&routeCount); err != nil {
		t.Fatal(err)
	}
	if routeCount != 0 {
		t.Fatalf("blocked host canonical route count=%d, want 0", routeCount)
	}
}

func TestMapSurfaceHonorsTaskAllowlist(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	for _, host := range []string{"cert-api.example.test", "other-api.example.test"} {
		if _, err := d.Assets().AddAgentScope(taskID, "root_domain", host, "AF-08 allowlist audit", "agent"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Assets().CreateTaskInterceptRule(taskID, "allow", "exact_domain", "cert-api.example.test", "AF-08 audit allow", true); err != nil {
		t.Fatal(err)
	}

	certPage := "https://cert-api.example.test/index.html"
	otherPage := "https://other-api.example.test/index.html"
	hosts := []string{"cert-api.example.test", "other-api.example.test"}
	urls := []string{"https://cert-api.example.test/api/v1/patrons", "https://other-api.example.test/api/v1/other"}
	cleanupMapSurfaceGate(t, d, taskID, hosts, urls)
	t.Cleanup(func() { cleanupMapSurfaceGate(t, d, taskID, hosts, urls) })
	SetSurfaceFetch(func(_ context.Context, u string) (int, string, []byte, error) {
		switch u {
		case certPage:
			return 200, "text/html", []byte(`<html><script src="/app.js"></script></html>`), nil
		case "https://cert-api.example.test/app.js":
			return 200, "application/javascript", []byte(`fetch("/api/v1/patrons", {method:"POST"});`), nil
		case otherPage:
			return 200, "text/html", []byte(`<html><script src="/app.js"></script></html>`), nil
		case "https://other-api.example.test/app.js":
			return 200, "application/javascript", []byte(`fetch("/api/v1/other", {method:"POST"});`), nil
		}
		return 404, "text/plain", nil, nil
	})
	t.Cleanup(func() { SetSurfaceFetch(nil) })

	callMap := func(page string) SurfaceSummary {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"url": page})
		res, err := ts.mapSurface().Call(context.Background(), json.RawMessage(raw), nil)
		if err != nil || res.IsError {
			t.Fatalf("map_surface(%s) failed: %v %s", page, err, res.Flatten())
		}
		var summary SurfaceSummary
		if err := json.Unmarshal([]byte(res.Flatten()), &summary); err != nil {
			t.Fatalf("parse summary %q: %v", res.Flatten(), err)
		}
		return summary
	}

	allowed := callMap(certPage)
	if allowed.AssetsRegistered != 1 {
		t.Fatalf("allowlisted host assets registered=%d, want 1; summary=%+v", allowed.AssetsRegistered, allowed)
	}
	denied := callMap(otherPage)
	if denied.AssetsRegistered != 0 {
		t.Fatalf("out-of-allowlist host assets registered=%d, want 0; summary=%+v", denied.AssetsRegistered, denied)
	}
	if joined := strings.Join(denied.Skipped, ";"); !strings.Contains(joined, "insertion is forbidden") {
		t.Fatalf("out-of-allowlist summary must name gate rejection, got skipped=%v", denied.Skipped)
	}
	var assetCount, routeCount int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type='endpoint' AND url=$1`, "https://other-api.example.test/api/v1/other").Scan(&assetCount); err != nil {
		t.Fatal(err)
	}
	if assetCount != 0 {
		t.Fatalf("out-of-allowlist endpoint asset count=%d, want 0", assetCount)
	}
	if err := d.QueryRow(`SELECT count(*) FROM canonical_routes WHERE task_id=$1 AND authority=$2`, taskID, "other-api.example.test").Scan(&routeCount); err != nil {
		t.Fatal(err)
	}
	if routeCount != 0 {
		t.Fatalf("out-of-allowlist canonical route count=%d, want 0", routeCount)
	}
}
