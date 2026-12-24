package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// Saturation must not be declared from the class matrix alone while the
// deterministic canonical worklist still contains untested route/input cells.
func TestSaturationBlockedByUntestedCanonicalWorklist(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()
	if _, err := d.IngestCanonicalEndpoint(ctx, taskID, nil,
		"https://api.lab.local/api/orders/123", "GET", "test", nil); err != nil {
		t.Fatalf("ingest canonical endpoint: %v", err)
	}
	keys := make([]string, 0, len(db.CanonicalCoverageClasses))
	for _, c := range db.CanonicalCoverageClasses {
		keys = append(keys, c.Key)
	}
	raw, _ := json.Marshal(map[string]any{"classes": keys, "reason": "fixture: classes retired to test saturation gate"})
	if res, err := ts.markClassesInapplicable().Call(ctx, raw, nil); err != nil || res.IsError {
		t.Fatalf("mark_classes_inapplicable failed: %v %s", err, res.Flatten())
	}
	if m := ts.coverageMatrixForTask(); m == nil || len(m.Pending) != 0 {
		t.Fatalf("fixture: expected zero pending classes, got %+v", m)
	}
	if m := ts.coverageMatrixForTask(); m == nil || m.EligibleTotal == 0 || m.EligiblePending == 0 {
		t.Fatalf("canonical route must produce eligible pending cells, got %+v", m)
	}
	out, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := out.Flatten()
	if strings.Contains(text, `"saturation"`) {
		t.Fatalf("saturation must not fire while canonical worklist has untested object-ID cells: %s", text[:min(1200, len(text))])
	}
	// Confirm the worklist really is non-empty (so the assertion above is meaningful).
	wl, err := ts.coverageWorklist().Call(ctx, json.RawMessage(`{"limit":12}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(wl.Flatten(), "untested_object_id") {
		t.Fatalf("fixture: canonical worklist did not expose the untested object-ID cell: %s", wl.Flatten())
	}
}

// A route's eligible (surface x class) cell becomes covered only when the
// recorded coverage entry names that route/method and class with evidence.
func TestEligibleRouteCellCoveredByRecordedSurface(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()
	if _, err := d.IngestCanonicalEndpoint(ctx, taskID, nil,
		"https://api.lab.local/api/orders/123", "GET", "test", nil); err != nil {
		t.Fatalf("ingest canonical endpoint: %v", err)
	}
	// Retire target-scoped classes so only the canonical route cell remains.
	var targetKeys []string
	for _, c := range db.CanonicalCoverageClasses {
		if c.Scope == "target" {
			targetKeys = append(targetKeys, c.Key)
		}
	}
	raw, _ := json.Marshal(map[string]any{"classes": targetKeys, "reason": "fixture: no target-scoped surface"})
	if res, err := ts.markClassesInapplicable().Call(ctx, raw, nil); err != nil || res.IsError {
		t.Fatalf("mark target-scoped inapplicable: %v %s", err, res.Flatten())
	}
	m := ts.coverageMatrixForTask()
	if m == nil || m.EligiblePending == 0 {
		t.Fatalf("fixture: expected a pending eligible route cell, got %+v", m)
	}
	cov, _ := json.Marshal(map[string]any{
		"surface": "GET api.lab.local /api/orders/{id}", "risk_area": "idor",
		"outcome": "no_issue_found", "evidence": "fact 1",
	})
	if res, err := ts.recordCoverage().Call(ctx, cov, nil); err != nil || res.IsError {
		t.Fatalf("record_coverage failed: %v %s", err, res.Flatten())
	}
	m = ts.coverageMatrixForTask()
	if m == nil || m.EligiblePending != 0 {
		t.Fatalf("matching recorded surface must satisfy the eligible route cell, got %+v", m)
	}
}

func TestSaturationBlockedByCoverageFollowUp(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	ctx := context.Background()
	keys := make([]string, 0, len(db.CanonicalCoverageClasses))
	for _, c := range db.CanonicalCoverageClasses {
		keys = append(keys, c.Key)
	}
	raw, _ := json.Marshal(map[string]any{"classes": keys, "reason": "fixture: classes retired"})
	if res, err := ts.markClassesInapplicable().Call(ctx, raw, nil); err != nil || res.IsError {
		t.Fatalf("mark_classes_inapplicable failed: %v %s", err, res.Flatten())
	}
	cov, _ := json.Marshal(map[string]any{
		"surface": "GET /api/orders/{id}", "risk_area": "idor",
		"outcome": "needs_follow_up", "reason": "cross-tenant replay still open",
	})
	if res, err := ts.recordCoverage().Call(ctx, cov, nil); err != nil || res.IsError {
		t.Fatalf("record_coverage failed: %v %s", err, res.Flatten())
	}
	if m := ts.coverageMatrixForTask(); m == nil || len(m.Pending) != 0 || len(m.FollowUp) == 0 {
		t.Fatalf("fixture: expected zero pending and a follow_up class, got %+v", m)
	}
	out, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.Flatten(), `"saturation"`) {
		t.Fatalf("saturation must not fire while a coverage class has an open follow_up: %s", out.Flatten()[:min(1200, len(out.Flatten()))])
	}
}

func TestCoverageMatrixToolIsCompactWithDetailsOnDemand(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	ctx := context.Background()
	compact, err := ts.coverageMatrixTool().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || compact.IsError {
		t.Fatalf("coverage_matrix compact call: %v %s", err, compact.Flatten())
	}
	text := compact.Flatten()
	if !strings.Contains(text, `"cells_total"`) || !strings.Contains(text, `"eligible_total"`) || strings.Contains(text, `"classes"`) {
		t.Fatalf("compact coverage_matrix must carry cell counts and omit the full class rows: %s", text[:min(500, len(text))])
	}
	details, err := ts.coverageMatrixTool().Call(ctx, json.RawMessage(`{"include_details":true}`), nil)
	if err != nil || details.IsError {
		t.Fatalf("coverage_matrix details call: %v %s", err, details.Flatten())
	}
	if !strings.Contains(details.Flatten(), `"classes"`) || !strings.Contains(details.Flatten(), `"eligible_pending_cells"`) {
		t.Fatalf("include_details=true must return the full class rows: %s", details.Flatten()[:min(500, len(details.Flatten()))])
	}
}
