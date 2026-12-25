package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestCoverageAuditMatchesCoverageMatrix(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	ctx := context.Background()
	audit, err := ts.coverageAuditTool().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || audit.IsError {
		t.Fatalf("coverage_audit: %v %s", err, audit.Flatten())
	}
	matrix, err := ts.coverageMatrixTool().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || matrix.IsError {
		t.Fatalf("coverage_matrix: %v %s", err, matrix.Flatten())
	}
	var a, m map[string]any
	if err := json.Unmarshal([]byte(audit.Flatten()), &a); err != nil {
		t.Fatalf("audit json: %v", err)
	}
	if err := json.Unmarshal([]byte(matrix.Flatten()), &m); err != nil {
		t.Fatalf("matrix json: %v", err)
	}
	for _, k := range []string{"eligible_total", "eligible_covered", "eligible_pending", "discovery_complete", "unknown_surface_pending"} {
		if a[k] != m[k] {
			t.Fatalf("coverage_audit.%s = %v, coverage_matrix.%s = %v; must agree", k, a[k], k, m[k])
		}
	}
	if a["unknown_surface_pending"] != true || a["discovery_complete"] != false {
		t.Fatalf("fresh task should have pending unknown surface: %+v", a)
	}
}

func TestCoverageMatrixFlagsTruncatedCanonicalSurface(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	for i := 0; i < 401; i++ {
		if _, err := d.Exec(`INSERT INTO canonical_routes(task_id, authority, method, path_template) VALUES($1,'api.test','GET',$2)`, taskID, fmt.Sprintf("/api/r%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	m := ts.coverageMatrixForTask()
	if m == nil || !m.CanonicalSurfaceTruncated || m.CanonicalRoutesTotal != 401 {
		t.Fatalf("coverage matrix did not report truncated canonical surface: %+v", m)
	}
	out, err := ts.graphOverview().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || out.IsError || !strings.Contains(out.Flatten(), `"canonical_surface_truncated":true`) {
		t.Fatalf("graph_overview missing canonical truncation signal: err=%v out=%s", err, out.Flatten()[:min(800, len(out.Flatten()))])
	}
}
