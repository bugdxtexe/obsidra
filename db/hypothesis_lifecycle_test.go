package db

import (
	"context"
	"testing"
)

// The hypothesis close/reopen lifecycle: closing requires a reason and a valid
// terminal state, stores the reason, and — for refuted closes only — marks the
// hypothesis's canonical coordinates tested so the backlog stops offering the
// disproven direction (a blocked close deliberately leaves the coordinate
// offerable: the blocker may be temporary); reopening requires both new evidence
// and a reason, and returns the row to proposed.
func TestCloseReopenHypothesisLifecycle(t *testing.T) {
	d := openScratchDB(t, "_hyp_lifecycle_it")
	// The goal names the test host: a scope-less task authorizes only hosts its
	// own description/goal names (explicit-target fallback), and ingest refuses
	// anything else.
	task, err := d.CreateTask("lifecycle", "Test https://api.example.com/api", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()
	ctx := context.Background()

	routeID, err := d.IngestCanonicalEndpoint(ctx, task.ID, nil,
		"https://api.example.com/api/v3/145681539/products", "GET", "test", []map[string]any{{"name": "id", "location": "query"}})
	if err != nil || routeID == 0 {
		t.Fatalf("ingest route: %v (id=%d)", err, routeID)
	}

	hypID, err := d.ProposeHypothesis(ctx, Hypothesis{
		TaskID: task.ID, ExplorationID: task.ExplorationID,
		VulnClass: "idor", ClaimSummary: "products id is cross-tenant readable", RouteID: &routeID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Closing without a reason is refused; nothing changes.
	if _, err := d.CloseHypothesis(ctx, hypID, "refuted", "  ", ""); err == nil {
		t.Fatal("close without close_reason must fail")
	}
	// A bogus terminal cause is refused before touching the row.
	if _, err := d.CloseHypothesis(ctx, hypID, "refuted", "disproven", "made_up_cause"); err == nil {
		t.Fatal("close with unknown terminal_cause must fail")
	}
	// A blocking cause closes as blocked, not refuted.
	closed, err := d.CloseHypothesis(ctx, hypID, CloseStateForCause("waf_filtered"), "edge rejects all cross-tenant probes", "waf_filtered")
	if err != nil {
		t.Fatal(err)
	}
	if closed.State != "blocked" || closed.CloseReason == "" {
		t.Fatalf("expected blocked with reason, got %+v", closed)
	}
	// The coordinate stays offerable: a blocked close means testing never really
	// happened (WAF/auth/rate-limit/budget), so marking tested_classes would let a
	// temporary blocker suppress retries forever. Only "refuted" marks coordinates
	// (deliberate: shouldMarkHypothesisCoordinatesTested, added in 7a7aeae; the
	// refuted positive case is covered by TestCanonicalSurfaceScansTestedClasses).
	var classes stringArray
	if err := d.QueryRowContext(ctx, `SELECT tested_classes FROM canonical_inputs WHERE route_id=$1 LIMIT 1`, routeID).Scan(&classes); err != nil {
		t.Fatal(err)
	}
	if len(classes) != 0 {
		t.Fatalf("blocked close must not mark its route's inputs tested, got %v", classes)
	}
	// It is visible to the add_intent guard's source.
	closedList, err := d.ClosedHypothesesForTask(ctx, task.ID)
	if err != nil || len(closedList) != 1 {
		t.Fatalf("closed list: %v %d", err, len(closedList))
	}
	// Closing again is an error, not a no-op.
	if _, err := d.CloseHypothesis(ctx, hypID, "refuted", "again", ""); err == nil {
		t.Fatal("closing an already-closed hypothesis must fail")
	}
	// Reopen needs both fields.
	if _, err := d.ReopenHypothesis(ctx, hypID, "new exchange shows 200", ""); err == nil {
		t.Fatal("reopen without reopen_reason must fail")
	}
	reopened, err := d.ReopenHypothesis(ctx, hypID, "exchange 9911 shows cross-tenant 200", "earlier probes missed the tenant header")
	if err != nil {
		t.Fatal(err)
	}
	if reopened.State != "proposed" || reopened.NewEvidence == "" || reopened.ReopenReason == "" {
		t.Fatalf("expected proposed with reopen provenance, got %+v", reopened)
	}
	if n, _ := d.ClosedHypothesesForTask(ctx, task.ID); len(n) != 0 {
		t.Fatalf("reopened hypothesis must leave the guard source: %d", len(n))
	}
}

// The production path behind canonical_surface_matrix's 55/144 live error rate:
// reading a canonical surface whose inputs carry tested_classes must scan cleanly.
func TestCanonicalSurfaceScansTestedClasses(t *testing.T) {
	d := openScratchDB(t, "_hyp_surface_it")
	task, err := d.CreateTask("surface", "Test https://api.example.com/api", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()
	ctx := context.Background()

	routeID, err := d.IngestCanonicalEndpoint(ctx, task.ID, nil,
		"https://api.example.com/api/v3/1001/products", "GET", "test", []map[string]any{{"name": "id", "location": "query"}})
	if err != nil || routeID == 0 {
		t.Fatalf("ingest: %v (id=%d)", err, routeID)
	}
	hypID, err := d.ProposeHypothesis(ctx, Hypothesis{
		TaskID: task.ID, ExplorationID: task.ExplorationID,
		VulnClass: "idor", ClaimSummary: "products id cross-tenant", RouteID: &routeID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CloseHypothesis(ctx, hypID, "refuted", "ownership enforced", "clean_negative"); err != nil {
		t.Fatal(err)
	}
	routes, inputs, hyps, err := d.ListTaskCanonicalSurface(ctx, task.ID, 50)
	if err != nil {
		t.Fatalf("ListTaskCanonicalSurface: %v", err)
	}
	if len(routes) == 0 || len(inputs) == 0 || len(hyps) == 0 {
		t.Fatalf("surface incomplete: routes=%d inputs=%d hyps=%d", len(routes), len(inputs), len(hyps))
	}
	marked := false
	for _, in := range inputs {
		for _, c := range in.TestedClasses {
			if c == "idor" {
				marked = true
			}
		}
	}
	if !marked {
		t.Fatal("closed hypothesis's class must be visible in the surface's tested_classes")
	}
	// The untested backlog no longer offers the closed coordinate.
	untested, err := d.UntestedCanonicalInputs(ctx, task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range untested {
		if in.RouteID == routeID {
			t.Fatalf("closed coordinate must leave the untested backlog, found input %d", in.ID)
		}
	}
}
