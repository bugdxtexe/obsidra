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

// finding_filed means the hypothesis was proven and accepted as a finding:
// closing with that cause must land "confirmed", not "refuted", so the
// validation funnel and calibration can count outcomes honestly.
func TestFindingFiledHypothesisClosesConfirmed(t *testing.T) {
	d := openScratchDB(t, "_hyp_confirmed_it")
	task, err := d.CreateTask("confirmed", "Test https://api.example.com/api", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()
	ctx := context.Background()

	if got := CloseStateForCause("finding_filed"); got != "confirmed" {
		t.Fatalf("CloseStateForCause(finding_filed) = %q, want confirmed", got)
	}
	for _, cause := range []string{"waf_filtered", "auth_expired", "rate_limited", "tool_error", "budget_exhausted"} {
		if got := CloseStateForCause(cause); got != "blocked" {
			t.Fatalf("CloseStateForCause(%q) = %q, want blocked", cause, got)
		}
	}
	if got := CloseStateForCause("clean_negative"); got != "refuted" {
		t.Fatalf("CloseStateForCause(clean_negative) = %q, want refuted", got)
	}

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
	closed, err := d.CloseHypothesis(ctx, hypID, "", "proof accepted as finding #91", "finding_filed")
	if err != nil {
		t.Fatalf("closing with finding_filed: %v", err)
	}
	if closed.State != "confirmed" || closed.TerminalCause != "finding_filed" || closed.CloseReason == "" {
		t.Fatalf("expected confirmed with finding_filed cause and reason, got %+v", closed)
	}
	// A confirmed hypothesis is terminal: it cannot be reopened (reopen only
	// accepts refuted/blocked).
	if _, err := d.ReopenHypothesis(ctx, hypID, "new exchange", "recheck"); err == nil {
		t.Fatal("reopening a confirmed hypothesis must fail")
	}
}

// A caller cannot smuggle an outcome that contradicts its terminal cause.
func TestCloseHypothesisRejectsCauseStateMismatch(t *testing.T) {
	d := openScratchDB(t, "_hyp_mismatch_it")
	task, err := d.CreateTask("mismatch", "Test https://api.example.com/api", nil, 0, 0)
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
	if _, err := d.CloseHypothesis(ctx, hypID, "refuted", "mislabeled", "finding_filed"); err == nil {
		t.Fatal("refuted state with finding_filed cause must be rejected")
	}
	if _, err := d.CloseHypothesis(ctx, hypID, "confirmed", "wrong cause", "clean_negative"); err == nil {
		t.Fatal("confirmed state with clean_negative cause must be rejected")
	}
	h, err := d.GetHypothesis(ctx, hypID)
	if err != nil {
		t.Fatal(err)
	}
	if h.State != "proposed" {
		t.Fatalf("rejected closes must leave the hypothesis proposed, got %q", h.State)
	}
}

// Reopen must clear terminal_cause: a proposed row carrying a stale cause
// pollutes outcome/funnel aggregations (15 such rows existed live on 2026-12-16).
func TestReopenClearsTerminalCause(t *testing.T) {
	d := openScratchDB(t, "_hyp_reopen_it")
	task, err := d.CreateTask("reopen", "Test https://api.example.com/api", nil, 0, 0)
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
	if _, err := d.CloseHypothesis(ctx, hypID, "refuted", "ownership enforced", "clean_negative"); err != nil {
		t.Fatal(err)
	}
	reopened, err := d.ReopenHypothesis(ctx, hypID, "exchange 9911 shows cross-tenant 200", "earlier probes missed the tenant header")
	if err != nil {
		t.Fatal(err)
	}
	if reopened.State != "proposed" || reopened.TerminalCause != "" {
		t.Fatalf("reopen must clear terminal_cause, got state=%q cause=%q", reopened.State, reopened.TerminalCause)
	}
	if reopened.CloseReason == "" {
		t.Fatal("reopen should keep close_reason as history")
	}
	if reopened.NewEvidence == "" || reopened.ReopenReason == "" {
		t.Fatalf("reopen provenance missing: %+v", reopened)
	}
}
