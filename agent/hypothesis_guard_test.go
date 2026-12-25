package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"obsidra/db"
)

// The guard matcher is coordinate-based by design: a live replay (49 hypotheses x
// 548 intents) showed normalized-text equality and substring matching fire zero
// times on real phrasings, while host+class matching fires 36 times, all false
// positives. These tests pin the matching rules that survived the replay.
func TestMatchClosedHypothesis(t *testing.T) {
	route, otherRoute, input := int64(10), int64(11), int64(20)
	hyps := []db.Hypothesis{
		{ID: 1, VulnClass: "idor", RouteID: &route, State: "refuted", CloseReason: "ownership enforced"},
		{ID: 2, VulnClass: "ssrf", InputID: &input, State: "blocked", CloseReason: "egress denied"},
	}
	// Same route, same class: variant of a dead direction.
	if m := matchClosedHypothesis(hyps, 0, route, 0, "idor"); m == nil || m.ID != 1 {
		t.Fatalf("route+class variant must match #1, got %v", m)
	}
	// Same route, different class: a different question on the same route is allowed.
	if m := matchClosedHypothesis(hyps, 0, route, 0, "xss"); m != nil {
		t.Fatalf("different class on the same route must not match, got #%d", m.ID)
	}
	// Same route, unclassified intent: the coordinate alone is specific enough.
	if m := matchClosedHypothesis(hyps, 0, route, 0, ""); m == nil || m.ID != 1 {
		t.Fatalf("unclassified intent on a closed route must match #1, got %v", m)
	}
	// A different route shares nothing.
	if m := matchClosedHypothesis(hyps, 0, otherRoute, 0, "idor"); m != nil {
		t.Fatalf("different route must not match, got #%d", m.ID)
	}
	// Explicit id linkage matches regardless of coordinates.
	if m := matchClosedHypothesis(hyps, 2, 0, 0, "idor"); m == nil || m.ID != 2 {
		t.Fatalf("explicit hypothesis_id must match #2, got %v", m)
	}
	// Class synonyms normalize (vertical-bar classes compare by normalized form).
	if m := matchClosedHypothesis(hyps, 0, route, 0, "IDOR"); m == nil || m.ID != 1 {
		t.Fatalf("class normalization must match #1, got %v", m)
	}
}

// End to end through the store: a closed hypothesis blocks an intent that shares
// its canonical coordinate, and supplying new evidence + a reopen reason lets
// the intent through — with the reopen committed by addOneIntent at intent
// creation, not by validation (AG-7).
func TestCheckClosedHypothesisGuardEndToEnd(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()

	routeID, err := d.IngestCanonicalEndpoint(ctx, taskID, nil,
		"https://api.lab.local/api/v1/1001/orders", "GET", "test", nil)
	if err != nil || routeID == 0 {
		t.Fatalf("ingest route: %v (id=%d)", err, routeID)
	}
	hypID, err := d.ProposeHypothesis(ctx, db.Hypothesis{
		TaskID: taskID, ExplorationID: ts.ts.ID(),
		VulnClass: "idor", ClaimSummary: "orders id is cross-tenant readable", RouteID: &routeID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CloseHypothesis(ctx, hypID, "refuted", "server enforces ownership on every variant", "clean_negative"); err != nil {
		t.Fatal(err)
	}

	// A variant on the same route+class is refused with the close reason quoted.
	err = ts.checkClosedHypothesis(0, routeID, 0, "idor", "", "")
	if err == nil || !strings.Contains(err.Error(), "server enforces ownership") {
		t.Fatalf("variant must be refused with close reason, got %v", err)
	}
	// A different class on the same route is not a variant.
	if err := ts.checkClosedHypothesis(0, routeID, 0, "ssrf", "", ""); err != nil {
		t.Fatalf("different class must pass, got %v", err)
	}
	// AG-7: validation alone must NOT reopen — supplying both fields passes
	// the check but leaves the hypothesis closed. The reopen is committed
	// by addOneIntent only after the intent itself is created, so a failed
	// intent creation cannot mutate the ledger.
	if err := ts.checkClosedHypothesis(0, routeID, 0, "idor", "exchange 77 shows 200 for foreign order", "earlier probes missed the tenant header"); err != nil {
		t.Fatalf("reopen with evidence must pass validation, got %v", err)
	}
	h, err := d.GetHypothesis(ctx, hypID)
	if err != nil {
		t.Fatal(err)
	}
	if h.State == "proposed" {
		t.Fatalf("validation must not reopen the hypothesis (side effect at check time), got %+v", h)
	}
	// Committing the intent through addOneIntent performs the reopen.
	intentID, _, err := ts.addOneIntent(intentItem{
		Summary:      "Retry cross-tenant invoice read with tenant header variant",
		VulnClass:    "idor",
		RouteID:      json.RawMessage(strconv.FormatInt(routeID, 10)),
		NewEvidence:  "exchange 77 shows 200 for foreign order",
		ReopenReason: "earlier probes missed the tenant header",
		Experiment:   json.RawMessage(`{"expected_outcome":"reopened hypothesis intent proceeds","value_estimate_usd":100,"uncertainty_rationale":"hypothesis guard test fixture","falsifiers":["header variant still rejected"],"competing_hypothesis_ids":[]}`),
	})
	if err != nil || intentID == 0 {
		t.Fatalf("addOneIntent with reopen fields must create the intent: id=%d err=%v", intentID, err)
	}
	h, err = d.GetHypothesis(ctx, hypID)
	if err != nil {
		t.Fatal(err)
	}
	if h.State != "proposed" || h.NewEvidence == "" {
		t.Fatalf("hypothesis must be reopened with evidence stored after intent commit, got %+v", h)
	}
	// Reopened means open: the guard no longer blocks.
	if err := ts.checkClosedHypothesis(0, routeID, 0, "idor", "", ""); err != nil {
		t.Fatalf("reopened hypothesis must not block, got %v", err)
	}
}
