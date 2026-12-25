package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// Saturation signal: when no intent is open and coverage_matrix.pending is
// empty, graph_overview.saturation tells the planner there is no queued or
// uncovered work left and what to do next (dispatch one bounded lead or close).
func TestGraphOverviewSaturationWhenFrontierEmptyAndCoverageComplete(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	ctx := context.Background()
	out, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.Flatten(), `"saturation"`) {
		t.Fatalf("saturation must not appear while coverage classes are still pending")
	}
	keys := make([]string, 0, len(db.CanonicalCoverageClasses))
	for _, c := range db.CanonicalCoverageClasses {
		keys = append(keys, c.Key)
	}
	raw, _ := json.Marshal(map[string]any{"classes": keys, "reason": "test fixture: single-host target, all classes retired"})
	res, err := ts.markClassesInapplicable().Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("mark_classes_inapplicable failed: %v %s", err, res.Flatten())
	}
	if out, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil); err != nil || strings.Contains(out.Flatten(), `"saturation"`) || !strings.Contains(out.Flatten(), `"unknown_surface_pending":true`) {
		t.Fatalf("saturation must stay blocked while unknown surface is pending: err=%v out=%s", err, out.Flatten()[:min(800, len(out.Flatten()))])
	}
	// A complete discovery artifact is required before saturation can be
	// declared; otherwise undiscovered routes/chains remain outside the map.
	disc, err := ts.recordCoverage().Call(ctx, json.RawMessage(`{
		"surface": "https://api.test/",
		"risk_area": "route_discovery",
		"outcome": "no_issue_found",
		"discovery_artifact": {
			"wordlist_run": {"wordlist": "fixture.txt", "entries_tested": 500, "tool_output_refs": ["fixture-sweep"]},
			"nested_paths": ["/api/orders/{id}"],
			"parameters_tested": ["id"],
			"method_matrix": ["GET", "POST"],
			"static_docs_js_reviewed": ["/openapi.json"]
		}
	}`), nil)
	if err != nil || disc.IsError {
		t.Fatalf("complete discovery artifact rejected: %v %s", err, disc.Flatten())
	}
	if m := ts.coverageMatrixForTask(); m == nil || len(m.Pending) != 0 {
		t.Fatalf("fixture: expected zero pending classes, got %d", len(m.Pending))
	}
	out, err = ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := out.Flatten()
	if !strings.Contains(text, `"saturation"`) || !strings.Contains(text, "No queued/uncovered work on the discovered map") || !strings.Contains(text, "Dispatch depth/escalation on the best lead") {
		t.Fatalf("graph_overview.saturation missing or wrong: %s", text[:min(1200, len(text))])
	}
	// A new intent fills the frontier: saturation disappears.
	if o, isErr := addIntentOutcome(t, ts, map[string]any{"summary": "One bounded lead dispatch after saturation", "vuln_class": "idor"}); isErr {
		t.Fatalf("add_intent failed: %s", o)
	}
	out, err = ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.Flatten(), `"saturation"`) {
		t.Fatalf("saturation must clear once an intent is open")
	}
}

// Overdue flag: a running intent past a normal worker run (>= 40 min) carries
// overdue=true so the planner can steer it or read its trace.
func TestGraphOverviewRunningIntentOverdueFlag(t *testing.T) {
	ts, d, _ := discoveryToolSet(t)
	ctx := context.Background()
	if o, isErr := addIntentOutcome(t, ts, map[string]any{"summary": "Stuck idor sweep on the records endpoint", "vuln_class": "idor"}); isErr {
		t.Fatalf("add_intent failed: %s", o)
	}
	ints, _ := ts.ts.ListByKind(db.KindIntent, 5)
	if len(ints) == 0 {
		t.Fatal("intent not listed")
	}
	if _, err := d.Exec(`UPDATE exploration_nodes SET state='running', created_at=now()-interval '50 minutes' WHERE id=$1`, ints[0].ID); err != nil {
		t.Fatal(err)
	}
	ov, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := ov.Flatten()
	i := strings.Index(text, `"running_intents"`)
	if i < 0 {
		t.Fatal("running_intents missing")
	}
	seg := text[i:]
	if j := strings.Index(seg, `"overdue":true`); j < 0 || j > 700 {
		t.Fatalf("running intent past 40 min has no overdue flag: %s", seg[:min(700, len(seg))])
	}
	// Fresh running intent (10 min) is not overdue.
	if _, err := d.Exec(`UPDATE exploration_nodes SET created_at=now()-interval '10 minutes' WHERE id=$1`, ints[0].ID); err != nil {
		t.Fatal(err)
	}
	ov, err = ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text = ov.Flatten()
	i = strings.Index(text, `"running_intents"`)
	seg = text[i:]
	if j := strings.Index(seg, `"overdue"`); j >= 0 && j < 500 {
		t.Fatalf("fresh running intent must not be overdue: %s", seg[:min(500, len(seg))])
	}
}

// Stall note now tells the planner what the next round must do.
func TestPlannerStallNoteHasNextRoundDirective(t *testing.T) {
	note := plannerStallNote(false, true, 0, false)
	for _, want := range []string{"Next round: dispatch ONE bounded intent on the best remaining lead", "do not re-read the same ledger"} {
		if !strings.Contains(note, want) {
			t.Errorf("stall note missing %q: %s", want, note)
		}
	}
}

// Guidance carries the saturation playbook and the overdue steering rule.
func TestPlannerGuidanceSaturationAndOverdue(t *testing.T) {
	for _, want := range []string{"Saturation playbook.", "graph_overview.saturation", "overdue=true", "elapsed_min reaches 40"} {
		if !strings.Contains(bugBountyPlannerGuidance, want) {
			t.Errorf("planner guidance missing %q", want)
		}
	}
}
