package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// addIntentOutcome calls add_intent and returns (flattened text, isError).
func addIntentOutcome(t *testing.T, ts *ToolSet, payload map[string]any) (string, bool) {
	t.Helper()
	if _, ok := payload["experiment"]; !ok {
		payload["experiment"] = map[string]any{
			"expected_outcome": "observable target behavior changes", "value_estimate_usd": 1000.0,
			"uncertainty_rationale": "test fixture", "falsifiers": []any{"control holds"},
			"negative_control":         "same request without the suspect parameter or with the owner baseline",
			"competing_hypothesis_ids": []any{},
		}
	}
	raw, _ := json.Marshal(payload)
	res, err := ts.addIntent().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("add_intent transport error: %v", err)
	}
	return res.Flatten(), res.IsError
}

// TestPlannerDispatchGuardCapsEscalations: one active escalation per finding and
// at most maxActiveEscalationIntents in total; a third escalation is refused.
func TestPlannerDispatchGuardCapsEscalations(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	esc := func(fid int, tag string) map[string]any {
		return map[string]any{
			"summary":               "Escalate finding " + tag + " through a new capability to takeover",
			"vuln_class":            "path-traversal",
			"escalation_finding_id": fid,
			"escalation_hypothesis": "new capability yields higher impact",
			"expected_impact":       "account takeover",
		}
	}
	if out, isErr := addIntentOutcome(t, ts, esc(9001, "A")); isErr {
		t.Fatalf("first escalation refused: %s", out)
	}
	if out, isErr := addIntentOutcome(t, ts, esc(9002, "B")); isErr {
		t.Fatalf("second escalation refused: %s", out)
	}
	out, isErr := addIntentOutcome(t, ts, esc(9003, "C"))
	if !isErr || !strings.Contains(out, "escalation intents open/running") {
		t.Fatalf("third escalation must hit the total cap, got isErr=%v: %s", isErr, out)
	}
	// A second escalation for a finding that already has an active one is refused
	// on the per-finding rule (checked before the total cap).
	out, isErr = addIntentOutcome(t, ts, esc(9001, "A2"))
	if !isErr || !strings.Contains(out, "already has an active escalation intent") {
		t.Fatalf("duplicate escalation for the same finding must be refused, got isErr=%v: %s", isErr, out)
	}
}

func TestPlannerDispatchGuardCapsLowYieldBreadth(t *testing.T) {
	ts, d, _ := discoveryToolSet(t)
	finishLatest := func() {
		t.Helper()
		var id int64
		if err := d.QueryRow(`SELECT id FROM exploration_nodes WHERE kind='intent' ORDER BY id DESC LIMIT 1`).Scan(&id); err != nil {
			t.Fatalf("find latest intent: %v", err)
		}
		if _, err := d.Exec(`UPDATE exploration_nodes SET state='done' WHERE id=$1`, id); err != nil {
			t.Fatalf("settle intent %d: %v", id, err)
		}
	}
	if out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "Open redirect check on the login return URL", "vuln_class": "open-redirect",
	}); isErr {
		t.Fatalf("first low-yield intent refused: %s", out)
	}
	out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "CORS check on the authenticated profile endpoint", "vuln_class": "cors",
	})
	if !isErr || !strings.Contains(out, "low-yield breadth cap") {
		t.Fatalf("second active low-yield intent must hit the active cap, got isErr=%v: %s", isErr, out)
	}
	finishLatest()
	for i := 0; i < 3; i++ {
		if out, isErr := addIntentOutcome(t, ts, map[string]any{
			"summary": fmt.Sprintf("Open redirect follow-up variant %d on login return URL", i), "vuln_class": "open-redirect",
		}); isErr {
			t.Fatalf("low-yield attempt %d within total cap refused: %s", i+2, out)
		}
		finishLatest()
	}
	out, isErr = addIntentOutcome(t, ts, map[string]any{
		"summary": "Another open redirect sweep on login return URL", "vuln_class": "open-redirect",
	})
	if !isErr || !strings.Contains(out, "low-yield attempt cap") {
		t.Fatalf("fifth low-yield attempt must hit the total cap, got isErr=%v: %s", isErr, out)
	}
	bal := ts.dispatchBalance()
	if bal == nil || bal["max_active_low_yield"] != maxActiveLowYieldIntents || bal["low_yield_attempt_cap"] != maxLowYieldAttemptsPerClass {
		t.Fatalf("dispatch balance missing low-yield caps: %+v", bal)
	}
}

func TestLowYieldCapDoesNotCountExemptReconIntent(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	if out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "Recon the docs site for info disclosure hints", "vuln_class": "info-disclosure", "kind": "recon",
	}); isErr {
		t.Fatalf("recon intent refused: %s", out)
	}
	if out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "Open redirect check on the login return URL", "vuln_class": "open-redirect",
	}); isErr {
		t.Fatalf("exempt recon intent must not consume the low-yield active cap: %s", out)
	}
}

// TestPlannerDispatchGuardCoverageFirst: while the coverage matrix has pending
// classes, a planner intent on an already-covered class is refused and the error
// names the pending list; a pending class is accepted, up to the per-class cap.
func TestPlannerDispatchGuardCoverageFirst(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	ctx := context.Background()
	res, err := ts.recordCoverage().Call(ctx, json.RawMessage(`{"surface":"https://api.lab.local/api/v1/items","risk_area":"idor","outcome":"no_issue_found","evidence":"cross-tenant GET returned 403"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_coverage setup failed: %v %s", err, res.Flatten())
	}
	out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "Another IDOR sweep on the items API object routes", "vuln_class": "idor",
	})
	if !isErr || !strings.Contains(out, "coverage-first guard") {
		t.Fatalf("covered class must be refused while classes are pending, got isErr=%v: %s", isErr, out)
	}
	// A pending class is accepted.
	if out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "SSRF probe on the webhook URL field of integrations", "vuln_class": "ssrf",
	}); isErr {
		t.Fatalf("pending class must be accepted: %s", out)
	}
	if out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "SSRF probe on the avatar image-fetch URL field", "vuln_class": "ssrf",
	}); isErr {
		t.Fatalf("second pending-class intent must be accepted: %s", out)
	}
	out, isErr = addIntentOutcome(t, ts, map[string]any{
		"summary": "SSRF probe on the import-from-URL field of exports", "vuln_class": "ssrf",
	})
	if !isErr || !strings.Contains(out, "concentration guard") {
		t.Fatalf("third active intent on one pending class must hit the class cap, got isErr=%v: %s", isErr, out)
	}
}

func TestPlannerDispatchGuardExploitRequiresDepth(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	if res, err := ts.recordCoverage().Call(context.Background(), json.RawMessage(`{"surface":"https://api.test/","risk_area":"idor","outcome":"no_issue_found","evidence":"cross-tenant control returned 403"}`), nil); err != nil || res.IsError {
		t.Fatalf("seed covered class: %v %s", err, res.Flatten())
	}
	// No finding/primitive exists: an exploit-labelled intent must not bypass
	// the coverage-first guard merely by changing its kind.
	if err := ts.plannerDispatchGuard("idor", 0, 0, 0, "exploit"); err == nil || !strings.Contains(err.Error(), "coverage-first guard") {
		t.Fatalf("exploit without depth must hit coverage-first guard, got %v", err)
	}
	if err := ts.plannerDispatchGuard("idor", 0, 42, 0, "exploit"); err != nil {
		t.Fatalf("triage follow-up must be exempt: %v", err)
	}
	if err := ts.plannerDispatchGuard("idor", 0, 0, 0, "recon"); err != nil {
		t.Fatalf("recon must be exempt: %v", err)
	}
	if err := ts.plannerDispatchGuard("idor", 0, 0, 0, "browser"); err != nil {
		t.Fatalf("browser exploration lane must be exempt from the coverage-first guard: %v", err)
	}
}

func TestActiveIntentSnapshotDoesNotDropBeyond200(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	for i := 0; i < 205; i++ {
		if _, err := ts.ts.AddIntent(map[string]any{"summary": fmt.Sprintf("active direction %d", i), "vuln_class": "idor"}, 10, nil, "planner"); err != nil {
			t.Fatalf("add intent %d: %v", i, err)
		}
	}
	s := ts.activeIntentSnapshot()
	if s == nil || s.total != 205 {
		t.Fatalf("active snapshot total = %v, want 205 (no 200-intent truncation)", s)
	}
}

// TestDispatchBalanceWarnsOnConvergence: two of three active intents on one class
// with pending coverage classes produces the CONVERGENCE warning.
func TestDispatchBalanceWarnsOnConvergence(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	for i, summary := range []string{
		"SSRF probe on the webhook URL field of integrations",
		"SSRF probe on the avatar image-fetch URL field",
	} {
		if out, isErr := addIntentOutcome(t, ts, map[string]any{"summary": summary, "vuln_class": "ssrf"}); isErr {
			t.Fatalf("ssrf intent %d refused: %s", i, out)
		}
	}
	if out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "IDOR matrix sweep over record and document routes", "vuln_class": "idor",
	}); isErr {
		t.Fatalf("idor intent refused: %s", out)
	}
	bal := ts.dispatchBalance()
	if bal == nil {
		t.Fatal("dispatchBalance returned nil for a task-bound ToolSet")
	}
	if bal["active_total"] != 3 {
		t.Fatalf("active_total = %v, want 3", bal["active_total"])
	}
	if bal["top_class"] != "ssrf" || bal["top_class_count"] != 2 {
		t.Fatalf("top class = %v/%v, want ssrf/2", bal["top_class"], bal["top_class_count"])
	}
	warn, _ := bal["warning"].(string)
	if !strings.Contains(warn, "CONVERGENCE") {
		t.Fatalf("expected CONVERGENCE warning, got %q", warn)
	}
	if bal["pending_classes"] != 47 {
		t.Fatalf("pending_classes = %v, want 47", bal["pending_classes"])
	}
}

// TestPlannerPromptHasAntiTunnelGuidance locks the code-owned planner prompt to
// the coverage-first / anti-tunnel rules (and away from the old
// depth-before-coverage wording that drove the r2 tunnel).
func TestPlannerPromptHasAntiTunnelGuidance(t *testing.T) {
	p := plannerSystem("Find exploitable bugs on target", "/tmp/data", "/tmp/work")
	for _, want := range []string{
		"Coverage first until the first confirmed finding; then depth mode",
		"do not converge on one class",
		"Focus balance:",
		"depth mode overrides",
		"up to 3 sequential attempts",
		"dispatch_balance",
	} {
		if !strings.Contains(p, want) {
			t.Fatalf("planner prompt missing %q", want)
		}
	}
	if strings.Contains(p, "**Depth before coverage**") {
		t.Fatal("planner prompt still contains the old depth-before-coverage instruction")
	}
}

// TestPlannerDispatchGuardAllowsFollowUpAndFoundClasses: a class with a
// needs_follow_up coverage entry (status follow_up) or with a reported finding
// is live work, not "already covered"; only a covered class with no finding is
// refused while pending classes remain. Regression for task 113 where xxe
// (status follow_up) was refused as covered.
func TestPlannerDispatchGuardAllowsFollowUpAndFoundClasses(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	ctx := context.Background()
	rec := func(risk, outcome, evidence string) {
		raw, _ := json.Marshal(map[string]any{"surface": "https://api.lab.local/api/v1/items", "risk_area": risk, "outcome": outcome, "evidence": evidence})
		res, err := ts.recordCoverage().Call(ctx, raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("record_coverage %s/%s: %v %s", risk, outcome, err, res.Flatten())
		}
	}
	rec("xxe", "needs_follow_up", "")
	rec("workflow", "reported", "cross-tenant write observed")
	rec("ssrf", "no_issue_found", "403 on metadata URL")

	// follow_up class: allowed, up to the per-class cap.
	if out, isErr := addIntentOutcome(t, ts, map[string]any{"summary": "XXE follow-up: ATTLIST external entity on the bundle XML parser", "vuln_class": "xxe"}); isErr {
		t.Fatalf("follow_up class must stay eligible: %s", out)
	}
	// covered class with a reported finding: allowed (live lead).
	if out, isErr := addIntentOutcome(t, ts, map[string]any{"summary": "Business-logic follow-up on the signed bundle import path", "vuln_class": "workflow"}); isErr {
		t.Fatalf("covered class with a reported finding must stay eligible: %s", out)
	}
	// covered class with no finding: still refused.
	out, isErr := addIntentOutcome(t, ts, map[string]any{"summary": "SSRF sweep on webhook fields", "vuln_class": "ssrf"})
	if !isErr || !strings.Contains(out, "covered with no finding") {
		t.Fatalf("covered-without-finding class must be refused, got isErr=%v: %s", isErr, out)
	}
}
