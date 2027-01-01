package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// Regression for task 122: the planner's 8-minute round timeout interrupted an
// add_intent call after the intents had already been created (11:22:59), and the
// planner's retry of the same batch was refused as "duplicate of active intent"
// (11:23:06) — the round summary then said all four directions were refused while
// two existed. A retried identical summary must return the existing id.
func TestAddIntentRetryWithSameSummaryIsIdempotent(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()
	if _, err := d.Assets().AddAgentScope(taskID, "root_domain", "idem-retry.example.test", "test fixture scope", "manual"); err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://app.idem-retry.example.test/", TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })

	payload := map[string]any{
		"summary":    "Systematic sqli sweep on structured inputs after a round timeout",
		"vuln_class": "sqli",
		"kind":       "matrix",
		"asset_ids":  []int64{assetID},
		"experiment": map[string]any{
			"expected_outcome": "observable target behavior changes", "value_estimate_usd": 1000.0,
			"uncertainty_rationale": "test fixture", "falsifiers": []any{"control holds"},
			"competing_hypothesis_ids": []any{},
		},
	}
	raw, _ := json.Marshal(payload)
	first, err := ts.addIntent().Call(ctx, raw, nil)
	if err != nil || first.IsError {
		t.Fatalf("first add_intent failed: %v %s", err, first.Flatten())
	}
	ints, _ := ts.ts.ListByKind(db.KindIntent, 10)
	if len(ints) != 1 {
		t.Fatalf("want 1 intent after first call, got %d", len(ints))
	}
	id := ints[0].ID

	// Retry the identical call (the interrupted tool result was lost; the planner resends).
	second, err := ts.addIntent().Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if second.IsError {
		t.Fatalf("retry of an identical summary must be idempotent, got error: %s", second.Flatten())
	}
	if text := second.Flatten(); !strings.Contains(text, "already_active") && !strings.Contains(text, "already active") {
		t.Fatalf("retry result must report the existing intent: %s", text)
	}
	ints, _ = ts.ts.ListByKind(db.KindIntent, 10)
	if len(ints) != 1 || ints[0].ID != id {
		t.Fatalf("retry must not create a second intent: got %d intents", len(ints))
	}

	// A DIFFERENT mechanism on the same class+assets is still refused as a duplicate.
	other, _ := json.Marshal(map[string]any{
		"summary": "Time-based blind sqli on the exports route (different mechanism)", "vuln_class": "sqli", "kind": "matrix",
		"asset_ids": []int64{assetID}, "experiment": payload["experiment"],
	})
	res, err := ts.addIntent().Call(ctx, other, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "duplicate of active intent") {
		t.Fatalf("a different same-class intent must still be refused as duplicate: %s", res.Flatten())
	}
	ints, _ = ts.ts.ListByKind(db.KindIntent, 10)
	if len(ints) != 1 {
		t.Fatalf("duplicate refusal must not create an intent: got %d", len(ints))
	}
}

// Regression for task 122: triage hint #31799 (finding 382, primitive race,
// "keep this primitive alive…") was created at 11:50:05, after the round-23
// overview was rendered at 11:47:53; the planner never re-read the overview and
// the hint was never seen before the round was interrupted. A hint created after
// the round started must be pushed into the running round exactly once.
func TestPlannerTriageNoticeHookAnnouncesNewFeedback(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()
	fid, err := d.AddFinding(taskID, 0, "race-condition", "Concurrent close duplicates statutory holds", "low", "summary", "evidence", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingTriageWithEvidence(fid, db.FindingQuarantined, "reason", nil, "triager", 0); err != nil {
		t.Fatal(err)
	}
	// Round start is in the past; the hint is created after it (as the triager does mid-round).
	h := newPlannerTriageNoticeHooks(newPlannerReadBudgetHooks(), ts, time.Now().Add(-2*time.Second))
	if _, err := ts.ts.AddNode(db.KindHint, map[string]any{
		"text":       "Triager quarantined finding: concurrent close duplicates holds — dispatch a chain_lead escalation to test the hold-rebinding chain",
		"finding_id": fid, "triage_feedback": true, "verdict": "quarantined",
		"suggested_next_test": "Close the source case first (PATCH /cases/{ref} {\"closed\":true}), export its signed bundle, POST /transfers to a foreign centre",
		"reason":              "proven primitive, keep alive",
	}, 0, "active", "triager", nil); err != nil {
		t.Fatal(err)
	}
	blocked, msg, _ := h.PreToolUse(ctx, "list_facts", []byte(`{}`))
	if !blocked {
		t.Fatal("a triage hint created after the round started must block the next tool call with a notice")
	}
	for _, want := range []string{"triage feedback notice", "finding #", "quarantined", "Suggested next test", "dismiss_triage_feedback"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("notice missing %q: %s", want, msg)
		}
	}
	// Announced once: the next tool call is not blocked again.
	if blocked, _, _ = h.PreToolUse(ctx, "list_facts", []byte(`{}`)); blocked {
		t.Fatal("the same triage hint must be announced only once per round")
	}
	// A round that started AFTER the hint was created already saw it in its overview.
	h2 := newPlannerTriageNoticeHooks(newPlannerReadBudgetHooks(), ts, time.Now().Add(time.Minute))
	if blocked, _, _ = h2.PreToolUse(ctx, "list_facts", []byte(`{}`)); blocked {
		t.Fatal("a hint created before the round started must not be pushed as a mid-round notice")
	}
}

// Regression for task 122: the planner retried the same covered-class sqli
// sweep three times as kind=matrix (11:01, 11:23, 11:38); each refusal only said
// "dispatch a pending class instead" and never named the escape hatch (exploit
// kind in depth mode / follow-up on a finding), so the direction was lost.
func TestCoverageFirstGuardRefusalNamesEscapeHatch(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	ctx := context.Background()
	res, err := ts.recordCoverage().Call(ctx, json.RawMessage(`{"surface":"https://api.lab.local/api/v1/items","risk_area":"sqli","outcome":"no_issue_found","evidence":"q= quote and paging tests negative"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_coverage setup failed: %v %s", err, res.Flatten())
	}
	gerr := ts.plannerDispatchGuard("sqli", 0, 0, 0, "matrix")
	if gerr == nil || !strings.Contains(gerr.Error(), "coverage-first guard") {
		t.Fatalf("want coverage-first refusal, got %v", gerr)
	}
	for _, want := range []string{"kind=exploit", "follow_up_finding_id", "refused again"} {
		if !strings.Contains(gerr.Error(), want) {
			t.Fatalf("refusal must name the escape hatch %q: %v", want, gerr)
		}
	}
}

// Two generic rules derived from the BB Arena research, phrased target-agnostically
// (bug bounty / pentest / CTF alike): yield-weighted class depth and the capability
// inventory (VALUE / ACCESS / FOOTHOLD -> CONSUMER) after any finding or primitive.
func TestGenericDepthGuidanceCapabilityInventoryAndClassPrior(t *testing.T) {
	for _, want := range []string{
		"Use what you got", "VALUE", "ACCESS", "FOOTHOLD", "CONSUMER",
		"Yield-weighted depth", "server-side access, secrets/crypto and code execution",
	} {
		if !strings.Contains(bugBountyPlannerGuidance, want) {
			t.Errorf("planner guidance missing %q", want)
		}
	}
	for _, want := range []string{"Capability inventory", "VALUE", "ACCESS", "FOOTHOLD", "CONSUMER", "Depth-weighted class priority"} {
		if !strings.Contains(depthModeGuidance, want) {
			t.Errorf("depth mode guidance missing %q", want)
		}
	}
	for _, want := range []string{"record what it yields", "VALUE", "ACCESS", "FOOTHOLD", "record_chain_checkpoint"} {
		if !strings.Contains(bugBountyWorkerProofGuidance, want) {
			t.Errorf("worker guidance missing %q", want)
		}
	}
	// The generic planner rules must not carry CTF-only vocabulary.
	for _, banned := range []string{"BBCTF", "flag", "rung", "receipt"} {
		if strings.Contains(strings.ToLower(bugBountyPlannerGuidance), banned) {
			t.Errorf("generic planner guidance contains CTF-specific term %q", banned)
		}
	}
}
