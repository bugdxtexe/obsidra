package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// B2: an over-long single-line summary is cut to the gist cap and its full text
// moved into detail instead of failing the whole add_intent batch.
func TestAddIntentAutoSplitsLongSummaryIntoDetail(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	long := strings.TrimSpace(strings.Repeat("Probe the onboarding invite flow for a missing ownership check on the approval step. ", 6))
	if len([]rune(long)) <= gistMaxRunes {
		t.Fatalf("fixture summary too short: %d runes", len([]rune(long)))
	}
	out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": long, "detail": "extra detail line", "vuln_class": "idor",
	})
	if isErr {
		t.Fatalf("long summary must not fail add_intent: %s", out)
	}
	ints, err := ts.ts.ListByKind(db.KindIntent, 5)
	if err != nil || len(ints) == 0 {
		t.Fatalf("intent not listed: %v", err)
	}
	var p struct {
		Summary string `json:"summary"`
		Detail  string `json:"detail"`
	}
	if err := json.Unmarshal(ints[0].Payload, &p); err != nil {
		t.Fatal(err)
	}
	if n := len([]rune(p.Summary)); n == 0 || n > gistMaxRunes {
		t.Fatalf("stored summary runes = %d, want 1..%d", n, gistMaxRunes)
	}
	if !strings.Contains(p.Detail, "Probe the onboarding invite flow") || !strings.Contains(p.Detail, "extra detail line") {
		t.Fatalf("detail lost the overflow or the caller detail: %q", p.Detail)
	}
}

// B2: when alternatives exist and competing_hypothesis_ids was left empty, the
// real competing hypothesis ids are filled in instead of refusing the intent.
func TestAddIntentAutoFillsCompetingHypothesisIDs(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()
	id1, err := d.ProposeHypothesis(ctx, db.Hypothesis{TaskID: taskID, ExplorationID: ts.ts.ID(), VulnClass: "idor", ClaimSummary: "h1", QuestionKey: "qk-compete"})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := d.ProposeHypothesis(ctx, db.Hypothesis{TaskID: taskID, ExplorationID: ts.ts.ID(), VulnClass: "idor", ClaimSummary: "h2", QuestionKey: "qk-compete"})
	if err != nil || id2 == id1 {
		t.Fatalf("second hypothesis: %v", err)
	}
	out, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "Distinguish the two competing idor explanations", "vuln_class": "idor",
		"experiment": map[string]any{
			"expected_outcome": "one explanation survives", "value_estimate_usd": 1000.0,
			"uncertainty_rationale": "two explanations", "falsifiers": []any{"neither survives"},
			"question_key":             "qk-compete",
			"competing_hypothesis_ids": []any{},
		},
	})
	if isErr {
		t.Fatalf("empty competing ids with alternatives must be auto-filled, got: %s", out)
	}
	ints, _ := ts.ts.ListByKind(db.KindIntent, 5)
	if len(ints) == 0 {
		t.Fatal("intent not created")
	}
	var p struct {
		Experiment struct {
			Competing []int64 `json:"competing_hypothesis_ids"`
		} `json:"experiment"`
	}
	if err := json.Unmarshal(ints[0].Payload, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Experiment.Competing) == 0 {
		t.Fatalf("competing_hypothesis_ids not filled: %s", ints[0].Payload)
	}
}

// B4: legacy state-drift facts are hidden from list_facts and trafficStats no
// longer persists new ones.
func TestListFactsHidesStateDriftAndTrafficStatsStopsPersisting(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	if _, err := ts.ts.AddNode(db.KindFact, map[string]any{"summary": "State drift detected: /cases (3 bodies)", "subtype": FactSubtypeStateDrift, "signature": "x"}, 7, "confirmed", "planner", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.ts.AddNode(db.KindFact, map[string]any{"summary": "Real recorded conclusion about the target", "confidence": "observed"}, 0, "confirmed", "work#1", nil); err != nil {
		t.Fatal(err)
	}
	res, err := ts.listFacts().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := res.Flatten()
	if strings.Contains(text, "State drift detected") {
		t.Fatalf("list_facts still shows state-drift facts: %s", text)
	}
	if !strings.Contains(text, "Real recorded conclusion") {
		t.Fatalf("list_facts lost the normal fact: %s", text)
	}
	// trafficStats observes drift but must not persist it as a fact any more.
	before, _ := ts.ts.ListByKind(db.KindFact, 50)
	ts.trafficStatsFn = func(int64) (map[string]any, error) {
		return map[string]any{"state_drift": []map[string]any{{"template": "GET /cases/{id}", "distinct_bodies": 9}}}, nil
	}
	if out := ts.trafficStats(); out == nil || out["state_drift"] == nil {
		t.Fatal("trafficStats did not return the live state_drift block")
	}
	after, _ := ts.ts.ListByKind(db.KindFact, 50)
	if len(after) != len(before) {
		t.Fatalf("trafficStats persisted a fact: before=%d after=%d", len(before), len(after))
	}
}

// A5: dispatching an intent with follow_up_finding_id marks the triage feedback
// as acted, and graph_overview.triage_feedback shows the disposition.
func TestAddIntentFollowUpFindingIDMarksTriageFeedbackActed(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()
	fid, err := d.AddFinding(taskID, 0, "idor", "Cross-tenant record read", "high", "summary", "evidence", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingTriageWithEvidence(fid, db.FindingNeedsEvidence, "missing control", []string{"negative control request"}, "triager", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.ts.AddNode(db.KindHint, map[string]any{
		"text": "Triager marked finding as needs_evidence", "finding_id": fid, "evidence_version": 0,
		"missing_evidence": []string{"negative control request"}, "triage_feedback": true, "verdict": "needs_evidence",
		"suggested_next_test": "Replay as account B and capture the 403", "reason": "missing control",
	}, 0, "active", "triager", nil); err != nil {
		t.Fatal(err)
	}
	// Open before the dispatch.
	out, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || !strings.Contains(out.Flatten(), `"disposition":"open"`) {
		t.Fatalf("graph_overview should show the feedback as open: err=%v %s", err, out.Flatten())
	}
	dispatched, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "Negative control replay as account B on the record endpoint", "vuln_class": "idor",
		"follow_up_finding_id": fid,
	})
	if isErr {
		t.Fatalf("add_intent with follow_up_finding_id failed: %s", dispatched)
	}
	hints, _ := ts.ts.ListByKind(db.KindHint, 10)
	var hp struct {
		Disposition string `json:"disposition"`
		IntentID    int64  `json:"disposition_intent_id"`
	}
	for _, h := range hints {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) == nil && m["triage_feedback"] == true {
			if err := json.Unmarshal(h.Payload, &hp); err != nil {
				t.Fatal(err)
			}
		}
	}
	if hp.Disposition != "acted" || hp.IntentID <= 0 {
		t.Fatalf("feedback disposition = %+v, want acted with intent id", hp)
	}
	out2, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || !strings.Contains(out2.Flatten(), `"disposition":"acted"`) {
		t.Fatalf("graph_overview should show the feedback as acted: err=%v", err)
	}
}

// A6: a recorded handoff-lead fact surfaces in graph_overview.leads until an
// intent is derived from it.
func TestGraphOverviewLeadsListsUnworkedHandoffLead(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	ctx := context.Background()
	leadID, err := ts.ts.AddNode(db.KindFact, map[string]any{
		"summary": "Handoff lead: whitelisted family-support classification has no /streams route", "confidence": "observed",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := out.Flatten()
	if !strings.Contains(text, `"leads"`) || !strings.Contains(text, "family-support classification") {
		t.Fatalf("graph_overview.leads missing the handoff lead: %s", text)
	}
	if _, isErr := addIntentOutcome(t, ts, map[string]any{
		"summary": "Family-support classification anomaly: find its consumer or stream route", "vuln_class": "info-disclosure",
		"parent_ids": []any{leadID},
	}); isErr {
		t.Fatalf("dispatch on the lead failed")
	}
	out2, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out2.Flatten(), `"leads"`) {
		t.Fatalf("worked lead must leave graph_overview.leads: %s", out2.Flatten())
	}
}

// A3: mark_classes_inapplicable retires several canonical classes in one call so
// coverage_matrix.pending only lists real work.
func TestMarkClassesInapplicableRetiresPendingClasses(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	before := ts.coverageMatrixForTask()
	if before == nil || len(before.Pending) == 0 {
		t.Fatal("fixture: expected pending classes")
	}
	raw, _ := json.Marshal(map[string]any{
		"classes": []string{"dns-takeover", "cloud-storage", "cswsh", "not-a-real-class"},
		"reason":  "single-host web target: no DNS zone, no cloud references, no WebSocket upgrade endpoint",
	})
	res, err := ts.markClassesInapplicable().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("mark_classes_inapplicable failed: %v %s", err, res.Flatten())
	}
	msg := res.Flatten()
	if !strings.Contains(msg, "marked 3 class(es) not_applicable") || !strings.Contains(msg, "unknown classes ignored: not-a-real-class") {
		t.Fatalf("unexpected result: %s", msg)
	}
	m := ts.coverageMatrixForTask()
	pending := map[string]bool{}
	for _, k := range m.Pending {
		pending[k] = true
	}
	for _, k := range []string{"dns-takeover", "cloud-storage", "cswsh"} {
		if pending[k] {
			t.Errorf("class %q still pending after mark_classes_inapplicable", k)
		}
	}
	if len(m.Pending) != len(before.Pending)-3 {
		t.Errorf("pending count = %d, want %d", len(m.Pending), len(before.Pending)-3)
	}
}
