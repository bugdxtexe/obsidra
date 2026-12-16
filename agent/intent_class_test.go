package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// addIntentFixture gives one planner ToolSet over a fresh exploration, cleaned up afterwards.
func addIntentFixture(t *testing.T) (*ToolSet, *db.ExplorationStore) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration(fmt.Sprintf("intent-class-%d", time.Now().UnixNano()), "score directions")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id = $1`, expID) })
	st := d.Exploration(expID)
	return NewToolSet(st, "planner"), st
}

// intentPayload reads the payload of the created intent node.
func intentPayload(t *testing.T, st *db.ExplorationStore, id int64) map[string]any {
	t.Helper()
	node, err := st.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d): %v", id, err)
	}
	payload := map[string]any{}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	return payload
}

// defaultExperimentRaw returns valid structured experiment metadata for
// planner-path add_intent calls in tests (US4 requires it on the planner path).
func defaultExperimentRaw() json.RawMessage {
	return json.RawMessage(`{"expected_outcome":"observable target behavior change","value_estimate_usd":1000,"uncertainty_rationale":"test fixture","falsifiers":["control holds"],"competing_hypothesis_ids":[]}`)
}

// callAddIntent calls add_intent and returns the first created id.
func callAddIntent(t *testing.T, ts *ToolSet, payload map[string]any) int64 {
	t.Helper()
	// Planner-path add_intent requires structured experiment metadata (US4).
	if ts.worker == "planner" {
		if _, ok := payload["experiment"]; !ok {
			payload["experiment"] = map[string]any{
				"expected_outcome": "observable target behavior changes", "value_estimate_usd": 1000.0,
				"uncertainty_rationale": "legacy test fixture", "falsifiers": []any{"control holds"},
				"competing_hypothesis_ids": []any{},
			}
		}
	}
	raw, _ := json.Marshal(payload)
	res, err := ts.addIntent().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("add_intent: %v", err)
	}
	// Single-intent mode answers in prose ("intent created: <id>"), not JSON.
	text := res.Flatten()
	var created int64
	for _, f := range strings.Fields(text) {
		if n, err := strconv.ParseInt(strings.TrimRight(f, ".,"), 10, 64); err == nil {
			created = n
		}
	}
	if created == 0 {
		t.Fatalf("no created intent id in %q", text)
	}
	return created
}

// The frontier is ordered by expected value, which needs a class. Measured on the live
// install before this: 579 intents and not one carried a vuln_class, because the planner
// omitted the field every time. The write path therefore derives one from the summary and
// records where it came from, so the score is no longer the same default for every direction.
func TestAddIntentDerivesVulnClassWhenOmitted(t *testing.T) {
	ts, st := addIntentFixture(t)
	id := callAddIntent(t, ts, map[string]any{
		"summary": "Probe the image importer for SSRF against the internal metadata service",
	})
	payload := intentPayload(t, st, id)
	if got, _ := payload["vuln_class"].(string); got != "ssrf" {
		t.Fatalf("vuln_class = %q, want ssrf derived from the summary; payload=%v", got, payload)
	}
	if got, _ := payload["vuln_class_source"].(string); got != "derived-from-summary" {
		t.Fatalf("vuln_class_source = %q, want derived-from-summary", got)
	}
	// The EV inputs stay re-derivable: the score can be recomputed from the payload alone.
	value := db.IntentValueOf(db.IntentValueFromPayload(payload))
	if value.Class != "ssrf" || value.Score <= 0 {
		t.Fatalf("scored intent = %+v, want the derived class to drive the score", value)
	}
}

// A planner-supplied class wins, is normalized onto the canonical name, and is recorded as
// the planner's own - so compliance measurement credits the model that actually named it.
func TestAddIntentKeepsAndNormalizesAPlannerClass(t *testing.T) {
	ts, st := addIntentFixture(t)
	id := callAddIntent(t, ts, map[string]any{
		"summary":    "Swap the order id to read another tenant's invoice",
		"vuln_class": "Broken Access Control",
	})
	payload := intentPayload(t, st, id)
	if got, _ := payload["vuln_class"].(string); got != "auth-bypass" {
		t.Fatalf("vuln_class = %q, want the normalized auth-bypass", got)
	}
	if got, _ := payload["vuln_class_source"].(string); got != "planner" {
		t.Fatalf("vuln_class_source = %q, want planner", got)
	}
}

// An intent whose summary names no class must stay classless (the default prior applies)
// rather than being forced into the nearest bucket.
func TestAddIntentLeavesUnknownClassEmpty(t *testing.T) {
	ts, st := addIntentFixture(t)
	id := callAddIntent(t, ts, map[string]any{"summary": "Map the login page and enumerate reachable endpoints"})
	payload := intentPayload(t, st, id)
	if got, ok := payload["vuln_class"]; ok && got != "" {
		t.Fatalf("vuln_class = %v, want none for an unclassifiable summary", got)
	}
	if got, ok := payload["vuln_class_source"]; ok {
		t.Fatalf("vuln_class_source = %v, want none when no class was derived", got)
	}
}

// TestAddIntentRecoversEscalationFieldsFromSummary: the planner sometimes writes the
// escalation ids as prose; the payload must still carry the structured fields the
// worker's escalation guidance keys on.
func TestAddIntentRecoversEscalationFieldsFromSummary(t *testing.T) {
	ts, st := addIntentFixture(t)
	id := callAddIntent(t, ts, map[string]any{
		"summary":    "vuln class: idor — bounded escalation for standalone finding. escalation_finding_id: 42. escalation_hypothesis: chain the leak into account takeover. expected_impact: ATO.",
		"cost_units": 2,
	})
	p := intentPayload(t, st, id)
	if got, _ := p["escalation_finding_id"].(float64); int64(got) != 42 {
		t.Fatalf("escalation_finding_id = %v, want 42 (payload %+v)", p["escalation_finding_id"], p)
	}
	if hyp, _ := p["escalation_hypothesis"].(string); !strings.Contains(hyp, "chain the leak") {
		t.Fatalf("escalation_hypothesis = %q", hyp)
	}
	if p["escalation_source"] != "derived-from-summary" {
		t.Fatalf("escalation_source = %v", p["escalation_source"])
	}
}
