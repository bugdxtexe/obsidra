package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"obsidra/db"
)

// TestAddIntentCarriesTheScoringInputs: the planner's class/payout/likelihood must reach the
// stored payload, otherwise the frontier is ordered on priors the model never influenced.
func TestAddIntentCarriesTheScoringInputs(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("ev intent", "carry scoring inputs")
	if err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(expID)

	ts := NewToolSet(st, "planner")
	tool := ts.addIntent()
	raw, _ := json.Marshal(map[string]any{
		"summary":             "IDOR sweep on the account API",
		"vuln_class":          "idor",
		"expected_payout_usd": 6000,
		"likelihood":          0.5,
		"cost_units":          2,
		"grounded":            true,
		"experiment": map[string]any{
			"expected_outcome": "account API exposes cross-tenant data", "value_estimate_usd": 6000,
			"uncertainty_rationale": "ruling out tenant scoping", "falsifiers": []any{"403 on foreign id"},
			"competing_hypothesis_ids": []any{},
		},
	})
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The tool answers in prose ("intent created: <id>"), so read the id out of the text
	// rather than pretending it is JSON.
	out := res.Flatten()
	var created int64
	for _, f := range strings.Fields(out) {
		if n, err := strconv.ParseInt(strings.TrimRight(f, ".,"), 10, 64); err == nil {
			created = n
		}
	}
	if created == 0 {
		t.Fatalf("no created intent id in %q", out)
	}

	var rawPayload []byte
	var score float64
	if err := d.QueryRow(`SELECT payload, ev_score FROM exploration_nodes WHERE id=$1`, created).Scan(&rawPayload, &score); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(rawPayload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["vuln_class"] != "idor" {
		t.Fatalf("payload vuln_class = %v, want idor", payload["vuln_class"])
	}
	if payload["expected_payout_usd"] != float64(6000) {
		t.Fatalf("payload payout = %v, want 6000", payload["expected_payout_usd"])
	}
	// 6000 * min(0.5*1.3, .95) / 2 = 1950
	want := 6000 * 0.65 / 2
	if score < want-0.01 || score > want+0.01 {
		t.Fatalf("ev_score = %v, want %v (payout x boosted likelihood / cost)", score, want)
	}
}
