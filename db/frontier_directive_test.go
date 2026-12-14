package db

import "testing"

// TestFrontierDirectiveLaneOrdersHumanAndBlindspotBeforeEV: human follow-up and
// dreamer blindspot intents carry no EV estimate. Ordering them by ev_score made
// their stored 0 rank them below every scored planner intent (live: 10 blindspot
// intents, 0 yields), so the explicit "what did I miss" work was never dispatched
// early. Directives now lead; the EV ordering still decides within the CV lane.
func TestFrontierDirectiveLaneOrdersHumanAndBlindspotBeforeEV(t *testing.T) {
	d := costDB(t)
	expID, err := d.CreateExploration("directive lane", "order")
	if err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(expID)

	planner, err := st.AddIntent(map[string]any{"summary": "idor sweep", "vuln_class": "idor"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	human, err := st.AddIntent(map[string]any{"summary": "operator: deepen the takeover chain"}, 10, nil, "human")
	if err != nil {
		t.Fatal(err)
	}
	blindspot, err := st.AddNode(KindIntent, map[string]any{"summary": "dreamer: referral surface untested", "dreamer_kind": "blindspot"}, 7, "open", "dreamer", nil)
	if err != nil {
		t.Fatal(err)
	}

	fr, err := st.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr) != 3 {
		t.Fatalf("frontier = %d intents, want 3", len(fr))
	}
	if fr[0].ID != human {
		t.Fatalf("frontier[0] = #%d, want the human directive #%d", fr[0].ID, human)
	}
	if fr[1].ID != blindspot {
		t.Fatalf("frontier[1] = #%d, want the blindspot intent #%d", fr[1].ID, blindspot)
	}
	if fr[2].ID != planner {
		t.Fatalf("frontier[2] = #%d, want the planner intent #%d", fr[2].ID, planner)
	}
}
