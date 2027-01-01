package agent

import (
	"context"
	"strings"
	"testing"

	"obsidra/db"
)

func TestRankSkillCandidatesVisibilityFeedbackAndFallback(t *testing.T) {
	base := []string{"alpha-skill", "beta-skill", "gamma-skill"}
	// Empty feedback, nil visible -> base order.
	sel, detail, rej := RankSkillCandidates(base, nil, nil, 2)
	if len(sel) != 2 || sel[0] != "alpha-skill" || sel[1] != "beta-skill" || len(rej) != 1 || rej[0].Skill != "gamma-skill" || rej[0].Reason != "lower_rank" {
		t.Fatalf("base ranking sel=%v detail=%+v rej=%+v", sel, detail, rej)
	}
	if detail[0].Rank != 1 || detail[1].Rank != 2 {
		t.Fatalf("ranks = %+v", detail)
	}
	// Hard visibility pre-filter: invisible skill never selected, even with strong feedback.
	visible := map[string]bool{"alpha-skill": true, "beta-skill": true, "gamma-skill": false}
	sel, _, rej = RankSkillCandidates(base, visible, map[string]float64{"gamma-skill": 0.2}, 3)
	if len(sel) != 2 || sel[0] != "alpha-skill" || sel[1] != "beta-skill" {
		t.Fatalf("visibility filter sel=%v", sel)
	}
	foundNotVisible := false
	for _, r := range rej {
		if r.Skill == "gamma-skill" && r.Reason == "not_visible" {
			foundNotVisible = true
		}
	}
	if !foundNotVisible {
		t.Fatalf("invisible skill not listed rejected: %+v", rej)
	}
	// Feedback boosts beta above alpha; bounded/clamped and NaN-safe.
	sel, detail, _ = RankSkillCandidates(base, visible, map[string]float64{"beta-skill": 0.2}, 2)
	if len(sel) != 2 || sel[0] != "beta-skill" || sel[1] != "alpha-skill" {
		t.Fatalf("feedback ranking sel=%v detail=%+v", sel, detail)
	}
	sel, _, _ = RankSkillCandidates(base, visible, map[string]float64{"alpha-skill": 0.2, "beta-skill": 0.2}, 1)
	if len(sel) != 1 || sel[0] != "alpha-skill" {
		t.Fatalf("tie fallback sel=%v", sel)
	}
	// NaN/absurd values cannot corrupt ordering or escape bounds.
	sel, detail, _ = RankSkillCandidates(base, visible, map[string]float64{"beta-skill": 999, "alpha-skill": -999}, 2)
	if len(sel) != 2 || sel[0] != "beta-skill" {
		t.Fatalf("clamped feedback sel=%v", sel)
	}
	for _, d := range detail {
		if d.Score > 1.21 || d.Score < -0.21 {
			t.Fatalf("unclamped score = %+v", detail)
		}
	}
	// maxSkills=0 defaults to 2; duplicate/empty base entries ignored.
	sel, _, _ = RankSkillCandidates([]string{"alpha-skill", "", "alpha-skill", "beta-skill"}, nil, nil, 0)
	if len(sel) != 2 {
		t.Fatalf("dedupe/default max sel=%v", sel)
	}
}

func TestSelectSkillsWithFeedbackRecordsDecisionAndFallsBack(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("skill feedback selection", "probe account api idor export", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	// Pick a real catalog class/summary so SelectSkillsForIntent returns candidates.
	base := SelectSkillsForIntent("idor", "cross-tenant account export idor", 8)
	if len(base) == 0 {
		t.Skip("skill catalog unavailable in this test environment")
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "work#1")
	ts.SetTaskID(task.ID)
	// Visibility hard pre-filter: expose all but the last candidate.
	visible := map[string]bool{}
	for i, slug := range base {
		if i < len(base)-1 {
			visible[slug] = true
		}
	}
	ts.SetVisibleSkills(func() map[string]bool { return visible })
	res := ts.SelectSkillsForIntentWithFeedback(context.Background(), "idor", "cross-tenant account export idor", 2)
	if len(res.Selected) == 0 || res.DecisionID == 0 {
		t.Fatalf("feedback selection result = %+v", res)
	}
	hidden := base[len(base)-1]
	for _, s := range res.Selected {
		if s == hidden {
			t.Fatalf("invisible skill %q selected: %+v", hidden, res)
		}
	}
	foundHiddenRejected := false
	for _, r := range res.Rejected {
		if r.Skill == hidden && r.Reason == "not_visible" {
			foundHiddenRejected = true
		}
	}
	if !foundHiddenRejected {
		t.Fatalf("hidden skill not rejected as not_visible: %+v (base=%v)", res.Rejected, base)
	}
	decisions, _, err := d.ListSkillRoutingDecisions(context.Background(), task.ID, 10, 0)
	if err != nil || len(decisions) != 1 || decisions[0].ID != res.DecisionID {
		t.Fatalf("recorded decisions = %+v err=%v", decisions, err)
	}
	if !strings.HasPrefix(decisions[0].ContextFingerprint, "ctx:") || len(decisions[0].SelectedSkills) == 0 {
		t.Fatalf("decision fields = %+v", decisions[0])
	}
	// Feedback boost can lift a lower-ranked candidate when both are visible.
	if len(base) >= 2 {
		ts2 := NewToolSet(d.Exploration(task.ExplorationID), "work#2")
		ts2.SetTaskID(task.ID)
		ts2.SetVisibleSkills(func() map[string]bool { return map[string]bool{base[0]: true, base[1]: true} })
		// Record two improved outcomes selecting base[1], then retry selection.
		// Workers run under work#N slot labels, but routing feedback and
		// decisions are canonicalized to the "worker" agent key so they match
		// metered skill_usage rows.
		for i := 0; i < 2; i++ {
			if _, err := d.RecordSkillRoutingDecision(context.Background(), db.SkillRoutingDecisionInput{
				TaskID: task.ID, AgentKey: "worker", Context: "boost", Outcome: "improved",
				Selected: []db.SelectedSkill{{Skill: base[1]}},
			}); err != nil {
				t.Fatalf("seed improved decision: %v", err)
			}
		}
		// Only two skills visible; max 1 must choose base[1] (boosted +0.2) over base[0].
		boosted := ts2.SelectSkillsForIntentWithFeedback(context.Background(), "idor", "cross-tenant account export idor", 1)
		if len(boosted.Selected) != 1 || boosted.Selected[0] != base[1] {
			t.Fatalf("feedback did not lift lower-ranked skill: selected=%v base=%v rejected=%v", boosted.Selected, base, boosted.Rejected)
		}
	}
	// nil visible resolver (legacy) keeps candidates eligible.
	ts3 := NewToolSet(d.Exploration(task.ExplorationID), "work#3")
	ts3.SetTaskID(task.ID)
	legacy := ts3.SelectSkillsForIntentWithFeedback(context.Background(), "idor", "cross-tenant account export idor", 2)
	if len(legacy.Selected) == 0 {
		t.Fatalf("legacy nil-visible selection empty: %+v", legacy)
	}
}

// T084: worker prompt routing uses the feedback-aware path, records a routing
// decision with visibility pre-filtering, and respects overlays only for
// visible skills.
func TestRouteWorkerSkillsBlockWithFeedbackRecordsDecision(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("feedback prompt routing", "probe account api idor export", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	base := SelectSkillsForIntent("idor", "cross-tenant account export idor", 8)
	if len(base) == 0 {
		t.Skip("skill catalog unavailable")
	}
	// Build an intent node payload matching what workers receive.
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{
		"summary": "cross-tenant account export idor", "vuln_class": "idor",
		"experiment": map[string]any{"expected_outcome": "x", "value_estimate_usd": 10, "uncertainty_rationale": "y", "falsifiers": []any{"f"}, "competing_hypothesis_ids": []any{}},
	}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, _ := d.Exploration(task.ExplorationID).GetNode(intentID)
	tsx := NewToolSet(d.Exploration(task.ExplorationID), "work#route")
	tsx.SetTaskID(task.ID)
	visible := map[string]bool{}
	for i, slug := range base {
		if i < len(base)-1 {
			visible[slug] = true
		}
	}
	tsx.SetVisibleSkills(func() map[string]bool { return visible })
	hidden := base[len(base)-1]
	// Overlay for the hidden skill must never be rendered.
	block := routeWorkerSkillsBlockWithFeedback(context.Background(), intent, visible, map[string]string{hidden: "HIDDEN_OVERLAY_SECRET"}, tsx)
	if strings.Contains(block, hidden) || strings.Contains(block, "HIDDEN_OVERLAY_SECRET") {
		t.Fatalf("hidden skill/overlay leaked into prompt block: %s", block)
	}
	decisions, _, err := d.ListSkillRoutingDecisionsForAgent(context.Background(), task.ID, "worker", 10, 0)
	if err != nil || len(decisions) != 1 {
		t.Fatalf("worker routing decisions = %+v err=%v", decisions, err)
	}
	if decisions[0].AgentKey != "worker" {
		t.Fatalf("worker routing decision agent_key = %q, want canonical worker", decisions[0].AgentKey)
	}
	// nil tsx/DB keeps legacy base routing unchanged.
	legacy := routeWorkerSkillsBlockWithFeedback(context.Background(), intent, visible, nil, nil)
	if strings.Contains(legacy, hidden) {
		t.Fatalf("legacy base routing included hidden skill: %s", legacy)
	}
}

func TestSelectSkillsForIntentWithFeedbackNilToolSet(t *testing.T) {
	var ts *ToolSet
	res := ts.SelectSkillsForIntentWithFeedback(context.Background(), "idor", "cross-tenant account export idor", 1)
	if len(res.Selected) == 0 {
		t.Fatalf("nil ToolSet selection empty: %+v", res)
	}
}
