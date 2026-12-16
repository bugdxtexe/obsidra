package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSkillRoutingDecisionRecordingAndLinkage(t *testing.T) {
	d := openScratchDB(t, "_rsi_skill_routing_it")
	ctx := context.Background()
	task, err := d.CreateTask("skill routing task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "probe idor"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentID, AgentKey: "work#1",
		Context: "idor on api.lab.local /users export", Selected: []SelectedSkill{{Skill: "idor", Score: 0.9}, {Skill: "api-misconfig", Score: 0.5}},
		Rejected: []RejectedSkill{{Skill: "xss", Reason: "not_visible"}, {Skill: "ssrf", Reason: "lower_rank"}},
		Outcome:  "improved", RecordUsage: true,
	})
	if err != nil {
		t.Fatalf("record decision: %v", err)
	}
	if dec.ID == 0 || dec.TaskID != task.ID || dec.IntentID != intentID || dec.AgentKey != "work#1" || dec.Outcome != "improved" {
		t.Fatalf("decision = %+v", dec)
	}
	if !strings.HasPrefix(dec.ContextFingerprint, "ctx:") || strings.Contains(dec.ContextFingerprint, "api.lab.local") || len(dec.ContextFingerprint) != 36 {
		t.Fatalf("context fingerprint = %q (raw context must not be stored)", dec.ContextFingerprint)
	}
	var sel []SelectedSkill
	if err := json.Unmarshal(dec.SelectedSkills, &sel); err != nil || len(sel) != 2 || sel[0].Skill != "idor" || sel[0].Rank != 1 {
		t.Fatalf("selected json = %s err=%v", dec.SelectedSkills, err)
	}
	var rej []RejectedSkill
	if err := json.Unmarshal(dec.RejectedSkills, &rej); err != nil || len(rej) != 2 || rej[0].Reason != "not_visible" {
		t.Fatalf("rejected json = %s err=%v", dec.RejectedSkills, err)
	}
	// RecordUsage inserted skill_usage rows linked via decision_id.
	var linked int
	if err := d.QueryRow(`SELECT count(*) FROM skill_usage WHERE decision_id=$1 AND found=true AND task_id=$2 AND intent_id=$3`, dec.ID, task.ID, intentID).Scan(&linked); err != nil || linked != 2 {
		t.Fatalf("linked skill_usage rows = %d err=%v, want 2", linked, err)
	}
	// List/filter/by-id work.
	list, hasMore, err := d.ListSkillRoutingDecisions(ctx, task.ID, 10, 0)
	if err != nil || len(list) != 1 || hasMore || list[0].ID != dec.ID {
		t.Fatalf("list decisions = %+v hasMore=%v err=%v", list, hasMore, err)
	}
	if other, _, _ := d.ListSkillRoutingDecisions(ctx, task.ID+99999, 10, 0); len(other) != 0 {
		t.Fatalf("cross-task decisions leaked: %+v", other)
	}
	// Outcome update.
	updated, err := d.UpdateSkillRoutingDecisionOutcome(ctx, dec.ID, "adverse")
	if err != nil || updated.Outcome != "adverse" {
		t.Fatalf("update outcome = %+v err=%v", updated, err)
	}
	if _, err := d.UpdateSkillRoutingDecisionOutcome(ctx, dec.ID, "bogus"); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("bogus outcome err = %v", err)
	}
	if _, err := d.UpdateSkillRoutingDecisionOutcome(ctx, 99999999, "improved"); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("missing decision err = %v", err)
	}
	// Link an existing unlinked usage row (same task/agent) to another decision.
	var usageID int64
	if err := d.QueryRow(`INSERT INTO skill_usage(skill,agent_key,task_id,found) VALUES('idor','work#1',$1,true) RETURNING id`, task.ID).Scan(&usageID); err != nil {
		t.Fatal(err)
	}
	otherDec, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{TaskID: task.ID, Context: "other", Selected: []SelectedSkill{{Skill: "xss"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.LinkSkillUsageToDecision(ctx, usageID, otherDec.ID); err != nil {
		t.Fatalf("link usage: %v", err)
	}
	// Already-linked usage cannot be re-linked to a different decision.
	if err := d.LinkSkillUsageToDecision(ctx, usageID, dec.ID); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("relink usage err = %v", err)
	}
	if err := d.LinkSkillUsageToDecision(ctx, 99999999, otherDec.ID); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("missing usage link err = %v", err)
	}
	// Validation: empty context is allowed; duplicate selected / bad rejected refused.
	if _, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{Selected: []SelectedSkill{{Skill: "a"}, {Skill: "a"}}}); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("duplicate selected err = %v", err)
	}
	if _, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{Rejected: []RejectedSkill{{Skill: "a", Reason: ""}}}); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("missing rejected reason err = %v", err)
	}
	if _, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{Outcome: "bogus"}); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("bogus outcome err = %v", err)
	}
}

func TestSkillFeedbackAdjustmentsAndEffectivenessAggregates(t *testing.T) {
	d := openScratchDB(t, "_rsi_skill_effectiveness_it")
	ctx := context.Background()
	task, err := d.CreateTask("skill effectiveness", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Empty/missing data: no adjustments (fallback), effectiveness empty.
	if adj := d.SkillFeedbackAdjustments(ctx, "work#1"); len(adj) != 0 {
		t.Fatalf("empty adjustments = %+v", adj)
	}
	if skills, err := d.SkillEffectivenessForOperator(ctx, "work#1", 10); err != nil || len(skills) != 0 {
		t.Fatalf("empty effectiveness = %+v err=%v", skills, err)
	}
	// improved decisions boost idor; adverse decisions penalize xss.
	for i := 0; i < 3; i++ {
		if _, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{TaskID: task.ID, AgentKey: "work#1", Context: "idor", Outcome: "improved", RecordUsage: true,
			Selected: []SelectedSkill{{Skill: "idor"}}, Rejected: []RejectedSkill{{Skill: "xss", Reason: "lower_rank"}}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{TaskID: task.ID, AgentKey: "work#1", Context: "xss", Outcome: "adverse", RecordUsage: true,
		Selected: []SelectedSkill{{Skill: "xss"}}, Rejected: []RejectedSkill{{Skill: "idor", Reason: "lower_rank"}}}); err != nil {
		t.Fatal(err)
	}
	// Corrupt selected_skills JSON row is ignored by feedback aggregation (fallback safety).
	if _, err := d.Exec(`INSERT INTO skill_routing_decisions(task_id,agent_key,context_fingerprint,selected_skills,rejected_skills,outcome)
VALUES($1,'work#1','ctx:bad','{"not":"array"}'::jsonb,'[]'::jsonb,'improved')`, task.ID); err != nil {
		t.Fatal(err)
	}
	adj := d.SkillFeedbackAdjustments(ctx, "work#1")
	if adj["idor"] <= 0 || adj["idor"] > 0.2 {
		t.Fatalf("idor adjustment = %v", adj["idor"])
	}
	if adj["xss"] >= 0 || adj["xss"] < -0.2 {
		t.Fatalf("xss adjustment = %v", adj["xss"])
	}
	if adj["unknown-skill"] != 0 {
		t.Fatalf("unknown skill adjustment = %v", adj["unknown-skill"])
	}
	skills, err := d.SkillEffectivenessForOperator(ctx, "work#1", 10)
	if err != nil {
		t.Fatal(err)
	}
	bySkill := map[string]SkillEffectiveness{}
	for _, s := range skills {
		bySkill[s.Skill] = s
	}
	idor := bySkill["idor"]
	if idor.Selected != 3 || idor.Rejected != 1 || idor.Calls != 3 || idor.Outcomes["improved"] != 3 || idor.Score != 1 {
		t.Fatalf("idor effectiveness = %+v", idor)
	}
	xss := bySkill["xss"]
	if xss.Selected != 1 || xss.Rejected != 3 || xss.Calls != 1 || xss.Outcomes["adverse"] != 1 || xss.Score != -1 {
		t.Fatalf("xss effectiveness = %+v", xss)
	}
	// Agent key filter isolates.
	if other, err := d.SkillEffectivenessForOperator(ctx, "other#2", 10); err != nil || len(other) != 0 {
		t.Fatalf("agent filter = %+v err=%v", other, err)
	}
	if filtered := d.SkillFeedbackAdjustments(ctx, "other#2"); len(filtered) != 0 {
		t.Fatalf("other agent adjustments = %+v", filtered)
	}
}
