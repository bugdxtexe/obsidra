package db

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestSlice5F1F2F3F4LessonRestoreBaselineShadowAndNoAutoUnretire(t *testing.T) {
	d := openScratchDB(t, "_rsi_s5_lesson_fixes_it")
	ctx := context.Background()
	mkTask := func(name string) *Task {
		tk, err := d.CreateTask(name, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return tk
	}
	// Lesson with live evidence.
	lid := rsiSeedFeedbackLesson(t, d, "fb:fixes:1", "caution", "fixes lesson one", "check boundary", 0)
	// 3 inject-mode adverse outcomes across tasks retire the lesson.
	for i := 0; i < 3; i++ {
		tk := mkTask("adverse task")
		if _, err := d.RecordLessonOutcome(ctx, tk.ID, lid, "inject", "adverse", "retest", nil, "operator"); err != nil {
			t.Fatal(err)
		}
	}
	l, _ := d.GetLesson(ctx, lid)
	if l.Status != "retired" {
		t.Fatalf("3 adverse inject outcomes did not retire: %+v", l)
	}
	// F2: restore refused while no live evidence.
	if _, err := d.Exec(`UPDATE rsi_lesson_evidence SET withdrawn_at=now() WHERE lesson_id=$1`, lid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreLesson(ctx, lid, "operator", "restore without evidence"); !errors.Is(err, ErrLessonFeedbackInvalid) {
		t.Fatalf("restore without live evidence err = %v", err)
	}
	// No-evidence lesson is not selected/rendered.
	if lessons, err := d.TaskLessons(ctx, mkTask("empty evidence task").ID, 10); err != nil || len(lessons) != 0 {
		t.Fatalf("no-evidence TaskLessons = %+v err=%v", lessons, err)
	}
	blk, ids := RenderLessons([]Lesson{{ID: 1, Kind: "caution", Cue: "c", Action: "a", Support: 0}}, 1800)
	if blk != "" || len(ids) != 0 {
		t.Fatalf("RenderLessons rendered zero-evidence lesson: %q %v", blk, ids)
	}
	// Fresh live evidence allows restore.
	if _, err := d.Exec(`UPDATE rsi_lesson_evidence SET withdrawn_at=NULL WHERE lesson_id=$1`, lid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreLesson(ctx, lid, "operator", "restore with live evidence"); err != nil {
		t.Fatalf("restore with live evidence: %v", err)
	}
	// F1: restored lesson is not immediately re-retired by neutral/improved outcomes.
	if l, err := d.RecordLessonOutcome(ctx, mkTask("neutral after restore").ID, lid, "inject", "neutral", "finding", nil, "operator"); err != nil || l.Status != "candidate" {
		t.Fatalf("neutral after restore retired lesson: %+v err=%v", l, err)
	}
	if l, err := d.RecordLessonOutcome(ctx, mkTask("improved after restore").ID, lid, "inject", "improved", "finding", nil, "operator"); err != nil || l.Status != "candidate" {
		t.Fatalf("improved after restore retired lesson: %+v err=%v", l, err)
	}
	// Fresh post-restore adverse evidence can retire again.
	for i := 0; i < 3; i++ {
		if l, err := d.RecordLessonOutcome(ctx, mkTask("post restore adverse").ID, lid, "inject", "adverse", "retest", nil, "operator"); err != nil {
			t.Fatal(err)
		} else if i < 2 && l.Status == "retired" {
			t.Fatalf("retired too early after restore: %+v", l)
		} else if i == 2 && l.Status != "retired" {
			t.Fatalf("post-restore 3 adverse did not retire: %+v", l)
		}
	}
	// F3: shadow-only adverse outcomes never retire or drive feedback score.
	shadowLesson := rsiSeedFeedbackLesson(t, d, "fb:fixes:shadow", "caution", "shadow only lesson", "shadow action", 0)
	for i := 0; i < 3; i++ {
		if _, err := d.RecordLessonOutcome(ctx, mkTask("shadow adverse").ID, shadowLesson, "shadow", "adverse", "retest", nil, "operator"); err != nil {
			t.Fatal(err)
		}
	}
	sl, _ := d.GetLesson(ctx, shadowLesson)
	if sl.Status != "candidate" || sl.AdverseCount != 0 || sl.ImprovedCount != 0 || sl.ExposureCount != 0 || sl.FeedbackScore != 0 {
		t.Fatalf("shadow outcomes affected lesson feedback: %+v", sl)
	}
	// F4: extraction/upsert never auto-unretires a retired lesson.
	if _, err := upsertLessonQ(ctx, d, "fb:fixes:1", "caution", "fixes lesson one", "check boundary", 0, 0); err != nil {
		t.Fatal(err)
	}
	after, _ := d.GetLesson(ctx, lid)
	if after.Status != "retired" {
		t.Fatalf("retired lesson auto-unretired by upsert: %+v", after)
	}
}

func TestSlice5F5F6F7F8F10F11LessonAndSkillValidation(t *testing.T) {
	d := openScratchDB(t, "_rsi_s5_skill_fixes_it")
	ctx := context.Background()
	task, err := d.CreateTask("feedback validation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	lid := rsiSeedFeedbackLesson(t, d, "fb:val:1", "caution", "validation lesson", "action", 0)
	// F5: outcome update preserves original selection metadata.
	if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: lid, Rank: 3, Relevance: 0.42, Basis: "cue match"}}, "inject"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordLessonOutcome(ctx, task.ID, lid, "inject", "improved", "finding", nil, "operator"); err != nil {
		t.Fatal(err)
	}
	rows, _ := d.ListLessonUsage(ctx, lid, task.ID, 10)
	if len(rows) != 1 || rows[0].SelectionRank != 3 || rows[0].RelevanceScore != 0.42 || rows[0].SelectionBasis != "cue match" || rows[0].Outcome != "improved" {
		t.Fatalf("outcome clobbered selection metadata: %+v", rows)
	}
	// F6: shadow never stores injected=true; batch is atomic (bad outcome writes nothing).
	if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: lid, Injected: true, Basis: "shadow"}}, "shadow"); err != nil {
		t.Fatal(err)
	}
	shadowRows, _ := d.ListLessonUsage(ctx, lid, task.ID, 10)
	for _, rr := range shadowRows {
		if rr.Mode == "shadow" && rr.Injected {
			t.Fatalf("shadow row marked injected: %+v", rr)
		}
	}
	atomicLesson := rsiSeedFeedbackLesson(t, d, "fb:val:atomic", "caution", "atomic lesson", "action", 0)
	if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: atomicLesson, Basis: "first"}, {LessonID: atomicLesson, Outcome: "bogus"}}, "inject"); !errors.Is(err, ErrLessonFeedbackInvalid) {
		t.Fatalf("bad batch outcome err = %v", err)
	}
	if ar, _ := d.ListLessonUsage(ctx, atomicLesson, task.ID, 10); len(ar) != 0 {
		t.Fatalf("non-atomic selection wrote rows: %+v", ar)
	}
	// F11: NUL reasons are refused.
	if _, err := d.RetireLesson(ctx, lid, "operator", "bad\x00reason"); !errors.Is(err, ErrLessonFeedbackInvalid) {
		t.Fatalf("NUL retire reason err = %v", err)
	}
	// F7/F8/F10: routing decisions.
	dec, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{TaskID: task.ID, AgentKey: "work#1", Context: "idor", Selected: []SelectedSkill{{Skill: "idor"}}, Rejected: []RejectedSkill{{Skill: "xss", Reason: "lower_rank"}}, Outcome: "improved"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{ContextFingerprint: "raw SENTINEL context text"}); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("raw fingerprint accepted: %v", err)
	}
	if _, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{Rejected: []RejectedSkill{{Skill: "xss", Reason: "a"}, {Skill: "xss", Reason: "b"}}}); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("duplicate rejected skill accepted: %v", err)
	}
	// F8: outcome update audited.
	auditsBefore, _, _ := d.ListRSIAudit(ctx, RSIAuditFilter{Action: "skill_routing.outcome"})
	if _, err := d.UpdateSkillRoutingDecisionOutcome(ctx, dec.ID, "adverse"); err != nil {
		t.Fatal(err)
	}
	auditsAfter, _, _ := d.ListRSIAudit(ctx, RSIAuditFilter{Action: "skill_routing.outcome"})
	if len(auditsAfter) != len(auditsBefore)+1 {
		t.Fatalf("outcome update audit count = %d -> %d", len(auditsBefore), len(auditsAfter))
	}
	// F10: agent filter.
	otherAgent, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{TaskID: task.ID, AgentKey: "work#2", Context: "xss", Selected: []SelectedSkill{{Skill: "xss"}}})
	if err != nil {
		t.Fatal(err)
	}
	only1, _, err := d.ListSkillRoutingDecisionsForAgent(ctx, task.ID, "work#1", 10, 0)
	if err != nil || len(only1) != 1 || only1[0].ID != dec.ID {
		t.Fatalf("agent filter work#1 = %+v err=%v", only1, err)
	}
	only2, _, _ := d.ListSkillRoutingDecisionsForAgent(ctx, task.ID, "work#2", 10, 0)
	if len(only2) != 1 || only2[0].ID != otherAgent.ID {
		t.Fatalf("agent filter work#2 = %+v", only2)
	}
	// F7: cross-task and cross-agent usage links refused.
	otherTask, _ := d.CreateTask("other feedback task", "goal", nil, 0, 0)
	var usageID int64
	if err := d.QueryRow(`INSERT INTO skill_usage(skill,agent_key,task_id,found) VALUES('idor','work#1',$1,true) RETURNING id`, otherTask.ID).Scan(&usageID); err != nil {
		t.Fatal(err)
	}
	if err := d.LinkSkillUsageToDecision(ctx, usageID, dec.ID); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("cross-task usage link err = %v", err)
	}
	var sameTaskUsage int64
	if err := d.QueryRow(`INSERT INTO skill_usage(skill,agent_key,task_id,found) VALUES('idor','work#2',$1,true) RETURNING id`, task.ID).Scan(&sameTaskUsage); err != nil {
		t.Fatal(err)
	}
	if err := d.LinkSkillUsageToDecision(ctx, sameTaskUsage, dec.ID); !errors.Is(err, ErrSkillFeedbackInvalid) {
		t.Fatalf("cross-agent usage link err = %v", err)
	}
	var okUsage int64
	if err := d.QueryRow(`INSERT INTO skill_usage(skill,agent_key,task_id,found) VALUES('idor','work#1',$1,true) RETURNING id`, task.ID).Scan(&okUsage); err != nil {
		t.Fatal(err)
	}
	if err := d.LinkSkillUsageToDecision(ctx, okUsage, dec.ID); err != nil {
		t.Fatalf("matching usage link: %v", err)
	}
	if err := d.LinkSkillUsageToDecision(ctx, okUsage, otherAgent.ID); !errors.Is(err, ErrSkillFeedbackInvalid) || !strings.Contains(err.Error(), "already linked") {
		t.Fatalf("relink err = %v", err)
	}
}
