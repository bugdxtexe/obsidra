package db

import (
	"context"
	"testing"
)

// Upgraded v67 databases keep legacy-shaped lesson usage rows readable with
// safe defaults, preserve lesson/skill tables, and perform no extra DDL on a
// second open.
func TestRSIFeedbackUpgradeCompatV67(t *testing.T) {
	d := openScratchDB(t, "_rsi_feedback_upgrade_it")
	ctx := context.Background()
	if schemaVersion < 67 {
		t.Fatalf("schemaVersion = %d, want >= 67", schemaVersion)
	}
	task, err := d.CreateTask("feedback upgrade task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var lessonID int64
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,status) VALUES('fb:upgrade:1','caution','upgrade cue','upgrade action','candidate') RETURNING id`).Scan(&lessonID); err != nil {
		t.Fatal(err)
	}
	// Pre-v67 style usage insert (only the original columns) gets defaults.
	if _, err := d.Exec(`INSERT INTO rsi_lesson_usage(lesson_id,task_id,mode) VALUES($1,$2,'inject')`, lessonID, task.ID); err != nil {
		t.Fatalf("legacy usage insert: %v", err)
	}
	rows, err := d.ListLessonUsage(ctx, lessonID, task.ID, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("legacy usage rows = %+v err=%v", rows, err)
	}
	r := rows[0]
	if r.Mode != "inject" || r.SelectionRank != 0 || r.RelevanceScore != 0 || r.SelectionBasis != "" || r.Injected || r.Used || r.Outcome != "" || r.FirstSeenAt.IsZero() {
		t.Fatalf("legacy usage defaults = %+v", r)
	}
	// Existing lesson readable with aggregates and additive retirement fields.
	l, err := d.GetLesson(ctx, lessonID)
	if err != nil || l.ID != lessonID || l.Status != "candidate" || l.RetiredReason != "" || l.UsedCount != 1 {
		t.Fatalf("legacy lesson = %+v err=%v", l, err)
	}
	// Pre-existing skill_usage rows readable and decision_id null.
	var usageID int64
	if err := d.QueryRow(`INSERT INTO skill_usage(skill,agent_key,task_id,found) VALUES('legacy-skill','work#1',$1,true) RETURNING id`, task.ID).Scan(&usageID); err != nil {
		t.Fatal(err)
	}
	var decisionID *int64
	if err := d.QueryRow(`SELECT decision_id FROM skill_usage WHERE id=$1`, usageID).Scan(&decisionID); err != nil || decisionID != nil {
		t.Fatalf("legacy skill_usage decision_id = %v err=%v", decisionID, err)
	}
	// New tables exist and start empty; no decisions means empty adjustments fallback.
	if adj := d.SkillFeedbackAdjustments(ctx, "work#1"); len(adj) != 0 {
		t.Fatalf("fresh adjustments = %+v", adj)
	}
	if decs, _, err := d.ListSkillRoutingDecisions(ctx, task.ID, 10, 0); err != nil || len(decs) != 0 {
		t.Fatalf("fresh decisions = %+v err=%v", decs, err)
	}
	// Second open adds no duplicate migration row.
	d2 := openScratchDB(t, "_rsi_feedback_upgrade_it")
	var n int
	if err := d2.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=$1`, schemaVersion).Scan(&n); err != nil || n != 1 {
		t.Fatalf("schema_migrations rows for %d = %d err=%v", schemaVersion, n, err)
	}
}
