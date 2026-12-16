package db

import (
	"context"
	"testing"
)

func TestT082FindingStatusAndRetestOutcomesAssociateWithInjectedLessons(t *testing.T) {
	d := openScratchDB(t, "_rsi_t082_hooks_it")
	ctx := context.Background()
	// Task with an injected lesson exposure.
	task, err := d.CreateTask("t082 lesson hooks", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	lid := rsiSeedFeedbackLesson(t, d, "fb:t082:1", "caution", "t082 hook lesson", "check evidence", 0)
	if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: lid, Rank: 1, Relevance: 0.5, Basis: "cue"}}, "inject"); err != nil {
		t.Fatal(err)
	}
	// Disposition hook: confirmed status associates an improved outcome with the injected lesson.
	fid, err := d.AddFinding(task.ID, 0, "idor", "finding disposition hook", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatalf("confirm finding: %v", err)
	}
	rows, _ := d.ListLessonUsage(ctx, lid, task.ID, 10)
	if len(rows) != 1 || rows[0].Outcome != "improved" || rows[0].OutcomeRefKind != "finding_status" || rows[0].OutcomeRefID == nil || *rows[0].OutcomeRefID != fid {
		t.Fatalf("finding status hook usage = %+v", rows)
	}
	// Retest hook: a completed inconclusive retest associates an adverse outcome
	// with a fresh task's injected lesson.
	task2, _ := d.CreateTask("t082 retest hooks", "goal", nil, 0, 0)
	lid2 := rsiSeedFeedbackLesson(t, d, "fb:t082:2", "caution", "t082 retest lesson", "retest action", 0)
	if err := d.RecordLessonSelection(ctx, task2.ID, []LessonSelection{{LessonID: lid2, Rank: 1, Basis: "cue"}}, "inject"); err != nil {
		t.Fatal(err)
	}
	fid2, err := d.AddFinding(task2.ID, 0, "xss", "retest hook finding", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(fid2, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE findings SET report='## proof report' WHERE id=$1`, fid2); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid2, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	// Reset the outcome association from confirmation so the retest outcome is observed cleanly.
	if _, err := d.ExecContext(ctx, `UPDATE rsi_lesson_usage SET outcome='', outcome_ref_kind='', outcome_ref_id=NULL, used=false WHERE lesson_id=$1 AND task_id=$2`, lid2, task2.ID); err != nil {
		t.Fatal(err)
	}
	r, _, _, err := d.CreateFindingRetest(ctx, fid2, "recheck")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "inconclusive", "retest summary", "retest evidence"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	rows2, _ := d.ListLessonUsage(ctx, lid2, task2.ID, 10)
	if len(rows2) != 1 || rows2[0].Outcome != "adverse" || rows2[0].OutcomeRefKind != "finding_retest" || rows2[0].OutcomeRefID == nil || *rows2[0].OutcomeRefID != r.ID {
		t.Fatalf("retest hook usage = %+v", rows2)
	}
	// Triage verdict hook: structured triage false-positive associates adverse.
	task3, _ := d.CreateTask("t082 triage hooks", "goal", nil, 0, 0)
	lid3 := rsiSeedFeedbackLesson(t, d, "fb:t082:3", "caution", "t082 triage lesson", "triage action", 0)
	if err := d.RecordLessonSelection(ctx, task3.ID, []LessonSelection{{LessonID: lid3, Rank: 1, Basis: "cue"}}, "inject"); err != nil {
		t.Fatal(err)
	}
	fid3, err := d.AddFinding(task3.ID, 0, "xss", "triage hook finding", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingTriageWithEvidence(fid3, FindingFalsePositive, "fixture false positive", nil, "triager", 0); err != nil {
		t.Fatalf("triage verdict: %v", err)
	}
	rows3, _ := d.ListLessonUsage(ctx, lid3, task3.ID, 10)
	if len(rows3) != 1 || rows3[0].Outcome != "adverse" || rows3[0].OutcomeRefKind != "finding_triage" || rows3[0].OutcomeRefID == nil || *rows3[0].OutcomeRefID != fid3 {
		t.Fatalf("triage hook usage = %+v", rows3)
	}
}
