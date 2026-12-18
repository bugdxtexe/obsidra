package db

import (
	"context"
	"testing"
	"time"
)

// F-L01 regression: extraction of an unchanged finding re-runs upsertLessonQ. That upsert
// must not move the feedback baseline, or adverse outcomes recorded before the extraction no
// longer count and auto-retirement (3 adverse across tasks) is silently bypassed.
func TestLessonFeedbackBaselineSurvivesExtractionUpsert(t *testing.T) {
	d := openScratchDB(t, "_audit_lesson_baseline_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit lesson baseline extraction task", "find idor issue", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "audit baseline finding", "high", "audit baseline summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='confirmed', verification_status='verified', report='report', evidence_version=evidence_version+1 WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	n, err := d.ExtractLessonsForTask(ctx, task.ID)
	if err != nil || n == 0 {
		t.Fatalf("initial extraction n=%d err=%v", n, err)
	}
	var lessonID int64
	if err := d.QueryRow(`SELECT id FROM rsi_lessons WHERE kind='positive' AND action LIKE 'Confirmed idor:%audit baseline summary%' ORDER BY id DESC LIMIT 1`).Scan(&lessonID); err != nil {
		t.Fatalf("find extracted lesson: %v", err)
	}

	for i := 0; i < 2; i++ {
		tk, err := d.CreateTask("audit adverse task", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		l, err := d.RecordLessonOutcome(ctx, tk.ID, lessonID, "inject", "adverse", "retest", nil, "audit")
		if err != nil {
			t.Fatal(err)
		}
		if l.Status == "retired" {
			t.Fatalf("retired before threshold after %d adverse: %+v", i+1, l)
		}
	}

	time.Sleep(25 * time.Millisecond)
	// Re-extracting the unchanged finding touches the lesson through upsertLessonQ while it
	// still has two adverse outcomes. It must not reset the feedback baseline.
	if _, err := d.ExtractLessonsForTask(ctx, task.ID); err != nil {
		t.Fatal(err)
	}

	tk, err := d.CreateTask("audit third adverse task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	after, err := d.RecordLessonOutcome(ctx, tk.ID, lessonID, "inject", "adverse", "retest", nil, "audit")
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "retired" {
		t.Errorf("after 3 adverse outcomes across tasks with extraction in between: status=%q, want retired", after.Status)
	}
	if after.AdverseCount != 3 || after.ImprovedCount != 0 {
		t.Errorf("feedback counts after extraction interleaving = adverse:%d improved:%d, want 3/0", after.AdverseCount, after.ImprovedCount)
	}
}

// F-L08 regression: auto-retirement must not move the feedback baseline, otherwise the
// retired lesson's own effectiveness aggregate reports 0 adverse / 0 improved even though
// its retirement reason and raw usage rows record the three adverse outcomes.
func TestAutoRetiredLessonRetainsEffectivenessCounts(t *testing.T) {
	d := openScratchDB(t, "_audit_lesson_retired_counts_it")
	ctx := context.Background()
	lessonID := rsiSeedFeedbackLesson(t, d, "audit:retiredcounts:1", "caution", "audit retired counts lesson", "audit retired counts action", 0)
	for i := 0; i < 3; i++ {
		tk, err := d.CreateTask("audit retired counts task", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.RecordLessonOutcome(ctx, tk.ID, lessonID, "inject", "adverse", "retest", nil, "audit"); err != nil {
			t.Fatal(err)
		}
	}
	after, err := d.GetLesson(ctx, lessonID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "retired" {
		t.Fatalf("status after 3 adverse = %q, want retired", after.Status)
	}
	if after.AdverseCount != 3 || after.ImprovedCount != 0 || after.ExposureCount != 3 {
		t.Errorf("auto-retired effectiveness counts = adverse:%d improved:%d exposures:%d, want 3/0/3", after.AdverseCount, after.ImprovedCount, after.ExposureCount)
	}
	if after.FeedbackScore != -1 {
		t.Errorf("auto-retired feedback score = %v, want -1", after.FeedbackScore)
	}
}
