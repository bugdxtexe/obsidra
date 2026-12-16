package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func seedLessonRow(t *testing.T, d *DB, kind, cue, action string, companyID, categoryID int64, support int) int64 {
	t.Helper()
	var id int64
	err := d.QueryRow(`
INSERT INTO rsi_lessons(dedupe_key, kind, cue, action, company_id, category_id)
VALUES($1,$2,$3,$4,NULLIF($5,0),NULLIF($6,0)) RETURNING id`,
		fmt.Sprintf("seed-%d-%d", time.Now().UnixNano(), support), kind, cue, action, companyID, categoryID).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	if support > 0 {
		if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id, source_kind, source_id)
SELECT $1, 'finding', g FROM generate_series(1,$2) g`, id, support); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id=$1`, id) })
	return id
}

func lessonSelectTask(t *testing.T, d *DB, description, goal string) *Task {
	t.Helper()
	task, err := d.CreateTask(description, goal, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	return task
}

// A lesson with no textual connection to the task must not be injected just
// because it has more support; the relevant lesson is selected instead.
func TestTaskLessonsContextualRelevance(t *testing.T) {
	d := openScratchDB(t, "_lessons_select_relevance")
	ctx := context.Background()
	task := lessonSelectTask(t, d, "Test IDOR cross-tenant order access on https://api.example.com/orders", "Find IDOR in order endpoints")

	idorPos := seedLessonRow(t, d, "positive", "idor", "Confirmed idor: cross-tenant order read", 0, 0, 1)
	_ = seedLessonRow(t, d, "positive", "xss", "Confirmed xss: stored payload in support widget", 0, 0, 5)

	got, err := d.TaskLessons(ctx, task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != idorPos {
		t.Fatalf("TaskLessons = %+v, want only relevant idor lesson #%d", got, idorPos)
	}
}

// Contradictory positive/negative lessons for the same cue are never
// co-injected: the stronger side wins (support, then recency, negative on tie).
func TestTaskLessonsSuppressConflictingLessons(t *testing.T) {
	d := openScratchDB(t, "_lessons_select_conflict_neg")
	ctx := context.Background()
	task := lessonSelectTask(t, d, "Test IDOR cross-tenant order", "Find IDOR")
	_ = seedLessonRow(t, d, "positive", "idor", "Confirmed idor: cross-tenant order read", 0, 0, 1)
	neg := seedLessonRow(t, d, "negative", "idor", "Do not re-report idor without new mechanics (prior false_positive)", 0, 0, 3)

	got, err := d.TaskLessons(ctx, task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != neg {
		t.Fatalf("conflict with stronger negative = %+v, want only #%d", got, neg)
	}
}

func TestTaskLessonsConflictPrefersStrongerPositive(t *testing.T) {
	d := openScratchDB(t, "_lessons_select_conflict_pos")
	ctx := context.Background()
	task := lessonSelectTask(t, d, "Test IDOR cross-tenant order", "Find IDOR")
	pos := seedLessonRow(t, d, "positive", "idor", "Confirmed idor: cross-tenant order read", 0, 0, 3)
	_ = seedLessonRow(t, d, "negative", "idor", "Do not re-report idor without new mechanics (prior false_positive)", 0, 0, 1)

	got, err := d.TaskLessons(ctx, task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != pos {
		t.Fatalf("conflict with stronger positive = %+v, want only #%d", got, pos)
	}
}

// Lessons that were already shown repeatedly lose ties to fresh equivalents,
// and the usage count is exposed back on the selection.
func TestTaskLessonsUsageFeedback(t *testing.T) {
	d := openScratchDB(t, "_lessons_select_usage")
	ctx := context.Background()
	task := lessonSelectTask(t, d, "Test IDOR cross-tenant order", "Find IDOR")
	a := seedLessonRow(t, d, "positive", "idor", "Confirmed idor alpha path", 0, 0, 1)
	b := seedLessonRow(t, d, "positive", "idor", "Confirmed idor beta path", 0, 0, 1)

	t1 := lessonSelectTask(t, d, "other task one", "unrelated")
	t2 := lessonSelectTask(t, d, "other task two", "unrelated")
	if err := d.LogLessonUsage(ctx, t1.ID, []int64{a}, "inject"); err != nil {
		t.Fatal(err)
	}
	if err := d.LogLessonUsage(ctx, t1.ID, []int64{a}, "shadow"); err != nil {
		t.Fatal(err)
	}
	if err := d.LogLessonUsage(ctx, t2.ID, []int64{a}, "inject"); err != nil {
		t.Fatal(err)
	}

	got, err := d.TaskLessons(ctx, task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("TaskLessons len=%d, want 2: %+v", len(got), got)
	}
	if got[0].ID != b || got[1].ID != a {
		t.Fatalf("usage tie-break order = [%d,%d], want unused #%d first, used #%d second", got[0].ID, got[1].ID, b, a)
	}
	if got[1].UsedCount != 3 {
		t.Fatalf("used lesson UsedCount = %d, want 3", got[1].UsedCount)
	}
	if limited, err := d.TaskLessons(ctx, task.ID, 1); err != nil || len(limited) != 1 {
		t.Fatalf("limit=1 returned len=%d err=%v", len(limited), err)
	}
}
