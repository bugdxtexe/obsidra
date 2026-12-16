package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

// lessonTriggerFixture seeds a task with one confirmable finding. Confirming a
// finding requires verification_status=verified and a non-empty report.
func lessonTriggerFixture(t *testing.T, suffix string) (*DB, *Task, int64) {
	t.Helper()
	d := openScratchDB(t, suffix)
	task, err := d.CreateTask("lesson-trigger", "Test https://api.example.com/api", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "lesson trigger finding", "high", "cross-tenant read", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET verification_status='verified', report='proof' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid)
		_, _ = d.DeleteFinding(fid)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	return d, task, fid
}

func liveLessonCount(t *testing.T, d *DB, kind, sourceKind string, sourceID int64) int {
	t.Helper()
	var n int
	err := d.QueryRow(`
SELECT count(*) FROM rsi_lessons l
JOIN rsi_lesson_evidence e ON e.lesson_id=l.id
WHERE e.source_kind=$1 AND e.source_id=$2 AND e.withdrawn_at IS NULL AND l.kind=$3`,
		sourceKind, sourceID, kind).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A finding status transition must commit lesson extraction in the same
// transaction: the Loop-B sync helpers existed with no callers, so confirmed
// findings never produced reusable lessons.
func TestFindingStatusChangeExtractsLesson(t *testing.T) {
	d, _, fid := lessonTriggerFixture(t, "_lessons_trig_finding")
	ctx := context.Background()
	if n := liveLessonCount(t, d, "positive", "finding", fid); n != 0 {
		t.Fatalf("precondition: finding already has %d positive lessons", n)
	}

	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, "confirmed"); err != nil {
		t.Fatalf("confirm finding: %v", err)
	}
	if n := liveLessonCount(t, d, "positive", "finding", fid); n != 1 {
		t.Fatalf("confirmed status must create exactly 1 positive lesson for the finding, got %d", n)
	}

	// Idempotent replay: same status is not a transition, no duplicate lesson.
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, "confirmed"); err != nil {
		t.Fatalf("repeat confirm: %v", err)
	}
	if n := liveLessonCount(t, d, "positive", "finding", fid); n != 1 {
		t.Fatalf("repeat confirm must not duplicate the lesson, got %d", n)
	}

	// Reversal withdraws the positive evidence and records a negative lesson.
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, "false_positive"); err != nil {
		t.Fatalf("mark false_positive: %v", err)
	}
	if n := liveLessonCount(t, d, "positive", "finding", fid); n != 0 {
		t.Fatalf("false_positive disposition must withdraw positive evidence, still %d live", n)
	}
	if n := liveLessonCount(t, d, "negative", "finding", fid); n != 1 {
		t.Fatalf("false_positive disposition must create 1 negative lesson, got %d", n)
	}
}

// Completing a retest verdict must update the finding status and lessons in one
// transaction: "fixed" moves status to fixed and leaves a caution lesson on the
// retest evidence row.
func TestFinishRetestFixedExtractsCautionAndStatus(t *testing.T) {
	d, _, fid := lessonTriggerFixture(t, "_lessons_trig_retest")
	ctx := context.Background()
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, "confirmed"); err != nil {
		t.Fatalf("confirm finding: %v", err)
	}

	r, c, created, err := d.CreateFindingRetest(ctx, fid, "fix check")
	if err != nil || !created || c == nil {
		t.Fatalf("create retest: %v created=%v", err, created)
	}
	if ok, err := d.StartFindingRetest(ctx, r.ID); err != nil || !ok {
		t.Fatalf("start retest: %v ok=%v", err, ok)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "fixed", "fix verified", "original trigger no longer fires"); err != nil {
		t.Fatalf("record retest result: %v", err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatalf("finish retest: %v", err)
	}

	var status string
	if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != FindingFixed {
		t.Fatalf("completed fixed retest must set finding status=%q, got %q", FindingFixed, status)
	}
	if n := liveLessonCount(t, d, "caution", "retest", r.ID); n != 1 {
		t.Fatalf("completed fixed retest must create 1 caution lesson on retest evidence, got %d", n)
	}
}

// Extraction failure inside the transaction rolls the status/retest change
// back: the status must never land while the lesson update is missing.
func TestLessonTriggerRollsBackWithStatus(t *testing.T) {
	d, _, fid := lessonTriggerFixture(t, "_lessons_trig_rollback")
	ctx := context.Background()

	var before string
	if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&before); err != nil {
		t.Fatal(err)
	}
	orig := lessonSyncTxTestHook
	t.Cleanup(func() { lessonSyncTxTestHook = orig })
	lessonSyncTxTestHook = func(ctx context.Context, tx *sql.Tx, taskID int64) error {
		return errors.New("boom")
	}

	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, "confirmed"); err == nil {
		t.Fatal("SetFindingStatusWithNotify must fail when lesson extraction fails")
	}
	if got := findingStatus(t, d, fid); got != before {
		t.Fatalf("failed extraction must roll back the status change: got %q want %q", got, before)
	}
	if _, err := d.SetFindingStatus(fid, "confirmed"); err == nil {
		t.Fatal("SetFindingStatus must fail when lesson extraction fails")
	}
	if got := findingStatus(t, d, fid); got != before {
		t.Fatalf("low-level setter must roll back status on extraction failure: got %q want %q", got, before)
	}
	// Nothing was committed for this task.
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM rsi_lessons l JOIN rsi_lesson_evidence e ON e.lesson_id=l.id WHERE e.source_kind='finding' AND e.source_id=$1`, fid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("rolled-back transition must leave no lesson evidence, got %d", n)
	}
}

func findingStatus(t *testing.T, d *DB, fid int64) string {
	t.Helper()
	var s string
	if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// Triage is the production disposition path (set_finding_triage ->
// SetFindingTriage -> SetFindingTriageWithEvidence) and writes status directly,
// bypassing SetFindingStatus; it must sync Loop-B lessons in the same tx too.
func TestTriageDispositionExtractsLesson(t *testing.T) {
	d, _, fid := lessonTriggerFixture(t, "_lessons_trig_triage")
	if _, err := d.SetFindingTriage(fid, "confirmed", "verified by triage"); err != nil {
		t.Fatalf("triage confirm: %v", err)
	}
	if n := liveLessonCount(t, d, "positive", "finding", fid); n != 1 {
		t.Fatalf("triage confirm must create 1 positive lesson, got %d", n)
	}
	if _, err := d.SetFindingTriage(fid, "false_positive", "not reproducible"); err != nil {
		t.Fatalf("triage false_positive: %v", err)
	}
	if n := liveLessonCount(t, d, "positive", "finding", fid); n != 0 {
		t.Fatalf("false_positive must withdraw positive lesson evidence, got %d live", n)
	}
	if n := liveLessonCount(t, d, "negative", "finding", fid); n != 1 {
		t.Fatalf("false_positive must create 1 negative lesson, got %d", n)
	}
}

func TestTriageExtractionRollsBack(t *testing.T) {
	d, _, fid := lessonTriggerFixture(t, "_lessons_trig_triage_rollback")
	var before string
	if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&before); err != nil {
		t.Fatal(err)
	}
	orig := lessonSyncTxTestHook
	t.Cleanup(func() { lessonSyncTxTestHook = orig })
	lessonSyncTxTestHook = func(ctx context.Context, tx *sql.Tx, taskID int64) error {
		return errors.New("boom")
	}
	if _, err := d.SetFindingTriage(fid, "confirmed", "verified by triage"); err == nil {
		t.Fatal("triage must fail when lesson extraction fails")
	}
	if got := findingStatus(t, d, fid); got != before {
		t.Fatalf("failed extraction must roll back triage status: got %q want %q", got, before)
	}
}

// Deleting a finding must withdraw its lesson evidence (and its retests') and
// retire lessons left with no live evidence, rather than leaving deleted rows
// propping up lessons forever.
func TestDeletingFindingRetractsLesson(t *testing.T) {
	d, _, fid := lessonTriggerFixture(t, "_lessons_trig_delete")
	if _, _, _, err := d.SetFindingStatusWithNotify(context.Background(), fid, "confirmed"); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if n := liveLessonCount(t, d, "positive", "finding", fid); n != 1 {
		t.Fatalf("precondition: positive lesson=%d, want 1", n)
	}
	if _, err := d.DeleteFinding(fid); err != nil {
		t.Fatalf("delete finding: %v", err)
	}
	var live, status string
	if err := d.QueryRow(`
SELECT COALESCE(sum(CASE WHEN e.withdrawn_at IS NULL THEN 1 ELSE 0 END),0)::text, COALESCE(min(l.status),'')
FROM rsi_lesson_evidence e JOIN rsi_lessons l ON l.id=e.lesson_id
WHERE e.source_kind='finding' AND e.source_id=$1`, fid).Scan(&live, &status); err != nil {
		t.Fatal(err)
	}
	if live != "0" {
		t.Fatalf("deleted finding left %s live lesson evidence row(s)", live)
	}
	if status != "retired" {
		t.Fatalf("lesson with no live evidence must be retired after finding delete, got %q", status)
	}
}

// Hard-deleting a task with its findings must withdraw those findings' lesson
// evidence and retire lessons left with no live support.
func TestDeleteTaskCascadeRetractsLesson(t *testing.T) {
	d, task, fid := lessonTriggerFixture(t, "_lessons_trig_taskdelete")
	if _, _, _, err := d.SetFindingStatusWithNotify(context.Background(), fid, "confirmed"); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if n := liveLessonCount(t, d, "positive", "finding", fid); n != 1 {
		t.Fatalf("precondition: positive lesson=%d, want 1", n)
	}
	if _, err := d.DeleteTaskCascade(task.ID, false, true, false); err != nil {
		t.Fatalf("DeleteTaskCascade: %v", err)
	}
	var live int
	var status string
	if err := d.QueryRow(`
SELECT COALESCE(sum(CASE WHEN e.withdrawn_at IS NULL THEN 1 ELSE 0 END),0)::int, COALESCE(min(l.status),'')
FROM rsi_lesson_evidence e JOIN rsi_lessons l ON l.id=e.lesson_id
WHERE e.source_kind='finding' AND e.source_id=$1`, fid).Scan(&live, &status); err != nil {
		t.Fatal(err)
	}
	if live != 0 || status != "retired" {
		t.Fatalf("after task cascade: live=%d status=%q, want 0/retired", live, status)
	}
}
