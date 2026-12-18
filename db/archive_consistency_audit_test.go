package db

import (
	"bytes"
	"database/sql"
	"fmt"
	"strings"
	"testing"
)

// newArchiveConsistencyFixture creates one paused task with an active archive
// job in the archiving state. The scratch database is private to this audit
// test family so ClaimTaskArchiveJob cannot see an unrelated queued job.
func newArchiveConsistencyFixture(t *testing.T, label string) (*DB, *Task, *TaskArchive) {
	t.Helper()
	d := openScratchDB(t, "_audit_archive_fence_it")
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("archive consistency "+label, "protect concurrent edits", TaskCreateOptions{Name: "archive consistency " + label})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claimed archive = %+v, want id=%d state=%s; err=%v", claimed, archive.ID, Archiving, err)
	}
	return d, task, archive
}

func requireSnapshotChangedConflict(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("archive completion accepted a snapshot after task-owned data was edited")
	}
	// Keep this textual check compatible with the pre-remediation code so the
	// regression is a behavioral red, not a compile failure. The fixed code
	// wraps ErrTaskArchiveSnapshotChanged with this exact reason.
	if !strings.Contains(strings.ToLower(err.Error()), "changed after the archive snapshot") &&
		!strings.Contains(strings.ToLower(err.Error()), "does not match live rows") {
		t.Fatalf("archive completion error = %v, want a retryable snapshot-conflict response", err)
	}
}

// PLAT-03: an operator change after SnapshotTaskArchive but before compaction
// must never be deleted unarchived. Completion detects that live rows differ
// from the packaged snapshot and aborts before the DELETE/UPDATE compaction.
func TestTaskArchiveCompletionRejectsFindingEditAfterSnapshot(t *testing.T) {
	d, task, archive := newArchiveConsistencyFixture(t, "finding-edit")
	findingID, err := d.AddFinding(task.ID, 0, "archive_consistency", "original finding", SeverityHigh, "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := d.SetFindingName(findingID, "edited during archive")
	if err != nil || rows != 1 {
		t.Fatalf("operator finding edit before compaction: rows=%d err=%v", rows, err)
	}
	completionErr := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/audit-archive-fence-finding.zst", "audit", 1, 1)
	requireSnapshotChangedConflict(t, completionErr)

	var name string
	if err := d.QueryRow(`SELECT name FROM findings WHERE id=$1`, findingID).Scan(&name); err != nil {
		t.Fatalf("newer finding edit disappeared after rejected completion: %v", err)
	}
	if name != "edited during archive" {
		t.Fatalf("finding name after rejected completion = %q, want the newer edit preserved", name)
	}
	var archivedAt sql.NullTime
	if err := d.QueryRow(`SELECT archived_at FROM tasks WHERE id=$1`, task.ID).Scan(&archivedAt); err != nil {
		t.Fatal(err)
	}
	if archivedAt.Valid {
		t.Fatal("task was marked archived despite the stale-snapshot conflict")
	}
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("task disappeared after rejected completion: live=%+v err=%v", live, err)
	}
}

func TestTaskArchiveCompletionRejectsTaskEditAfterSnapshot(t *testing.T) {
	d, task, archive := newArchiveConsistencyFixture(t, "task-edit")
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	renamed := "renamed during archive"
	if _, err := d.UpdateTask(task.ID, TaskPatch{Name: &renamed}); err != nil {
		t.Fatal(err)
	}
	completionErr := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/audit-archive-fence-task.zst", "audit", 1, 1)
	requireSnapshotChangedConflict(t, completionErr)
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("task disappeared after rejected completion: live=%+v err=%v", live, err)
	}
	if live.Name != renamed {
		t.Fatalf("task name after rejected completion = %q, want %q", live.Name, renamed)
	}
}

func TestTaskArchiveCompletionRejectsLLMRecordAfterSnapshot(t *testing.T) {
	d, task, archive := newArchiveConsistencyFixture(t, "llm-record")
	var streamed bytes.Buffer
	snapshot, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &streamed)
	if err != nil {
		t.Fatal(err)
	}
	record := &LLMRecord{
		TaskID: fmt.Sprint(task.ID), Model: "audit-model", SessionID: "archive-consistency",
		Status: "ok", RawRequest: "late request", RawResponse: "late response",
	}
	if err := d.InsertLLMRecord(record); err != nil {
		t.Fatal(err)
	}
	completionErr := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/audit-archive-fence-llm.zst", "audit", 1, 1)
	requireSnapshotChangedConflict(t, completionErr)
	var records int
	if err := d.QueryRow(`SELECT count(*) FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&records); err != nil {
		t.Fatal(err)
	}
	if records != 1 {
		t.Fatalf("late LLM record count after rejected completion = %d, want 1", records)
	}
}
