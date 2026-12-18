package server

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	pgdb "obsidra/db"
)

// PLAT-04: a crash after .delete-staging renames but before the PostgreSQL
// delete commits must not leave a live task's files hidden in staging. A
// restart notices the task still exists and restores the journaled moves.
func TestManagerStartupRestoresStagedTaskFilesForLiveTask(t *testing.T) {
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	task, err := m.CreateTask("delete staging recovery", "restore staged files", nil, 0, 0)
	if err != nil {
		_ = m.Close()
		t.Fatalf("create task: %v", err)
	}
	taskID := task.ID
	expID := task.ExpID
	t.Cleanup(func() {
		dsn, _, err := pgdb.DSN()
		if err != nil {
			return
		}
		if d, err := pgdb.Open(dsn); err == nil {
			_, _ = d.DeleteTaskCascade(mustTaskID(t, taskID), true, false, false)
			_ = d.Close()
		}
	})

	wsDir := filepath.Join(dataDir, "tasks", taskID)
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wsFile := filepath.Join(wsDir, "notes.txt")
	if err := os.WriteFile(wsFile, []byte("live workspace data"), 0o644); err != nil {
		t.Fatal(err)
	}
	transcript := filepath.Join(dataDir, "transcripts", fmt.Sprintf("exp%d-main.jsonl", expID))
	if err := os.MkdirAll(filepath.Dir(transcript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcript, []byte("{\"role\":\"user\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	protectedDir := filepath.Join(dataDir, "data", "protected", "tasks", taskID)
	if err := os.MkdirAll(protectedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	protectedFile := filepath.Join(protectedDir, "cookies.json")
	if err := os.WriteFile(protectedFile, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}

	stage, err := stageTaskFiles(dataDir, taskID, expID)
	if err != nil {
		_ = m.Close()
		t.Fatalf("stage task files: %v", err)
	}
	if !stage.deleted || stage.stageDir == "" {
		t.Fatal("fixture was not staged")
	}
	stagedDir := stage.stageDir
	if err := m.Close(); err != nil {
		t.Fatalf("close first manager: %v", err)
	}

	reopened, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatalf("restart manager: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })

	for _, path := range []string{wsFile, transcript, protectedFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("live task file was not restored after restart: %s: %v", path, err)
		}
	}
	if _, err := os.Stat(stagedDir); !os.IsNotExist(err) {
		t.Fatalf("staged directory still exists after successful restore: %s (err=%v)", stagedDir, err)
	}
}

// A crash after the database delete committed leaves a stale staging directory.
// Startup sees the task is gone and purges the credential-bearing staged files.
func TestManagerStartupPurgesStagedTaskFilesForDeletedTask(t *testing.T) {
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	task, err := m.CreateTask("delete staging purge", "purge staged files", nil, 0, 0)
	if err != nil {
		_ = m.Close()
		t.Fatalf("create task: %v", err)
	}
	taskID := task.ID
	expID := task.ExpID

	wsDir := filepath.Join(dataDir, "tasks", taskID)
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wsFile := filepath.Join(wsDir, "notes.txt")
	if err := os.WriteFile(wsFile, []byte("stale workspace data"), 0o644); err != nil {
		t.Fatal(err)
	}
	stage, err := stageTaskFiles(dataDir, taskID, expID)
	if err != nil {
		_ = m.Close()
		t.Fatalf("stage task files: %v", err)
	}
	if !stage.deleted || stage.stageDir == "" {
		_ = m.Close()
		t.Fatal("fixture was not staged")
	}
	stagedDir := stage.stageDir

	// Simulate the DB commit that had happened before the crash (the real
	// DeleteTask path stages files, commits this cascade, then removes stage).
	if _, err := m.pg.DeleteTaskCascade(mustTaskID(t, taskID), true, false, false); err != nil {
		_ = m.Close()
		t.Fatalf("delete task cascade: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("close first manager: %v", err)
	}

	reopened, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatalf("restart manager: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })

	if _, err := os.Stat(stagedDir); !os.IsNotExist(err) {
		t.Fatalf("staged files for deleted task were not purged: %s (err=%v)", stagedDir, err)
	}
	if _, err := os.Stat(wsDir); !os.IsNotExist(err) {
		t.Fatalf("live workspace unexpectedly restored for deleted task: %s", wsDir)
	}
}
