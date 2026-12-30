package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTaskArtifactPrunable(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	old := now.Add(-40 * 24 * time.Hour)
	fresh := now.Add(-10 * 24 * time.Hour)
	if !taskArtifactPrunable("done", old, now, 30) || !taskArtifactPrunable("timeout", old, now, 30) || !taskArtifactPrunable("", old, now, 30) {
		t.Fatal("terminal or missing old task artifacts must be prunable")
	}
	if taskArtifactPrunable("running", old, now, 30) || taskArtifactPrunable("created", old, now, 30) {
		t.Fatal("active task artifacts must never be prunable")
	}
	if taskArtifactPrunable(taskStatusRetentionUnknown, old, now, 30) {
		t.Fatal("a failed status lookup (unknown) must never be prunable")
	}
	if taskArtifactPrunable("done", fresh, now, 30) || taskArtifactPrunable("done", old, now, 0) {
		t.Fatal("fresh dirs or disabled retention must not be prunable")
	}
}

func TestPruneOldTaskArtifactsRemovesOnlyOldEligibleDirs(t *testing.T) {
	root := t.TempDir()
	oldDir := filepath.Join(root, "tasks", "42")
	freshDir := filepath.Join(root, "tasks", "43")
	nonNumeric := filepath.Join(root, "tasks", "scratch")
	for _, d := range []string{oldDir, freshDir, nonNumeric} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "f.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-40 * 24 * time.Hour)
	_ = os.Chtimes(filepath.Join(oldDir, "f.txt"), oldTime, oldTime)
	_ = os.Chtimes(filepath.Join(nonNumeric, "f.txt"), oldTime, oldTime)
	s := &Server{m: &Manager{dir: root}}
	// nil pg -> the real lookup returns "unknown" -> nothing is prunable.
	if n, err := s.pruneOldTaskArtifacts(context.Background(), 30); err != nil || n != 0 {
		t.Fatalf("prune with unknown status = %d, %v; want 0 (never prune what cannot be verified)", n, err)
	}
	missing := func(context.Context, int64) string { return "" } // task row gone -> eligible when old
	n, err := s.pruneOldTaskArtifactsWith(context.Background(), 30, missing)
	if err != nil || n != 1 {
		t.Fatalf("prune removed=%d err=%v, want 1", n, err)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("old task dir still present: %v", err)
	}
	if _, err := os.Stat(freshDir); err != nil {
		t.Fatalf("fresh task dir was removed: %v", err)
	}
	if _, err := os.Stat(nonNumeric); err != nil {
		t.Fatalf("non-numeric dir must be left alone: %v", err)
	}
	if n, err := s.pruneOldTaskArtifactsWith(context.Background(), 0, missing); err != nil || n != 0 {
		t.Fatalf("disabled prune = %d, %v", n, err)
	}
}

func TestPruneOldTaskArtifactsSkipsWhenStatusLookupFails(t *testing.T) {
	root := t.TempDir()
	oldDir := filepath.Join(root, "tasks", "7")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "f.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-40 * 24 * time.Hour)
	_ = os.Chtimes(filepath.Join(oldDir, "f.txt"), oldTime, oldTime)
	s := &Server{m: &Manager{dir: root}}
	failing := func(context.Context, int64) string { return taskStatusRetentionUnknown }
	if n, err := s.pruneOldTaskArtifactsWith(context.Background(), 30, failing); err != nil || n != 0 {
		t.Fatalf("prune with failing lookup = %d, %v; want 0", n, err)
	}
	if _, err := os.Stat(oldDir); err != nil {
		t.Fatalf("old dir was removed although the status lookup failed: %v", err)
	}
}
