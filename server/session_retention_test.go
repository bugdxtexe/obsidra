package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSessionDirExpired(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	if sessionDirExpired(now.Add(-40*24*time.Hour), now, 30) != true {
		t.Fatal("40-day-old dir must be expired with 30-day retention")
	}
	if sessionDirExpired(now.Add(-10*24*time.Hour), now, 30) != false {
		t.Fatal("10-day-old dir must not be expired")
	}
	if sessionDirExpired(now.Add(-1000*24*time.Hour), now, 0) != false {
		t.Fatal("retention 0 (disabled) must never expire")
	}
	if sessionDirExpired(time.Time{}, now, 30) != false {
		t.Fatal("zero mod time must not expire")
	}
}

func TestPruneOldSessionDirsRemovesOnlyExpiredConvDirs(t *testing.T) {
	root := t.TempDir()
	sessions := filepath.Join(root, "sessions")
	old := filepath.Join(sessions, "conv-1")
	fresh := filepath.Join(sessions, "conv-2")
	other := filepath.Join(sessions, "not-a-conv")
	for _, d := range []string{old, fresh, other} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "f.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-40 * 24 * time.Hour)
	_ = os.Chtimes(filepath.Join(old, "f.txt"), oldTime, oldTime)
	_ = os.Chtimes(filepath.Join(other, "f.txt"), oldTime, oldTime)
	s := &Server{m: &Manager{dir: root}}
	n, err := s.pruneOldSessionDirs(context.Background(), 30)
	if err != nil || n != 1 {
		t.Fatalf("prune removed=%d err=%v, want 1", n, err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("old conv dir still present: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh conv dir was removed: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("non-conv dir must be left alone: %v", err)
	}
	// Disabled retention must be a no-op.
	if n, err := s.pruneOldSessionDirs(context.Background(), 0); err != nil || n != 0 {
		t.Fatalf("disabled prune = %d, %v", n, err)
	}
}
