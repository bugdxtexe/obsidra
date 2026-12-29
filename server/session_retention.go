package server

import (
	"context"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Session-directory retention. Each conversation's agent workspace lives in
// <workDir>/sessions/conv-<id>/ (APK dumps, cmd-output, uploads...). They are
// not tied to a task row and never shrink by themselves: the 2026-12-27
// incident had 88 GB across 1045 conv-* directories. The operator can opt in
// to age-based pruning with session_retention_days (default 0 = disabled).
const (
	sessionRetentionGCInterval  = time.Hour
	settingSessionRetentionDays = "session_retention_days"
	defaultSessionRetentionDays = 0 // disabled until the operator opts in
	maxSessionRetentionDays     = 3650
)

func (s *Server) sessionRetentionDays() int {
	return s.intSetting(settingSessionRetentionDays, defaultSessionRetentionDays, 0, maxSessionRetentionDays)
}

// sessionDirExpired reports whether a session directory whose newest file was
// modified at newestMod is older than days. Pure function.
func sessionDirExpired(newestMod, now time.Time, days int) bool {
	if days <= 0 || newestMod.IsZero() {
		return false
	}
	return now.Sub(newestMod) > time.Duration(days)*24*time.Hour
}

// newestFileModTime walks dir and returns the newest modification time of any
// regular file inside it (the directory's own mtime is not enough: creating a
// subdirectory bumps it, but an untouched workspace keeps old file mtimes).
func newestFileModTime(dir string) (time.Time, bool) {
	var newest time.Time
	found := false
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		if !found || info.ModTime().After(newest) {
			newest = info.ModTime()
			found = true
		}
		return nil
	})
	return newest, found
}

// pruneOldSessionDirs removes conv-* session directories whose newest file is
// older than days. Returns how many directories were removed.
func (s *Server) pruneOldSessionDirs(ctx context.Context, days int) (int, error) {
	if s == nil || s.m == nil || days <= 0 || strings.TrimSpace(s.m.dir) == "" {
		return 0, nil
	}
	root := filepath.Join(s.m.dir, "sessions")
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	now := time.Now()
	removed := 0
	for _, e := range entries {
		if ctx.Err() != nil {
			break
		}
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "conv-") {
			continue
		}
		dir := filepath.Join(root, e.Name())
		newest, ok := newestFileModTime(dir)
		if !ok || !sessionDirExpired(newest, now, days) {
			continue
		}
		if rerr := os.RemoveAll(dir); rerr == nil {
			removed++
		}
	}
	return removed, nil
}

// runSessionRetentionGC prunes old conv-* session directories once at startup
// (when enabled) and then hourly until the process context ends.
func (s *Server) runSessionRetentionGC(ctx context.Context) {
	run := func() {
		days := s.sessionRetentionDays()
		if days <= 0 {
			return
		}
		n, err := s.pruneOldSessionDirs(ctx, days)
		if err != nil && ctx.Err() == nil {
			log.Printf("[session-retention] prune failed: %v", err)
			return
		}
		if n > 0 {
			log.Printf("[session-retention] removed %d session director(ies) older than %d day(s)", n, days)
		}
	}
	run()
	ticker := time.NewTicker(sessionRetentionGCInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}
