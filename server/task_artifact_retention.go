package server

import (
	"context"
	"database/sql"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Task-artifact retention. Per-task files live in <workDir>/tasks/<taskID>/ and
// stay on disk after a task reaches a terminal state (done/failed/timeout), and
// orphaned dirs can survive a failed delete. The operator can opt in to
// age-based pruning with task_artifact_retention_days (default 0 = disabled).
// Active tasks are never touched; only terminal or missing tasks' directories
// whose newest file is older than the retention window are removed.
const (
	taskArtifactRetentionGCInterval  = time.Hour
	settingTaskArtifactRetentionDays = "task_artifact_retention_days"
	defaultTaskArtifactRetentionDays = 0 // disabled until the operator opts in
	maxTaskArtifactRetentionDays     = 3650
)

func (s *Server) taskArtifactRetentionDays() int {
	return s.intSetting(settingTaskArtifactRetentionDays, defaultTaskArtifactRetentionDays, 0, maxTaskArtifactRetentionDays)
}

// taskArtifactPrunable reports whether a task-artifact directory may be removed:
// retention enabled, the directory has a newest-file time older than days, and
// the task is terminal or missing (status "" = no row). Active statuses are
// never prunable. Pure function.
func taskArtifactPrunable(status string, newestMod, now time.Time, days int) bool {
	if days <= 0 || newestMod.IsZero() {
		return false
	}
	if status != "" && !isTerminalStatus(status) {
		return false
	}
	return now.Sub(newestMod) > time.Duration(days)*24*time.Hour
}

// taskStatusRetentionUnknown is the status sentinel returned when the task
// lookup could not be performed (no DB, query error). It is deliberately not a
// terminal status: a failed lookup must never look like a missing task, or an
// active task's artifacts would become prunable during a DB hiccup.
const taskStatusRetentionUnknown = "unknown"

// taskStatusForRetention reads the task's status: "" means no row exists
// (deleted/missing task), taskStatusRetentionUnknown means the lookup failed.
func (s *Server) taskStatusForRetention(ctx context.Context, id int64) string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return taskStatusRetentionUnknown
	}
	var status string
	if err := s.m.pg.QueryRowContext(ctx, `SELECT status FROM tasks WHERE id=$1`, id).Scan(&status); err != nil {
		if err == sql.ErrNoRows {
			return ""
		}
		return taskStatusRetentionUnknown
	}
	return strings.TrimSpace(status)
}

// pruneOldTaskArtifacts removes <workDir>/tasks/<id>/ directories whose task is
// terminal or missing and whose newest file is older than days. Returns the
// number of directories removed.
func (s *Server) pruneOldTaskArtifacts(ctx context.Context, days int) (int, error) {
	return s.pruneOldTaskArtifactsWith(ctx, days, s.taskStatusForRetention)
}

// pruneOldTaskArtifactsWith is pruneOldTaskArtifacts with an injectable status
// lookup so the directory rules are testable without a database.
func (s *Server) pruneOldTaskArtifactsWith(ctx context.Context, days int, statusFor func(context.Context, int64) string) (int, error) {
	if s == nil || s.m == nil || days <= 0 || strings.TrimSpace(s.m.dir) == "" {
		return 0, nil
	}
	if statusFor == nil {
		return 0, nil
	}
	root := filepath.Join(s.m.dir, "tasks")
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
		if !e.IsDir() {
			continue
		}
		id, perr := strconv.ParseInt(e.Name(), 10, 64)
		if perr != nil || id <= 0 {
			continue
		}
		dir := filepath.Join(root, e.Name())
		newest, ok := newestFileModTime(dir)
		if !ok {
			continue
		}
		status := statusFor(ctx, id)
		if !taskArtifactPrunable(status, newest, now, days) {
			continue
		}
		if rerr := os.RemoveAll(dir); rerr == nil {
			removed++
		}
	}
	return removed, nil
}

// runTaskArtifactRetentionGC prunes old terminal-task artifact directories once
// at startup (when enabled) and then hourly until the process context ends.
func (s *Server) runTaskArtifactRetentionGC(ctx context.Context) {
	run := func() {
		days := s.taskArtifactRetentionDays()
		if days <= 0 {
			return
		}
		n, err := s.pruneOldTaskArtifacts(ctx, days)
		if err != nil && ctx.Err() == nil {
			log.Printf("[task-retention] prune failed: %v", err)
			return
		}
		if n > 0 {
			log.Printf("[task-retention] removed %d task artifact director(ies) older than %d day(s)", n, days)
		}
	}
	run()
	ticker := time.NewTicker(taskArtifactRetentionGCInterval)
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
