package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	pgdb "obsidra/db"
)

const (
	envBrowserIdleTimeout          = "OBSIDRA_BROWSER_IDLE_TIMEOUT"
	defaultBrowserIdleTimeout      = 10 * time.Minute
	browserCleanupReasonTaskEnded  = "closed because task ended"
	browserCleanupReasonTaskPaused = "closed because task paused"
)

var (
	browserIdleTimeout = defaultBrowserIdleTimeout
	browserCleanupNow  = time.Now
	// browserCleanupStopLease is a test seam for the engine teardown step. It
	// defaults to the real stack/supervisor close path.
	browserCleanupStopLease = func(s *Server, ctx context.Context, leaseID int64) error {
		return s.stopBrowserLeaseEngine(ctx, leaseID)
	}
	// browserCleanupOrphanContainerPresent verifies whether an untracked lease
	// still has a container on this Docker host. Routine cleanup never removes
	// containers by name because lease ids are only unique per database.
	browserCleanupOrphanContainerPresent = func(ctx context.Context, leaseID int64) (bool, error) {
		dockerBin, err := exec.LookPath("docker")
		if err != nil {
			return false, nil
		}
		name := orphanEngineContainerName(leaseID)
		out, err := exec.CommandContext(ctx, dockerBin, "inspect", "--type", "container", "--format", "{{.Name}}", name).CombinedOutput()
		if err != nil {
			if strings.Contains(strings.ToLower(string(out)), "no such") {
				return false, nil
			}
			return false, fmt.Errorf("docker inspect %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
		}
		return true, nil
	}
)

type browserCleanupCandidate struct {
	id         int64
	taskID     int64
	taskStatus string
	taskPaused bool
}

func applyBrowserCleanupEnv() {
	raw := strings.TrimSpace(os.Getenv(envBrowserIdleTimeout))
	if raw == "" {
		return
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		browserIdleTimeout = d
	}
}

func browserCleanupReasonForTask(status string, paused bool) string {
	if paused {
		return browserCleanupReasonTaskPaused
	}
	if pgdb.IsTerminal(status) {
		return browserCleanupReasonTaskEnded
	}
	return ""
}

func (s *Server) browserCleanupCandidates(ctx context.Context, taskID int64) ([]browserCleanupCandidate, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	query := `SELECT l.id, l.task_id, COALESCE(t.status, ''), COALESCE(t.paused, false)
FROM browser_leases l
LEFT JOIN tasks t ON t.id = l.task_id
WHERE l.status NOT IN ('expired', 'released', 'failed')`
	args := []any{}
	if taskID > 0 {
		query += ` AND l.task_id = $1`
		args = append(args, taskID)
	}
	query += ` ORDER BY l.id`
	rows, err := s.m.pg.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []browserCleanupCandidate
	for rows.Next() {
		var cand browserCleanupCandidate
		if err := rows.Scan(&cand.id, &cand.taskID, &cand.taskStatus, &cand.taskPaused); err != nil {
			return nil, err
		}
		out = append(out, cand)
	}
	return out, rows.Err()
}

func (s *Server) browserCleanupTaskState(ctx context.Context, taskID int64) (status string, paused bool, err error) {
	err = s.m.pg.QueryRowContext(ctx,
		`SELECT COALESCE(status, ''), COALESCE(paused, false) FROM tasks WHERE id=$1 AND deleted_at IS NULL`,
		taskID,
	).Scan(&status, &paused)
	return status, paused, err
}

// sweepBrowserCleanup performs one bounded cleanup pass: stopped tasks are
// cleaned first by task state, then running-task leases whose recorded browser
// activity is older than the idle grace period.
func (s *Server) sweepBrowserCleanup() []int64 {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	candidates, err := s.browserCleanupCandidates(ctx, 0)
	if err != nil {
		log.Printf("[browser] cleanup candidate scan failed: %v", err)
		return nil
	}
	return s.cleanupBrowserLeaseCandidates(ctx, candidates, true)
}

// lockBrowserLeasesForTask acquires every non-terminal browser lease lock for
// a task in ascending lease-id order. Task admission/resume holds these locks
// across its persisted state change so cleanup either completes before the
// resume commits or re-checks a task that is already running.
func (s *Server) lockBrowserLeasesForTask(taskID int64) ([]int64, func(), error) {
	noop := func() {}
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return nil, noop, nil
	}
	rows, err := s.m.pg.Query(`SELECT id FROM browser_leases
WHERE task_id=$1 AND status NOT IN ('expired', 'released', 'failed')
ORDER BY id`, taskID)
	if err != nil {
		return nil, noop, err
	}
	defer rows.Close()
	rt := s.takeoverRuntime()
	ids := []int64{}
	var unlocks []func()
	unlock := func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			unlock()
			return nil, noop, err
		}
		lock := rt.leaseLock(id)
		lock.Lock()
		ids = append(ids, id)
		unlocks = append(unlocks, lock.Unlock)
	}
	if err := rows.Err(); err != nil {
		unlock()
		return nil, noop, err
	}
	return ids, unlock, nil
}

func (s *Server) touchBrowserLeaseActivity(ids []int64) {
	if len(ids) == 0 {
		return
	}
	rt := s.takeoverRuntime()
	for _, id := range ids {
		rt.touchLease(id)
	}
}

// cleanupStoppedTaskBrowserSessions runs the same locked cleanup path for one
// task after its terminal or pause hook fires. It deliberately disables idle
// cleanup: the task-state re-check inside the per-lease evaluator skips a task
// that resumed before this asynchronous pass ran.
func (s *Server) cleanupStoppedTaskBrowserSessions(taskID string) []int64 {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	candidates, err := s.browserCleanupCandidates(ctx, n)
	if err != nil {
		log.Printf("[browser] cleanup task=%d candidate scan failed: %v", n, err)
		return nil
	}
	return s.cleanupBrowserLeaseCandidates(ctx, candidates, false)
}

func (s *Server) onTaskTerminal(taskID string) {
	if s == nil || s.m == nil {
		return
	}
	go s.releaseMobileLeasesForTask(taskID)
	go s.cleanupStoppedTaskBrowserSessions(taskID)
}

func (s *Server) cleanupBrowserLeaseCandidates(ctx context.Context, candidates []browserCleanupCandidate, allowIdle bool) []int64 {
	var cleaned []int64
	for _, cand := range candidates {
		if ctx.Err() != nil {
			break
		}
		if s.cleanupOneBrowserLease(ctx, cand, allowIdle) {
			cleaned = append(cleaned, cand.id)
		}
	}
	return cleaned
}

func (s *Server) cleanupOneBrowserLease(ctx context.Context, cand browserCleanupCandidate, allowIdle bool) bool {
	rt := s.takeoverRuntime()
	lock := rt.leaseLock(cand.id)
	lock.Lock()
	defer lock.Unlock()

	row, found, err := s.m.browserLeaseRowWhere(`WHERE id=$1`, cand.id)
	if err != nil {
		log.Printf("[browser] cleanup lease=%d: read failed: %v", cand.id, err)
		return false
	}
	if !found {
		rt.forgetLease(cand.id)
		return false
	}
	if pgdb.BrowserLeaseStatusTerminal(row.status) {
		rt.forgetLease(row.id)
		return false
	}
	if row.taskID != cand.taskID {
		return false
	}
	now := browserCleanupNow()
	if row.expiresAt != nil && !row.expiresAt.After(now) {
		// The hard lease TTL is enforced by reapExpiredBrowserLeases; cleanup
		// must not rewrite an expired lease as a voluntary release.
		return false
	}

	tk, err := s.m.pg.BrowserTakeovers().ActiveForLease(ctx, row.id)
	if err != nil {
		log.Printf("[browser] cleanup lease=%d: takeover state unavailable: %v", row.id, err)
		return false
	}
	if tk != nil {
		// Any non-released takeover row owns this lease's lifecycle: cleanup
		// must not bypass checkpoint/recovery semantics underneath it.
		return false
	}

	taskStatus, taskPaused, err := s.browserCleanupTaskState(ctx, row.taskID)
	if err != nil {
		log.Printf("[browser] cleanup lease=%d task=%d: task state unavailable: %v", row.id, row.taskID, err)
		return false
	}
	reason := browserCleanupReasonForTask(taskStatus, taskPaused)
	if reason == "" {
		if !allowIdle {
			return false
		}
		if rt.hasStream(row.id) {
			return false
		}
		lastActive, ok := rt.leaseLastActive(row.id)
		if !ok || now.Sub(lastActive) < browserIdleTimeout {
			return false
		}
		reason = fmt.Sprintf("closed after %s of browser inactivity", browserIdleTimeout)
	}

	stopCtx, stopCancel := context.WithTimeout(ctx, 10*time.Second)
	err = browserCleanupStopLease(s, stopCtx, row.id)
	stopCancel()
	if err != nil {
		log.Printf("[browser] cleanup lease=%d task=%d: engine teardown failed: %v", row.id, row.taskID, err)
		return false
	}
	if err := s.m.pg.BrowserLeases().SetStatus(row.id, pgdb.BrowserLeaseStatusReleased, reason); err != nil {
		log.Printf("[browser] cleanup lease=%d task=%d: release failed: %v", row.id, row.taskID, err)
		return false
	}
	rt.forgetLease(row.id)
	log.Printf("[browser] cleanup lease=%d task=%d: %s", row.id, row.taskID, reason)
	return true
}

func (s *Server) stopBrowserLeaseEngine(ctx context.Context, leaseID int64) error {
	if s == nil || s.m == nil {
		return errors.New("browser cleanup storage unavailable")
	}
	stack := s.m.browserSessionStackOf()
	if stack == nil || stack.sup == nil {
		return errors.New("browser session stack or supervisor unavailable")
	}
	if err := stack.closeSession(ctx, leaseID); err != nil {
		return fmt.Errorf("close cached session: %w", err)
	}
	tracked := stack.sup.Tracks(leaseID)
	if err := stack.sup.CloseLease(ctx, leaseID); err != nil {
		return fmt.Errorf("close supervised lease: %w", err)
	}
	stack.clearLeaseHolders(leaseID)
	if !tracked {
		present, err := browserCleanupOrphanContainerPresent(ctx, leaseID)
		if err != nil {
			return fmt.Errorf("verify untracked engine container: %w", err)
		}
		if present {
			return fmt.Errorf("untracked engine container %s is still present", orphanEngineContainerName(leaseID))
		}
	}
	return nil
}
